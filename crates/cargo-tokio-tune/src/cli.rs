//! `cargo-tokio-tune` command-line interface (`explain`, `check`, `sysctl`,
//! `env setup|teardown`, `run`).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use semver::Version;
use tokio_tune::{
    ByteSize, DurationSpec, HostFingerprint, Profile, ProfileSource, ResolvedProfile,
};

use crate::harness_config::{
    ConfigError, CpuAllocation, HarnessConfig, ReadyProbe, ScenarioConfig, default_scenarios,
};
#[cfg(unix)]
use crate::netns_runner::fetch_probe_snapshot_unix;
use crate::netns_runner::{
    BarrierPrivilegePlan, ContaminationThresholds, DEFAULT_ENDPOINT_QDISC, DEFAULT_SERVER_IP,
    HostSysctlLockMode, LocalNetns, LocalNetnsConfig, TrialExecutionSpec, WorkloadPrivilegePolicy,
    allocate_byte_budget, build_loadgen_args, cleanup_stale_unix_socket_for_workload,
    detect_current_uid_gid, detect_host_allowed_cpus, detect_sudo_uid_gid,
    host_sysctl_lock_acquire_direct, host_sysctl_lock_begin_recovery_direct,
    host_sysctl_lock_finish_recovery_direct, host_sysctl_lock_record_originals_direct,
    host_sysctl_lock_release_with_dirty_direct, lock_file_acquire_direct, lock_file_release_direct,
    lock_file_verify_direct, probe_ready_once, resolve_loadgen_bin,
    resolve_workload_uid_gid_for_mode, run_local_netns_trial, select_lock_dir,
    split_qdisc_and_sysctls, stat_owned_unix_socket, validate_qdisc_name,
    validate_supported_ready_probe,
};
use crate::provider::{DEFAULT_NETNS_PREFIX, Provider, ProviderError, TopologySpec};
use crate::stats::{
    Regime, StatsError, append_trial_jsonl_to_writer, open_trial_jsonl_append_nofollow,
};
use crate::sysctl::{
    DEFAULT_EXPECTED_CONNECTIONS, Error as SysctlError, HostKernelCaps, K8sVersion,
    SearchedSysctls, SysctlEmitOptions, emit_bundle, parse_target_kernel, plan_sysctls,
    write_bundle,
};

/// Errors returned by CLI execution.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// Argument parsing error (including `--help` and `--version` exits).
    #[error(transparent)]
    Clap(#[from] clap::Error),

    /// Profile discovery, parsing, validation, or resolution failed.
    #[error(transparent)]
    Tune(#[from] tokio_tune::Error),

    /// Sysctl planning, coherence checking, or emission failed.
    #[error(transparent)]
    Sysctl(#[from] SysctlError),

    /// Harness configuration (`tokio-tune.toml`) parsing or validation failed.
    #[error(transparent)]
    HarnessConfig(#[from] ConfigError),

    /// Provider / local netns execution or telemetry error.
    #[error(transparent)]
    Provider(#[from] ProviderError),

    /// Statistical evaluation or `trials-*.jsonl` I/O error.
    #[error(transparent)]
    Stats(#[from] StatsError),

    /// Failed to read or parse `--searched-json`.
    #[error("failed to load searched sysctls from {}: {reason}", path.display())]
    SearchedJson {
        /// Path to the JSON file.
        path: PathBuf,
        /// Explanation.
        reason: String,
    },

    /// JSON serialization error.
    #[error("failed to serialize JSON output: {0}")]
    Json(#[from] serde_json::Error),

    /// I/O error writing command output.
    #[error("failed to write output: {0}")]
    Io(#[from] io::Error),
}

/// Top-level `cargo-tokio-tune` CLI parser.
#[derive(Debug, Parser)]
#[command(
    name = "cargo-tokio-tune",
    version,
    about = "Companion sysctl emitter, coherence checker, and tuning CLI for tokio-tune"
)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Supported CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Explain how a profile resolves on the current host (host fingerprint,
    /// BDP derivation, matched `when` overrides, expressions, and warnings).
    Explain(ExplainArgs),
    /// Validate a profile and run §7.2 cross-layer sysctl coherence checks.
    Check(CheckArgs),
    /// Emit companion `sysctl/99-<svc>.conf`, 3-bucket Kubernetes YAML
    /// manifests, and `host-notes.md`.
    Sysctl(SysctlArgs),
    /// Manage the local 3-namespace (`client` ↔ `path` ↔ `server`) trial
    /// environment (`docs/design.md` §8).
    Env(EnvArgs),
    /// Execute a single local 3-netns trial against a target configured in
    /// `tokio-tune.toml` (`docs/design.md` §8, §11).
    Run(RunArgs),
    /// Internal readiness probe helper invoked inside `netns: server`.
    #[command(name = "internal-probe-ready", hide = true)]
    InternalProbeReady(InternalProbeReadyArgs),
    /// Internal Unix probe snapshot helper invoked under workload identity.
    #[command(name = "__internal-probe-snapshot", hide = true)]
    InternalProbeSnapshot(InternalProbeSnapshotArgs),
    /// Internal Unix probe socket cleanup/stat helper invoked under workload identity.
    #[command(name = "__internal-probe-socket-cleanup", hide = true)]
    InternalProbeSocketCleanup(InternalProbeSocketCleanupArgs),
    /// Internal privileged lock helper invoked via `sudo -n` by non-root `--sudo` runs.
    #[command(name = "__internal-lock", hide = true)]
    InternalLock(InternalLockArgs),
}

/// Arguments for `cargo tokio-tune explain`.
#[derive(Debug, Args)]
pub struct ExplainArgs {
    /// Path to `profile.toml` (defaults to `TOKIO_TUNE_PROFILE` env var).
    #[arg(short, long)]
    pub profile: Option<PathBuf>,

    /// Emit machine-readable JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `cargo tokio-tune check`.
#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Path to `profile.toml` (defaults to `TOKIO_TUNE_PROFILE` env var).
    #[arg(short, long)]
    pub profile: Option<PathBuf>,

    /// Service name (used for sysctl/k8s naming validation).
    #[arg(short, long, default_value = "service")]
    pub service: String,

    /// Target Kubernetes version (`<major>.<minor>`) for safe sysctl allowlist.
    #[arg(long, default_value_t = K8sVersion::DEFAULT)]
    pub k8s_version: K8sVersion,

    /// Optional explicit target Linux kernel version (e.g. `"6.8"` or `"5.15.0"`)
    /// for off-host artifact generation and Kubernetes namespacing checks.
    #[arg(long, value_parser = parse_target_kernel)]
    pub target_kernel: Option<Version>,

    /// Expected concurrent connections for `udp_mem` and HTTP/2 memory reports.
    #[arg(long, default_value_t = DEFAULT_EXPECTED_CONNECTIONS)]
    pub expected_conns: u64,

    /// Optional explicit target kernel base page size for `net.ipv4.udp_mem`
    /// page conversion (e.g. `"4KiB"` or `"64KiB"` for 64 KiB-page arm64 nodes).
    #[arg(long)]
    pub page_size: Option<ByteSize>,

    /// Optional memory budget for worst-case HTTP/2 userspace buffering (e.g. `"512MiB"`).
    #[arg(long)]
    pub h2_memory_budget: Option<ByteSize>,

    /// Optional JSON file containing empirically searched sysctls and trial metadata.
    #[arg(long)]
    pub searched_json: Option<PathBuf>,

    /// Probe live host `/proc/sys` and fail if current kernel limits clamp the profile
    /// or lack requested congestion control algorithms.
    #[arg(long)]
    pub check_host: bool,

    /// Emit machine-readable JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `cargo tokio-tune sysctl`.
#[derive(Debug, Args)]
pub struct SysctlArgs {
    /// Path to `profile.toml` (defaults to `TOKIO_TUNE_PROFILE` env var).
    #[arg(short, long)]
    pub profile: Option<PathBuf>,

    /// Service name for `sysctl/99-<svc>.conf` and Kubernetes metadata.
    #[arg(short, long, default_value = "service")]
    pub service: String,

    /// Directory where `sysctl/99-<svc>.conf`, `k8s-sysctls.yaml`,
    /// `k8s-unsafe-sysctls.yaml`, `k8s-node-sysctls.yaml`, and `host-notes.md`
    /// will be written. When omitted, writes `99-<svc>.conf` to stdout.
    #[arg(short, long)]
    pub out_dir: Option<PathBuf>,

    /// Target Kubernetes version (`<major>.<minor>`) for safe sysctl allowlist.
    #[arg(long, default_value_t = K8sVersion::DEFAULT)]
    pub k8s_version: K8sVersion,

    /// Optional explicit target Linux kernel version (e.g. `"6.8"` or `"5.15.0"`)
    /// for off-host artifact generation and Kubernetes namespacing checks.
    #[arg(long, value_parser = parse_target_kernel)]
    pub target_kernel: Option<Version>,

    /// Expected concurrent connections for `udp_mem` and HTTP/2 memory reports.
    #[arg(long, default_value_t = DEFAULT_EXPECTED_CONNECTIONS)]
    pub expected_conns: u64,

    /// Optional explicit target kernel base page size for `net.ipv4.udp_mem`
    /// page conversion (e.g. `"4KiB"` or `"64KiB"` for 64 KiB-page arm64 nodes).
    #[arg(long)]
    pub page_size: Option<ByteSize>,

    /// Optional memory budget for worst-case HTTP/2 userspace buffering (e.g. `"512MiB"`).
    #[arg(long)]
    pub h2_memory_budget: Option<ByteSize>,

    /// Optional JSON file containing empirically searched sysctls and trial metadata.
    #[arg(long)]
    pub searched_json: Option<PathBuf>,

    /// Probe live host kernel version and available congestion control modules
    /// during §7.2 coherence checks (live `rmem_max`/`wmem_max` shortfalls are
    /// reported as warnings since the emitted `.conf` resolves them).
    #[arg(long)]
    pub check_host: bool,

    /// Optional git revision recorded in the `.conf` header.
    #[arg(long)]
    pub git_rev: Option<String>,

    /// Optional CI workflow run URL recorded in the `.conf` header.
    #[arg(long)]
    pub workflow_run: Option<String>,
}

/// Arguments for `cargo tokio-tune env`.
#[derive(Debug, Args)]
pub struct EnvArgs {
    /// Environment lifecycle action (`setup` or `teardown`).
    #[command(subcommand)]
    pub action: EnvAction,
}

/// Subcommands under `cargo tokio-tune env`.
#[derive(Debug, Subcommand)]
pub enum EnvAction {
    /// Provision the 3-namespace (`client` ↔ `path` ↔ `server`) topology.
    Setup(EnvSetupArgs),
    /// Tear down the 3-namespace topology idempotently.
    Teardown(EnvTeardownArgs),
}

/// Arguments for `cargo tokio-tune env setup`.
#[derive(Debug, Args)]
pub struct EnvSetupArgs {
    /// Optional `tokio-tune.toml` harness config used to select initial scenario and CPU split.
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// Scenario name from `--config` (or `"lan"`/`"cross_region"` defaults).
    #[arg(long, default_value = "lan")]
    pub scenario: String,

    /// Short ASCII prefix for namespace and veth names (default `"tt"`).
    #[arg(long, default_value = DEFAULT_NETNS_PREFIX)]
    pub prefix: String,

    /// Link MTU in bytes applied to all veth pairs (default `1500`).
    #[arg(long, default_value_t = 1500)]
    pub mtu: u16,

    /// Endpoint qdisc attached explicitly to server & client veths (`fq`, `fq_codel`, `cake`, `pfifo_fast`).
    #[arg(long, default_value = DEFAULT_ENDPOINT_QDISC)]
    pub qdisc: String,

    /// Prefix privileged `ip`/`tc`/`sysctl`/`modprobe` commands with `sudo -n`.
    #[arg(long)]
    pub sudo: bool,

    /// Print the planned 3-netns commands without executing privileged operations.
    #[arg(long)]
    pub dry_run: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `cargo tokio-tune env teardown`.
#[derive(Debug, Args)]
pub struct EnvTeardownArgs {
    /// Short ASCII prefix for namespace and veth names (default `"tt"`).
    #[arg(long, default_value = DEFAULT_NETNS_PREFIX)]
    pub prefix: String,

    /// Prefix privileged `ip` commands with `sudo -n`.
    #[arg(long)]
    pub sudo: bool,

    /// Print teardown targets without executing privileged commands.
    #[arg(long)]
    pub dry_run: bool,
}

/// CLI load regime selector (`docs/design.md` §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliRegime {
    /// 5% of baseline knee (latency equivalence + idle CPU guard).
    Idle,
    /// 50% of baseline knee (latency equivalence).
    Moderate,
    /// 90% of baseline knee (minimize p99).
    Peak,
    /// 110% of baseline knee (no collapse).
    Overload,
    /// Sustainable knee search.
    Knee,
}

impl From<CliRegime> for Regime {
    fn from(r: CliRegime) -> Self {
        match r {
            CliRegime::Idle => Self::Idle,
            CliRegime::Moderate => Self::Moderate,
            CliRegime::Peak => Self::Peak,
            CliRegime::Overload => Self::Overload,
            CliRegime::Knee => Self::Knee,
        }
    }
}

/// Arguments for `cargo tokio-tune run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Path to `tokio-tune.toml` harness configuration.
    #[arg(short, long)]
    pub config: PathBuf,

    /// Optional candidate `profile.toml` exported via `TOKIO_TUNE_PROFILE`.
    #[arg(short, long)]
    pub profile: Option<PathBuf>,

    /// Scenario name declared in `tokio-tune.toml` (defaults to the first scenario).
    #[arg(long)]
    pub scenario: Option<String>,

    /// Load regime under test.
    #[arg(long, value_enum, default_value_t = CliRegime::Peak)]
    pub regime: CliRegime,

    /// Offered open-loop arrival rate in requests/sec.
    #[arg(long, default_value_t = 1000.0)]
    pub rate: f64,

    /// Measurement duration (e.g. `"10s"`, `"2s"`).
    #[arg(long, default_value = "10s")]
    pub duration: DurationSpec,

    /// Warmup duration excluded from latency/goodput stats (e.g. `"2s"`).
    #[arg(long, default_value = "2s")]
    pub warmup: DurationSpec,

    /// Run identifier stamped onto `TrialRecord`.
    #[arg(long, default_value = "local-run")]
    pub run_id: String,

    /// Shard identifier stamped onto `TrialRecord`.
    #[arg(long, default_value = "local-0")]
    pub shard_id: String,

    /// Candidate identifier stamped onto `TrialRecord`.
    #[arg(long, default_value = "candidate")]
    pub candidate_id: String,

    /// Mark this trial as the un-tuned baseline.
    #[arg(long)]
    pub baseline: bool,

    /// Endpoint qdisc attached explicitly to server & client veths (`fq`, `fq_codel`, `cake`, `pfifo_fast`).
    #[arg(long, default_value = DEFAULT_ENDPOINT_QDISC)]
    pub qdisc: String,

    /// Candidate sysctl overrides (`key=value`, repeatable; netns-scoped applied in server ns, host-scoped globally, restored on exit).
    #[arg(long = "sysctl", value_name = "KEY=VAL")]
    pub sysctls: Vec<String>,

    /// Append JSONL trial record(s) to this path (writes summary JSON to stdout if omitted).
    #[arg(short, long)]
    pub out: Option<PathBuf>,

    /// Short ASCII prefix for namespace and veth names (default `"tt"`).
    #[arg(long, default_value = DEFAULT_NETNS_PREFIX)]
    pub prefix: String,

    /// Link MTU in bytes (default `1500`).
    #[arg(long, default_value_t = 1500)]
    pub mtu: u16,

    /// Prefix privileged `ip`/`tc`/`sysctl` commands with `sudo -n`.
    #[arg(long)]
    pub sudo: bool,

    /// Drop privileges inside `ip netns exec` to explicit non-root `UID:GID`
    /// before launching trial workloads (default: invoking non-root user).
    #[arg(long, value_name = "UID:GID")]
    pub run_as: Option<String>,

    /// Explicitly permit running trial workloads as UID 0 when invoked as pure
    /// root without `--run-as` (intended only for isolated root-only containers).
    #[arg(long)]
    pub allow_root_workload: bool,

    /// Path to `tokio-tune-loadgen` executable (defaults to sibling
    /// `tokio-tune-loadgen` installed alongside `cargo-tokio-tune`, falling
    /// back to `tokio-tune-loadgen` on the restricted system `PATH`).
    #[arg(long)]
    pub loadgen_bin: Option<PathBuf>,

    /// Optional PEM CA certificate path forwarded to `quinn` workloads (`--ca-cert`).
    #[arg(long)]
    pub ca_cert: Option<PathBuf>,

    /// Optional application-layer byte cap split across workloads (`--max-bytes`).
    #[arg(long)]
    pub max_bytes: Option<ByteSize>,

    /// Maximum allowed host CPU steal percentage before discarding a trial (default `2.0`).
    #[arg(long, default_value_t = 2.0)]
    pub max_steal_pct: f64,

    /// Maximum allowed loadgen CPU saturation percentage before discarding a trial (default `80.0`).
    #[arg(long, default_value_t = 80.0)]
    pub max_loadgen_cpu_pct: f64,

    /// Maximum re-queues when a trial is discarded due to contamination/qdisc/nstat (default `2`).
    #[arg(long, default_value_t = 2)]
    pub max_retries: usize,

    /// Provision the 3-netns topology before executing the trial.
    #[arg(long)]
    pub provision: bool,

    /// Tear down the 3-netns topology after the trial finishes (even on error).
    #[arg(long)]
    pub teardown: bool,

    /// Validate configuration and print the resolved trial plan without running privileged commands.
    #[arg(long)]
    pub dry_run: bool,
}

/// Hidden helper arguments for `cargo-tokio-tune internal-probe-ready`.
#[derive(Debug, Args)]
pub struct InternalProbeReadyArgs {
    /// TCP socket address to probe (`127.0.0.1:8080`).
    #[arg(long)]
    pub tcp: Option<String>,
    /// HTTP URL to probe (`http://127.0.0.1:8080/healthz`).
    #[arg(long)]
    pub http: Option<String>,
    /// Unix socket path to probe.
    #[arg(long)]
    pub unix: Option<PathBuf>,
    /// Single-attempt probe timeout in milliseconds.
    #[arg(long, default_value_t = 250)]
    pub timeout_ms: u64,
}

/// Hidden helper arguments for `cargo-tokio-tune __internal-probe-snapshot`.
#[derive(Debug, Args)]
pub struct InternalProbeSnapshotArgs {
    /// Unix socket path exposed by `tokio-tune-probe`.
    #[arg(long)]
    pub socket: PathBuf,
}

/// Hidden helper arguments for `cargo-tokio-tune __internal-probe-socket-cleanup`.
#[derive(Debug, Args)]
pub struct InternalProbeSocketCleanupArgs {
    /// Unix socket path to inspect or clean up under the workload identity.
    #[arg(long)]
    pub socket: PathBuf,
    /// Optional expected device ID (`st_dev`) of the socket inode.
    #[arg(long)]
    pub expected_dev: Option<u64>,
    /// Optional expected inode number (`st_ino`) of the socket inode.
    #[arg(long)]
    pub expected_ino: Option<u64>,
    /// When set, print `<dev>:<ino>` if owned by the current UID without removing.
    #[arg(long)]
    pub stat_only: bool,
}

/// Hidden helper arguments for `cargo-tokio-tune __internal-lock`.
#[derive(Debug, Args)]
pub struct InternalLockArgs {
    /// Lock action (`acquire`, `release`, `verify`, `host-acquire-shared`,
    /// `host-acquire-exclusive`, or `host-release`).
    #[arg(value_enum)]
    pub action: InternalLockAction,
    /// Directory storing `<name>.lock`.
    #[arg(long)]
    pub lock_dir: PathBuf,
    /// Lock resource name (prefix or `__host_sysctls__`).
    #[arg(long)]
    pub name: String,
    /// Run ID recorded in or checked against the lockfile.
    #[arg(long)]
    pub run_id: Option<String>,
    /// PID of the invoking controller process that owns the lease.
    #[arg(long)]
    pub holder_pid: u32,
    /// Whether the invoking controller already tracks ownership in-process.
    #[arg(long)]
    pub owned_in_process: bool,
    /// Optional JSON payload for host-sysctl originals, dirty map, or recovered keys.
    #[arg(long)]
    pub dirty_json: Option<String>,
}

/// Supported actions for `cargo-tokio-tune __internal-lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InternalLockAction {
    /// Atomically acquire `<lock_dir>/<name>.lock`.
    Acquire,
    /// Release `<lock_dir>/<name>.lock` if owned by `(holder_pid, run_id)` or stale.
    Release,
    /// Verify `<lock_dir>/<name>.lock` is absent, stale, or owned by caller.
    Verify,
    /// Acquire a shared host-defaults reader lease on `__host_sysctls__`.
    HostAcquireShared,
    /// Acquire an exclusive host-sysctl writer lease on `__host_sysctls__`.
    HostAcquireExclusive,
    /// Record snapshotted host-sysctl originals onto the active exclusive lease.
    HostRecordOriginals,
    /// Release a shared or exclusive host-sysctl lease (optionally recording dirty keys).
    HostRelease,
    /// Claim exclusive recovery of any dirty host-sysctl records and print them as JSON.
    HostBeginRecovery,
    /// Clear recovered host-sysctl keys and release the recovery lease.
    HostFinishRecovery,
}

/// Normalize Cargo subcommand invocation (`cargo tokio-tune ...` passes
/// `"tokio-tune"` as `argv[1]`) so both `cargo tokio-tune <cmd>` and
/// `cargo-tokio-tune <cmd>` work identically.
pub fn normalize_cargo_args<I, S>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut vec: Vec<OsString> = args.into_iter().map(Into::into).collect();
    if vec.len() >= 2 && vec[1] == "tokio-tune" {
        vec.remove(1);
    }
    vec
}

/// Entry point invoked by `src/main.rs` using `std::env::args_os()`.
pub fn run_from_env() -> ExitCode {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    match run_with_args(std::env::args_os(), &mut stdout, &mut stderr) {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Clap(err)) => {
            if err.use_stderr() {
                let _ = write!(stderr, "{err}");
                ExitCode::from(2)
            } else {
                let _ = write!(stdout, "{err}");
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Execute the CLI with explicit arguments and output sinks (used by both
/// `main` and integration tests).
pub fn run_with_args<I, S, W1, W2>(
    args: I,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
    W1: Write,
    W2: Write,
{
    let normalized = normalize_cargo_args(args);
    let cli = Cli::try_parse_from(normalized)?;
    match cli.command {
        Command::Explain(args) => run_explain(args, stdout),
        Command::Check(args) => run_check(args, stdout, stderr),
        Command::Sysctl(args) => run_sysctl(args, stdout, stderr),
        Command::Env(args) => run_env(args, stdout),
        Command::Run(args) => run_trial_cmd(args, stdout, stderr),
        Command::InternalProbeReady(args) => run_internal_probe_ready(args),
        Command::InternalProbeSnapshot(args) => run_internal_probe_snapshot(args, stdout),
        Command::InternalProbeSocketCleanup(args) => {
            run_internal_probe_socket_cleanup(args, stdout)
        }
        Command::InternalLock(args) => run_internal_lock(args, stdout, stderr),
    }
}

fn load_profile(explicit_path: Option<&Path>) -> Result<(Profile, ProfileSource), CliError> {
    if let Some(path) = explicit_path {
        Ok((
            Profile::from_file(path)?,
            ProfileSource::File(path.to_path_buf()),
        ))
    } else {
        Ok(Profile::discover(None)?)
    }
}

fn load_searched(path: Option<&Path>) -> Result<SearchedSysctls, CliError> {
    let Some(path) = path else {
        return Ok(SearchedSysctls::default());
    };
    let raw = fs::read_to_string(path).map_err(|e| CliError::SearchedJson {
        path: path.to_path_buf(),
        reason: e.to_string(),
    })?;
    serde_json::from_str(&raw).map_err(|e| CliError::SearchedJson {
        path: path.to_path_buf(),
        reason: e.to_string(),
    })
}

fn run_explain<W: Write>(args: ExplainArgs, stdout: &mut W) -> Result<(), CliError> {
    let (profile, _source) = load_profile(args.profile.as_deref())?;
    let explain = profile.explain()?;
    if args.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&explain)?)?;
    } else {
        write!(stdout, "{explain}")?;
    }
    Ok(())
}

fn resolve_for_target(
    profile: &Profile,
    target_kernel: Option<&Version>,
) -> Result<ResolvedProfile, CliError> {
    let mut host = HostFingerprint::detect();
    if let Some(kernel) = target_kernel {
        host.kernel = Some(kernel.clone());
        host.kernel_release = Some(kernel.to_string());
    }
    Ok(profile.resolve(&host)?)
}

fn run_check<W1: Write, W2: Write>(
    args: CheckArgs,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), CliError> {
    let (profile, _source) = load_profile(args.profile.as_deref())?;
    let resolved = resolve_for_target(&profile, args.target_kernel.as_ref())?;
    let searched = load_searched(args.searched_json.as_deref())?;

    let mut host_caps = if args.check_host {
        HostKernelCaps::detect()
    } else {
        HostKernelCaps {
            page_size_bytes: HostKernelCaps::detect_page_size(),
            ..HostKernelCaps::default()
        }
    };
    host_caps.enforce_live_buffer_limits = args.check_host;

    let mut opts = SysctlEmitOptions::for_service(args.service);
    opts.k8s_version = args.k8s_version;
    opts.target_kernel = args.target_kernel;
    opts.expected_connections = args.expected_conns;
    opts.target_page_size_bytes = args.page_size.map(ByteSize::as_bytes);
    opts.h2_memory_budget_bytes = args.h2_memory_budget.map(ByteSize::as_bytes);
    opts.host_caps = host_caps;
    opts.searched = searched;

    let plan = plan_sysctls(&resolved, &opts)?;

    if args.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&plan)?)?;
    } else {
        writeln!(
            stdout,
            "Profile check for `{}` (host class: {}, k8s {}, page size {})",
            plan.service,
            resolved.host.class_id(),
            plan.k8s_version,
            ByteSize::from_bytes(plan.page_size_bytes),
        )?;
        writeln!(
            stdout,
            "  sysctls planned: {} (k8s safe: {}, unsafe: {}, host-only: {})",
            plan.entries.len(),
            plan.k8s_safe_namespaced.len(),
            plan.k8s_unsafe_namespaced.len(),
            plan.k8s_host_only.len(),
        )?;
        for buf in &plan.coherence.h2_userspace_buffers {
            if !buf.adaptive && !buf.explicit_window {
                writeln!(
                    stdout,
                    "  h2.{} worst-case userspace buffering: {} client default ({} conns × {}) / {} server default ({} conns × {})",
                    buf.section,
                    ByteSize::from_bytes(buf.client_worst_case_bytes),
                    buf.expected_connections,
                    ByteSize::from_bytes(buf.client_connection_window_bytes),
                    ByteSize::from_bytes(buf.server_worst_case_bytes),
                    buf.expected_connections,
                    ByteSize::from_bytes(buf.server_connection_window_bytes),
                )?;
            } else {
                writeln!(
                    stdout,
                    "  h2.{} worst-case userspace buffering: {} ({} conns × {})",
                    buf.section,
                    ByteSize::from_bytes(buf.worst_case_bytes),
                    buf.expected_connections,
                    ByteSize::from_bytes(buf.connection_window_bytes),
                )?;
            }
        }
        for warning in &plan.coherence.warnings {
            writeln!(stderr, "warning: {warning}")?;
        }
        if plan.coherence.is_ok() {
            writeln!(stdout, "OK: all coherence checks passed.")?;
        }
    }

    if !plan.coherence.is_ok() {
        return Err(CliError::Sysctl(SysctlError::CoherenceFailed {
            errors: plan.coherence.errors,
            warnings: plan.coherence.warnings,
        }));
    }

    Ok(())
}

fn run_sysctl<W1: Write, W2: Write>(
    args: SysctlArgs,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), CliError> {
    let (profile, _source) = load_profile(args.profile.as_deref())?;
    let resolved = resolve_for_target(&profile, args.target_kernel.as_ref())?;
    let searched = load_searched(args.searched_json.as_deref())?;

    let mut host_caps = if args.check_host {
        HostKernelCaps::detect()
    } else {
        HostKernelCaps {
            page_size_bytes: HostKernelCaps::detect_page_size(),
            ..HostKernelCaps::default()
        }
    };
    // During emission, live host rmem_max/wmem_max shortfalls are advisory warnings
    // because the emitted 99-<svc>.conf is what updates them.
    host_caps.enforce_live_buffer_limits = false;

    let mut opts = SysctlEmitOptions::for_service(args.service);
    opts.k8s_version = args.k8s_version;
    opts.target_kernel = args.target_kernel;
    opts.expected_connections = args.expected_conns;
    opts.target_page_size_bytes = args.page_size.map(ByteSize::as_bytes);
    opts.h2_memory_budget_bytes = args.h2_memory_budget.map(ByteSize::as_bytes);
    opts.host_caps = host_caps;
    opts.searched = searched;
    opts.git_rev = args
        .git_rev
        .or_else(|| profile.meta.as_ref().and_then(|m| m.git_rev.clone()));
    opts.workflow_run = args
        .workflow_run
        .or_else(|| profile.meta.as_ref().and_then(|m| m.workflow_run.clone()));
    if let Some(meta) = &profile.meta {
        opts.classes.clone_from(&meta.classes);
    }

    let bundle = emit_bundle(&resolved, &opts)?;
    for warning in &bundle.plan.coherence.warnings {
        writeln!(stderr, "warning: {warning}")?;
    }

    if let Some(out_dir) = args.out_dir {
        let written = write_bundle(&bundle, &out_dir)?;
        for path in written {
            writeln!(stdout, "wrote {}", path.display())?;
        }
    } else {
        write!(stdout, "{}", bundle.sysctl_conf)?;
    }

    Ok(())
}

fn parse_sysctl_overrides(raw: &[String]) -> Result<BTreeMap<String, String>, ProviderError> {
    let mut map = BTreeMap::new();
    for item in raw {
        let Some((k, v)) = item.split_once('=') else {
            return Err(ProviderError::InvalidInput {
                field: "sysctl".to_owned(),
                reason: format!("expected `key=value`, got `{item}`"),
            });
        };
        map.insert(k.trim().to_owned(), v.trim().to_owned());
    }
    Ok(map)
}

fn resolve_scenario<'a>(
    scenarios: &'a [ScenarioConfig],
    requested: Option<&str>,
) -> Result<&'a ScenarioConfig, ProviderError> {
    match requested {
        Some(name) => {
            scenarios
                .iter()
                .find(|s| s.name == name)
                .ok_or_else(|| ProviderError::InvalidInput {
                    field: "scenario".to_owned(),
                    reason: format!("scenario `{name}` not found"),
                })
        }
        None => scenarios
            .first()
            .ok_or_else(|| ProviderError::InvalidInput {
                field: "scenario".to_owned(),
                reason: "no scenarios configured".to_owned(),
            }),
    }
}

fn run_env<W: Write>(args: EnvArgs, stdout: &mut W) -> Result<(), CliError> {
    match args.action {
        EnvAction::Setup(setup) => {
            let (scenario, cpu_alloc) = if let Some(ref cfg_path) = setup.config {
                let harness = HarnessConfig::from_file(cfg_path)?;
                let scen = resolve_scenario(&harness.scenarios, Some(&setup.scenario))?.clone();
                (scen, harness.target.server_cpus)
            } else {
                let defaults = default_scenarios();
                let scen = resolve_scenario(&defaults, Some(&setup.scenario))?.clone();
                (scen, CpuAllocation::Half)
            };

            let allowed = detect_host_allowed_cpus();
            let (server_cpus, client_cpus) = cpu_alloc.partition_for_allowed_cpus(&allowed)?;
            let mut topology = TopologySpec::new(
                "env-setup",
                server_cpus.clone(),
                client_cpus.clone(),
                scenario,
            );
            topology.prefix = setup.prefix.clone();
            topology.mtu = setup.mtu;
            topology.validate()?;

            let provider = LocalNetns::new(LocalNetnsConfig {
                prefix: setup.prefix.clone(),
                mtu: setup.mtu,
                use_sudo: setup.sudo,
                default_qdisc: setup.qdisc.clone(),
                lock_dir: select_lock_dir(setup.sudo),
                ..LocalNetnsConfig::default()
            })?;

            if setup.dry_run {
                let cmds = provider.plan_setup_commands(&topology, &setup.qdisc)?;
                if setup.json {
                    let payload = serde_json::json!({
                        "dry_run": true,
                        "prefix": topology.prefix,
                        "mtu": topology.mtu,
                        "qdisc": setup.qdisc,
                        "scenario": topology.scenario.name,
                        "server_cpus": server_cpus,
                        "client_cpus": client_cpus,
                        "commands": cmds,
                    });
                    writeln!(stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
                } else {
                    writeln!(
                        stdout,
                        "Dry-run 3-netns setup (prefix={}, mtu={}, qdisc={}, scenario={}, server_cpus={:?}, client_cpus={:?}):",
                        topology.prefix,
                        topology.mtu,
                        setup.qdisc,
                        topology.scenario.name,
                        server_cpus,
                        client_cpus
                    )?;
                    for cmd in &cmds {
                        writeln!(stdout, "  {} {}", cmd.program, cmd.args.join(" "))?;
                    }
                }
                return Ok(());
            }

            let nodes = provider.provision(&topology)?;
            let _setup_lease = provider.adopt_prefix_lease(&topology.prefix, &topology.run_id)?;
            if setup.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&nodes)?)?;
            } else {
                writeln!(
                    stdout,
                    "Provisioned 3-netns topology (prefix={}, server={}, client={}, mtu={}, qdisc={})",
                    topology.prefix,
                    nodes.server.address,
                    nodes.clients[0].address,
                    topology.mtu,
                    setup.qdisc
                )?;
            }
            Ok(())
        }
        EnvAction::Teardown(td) => {
            let provider = LocalNetns::new(LocalNetnsConfig {
                prefix: td.prefix.clone(),
                use_sudo: td.sudo,
                lock_dir: select_lock_dir(td.sudo),
                ..LocalNetnsConfig::default()
            })?;
            let names = provider.names()?;
            if td.dry_run {
                writeln!(
                    stdout,
                    "Dry-run teardown: {}, {}, {}",
                    names.client_ns, names.path_ns, names.server_ns
                )?;
                return Ok(());
            }
            provider.teardown_prefix(&td.prefix)?;
            writeln!(
                stdout,
                "Torn down 3-netns topology ({}, {}, {})",
                names.client_ns, names.path_ns, names.server_ns
            )?;
            Ok(())
        }
    }
}

fn run_trial_cmd<W1: Write, W2: Write>(
    args: RunArgs,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), CliError> {
    let harness = HarnessConfig::from_file(&args.config)?;
    validate_supported_ready_probe(&harness.target.ready)?;
    let scenario = resolve_scenario(&harness.scenarios, args.scenario.as_deref())?.clone();
    let raw_sysctls = parse_sysctl_overrides(&args.sysctls)?;
    let (qdisc_from_sysctl, filtered_sysctls) = split_qdisc_and_sysctls(&raw_sysctls)?;
    let effective_qdisc = qdisc_from_sysctl
        .as_deref()
        .unwrap_or(args.qdisc.as_str())
        .to_owned();
    validate_qdisc_name(&effective_qdisc)?;

    if !args.rate.is_finite() || args.rate <= 0.0 {
        return Err(CliError::Provider(ProviderError::InvalidInput {
            field: "rate".to_owned(),
            reason: "offered rate must be finite and > 0".to_owned(),
        }));
    }
    if args.duration.is_zero() {
        return Err(CliError::Provider(ProviderError::InvalidInput {
            field: "duration".to_owned(),
            reason: "measurement duration must be > 0".to_owned(),
        }));
    }

    let contamination = ContaminationThresholds {
        max_steal_ratio: args.max_steal_pct / 100.0,
        max_loadgen_cpu_utilization: args.max_loadgen_cpu_pct / 100.0,
    };
    contamination.validate()?;

    let allowed = detect_host_allowed_cpus();
    let (server_cpus, client_cpus) = harness
        .target
        .server_cpus
        .partition_for_allowed_cpus(&allowed)?;

    let mut topology = TopologySpec::new(
        args.run_id.clone(),
        server_cpus.clone(),
        client_cpus.clone(),
        scenario.clone(),
    );
    topology.prefix = args.prefix.clone();
    topology.mtu = args.mtu;
    topology.validate()?;

    let privilege_policy = match (args.run_as.as_deref(), args.allow_root_workload) {
        (Some(_), true) => {
            return Err(CliError::Provider(ProviderError::InvalidInput {
                field: "run_as".to_owned(),
                reason: "`--run-as` and `--allow-root-workload` cannot be used together".to_owned(),
            }));
        }
        (Some(spec), false) => {
            let Some((uid_s, gid_s)) = spec.split_once(':') else {
                return Err(CliError::Provider(ProviderError::InvalidInput {
                    field: "run_as".to_owned(),
                    reason: format!("expected numeric `UID:GID`, got `{spec}`"),
                }));
            };
            let uid = uid_s.trim().parse::<u32>().map_err(|_| {
                CliError::Provider(ProviderError::InvalidInput {
                    field: "run_as".to_owned(),
                    reason: format!("invalid numeric UID in `{spec}`"),
                })
            })?;
            let gid = gid_s.trim().parse::<u32>().map_err(|_| {
                CliError::Provider(ProviderError::InvalidInput {
                    field: "run_as".to_owned(),
                    reason: format!("invalid numeric GID in `{spec}`"),
                })
            })?;
            WorkloadPrivilegePolicy::DropTo { uid, gid }
        }
        (None, true) => WorkloadPrivilegePolicy::AllowRoot,
        (None, false) => WorkloadPrivilegePolicy::DropToInvoker,
    };

    let provider = LocalNetns::new(LocalNetnsConfig {
        prefix: args.prefix.clone(),
        mtu: args.mtu,
        use_sudo: args.sudo,
        default_qdisc: effective_qdisc.clone(),
        privilege_policy,
        lock_dir: select_lock_dir(args.sudo),
    })?;

    if args.dry_run {
        let setup_cmds = provider.plan_setup_commands(&topology, &effective_qdisc)?;
        let weights = harness.normalized_workload_weights();
        let shares: Vec<f64> = weights.iter().map(|(_, share)| *share).collect();
        let byte_allocs = args
            .max_bytes
            .map(|b| allocate_byte_budget(b.as_bytes(), &shares));
        let resolved_loadgen = resolve_loadgen_bin(args.loadgen_bin.as_deref());
        let mut loadgen_plans = Vec::with_capacity(harness.workloads.len());
        for (idx, (w, &share)) in harness.workloads.iter().zip(shares.iter()).enumerate() {
            let lg_args = build_loadgen_args(
                w,
                (args.rate * share).max(0.001),
                args.duration.as_duration(),
                args.warmup.as_duration(),
                DEFAULT_SERVER_IP,
                args.ca_cert.as_deref(),
                byte_allocs.as_ref().map(|allocs| allocs[idx]),
            )?;
            loadgen_plans.push(serde_json::json!({
                "workload": w.name,
                "program": resolved_loadgen.display().to_string(),
                "args": lg_args,
            }));
        }
        let plan = serde_json::json!({
            "dry_run": true,
            "run_id": args.run_id,
            "scenario": scenario.name,
            "effective_netem_limit": scenario.netem.effective_limit(u64::from(args.mtu)),
            "regime": Regime::from(args.regime),
            "offered_rps": args.rate,
            "qdisc": effective_qdisc,
            "sysctls": filtered_sysctls,
            "server_cpus": server_cpus,
            "client_cpus": client_cpus,
            "setup_commands": setup_cmds.len(),
            "loadgen_invocations": loadgen_plans,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&plan)?)?;
        return Ok(());
    }

    // Reject unachievable or unsafe privilege transitions (e.g. non-root
    // `--run-as` without `--sudo`, or same-UID `--run-as` under `--sudo`)
    // before acquiring leases or touching namespaces.
    let current_uid_gid = detect_current_uid_gid();
    let resolved_drop_to = resolve_workload_uid_gid_for_mode(
        privilege_policy,
        current_uid_gid,
        detect_sudo_uid_gid(),
        args.sudo,
    )?;
    let _ = BarrierPrivilegePlan::resolve(current_uid_gid, resolved_drop_to, args.sudo)?;

    // Hold an exclusive prefix lease across the ENTIRE trial operation
    // (whether provisioning fresh namespaces or reusing an existing `env setup`
    // topology), including any requested `--teardown`.
    let (nodes, _prefix_lease) = if args.provision {
        let nodes = provider.provision(&topology)?;
        let lease = provider.adopt_prefix_lease(&topology.prefix, &topology.run_id)?;
        (nodes, lease)
    } else {
        provider.attach_existing_topology(&topology)?
    };

    // Pin `--out` with `O_NOFOLLOW` BEFORE launching any config-controlled
    // target or loadgen workload so a dropped-privilege workload cannot swap
    // `out_path` with a symlink mid-trial to redirect post-trial root writes.
    let mut pinned_out = match args.out.as_ref() {
        Some(out_path) => match open_trial_jsonl_append_nofollow(out_path) {
            Ok(file) => Some((out_path.clone(), file)),
            Err(err) => {
                if args.teardown
                    && let Err(td_err) = provider.teardown(&args.run_id)
                {
                    writeln!(stderr, "warning: teardown failed: {td_err}")?;
                }
                drop(_prefix_lease);
                return Err(err.into());
            }
        },
        None => None,
    };

    let spec = TrialExecutionSpec {
        run_id: args.run_id.clone(),
        shard_id: args.shard_id,
        candidate_id: if args.baseline {
            "baseline".to_owned()
        } else {
            args.candidate_id
        },
        is_baseline: args.baseline,
        profile_path: args.profile,
        scenario_name: scenario.name,
        regime: args.regime.into(),
        offered_rps: args.rate,
        duration: args.duration.as_duration(),
        warmup: args.warmup.as_duration(),
        pair_index: None,
        ab_order: None,
        qdisc: effective_qdisc,
        sysctls: raw_sysctls,
        knobs: BTreeMap::new(),
        loadgen_bin: args.loadgen_bin,
        quinn_ca_cert: args.ca_cert,
        max_bytes: args.max_bytes.map(ByteSize::as_bytes),
        probe_ready_helper: None,
        contamination,
        max_retries: args.max_retries,
    };

    let trial_res = run_local_netns_trial(&provider, &harness, &nodes, &spec);
    if args.teardown
        && let Err(td_err) = provider.teardown(&args.run_id)
    {
        writeln!(stderr, "warning: teardown failed: {td_err}")?;
    }
    drop(_prefix_lease);
    let outcome = trial_res?;

    if let Some((out_path, ref mut out_file)) = pinned_out {
        for attempt in &outcome.attempts {
            append_trial_jsonl_to_writer(out_file, &out_path, attempt)?;
        }
        writeln!(
            stdout,
            "wrote {} trial attempt(s) to {} (final status: {:?})",
            outcome.attempts.len(),
            out_path.display(),
            outcome.record.status
        )?;
    } else {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&outcome)?)?;
    }
    Ok(())
}

fn run_internal_probe_ready(args: InternalProbeReadyArgs) -> Result<(), CliError> {
    let timeout = Duration::from_millis(args.timeout_ms.max(1));
    let probe = if let Some(tcp) = args.tcp {
        ReadyProbe::Tcp(tcp)
    } else if let Some(http) = args.http {
        ReadyProbe::Http(http)
    } else if let Some(unix) = args.unix {
        ReadyProbe::Unix(unix)
    } else {
        return Err(CliError::Provider(ProviderError::InvalidInput {
            field: "internal-probe-ready".to_owned(),
            reason: "one of --tcp, --http, or --unix must be specified".to_owned(),
        }));
    };
    probe_ready_once(&probe, timeout)?;
    Ok(())
}

fn run_internal_probe_snapshot<W: Write>(
    args: InternalProbeSnapshotArgs,
    stdout: &mut W,
) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        let snap = fetch_probe_snapshot_unix(&args.socket)?;
        writeln!(stdout, "{}", serde_json::to_string(&snap)?)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (args, stdout);
        Err(CliError::Provider(ProviderError::Unsupported {
            reason: "Unix domain sockets are unsupported on this platform".to_owned(),
        }))
    }
}

fn run_internal_probe_socket_cleanup<W: Write>(
    args: InternalProbeSocketCleanupArgs,
    stdout: &mut W,
) -> Result<(), CliError> {
    if args.stat_only {
        let (dev, ino) = stat_owned_unix_socket(&args.socket)?;
        writeln!(stdout, "{dev}:{ino}")?;
        return Ok(());
    }
    let expected_inode = match (args.expected_dev, args.expected_ino) {
        (Some(dev), Some(ino)) => Some((dev, ino)),
        (None, None) => None,
        _ => {
            return Err(CliError::Provider(ProviderError::InvalidInput {
                field: "expected_inode".to_owned(),
                reason: "`--expected-dev` and `--expected-ino` must be provided together"
                    .to_owned(),
            }));
        }
    };
    let removed =
        cleanup_stale_unix_socket_for_workload(&args.socket, expected_inode, None, false)?;
    writeln!(stdout, "{}", if removed { "removed" } else { "absent" })?;
    Ok(())
}

fn run_internal_lock<W1: Write, W2: Write>(
    args: InternalLockArgs,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), CliError> {
    let require_run_id = |label: &str| -> Result<&str, CliError> {
        args.run_id.as_deref().ok_or_else(|| {
            CliError::Provider(ProviderError::InvalidInput {
                field: "run_id".to_owned(),
                reason: format!("`__internal-lock {label}` requires `--run-id`"),
            })
        })
    };
    let parse_map = |raw: Option<&str>| -> Result<BTreeMap<String, String>, CliError> {
        match raw {
            Some(s) => serde_json::from_str::<BTreeMap<String, String>>(s).map_err(|e| {
                CliError::Provider(ProviderError::InvalidInput {
                    field: "dirty_json".to_owned(),
                    reason: format!("invalid JSON map for `--dirty-json`: {e}"),
                })
            }),
            None => Ok(BTreeMap::new()),
        }
    };
    let res = match args.action {
        InternalLockAction::Acquire => {
            let run_id = require_run_id("acquire")?;
            lock_file_acquire_direct(&args.lock_dir, &args.name, run_id, args.holder_pid)
                .map(|_| ())
        }
        InternalLockAction::Release => lock_file_release_direct(
            &args.lock_dir,
            &args.name,
            args.run_id.as_deref(),
            args.holder_pid,
        ),
        InternalLockAction::Verify => lock_file_verify_direct(
            &args.lock_dir,
            &args.name,
            args.run_id.as_deref(),
            args.holder_pid,
            args.owned_in_process,
        ),
        InternalLockAction::HostAcquireShared => {
            let run_id = require_run_id("host-acquire-shared")?;
            host_sysctl_lock_acquire_direct(
                &args.lock_dir,
                HostSysctlLockMode::Shared,
                run_id,
                args.holder_pid,
            )
            .map(|_| ())
        }
        InternalLockAction::HostAcquireExclusive => {
            let run_id = require_run_id("host-acquire-exclusive")?;
            host_sysctl_lock_acquire_direct(
                &args.lock_dir,
                HostSysctlLockMode::Exclusive,
                run_id,
                args.holder_pid,
            )
            .map(|_| ())
        }
        InternalLockAction::HostRecordOriginals => {
            let run_id = require_run_id("host-record-originals")?;
            let originals = parse_map(args.dirty_json.as_deref())?;
            host_sysctl_lock_record_originals_direct(
                &args.lock_dir,
                run_id,
                args.holder_pid,
                &originals,
            )
        }
        InternalLockAction::HostRelease => {
            let run_id = require_run_id("host-release")?;
            let dirty = parse_map(args.dirty_json.as_deref())?;
            host_sysctl_lock_release_with_dirty_direct(
                &args.lock_dir,
                run_id,
                args.holder_pid,
                &dirty,
            )
        }
        InternalLockAction::HostBeginRecovery => {
            let run_id = require_run_id("host-begin-recovery")?;
            match host_sysctl_lock_begin_recovery_direct(&args.lock_dir, run_id, args.holder_pid) {
                Ok(dirty) => {
                    writeln!(stdout, "{}", serde_json::to_string(&dirty)?)?;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        InternalLockAction::HostFinishRecovery => {
            let run_id = require_run_id("host-finish-recovery")?;
            let recovered = match args.dirty_json.as_deref() {
                Some(s) => serde_json::from_str::<Vec<String>>(s).map_err(|e| {
                    CliError::Provider(ProviderError::InvalidInput {
                        field: "dirty_json".to_owned(),
                        reason: format!("invalid JSON list for `--dirty-json`: {e}"),
                    })
                })?,
                None => Vec::new(),
            };
            host_sysctl_lock_finish_recovery_direct(
                &args.lock_dir,
                run_id,
                args.holder_pid,
                &recovered,
            )
        }
    };
    if let Err(ProviderError::Conflict { ref reason, .. }) = res {
        let _ = writeln!(stderr, "LOCK_CONFLICT: {reason}");
    }
    res?;
    Ok(())
}
