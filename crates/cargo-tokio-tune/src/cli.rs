//! `cargo-tokio-tune` command-line interface (`explain`, `check`, `sysctl`,
//! `env setup|teardown`, `run`).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::net::IpAddr;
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
use crate::lightsail::{
    AwsCliLightsailClient, DEFAULT_CRON_DELAY_MARGIN, DEFAULT_EGRESS_OVERAGE_USD_PER_GB,
    JanitorOptions, LightsailPlanManifest, LightsailPlanOptions, LightsailRealpathOptions,
    MIN_JANITOR_SWEEP_INTERVAL, StaticBundleCatalogApi, build_lightsail_plan,
    run_lightsail_janitor, run_lightsail_realpath_confirmation,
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
use crate::pipeline::{
    ConfirmOptions, DEFAULT_CONFIRM_REPLICATES, DEFAULT_MIN_SHARDS_PER_CLASS, DEFAULT_TOP_K,
    EmitOptions, EmitReport, ExploreOptions, FitOptions, FitResult, GhaMatrix, GhaRunner,
    GhaRunnerMetadata, LocalNetnsExecutor, PipelineError, PipelineMode, PlanManifest, PlanOptions,
    ReportSummaryOptions, ShardSummaryOptions, SuccessiveHalvingConfig, SurrogateConfig,
    SurrogateKind, build_plan, build_plan_with_surrogate, format_pr_ref, normalize_runner_arch,
    render_missing_shard_summary_md, render_report_summary_md, render_shard_summary_md,
    run_confirm, run_emit, run_explore_with_pruning, run_fit_with_surrogate,
    validate_safe_identifier, validate_shard_output_path, write_regular_file_nofollow,
};
use crate::provider::{
    DEFAULT_NETNS_PREFIX, Provider, ProviderError, SystemCommandRunner, TopologySpec,
};
use crate::realpath::{
    RealpathRunArtifact, apply_calibration_to_harness, calibrate_scenarios_from_probes,
    discover_realpath_files,
};
use crate::stats::{
    Regime, StatsError, append_trial_jsonl_to_writer, open_trial_jsonl_append_nofollow,
    read_trials_jsonl,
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

    /// CI fan-out pipeline error (`plan`/`explore`/`fit`/`confirm`/`emit`).
    #[error(transparent)]
    Pipeline(#[from] PipelineError),

    /// `emit --mode verify` failed due to a class regression, insufficient
    /// coverage, or §7.2 coherence check failure.
    #[error("verify gate failed: {reason}")]
    VerifyFailed {
        /// Summary of failing host classes and reasons.
        reason: String,
    },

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
    /// Generate a deterministic Sobol experimental design and shard matrix
    /// (`tune` mode) or a confirm-only verification manifest (`verify` mode)
    /// (`docs/design.md` §9.3, §9.4).
    Plan(PlanArgs),
    /// Execute an exploration shard (`tune` mode only), writing
    /// `trials-<shard>-<arch>.jsonl` (`docs/design.md` §9.3, §9.4).
    Explore(ExploreArgs),
    /// Ingest `trials-*.jsonl`, cross-check against `plan.json`, bucket by
    /// host class `{vendor, model, vCPU, arch}`, and emit top-K candidates
    /// (`tune` mode only, `docs/design.md` §9.2–§9.4).
    Fit(FitArgs),
    /// Execute paired A/B/A/B confirmation trials (`confirm-<shard>-<arch>.jsonl`)
    /// across all regimes × scenarios (`docs/design.md` §9.3, §9.4, §9.6).
    Confirm(ConfirmArgs),
    /// Evaluate §6.2 guards and §7.2 coherence checks on `confirm-*.jsonl`,
    /// emitting `tuning/<svc>/` (`tune` mode) or gating CI on regressions
    /// without emitting a replacement profile (`verify` mode, §9.4, §9.6).
    Emit(EmitArgs),
    /// Render §9.6 GitHub-Flavored Markdown summaries for `GITHUB_STEP_SUMMARY`
    /// from a per-shard JSONL file (`--shard`) or a full `emit-report.json`
    /// (`--report`).
    Summary(SummaryArgs),
    /// Estimate matrix-wide AWS Lightsail spend using live `GetBundles` pricing,
    /// enforce `budget_usd`, compute per-job cost & egress allocations, and render
    /// the approval summary (`docs/design.md` §10.5, §10.7).
    #[command(name = "lightsail-plan")]
    LightsailPlan(LightsailPlanArgs),
    /// Execute real-path confirmation for one AWS Lightsail topology matrix
    /// entry under its approved budget and egress caps, writing
    /// `realpath-<topology>.json` (`docs/design.md` §10.6–§10.7).
    #[command(name = "lightsail-realpath")]
    LightsailRealpath(LightsailRealpathArgs),
    /// Sweep orphaned AWS Lightsail instances using Lightsail `createdAt + ttl < now`
    /// (`tokio-tune=true` only in shared-account default; age-only strictly after
    /// verifying `dedicated_account_id` via `sts:GetCallerIdentity`, §10.5).
    #[command(name = "lightsail-janitor")]
    LightsailJanitor(LightsailJanitorArgs),
    /// Compare measured real-path probe statistics against `[[scenario]]` netem
    /// settings and propose calibrated scenario updates (`docs/design.md` §10.7, §10.8).
    Calibrate(CalibrateArgs),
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

/// CLI pipeline mode (`tune` or `verify`, §9.4 / §9.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliPipelineMode {
    /// Full search (`plan` -> `explore` -> `fit` -> `confirm` -> `emit` bundle).
    Tune,
    /// Confirm-only regression gate evaluating committed `profile.toml` vs defaults.
    Verify,
}

impl From<CliPipelineMode> for PipelineMode {
    fn from(m: CliPipelineMode) -> Self {
        match m {
            CliPipelineMode::Tune => Self::Tune,
            CliPipelineMode::Verify => Self::Verify,
        }
    }
}

/// Arguments for `cargo tokio-tune plan`.
#[derive(Debug, Args)]
pub struct PlanArgs {
    /// Path to `tokio-tune.toml` harness configuration.
    #[arg(short, long)]
    pub config: PathBuf,

    /// Pipeline operating mode (`tune` or `verify`, default `verify`).
    #[arg(long, value_enum, default_value_t = CliPipelineMode::Verify)]
    pub mode: CliPipelineMode,

    /// Optional service identity (Kubernetes DNS-1123 label, e.g. `"api-server"`)
    /// pinned into `plan.json` so `confirm` and `emit` evaluate the same
    /// companion sysctl bundle (auto-discovered in `verify` mode when `sysctl/`
    /// contains a single unique service).
    #[arg(short, long)]
    pub service: Option<String>,

    /// Unique run identifier stamped into `plan.json` (defaults to `GITHUB_RUN_ID` or `"local-run"`).
    #[arg(long)]
    pub run_id: Option<String>,

    /// Number of fan-out shards (`explore` shards in `tune`, `confirm` shards in `verify`).
    #[arg(long, default_value_t = 6)]
    pub shards: usize,

    /// Optional explicit confirm shard count in `tune` mode (defaults to `--shards`).
    #[arg(long)]
    pub confirm_shards: Option<usize>,

    /// Number of Sobol quasi-random design points in `tune` mode.
    #[arg(long)]
    pub points: Option<usize>,

    /// Deterministic Sobol seed (default `0`).
    #[arg(long, default_value_t = 0)]
    pub seed: u64,

    /// Ephemeral GitHub-hosted runner labels (repeatable or comma-separated;
    /// defaults to `ubuntu-24.04`, `ubuntu-24.04-arm`).
    #[arg(long = "runner", value_delimiter = ',')]
    pub runners: Vec<String>,

    /// Explicit canonical architecture token (e.g. `X64` or `ARM64` from
    /// GitHub Actions `runner.arch`) for a single custom `--runner` label while
    /// preserving the custom label as metadata.
    #[arg(long)]
    pub runner_arch: Option<String>,

    /// Base (`tune`) or committed (`verify`, required) `profile.toml`.
    #[arg(short, long)]
    pub profile: Option<PathBuf>,

    /// Expected concurrent connections used consistently across `explore`,
    /// `confirm`, and `emit` for `net.ipv4.udp_mem` derivation and HTTP/2 memory
    /// checks.
    #[arg(long, default_value_t = DEFAULT_EXPECTED_CONNECTIONS)]
    pub expected_conns: u64,

    /// Minimum distinct shards/runs per host class before reporting a coverage gap.
    #[arg(long, default_value_t = DEFAULT_MIN_SHARDS_PER_CLASS)]
    pub min_shards_per_class: usize,

    /// Number of top-K candidates promoted per host class in `fit`.
    #[arg(long, default_value_t = DEFAULT_TOP_K)]
    pub top_k: usize,

    /// Planned maximum paired A/B/B/A replicates per `(candidate, scenario, regime)`
    /// executed by each confirm shard (default `4`).
    #[arg(long, default_value_t = DEFAULT_CONFIRM_REPLICATES)]
    pub confirm_replicates: usize,

    /// Optional prior `fit.json` (`tune` mode only) whose validated surrogate
    /// proposals seed the next explore round before supplementing with Sobol points.
    #[arg(long)]
    pub from_fit: Option<PathBuf>,

    /// Path to write `plan.json` manifest (default `"plan.json"`).
    #[arg(short, long, default_value = "plan.json")]
    pub out: PathBuf,

    /// Emit `matrix=<compact JSON>` to stdout suitable for `>> "$GITHUB_OUTPUT"` (§9.4).
    #[arg(long)]
    pub gha_output: bool,
}

/// Shared timing, rate calibration, local 3-netns execution, and dry-run flags
/// used by both `cargo tokio-tune explore` and `cargo tokio-tune confirm`.
#[derive(Debug, Args)]
pub struct NetnsStageArgs {
    /// Measurement duration per trial.
    #[arg(long, default_value = "10s")]
    pub duration: DurationSpec,

    /// Warmup duration per trial.
    #[arg(long, default_value = "2s")]
    pub warmup: DurationSpec,

    /// Initial probe rate for baseline knee calibration (req/s).
    #[arg(long, default_value_t = 1000.0)]
    pub initial_rate: f64,

    /// Maximum probe rate for baseline knee calibration (req/s).
    #[arg(long, default_value_t = 50_000.0)]
    pub max_rate: f64,

    /// Short ASCII prefix for namespace and veth names (default `"tt"`).
    #[arg(long, default_value = DEFAULT_NETNS_PREFIX)]
    pub prefix: String,

    /// Link MTU in bytes (default `1500`).
    #[arg(long, default_value_t = 1500)]
    pub mtu: u16,

    /// Prefix privileged `ip`/`tc`/`sysctl` commands with `sudo -n`.
    #[arg(long)]
    pub sudo: bool,

    /// Drop privileges inside `ip netns exec` to explicit non-root `UID:GID`.
    #[arg(long, value_name = "UID:GID")]
    pub run_as: Option<String>,

    /// Explicitly permit running trial workloads as UID 0 in isolated root-only containers.
    #[arg(long)]
    pub allow_root_workload: bool,

    /// Optional explicit path to `tokio-tune-loadgen` executable.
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

    /// Maximum re-queues for contaminated trials (default `2`).
    #[arg(long, default_value_t = 2)]
    pub max_retries: usize,

    /// Provision the 3-netns topology before executing trials.
    #[arg(long)]
    pub provision: bool,

    /// Tear down the 3-netns topology after finishing (even on error).
    #[arg(long)]
    pub teardown: bool,

    /// Validate plan + shard assignment and print execution summary without running trials.
    #[arg(long)]
    pub dry_run: bool,
}

/// Arguments for `cargo tokio-tune explore` (`tune` mode only).
#[derive(Debug, Args)]
pub struct ExploreArgs {
    /// Path to `tokio-tune.toml` harness configuration.
    #[arg(short, long)]
    pub config: PathBuf,

    /// Path to `plan.json` manifest produced by `plan`.
    #[arg(long, default_value = "plan.json")]
    pub plan: PathBuf,

    /// 0-indexed explore shard to execute.
    #[arg(long)]
    pub shard: usize,

    /// Optional explicit runner architecture token (defaults to `RUNNER_ARCH` or host arch).
    #[arg(long)]
    pub runner_arch: Option<String>,

    /// Optional explicit base `profile.toml`.
    #[arg(short, long)]
    pub profile: Option<PathBuf>,

    /// Output JSONL path (defaults to `trials-<shard>-<arch>.jsonl`).
    #[arg(short, long)]
    pub out: Option<PathBuf>,

    /// Prune candidates early within each scenario when `Idle` fails the idle
    /// CPU guard or `Idle`/`Moderate` violates the low-load equivalence margin.
    #[arg(long)]
    pub early_prune: bool,

    /// Number of successive-halving fidelity rungs (`1` = single full-duration
    /// pass; `>= 2` = multi-rung halving promoting top `1/eta` by provisional Peak p99).
    #[arg(long, default_value_t = 1)]
    pub halving_rungs: usize,

    /// Successive-halving reduction factor `eta` (`>= 2` when `--halving-rungs >= 2`).
    #[arg(long, default_value_t = 2)]
    pub halving_eta: usize,

    /// Shared trial timing, netns execution, and dry-run arguments.
    #[command(flatten)]
    pub netns: NetnsStageArgs,
}

/// Arguments for `cargo tokio-tune fit` (`tune` mode only).
#[derive(Debug, Args)]
pub struct FitArgs {
    /// Path to `tokio-tune.toml` harness configuration.
    #[arg(short, long)]
    pub config: PathBuf,

    /// Path to `plan.json` manifest produced by `plan`.
    #[arg(long, default_value = "plan.json")]
    pub plan: PathBuf,

    /// Directory containing downloaded `trials-*.jsonl` artifacts.
    #[arg(long)]
    pub trials_dir: Option<PathBuf>,

    /// Explicit `trials-*.jsonl` files to ingest (repeatable).
    #[arg(long = "trials")]
    pub trials_files: Vec<PathBuf>,

    /// Override top-K candidates retained per host class.
    #[arg(long)]
    pub top_k: Option<usize>,

    /// Hard-fail if any planned explore shard is missing.
    #[arg(long)]
    pub strict_shards: bool,

    /// Mixed-space surrogate model family (`hybrid`, `tpe`, or `gp`).
    #[arg(long, default_value = "hybrid")]
    pub surrogate: SurrogateKind,

    /// Number of surrogate-guided candidate refinements to propose per class / globally.
    #[arg(long, default_value_t = 4)]
    pub surrogate_proposals: usize,

    /// Path to write `fit.json` (default `"fit.json"`).
    #[arg(short, long, default_value = "fit.json")]
    pub out: PathBuf,

    /// Emit full `fit.json` to stdout.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `cargo tokio-tune confirm`.
#[derive(Debug, Args)]
pub struct ConfirmArgs {
    /// Path to `tokio-tune.toml` harness configuration.
    #[arg(short, long)]
    pub config: PathBuf,

    /// Path to `plan.json` manifest produced by `plan`.
    #[arg(long, default_value = "plan.json")]
    pub plan: PathBuf,

    /// Path to `fit.json` (`tune` mode only; disallowed in `verify` mode).
    #[arg(long)]
    pub fit: Option<PathBuf>,

    /// 0-indexed confirm shard to execute.
    #[arg(long)]
    pub shard: usize,

    /// Optional explicit runner architecture token (defaults to `RUNNER_ARCH` or host arch).
    #[arg(long)]
    pub runner_arch: Option<String>,

    /// Paired A/B/B/A replicates per candidate in this shard (defaults to
    /// `plan.confirm_replicates`, must be `1..=plan.confirm_replicates`).
    #[arg(long)]
    pub replicates: Option<usize>,

    /// Base (`tune`) or committed (`verify`) `profile.toml`.
    #[arg(short, long)]
    pub profile: Option<PathBuf>,

    /// Also run paired candidate-vs-baseline knee calibration (`Regime::Knee`).
    #[arg(long)]
    pub measure_knee: bool,

    /// Output JSONL path (defaults to `confirm-<shard>-<arch>.jsonl`).
    #[arg(short, long)]
    pub out: Option<PathBuf>,

    /// Shared trial timing, netns execution, and dry-run arguments.
    #[command(flatten)]
    pub netns: NetnsStageArgs,
}

/// Arguments for `cargo tokio-tune emit`.
#[derive(Debug, Args)]
pub struct EmitArgs {
    /// Path to `tokio-tune.toml` harness configuration.
    #[arg(short, long)]
    pub config: PathBuf,

    /// Path to `plan.json` manifest produced by `plan`.
    #[arg(long, default_value = "plan.json")]
    pub plan: PathBuf,

    /// Pipeline operating mode (`tune` or `verify`, must match `plan.json`).
    #[arg(long, value_enum)]
    pub mode: CliPipelineMode,

    /// Service name used for `tuning/<svc>/`, `99-<svc>.conf`, and Kubernetes
    /// metadata (defaults to `plan.json` pinned `service` if set, otherwise
    /// `"service"`).
    #[arg(short, long)]
    pub service: Option<String>,

    /// Directory containing downloaded `confirm-*.jsonl` artifacts.
    #[arg(long)]
    pub confirm_dir: Option<PathBuf>,

    /// Explicit `confirm-*.jsonl` files to ingest (repeatable).
    #[arg(long = "confirm")]
    pub confirm_files: Vec<PathBuf>,

    /// Path to `fit.json` (required in `tune` mode; disallowed in `verify` mode).
    #[arg(long)]
    pub fit: Option<PathBuf>,

    /// Base (`tune`) or committed (`verify`) `profile.toml`.
    #[arg(short, long)]
    pub profile: Option<PathBuf>,

    /// Output directory (defaults to `tuning/<svc>/` in `tune` mode; optional
    /// report-only directory in `verify` mode).
    #[arg(short, long)]
    pub out_dir: Option<PathBuf>,

    /// Target Kubernetes version (`<major>.<minor>`) for safe sysctl allowlist.
    #[arg(long, default_value_t = K8sVersion::DEFAULT)]
    pub k8s_version: K8sVersion,

    /// Optional explicit target Linux kernel version for off-host sysctl planning.
    #[arg(long, value_parser = parse_target_kernel)]
    pub target_kernel: Option<Version>,

    /// Optional explicit expected concurrent connections (inherits `plan.json`
    /// `expected_connections` when omitted; must match `plan.json` if specified).
    #[arg(long)]
    pub expected_conns: Option<u64>,

    /// Probe live host `/proc/sys` kernel capabilities (available congestion
    /// control algorithms, kernel version, page size) during §7.2 coherence checks.
    #[arg(long)]
    pub check_host: bool,

    /// Optional git revision recorded in `[meta]` and report headers.
    #[arg(long)]
    pub git_rev: Option<String>,

    /// Optional CI workflow run URL recorded in `[meta]` and report headers.
    #[arg(long)]
    pub workflow_run: Option<String>,

    /// Hard-fail if any planned confirm shard is missing.
    #[arg(long)]
    pub strict_shards: bool,

    /// Optional directory containing `realpath-*.json` artifacts from Lightsail
    /// real-path confirmation (§10.6–§10.8).
    #[arg(long)]
    pub realpath_dir: Option<PathBuf>,

    /// Explicit `realpath-*.json` files to ingest (repeatable).
    #[arg(long = "realpath")]
    pub realpath_files: Vec<PathBuf>,

    /// Optional `calibration.json` produced by `cargo tokio-tune calibrate`.
    #[arg(long)]
    pub calibration: Option<PathBuf>,

    /// Emit machine-readable JSON (`EmitReport`) instead of Markdown to stdout.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `cargo tokio-tune summary` (`docs/design.md` §9.6).
#[derive(Debug, Args)]
pub struct SummaryArgs {
    /// Per-shard `trials-<shard>-<arch>.jsonl` or `confirm-<shard>-<arch>.jsonl`
    /// file produced by `explore` or `confirm` (mutually exclusive with `--report`).
    #[arg(long)]
    pub shard: Option<PathBuf>,

    /// Emit a diagnostic missing-artifact Markdown summary instead of failing
    /// when `--shard` or `--report` does not exist (for `if: always()` CI steps).
    #[arg(long)]
    pub allow_missing: bool,

    /// Path to `emit-report.json` emitted by `cargo tokio-tune emit` (mutually
    /// exclusive with `--shard`).
    #[arg(long)]
    pub report: Option<PathBuf>,

    /// Optional `fit.json` artifact for empirical top knob effect bars and
    /// explore-stage rejected candidates (`--report` mode only).
    #[arg(long)]
    pub fit: Option<PathBuf>,

    /// Optional pull request reference (`"482"`, `"#482"`, or
    /// `https://<host>/<owner>/<repo>/pull/482`) rendered in the summary footer
    /// (`--report` mode only).
    #[arg(long)]
    pub pr: Option<String>,

    /// Artifact names displayed in the summary footer (repeatable; `--report`
    /// mode only).
    #[arg(long = "artifact")]
    pub artifacts: Vec<String>,

    /// Optional output path to write Markdown safely (defaults to stdout for
    /// `>> "$GITHUB_STEP_SUMMARY"`).
    #[arg(short, long)]
    pub out: Option<PathBuf>,
}

/// Arguments for `cargo tokio-tune lightsail-plan` (`docs/design.md` §10.5, §10.7).
#[derive(Debug, Args)]
pub struct LightsailPlanArgs {
    /// Path to `tokio-tune.toml` harness configuration containing `[lightsail]`.
    #[arg(short, long)]
    pub config: PathBuf,

    /// Unique tuning run identifier.
    #[arg(long)]
    pub run_id: String,

    /// Estimated active confirmation run duration per topology in seconds (default `5400`).
    #[arg(long, default_value_t = 5400)]
    pub duration_secs: u64,

    /// Janitor sweep interval budgeted into orphan exposure in seconds (must be `>= 3600`).
    #[arg(long, default_value_t = MIN_JANITOR_SWEEP_INTERVAL.as_secs())]
    pub janitor_interval_secs: u64,

    /// Extra cron delay / missed-sweep margin budgeted into orphan exposure in seconds.
    #[arg(long, default_value_t = DEFAULT_CRON_DELAY_MARGIN.as_secs())]
    pub cron_delay_margin_secs: u64,

    /// Egress overage rate beyond prorated bundle transfer allowance (USD/GB).
    #[arg(long, default_value_t = DEFAULT_EGRESS_OVERAGE_USD_PER_GB)]
    pub egress_overage_usd_per_gb: f64,

    /// Optional static JSON `get-bundles` fixture path for offline/test planning
    /// (live `aws lightsail get-bundles` is queried when omitted).
    #[arg(long)]
    pub bundles_json: Option<PathBuf>,

    /// Path to write `lightsail-plan.json` (default `"lightsail-plan.json"`).
    #[arg(short, long, default_value = "lightsail-plan.json")]
    pub out: PathBuf,

    /// Optional path to write the approval summary Markdown (e.g. `$GITHUB_STEP_SUMMARY`).
    #[arg(long)]
    pub summary_out: Option<PathBuf>,

    /// Print GitHub Actions `GITHUB_OUTPUT` key=value pairs (`within_budget`,
    /// `total_estimated_usd`, `matrix`) to stdout.
    #[arg(long)]
    pub gha_output: bool,

    /// Exit 0 with `within_budget=false` instead of returning an error when
    /// estimated spend exceeds `lightsail.budget_usd` (so CI can skip Lightsail
    /// while still completing the free-tier emit job, §10.7).
    #[arg(long)]
    pub skip_over_budget: bool,
}

/// Arguments for `cargo tokio-tune lightsail-realpath` (`docs/design.md` §10.6–§10.7).
#[derive(Debug, Args)]
pub struct LightsailRealpathArgs {
    /// Path to `tokio-tune.toml` harness configuration containing `[lightsail]`.
    #[arg(short, long)]
    pub config: PathBuf,

    /// Path to `lightsail-plan.json` produced by `lightsail-plan`.
    #[arg(long, default_value = "lightsail-plan.json")]
    pub plan: PathBuf,

    /// Topology name matching `[[lightsail.topology]].name` and the plan matrix entry.
    #[arg(long)]
    pub topology: String,

    /// Unique tuning run identifier (must match `lightsail-plan.json`).
    #[arg(long)]
    pub run_id: String,

    /// Per-job live re-estimation cost cap allocated by `lightsail-plan` (USD).
    #[arg(long)]
    pub allocated_budget_usd: f64,

    /// Per-job hard egress cap allocated by `lightsail-plan` (GB).
    #[arg(long)]
    pub max_egress_gb: f64,

    /// Current runner egress IP address for strict `/32` or `/128` SSH firewall scoping.
    #[arg(long)]
    pub runner_ip: IpAddr,

    /// Path to `bin.tar` containing `bin/{ref-server,cargo-tokio-tune,tokio-tune-loadgen}`.
    #[arg(long, default_value = "bin.tar")]
    pub bin_tar: PathBuf,

    /// Committed candidate `profile.toml` evaluated against baseline defaults (required).
    #[arg(short, long)]
    pub profile: PathBuf,

    /// Candidate identifier stamped on executed real-path blocks.
    #[arg(long, default_value = "committed-profile")]
    pub candidate_id: String,

    /// Active confirmation duration budget matching `lightsail-plan --duration-secs` (seconds).
    #[arg(long, default_value_t = 5400)]
    pub duration_secs: u64,

    /// Seconds reserved at the end of `--duration-secs` strictly for instance teardown.
    #[arg(long, default_value_t = 120)]
    pub cleanup_reserve_secs: u64,

    /// Measurement duration per regime trial inside each A/B half.
    #[arg(long, default_value = "10s")]
    pub trial_duration: DurationSpec,

    /// Warmup duration per regime trial inside each A/B half.
    #[arg(long, default_value = "2s")]
    pub trial_warmup: DurationSpec,

    /// Reference baseline knee rate (req/s) scaled across Idle/Moderate/Peak regimes.
    #[arg(long, default_value_t = 500.0)]
    pub rate: f64,

    /// Number of interleaved A/B / B/A confirmation blocks per client path.
    #[arg(long, default_value_t = 4)]
    pub blocks: usize,

    /// Output path for the per-topology `realpath-<topology>.json` artifact.
    #[arg(short, long)]
    pub out: PathBuf,

    /// Emit full `RealpathRunArtifact` JSON to stdout instead of a concise summary.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `cargo tokio-tune lightsail-janitor` (`docs/design.md` §10.5).
#[derive(Debug, Args)]
pub struct LightsailJanitorArgs {
    /// Optional `tokio-tune.toml` harness configuration (reads `[lightsail].ttl`
    /// and `[lightsail].dedicated_account_id` when present).
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// Instance age threshold measured from Lightsail `createdAt` (defaults to
    /// `[lightsail].ttl` or `4h`; must be `>= 1h`).
    #[arg(long)]
    pub ttl: Option<DurationSpec>,

    /// Opt-in 12-digit AWS account ID enabling age-only deletion AFTER verifying
    /// `sts:GetCallerIdentity` matches this exact account (default: shared mode
    /// deleting only `tokio-tune=true` instances).
    #[arg(long)]
    pub dedicated_account_id: Option<String>,

    /// Specific AWS regions to sweep (repeatable; defaults to all regions from `GetRegions`).
    #[arg(long = "region")]
    pub regions: Vec<String>,

    /// Report eligible deletions without calling `DeleteInstance`.
    #[arg(long)]
    pub dry_run: bool,

    /// Optional JSON report output path.
    #[arg(short, long)]
    pub out: Option<PathBuf>,

    /// Optional Markdown summary output path (e.g. `$GITHUB_STEP_SUMMARY`).
    #[arg(long)]
    pub summary_out: Option<PathBuf>,

    /// Emit machine-readable JSON (`JanitorReport`) to stdout.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `cargo tokio-tune calibrate` (`docs/design.md` §10.7, §10.8).
#[derive(Debug, Args)]
pub struct CalibrateArgs {
    /// Path to `tokio-tune.toml` harness configuration containing `[[scenario]]`.
    #[arg(short, long)]
    pub config: PathBuf,

    /// Directory containing downloaded `realpath-*.json` artifacts.
    #[arg(long)]
    pub realpath_dir: Option<PathBuf>,

    /// Explicit `realpath-*.json` files containing measured path probes (repeatable).
    #[arg(long = "realpath")]
    pub realpath_files: Vec<PathBuf>,

    /// Path to write structured `calibration.json` report (default `"calibration.json"`).
    #[arg(short, long, default_value = "calibration.json")]
    pub out: PathBuf,

    /// Optional output path to write the updated `tokio-tune.toml` with calibrated
    /// `[[scenario]]` entries (only written when drift is detected or always if requested).
    #[arg(long)]
    pub write_config: Option<PathBuf>,

    /// Optional output path to write the human-readable scenario diff.
    #[arg(long)]
    pub diff_out: Option<PathBuf>,

    /// Emit machine-readable JSON (`CalibrationReport`) instead of diff/summary to stdout.
    #[arg(long)]
    pub json: bool,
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
        Command::Plan(args) => run_plan_cmd(args, stdout),
        Command::Explore(args) => run_explore_cmd(args, stdout, stderr),
        Command::Fit(args) => run_fit_cmd(args, stdout, stderr),
        Command::Confirm(args) => run_confirm_cmd(args, stdout, stderr),
        Command::Emit(args) => run_emit_cmd(args, stdout, stderr),
        Command::Summary(args) => run_summary_cmd(args, stdout),
        Command::LightsailPlan(args) => run_lightsail_plan_cmd(args, stdout, stderr),
        Command::LightsailRealpath(args) => run_lightsail_realpath_cmd(args, stdout),
        Command::LightsailJanitor(args) => run_lightsail_janitor_cmd(args, stdout, stderr),
        Command::Calibrate(args) => run_calibrate_cmd(args, stdout),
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

    let privilege_policy =
        parse_privilege_policy(args.run_as.as_deref(), args.allow_root_workload)?;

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

fn parse_privilege_policy(
    run_as: Option<&str>,
    allow_root_workload: bool,
) -> Result<WorkloadPrivilegePolicy, CliError> {
    match (run_as, allow_root_workload) {
        (Some(_), true) => Err(CliError::Provider(ProviderError::InvalidInput {
            field: "run_as".to_owned(),
            reason: "`--run-as` and `--allow-root-workload` cannot be used together".to_owned(),
        })),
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
            Ok(WorkloadPrivilegePolicy::DropTo { uid, gid })
        }
        (None, true) => Ok(WorkloadPrivilegePolicy::AllowRoot),
        (None, false) => Ok(WorkloadPrivilegePolicy::DropToInvoker),
    }
}

fn run_plan_cmd<W: Write>(args: PlanArgs, stdout: &mut W) -> Result<(), CliError> {
    let harness = HarnessConfig::from_file(&args.config)?;
    let gha_meta = GhaRunnerMetadata::from_env();
    let run_id = args
        .run_id
        .or(gha_meta.github_run_id)
        .unwrap_or_else(|| "local-run".to_owned());
    let opts = PlanOptions {
        mode: args.mode.into(),
        service: args.service,
        run_id,
        shards: args.shards,
        confirm_shards: args.confirm_shards,
        runners: args.runners,
        runner_arch: args.runner_arch,
        points: args.points,
        seed: args.seed,
        profile_path: args.profile,
        expected_connections: args.expected_conns,
        min_shards_per_class: args.min_shards_per_class,
        top_k: args.top_k,
        confirm_replicates: args.confirm_replicates,
    };
    let manifest = match args.from_fit.as_deref() {
        Some(fit_path) => {
            let prior_fit = FitResult::from_file(fit_path)?;
            build_plan_with_surrogate(&harness, &opts, &prior_fit)?
        }
        None => build_plan(&harness, &opts)?,
    };
    manifest.write_to_file(&args.out)?;
    if args.gha_output {
        let matrix_json = serde_json::to_string(&manifest.matrix)?;
        let confirm_matrix = GhaMatrix {
            shard: (0..manifest.confirm_shard_count).collect(),
            runner: manifest.runners.clone(),
        };
        let confirm_matrix_json = serde_json::to_string(&confirm_matrix)?;
        writeln!(stdout, "matrix={matrix_json}")?;
        writeln!(stdout, "confirm_matrix={confirm_matrix_json}")?;
        writeln!(stdout, "mode={}", manifest.mode)?;
        writeln!(stdout, "run_id={}", manifest.run_id)?;
    } else {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&manifest)?)?;
    }
    Ok(())
}

fn validate_netns_stage(netns: &NetnsStageArgs) -> Result<ContaminationThresholds, CliError> {
    if netns.duration.is_zero() {
        return Err(CliError::Provider(ProviderError::InvalidInput {
            field: "duration".to_owned(),
            reason: "measurement duration must be > 0".to_owned(),
        }));
    }
    if !netns.initial_rate.is_finite() || netns.initial_rate <= 0.0 {
        return Err(CliError::Provider(ProviderError::InvalidInput {
            field: "initial_rate".to_owned(),
            reason: "initial_rate must be finite and > 0".to_owned(),
        }));
    }
    if !netns.max_rate.is_finite() || netns.max_rate < netns.initial_rate {
        return Err(CliError::Provider(ProviderError::InvalidInput {
            field: "max_rate".to_owned(),
            reason: "max_rate must be finite and >= initial_rate".to_owned(),
        }));
    }
    let contamination = ContaminationThresholds {
        max_steal_ratio: netns.max_steal_pct / 100.0,
        max_loadgen_cpu_utilization: netns.max_loadgen_cpu_pct / 100.0,
    };
    contamination.validate()?;
    Ok(contamination)
}

fn with_live_netns_executor<W, T, F>(
    harness: &HarnessConfig,
    run_id: &str,
    netns: NetnsStageArgs,
    contamination: ContaminationThresholds,
    stderr: &mut W,
    run_stage: F,
) -> Result<T, CliError>
where
    W: Write,
    F: FnOnce(&mut LocalNetnsExecutor<'_>) -> Result<T, PipelineError>,
{
    let privilege_policy =
        parse_privilege_policy(netns.run_as.as_deref(), netns.allow_root_workload)?;
    let current_uid_gid = detect_current_uid_gid();
    let resolved_drop_to = resolve_workload_uid_gid_for_mode(
        privilege_policy,
        current_uid_gid,
        detect_sudo_uid_gid(),
        netns.sudo,
    )?;
    let _ = BarrierPrivilegePlan::resolve(current_uid_gid, resolved_drop_to, netns.sudo)?;

    let allowed = detect_host_allowed_cpus();
    let (server_cpus, client_cpus) = harness
        .target
        .server_cpus
        .partition_for_allowed_cpus(&allowed)?;
    let mut topology = TopologySpec::new(
        run_id.to_owned(),
        server_cpus,
        client_cpus,
        harness.scenarios[0].clone(),
    );
    topology.prefix = netns.prefix.clone();
    topology.mtu = netns.mtu;
    topology.validate()?;

    let gha_runner = GhaRunner::new(LocalNetnsConfig {
        prefix: netns.prefix,
        mtu: netns.mtu,
        use_sudo: netns.sudo,
        privilege_policy,
        lock_dir: select_lock_dir(netns.sudo),
        ..LocalNetnsConfig::default()
    })?;
    let (nodes, _prefix_lease) = if netns.provision {
        let nodes = gha_runner.provision(&topology)?;
        let lease = gha_runner
            .inner()
            .adopt_prefix_lease(&topology.prefix, &topology.run_id)?;
        (nodes, lease)
    } else {
        gha_runner.inner().attach_existing_topology(&topology)?
    };

    let mut executor = LocalNetnsExecutor::new(
        &gha_runner,
        nodes,
        netns.loadgen_bin,
        netns.ca_cert,
        netns.max_bytes.map(ByteSize::as_bytes),
        contamination,
        netns.max_retries,
    );
    let stage_res = run_stage(&mut executor);
    if netns.teardown
        && let Err(td_err) = gha_runner.teardown(run_id)
    {
        writeln!(stderr, "warning: teardown failed: {td_err}")?;
    }
    drop(_prefix_lease);
    Ok(stage_res?)
}

fn run_explore_cmd<W1: Write, W2: Write>(
    args: ExploreArgs,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), CliError> {
    let harness = HarnessConfig::from_file(&args.config)?;
    let plan = PlanManifest::from_file(&args.plan)?;
    if plan.mode != PipelineMode::Tune {
        return Err(CliError::Pipeline(PipelineError::ModeViolation {
            reason: "`explore` is only allowed in `tune` mode (verify mode skips explore and fit)"
                .to_owned(),
        }));
    }
    let assignment = plan.explore_shards.get(args.shard).ok_or_else(|| {
        CliError::Pipeline(PipelineError::InvalidInput {
            field: "shard".to_owned(),
            reason: format!(
                "shard {} out of range (plan has {} explore shards)",
                args.shard,
                plan.explore_shards.len()
            ),
        })
    })?;
    let contamination = validate_netns_stage(&args.netns)?;
    let gha_meta = GhaRunnerMetadata::from_env();
    let runner_arch = args
        .runner_arch
        .as_deref()
        .map(normalize_runner_arch)
        .unwrap_or(gha_meta.runner_arch);
    let out_path = args
        .out
        .unwrap_or_else(|| PathBuf::from(format!("trials-{}-{runner_arch}.jsonl", args.shard)));
    let _ = validate_shard_output_path(
        "explore",
        args.shard,
        &runner_arch,
        &plan.expected_explore_shards,
        Some(&out_path),
    )?;

    let pruning = SuccessiveHalvingConfig {
        early_prune_guards: args.early_prune || args.halving_rungs >= 2,
        halving_rungs: args.halving_rungs,
        halving_eta: args.halving_eta,
        min_survivors: 1,
        min_rung_duration: Duration::from_secs(1),
    };
    pruning.validate()?;

    if args.netns.dry_run {
        let summary = serde_json::json!({
            "dry_run": true,
            "stage": "explore",
            "run_id": plan.run_id,
            "shard": args.shard,
            "runner_arch": runner_arch,
            "scenarios": harness.scenario_names(),
            "candidates": assignment.candidates.iter().map(|c| c.candidate_id.as_str()).collect::<Vec<_>>(),
            "early_prune": pruning.early_prune_guards,
            "halving_rungs": pruning.halving_rungs,
            "halving_eta": pruning.halving_eta,
            "out": out_path.display().to_string(),
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&summary)?)?;
        return Ok(());
    }

    let opts = ExploreOptions {
        shard: args.shard,
        runner_arch,
        base_profile: args.profile,
        duration: args.netns.duration.as_duration(),
        warmup: args.netns.warmup.as_duration(),
        initial_rate_rps: args.netns.initial_rate,
        max_rate_rps: args.netns.max_rate,
        fixed_knee_rps: BTreeMap::new(),
        out_path: Some(out_path.clone()),
    };
    let outcome = with_live_netns_executor(
        &harness,
        &plan.run_id,
        args.netns,
        contamination,
        stderr,
        |executor| run_explore_with_pruning(&harness, &plan, &opts, &pruning, executor),
    )?;
    let summary = serde_json::json!({
        "stage": "explore",
        "run_id": plan.run_id,
        "shard_id": outcome.shard_id,
        "host_class": outcome.host_class,
        "out": out_path.display().to_string(),
        "records_written": outcome.records.len(),
        "pruned_candidates": outcome.pruned.len(),
        "trials_saved_by_pruning": outcome.trials_saved_by_pruning,
        "calibrated_knees": outcome.calibrated_knees,
    });
    writeln!(stdout, "{}", serde_json::to_string_pretty(&summary)?)?;
    Ok(())
}

fn run_fit_cmd<W1: Write, W2: Write>(
    args: FitArgs,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), CliError> {
    let harness = HarnessConfig::from_file(&args.config)?;
    let plan = PlanManifest::from_file(&args.plan)?;
    let opts = FitOptions {
        trials_dir: args.trials_dir,
        trials_files: args.trials_files,
        top_k: args.top_k,
        strict_shards: args.strict_shards,
        out_path: Some(args.out.clone()),
    };
    let surrogate_cfg = SurrogateConfig {
        kind: args.surrogate,
        num_proposals: args.surrogate_proposals,
        seed: plan.seed ^ 0x51A7_9EED_0000_0001,
        ..SurrogateConfig::default()
    };
    let fit = run_fit_with_surrogate(&harness, &plan, &opts, &surrogate_cfg)?;
    for missing in &fit.missing_shards {
        writeln!(
            stderr,
            "warning: missing planned explore shard {} ({} on {})",
            missing.shard_id, missing.expected_file, missing.runner
        )?;
    }
    for gap in &fit.coverage_gaps {
        writeln!(stderr, "warning: coverage gap: {}", gap.message)?;
    }
    if args.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&fit)?)?;
    } else {
        writeln!(
            stdout,
            "Fit complete for run `{}`: {} valid trials ({} discarded), {} host class(es), {} missing shard(s) -> {}",
            fit.run_id,
            fit.total_valid_trials,
            fit.total_discarded_trials,
            fit.per_class.len(),
            fit.missing_shards.len(),
            args.out.display()
        )?;
    }
    Ok(())
}

fn run_confirm_cmd<W1: Write, W2: Write>(
    args: ConfirmArgs,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), CliError> {
    let harness = HarnessConfig::from_file(&args.config)?;
    let plan = PlanManifest::from_file(&args.plan)?;
    let fit_opt = match args.fit.as_deref() {
        Some(p) => {
            if plan.mode == PipelineMode::Verify {
                return Err(CliError::Pipeline(PipelineError::ModeViolation {
                    reason: "`confirm` in verify mode must not accept `--fit`; verify evaluates only the committed profile.toml".to_owned(),
                }));
            }
            Some(FitResult::from_file(p)?)
        }
        None => None,
    };
    if args.shard >= plan.confirm_shard_count {
        return Err(CliError::Pipeline(PipelineError::InvalidInput {
            field: "shard".to_owned(),
            reason: format!(
                "confirm shard {} out of range (plan has {} confirm shards)",
                args.shard, plan.confirm_shard_count
            ),
        }));
    }
    let replicates = args.replicates.unwrap_or(plan.confirm_replicates);
    if replicates == 0 || replicates > plan.confirm_replicates {
        return Err(CliError::Pipeline(PipelineError::InvalidInput {
            field: "replicates".to_owned(),
            reason: format!(
                "replicates must be in 1..={} (matching plan.confirm_replicates), got {replicates}",
                plan.confirm_replicates
            ),
        }));
    }
    let contamination = validate_netns_stage(&args.netns)?;
    let gha_meta = GhaRunnerMetadata::from_env();
    let runner_arch = args
        .runner_arch
        .as_deref()
        .map(normalize_runner_arch)
        .unwrap_or(gha_meta.runner_arch);
    let out_path = args
        .out
        .unwrap_or_else(|| PathBuf::from(format!("confirm-{}-{runner_arch}.jsonl", args.shard)));
    let _ = validate_shard_output_path(
        "confirm",
        args.shard,
        &runner_arch,
        &plan.expected_confirm_shards,
        Some(&out_path),
    )?;

    if args.netns.dry_run {
        let summary = serde_json::json!({
            "dry_run": true,
            "stage": "confirm",
            "mode": plan.mode,
            "run_id": plan.run_id,
            "shard": args.shard,
            "runner_arch": runner_arch,
            "replicates": replicates,
            "measure_knee": args.measure_knee,
            "scenarios": harness.scenario_names(),
            "out": out_path.display().to_string(),
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&summary)?)?;
        return Ok(());
    }

    let opts = ConfirmOptions {
        shard: args.shard,
        runner_arch,
        replicates,
        profile_path: args.profile,
        duration: args.netns.duration.as_duration(),
        warmup: args.netns.warmup.as_duration(),
        initial_rate_rps: args.netns.initial_rate,
        max_rate_rps: args.netns.max_rate,
        fixed_knee_rps: BTreeMap::new(),
        measure_knee: args.measure_knee,
        out_path: Some(out_path.clone()),
    };
    let outcome = with_live_netns_executor(
        &harness,
        &plan.run_id,
        args.netns,
        contamination,
        stderr,
        |executor| run_confirm(&harness, &plan, fit_opt.as_ref(), &opts, executor),
    )?;
    let summary = serde_json::json!({
        "stage": "confirm",
        "mode": plan.mode,
        "run_id": plan.run_id,
        "shard_id": outcome.shard_id,
        "host_class": outcome.host_class,
        "out": out_path.display().to_string(),
        "evaluated_candidates": outcome.evaluated_candidates,
        "used_global_fallback": outcome.used_global_fallback,
        "records_written": outcome.records.len(),
    });
    writeln!(stdout, "{}", serde_json::to_string_pretty(&summary)?)?;
    Ok(())
}

fn run_emit_cmd<W1: Write, W2: Write>(
    args: EmitArgs,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), CliError> {
    let harness = HarnessConfig::from_file(&args.config)?;
    let plan = PlanManifest::from_file(&args.plan)?;
    let mode: PipelineMode = args.mode.into();
    let service = args
        .service
        .or_else(|| plan.service.clone())
        .unwrap_or_else(|| "service".to_owned());
    let out_dir = match (mode, args.out_dir) {
        (_, Some(dir)) => Some(dir),
        (PipelineMode::Tune, None) => {
            validate_safe_identifier("service", &service)?;
            Some(PathBuf::from("tuning").join(&service))
        }
        (PipelineMode::Verify, None) => None,
    };
    let mut opts = EmitOptions::new(mode, service);
    opts.confirm_dir = args.confirm_dir;
    opts.confirm_files = args.confirm_files;
    opts.fit_path = args.fit;
    opts.profile_path = args.profile;
    opts.out_dir = out_dir;
    opts.k8s_version = args.k8s_version;
    opts.target_kernel = args.target_kernel;
    opts.expected_connections = args.expected_conns;
    if args.check_host {
        opts.host_caps = HostKernelCaps::detect();
    }
    opts.git_rev = args.git_rev;
    opts.workflow_run = args.workflow_run;
    opts.strict_shards = args.strict_shards;
    opts.realpath_dir = args.realpath_dir;
    opts.realpath_files = args.realpath_files;
    opts.calibration_path = args.calibration;

    let outcome = run_emit(&harness, &plan, &opts)?;
    for missing in &outcome.report.missing_shards {
        writeln!(
            stderr,
            "warning: missing planned confirm shard {} ({} on {})",
            missing.shard_id, missing.expected_file, missing.runner
        )?;
    }
    for gap in &outcome.report.coverage_gaps {
        writeln!(stderr, "warning: coverage gap: {}", gap.message)?;
    }
    if args.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&outcome.report)?)?;
    } else {
        write!(stdout, "{}", outcome.report_markdown)?;
    }

    if mode == PipelineMode::Verify && !outcome.report.overall_passed {
        let mut parts = Vec::new();
        let failing: Vec<String> = outcome
            .report
            .per_class
            .values()
            .filter(|c| !c.verdict.passes_verify())
            .map(|c| format!("{} ({:?})", c.host_class, c.verdict))
            .collect();
        if !failing.is_empty() {
            parts.push(format!("class failures: {}", failing.join(", ")));
        }
        if !outcome.report.missing_shards.is_empty() {
            let missing: Vec<&str> = outcome
                .report
                .missing_shards
                .iter()
                .map(|m| m.shard_id.as_str())
                .collect();
            parts.push(format!("missing confirm shard(s): {}", missing.join(", ")));
        }
        if !outcome.report.coverage_gaps.is_empty() {
            let gaps: Vec<&str> = outcome
                .report
                .coverage_gaps
                .iter()
                .map(|g| g.message.as_str())
                .collect();
            parts.push(format!("coverage gaps: {}", gaps.join("; ")));
        }
        let reason = if parts.is_empty() {
            "no confirm trial records were evaluated".to_owned()
        } else {
            parts.join("; ")
        };
        return Err(CliError::VerifyFailed { reason });
    }
    Ok(())
}

fn run_summary_cmd<W: Write>(args: SummaryArgs, stdout: &mut W) -> Result<(), CliError> {
    let markdown = match (args.shard, args.report) {
        (Some(_), Some(_)) => {
            return Err(CliError::Pipeline(PipelineError::InvalidInput {
                field: "summary".to_owned(),
                reason:
                    "specify either `--shard <jsonl>` or `--report <emit-report.json>`, not both"
                        .to_owned(),
            }));
        }
        (None, None) => {
            return Err(CliError::Pipeline(PipelineError::InvalidInput {
                field: "summary".to_owned(),
                reason: "specify either `--shard <jsonl>` or `--report <emit-report.json>`"
                    .to_owned(),
            }));
        }
        (Some(shard_path), None) => {
            if args.fit.is_some() || args.pr.is_some() || !args.artifacts.is_empty() {
                return Err(CliError::Pipeline(PipelineError::InvalidInput {
                    field: "summary".to_owned(),
                    reason: "`--fit`, `--pr`, and `--artifact` are only valid with `--report`"
                        .to_owned(),
                }));
            }
            match read_trials_jsonl(&shard_path) {
                Ok(records) => {
                    let source_label = shard_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(ToOwned::to_owned);
                    render_shard_summary_md(&records, &ShardSummaryOptions { source_label })
                }
                Err(StatsError::Io { ref source, .. })
                    if args.allow_missing && source.kind() == io::ErrorKind::NotFound =>
                {
                    render_missing_shard_summary_md(&shard_path)
                }
                Err(err) => return Err(CliError::Stats(err)),
            }
        }
        (None, Some(report_path)) => {
            if let Some(ref pr) = args.pr
                && format_pr_ref(pr).is_none()
            {
                return Err(CliError::Pipeline(PipelineError::InvalidInput {
                    field: "pr".to_owned(),
                    reason: format!(
                        "invalid `--pr` reference `{pr}`; expected a positive PR number (e.g. `482` or `#482`) or an `https://<host>/<owner>/<repo>/pull/<number>` URL"
                    ),
                }));
            }
            let report = match EmitReport::from_file(&report_path) {
                Ok(r) => r,
                Err(PipelineError::Io { ref source, .. })
                    if args.allow_missing && source.kind() == io::ErrorKind::NotFound =>
                {
                    let label = report_path.display().to_string();
                    let safe_label = crate::pipeline::sanitize_md_inline(&label);
                    let md = format!(
                        "## 🎛️ tokio-tune · missing emit report\n\n\
                         - **Report file:** `{safe_label}` (not found)\n\
                         - **Overall status:** ❌ FAIL (emit did not produce a report artifact)\n"
                    );
                    return emit_summary_output(&md, args.out.as_deref(), stdout);
                }
                Err(err) => return Err(CliError::Pipeline(err)),
            };
            let fit_opt = match args.fit {
                Some(ref fit_path) => Some(FitResult::from_file(fit_path)?),
                None => None,
            };
            render_report_summary_md(
                &report,
                &ReportSummaryOptions {
                    fit: fit_opt.as_ref(),
                    pr_ref: args.pr.as_deref(),
                    artifacts: &args.artifacts,
                },
            )
        }
    };

    emit_summary_output(&markdown, args.out.as_deref(), stdout)
}

fn emit_summary_output<W: Write>(
    markdown: &str,
    out_path: Option<&Path>,
    stdout: &mut W,
) -> Result<(), CliError> {
    if let Some(path) = out_path {
        write_regular_file_nofollow(path, markdown.as_bytes())?;
    } else {
        write!(stdout, "{markdown}")?;
    }
    Ok(())
}

fn run_lightsail_plan_cmd<W1: Write, W2: Write>(
    args: LightsailPlanArgs,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), CliError> {
    let harness = HarnessConfig::from_file(&args.config)?;
    let ls_cfg = harness.lightsail.as_ref().ok_or_else(|| {
        CliError::Provider(ProviderError::InvalidInput {
            field: "lightsail".to_owned(),
            reason: "harness config is missing `[lightsail]` section".to_owned(),
        })
    })?;
    let opts = LightsailPlanOptions {
        run_id: args.run_id,
        run_duration: Duration::from_secs(args.duration_secs),
        janitor_sweep_interval: Duration::from_secs(args.janitor_interval_secs),
        cron_delay_margin: Duration::from_secs(args.cron_delay_margin_secs),
        egress_overage_usd_per_gb: args.egress_overage_usd_per_gb,
        verify_regions: true,
    };

    let plan = if let Some(ref catalog_path) = args.bundles_json {
        let mut regions = Vec::new();
        for topo in &ls_cfg.topologies {
            regions.push(topo.server.region.clone());
            for c in &topo.clients {
                regions.push(c.region.clone());
            }
        }
        let api = StaticBundleCatalogApi::from_json_file(catalog_path, &regions)?;
        build_lightsail_plan(&api, ls_cfg, &opts)?
    } else {
        let api = AwsCliLightsailClient::new();
        build_lightsail_plan(&api, ls_cfg, &opts)?
    };

    plan.write_to_file(&args.out)?;
    if let Some(ref summary_path) = args.summary_out {
        let md = plan.render_approval_summary_md();
        write_regular_file_nofollow(summary_path, md.as_bytes())?;
    }
    if let Some(ref reason) = plan.abort_reason {
        writeln!(stderr, "lightsail-plan budget check: {reason}")?;
    }

    if args.gha_output {
        let matrix_json = serde_json::to_string(&plan.matrix)?;
        writeln!(stdout, "within_budget={}", plan.within_budget)?;
        writeln!(
            stdout,
            "total_estimated_usd={:.2}",
            plan.total_estimated_usd
        )?;
        writeln!(stdout, "matrix={matrix_json}")?;
    } else {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&plan)?)?;
    }

    if !args.skip_over_budget {
        plan.enforce_budget()?;
    }
    Ok(())
}

fn run_lightsail_realpath_cmd<W: Write>(
    args: LightsailRealpathArgs,
    stdout: &mut W,
) -> Result<(), CliError> {
    let harness = HarnessConfig::from_file(&args.config)?;
    let plan = LightsailPlanManifest::from_file(&args.plan)?;
    let mut opts = LightsailRealpathOptions::new(
        args.run_id,
        args.topology,
        args.allocated_budget_usd,
        args.max_egress_gb,
        args.runner_ip,
        args.bin_tar,
    );
    opts.profile_path = Some(args.profile);
    opts.candidate_id = args.candidate_id;
    opts.run_duration_budget = Duration::from_secs(args.duration_secs);
    opts.cleanup_reserve = Duration::from_secs(args.cleanup_reserve_secs);
    opts.trial_duration = args.trial_duration.as_duration();
    opts.trial_warmup = args.trial_warmup.as_duration();
    opts.offered_rps = args.rate;
    opts.blocks = args.blocks;

    // Validate before constructing live AWS client / SSH keys so invalid CLI
    // arguments or plan mismatches fail closed with zero external side effects.
    let _ = opts.validate_against_plan(&plan)?;

    let api = AwsCliLightsailClient::new();
    let runner = SystemCommandRunner;
    let artifact = run_lightsail_realpath_confirmation(api, runner, &harness, &plan, &opts)?;
    artifact.write_to_file(&args.out)?;

    if args.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&artifact)?)?;
    } else {
        let summary = serde_json::json!({
            "stage": "lightsail-realpath",
            "run_id": artifact.run_id,
            "topology": artifact.topology,
            "server_region": artifact.server_region,
            "probes": artifact.probes.len(),
            "blocks": artifact.blocks.len(),
            "out": args.out.display().to_string(),
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&summary)?)?;
    }
    Ok(())
}

fn run_calibrate_cmd<W: Write>(args: CalibrateArgs, stdout: &mut W) -> Result<(), CliError> {
    let harness = HarnessConfig::from_file(&args.config)?;
    let mut paths: std::collections::BTreeSet<PathBuf> = args.realpath_files.into_iter().collect();
    if let Some(ref dir) = args.realpath_dir {
        paths.extend(discover_realpath_files(dir)?);
    }
    if paths.is_empty() {
        return Err(CliError::Provider(ProviderError::InvalidInput {
            field: "realpath".to_owned(),
            reason: "calibrate requires at least one `--realpath <file>` or `--realpath-dir <dir>` artifact".to_owned(),
        }));
    }
    let mut probes = Vec::new();
    for p in &paths {
        let art = RealpathRunArtifact::from_file(p)?;
        probes.extend(art.probes);
    }
    let report = calibrate_scenarios_from_probes(&harness, &probes)?;
    report.write_to_file(&args.out)?;

    if let Some(ref diff_path) = args.diff_out {
        write_regular_file_nofollow(diff_path, report.unified_diff.as_bytes())?;
    }
    if let Some(ref cfg_out) = args.write_config {
        let updated = apply_calibration_to_harness(&harness, &report);
        let toml_str = toml::to_string_pretty(&updated).map_err(|e| {
            CliError::Provider(ProviderError::Telemetry {
                reason: format!("serialize calibrated tokio-tune.toml: {e}"),
            })
        })?;
        write_regular_file_nofollow(cfg_out, toml_str.as_bytes())?;
    }

    if args.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else if report.any_drift {
        write!(stdout, "{}", report.unified_diff)?;
    } else {
        writeln!(
            stdout,
            "all {} probed scenario(s) within calibration tolerance",
            report.entries.len()
        )?;
    }
    Ok(())
}

fn run_lightsail_janitor_cmd<W1: Write, W2: Write>(
    args: LightsailJanitorArgs,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<(), CliError> {
    let mut ttl = Duration::from_secs(4 * 3600);
    let mut cfg_dedicated: Option<String> = None;

    if let Some(ref cfg_path) = args.config {
        let harness = HarnessConfig::from_file(cfg_path)?;
        if let Some(ref ls) = harness.lightsail {
            ttl = ls.ttl.as_duration();
            cfg_dedicated = ls.dedicated_account_id.clone();
        }
    }
    if let Some(explicit_ttl) = args.ttl {
        ttl = explicit_ttl.as_duration();
    }

    let dedicated_account_id = match (cfg_dedicated, args.dedicated_account_id) {
        (Some(c), Some(a)) if c != a => {
            return Err(CliError::Provider(ProviderError::InvalidInput {
                field: "lightsail.dedicated_account_id".to_owned(),
                reason: format!(
                    "CLI `--dedicated-account-id {a}` disagrees with config `[lightsail].dedicated_account_id = {c}`; refusing to sweep"
                ),
            }));
        }
        (Some(c), _) => Some(c),
        (None, Some(a)) => Some(a),
        (None, None) => None,
    };

    let opts = JanitorOptions {
        ttl,
        dedicated_account_id,
        regions: args.regions,
        now_unix_secs: None,
        dry_run: args.dry_run,
    };
    let api = AwsCliLightsailClient::new();
    let report = run_lightsail_janitor(&api, &opts)?;

    if let Some(ref out_path) = args.out {
        let json = serde_json::to_string_pretty(&report)?;
        write_regular_file_nofollow(out_path, format!("{json}\n").as_bytes())?;
    }
    let summary_md = report.render_summary_md();
    if let Some(ref summary_path) = args.summary_out {
        write_regular_file_nofollow(summary_path, summary_md.as_bytes())?;
    }
    if args.json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        write!(stdout, "{summary_md}")?;
    }
    if !report.errors.is_empty() {
        for err in &report.errors {
            writeln!(stderr, "lightsail-janitor error: {err}")?;
        }
        return Err(CliError::Provider(ProviderError::Telemetry {
            reason: format!(
                "lightsail-janitor encountered {} error(s) during sweep",
                report.errors.len()
            ),
        }));
    }
    Ok(())
}
