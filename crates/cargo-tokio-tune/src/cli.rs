//! `cargo-tokio-tune` command-line interface (`explain`, `check`, `sysctl`).

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use tokio_tune::{ByteSize, HostFingerprint, Profile, ProfileSource, ResolvedProfile};

use crate::sysctl::{
    DEFAULT_EXPECTED_CONNECTIONS, Error as SysctlError, HostKernelCaps, K8sVersion,
    SearchedSysctls, SysctlEmitOptions, emit_bundle, parse_target_kernel, plan_sysctls,
    write_bundle,
};
use semver::Version;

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
