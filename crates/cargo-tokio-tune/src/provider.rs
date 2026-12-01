//! Provider-agnostic node lifecycle and execution abstraction
//! (`docs/design.md` §10.2).
//!
//! Trial orchestration (regimes, TOST, guards, ranking, summaries) depends only
//! on [`Provider`], allowing [`crate::netns_runner::LocalNetns`], GitHub
//! Actions runners, AWS Lightsail, and self-hosted/EC2 hosts to share the same
//! harness core.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio_tune::HostFingerprint;

use crate::harness_config::{DEFAULT_NETEM_MTU_BYTES, ScenarioConfig};

/// Default namespace and veth interface prefix for local netns topologies.
pub const DEFAULT_NETNS_PREFIX: &str = "tt";

/// Maximum prefix length so derived Linux veth names (`<prefix>-pc`,
/// `<prefix>-ps`) stay well below `IFNAMSIZ` (15 bytes).
pub const MAX_NETNS_PREFIX_LEN: usize = 8;

/// Minimum allowed link MTU (RFC 791 IPv4 minimum reassembly buffer).
pub const MIN_LINK_MTU: u16 = 576;

/// Maximum allowed link MTU (standard jumbo frame ceiling).
pub const MAX_LINK_MTU: u16 = 9000;

/// Maximum bytes captured per stdout/stderr stream by [`SystemCommandRunner`]
/// (16 MiB) to prevent unbounded memory growth from noisy child processes.
pub const MAX_CAPTURED_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Errors returned by [`Provider`] implementations and command execution.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    /// Invalid topology, identifier, command, or sysctl input.
    #[error("invalid provider input `{field}`: {reason}")]
    InvalidInput {
        /// Dotted field or parameter name.
        field: String,
        /// Human-readable reason.
        reason: String,
    },

    /// External command returned a non-zero exit status.
    #[error("command `{program} {}` failed (exit {exit_code}): {stderr}", args.join(" "))]
    CommandFailed {
        /// Executable name or path.
        program: String,
        /// Explicit argument list passed to the executable.
        args: Vec<String>,
        /// Process exit code (`-1` if terminated by signal).
        exit_code: i32,
        /// Trimmed stderr output.
        stderr: String,
    },

    /// Spawning or waiting on an external command failed with an OS error.
    #[error("failed to execute `{program}`: {source}")]
    CommandIo {
        /// Executable name or path.
        program: String,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// External command exceeded its configured execution timeout.
    #[error("command `{command}` timed out after {}ms", timeout.as_millis())]
    Timeout {
        /// Human-readable command summary.
        command: String,
        /// Timeout ceiling.
        timeout: Duration,
    },

    /// Filesystem I/O error (e.g. pushing files or reading `/proc`).
    #[error("I/O error at {}: {source}", path.display())]
    Io {
        /// Affected path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to query or parse probe / kernel telemetry.
    #[error("telemetry/probe error: {reason}")]
    Telemetry {
        /// Detailed explanation.
        reason: String,
    },

    /// Operation is unsupported on the current platform or provider.
    #[error("unsupported provider operation: {reason}")]
    Unsupported {
        /// Detailed explanation.
        reason: String,
    },

    /// Exclusive topology or resource ownership conflict (e.g. another live run
    /// already owns the requested netns prefix).
    #[error("provider resource conflict on `{resource}`: {reason}")]
    Conflict {
        /// Conflicting resource identifier (e.g. netns prefix).
        resource: String,
        /// Human-readable ownership explanation.
        reason: String,
    },
}

pub(crate) fn invalid_input(field: impl Into<String>, reason: impl Into<String>) -> ProviderError {
    ProviderError::InvalidInput {
        field: field.into(),
        reason: reason.into(),
    }
}

/// Validate a Linux netns / veth name prefix (`1..=8` chars, starts with ASCII
/// letter, remaining chars ASCII alphanumeric or `_`).
pub fn validate_netns_prefix(prefix: &str) -> Result<(), ProviderError> {
    if prefix.is_empty() || prefix.len() > MAX_NETNS_PREFIX_LEN {
        return Err(invalid_input(
            "prefix",
            format!("netns prefix `{prefix}` length must be in 1..={MAX_NETNS_PREFIX_LEN}"),
        ));
    }
    let mut chars = prefix.chars();
    let first = chars.next().expect("checked non-empty");
    if !first.is_ascii_alphabetic() {
        return Err(invalid_input(
            "prefix",
            format!("netns prefix `{prefix}` must start with an ASCII letter"),
        ));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(invalid_input(
            "prefix",
            format!("netns prefix `{prefix}` may only contain ASCII alphanumerics and `_`"),
        ));
    }
    Ok(())
}

/// Logical role of a provisioned node inside a trial topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    /// Node running the service under test.
    Server,
    /// Node running the open-loop load generator.
    Client,
    /// Intermediate router / path-emulation node (`netns: path`, §8).
    Router,
}

/// Handle identifying a provisioned execution endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeHandle {
    /// Provider-scoped unique node identifier.
    pub id: String,
    /// Logical role (`server`, `client`, or `router`).
    pub role: NodeRole,
    /// Primary IP address reachable across the measured data path.
    pub address: String,
    /// Optional Linux network namespace name (`LocalNetns`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Optional primary network interface inside the node (e.g. `"tt-s"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Logical CPU IDs assigned to processes on this node.
    #[serde(default)]
    pub allowed_cpus: Vec<usize>,
    /// Provider-specific key-value metadata (e.g. region, bundle, scenario).
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Desired trial topology passed to [`Provider::provision`] and
/// [`Provider::estimate_cost`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopologySpec {
    /// Unique tuning run identifier.
    pub run_id: String,
    /// Short ASCII prefix for namespace/interface names (default `"tt"`).
    pub prefix: String,
    /// Link MTU in bytes (default `1500`).
    pub mtu: u16,
    /// Disjoint logical CPU IDs reserved for the target server.
    pub server_cpus: Vec<usize>,
    /// Disjoint logical CPU IDs reserved for the load generator.
    pub client_cpus: Vec<usize>,
    /// Initial network scenario to configure on the path.
    pub scenario: ScenarioConfig,
    /// Optional provider-specific extra parameters.
    #[serde(default)]
    pub extra_metadata: BTreeMap<String, String>,
}

impl TopologySpec {
    /// Construct a [`TopologySpec`] with default `"tt"` prefix and 1500-byte MTU.
    #[must_use]
    pub fn new(
        run_id: impl Into<String>,
        server_cpus: Vec<usize>,
        client_cpus: Vec<usize>,
        scenario: ScenarioConfig,
    ) -> Self {
        Self {
            run_id: run_id.into(),
            prefix: DEFAULT_NETNS_PREFIX.to_owned(),
            mtu: DEFAULT_NETEM_MTU_BYTES as u16,
            server_cpus,
            client_cpus,
            scenario,
            extra_metadata: BTreeMap::new(),
        }
    }

    /// Validate topology invariants (non-empty `run_id`, valid prefix, MTU
    /// bounds, non-empty disjoint server/client CPU sets, valid scenario).
    pub fn validate(&self) -> Result<(), ProviderError> {
        let run_trimmed = self.run_id.trim();
        if run_trimmed.is_empty()
            || run_trimmed != self.run_id
            || self
                .run_id
                .chars()
                .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        {
            return Err(invalid_input(
                "topology.run_id",
                format!("invalid run_id `{}`", self.run_id),
            ));
        }
        validate_netns_prefix(&self.prefix)?;
        if !(MIN_LINK_MTU..=MAX_LINK_MTU).contains(&self.mtu) {
            return Err(invalid_input(
                "topology.mtu",
                format!(
                    "MTU {} must be within {MIN_LINK_MTU}..={MAX_LINK_MTU}",
                    self.mtu
                ),
            ));
        }
        if self.server_cpus.is_empty() {
            return Err(invalid_input(
                "topology.server_cpus",
                "server_cpus must contain at least one CPU",
            ));
        }
        if self.client_cpus.is_empty() {
            return Err(invalid_input(
                "topology.client_cpus",
                "client_cpus must contain at least one CPU",
            ));
        }
        let mut srv_set = BTreeSet::new();
        for &c in &self.server_cpus {
            if !srv_set.insert(c) {
                return Err(invalid_input(
                    "topology.server_cpus",
                    format!("duplicate server CPU index {c}"),
                ));
            }
        }
        let mut cli_set = BTreeSet::new();
        for &c in &self.client_cpus {
            if !cli_set.insert(c) {
                return Err(invalid_input(
                    "topology.client_cpus",
                    format!("duplicate client CPU index {c}"),
                ));
            }
            if srv_set.contains(&c) {
                return Err(invalid_input(
                    "topology.client_cpus",
                    format!("CPU {c} is assigned to both server_cpus and client_cpus"),
                ));
            }
        }
        self.scenario
            .validate(0)
            .map_err(|e| invalid_input("topology.scenario", e.to_string()))?;
        Ok(())
    }
}

/// Provisioned node handles returned by [`Provider::provision`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionedNodes {
    /// Run identifier owning these nodes.
    pub run_id: String,
    /// Server node handle.
    pub server: NodeHandle,
    /// One or more client node handles.
    pub clients: Vec<NodeHandle>,
    /// Optional intermediate router node (`netns: path` in `LocalNetns`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<NodeHandle>,
}

/// Minimal trusted `PATH` injected when [`ExecRequest::clear_env`] clears the
/// ambient controller environment before spawning privileged wrappers or
/// dropped-privilege workloads.
pub const TRUSTED_WRAPPER_PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Minimal trusted environment allowlist keys preserved when
/// [`ExecRequest::clear_env`] clears ambient controller secrets.
const SAFE_AMBIENT_ENV_KEYS: &[&str] = &["LANG", "LC_ALL", "TERM", "TZ"];

/// Apply [`ExecRequest`]'s environment policy to a [`Command`], clearing all
/// inherited controller variables (leaving only a minimal trusted allowlist)
/// whenever `req.clear_env` is `true` before applying `req.env`.
pub(crate) fn apply_exec_env(cmd: &mut Command, req: &ExecRequest) {
    if req.clear_env {
        cmd.env_clear();
        cmd.env("PATH", TRUSTED_WRAPPER_PATH);
        for key in SAFE_AMBIENT_ENV_KEYS {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
    }
    for (k, v) in &req.env {
        cmd.env(k, v);
    }
}

/// Command invocation specification for [`Provider::exec`] and [`CommandRunner::run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    /// Executable program name or path.
    pub program: String,
    /// Explicit argument vector.
    #[serde(default)]
    pub args: Vec<String>,
    /// Additional environment variables.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Clear the ambient controller environment before spawning (keeping only
    /// a minimal trusted `PATH`/locale allowlist plus `env`).
    #[serde(default)]
    pub clear_env: bool,
    /// Optional working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<PathBuf>,
    /// Optional CPU affinity override (`taskset -c`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<Vec<usize>>,
    /// Optional maximum execution duration before killing the child process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<Duration>,
}

impl ExecRequest {
    /// Construct a new [`ExecRequest`] for `program`.
    #[must_use]
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            clear_env: false,
            cwd: None,
            cpus: None,
            timeout: None,
        }
    }

    /// Append one argument.
    #[must_use]
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Append multiple arguments.
    #[must_use]
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Insert an environment variable.
    #[must_use]
    pub fn env(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.env.insert(key.into(), val.into());
        self
    }

    /// Control whether the ambient controller environment is cleared before spawning.
    #[must_use]
    pub const fn clear_env(mut self, clear: bool) -> Self {
        self.clear_env = clear;
        self
    }

    /// Set working directory.
    #[must_use]
    pub fn cwd(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    /// Pin command execution to explicit logical CPU IDs.
    #[must_use]
    pub fn cpus(mut self, cpus: Vec<usize>) -> Self {
        self.cpus = Some(cpus);
        self
    }

    /// Set execution timeout.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Validate that program, arguments, and environment contain no NUL bytes
    /// or invalid environment keys.
    pub fn validate(&self) -> Result<(), ProviderError> {
        if self.program.trim().is_empty() || self.program.contains('\0') {
            return Err(invalid_input(
                "exec.program",
                "program must be non-empty and contain no NUL bytes",
            ));
        }
        for (idx, a) in self.args.iter().enumerate() {
            if a.contains('\0') {
                return Err(invalid_input(
                    format!("exec.args[{idx}]"),
                    "argument must not contain NUL bytes",
                ));
            }
        }
        for (k, v) in &self.env {
            if k.is_empty()
                || k.contains('=')
                || k.chars().any(|c| c.is_control() || c.is_whitespace())
                || v.contains('\0')
            {
                return Err(invalid_input(
                    format!("exec.env.{k}"),
                    "environment key/value must be valid without whitespace, control chars, or `=` in key, and no NUL bytes",
                ));
            }
        }
        if let Some(ref cpus) = self.cpus {
            let _ = format_cpu_list(cpus)?;
        }
        if matches!(self.timeout, Some(d) if d.is_zero()) {
            return Err(invalid_input("exec.timeout", "timeout must be > 0"));
        }
        Ok(())
    }
}

/// Captured stdout, stderr, and exit code from [`Provider::exec`] or
/// [`CommandRunner::run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecOutput {
    /// Process exit status code (`-1` if terminated by signal).
    pub exit_code: i32,
    /// Captured UTF-8 stdout (lossy-decoded if binary bytes appear).
    pub stdout: String,
    /// Captured UTF-8 stderr (lossy-decoded if binary bytes appear).
    pub stderr: String,
}

impl ExecOutput {
    /// Return `true` iff `exit_code == 0`.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.exit_code == 0
    }
}

/// File transfer specification for [`Provider::push`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTransfer {
    /// Source file path on the orchestrator host.
    pub local_path: PathBuf,
    /// Destination file path on the target node.
    pub remote_path: PathBuf,
    /// Set executable mode (`0o755` on Unix) after copying.
    #[serde(default)]
    pub executable: bool,
}

/// Preflight cost estimate returned by [`Provider::estimate_cost`] (§10.2, §10.7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CostEstimate {
    /// Total estimated cost in `currency` (typically USD).
    pub estimated_usd: f64,
    /// Compute / instance-hours component.
    pub compute_usd: f64,
    /// Data-transfer / egress component beyond bundled allowance.
    pub egress_usd: f64,
    /// ISO currency code (default `"USD"`).
    pub currency: String,
    /// Human-readable breakdown notes for workflow approval summaries.
    #[serde(default)]
    pub notes: Vec<String>,
}

impl CostEstimate {
    /// Zero-cost estimate for local / free-tier providers.
    #[must_use]
    pub fn free(note: impl Into<String>) -> Self {
        Self {
            estimated_usd: 0.0,
            compute_usd: 0.0,
            egress_usd: 0.0,
            currency: "USD".to_owned(),
            notes: vec![note.into()],
        }
    }
}

/// Provider-agnostic infrastructure lifecycle trait (`docs/design.md` §10.2).
pub trait Provider: Send + Sync {
    /// Static provider identifier (e.g. `"local_netns"`, `"lightsail"`).
    fn name(&self) -> &'static str;

    /// Provision nodes and network paths for `topology`.
    fn provision(&self, topology: &TopologySpec) -> Result<ProvisionedNodes, ProviderError>;

    /// Collect the [`HostFingerprint`] of a provisioned node.
    fn fingerprint(&self, node: &NodeHandle) -> Result<HostFingerprint, ProviderError>;

    /// Execute an explicit-argv command on `node` (never via shell).
    fn exec(&self, node: &NodeHandle, cmd: &ExecRequest) -> Result<ExecOutput, ProviderError>;

    /// Push local artifacts/files onto `node`.
    fn push(&self, node: &NodeHandle, files: &[FileTransfer]) -> Result<(), ProviderError>;

    /// Tear down all resources associated with `run_id` (idempotent).
    fn teardown(&self, run_id: &str) -> Result<(), ProviderError>;

    /// Estimate total spend for running `topology` for `duration`.
    fn estimate_cost(
        &self,
        topology: &TopologySpec,
        duration: Duration,
    ) -> Result<CostEstimate, ProviderError>;
}

/// Low-level subprocess runner abstraction enabling deterministic unit tests of
/// `LocalNetns` and `SysctlTransaction` without root privileges.
pub trait CommandRunner: Send + Sync {
    /// Run `req` and return captured stdout, stderr, and exit status.
    fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError>;
}

/// Production [`CommandRunner`] executing explicit-argv OS processes via
/// [`std::process::Command`] with concurrent pipe draining and timeout enforcement.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCommandRunner;

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = limit.saturating_sub(out.len());
                if remaining > 0 {
                    out.extend_from_slice(&chunk[..n.min(remaining)]);
                }
                // Keep draining even if cap is reached so the child never blocks on pipe write.
            }
            Err(_) => break,
        }
    }
    out
}

fn terminate_process_group_unix(pid: u32, use_sudo: bool, signal: &str) -> bool {
    #[cfg(unix)]
    {
        let neg_pgid = format!("-{pid}");
        let mut cmd = if use_sudo {
            let mut c = Command::new("sudo");
            c.args(["-n", "kill", signal, "--", &neg_pgid]);
            c
        } else {
            let mut c = Command::new("kill");
            c.args([signal, "--", &neg_pgid]);
            c
        };
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, use_sudo, signal);
        false
    }
}

/// Terminate any surviving descendants in Unix process group `pgid` after the
/// direct wrapper child has already exited and been reaped (`SIGTERM` with
/// bounded grace period, followed by `SIGKILL`).
pub(crate) fn terminate_detached_process_group(pgid: u32, use_sudo: bool, grace: Duration) {
    if !terminate_process_group_unix(pgid, use_sudo, "-TERM") {
        return;
    }
    let deadline = Instant::now() + grace;
    while Instant::now() < deadline {
        if !terminate_process_group_unix(pgid, use_sudo, "-0") {
            return;
        }
        thread::sleep(Duration::from_millis(15));
    }
    let _ = terminate_process_group_unix(pgid, use_sudo, "-KILL");
}

/// Gracefully terminate (`SIGTERM`) then force-kill (`SIGKILL`) an owned child
/// process and its entire Unix process group (all descendants spawned inside
/// the process group created via `CommandExt::process_group(0)`).
pub(crate) fn terminate_child_process_tree(
    child: &mut std::process::Child,
    use_sudo: bool,
    grace: Duration,
) {
    let pid = child.id();
    let _ = terminate_process_group_unix(pid, use_sudo, "-TERM");

    let deadline = Instant::now() + grace;
    let mut exited = false;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => {
                exited = true;
                break;
            }
            Ok(None) => thread::sleep(Duration::from_millis(15)),
            Err(_) => break,
        }
    }

    // Always follow up with SIGKILL on the process group so any wrapper-spawned
    // descendants that ignored SIGTERM (or lingered after the wrapper exited)
    // are guaranteed terminated before closing/joining inherited pipes.
    let _ = terminate_process_group_unix(pid, use_sudo, "-KILL");
    if !exited {
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Outcome of a cooperatively cancellable subprocess invocation.
pub(crate) enum CancellableExec {
    /// Subprocess finished (or errored/timed out) on its own.
    Completed(Result<ExecOutput, ProviderError>),
    /// Subprocess was terminated because the caller's cancellation flag fired.
    Cancelled,
}

impl SystemCommandRunner {
    /// Execute `req` with optional cooperative cancellation via `cancel`: if
    /// `cancel` transitions to `true` while the child is running, its entire
    /// Unix process group is terminated promptly and [`CancellableExec::Cancelled`]
    /// is returned.
    pub(crate) fn run_cancellable(
        &self,
        req: &ExecRequest,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> CancellableExec {
        use std::sync::atomic::Ordering;

        if let Err(err) = req.validate() {
            return CancellableExec::Completed(Err(err));
        }
        let mut cmd = Command::new(&req.program);
        cmd.args(&req.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        if let Some(ref cwd) = req.cwd {
            cmd.current_dir(cwd);
        }
        apply_exec_env(&mut cmd, req);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(source) => {
                return CancellableExec::Completed(Err(ProviderError::CommandIo {
                    program: req.program.clone(),
                    source,
                }));
            }
        };

        let (out_tx, out_rx) = std::sync::mpsc::channel();
        let (err_tx, err_rx) = std::sync::mpsc::channel();
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let out_handle = thread::spawn(move || {
            let bytes = stdout_pipe
                .map(|r| read_bounded(r, MAX_CAPTURED_OUTPUT_BYTES))
                .unwrap_or_default();
            let _ = out_tx.send(bytes);
        });
        let err_handle = thread::spawn(move || {
            let bytes = stderr_pipe
                .map(|r| read_bounded(r, MAX_CAPTURED_OUTPUT_BYTES))
                .unwrap_or_default();
            let _ = err_tx.send(bytes);
        });

        let use_sudo = req.program == "sudo";
        let status = if req.timeout.is_some() || cancel.is_some() {
            let deadline = req.timeout.map(|t| Instant::now() + t);
            loop {
                match child.try_wait() {
                    Ok(Some(st)) => break st,
                    Ok(None) => {
                        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                            terminate_child_process_tree(
                                &mut child,
                                use_sudo,
                                Duration::from_millis(150),
                            );
                            if out_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
                                let _ = out_handle.join();
                            }
                            if err_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
                                let _ = err_handle.join();
                            }
                            return CancellableExec::Cancelled;
                        }
                        if let Some(dl) = deadline
                            && Instant::now() >= dl
                        {
                            terminate_child_process_tree(
                                &mut child,
                                use_sudo,
                                Duration::from_millis(150),
                            );
                            if out_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
                                let _ = out_handle.join();
                            }
                            if err_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
                                let _ = err_handle.join();
                            }
                            return CancellableExec::Completed(Err(ProviderError::Timeout {
                                command: format!("{} {}", req.program, req.args.join(" ")),
                                timeout: req.timeout.unwrap_or_default(),
                            }));
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(source) => {
                        terminate_child_process_tree(
                            &mut child,
                            use_sudo,
                            Duration::from_millis(150),
                        );
                        if out_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
                            let _ = out_handle.join();
                        }
                        if err_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
                            let _ = err_handle.join();
                        }
                        return CancellableExec::Completed(Err(ProviderError::CommandIo {
                            program: req.program.clone(),
                            source,
                        }));
                    }
                }
            }
        } else {
            match child.wait() {
                Ok(st) => st,
                Err(source) => {
                    return CancellableExec::Completed(Err(ProviderError::CommandIo {
                        program: req.program.clone(),
                        source,
                    }));
                }
            }
        };

        let stdout_bytes = match out_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(bytes) => {
                let _ = out_handle.join();
                bytes
            }
            Err(_) => Vec::new(),
        };
        let stderr_bytes = match err_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(bytes) => {
                let _ = err_handle.join();
                bytes
            }
            Err(_) => Vec::new(),
        };

        CancellableExec::Completed(Ok(ExecOutput {
            exit_code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        }))
    }
}

impl CommandRunner for SystemCommandRunner {
    fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        match self.run_cancellable(req, None) {
            CancellableExec::Completed(res) => res,
            CancellableExec::Cancelled => unreachable!("cancel is None"),
        }
    }
}

/// Tokenize a command string like `[target].run` into `(program, args)`
/// supporting POSIX single/double quotes and backslash escapes without invoking
/// a shell.
pub fn split_command_line(raw: &str) -> Result<(String, Vec<String>), ProviderError> {
    if raw.chars().any(|c| c.is_control() && c != '\t') {
        return Err(invalid_input(
            "target.run",
            "command line must not contain control characters",
        ));
    }

    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in raw.chars() {
        if escaped {
            current.push(ch);
            in_token = true;
            escaped = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => escaped = true,
                _ => current.push(ch),
            }
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                in_token = true;
            }
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            _ => {
                current.push(ch);
                in_token = true;
            }
        }
    }

    if escaped {
        return Err(invalid_input(
            "target.run",
            "command line ends with a trailing backslash escape",
        ));
    }
    if in_single || in_double {
        return Err(invalid_input(
            "target.run",
            "command line has an unclosed quote",
        ));
    }
    if in_token {
        tokens.push(current);
    }
    if tokens.is_empty() || tokens[0].trim().is_empty() {
        return Err(invalid_input(
            "target.run",
            "command line must specify an executable",
        ));
    }
    let program = tokens.remove(0);
    Ok((program, tokens))
}

/// Format a sorted logical CPU slice into a Linux `taskset -c` argument string
/// (e.g. `&[0, 1, 4, 5]` → `"0,1,4,5"`).
pub fn format_cpu_list(cpus: &[usize]) -> Result<String, ProviderError> {
    if cpus.is_empty() {
        return Err(invalid_input("cpus", "CPU list must not be empty"));
    }
    let mut seen = BTreeSet::new();
    for &c in cpus {
        if !seen.insert(c) {
            return Err(invalid_input(
                "cpus",
                format!("duplicate CPU index {c} in CPU list"),
            ));
        }
    }
    Ok(seen
        .into_iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(","))
}
