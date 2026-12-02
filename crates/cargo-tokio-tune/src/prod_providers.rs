//! Production-shaped multi-core [`Provider`] implementations:
//! - [`SelfHostedProvider`]: pre-provisioned bare-metal or VM hosts over strict
//!   `StrictHostKeyChecking=yes` SSH (no TOFU, zero marginal cloud spend).
//! - [`Ec2Provider`]: ephemeral AWS EC2 multi-core instances (e.g. `c7i.4xlarge`,
//!   `c7g.4xlarge`, optional cluster placement group) using explicit-argv AWS CLI
//!   control plane ([`AwsCliEc2Client`]), preflight budget abort before
//!   `RunInstances`, ephemeral Ed25519 SSH keys injected via cloud-init `user-data`,
//!   and guaranteed `TerminateInstances` on error or teardown (never stop).
//!
//! Designed exclusively for default-branch-only production confirmation
//! workflows (`.github/workflows/tokio-tune-prod-confirm.yml`, `docs/design.md`
//! §9.5 & §10.2; Phase 6 / P6.1).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio_tune::HostFingerprint;

use crate::lightsail::{
    DEFAULT_CRON_DELAY_MARGIN, EphemeralSshKeys, MIN_JANITOR_SWEEP_INTERVAL,
    build_posix_remote_command, parse_remote_fingerprint,
};
use crate::pipeline::validate_safe_identifier;
use crate::provider::{
    CommandRunner, CostEstimate, ExecOutput, ExecRequest, FileTransfer, NodeHandle, NodeRole,
    Provider, ProviderError, ProvisionedNodes, SystemCommandRunner, TopologySpec,
};

const DEFAULT_EC2_AWS_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_SSH_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_REMOTE_WORK_ROOT: &str = "/tmp/tokio-tune-runs";

fn prod_invalid(field: impl Into<String>, reason: impl Into<String>) -> ProviderError {
    ProviderError::InvalidInput {
        field: field.into(),
        reason: reason.into(),
    }
}

fn validate_remote_path(field: &str, path: &Path) -> Result<String, ProviderError> {
    let s = path.display().to_string();
    if s.trim().is_empty() || s.contains('\0') || s.contains("..") {
        return Err(prod_invalid(field, format!("unsafe remote path `{s}`")));
    }
    Ok(s)
}

fn format_scp_host(ip: &str) -> String {
    if ip.contains(':') {
        format!("[{ip}]")
    } else {
        ip.to_owned()
    }
}

fn validate_host_ip(field: &str, ip: IpAddr) -> Result<(), ProviderError> {
    if ip.is_unspecified() {
        return Err(prod_invalid(
            field,
            format!("unspecified IP address `{ip}` is not allowed"),
        ));
    }
    Ok(())
}

// ============================================================================
// SelfHostedProvider (pre-provisioned bare-metal / VM multi-core cluster)
// ============================================================================

/// Specification of one pre-provisioned self-hosted server or client node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedHostSpec {
    /// Stable node identifier (e.g. `"prod-srv-0"`, `"prod-cli-0"`).
    pub id: String,
    /// Control-plane SSH IP address.
    pub ssh_host: IpAddr,
    /// Data-plane IP address used for workload traffic (e.g. 10G/25G internal NIC).
    pub data_ip: IpAddr,
    /// SSH login username (e.g. `"ubuntu"` or `"tokio-tune"`).
    pub ssh_user: String,
    /// SSH TCP port (default `22`).
    #[serde(default = "default_ssh_port")]
    pub ssh_port: u16,
    /// Optional client scenario label (e.g. `"lan"`, `"cross_az"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario: Option<String>,
    /// Optional explicit CPU affinity core indices on this host.
    #[serde(default)]
    pub allowed_cpus: Vec<usize>,
}

const fn default_ssh_port() -> u16 {
    22
}

impl SelfHostedHostSpec {
    /// Validate host identifiers, IPs, SSH username, and port.
    pub fn validate(&self, prefix: &str) -> Result<(), ProviderError> {
        validate_safe_identifier("id", &self.id)
            .map_err(|e| prod_invalid(format!("{prefix}.id"), e.to_string()))?;
        validate_safe_identifier("ssh_user", &self.ssh_user)
            .map_err(|e| prod_invalid(format!("{prefix}.ssh_user"), e.to_string()))?;
        validate_host_ip(&format!("{prefix}.ssh_host"), self.ssh_host)?;
        validate_host_ip(&format!("{prefix}.data_ip"), self.data_ip)?;
        if self.ssh_port == 0 {
            return Err(prod_invalid(
                format!("{prefix}.ssh_port"),
                "ssh_port must be >= 1",
            ));
        }
        if let Some(ref scen) = self.scenario {
            validate_safe_identifier("scenario", scen)
                .map_err(|e| prod_invalid(format!("{prefix}.scenario"), e.to_string()))?;
        }
        Ok(())
    }
}

/// Configuration for [`SelfHostedProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedProviderConfig {
    /// Pre-provisioned server host.
    pub server: SelfHostedHostSpec,
    /// Pre-provisioned client loadgen hosts (`>= 1`).
    pub clients: Vec<SelfHostedHostSpec>,
    /// Path to SSH private key used to connect to self-hosted nodes.
    pub private_key_path: PathBuf,
    /// Mandatory pinned `known_hosts` file for `StrictHostKeyChecking=yes`
    /// (zero TOFU allowed).
    pub known_hosts_path: PathBuf,
    /// Remote root directory under which per-run working directories are created
    /// and cleaned up on teardown (default `"/tmp/tokio-tune-runs"`).
    #[serde(default = "default_remote_work_root")]
    pub remote_work_root: PathBuf,
}

fn default_remote_work_root() -> PathBuf {
    PathBuf::from(DEFAULT_REMOTE_WORK_ROOT)
}

impl SelfHostedProviderConfig {
    /// Validate self-hosted cluster specs, key paths, and remote work root.
    pub fn validate(&self) -> Result<(), ProviderError> {
        self.server.validate("self_hosted.server")?;
        if self.clients.is_empty() {
            return Err(prod_invalid(
                "self_hosted.clients",
                "at least one self-hosted client node is required",
            ));
        }
        let mut ids = BTreeSet::new();
        ids.insert(self.server.id.as_str());
        for (idx, c) in self.clients.iter().enumerate() {
            c.validate(&format!("self_hosted.clients[{idx}]"))?;
            if !ids.insert(c.id.as_str()) {
                return Err(prod_invalid(
                    format!("self_hosted.clients[{idx}].id"),
                    format!("duplicate self-hosted node id `{}`", c.id),
                ));
            }
        }
        if self.private_key_path.as_os_str().is_empty() {
            return Err(prod_invalid(
                "self_hosted.private_key_path",
                "private_key_path must be non-empty",
            ));
        }
        if self.known_hosts_path.as_os_str().is_empty() {
            return Err(prod_invalid(
                "self_hosted.known_hosts_path",
                "known_hosts_path is required for StrictHostKeyChecking=yes",
            ));
        }
        let _ = validate_remote_path("self_hosted.remote_work_root", &self.remote_work_root)?;
        Ok(())
    }
}

/// [`Provider`] driving pre-provisioned multi-core bare-metal or VM hosts over
/// strict-host-key SSH (`docs/design.md` §9.5, §10.2).
pub struct SelfHostedProvider<R: CommandRunner = SystemCommandRunner> {
    runner: R,
    config: SelfHostedProviderConfig,
    active_runs: Mutex<BTreeSet<String>>,
}

impl SelfHostedProvider<SystemCommandRunner> {
    /// Construct a production [`SelfHostedProvider`] backed by [`SystemCommandRunner`].
    pub fn new(config: SelfHostedProviderConfig) -> Result<Self, ProviderError> {
        Self::with_runner(SystemCommandRunner, config)
    }
}

impl<R: CommandRunner> SelfHostedProvider<R> {
    /// Construct a [`SelfHostedProvider`] with an injected [`CommandRunner`].
    pub fn with_runner(runner: R, config: SelfHostedProviderConfig) -> Result<Self, ProviderError> {
        config.validate()?;
        Ok(Self {
            runner,
            config,
            active_runs: Mutex::new(BTreeSet::new()),
        })
    }

    /// Borrow the underlying [`CommandRunner`].
    #[must_use]
    pub fn runner(&self) -> &R {
        &self.runner
    }

    /// Borrow the validated [`SelfHostedProviderConfig`].
    #[must_use]
    pub fn config(&self) -> &SelfHostedProviderConfig {
        &self.config
    }

    fn host_spec_for(&self, node: &NodeHandle) -> Result<&SelfHostedHostSpec, ProviderError> {
        if self.config.server.id == node.id {
            return Ok(&self.config.server);
        }
        self.config
            .clients
            .iter()
            .find(|c| c.id == node.id)
            .ok_or_else(|| {
                prod_invalid(
                    "self_hosted.node",
                    format!("unknown self-hosted node id `{}`", node.id),
                )
            })
    }

    fn ssh_common_args(&self, port_flag: &str, port: u16) -> Vec<String> {
        vec![
            port_flag.to_owned(),
            port.to_string(),
            "-o".to_owned(),
            "StrictHostKeyChecking=yes".to_owned(),
            "-o".to_owned(),
            format!(
                "UserKnownHostsFile={}",
                self.config.known_hosts_path.display()
            ),
            "-o".to_owned(),
            "IdentitiesOnly=yes".to_owned(),
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
            "-o".to_owned(),
            "ConnectTimeout=15".to_owned(),
            "-i".to_owned(),
            self.config.private_key_path.display().to_string(),
        ]
    }

    fn run_dir_for(&self, run_id: &str) -> PathBuf {
        self.config.remote_work_root.join(run_id)
    }

    fn make_handle(
        &self,
        spec: &SelfHostedHostSpec,
        role: NodeRole,
        run_id: &str,
        fallback_cpus: &[usize],
    ) -> NodeHandle {
        let mut meta = BTreeMap::new();
        meta.insert("provider".to_owned(), "self-hosted".to_owned());
        meta.insert("ssh_host".to_owned(), spec.ssh_host.to_string());
        meta.insert("ssh_port".to_owned(), spec.ssh_port.to_string());
        meta.insert("ssh_user".to_owned(), spec.ssh_user.clone());
        meta.insert("data_ip".to_owned(), spec.data_ip.to_string());
        meta.insert(
            "work_dir".to_owned(),
            self.run_dir_for(run_id).display().to_string(),
        );
        if role == NodeRole::Client {
            meta.insert(
                "target_server_ip".to_owned(),
                self.config.server.data_ip.to_string(),
            );
            if let Some(ref scen) = spec.scenario {
                meta.insert("scenario".to_owned(), scen.clone());
            }
        }
        let cpus = if spec.allowed_cpus.is_empty() {
            fallback_cpus.to_vec()
        } else {
            spec.allowed_cpus.clone()
        };
        NodeHandle {
            id: spec.id.clone(),
            role,
            address: spec.data_ip.to_string(),
            namespace: None,
            interface: None,
            allowed_cpus: cpus,
            metadata: meta,
        }
    }
}

impl<R: CommandRunner> Provider for SelfHostedProvider<R> {
    fn name(&self) -> &'static str {
        "self-hosted"
    }

    fn provision(&self, topology: &TopologySpec) -> Result<ProvisionedNodes, ProviderError> {
        topology.validate()?;
        let server_handle = self.make_handle(
            &self.config.server,
            NodeRole::Server,
            &topology.run_id,
            &topology.server_cpus,
        );
        let client_handles: Vec<NodeHandle> = self
            .config
            .clients
            .iter()
            .map(|c| self.make_handle(c, NodeRole::Client, &topology.run_id, &topology.client_cpus))
            .collect();

        let run_dir = self.run_dir_for(&topology.run_id);
        let run_dir_str = validate_remote_path("self_hosted.run_dir", &run_dir)?;

        // Prepare isolated per-run workspace on server + all clients; clean up
        // already-initialized hosts on any error.
        let mut prepared: Vec<&NodeHandle> = Vec::with_capacity(1 + client_handles.len());
        let all_nodes: Vec<&NodeHandle> = std::iter::once(&server_handle)
            .chain(client_handles.iter())
            .collect();

        for node in all_nodes {
            let req = ExecRequest::new("mkdir").args(["-p", "-m", "0700", &run_dir_str]);
            match self.exec(node, &req) {
                Ok(out) if out.is_success() => {
                    prepared.push(node);
                }
                Ok(out) => {
                    for prev in prepared.into_iter().rev() {
                        let _ =
                            self.exec(prev, &ExecRequest::new("rm").args(["-rf", &run_dir_str]));
                    }
                    return Err(ProviderError::CommandFailed {
                        program: "ssh(mkdir)".to_owned(),
                        args: vec![node.id.clone(), run_dir_str],
                        exit_code: out.exit_code,
                        stderr: out.stderr.trim().to_owned(),
                    });
                }
                Err(err) => {
                    for prev in prepared.into_iter().rev() {
                        let _ =
                            self.exec(prev, &ExecRequest::new("rm").args(["-rf", &run_dir_str]));
                    }
                    return Err(err);
                }
            }
        }

        if let Ok(mut guard) = self.active_runs.lock() {
            guard.insert(topology.run_id.clone());
        }

        Ok(ProvisionedNodes {
            run_id: topology.run_id.clone(),
            server: server_handle,
            clients: client_handles,
            router: None,
        })
    }

    fn fingerprint(&self, node: &NodeHandle) -> Result<HostFingerprint, ProviderError> {
        let script = r#"echo "ARCH=$(uname -m)"; echo "CPUS=$(nproc)"; echo "KERNEL=$(cat /proc/sys/kernel/osrelease)"; echo "VENDOR=$(awk -F': *' '/^vendor_id/{print $2; exit}' /proc/cpuinfo)"; echo "MODEL=$(awk -F': *' '/^model name/{print $2; exit}' /proc/cpuinfo)"; echo "NUMA=$(ls -d /sys/devices/system/node/node[0-9]* 2>/dev/null | wc -l)"; echo "L3=$(cat /sys/devices/system/cpu/cpu0/cache/index3/size 2>/dev/null || true)""#;
        let out = self.exec(node, &ExecRequest::new("sh").args(["-c", script]))?;
        if !out.is_success() {
            return Err(ProviderError::CommandFailed {
                program: "ssh(fingerprint)".to_owned(),
                args: vec![node.id.clone()],
                exit_code: out.exit_code,
                stderr: out.stderr.trim().to_owned(),
            });
        }
        parse_remote_fingerprint(&out.stdout)
    }

    fn exec(&self, node: &NodeHandle, cmd: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        cmd.validate()?;
        let spec = self.host_spec_for(node)?;
        let remote_cmd = build_posix_remote_command(cmd);
        let mut args = self.ssh_common_args("-p", spec.ssh_port);
        args.push(format!("{}@{}", spec.ssh_user, spec.ssh_host));
        args.push("--".to_owned());
        args.push(remote_cmd);
        let req = ExecRequest::new("ssh")
            .args(args)
            .timeout(cmd.timeout.unwrap_or(DEFAULT_SSH_TIMEOUT));
        self.runner.run(&req)
    }

    fn push(&self, node: &NodeHandle, files: &[FileTransfer]) -> Result<(), ProviderError> {
        let spec = self.host_spec_for(node)?;
        let host_str = spec.ssh_host.to_string();
        let scp_host = format_scp_host(&host_str);
        for transfer in files {
            let remote_str = validate_remote_path("push.remote_path", &transfer.remote_path)?;
            let mut args = self.ssh_common_args("-P", spec.ssh_port);
            args.push(transfer.local_path.display().to_string());
            args.push(format!("{}@{scp_host}:{remote_str}", spec.ssh_user));
            let req = ExecRequest::new("scp")
                .args(args)
                .timeout(DEFAULT_SSH_TIMEOUT);
            let out = self.runner.run(&req)?;
            if !out.is_success() {
                return Err(ProviderError::CommandFailed {
                    program: "scp".to_owned(),
                    args: req.args,
                    exit_code: out.exit_code,
                    stderr: out.stderr.trim().to_owned(),
                });
            }
            if transfer.executable {
                let chmod_out =
                    self.exec(node, &ExecRequest::new("chmod").args(["0755", &remote_str]))?;
                if !chmod_out.is_success() {
                    return Err(ProviderError::CommandFailed {
                        program: "chmod".to_owned(),
                        args: vec!["0755".to_owned(), remote_str],
                        exit_code: chmod_out.exit_code,
                        stderr: chmod_out.stderr.trim().to_owned(),
                    });
                }
            }
        }
        Ok(())
    }

    fn teardown(&self, run_id: &str) -> Result<(), ProviderError> {
        validate_safe_identifier("run_id", run_id)
            .map_err(|e| prod_invalid("run_id", e.to_string()))?;
        if let Ok(mut guard) = self.active_runs.lock() {
            guard.remove(run_id);
        }
        let run_dir = self.run_dir_for(run_id);
        let run_dir_str = validate_remote_path("self_hosted.run_dir", &run_dir)?;

        let server_handle = self.make_handle(&self.config.server, NodeRole::Server, run_id, &[]);
        let client_handles: Vec<NodeHandle> = self
            .config
            .clients
            .iter()
            .map(|c| self.make_handle(c, NodeRole::Client, run_id, &[]))
            .collect();

        let mut errs = Vec::new();
        for node in std::iter::once(&server_handle).chain(client_handles.iter()) {
            let rm_req = ExecRequest::new("rm").args(["-rf", &run_dir_str]);
            match self.exec(node, &rm_req) {
                Ok(out) if out.is_success() => {}
                Ok(out) => errs.push(format!(
                    "{}: rm failed (exit {}): {}",
                    node.id,
                    out.exit_code,
                    out.stderr.trim()
                )),
                Err(e) => errs.push(format!("{}: {e}", node.id)),
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(ProviderError::Telemetry {
                reason: format!(
                    "self-hosted teardown workspace cleanup failures for `{run_id}`: {}",
                    errs.join("; ")
                ),
            })
        }
    }

    fn estimate_cost(
        &self,
        _topology: &TopologySpec,
        _duration: Duration,
    ) -> Result<CostEstimate, ProviderError> {
        Ok(CostEstimate::free(
            "self-hosted pre-provisioned infrastructure ($0 marginal cloud spend)",
        ))
    }
}

// ============================================================================
// Ec2Api + AwsCliEc2Client + Ec2Provider (ephemeral multi-core AWS EC2 hosts)
// ============================================================================

/// Creation request for one ephemeral EC2 instance (`ec2:RunInstances`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ec2RunInstanceRequest {
    /// AWS region (e.g. `"us-east-1"`).
    pub region: String,
    /// AMI ID (e.g. `"ami-0123456789abcdef0"`).
    pub ami_id: String,
    /// EC2 instance type (e.g. `"c7i.4xlarge"`, `"c7g.4xlarge"`).
    pub instance_type: String,
    /// Target VPC subnet ID (`"subnet-..."`).
    pub subnet_id: String,
    /// Strictly scoped VPC security group IDs (`"sg-..."`).
    pub security_group_ids: Vec<String>,
    /// Optional EC2 placement group (e.g. Cluster placement group for multi-core LAN).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement_group: Option<String>,
    /// Cloud-init `user-data` injecting ephemeral Ed25519 client + host SSH keys.
    pub user_data: String,
    /// Creation-time resource tags (`tokio-tune=true`, `run_id`, `role`, `expires_at`).
    pub tags: BTreeMap<String, String>,
}

impl Ec2RunInstanceRequest {
    /// Validate EC2 launch parameters and mandatory creation-time tags.
    pub fn validate(&self) -> Result<(), ProviderError> {
        validate_safe_identifier("region", &self.region)
            .map_err(|e| prod_invalid("ec2.region", e.to_string()))?;
        validate_safe_identifier("ami_id", &self.ami_id)
            .map_err(|e| prod_invalid("ec2.ami_id", e.to_string()))?;
        validate_safe_identifier("instance_type", &self.instance_type)
            .map_err(|e| prod_invalid("ec2.instance_type", e.to_string()))?;
        validate_safe_identifier("subnet_id", &self.subnet_id)
            .map_err(|e| prod_invalid("ec2.subnet_id", e.to_string()))?;
        if self.security_group_ids.is_empty() {
            return Err(prod_invalid(
                "ec2.security_group_ids",
                "at least one VPC security group ID is required",
            ));
        }
        for sg in &self.security_group_ids {
            validate_safe_identifier("security_group_id", sg)
                .map_err(|e| prod_invalid("ec2.security_group_ids", e.to_string()))?;
        }
        if let Some(ref pg) = self.placement_group {
            validate_safe_identifier("placement_group", pg)
                .map_err(|e| prod_invalid("ec2.placement_group", e.to_string()))?;
        }
        if self.tags.get("tokio-tune").map(String::as_str) != Some("true") {
            return Err(prod_invalid(
                "ec2.tags",
                "EC2 creation-time tags must include `tokio-tune=true`",
            ));
        }
        for req_key in ["run_id", "role", "expires_at"] {
            if self.tags.get(req_key).is_none_or(|v| v.trim().is_empty()) {
                return Err(prod_invalid(
                    "ec2.tags",
                    format!("EC2 creation-time tags missing required key `{req_key}`"),
                ));
            }
        }
        Ok(())
    }
}

/// EC2 instance status returned by `ec2:DescribeInstances`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ec2InstanceInfo {
    /// EC2 instance ID (`"i-..."`).
    pub instance_id: String,
    /// AWS region.
    pub region: String,
    /// EC2 instance type.
    pub instance_type: String,
    /// Lifecycle state name (`"pending"`, `"running"`, `"shutting-down"`, `"terminated"`, etc.).
    pub state: String,
    /// Private VPC IPv4 address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_ip: Option<String>,
    /// Public IPv4 address (if assigned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    /// Attached EC2 resource tags.
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

/// Abstraction over the AWS EC2 control plane enabling deterministic mocked
/// tests without live AWS credentials.
///
/// Deliberately omits `StopInstances` so ephemeral benchmark hosts are ALWAYS
/// permanently terminated (`TerminateInstances`).
pub trait Ec2Api: Send + Sync {
    /// Launch one EC2 instance with creation-time tags and `user-data`.
    fn run_instance(&self, req: &Ec2RunInstanceRequest) -> Result<String, ProviderError>;

    /// Describe one EC2 instance by ID.
    fn describe_instance(
        &self,
        region: &str,
        instance_id: &str,
    ) -> Result<Ec2InstanceInfo, ProviderError>;

    /// Describe all `tokio-tune=true` instances in `region` matching `run_id`.
    fn describe_instances_by_run(
        &self,
        region: &str,
        run_id: &str,
    ) -> Result<Vec<Ec2InstanceInfo>, ProviderError>;

    /// Permanently terminate `instance_ids` in `region` (never stop).
    fn terminate_instances(
        &self,
        region: &str,
        instance_ids: &[String],
    ) -> Result<(), ProviderError>;

    /// Query hourly USD price for `instance_type` in `region`.
    fn get_hourly_price_usd(&self, region: &str, instance_type: &str)
    -> Result<f64, ProviderError>;
}

/// Production [`Ec2Api`] backed by explicit-argv `aws ec2` invocations via
/// [`CommandRunner`] (consumes OIDC credentials; zero shell interpolation).
#[derive(Debug, Clone)]
pub struct AwsCliEc2Client<R: CommandRunner = SystemCommandRunner> {
    runner: R,
    aws_bin: String,
    timeout: Duration,
    hourly_rates_usd: BTreeMap<String, f64>,
}

impl AwsCliEc2Client<SystemCommandRunner> {
    /// Create an AWS CLI EC2 client using `aws` on `PATH`.
    #[must_use]
    pub fn new(hourly_rates_usd: BTreeMap<String, f64>) -> Self {
        Self::with_runner(SystemCommandRunner, hourly_rates_usd)
    }
}

impl<R: CommandRunner> AwsCliEc2Client<R> {
    /// Create an AWS CLI EC2 client backed by a custom [`CommandRunner`].
    #[must_use]
    pub fn with_runner(runner: R, hourly_rates_usd: BTreeMap<String, f64>) -> Self {
        Self {
            runner,
            aws_bin: "aws".to_owned(),
            timeout: DEFAULT_EC2_AWS_TIMEOUT,
            hourly_rates_usd,
        }
    }

    fn run_aws_json(&self, mut args: Vec<String>) -> Result<serde_json::Value, ProviderError> {
        args.push("--output".to_owned());
        args.push("json".to_owned());
        args.push("--no-cli-pager".to_owned());
        let req = ExecRequest::new(&self.aws_bin)
            .args(args)
            .timeout(self.timeout);
        let out = self.runner.run(&req)?;
        if !out.is_success() {
            return Err(ProviderError::CommandFailed {
                program: self.aws_bin.clone(),
                args: req.args,
                exit_code: out.exit_code,
                stderr: out.stderr.trim().to_owned(),
            });
        }
        if out.stdout.trim().is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_str(&out.stdout).map_err(|e| ProviderError::Telemetry {
            reason: format!("failed to parse AWS EC2 JSON output: {e}"),
        })
    }
}

impl<R: CommandRunner> Ec2Api for AwsCliEc2Client<R> {
    fn run_instance(&self, req: &Ec2RunInstanceRequest) -> Result<String, ProviderError> {
        req.validate()?;
        let tag_items: Vec<serde_json::Value> = req
            .tags
            .iter()
            .map(|(k, v)| serde_json::json!({"Key": k, "Value": v}))
            .collect();
        let tag_spec = serde_json::json!([
            {
                "ResourceType": "instance",
                "Tags": tag_items
            }
        ])
        .to_string();

        let mut args = vec![
            "ec2".to_owned(),
            "run-instances".to_owned(),
            "--region".to_owned(),
            req.region.clone(),
            "--image-id".to_owned(),
            req.ami_id.clone(),
            "--instance-type".to_owned(),
            req.instance_type.clone(),
            "--subnet-id".to_owned(),
            req.subnet_id.clone(),
            "--count".to_owned(),
            "1".to_owned(),
            "--user-data".to_owned(),
            req.user_data.clone(),
            "--tag-specifications".to_owned(),
            tag_spec,
            "--security-group-ids".to_owned(),
        ];
        args.extend(req.security_group_ids.iter().cloned());
        if let Some(ref pg) = req.placement_group {
            args.push("--placement".to_owned());
            args.push(format!("GroupName={pg}"));
        }

        let val = self.run_aws_json(args)?;
        parse_ec2_run_instance_id(&val)
    }

    fn describe_instance(
        &self,
        region: &str,
        instance_id: &str,
    ) -> Result<Ec2InstanceInfo, ProviderError> {
        validate_safe_identifier("region", region)
            .map_err(|e| prod_invalid("ec2.region", e.to_string()))?;
        validate_safe_identifier("instance_id", instance_id)
            .map_err(|e| prod_invalid("ec2.instance_id", e.to_string()))?;
        let val = self.run_aws_json(vec![
            "ec2".to_owned(),
            "describe-instances".to_owned(),
            "--region".to_owned(),
            region.to_owned(),
            "--instance-ids".to_owned(),
            instance_id.to_owned(),
        ])?;
        parse_ec2_instances_json(region, &val)?
            .into_iter()
            .next()
            .ok_or_else(|| ProviderError::Telemetry {
                reason: format!("EC2 instance `{instance_id}` not found in `{region}`"),
            })
    }

    fn describe_instances_by_run(
        &self,
        region: &str,
        run_id: &str,
    ) -> Result<Vec<Ec2InstanceInfo>, ProviderError> {
        validate_safe_identifier("region", region)
            .map_err(|e| prod_invalid("ec2.region", e.to_string()))?;
        validate_safe_identifier("run_id", run_id)
            .map_err(|e| prod_invalid("ec2.run_id", e.to_string()))?;
        let val = self.run_aws_json(vec![
            "ec2".to_owned(),
            "describe-instances".to_owned(),
            "--region".to_owned(),
            region.to_owned(),
            "--filters".to_owned(),
            "Name=tag:tokio-tune,Values=true".to_owned(),
            format!("Name=tag:run_id,Values={run_id}"),
        ])?;
        parse_ec2_instances_json(region, &val)
    }

    fn terminate_instances(
        &self,
        region: &str,
        instance_ids: &[String],
    ) -> Result<(), ProviderError> {
        validate_safe_identifier("region", region)
            .map_err(|e| prod_invalid("ec2.region", e.to_string()))?;
        if instance_ids.is_empty() {
            return Ok(());
        }
        let mut args = vec![
            "ec2".to_owned(),
            "terminate-instances".to_owned(),
            "--region".to_owned(),
            region.to_owned(),
            "--instance-ids".to_owned(),
        ];
        for id in instance_ids {
            validate_safe_identifier("instance_id", id)
                .map_err(|e| prod_invalid("ec2.instance_id", e.to_string()))?;
            args.push(id.clone());
        }
        let _ = self.run_aws_json(args)?;
        Ok(())
    }

    fn get_hourly_price_usd(
        &self,
        region: &str,
        instance_type: &str,
    ) -> Result<f64, ProviderError> {
        let rate = self
            .hourly_rates_usd
            .get(instance_type)
            .copied()
            .ok_or_else(|| {
                prod_invalid(
                    "ec2.pricing",
                    format!("missing hourly USD rate for EC2 instance type `{instance_type}` in `{region}`"),
                )
            })?;
        if !rate.is_finite() || rate <= 0.0 {
            return Err(prod_invalid(
                "ec2.pricing",
                format!("invalid hourly USD rate {rate} for `{instance_type}`"),
            ));
        }
        Ok(rate)
    }
}

/// Parse `aws ec2 run-instances` JSON output for the launched `InstanceId`.
pub fn parse_ec2_run_instance_id(val: &serde_json::Value) -> Result<String, ProviderError> {
    val.get("Instances")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|i| i.get("InstanceId"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| ProviderError::Telemetry {
            reason: "AWS `ec2 run-instances` JSON missing `Instances[0].InstanceId`".to_owned(),
        })
}

/// Parse `aws ec2 describe-instances` JSON output into [`Ec2InstanceInfo`] records.
pub fn parse_ec2_instances_json(
    region: &str,
    val: &serde_json::Value,
) -> Result<Vec<Ec2InstanceInfo>, ProviderError> {
    let reservations = val
        .get("Reservations")
        .and_then(|v| v.as_array())
        .ok_or_else(|| ProviderError::Telemetry {
            reason: "AWS `ec2 describe-instances` JSON missing `Reservations` array".to_owned(),
        })?;
    let mut out = Vec::new();
    for res in reservations {
        if let Some(instances) = res.get("Instances").and_then(|v| v.as_array()) {
            for item in instances {
                let Some(instance_id) = item.get("InstanceId").and_then(|v| v.as_str()) else {
                    continue;
                };
                let instance_type = item
                    .get("InstanceType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let state = item
                    .get("State")
                    .and_then(|s| s.get("Name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_owned();
                let private_ip = item
                    .get("PrivateIpAddress")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                let public_ip = item
                    .get("PublicIpAddress")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                let mut tags = BTreeMap::new();
                if let Some(tarr) = item.get("Tags").and_then(|v| v.as_array()) {
                    for t in tarr {
                        if let Some(k) = t.get("Key").and_then(|v| v.as_str()) {
                            let v = t.get("Value").and_then(|v| v.as_str()).unwrap_or("");
                            tags.insert(k.to_owned(), v.to_owned());
                        }
                    }
                }
                out.push(Ec2InstanceInfo {
                    instance_id: instance_id.to_owned(),
                    region: region.to_owned(),
                    instance_type,
                    state,
                    private_ip,
                    public_ip,
                    tags,
                });
            }
        }
    }
    Ok(out)
}

/// Runtime configuration for [`Ec2Provider`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ec2ProviderConfig {
    /// AWS region (e.g. `"us-east-1"`).
    pub region: String,
    /// AMI ID (`"ami-..."`).
    pub ami_id: String,
    /// Target VPC subnet ID (`"subnet-..."`).
    pub subnet_id: String,
    /// Strictly scoped VPC security group IDs (`"sg-..."`).
    pub security_group_ids: Vec<String>,
    /// Production-shaped server instance type (e.g. `"c7i.4xlarge"`).
    pub server_instance_type: String,
    /// Client loadgen instance type (e.g. `"c7i.2xlarge"`).
    pub client_instance_type: String,
    /// Number of client loadgen instances (`>= 1`).
    pub client_count: usize,
    /// Optional EC2 placement group (e.g. Cluster placement group).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement_group: Option<String>,
    /// SSH login username (default `"ubuntu"`).
    pub ssh_user: String,
    /// If `true`, connect SSH to VPC `private_ip` (for VPC-hosted runners);
    /// otherwise connect SSH to `public_ip`.
    pub use_private_ip_for_ssh: bool,
    /// Preflight cost cap in USD; `provision` aborts BEFORE `RunInstances` if exceeded.
    pub budget_usd: f64,
    /// Instance TTL used for `expires_at` tag and orphan-exposure budgeting.
    pub ttl: Duration,
    /// Maximum polling attempts waiting for EC2 instances to reach `running`.
    pub ready_max_polls: usize,
    /// Delay between readiness polls.
    pub ready_poll_interval: Duration,
}

impl Ec2ProviderConfig {
    /// Validate EC2 provider settings.
    pub fn validate(&self) -> Result<(), ProviderError> {
        validate_safe_identifier("region", &self.region)
            .map_err(|e| prod_invalid("ec2.region", e.to_string()))?;
        validate_safe_identifier("ami_id", &self.ami_id)
            .map_err(|e| prod_invalid("ec2.ami_id", e.to_string()))?;
        validate_safe_identifier("subnet_id", &self.subnet_id)
            .map_err(|e| prod_invalid("ec2.subnet_id", e.to_string()))?;
        validate_safe_identifier("server_instance_type", &self.server_instance_type)
            .map_err(|e| prod_invalid("ec2.server_instance_type", e.to_string()))?;
        validate_safe_identifier("client_instance_type", &self.client_instance_type)
            .map_err(|e| prod_invalid("ec2.client_instance_type", e.to_string()))?;
        validate_safe_identifier("ssh_user", &self.ssh_user)
            .map_err(|e| prod_invalid("ec2.ssh_user", e.to_string()))?;
        if self.security_group_ids.is_empty() {
            return Err(prod_invalid(
                "ec2.security_group_ids",
                "at least one security group ID is required",
            ));
        }
        if self.client_count == 0 {
            return Err(prod_invalid(
                "ec2.client_count",
                "client_count must be >= 1",
            ));
        }
        if !self.budget_usd.is_finite() || self.budget_usd <= 0.0 {
            return Err(prod_invalid(
                "ec2.budget_usd",
                format!("budget_usd must be finite and > 0, got {}", self.budget_usd),
            ));
        }
        if self.ttl < Duration::from_secs(3600) {
            return Err(prod_invalid("ec2.ttl", "ttl must be >= 1h"));
        }
        Ok(())
    }
}

/// Ephemeral AWS EC2 [`Provider`] for multi-core production-shaped confirmation
/// (`docs/design.md` §9.5, §10.2).
pub struct Ec2Provider<A: Ec2Api, R: CommandRunner = SystemCommandRunner> {
    api: A,
    runner: R,
    config: Ec2ProviderConfig,
    ssh_keys: EphemeralSshKeys,
    tracked: Mutex<BTreeMap<String, Vec<String>>>,
}

impl<A: Ec2Api, R: CommandRunner> Ec2Provider<A, R> {
    /// Construct an [`Ec2Provider`] with pre-constructed [`EphemeralSshKeys`].
    pub fn with_ssh_keys(
        api: A,
        runner: R,
        config: Ec2ProviderConfig,
        ssh_keys: EphemeralSshKeys,
    ) -> Result<Self, ProviderError> {
        config.validate()?;
        Ok(Self {
            api,
            runner,
            config,
            ssh_keys,
            tracked: Mutex::new(BTreeMap::new()),
        })
    }

    /// Borrow the underlying [`Ec2Api`].
    #[must_use]
    pub fn api(&self) -> &A {
        &self.api
    }

    /// Borrow the underlying [`CommandRunner`].
    #[must_use]
    pub fn runner(&self) -> &R {
        &self.runner
    }

    /// Borrow the ephemeral SSH key material manager.
    #[must_use]
    pub fn ssh_keys(&self) -> &EphemeralSshKeys {
        &self.ssh_keys
    }

    fn ssh_common_args(&self) -> Vec<String> {
        vec![
            "-o".to_owned(),
            "StrictHostKeyChecking=yes".to_owned(),
            "-o".to_owned(),
            format!(
                "UserKnownHostsFile={}",
                self.ssh_keys.known_hosts_path().display()
            ),
            "-o".to_owned(),
            "IdentitiesOnly=yes".to_owned(),
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
            "-o".to_owned(),
            "ConnectTimeout=15".to_owned(),
            "-i".to_owned(),
            self.ssh_keys
                .client_private_key_path()
                .display()
                .to_string(),
        ]
    }

    fn wait_instance_running(&self, instance_id: &str) -> Result<Ec2InstanceInfo, ProviderError> {
        let polls = self.config.ready_max_polls.max(1);
        for attempt in 0..polls {
            let info = self
                .api
                .describe_instance(&self.config.region, instance_id)?;
            let has_ssh_ip = if self.config.use_private_ip_for_ssh {
                info.private_ip.is_some()
            } else {
                info.public_ip.is_some()
            };
            if info.state.eq_ignore_ascii_case("running") && has_ssh_ip && info.private_ip.is_some()
            {
                return Ok(info);
            }
            if matches!(
                info.state.to_ascii_lowercase().as_str(),
                "shutting-down" | "terminated" | "stopping" | "stopped"
            ) {
                return Err(ProviderError::Telemetry {
                    reason: format!(
                        "EC2 instance `{instance_id}` entered terminal state `{}`",
                        info.state
                    ),
                });
            }
            if attempt + 1 < polls && !self.config.ready_poll_interval.is_zero() {
                std::thread::sleep(self.config.ready_poll_interval);
            }
        }
        Err(ProviderError::Timeout {
            command: format!("wait EC2 instance `{instance_id}` running"),
            timeout: self.config.ready_poll_interval.saturating_mul(polls as u32),
        })
    }

    fn ssh_target_ip(node: &NodeHandle) -> Result<&str, ProviderError> {
        let ip = node
            .metadata
            .get("ssh_ip")
            .map(String::as_str)
            .unwrap_or(node.address.as_str());
        let _: IpAddr = ip
            .parse()
            .map_err(|_| prod_invalid("ec2.ssh_ip", format!("invalid SSH IP `{ip}`")))?;
        Ok(ip)
    }
}

impl<A: Ec2Api, R: CommandRunner> Provider for Ec2Provider<A, R> {
    fn name(&self) -> &'static str {
        "ec2"
    }

    fn provision(&self, topology: &TopologySpec) -> Result<ProvisionedNodes, ProviderError> {
        topology.validate()?;

        // 1. Preflight cost gate BEFORE any RunInstances call.
        let est = self.estimate_cost(topology, Duration::from_secs(3600))?;
        if !est.estimated_usd.is_finite() || est.estimated_usd > self.config.budget_usd + 1e-9 {
            return Err(prod_invalid(
                "ec2.budget_usd",
                format!(
                    "estimated EC2 worst-case cost ${:.2} exceeds budget_usd ${:.2}; aborting before RunInstances",
                    est.estimated_usd, self.config.budget_usd
                ),
            ));
        }

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(1_700_000_000);
        let expires_at = now_secs.saturating_add(self.config.ttl.as_secs() as i64);
        let user_data = self.ssh_keys.build_user_data(&self.config.ssh_user)?;

        let make_tags = |role: &str| {
            let mut m = BTreeMap::new();
            m.insert("tokio-tune".to_owned(), "true".to_owned());
            m.insert("run_id".to_owned(), topology.run_id.clone());
            m.insert("role".to_owned(), role.to_owned());
            m.insert("expires_at".to_owned(), expires_at.to_string());
            m
        };

        let mut launched_ids: Vec<String> = Vec::with_capacity(1 + self.config.client_count);

        let result: Result<ProvisionedNodes, ProviderError> = (|| {
            // Launch server instance.
            let srv_id = self.api.run_instance(&Ec2RunInstanceRequest {
                region: self.config.region.clone(),
                ami_id: self.config.ami_id.clone(),
                instance_type: self.config.server_instance_type.clone(),
                subnet_id: self.config.subnet_id.clone(),
                security_group_ids: self.config.security_group_ids.clone(),
                placement_group: self.config.placement_group.clone(),
                user_data: user_data.clone(),
                tags: make_tags("server"),
            })?;
            launched_ids.push(srv_id.clone());

            // Launch client instances.
            let mut client_ids = Vec::with_capacity(self.config.client_count);
            for idx in 0..self.config.client_count {
                let cid = self.api.run_instance(&Ec2RunInstanceRequest {
                    region: self.config.region.clone(),
                    ami_id: self.config.ami_id.clone(),
                    instance_type: self.config.client_instance_type.clone(),
                    subnet_id: self.config.subnet_id.clone(),
                    security_group_ids: self.config.security_group_ids.clone(),
                    placement_group: self.config.placement_group.clone(),
                    user_data: user_data.clone(),
                    tags: make_tags(&format!("client-{idx}")),
                })?;
                launched_ids.push(cid.clone());
                client_ids.push(cid);
            }

            // Wait for running + IPs and pin ephemeral host key in known_hosts.
            let srv_info = self.wait_instance_running(&srv_id)?;
            let srv_priv = srv_info.private_ip.clone().expect("checked in wait");
            let srv_ssh = if self.config.use_private_ip_for_ssh {
                srv_priv.clone()
            } else {
                srv_info.public_ip.clone().expect("checked in wait")
            };
            self.ssh_keys.add_known_host(&srv_ssh)?;

            let mut srv_meta = BTreeMap::new();
            srv_meta.insert("provider".to_owned(), "ec2".to_owned());
            srv_meta.insert("region".to_owned(), self.config.region.clone());
            srv_meta.insert("instance_type".to_owned(), srv_info.instance_type.clone());
            srv_meta.insert("ssh_ip".to_owned(), srv_ssh);
            srv_meta.insert("private_ip".to_owned(), srv_priv.clone());
            if let Some(ref pub_ip) = srv_info.public_ip {
                srv_meta.insert("public_ip".to_owned(), pub_ip.clone());
            }

            let server_handle = NodeHandle {
                id: srv_id,
                role: NodeRole::Server,
                address: srv_priv.clone(),
                namespace: None,
                interface: None,
                allowed_cpus: topology.server_cpus.clone(),
                metadata: srv_meta,
            };

            let mut client_handles = Vec::with_capacity(client_ids.len());
            for cid in client_ids {
                let c_info = self.wait_instance_running(&cid)?;
                let c_priv = c_info.private_ip.clone().expect("checked in wait");
                let c_ssh = if self.config.use_private_ip_for_ssh {
                    c_priv.clone()
                } else {
                    c_info.public_ip.clone().expect("checked in wait")
                };
                self.ssh_keys.add_known_host(&c_ssh)?;

                let mut c_meta = BTreeMap::new();
                c_meta.insert("provider".to_owned(), "ec2".to_owned());
                c_meta.insert("region".to_owned(), self.config.region.clone());
                c_meta.insert("instance_type".to_owned(), c_info.instance_type.clone());
                c_meta.insert("ssh_ip".to_owned(), c_ssh);
                c_meta.insert("private_ip".to_owned(), c_priv.clone());
                c_meta.insert("target_server_ip".to_owned(), srv_priv.clone());
                client_handles.push(NodeHandle {
                    id: cid,
                    role: NodeRole::Client,
                    address: c_priv,
                    namespace: None,
                    interface: None,
                    allowed_cpus: topology.client_cpus.clone(),
                    metadata: c_meta,
                });
            }

            if let Ok(mut guard) = self.tracked.lock() {
                guard.insert(topology.run_id.clone(), launched_ids.clone());
            }

            Ok(ProvisionedNodes {
                run_id: topology.run_id.clone(),
                server: server_handle,
                clients: client_handles,
                router: None,
            })
        })();

        if let Err(err) = result {
            if !launched_ids.is_empty()
                && let Err(term_err) = self
                    .api
                    .terminate_instances(&self.config.region, &launched_ids)
            {
                return Err(ProviderError::Telemetry {
                    reason: format!(
                        "{err}; error-path TerminateInstances cleanup also failed: {term_err}"
                    ),
                });
            }
            return Err(err);
        }
        result
    }

    fn fingerprint(&self, node: &NodeHandle) -> Result<HostFingerprint, ProviderError> {
        let script = r#"echo "ARCH=$(uname -m)"; echo "CPUS=$(nproc)"; echo "KERNEL=$(cat /proc/sys/kernel/osrelease)"; echo "VENDOR=$(awk -F': *' '/^vendor_id/{print $2; exit}' /proc/cpuinfo)"; echo "MODEL=$(awk -F': *' '/^model name/{print $2; exit}' /proc/cpuinfo)"; echo "NUMA=$(ls -d /sys/devices/system/node/node[0-9]* 2>/dev/null | wc -l)"; echo "L3=$(cat /sys/devices/system/cpu/cpu0/cache/index3/size 2>/dev/null || true)""#;
        let out = self.exec(node, &ExecRequest::new("sh").args(["-c", script]))?;
        if !out.is_success() {
            return Err(ProviderError::CommandFailed {
                program: "ssh(fingerprint)".to_owned(),
                args: vec![node.id.clone()],
                exit_code: out.exit_code,
                stderr: out.stderr.trim().to_owned(),
            });
        }
        parse_remote_fingerprint(&out.stdout)
    }

    fn exec(&self, node: &NodeHandle, cmd: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        cmd.validate()?;
        let ip = Self::ssh_target_ip(node)?;
        let remote_cmd = build_posix_remote_command(cmd);
        let mut args = self.ssh_common_args();
        args.push(format!("{}@{ip}", self.config.ssh_user));
        args.push("--".to_owned());
        args.push(remote_cmd);
        let req = ExecRequest::new("ssh")
            .args(args)
            .timeout(cmd.timeout.unwrap_or(DEFAULT_SSH_TIMEOUT));
        self.runner.run(&req)
    }

    fn push(&self, node: &NodeHandle, files: &[FileTransfer]) -> Result<(), ProviderError> {
        let ip = Self::ssh_target_ip(node)?;
        let scp_host = format_scp_host(ip);
        for transfer in files {
            let remote_str = validate_remote_path("push.remote_path", &transfer.remote_path)?;
            let mut args = self.ssh_common_args();
            args.push(transfer.local_path.display().to_string());
            args.push(format!("{}@{scp_host}:{remote_str}", self.config.ssh_user));
            let req = ExecRequest::new("scp")
                .args(args)
                .timeout(DEFAULT_SSH_TIMEOUT);
            let out = self.runner.run(&req)?;
            if !out.is_success() {
                return Err(ProviderError::CommandFailed {
                    program: "scp".to_owned(),
                    args: req.args,
                    exit_code: out.exit_code,
                    stderr: out.stderr.trim().to_owned(),
                });
            }
            if transfer.executable {
                let chmod_out =
                    self.exec(node, &ExecRequest::new("chmod").args(["0755", &remote_str]))?;
                if !chmod_out.is_success() {
                    return Err(ProviderError::CommandFailed {
                        program: "chmod".to_owned(),
                        args: vec!["0755".to_owned(), remote_str],
                        exit_code: chmod_out.exit_code,
                        stderr: chmod_out.stderr.trim().to_owned(),
                    });
                }
            }
        }
        Ok(())
    }

    fn teardown(&self, run_id: &str) -> Result<(), ProviderError> {
        validate_safe_identifier("run_id", run_id)
            .map_err(|e| prod_invalid("run_id", e.to_string()))?;
        let mut ids: BTreeSet<String> = BTreeSet::new();
        if let Ok(mut guard) = self.tracked.lock()
            && let Some(list) = guard.remove(run_id)
        {
            ids.extend(list);
        }
        if let Ok(found) = self
            .api
            .describe_instances_by_run(&self.config.region, run_id)
        {
            for inst in found {
                if !inst.state.eq_ignore_ascii_case("terminated") {
                    ids.insert(inst.instance_id);
                }
            }
        }
        if ids.is_empty() {
            return Ok(());
        }
        let id_vec: Vec<String> = ids.into_iter().collect();
        self.api.terminate_instances(&self.config.region, &id_vec)
    }

    fn estimate_cost(
        &self,
        _topology: &TopologySpec,
        duration: Duration,
    ) -> Result<CostEstimate, ProviderError> {
        let srv_rate = self
            .api
            .get_hourly_price_usd(&self.config.region, &self.config.server_instance_type)?;
        let cli_rate = self
            .api
            .get_hourly_price_usd(&self.config.region, &self.config.client_instance_type)?;
        let normal_hours = (duration.as_secs_f64() / 3600.0).ceil().max(1.0);
        let orphan_dur = self
            .config
            .ttl
            .saturating_add(MIN_JANITOR_SWEEP_INTERVAL)
            .saturating_add(DEFAULT_CRON_DELAY_MARGIN);
        let orphan_hours = (orphan_dur.as_secs_f64() / 3600.0).ceil().max(normal_hours);
        let hourly_total = srv_rate + cli_rate * (self.config.client_count as f64);
        let compute_usd = hourly_total * orphan_hours;
        Ok(CostEstimate {
            estimated_usd: compute_usd,
            compute_usd,
            egress_usd: 0.0,
            currency: "USD".to_owned(),
            notes: vec![format!(
                "EC2 {} (1x ${srv_rate:.3}/h) + {} ({}x ${cli_rate:.3}/h) over {orphan_hours:.0}h orphan exposure",
                self.config.server_instance_type,
                self.config.client_instance_type,
                self.config.client_count
            )],
        })
    }
}
