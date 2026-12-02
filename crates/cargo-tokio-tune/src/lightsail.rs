//! Optional AWS Lightsail real-path validation provider, live-pricing planner
//! (`lightsail-plan`), ephemeral SSH bootstrap, and least-privilege firewall
//! scoping (`docs/design.md` §10.2–§10.5, §10.7; Phase 5 / P5.1).
//!
//! Security & cost invariants enforced throughout:
//! - **Live pricing only (§10.4):** bundle rates and transfer allowances are
//!   always queried live from `lightsail:GetBundles` (never hard-coded).
//! - **Matrix-wide + per-job budget caps (§10.5, §10.7):** `build_lightsail_plan`
//!   sums worst-case estimates across **all** `[[lightsail.topology]]` entries
//!   (including egress overage and orphan exposure `ttl + janitor_sweep + cron_margin`)
//!   against `lightsail.budget_usd`, and `LightsailProvider::provision` performs a
//!   live re-estimation aborting BEFORE any `CreateInstances` call if it exceeds
//!   its per-job allocation.
//! - **Creation-time tags only (§10.5):** instances are created with exactly the
//!   four allowed tags (`tokio-tune=true`, `run_id`, `topology`, `expires_at`);
//!   `TagResource` and `StopInstance` are never invoked.
//! - **Strict CIDR port scoping (§10.4):** `PutInstancePublicPorts` opens SSH
//!   port 22 strictly to the GHA runner egress host CIDR (`/32` or `/128`) and
//!   server application ports strictly to provisioned client node host CIDRs.
//! - **Ephemeral SSH without stored secrets (§10.5):** fresh Ed25519 client and
//!   host keypairs are generated per run and injected via `user-data`; all `ssh`
//!   and `scp` calls enforce `StrictHostKeyChecking=yes` against an ephemeral
//!   `known_hosts` file.
//! - **Always delete, never stop (§10.4):** partial provisioning failures and
//!   `Provider::teardown` always invoke `DeleteInstance`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use semver::Version;
use serde::{Deserialize, Serialize};
use tokio_tune::{ByteSize, HostFingerprint};

use crate::harness_config::{
    HarnessConfig, LightsailConfig, LightsailTopology, MIN_LIGHTSAIL_TTL, ReadyProbe,
    WorkloadDriver,
};
use crate::netns_runner::{
    DEFAULT_SERVER_IP, LoadgenSummaryReport, ProcStatCpuDelta, aggregate_loadgen_reports,
    allocate_byte_budget, build_loadgen_args, parse_proc_stat_cpu,
};
use crate::pipeline::validate_safe_identifier;
use crate::provider::{
    CommandRunner, CostEstimate, ExecOutput, ExecRequest, FileTransfer, NodeHandle, NodeRole,
    Provider, ProviderError, ProvisionedNodes, SystemCommandRunner, TopologySpec,
    split_command_line,
};
use crate::realpath::{
    BlockExecutionOutput, BlockGuardThresholds, BlockOrder, BlockTelemetry, PathProbeOptions,
    REALPATH_SCHEMA_VERSION, RealpathRunArtifact, execute_interleaved_ab_blocks,
    extract_burst_capacity_stats, parse_ping_output, probe_real_path_with_deadline,
};
use crate::stats::{
    AbOrder, LatencyPercentiles, Regime, TRIAL_SCHEMA_VERSION, TrialRecord, TrialStatus,
};

/// Schema version stamped on `lightsail-plan.json`.
pub const LIGHTSAIL_PLAN_SCHEMA_VERSION: u32 = 1;

/// Exact set of four resource tag keys permitted by §10.5 IAM policy (`aws:TagKeys`).
pub const ALLOWED_LIGHTSAIL_TAG_KEYS: &[&str] = &["tokio-tune", "run_id", "topology", "expires_at"];

/// Standard hours per month used by AWS Lightsail hourly billing (`price / 730`,
/// capped at the monthly bundle price).
pub const LIGHTSAIL_HOURS_PER_MONTH: f64 = 730.0;

/// Minimum janitor sweep interval budgeted into orphan-instance exposure (1 h, §10.5).
pub const MIN_JANITOR_SWEEP_INTERVAL: Duration = Duration::from_secs(3600);

/// Default cron scheduling / missed-run margin budgeted into orphan exposure (30 m, §10.5).
pub const DEFAULT_CRON_DELAY_MARGIN: Duration = Duration::from_secs(1800);

/// Default AWS Lightsail egress overage price beyond bundled transfer allowance (USD/GB).
pub const DEFAULT_EGRESS_OVERAGE_USD_PER_GB: f64 = 0.09;

/// Default SSH username on Lightsail Ubuntu 24.04 blueprints.
pub const DEFAULT_LIGHTSAIL_SSH_USER: &str = "ubuntu";

/// Default timeout for AWS CLI API calls.
const DEFAULT_AWS_CLI_TIMEOUT: Duration = Duration::from_secs(60);

/// Default timeout for SSH/SCP transport calls when `ExecRequest::timeout` is unset.
const DEFAULT_SSH_TIMEOUT: Duration = Duration::from_secs(120);

static EPHEMERAL_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn ls_invalid(field: impl Into<String>, reason: impl Into<String>) -> ProviderError {
    ProviderError::InvalidInput {
        field: field.into(),
        reason: reason.into(),
    }
}

// ============================================================================
// AWS Lightsail API data types & trait
// ============================================================================

/// Live Lightsail bundle pricing and hardware specification returned by
/// `lightsail:GetBundles` (§10.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LightsailBundle {
    /// Bundle identifier (e.g. `"large_3_0"`, `"medium_3_0"`).
    pub bundle_id: String,
    /// Monthly bundle price in USD from live `GetBundles` (never hard-coded).
    pub price_usd_monthly: f64,
    /// vCPU count.
    pub cpu_count: u32,
    /// RAM size in GiB.
    pub ram_size_gb: f64,
    /// SSD disk size in GB.
    pub disk_size_gb: u32,
    /// Included monthly data transfer allowance in GB.
    pub transfer_per_month_gb: u64,
    /// `true` iff the bundle is currently active and available for creation.
    pub is_active: bool,
    /// Supported OS platforms (e.g. `["LINUX_UNIX"]`).
    #[serde(default)]
    pub supported_platforms: Vec<String>,
}

impl LightsailBundle {
    /// Validate live bundle pricing metadata before using it in cost math.
    pub fn validate(&self) -> Result<(), ProviderError> {
        if self.bundle_id.trim().is_empty() {
            return Err(ls_invalid(
                "lightsail.bundle",
                "bundle_id must be non-empty",
            ));
        }
        if !self.is_active {
            return Err(ls_invalid(
                "lightsail.bundle",
                format!("Lightsail bundle `{}` is inactive", self.bundle_id),
            ));
        }
        if !self.price_usd_monthly.is_finite() || self.price_usd_monthly <= 0.0 {
            return Err(ls_invalid(
                "lightsail.bundle",
                format!(
                    "Lightsail bundle `{}` returned invalid monthly price {}",
                    self.bundle_id, self.price_usd_monthly
                ),
            ));
        }
        if !self.supported_platforms.is_empty()
            && !self
                .supported_platforms
                .iter()
                .any(|p| p.eq_ignore_ascii_case("LINUX_UNIX"))
        {
            return Err(ls_invalid(
                "lightsail.bundle",
                format!(
                    "Lightsail bundle `{}` does not support LINUX_UNIX (platforms: {:?})",
                    self.bundle_id, self.supported_platforms
                ),
            ));
        }
        Ok(())
    }

    /// Hourly price derived from live monthly price (`price / 730`).
    #[must_use]
    pub fn hourly_price_usd(&self) -> f64 {
        self.price_usd_monthly / LIGHTSAIL_HOURS_PER_MONTH
    }

    /// Compute capped cost for `billed_hours` (never exceeding monthly bundle price).
    #[must_use]
    pub fn compute_cost_for_hours(&self, billed_hours: f64) -> f64 {
        (self.hourly_price_usd() * billed_hours.max(0.0)).min(self.price_usd_monthly)
    }

    /// Prorated included data-transfer allowance (GB) for `billed_hours`.
    #[must_use]
    pub fn prorated_transfer_gb(&self, billed_hours: f64) -> f64 {
        let frac = (billed_hours.max(0.0) / LIGHTSAIL_HOURS_PER_MONTH).min(1.0);
        (self.transfer_per_month_gb as f64) * frac
    }
}

/// Creation-time key-value resource tag passed to `lightsail:CreateInstances`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightsailTag {
    /// Tag key (must be in [`ALLOWED_LIGHTSAIL_TAG_KEYS`]).
    pub key: String,
    /// Tag value.
    pub value: String,
}

/// Build the mandatory 4 creation-time tags required by §10.5 IAM policy.
pub fn build_creation_tags(
    run_id: &str,
    topology: &str,
    expires_at_unix_secs: i64,
) -> Result<Vec<LightsailTag>, ProviderError> {
    validate_safe_identifier("run_id", run_id)
        .map_err(|e| ls_invalid("lightsail.tags.run_id", e.to_string()))?;
    validate_safe_identifier("topology", topology)
        .map_err(|e| ls_invalid("lightsail.tags.topology", e.to_string()))?;
    if expires_at_unix_secs <= 0 {
        return Err(ls_invalid(
            "lightsail.tags.expires_at",
            format!("expires_at must be a positive Unix timestamp, got {expires_at_unix_secs}"),
        ));
    }
    let tags = vec![
        LightsailTag {
            key: "tokio-tune".to_owned(),
            value: "true".to_owned(),
        },
        LightsailTag {
            key: "run_id".to_owned(),
            value: run_id.to_owned(),
        },
        LightsailTag {
            key: "topology".to_owned(),
            value: topology.to_owned(),
        },
        LightsailTag {
            key: "expires_at".to_owned(),
            value: expires_at_unix_secs.to_string(),
        },
    ];
    validate_creation_tags(&tags)?;
    Ok(tags)
}

/// Strictly validate creation-time tags against §10.5 IAM `CreateOnlyTagged`
/// conditions: exact 4 keys (`tokio-tune`, `run_id`, `topology`, `expires_at`),
/// `tokio-tune == "true"`, non-empty safe values, no duplicates or extras.
pub fn validate_creation_tags(tags: &[LightsailTag]) -> Result<(), ProviderError> {
    let mut seen = BTreeMap::new();
    for tag in tags {
        if !ALLOWED_LIGHTSAIL_TAG_KEYS.contains(&tag.key.as_str()) {
            return Err(ls_invalid(
                "lightsail.tags",
                format!(
                    "disallowed tag key `{}` (allowed: {})",
                    tag.key,
                    ALLOWED_LIGHTSAIL_TAG_KEYS.join(", ")
                ),
            ));
        }
        if tag.value.trim().is_empty()
            || tag.value != tag.value.trim()
            || tag
                .value
                .chars()
                .any(|c| c.is_control() || matches!(c, ',' | '='))
        {
            return Err(ls_invalid(
                format!("lightsail.tags.{}", tag.key),
                format!("invalid tag value `{}` for key `{}`", tag.value, tag.key),
            ));
        }
        if seen.insert(tag.key.as_str(), tag.value.as_str()).is_some() {
            return Err(ls_invalid(
                "lightsail.tags",
                format!("duplicate tag key `{}`", tag.key),
            ));
        }
    }
    for &req_key in ALLOWED_LIGHTSAIL_TAG_KEYS {
        if !seen.contains_key(req_key) {
            return Err(ls_invalid(
                "lightsail.tags",
                format!("missing required creation-time tag `{req_key}`"),
            ));
        }
    }
    if seen.get("tokio-tune").copied() != Some("true") {
        return Err(ls_invalid(
            "lightsail.tags.tokio-tune",
            "creation-time tag `tokio-tune` must equal `true`",
        ));
    }
    Ok(())
}

/// Application port opened on the Lightsail hub server strictly to client IPs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AppPortSpec {
    /// Transport protocol (`"tcp"` or `"udp"`).
    pub protocol: AppPortProtocol,
    /// Port number (`1..=65535`).
    pub port: u16,
}

/// Supported L4 protocols for `PutInstancePublicPorts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppPortProtocol {
    /// TCP port (gRPC, HTTP/1.1, SSH).
    Tcp,
    /// UDP port (QUIC / Quinn).
    Udp,
}

impl AppPortProtocol {
    /// AWS Lightsail API lowercase protocol token.
    #[must_use]
    pub const fn as_aws_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Default Lightsail server application ports (§10.4): QUIC UDP 4433, gRPC TCP
/// 50051, HTTP TCP 8080.
#[must_use]
pub fn default_app_ports() -> Vec<AppPortSpec> {
    vec![
        AppPortSpec {
            protocol: AppPortProtocol::Udp,
            port: 4433,
        },
        AppPortSpec {
            protocol: AppPortProtocol::Tcp,
            port: 50051,
        },
        AppPortSpec {
            protocol: AppPortProtocol::Tcp,
            port: 8080,
        },
    ]
}

/// Derive required server application ports from `[target]` / `[[workload]]`
/// config, falling back to [`default_app_ports`] when no explicit ports appear.
#[must_use]
pub fn derive_app_ports_from_harness(harness: &HarnessConfig) -> Vec<AppPortSpec> {
    let mut ports = BTreeSet::new();
    for wl in &harness.workloads {
        let proto = match wl.driver {
            WorkloadDriver::Quinn => AppPortProtocol::Udp,
            WorkloadDriver::Grpc
            | WorkloadDriver::Http1
            | WorkloadDriver::Oha
            | WorkloadDriver::Ghz
            | WorkloadDriver::H2load => AppPortProtocol::Tcp,
        };
        if let Some(ref target) = wl.target
            && let Some(port) = extract_port_from_target(target)
            && port > 0
        {
            ports.insert(AppPortSpec {
                protocol: proto,
                port,
            });
            continue;
        }
        let fallback = match wl.driver {
            WorkloadDriver::Quinn => 4433,
            WorkloadDriver::Grpc | WorkloadDriver::Ghz => 50051,
            WorkloadDriver::Http1 | WorkloadDriver::Oha | WorkloadDriver::H2load => 8080,
        };
        ports.insert(AppPortSpec {
            protocol: proto,
            port: fallback,
        });
    }
    if ports.is_empty() {
        default_app_ports()
    } else {
        ports.into_iter().collect()
    }
}

fn extract_port_from_target(target: &str) -> Option<u16> {
    let stripped = target
        .strip_prefix("https://")
        .or_else(|| target.strip_prefix("http://"))
        .unwrap_or(target);
    let authority = stripped.split('/').next().unwrap_or(stripped);
    if let Some(rest) = authority.strip_prefix('[') {
        let (_, after) = rest.split_once("]:")?;
        return after.parse::<u16>().ok();
    }
    let (_, port_str) = authority.rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

/// Single firewall rule passed to `lightsail:PutInstancePublicPorts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightsailPortRule {
    /// Start port (`1..=65535`).
    pub from_port: u16,
    /// End port (`from_port..=65535`).
    pub to_port: u16,
    /// Protocol (`tcp` or `udp`).
    pub protocol: AppPortProtocol,
    /// Strictly scoped IPv4 `/32` host CIDRs (never `0.0.0.0/0`).
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// Strictly scoped IPv6 `/128` host CIDRs (never `::/0`).
    #[serde(default)]
    pub ipv6_cidrs: Vec<String>,
}

impl LightsailPortRule {
    /// Validate that this rule has non-zero ports and ONLY strict host CIDRs
    /// (`/32` IPv4 or `/128` IPv6, never wildcards or unspecified addresses).
    pub fn validate(&self) -> Result<(), ProviderError> {
        if self.from_port == 0 || self.to_port < self.from_port {
            return Err(ls_invalid(
                "lightsail.ports",
                format!("invalid port range {}..={}", self.from_port, self.to_port),
            ));
        }
        if self.cidrs.is_empty() && self.ipv6_cidrs.is_empty() {
            return Err(ls_invalid(
                "lightsail.ports",
                format!(
                    "port rule {}:{} must scope at least one host CIDR",
                    self.protocol.as_aws_str(),
                    self.from_port
                ),
            ));
        }
        for cidr in &self.cidrs {
            validate_strict_ipv4_host_cidr(cidr)?;
        }
        for cidr in &self.ipv6_cidrs {
            validate_strict_ipv6_host_cidr(cidr)?;
        }
        Ok(())
    }
}

/// Convert a concrete host IP address into a strict `/32` or `/128` CIDR,
/// rejecting unspecified (`0.0.0.0`, `::`) addresses.
pub fn ip_to_strict_host_cidr(ip: IpAddr) -> Result<(bool, String), ProviderError> {
    if ip.is_unspecified() {
        return Err(ls_invalid(
            "lightsail.cidr",
            format!("unspecified IP address `{ip}` is forbidden in Lightsail firewall rules"),
        ));
    }
    match ip {
        IpAddr::V4(v4) => Ok((false, format!("{v4}/32"))),
        IpAddr::V6(v6) => Ok((true, format!("{v6}/128"))),
    }
}

fn validate_strict_ipv4_host_cidr(cidr: &str) -> Result<(), ProviderError> {
    let Some((ip_str, prefix)) = cidr.split_once('/') else {
        return Err(ls_invalid(
            "lightsail.cidrs",
            format!("CIDR `{cidr}` must include `/32` prefix"),
        ));
    };
    if prefix != "32" {
        return Err(ls_invalid(
            "lightsail.cidrs",
            format!("IPv4 CIDR `{cidr}` must be a strict `/32` host CIDR (never broad/wildcard)"),
        ));
    }
    let ip: std::net::Ipv4Addr = ip_str
        .parse()
        .map_err(|_| ls_invalid("lightsail.cidrs", format!("invalid IPv4 CIDR `{cidr}`")))?;
    if ip.is_unspecified() {
        return Err(ls_invalid(
            "lightsail.cidrs",
            format!("wildcard/unspecified IPv4 CIDR `{cidr}` is forbidden"),
        ));
    }
    Ok(())
}

fn validate_strict_ipv6_host_cidr(cidr: &str) -> Result<(), ProviderError> {
    let Some((ip_str, prefix)) = cidr.split_once('/') else {
        return Err(ls_invalid(
            "lightsail.ipv6_cidrs",
            format!("IPv6 CIDR `{cidr}` must include `/128` prefix"),
        ));
    };
    if prefix != "128" {
        return Err(ls_invalid(
            "lightsail.ipv6_cidrs",
            format!("IPv6 CIDR `{cidr}` must be a strict `/128` host CIDR (never broad/wildcard)"),
        ));
    }
    let ip: std::net::Ipv6Addr = ip_str.parse().map_err(|_| {
        ls_invalid(
            "lightsail.ipv6_cidrs",
            format!("invalid IPv6 CIDR `{cidr}`"),
        )
    })?;
    if ip.is_unspecified() {
        return Err(ls_invalid(
            "lightsail.ipv6_cidrs",
            format!("wildcard/unspecified IPv6 CIDR `{cidr}` is forbidden"),
        ));
    }
    Ok(())
}

/// Build strictly scoped `PutInstancePublicPorts` rules for a Lightsail node
/// (§10.4):
/// - Both server & clients allow TCP port 22 **only** from `runner_egress_ip`.
/// - Server additionally allows `app_ports` **only** from `client_ips` (never `0.0.0.0/0`).
/// - Clients open **only** SSH port 22 (zero application ports).
pub fn build_scoped_port_rules(
    role: NodeRole,
    runner_egress_ip: IpAddr,
    client_ips: &[IpAddr],
    app_ports: &[AppPortSpec],
) -> Result<Vec<LightsailPortRule>, ProviderError> {
    let (runner_is_v6, runner_cidr) = ip_to_strict_host_cidr(runner_egress_ip)?;
    let ssh_rule = LightsailPortRule {
        from_port: 22,
        to_port: 22,
        protocol: AppPortProtocol::Tcp,
        cidrs: if runner_is_v6 {
            Vec::new()
        } else {
            vec![runner_cidr.clone()]
        },
        ipv6_cidrs: if runner_is_v6 {
            vec![runner_cidr]
        } else {
            Vec::new()
        },
    };
    ssh_rule.validate()?;

    let mut rules = vec![ssh_rule];
    if role != NodeRole::Server {
        return Ok(rules);
    }

    if client_ips.is_empty() {
        return Err(ls_invalid(
            "lightsail.client_ips",
            "server firewall rules require at least one concrete client IP address",
        ));
    }

    let mut v4_set = BTreeSet::new();
    let mut v6_set = BTreeSet::new();
    for &ip in client_ips {
        let (is_v6, cidr) = ip_to_strict_host_cidr(ip)?;
        if is_v6 {
            v6_set.insert(cidr);
        } else {
            v4_set.insert(cidr);
        }
    }
    let cidrs: Vec<String> = v4_set.into_iter().collect();
    let ipv6_cidrs: Vec<String> = v6_set.into_iter().collect();

    let mut dedup_ports = BTreeSet::new();
    for &p in app_ports {
        if p.port == 22 && p.protocol == AppPortProtocol::Tcp {
            return Err(ls_invalid(
                "lightsail.app_ports",
                "application port list must not include SSH port 22/tcp (scoped strictly to runner egress IP)",
            ));
        }
        dedup_ports.insert(p);
    }

    for spec in dedup_ports {
        let rule = LightsailPortRule {
            from_port: spec.port,
            to_port: spec.port,
            protocol: spec.protocol,
            cidrs: cidrs.clone(),
            ipv6_cidrs: ipv6_cidrs.clone(),
        };
        rule.validate()?;
        rules.push(rule);
    }
    Ok(rules)
}

/// Request payload for `lightsail:CreateInstances`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateInstanceRequest {
    /// Target AWS region (e.g. `"us-east-1"`).
    pub region: String,
    /// Target availability zone (e.g. `"us-east-1a"`).
    pub availability_zone: String,
    /// Unique Lightsail instance name.
    pub instance_name: String,
    /// OS blueprint ID (e.g. `"ubuntu_24_04"`).
    pub blueprint_id: String,
    /// Lightsail bundle ID (e.g. `"large_3_0"`).
    pub bundle_id: String,
    /// IP address type (`"dualstack"`, `"ipv4"`, or `"ipv6"`).
    pub ip_address_type: String,
    /// Cloud-init `user-data` script injecting ephemeral client + host SSH keys.
    pub user_data: String,
    /// Mandatory creation-time resource tags (never applied via `TagResource`).
    pub tags: Vec<LightsailTag>,
}

impl CreateInstanceRequest {
    /// Validate instance creation fields and creation-time tags before calling AWS.
    pub fn validate(&self) -> Result<(), ProviderError> {
        validate_safe_identifier("region", &self.region)
            .map_err(|e| ls_invalid("lightsail.region", e.to_string()))?;
        validate_safe_identifier("availability_zone", &self.availability_zone)
            .map_err(|e| ls_invalid("lightsail.availability_zone", e.to_string()))?;
        validate_safe_identifier("instance_name", &self.instance_name)
            .map_err(|e| ls_invalid("lightsail.instance_name", e.to_string()))?;
        validate_safe_identifier("blueprint_id", &self.blueprint_id)
            .map_err(|e| ls_invalid("lightsail.blueprint_id", e.to_string()))?;
        validate_safe_identifier("bundle_id", &self.bundle_id)
            .map_err(|e| ls_invalid("lightsail.bundle_id", e.to_string()))?;
        if !matches!(self.ip_address_type.as_str(), "dualstack" | "ipv4" | "ipv6") {
            return Err(ls_invalid(
                "lightsail.ip_address_type",
                format!("unsupported ip_address_type `{}`", self.ip_address_type),
            ));
        }
        validate_creation_tags(&self.tags)?;
        Ok(())
    }
}

/// Lightsail instance state returned by `GetInstance` / `GetInstances`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightsailInstanceInfo {
    /// Instance name.
    pub name: String,
    /// AWS region.
    pub region: String,
    /// Availability zone (if reported).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_zone: Option<String>,
    /// Bundle ID.
    pub bundle_id: String,
    /// Blueprint ID.
    #[serde(default)]
    pub blueprint_id: String,
    /// Lifecycle state (e.g. `"running"`, `"pending"`, `"stopping"`).
    pub state: String,
    /// Public IPv4 address (if assigned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    /// Private IPv4 address (for same-region traffic, §10.3/§10.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_ip: Option<String>,
    /// Assigned IPv6 addresses (when `dualstack`/`ipv6`).
    #[serde(default)]
    pub ipv6_addresses: Vec<String>,
    /// Lightsail-recorded instance creation timestamp (Unix epoch seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix_secs: Option<i64>,
    /// Resource tags attached to the instance.
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

/// Single CloudWatch/Lightsail metric datapoint from `GetInstanceMetricData`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricDatapoint {
    /// Datapoint timestamp in Unix seconds.
    pub timestamp_unix_secs: i64,
    /// Average metric value (if returned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub average: Option<f64>,
    /// Minimum metric value (if returned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum: Option<f64>,
    /// Maximum metric value (if returned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum: Option<f64>,
}

/// Abstraction over the AWS Lightsail + STS control plane enabling deterministic
/// mocked tests without live AWS credentials.
///
/// Deliberately omits `TagResource` and `StopInstance` to enforce §10.4/§10.5
/// invariants at the type level (creation-time tags only; always delete, never stop).
pub trait LightsailApi: Send + Sync {
    /// List active Lightsail bundles and live pricing in `region`.
    fn get_bundles(&self, region: &str) -> Result<Vec<LightsailBundle>, ProviderError>;

    /// List available Lightsail regions.
    fn get_regions(&self) -> Result<Vec<String>, ProviderError>;

    /// Create one Lightsail instance with creation-time tags and `user-data`.
    fn create_instance(&self, req: &CreateInstanceRequest) -> Result<(), ProviderError>;

    /// Fetch current state, IPs, `createdAt`, and tags for one instance.
    fn get_instance(
        &self,
        region: &str,
        name: &str,
    ) -> Result<LightsailInstanceInfo, ProviderError>;

    /// List all Lightsail instances in `region`.
    fn get_instances(&self, region: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError>;

    /// Replace all public firewall port rules on `name` with strictly scoped `ports`.
    fn put_instance_public_ports(
        &self,
        region: &str,
        name: &str,
        ports: &[LightsailPortRule],
    ) -> Result<(), ProviderError>;

    /// Permanently delete `name` in `region` (never stop; force-delete add-ons).
    fn delete_instance(&self, region: &str, name: &str) -> Result<(), ProviderError>;

    /// Query Lightsail instance metrics (e.g. `BurstCapacityPercentage`).
    fn get_instance_metric_data(
        &self,
        region: &str,
        name: &str,
        metric_name: &str,
        period_secs: u32,
        lookback_secs: u64,
    ) -> Result<Vec<MetricDatapoint>, ProviderError>;

    /// Query `sts:GetCallerIdentity` and return the verified 12-digit AWS account ID.
    fn get_caller_identity(&self) -> Result<String, ProviderError>;

    /// Temporarily cap the per-request timeout applied to subsequent outbound
    /// control-plane requests (`None` restores the implementation default).
    ///
    /// Implementations backed by external CLI or HTTP clients (such as
    /// [`AwsCliLightsailClient`]) clamp each request timeout to
    /// `min(default_timeout, cap)` while a cap is active so work-phase AWS
    /// requests cannot overrun into cleanup reserve and deletion requests run
    /// under an independent cleanup deadline.
    fn set_request_timeout_cap(&self, _cap: Option<Duration>) {}
}

// ============================================================================
// Production AWS CLI v2 LightsailApi implementation (explicit argv, no shell)
// ============================================================================

/// Production [`LightsailApi`] backed by explicit-argv `aws lightsail` / `aws sts`
/// invocations via [`CommandRunner`] (consumes OIDC credentials exported by
/// `aws-actions/configure-aws-credentials`).
#[derive(Debug)]
pub struct AwsCliLightsailClient<R: CommandRunner = SystemCommandRunner> {
    runner: R,
    aws_bin: String,
    timeout: Duration,
    timeout_cap: Mutex<Option<Duration>>,
}

impl<R: CommandRunner + Clone> Clone for AwsCliLightsailClient<R> {
    fn clone(&self) -> Self {
        let cap = self.timeout_cap.lock().ok().and_then(|g| *g);
        Self {
            runner: self.runner.clone(),
            aws_bin: self.aws_bin.clone(),
            timeout: self.timeout,
            timeout_cap: Mutex::new(cap),
        }
    }
}

impl AwsCliLightsailClient<SystemCommandRunner> {
    /// Create a production client invoking `aws` on `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_runner(SystemCommandRunner)
    }
}

impl Default for AwsCliLightsailClient<SystemCommandRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: CommandRunner> AwsCliLightsailClient<R> {
    /// Create an AWS CLI Lightsail client backed by a custom [`CommandRunner`].
    #[must_use]
    pub fn with_runner(runner: R) -> Self {
        Self {
            runner,
            aws_bin: "aws".to_owned(),
            timeout: DEFAULT_AWS_CLI_TIMEOUT,
            timeout_cap: Mutex::new(None),
        }
    }

    /// Override the `aws` binary path (useful in tests or custom environments).
    #[must_use]
    pub fn with_aws_bin(mut self, bin: impl Into<String>) -> Self {
        self.aws_bin = bin.into();
        self
    }

    fn effective_timeout(&self) -> Duration {
        let cap = self.timeout_cap.lock().ok().and_then(|g| *g);
        match cap {
            Some(c) if !c.is_zero() => self.timeout.min(c),
            Some(_) => Duration::from_millis(1).min(self.timeout),
            None => self.timeout,
        }
    }

    fn run_aws_json(&self, args: Vec<String>) -> Result<serde_json::Value, ProviderError> {
        let mut full_args = args;
        full_args.push("--output".to_owned());
        full_args.push("json".to_owned());
        full_args.push("--no-cli-pager".to_owned());
        let req = ExecRequest::new(&self.aws_bin)
            .args(full_args)
            .timeout(self.effective_timeout());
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
            reason: format!("failed to parse AWS CLI JSON output: {e}"),
        })
    }
}

impl<R: CommandRunner> LightsailApi for AwsCliLightsailClient<R> {
    fn get_bundles(&self, region: &str) -> Result<Vec<LightsailBundle>, ProviderError> {
        validate_safe_identifier("region", region)
            .map_err(|e| ls_invalid("lightsail.region", e.to_string()))?;
        let val = self.run_aws_json(vec![
            "lightsail".to_owned(),
            "get-bundles".to_owned(),
            "--region".to_owned(),
            region.to_owned(),
        ])?;
        parse_aws_bundles_json(&val)
    }

    fn get_regions(&self) -> Result<Vec<String>, ProviderError> {
        let val = self.run_aws_json(vec!["lightsail".to_owned(), "get-regions".to_owned()])?;
        parse_aws_regions_json(&val)
    }

    fn create_instance(&self, req: &CreateInstanceRequest) -> Result<(), ProviderError> {
        req.validate()?;
        let mut args = vec![
            "lightsail".to_owned(),
            "create-instances".to_owned(),
            "--region".to_owned(),
            req.region.clone(),
            "--instance-names".to_owned(),
            req.instance_name.clone(),
            "--availability-zone".to_owned(),
            req.availability_zone.clone(),
            "--blueprint-id".to_owned(),
            req.blueprint_id.clone(),
            "--bundle-id".to_owned(),
            req.bundle_id.clone(),
            "--ip-address-type".to_owned(),
            req.ip_address_type.clone(),
            "--user-data".to_owned(),
            req.user_data.clone(),
            "--tags".to_owned(),
        ];
        for tag in &req.tags {
            args.push(format!("key={},value={}", tag.key, tag.value));
        }
        let _ = self.run_aws_json(args)?;
        Ok(())
    }

    fn get_instance(
        &self,
        region: &str,
        name: &str,
    ) -> Result<LightsailInstanceInfo, ProviderError> {
        validate_safe_identifier("region", region)
            .map_err(|e| ls_invalid("lightsail.region", e.to_string()))?;
        validate_safe_identifier("instance_name", name)
            .map_err(|e| ls_invalid("lightsail.instance_name", e.to_string()))?;
        let val = self.run_aws_json(vec![
            "lightsail".to_owned(),
            "get-instance".to_owned(),
            "--region".to_owned(),
            region.to_owned(),
            "--instance-name".to_owned(),
            name.to_owned(),
        ])?;
        let inst = val
            .get("instance")
            .ok_or_else(|| ProviderError::Telemetry {
                reason: "AWS `get-instance` JSON missing `instance` field".to_owned(),
            })?;
        parse_aws_instance_json(region, inst)
    }

    fn get_instances(&self, region: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError> {
        validate_safe_identifier("region", region)
            .map_err(|e| ls_invalid("lightsail.region", e.to_string()))?;
        let val = self.run_aws_json(vec![
            "lightsail".to_owned(),
            "get-instances".to_owned(),
            "--region".to_owned(),
            region.to_owned(),
        ])?;
        let arr = val
            .get("instances")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ProviderError::Telemetry {
                reason: "AWS `get-instances` JSON missing `instances` array".to_owned(),
            })?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(parse_aws_instance_json(region, item)?);
        }
        Ok(out)
    }

    fn put_instance_public_ports(
        &self,
        region: &str,
        name: &str,
        ports: &[LightsailPortRule],
    ) -> Result<(), ProviderError> {
        validate_safe_identifier("region", region)
            .map_err(|e| ls_invalid("lightsail.region", e.to_string()))?;
        validate_safe_identifier("instance_name", name)
            .map_err(|e| ls_invalid("lightsail.instance_name", e.to_string()))?;
        if ports.is_empty() {
            return Err(ls_invalid(
                "lightsail.ports",
                "put_instance_public_ports requires at least one validated port rule",
            ));
        }
        let mut aws_ports = Vec::with_capacity(ports.len());
        for p in ports {
            p.validate()?;
            aws_ports.push(serde_json::json!({
                "fromPort": p.from_port,
                "toPort": p.to_port,
                "protocol": p.protocol.as_aws_str(),
                "cidrs": p.cidrs,
                "ipv6Cidrs": p.ipv6_cidrs,
            }));
        }
        let port_infos_json =
            serde_json::to_string(&aws_ports).map_err(|e| ProviderError::Telemetry {
                reason: format!("failed to serialize portInfos JSON: {e}"),
            })?;
        let _ = self.run_aws_json(vec![
            "lightsail".to_owned(),
            "put-instance-public-ports".to_owned(),
            "--region".to_owned(),
            region.to_owned(),
            "--instance-name".to_owned(),
            name.to_owned(),
            "--port-infos".to_owned(),
            port_infos_json,
        ])?;
        Ok(())
    }

    fn delete_instance(&self, region: &str, name: &str) -> Result<(), ProviderError> {
        validate_safe_identifier("region", region)
            .map_err(|e| ls_invalid("lightsail.region", e.to_string()))?;
        validate_safe_identifier("instance_name", name)
            .map_err(|e| ls_invalid("lightsail.instance_name", e.to_string()))?;
        let _ = self.run_aws_json(vec![
            "lightsail".to_owned(),
            "delete-instance".to_owned(),
            "--region".to_owned(),
            region.to_owned(),
            "--instance-name".to_owned(),
            name.to_owned(),
            "--force-delete-add-ons".to_owned(),
        ])?;
        Ok(())
    }

    fn get_instance_metric_data(
        &self,
        region: &str,
        name: &str,
        metric_name: &str,
        period_secs: u32,
        lookback_secs: u64,
    ) -> Result<Vec<MetricDatapoint>, ProviderError> {
        validate_safe_identifier("region", region)
            .map_err(|e| ls_invalid("lightsail.region", e.to_string()))?;
        validate_safe_identifier("instance_name", name)
            .map_err(|e| ls_invalid("lightsail.instance_name", e.to_string()))?;
        validate_safe_identifier("metric_name", metric_name)
            .map_err(|e| ls_invalid("lightsail.metric_name", e.to_string()))?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let start = now.saturating_sub(lookback_secs.max(60));
        let val = self.run_aws_json(vec![
            "lightsail".to_owned(),
            "get-instance-metric-data".to_owned(),
            "--region".to_owned(),
            region.to_owned(),
            "--instance-name".to_owned(),
            name.to_owned(),
            "--metric-name".to_owned(),
            metric_name.to_owned(),
            "--period".to_owned(),
            period_secs.max(60).to_string(),
            "--start-time".to_owned(),
            start.to_string(),
            "--end-time".to_owned(),
            now.to_string(),
            "--unit".to_owned(),
            "Percent".to_owned(),
            "--statistics".to_owned(),
            "Minimum".to_owned(),
            "Average".to_owned(),
            "Maximum".to_owned(),
        ])?;
        parse_aws_metrics_json(&val)
    }

    fn get_caller_identity(&self) -> Result<String, ProviderError> {
        let val = self.run_aws_json(vec!["sts".to_owned(), "get-caller-identity".to_owned()])?;
        let acct = val
            .get("Account")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .ok_or_else(|| ProviderError::Telemetry {
                reason: "AWS `sts get-caller-identity` JSON missing `Account` field".to_owned(),
            })?;
        if acct.len() != 12 || !acct.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ProviderError::Telemetry {
                reason: format!("invalid AWS account ID `{acct}` from sts:GetCallerIdentity"),
            });
        }
        Ok(acct.to_owned())
    }

    fn set_request_timeout_cap(&self, cap: Option<Duration>) {
        if let Ok(mut guard) = self.timeout_cap.lock() {
            *guard = cap;
        }
    }
}

/// Parse AWS `lightsail get-bundles` JSON output into [`LightsailBundle`] entries.
pub fn parse_aws_bundles_json(
    val: &serde_json::Value,
) -> Result<Vec<LightsailBundle>, ProviderError> {
    let arr = val
        .get("bundles")
        .and_then(|v| v.as_array())
        .ok_or_else(|| ProviderError::Telemetry {
            reason: "AWS `get-bundles` JSON missing `bundles` array".to_owned(),
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let bundle_id = item
            .get("bundleId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ProviderError::Telemetry {
                reason: "bundle entry missing `bundleId`".to_owned(),
            })?
            .to_owned();
        let price_usd_monthly = item
            .get("price")
            .and_then(serde_json::Value::as_f64)
            .ok_or_else(|| ProviderError::Telemetry {
                reason: format!("bundle `{bundle_id}` missing numeric `price`"),
            })?;
        let cpu_count = item
            .get("cpuCount")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(1) as u32;
        let ram_size_gb = item
            .get("ramSizeInGb")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0);
        let disk_size_gb = item
            .get("diskSizeInGb")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as u32;
        let transfer_per_month_gb = item
            .get("transferPerMonthInGb")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let is_active = item
            .get("isActive")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let supported_platforms = item
            .get("supportedPlatforms")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|p| p.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        out.push(LightsailBundle {
            bundle_id,
            price_usd_monthly,
            cpu_count,
            ram_size_gb,
            disk_size_gb,
            transfer_per_month_gb,
            is_active,
            supported_platforms,
        });
    }
    Ok(out)
}

/// Parse AWS `lightsail get-regions` JSON output into region names.
pub fn parse_aws_regions_json(val: &serde_json::Value) -> Result<Vec<String>, ProviderError> {
    let arr = val
        .get("regions")
        .and_then(|v| v.as_array())
        .ok_or_else(|| ProviderError::Telemetry {
            reason: "AWS `get-regions` JSON missing `regions` array".to_owned(),
        })?;
    let mut regions = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
            regions.push(name.to_owned());
        }
    }
    Ok(regions)
}

fn parse_aws_instance_json(
    default_region: &str,
    item: &serde_json::Value,
) -> Result<LightsailInstanceInfo, ProviderError> {
    let name = item
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ProviderError::Telemetry {
            reason: "instance entry missing `name`".to_owned(),
        })?
        .to_owned();
    let region = item
        .get("location")
        .and_then(|l| l.get("regionName"))
        .and_then(|v| v.as_str())
        .unwrap_or(default_region)
        .to_owned();
    let availability_zone = item
        .get("location")
        .and_then(|l| l.get("availabilityZone"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let bundle_id = item
        .get("bundleId")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let blueprint_id = item
        .get("blueprintId")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let state = item
        .get("state")
        .and_then(|s| s.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_owned();
    let public_ip = item
        .get("publicIpAddress")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let private_ip = item
        .get("privateIpAddress")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let ipv6_addresses = item
        .get("ipv6Addresses")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let created_at_unix_secs = item.get("createdAt").and_then(parse_aws_timestamp_secs);
    let mut tags = BTreeMap::new();
    if let Some(arr) = item.get("tags").and_then(|v| v.as_array()) {
        for t in arr {
            if let Some(k) = t.get("key").and_then(|v| v.as_str()) {
                let v = t.get("value").and_then(|v| v.as_str()).unwrap_or("");
                tags.insert(k.to_owned(), v.to_owned());
            }
        }
    }
    Ok(LightsailInstanceInfo {
        name,
        region,
        availability_zone,
        bundle_id,
        blueprint_id,
        state,
        public_ip,
        private_ip,
        ipv6_addresses,
        created_at_unix_secs,
        tags,
    })
}

fn parse_aws_metrics_json(val: &serde_json::Value) -> Result<Vec<MetricDatapoint>, ProviderError> {
    let arr = val
        .get("metricData")
        .and_then(|v| v.as_array())
        .ok_or_else(|| ProviderError::Telemetry {
            reason: "AWS `get-instance-metric-data` JSON missing `metricData` array".to_owned(),
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let ts = item
            .get("timestamp")
            .and_then(parse_aws_timestamp_secs)
            .unwrap_or(0);
        out.push(MetricDatapoint {
            timestamp_unix_secs: ts,
            average: item.get("average").and_then(serde_json::Value::as_f64),
            minimum: item.get("minimum").and_then(serde_json::Value::as_f64),
            maximum: item.get("maximum").and_then(serde_json::Value::as_f64),
        });
    }
    Ok(out)
}

/// Parse an AWS CLI timestamp value (either numeric Unix epoch seconds/float
/// or RFC 3339 / ISO-8601 `YYYY-MM-DDTHH:MM:SS[...][Z|+HH:MM]`).
pub fn parse_aws_timestamp_secs(val: &serde_json::Value) -> Option<i64> {
    if let Some(i) = val.as_i64() {
        return Some(i);
    }
    if let Some(f) = val.as_f64()
        && f.is_finite()
    {
        return Some(f.floor() as i64);
    }
    let s = val.as_str()?.trim();
    if let Ok(i) = s.parse::<i64>() {
        return Some(i);
    }
    parse_iso8601_utc_secs(s)
}

fn parse_iso8601_utc_secs(s: &str) -> Option<i64> {
    // Minimal zero-dependency RFC 3339 parser supporting `YYYY-MM-DDTHH:MM:SS(.fff)?(Z|±HH:MM)`.
    let (date_part, time_tz) = s.split_once('T').or_else(|| s.split_once(' '))?;
    let mut d_parts = date_part.split('-');
    let year: i64 = d_parts.next()?.parse().ok()?;
    let month: u32 = d_parts.next()?.parse().ok()?;
    let day: u32 = d_parts.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let (time_core, offset_secs) = if let Some(stripped) = time_tz.strip_suffix('Z') {
        (stripped, 0i64)
    } else if let Some(pos) = time_tz.rfind(['+', '-']) {
        let (t, tz) = time_tz.split_at(pos);
        let sign = if tz.starts_with('-') { -1i64 } else { 1i64 };
        let (hh, mm) = tz[1..].split_once(':')?;
        let h: i64 = hh.parse().ok()?;
        let m: i64 = mm.parse().ok()?;
        (t, sign * (h * 3600 + m * 60))
    } else {
        (time_tz, 0i64)
    };

    let time_no_frac = time_core.split('.').next()?;
    let mut t_parts = time_no_frac.split(':');
    let hour: i64 = t_parts.next()?.parse().ok()?;
    let min: i64 = t_parts.next()?.parse().ok()?;
    let sec: i64 = t_parts.next()?.parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
        return None;
    }

    // Howard Hinnant's civil-from-days inverse (UTC days since 1970-01-01).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m_adj = if month > 2 {
        i64::from(month) - 3
    } else {
        i64::from(month) + 9
    };
    let doy = (153 * m_adj + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + min * 60 + sec - offset_secs)
}

// ============================================================================
// Live pricing, orphan-exposure budgeting, & `lightsail-plan` (§10.4, §10.5, §10.7)
// ============================================================================

/// Options controlling `lightsail-plan` cost & orphan-exposure estimation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LightsailPlanOptions {
    /// Unique tuning run identifier.
    pub run_id: String,
    /// Estimated active confirmation run duration per topology (default 1.5 h).
    pub run_duration: Duration,
    /// Hourly janitor sweep interval budgeted into orphan exposure (must be `>= 1h`).
    pub janitor_sweep_interval: Duration,
    /// Extra cron delay / missed-sweep margin budgeted into orphan exposure.
    pub cron_delay_margin: Duration,
    /// Egress overage rate beyond prorated bundle transfer allowance (USD/GB).
    pub egress_overage_usd_per_gb: f64,
    /// Whether to verify configured regions against live `lightsail:GetRegions`.
    pub verify_regions: bool,
}

impl Default for LightsailPlanOptions {
    fn default() -> Self {
        Self {
            run_id: "lightsail-run".to_owned(),
            run_duration: Duration::from_secs(5400),
            janitor_sweep_interval: MIN_JANITOR_SWEEP_INTERVAL,
            cron_delay_margin: DEFAULT_CRON_DELAY_MARGIN,
            egress_overage_usd_per_gb: DEFAULT_EGRESS_OVERAGE_USD_PER_GB,
            verify_regions: true,
        }
    }
}

impl LightsailPlanOptions {
    /// Validate planner timing and pricing parameters.
    pub fn validate(&self) -> Result<(), ProviderError> {
        validate_safe_identifier("run_id", &self.run_id)
            .map_err(|e| ls_invalid("lightsail.run_id", e.to_string()))?;
        if self.run_duration.is_zero() {
            return Err(ls_invalid(
                "lightsail.run_duration",
                "run_duration must be > 0",
            ));
        }
        if self.janitor_sweep_interval < MIN_JANITOR_SWEEP_INTERVAL {
            return Err(ls_invalid(
                "lightsail.janitor_sweep_interval",
                "janitor_sweep_interval must be >= 1h (§10.5)",
            ));
        }
        if !self.egress_overage_usd_per_gb.is_finite() || self.egress_overage_usd_per_gb < 0.0 {
            return Err(ls_invalid(
                "lightsail.egress_overage_usd_per_gb",
                format!(
                    "egress_overage_usd_per_gb must be finite and >= 0, got {}",
                    self.egress_overage_usd_per_gb
                ),
            ));
        }
        Ok(())
    }
}

/// Per-node live cost breakdown inside a Lightsail topology estimate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeCostBreakdown {
    /// Logical node role (`server` or `client`).
    pub role: NodeRole,
    /// AWS region.
    pub region: String,
    /// Lightsail bundle ID.
    pub bundle: String,
    /// Optional client scenario label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario: Option<String>,
    /// Live monthly bundle price from `GetBundles` (USD).
    pub monthly_price_usd: f64,
    /// Live hourly price (`monthly_price_usd / 730`).
    pub hourly_price_usd: f64,
    /// Normal expected compute cost for `run_duration` (USD).
    pub expected_compute_usd: f64,
    /// Worst-case orphan-exposure compute cost (`ttl + janitor_sweep + cron_margin`, USD).
    pub orphan_compute_usd: f64,
    /// Expected billable internet egress from this node (GB).
    pub expected_egress_gb: f64,
    /// Prorated included bundle data-transfer allowance (GB).
    pub prorated_allowance_gb: f64,
    /// Estimated egress overage cost beyond prorated allowance (USD).
    pub egress_overage_usd: f64,
}

/// Per-topology cost estimate and budget/egress allocation produced by `lightsail-plan`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopologyCostAllocation {
    /// Topology name (e.g. `"use1-hub"`).
    pub topology_name: String,
    /// Hub server region.
    pub server_region: String,
    /// Hub server bundle ID.
    pub server_bundle: String,
    /// Total instance count (`1` server + `N` clients).
    pub instance_count: usize,
    /// Normal expected compute cost across all instances in this topology (USD).
    pub expected_compute_usd: f64,
    /// Worst-case orphan-exposure compute cost across all instances (USD).
    pub orphan_compute_usd: f64,
    /// Estimated egress overage cost (USD).
    pub egress_usd: f64,
    /// Total worst-case estimated spend (`orphan_compute_usd + egress_usd`, USD).
    pub estimated_usd: f64,
    /// Per-job cost cap allocated to this topology (`sum <= budget_usd`, USD).
    pub allocated_budget_usd: f64,
    /// Hard traffic cap allocated to this topology (`sum <= max_egress_gb`, GB).
    pub max_egress_gb: f64,
    /// Per-node live pricing details.
    pub nodes: Vec<NodeCostBreakdown>,
    /// Diagnostic breakdown notes.
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Complete matrix-wide preflight plan produced by `cargo tokio-tune lightsail-plan`
/// (`lightsail-plan.json`, §10.7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LightsailPlanManifest {
    /// Schema version ([`LIGHTSAIL_PLAN_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Run identifier.
    pub run_id: String,
    /// Configured preflight cap across all topologies (`[lightsail].budget_usd`).
    pub budget_usd: f64,
    /// Configured aggregate hard egress cap (`[lightsail].max_egress_gb`).
    pub max_egress_gb: f64,
    /// Configured orphan TTL in seconds (`[lightsail].ttl`).
    pub ttl_secs: u64,
    /// Worst-case orphan-exposure duration in hours (`ceil((ttl + janitor + margin)/3600)`).
    pub orphan_exposure_hours: f64,
    /// Normal run duration in hours (`ceil(run_duration/3600)`).
    pub normal_run_hours: f64,
    /// Sum of normal expected compute + egress across all topologies (USD).
    pub total_expected_usd: f64,
    /// Sum of worst-case orphan-exposure compute + egress across **all** topologies (USD).
    pub total_estimated_usd: f64,
    /// `true` iff `total_estimated_usd <= budget_usd`.
    pub within_budget: bool,
    /// Explanation when `within_budget == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abort_reason: Option<String>,
    /// Per-topology cost estimates and per-job allocations.
    pub topologies: Vec<TopologyCostAllocation>,
    /// GHA matrix JSON array (`[{ "topology": "...", "allocated_budget_usd": ..., "max_egress_gb": ... }]`).
    pub matrix: Vec<LightsailMatrixEntry>,
}

/// One GitHub Actions matrix job entry emitted by `lightsail-plan --gha-output`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LightsailMatrixEntry {
    /// Topology name matching `[[lightsail.topology]].name`.
    pub topology: String,
    /// Per-job live re-estimation cost ceiling (USD).
    pub allocated_budget_usd: f64,
    /// Per-job hard loadgen egress cap (GB).
    pub max_egress_gb: f64,
}

impl LightsailPlanManifest {
    /// Return `Err` if the summed matrix-wide estimate exceeds `budget_usd`.
    pub fn enforce_budget(&self) -> Result<(), ProviderError> {
        if !self.within_budget {
            return Err(ls_invalid(
                "lightsail.budget_usd",
                self.abort_reason.clone().unwrap_or_else(|| {
                    format!(
                        "summed Lightsail estimate ${:.2} across {} topology/topologies exceeds budget_usd ${:.2}",
                        self.total_estimated_usd,
                        self.topologies.len(),
                        self.budget_usd
                    )
                }),
            ));
        }
        Ok(())
    }

    /// Look up the approved per-job allocation for `topology_name`.
    #[must_use]
    pub fn allocation_for(&self, topology_name: &str) -> Option<&TopologyCostAllocation> {
        self.topologies
            .iter()
            .find(|t| t.topology_name == topology_name)
    }

    /// Save `lightsail-plan.json` to disk safely without following symlinks.
    pub fn write_to_file(&self, path: &Path) -> Result<(), ProviderError> {
        let json = serde_json::to_string_pretty(self).map_err(|e| ProviderError::Telemetry {
            reason: format!("serialize lightsail-plan.json: {e}"),
        })?;
        crate::pipeline::write_regular_file_nofollow(path, format!("{json}\n").as_bytes()).map_err(
            |e| ProviderError::Telemetry {
                reason: format!("write lightsail-plan.json at {}: {e}", path.display()),
            },
        )
    }

    /// Load `lightsail-plan.json` from disk.
    pub fn from_file(path: &Path) -> Result<Self, ProviderError> {
        let raw = fs::read_to_string(path).map_err(|source| ProviderError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_str(&raw).map_err(|e| ProviderError::Telemetry {
            reason: format!("parse lightsail-plan.json at {}: {e}", path.display()),
        })
    }

    /// Render the GitHub Actions approval summary Markdown shown to
    /// `environment: aws-lightsail` reviewers (§10.7).
    #[must_use]
    pub fn render_approval_summary_md(&self) -> String {
        let mut out = String::new();
        let status = if self.within_budget {
            "✅ Within budget (ready for `aws-lightsail` approval)"
        } else {
            "❌ Over budget — Lightsail tier aborted before provisioning"
        };
        let _ = writeln!(
            out,
            "## 💸 AWS Lightsail Preflight Plan (`{}`)\n",
            self.run_id
        );
        let _ = writeln!(out, "**Status:** {status}\n");
        let _ = writeln!(
            out,
            "- **Total worst-case estimate (orphan-adjusted + egress):** **${:.2}** / **${:.2}** budget cap",
            self.total_estimated_usd, self.budget_usd
        );
        let _ = writeln!(
            out,
            "- **Expected normal-run spend ({:.0}h):** ${:.2} · **Orphan exposure window (`ttl` + janitor + margin):** {:.0}h",
            self.normal_run_hours, self.total_expected_usd, self.orphan_exposure_hours
        );
        let _ = writeln!(
            out,
            "- **Aggregate hard egress cap:** {:.1} GB split across {} topology job(s)\n",
            self.max_egress_gb,
            self.topologies.len()
        );
        if let Some(ref reason) = self.abort_reason {
            let _ = writeln!(out, "> **Abort reason:** {reason}\n");
        }
        let _ = writeln!(
            out,
            "| Topology | Hub region / bundle | Nodes | Normal compute | Orphan exposure | Egress overage | Worst-case total | Job cap | Egress cap |"
        );
        let _ = writeln!(out, "|---|---|---:|---:|---:|---:|---:|---:|---:|");
        for topo in &self.topologies {
            let _ = writeln!(
                out,
                "| `{}` | `{}` / `{}` | {} | ${:.2} | ${:.2} | ${:.2} | **${:.2}** | ${:.2} | {:.1} GB |",
                topo.topology_name,
                topo.server_region,
                topo.server_bundle,
                topo.instance_count,
                topo.expected_compute_usd,
                topo.orphan_compute_usd,
                topo.egress_usd,
                topo.estimated_usd,
                topo.allocated_budget_usd,
                topo.max_egress_gb
            );
        }
        let _ = writeln!(
            out,
            "\n> _Preflight estimate uses live `lightsail:GetBundles` pricing. Each matrix job re-estimates live prices and aborts before `CreateInstances` if over its job cap._"
        );
        out
    }
}

/// Compute the live cost estimate for a single [`LightsailTopology`] using
/// freshly queried `GetBundles` pricing (`bundles_by_region`), budgeting BOTH
/// normal run compute AND orphan-exposure compute (`ttl + janitor_sweep + cron_margin`)
/// plus egress overage beyond each node's prorated monthly transfer allowance.
pub fn estimate_topology_cost(
    ls_cfg: &LightsailConfig,
    topology: &LightsailTopology,
    bundles_by_region: &BTreeMap<String, Vec<LightsailBundle>>,
    topo_max_egress_gb: f64,
    opts: &LightsailPlanOptions,
) -> Result<TopologyCostAllocation, ProviderError> {
    opts.validate()?;
    let ttl = ls_cfg.ttl.as_duration();
    if ttl < MIN_LIGHTSAIL_TTL {
        return Err(ls_invalid("lightsail.ttl", "ttl must be >= 1h (§10.5)"));
    }

    let normal_hours = (opts.run_duration.as_secs_f64() / 3600.0).ceil().max(1.0);
    let orphan_total_dur = ttl
        .saturating_add(opts.janitor_sweep_interval)
        .saturating_add(opts.cron_delay_margin);
    let orphan_hours = (orphan_total_dur.as_secs_f64() / 3600.0)
        .ceil()
        .max(normal_hours);

    let lookup_bundle = |region: &str,
                         bundle_id: &str|
     -> Result<&LightsailBundle, ProviderError> {
        let list = bundles_by_region.get(region).ok_or_else(|| {
            ls_invalid(
                "lightsail.region",
                format!("live `GetBundles` data missing for region `{region}`"),
            )
        })?;
        let bundle = list
            .iter()
            .find(|b| b.bundle_id == bundle_id)
            .ok_or_else(|| {
                ls_invalid(
                    "lightsail.bundle",
                    format!(
                        "Lightsail bundle `{bundle_id}` not found in live `GetBundles` for region `{region}`"
                    ),
                )
            })?;
        bundle.validate()?;
        Ok(bundle)
    };

    // Split `topo_max_egress_gb` conservatively between hub server and cross-region clients:
    // Same-region clients use private IP (zero billable internet egress, §10.3/§10.4).
    // Cross-region clients exchange traffic over public IPs: worst-case symmetric split
    // assigns half of billable egress to the server and half divided across cross-region clients.
    let cross_region_count = topology
        .clients
        .iter()
        .filter(|c| c.region != topology.server.region)
        .count();
    let (server_egress_gb, per_cross_client_egress_gb) = if cross_region_count == 0 {
        (0.0, 0.0)
    } else {
        let half = (topo_max_egress_gb.max(0.0)) * 0.5;
        (half, half / (cross_region_count as f64))
    };

    let mut nodes = Vec::with_capacity(1 + topology.clients.len());
    let mut expected_compute_usd = 0.0;
    let mut orphan_compute_usd = 0.0;
    let mut egress_usd = 0.0;

    // Hub server node
    let srv_bundle = lookup_bundle(&topology.server.region, &topology.server.bundle)?;
    let srv_exp_compute = srv_bundle.compute_cost_for_hours(normal_hours);
    let srv_orp_compute = srv_bundle.compute_cost_for_hours(orphan_hours);
    // Conservative: compute allowance against normal run hours (if deleted right after run,
    // AWS prorates transfer allowance to the hours the instance existed).
    let srv_allowance = srv_bundle.prorated_transfer_gb(normal_hours);
    let srv_overage_usd =
        (server_egress_gb - srv_allowance).max(0.0) * opts.egress_overage_usd_per_gb;
    expected_compute_usd += srv_exp_compute;
    orphan_compute_usd += srv_orp_compute;
    egress_usd += srv_overage_usd;
    nodes.push(NodeCostBreakdown {
        role: NodeRole::Server,
        region: topology.server.region.clone(),
        bundle: topology.server.bundle.clone(),
        scenario: None,
        monthly_price_usd: srv_bundle.price_usd_monthly,
        hourly_price_usd: srv_bundle.hourly_price_usd(),
        expected_compute_usd: srv_exp_compute,
        orphan_compute_usd: srv_orp_compute,
        expected_egress_gb: server_egress_gb,
        prorated_allowance_gb: srv_allowance,
        egress_overage_usd: srv_overage_usd,
    });

    // Client nodes
    for client in &topology.clients {
        let cb = lookup_bundle(&client.region, &client.bundle)?;
        let c_exp = cb.compute_cost_for_hours(normal_hours);
        let c_orp = cb.compute_cost_for_hours(orphan_hours);
        let c_egress = if client.region == topology.server.region {
            0.0
        } else {
            per_cross_client_egress_gb
        };
        let c_allowance = cb.prorated_transfer_gb(normal_hours);
        let c_overage = (c_egress - c_allowance).max(0.0) * opts.egress_overage_usd_per_gb;
        expected_compute_usd += c_exp;
        orphan_compute_usd += c_orp;
        egress_usd += c_overage;
        nodes.push(NodeCostBreakdown {
            role: NodeRole::Client,
            region: client.region.clone(),
            bundle: client.bundle.clone(),
            scenario: Some(client.scenario.clone()),
            monthly_price_usd: cb.price_usd_monthly,
            hourly_price_usd: cb.hourly_price_usd(),
            expected_compute_usd: c_exp,
            orphan_compute_usd: c_orp,
            expected_egress_gb: c_egress,
            prorated_allowance_gb: c_allowance,
            egress_overage_usd: c_overage,
        });
    }

    let estimated_usd = orphan_compute_usd + egress_usd;
    let notes = vec![
        format!(
            "live GetBundles pricing across {} node(s): normal ({:.0}h) compute=${expected_compute_usd:.2}, orphan ({:.0}h = ttl+janitor+margin) compute=${orphan_compute_usd:.2}, egress overage=${egress_usd:.2}",
            nodes.len(),
            normal_hours,
            orphan_hours
        ),
        format!(
            "cross-region clients: {cross_region_count}/{} (same-region clients use private IP with $0 internet egress)",
            topology.clients.len()
        ),
    ];

    Ok(TopologyCostAllocation {
        topology_name: topology.name.clone(),
        server_region: topology.server.region.clone(),
        server_bundle: topology.server.bundle.clone(),
        instance_count: nodes.len(),
        expected_compute_usd,
        orphan_compute_usd,
        egress_usd,
        estimated_usd,
        allocated_budget_usd: estimated_usd,
        max_egress_gb: topo_max_egress_gb,
        nodes,
        notes,
    })
}

/// Build the matrix-wide preflight [`LightsailPlanManifest`] across **all**
/// `[[lightsail.topology]]` entries using live `lightsail:GetBundles` pricing,
/// summing every topology's worst-case spend against `lightsail.budget_usd`,
/// and splitting `budget_usd` and `max_egress_gb` into per-job allocations (§10.7).
pub fn build_lightsail_plan<A: LightsailApi + ?Sized>(
    api: &A,
    ls_cfg: &LightsailConfig,
    opts: &LightsailPlanOptions,
) -> Result<LightsailPlanManifest, ProviderError> {
    ls_cfg
        .validate()
        .map_err(|e| ls_invalid("lightsail", e.to_string()))?;
    opts.validate()?;
    if ls_cfg.topologies.is_empty() {
        return Err(ls_invalid(
            "lightsail.topology",
            "lightsail-plan requires at least one [[lightsail.topology]] entry",
        ));
    }

    // Collect every unique AWS region referenced by any topology.
    let mut needed_regions = BTreeSet::new();
    for topo in &ls_cfg.topologies {
        needed_regions.insert(topo.server.region.clone());
        for client in &topo.clients {
            needed_regions.insert(client.region.clone());
        }
    }

    if opts.verify_regions {
        let valid_regions: BTreeSet<String> = api.get_regions()?.into_iter().collect();
        for reg in &needed_regions {
            if !valid_regions.contains(reg) {
                return Err(ls_invalid(
                    "lightsail.region",
                    format!("configured region `{reg}` is not returned by live `GetRegions`"),
                ));
            }
        }
    }

    let mut bundles_by_region = BTreeMap::new();
    for reg in &needed_regions {
        let bundles = api.get_bundles(reg)?;
        bundles_by_region.insert(reg.clone(), bundles);
    }

    // Split `max_egress_gb` across topologies weighted by cross-region client count
    // (falling back to equal split if all topologies are same-region-only).
    let weights: Vec<usize> = ls_cfg
        .topologies
        .iter()
        .map(|t| {
            t.clients
                .iter()
                .filter(|c| c.region != t.server.region)
                .count()
        })
        .collect();
    let total_weight: usize = weights.iter().sum();

    let mut topologies = Vec::with_capacity(ls_cfg.topologies.len());
    let mut total_expected_usd = 0.0;
    let mut total_estimated_usd = 0.0;

    for (idx, topo) in ls_cfg.topologies.iter().enumerate() {
        let topo_egress_cap = if total_weight == 0 {
            ls_cfg.max_egress_gb / (ls_cfg.topologies.len() as f64)
        } else {
            ls_cfg.max_egress_gb * ((weights[idx] as f64) / (total_weight as f64))
        };
        let alloc =
            estimate_topology_cost(ls_cfg, topo, &bundles_by_region, topo_egress_cap, opts)?;
        total_expected_usd += alloc.expected_compute_usd + alloc.egress_usd;
        total_estimated_usd += alloc.estimated_usd;
        topologies.push(alloc);
    }

    let within_budget = total_estimated_usd <= ls_cfg.budget_usd + 1e-9;
    let abort_reason = if within_budget {
        None
    } else {
        Some(format!(
            "summed worst-case Lightsail estimate ${total_estimated_usd:.2} across {} topology/topologies exceeds budget_usd ${:.2} (aborted before provisioning)",
            topologies.len(),
            ls_cfg.budget_usd
        ))
    };

    // Allocate per-job budget ceilings that sum to at most `budget_usd` (each
    // job gets its exact estimate plus a small proportional share of remaining
    // headroom capped at +10% so minor live price fluctuations don't cause spurious
    // aborts while guaranteeing `sum(allocated_budget_usd) <= budget_usd`).
    if within_budget && total_estimated_usd > 0.0 {
        let headroom = (ls_cfg.budget_usd - total_estimated_usd).max(0.0);
        let shared_buffer = headroom.min(total_estimated_usd * 0.10);
        for topo in &mut topologies {
            let share = topo.estimated_usd / total_estimated_usd;
            topo.allocated_budget_usd =
                ((topo.estimated_usd + shared_buffer * share) * 100.0).floor() / 100.0;
            // Ensure rounding never drops a job's allocation below its own estimate
            // while remaining <= budget_usd.
            if topo.allocated_budget_usd < topo.estimated_usd {
                topo.allocated_budget_usd = topo.estimated_usd;
            }
        }
    }

    let normal_run_hours = (opts.run_duration.as_secs_f64() / 3600.0).ceil().max(1.0);
    let orphan_exposure_hours = (ls_cfg
        .ttl
        .as_duration()
        .saturating_add(opts.janitor_sweep_interval)
        .saturating_add(opts.cron_delay_margin)
        .as_secs_f64()
        / 3600.0)
        .ceil()
        .max(normal_run_hours);

    let matrix = topologies
        .iter()
        .map(|t| LightsailMatrixEntry {
            topology: t.topology_name.clone(),
            allocated_budget_usd: t.allocated_budget_usd,
            max_egress_gb: t.max_egress_gb,
        })
        .collect();

    Ok(LightsailPlanManifest {
        schema_version: LIGHTSAIL_PLAN_SCHEMA_VERSION,
        run_id: opts.run_id.clone(),
        budget_usd: ls_cfg.budget_usd,
        max_egress_gb: ls_cfg.max_egress_gb,
        ttl_secs: ls_cfg.ttl.as_duration().as_secs(),
        orphan_exposure_hours,
        normal_run_hours,
        total_expected_usd,
        total_estimated_usd,
        within_budget,
        abort_reason,
        topologies,
        matrix,
    })
}

// ============================================================================
// Ephemeral SSH keypair management & cloud-init user-data (§10.5)
// ============================================================================

/// Ephemeral Ed25519 client + host SSH keypairs and `known_hosts` directory
/// created per Lightsail job and automatically deleted on [`Drop`] (§10.5).
#[derive(Debug)]
pub struct EphemeralSshKeys {
    dir: PathBuf,
    client_private_key_path: PathBuf,
    client_public_key: String,
    host_private_key: String,
    host_public_key: String,
    known_hosts_path: PathBuf,
}

impl EphemeralSshKeys {
    /// Generate fresh ephemeral Ed25519 client & host keypairs using `ssh-keygen`.
    pub fn generate<R: CommandRunner + ?Sized>(runner: &R) -> Result<Self, ProviderError> {
        let seq = EPHEMERAL_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("tokio-tune-ls-ssh-{}-{seq}", std::process::id()));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).map_err(|source| ProviderError::Io {
            path: dir.clone(),
            source,
        })?;
        set_private_dir_mode(&dir)?;

        let client_priv = dir.join("client_ed25519");
        let client_pub = dir.join("client_ed25519.pub");
        let host_priv = dir.join("host_ed25519");
        let host_pub = dir.join("host_ed25519.pub");
        let known_hosts = dir.join("known_hosts");

        for (label, target) in [("client", &client_priv), ("host", &host_priv)] {
            let req = ExecRequest::new("ssh-keygen")
                .args([
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    &format!("tokio-tune-ephemeral-{label}"),
                    "-f",
                    &target.display().to_string(),
                ])
                .timeout(Duration::from_secs(30));
            let out = runner.run(&req)?;
            if !out.is_success() {
                let _ = fs::remove_dir_all(&dir);
                return Err(ProviderError::CommandFailed {
                    program: "ssh-keygen".to_owned(),
                    args: req.args,
                    exit_code: out.exit_code,
                    stderr: out.stderr.trim().to_owned(),
                });
            }
        }

        let client_public_key =
            fs::read_to_string(&client_pub).map_err(|source| ProviderError::Io {
                path: client_pub.clone(),
                source,
            })?;
        let host_private_key =
            fs::read_to_string(&host_priv).map_err(|source| ProviderError::Io {
                path: host_priv.clone(),
                source,
            })?;
        let host_public_key =
            fs::read_to_string(&host_pub).map_err(|source| ProviderError::Io {
                path: host_pub.clone(),
                source,
            })?;

        validate_ssh_key_material("client_public_key", &client_public_key)?;
        validate_ssh_key_material("host_private_key", &host_private_key)?;
        validate_ssh_key_material("host_public_key", &host_public_key)?;

        set_private_file_mode(&client_priv)?;
        fs::write(&known_hosts, "").map_err(|source| ProviderError::Io {
            path: known_hosts.clone(),
            source,
        })?;
        set_private_file_mode(&known_hosts)?;

        Ok(Self {
            dir,
            client_private_key_path: client_priv,
            client_public_key: client_public_key.trim().to_owned(),
            host_private_key: host_private_key.trim_end().to_owned(),
            host_public_key: host_public_key.trim().to_owned(),
            known_hosts_path: known_hosts,
        })
    }

    /// Construct deterministic ephemeral key files in a fresh temporary directory
    /// (for unit/integration tests that do not spawn `ssh-keygen`).
    pub fn from_pem_material(
        client_private_key: &str,
        client_public_key: &str,
        host_private_key: &str,
        host_public_key: &str,
    ) -> Result<Self, ProviderError> {
        validate_ssh_key_material("client_private_key", client_private_key)?;
        validate_ssh_key_material("client_public_key", client_public_key)?;
        validate_ssh_key_material("host_private_key", host_private_key)?;
        validate_ssh_key_material("host_public_key", host_public_key)?;

        let seq = EPHEMERAL_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "tokio-tune-ls-ssh-test-{}-{seq}",
            std::process::id()
        ));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).map_err(|source| ProviderError::Io {
            path: dir.clone(),
            source,
        })?;
        set_private_dir_mode(&dir)?;

        let client_priv = dir.join("client_ed25519");
        let known_hosts = dir.join("known_hosts");
        fs::write(&client_priv, format!("{}\n", client_private_key.trim_end())).map_err(
            |source| ProviderError::Io {
                path: client_priv.clone(),
                source,
            },
        )?;
        set_private_file_mode(&client_priv)?;
        fs::write(&known_hosts, "").map_err(|source| ProviderError::Io {
            path: known_hosts.clone(),
            source,
        })?;
        set_private_file_mode(&known_hosts)?;

        Ok(Self {
            dir,
            client_private_key_path: client_priv,
            client_public_key: client_public_key.trim().to_owned(),
            host_private_key: host_private_key.trim_end().to_owned(),
            host_public_key: host_public_key.trim().to_owned(),
            known_hosts_path: known_hosts,
        })
    }

    /// Path to the ephemeral client private key (`0600`).
    #[must_use]
    pub fn client_private_key_path(&self) -> &Path {
        &self.client_private_key_path
    }

    /// Path to the strict `known_hosts` file pinned to the ephemeral host public key.
    #[must_use]
    pub fn known_hosts_path(&self) -> &Path {
        &self.known_hosts_path
    }

    /// Ephemeral client public key (`ssh-ed25519 ...`).
    #[must_use]
    pub fn client_public_key(&self) -> &str {
        &self.client_public_key
    }

    /// Ephemeral host public key (`ssh-ed25519 ...`).
    #[must_use]
    pub fn host_public_key(&self) -> &str {
        &self.host_public_key
    }

    /// Pin `host_ip` in `known_hosts` to the ephemeral host public key so
    /// `StrictHostKeyChecking=yes` verifies identity with zero TOFU window.
    pub fn add_known_host(&self, host_ip: &str) -> Result<(), ProviderError> {
        let parsed: IpAddr = host_ip.trim().parse().map_err(|_| {
            ls_invalid(
                "lightsail.known_hosts",
                format!("invalid host IP `{host_ip}`"),
            )
        })?;
        let mut content = fs::read_to_string(&self.known_hosts_path).unwrap_or_default();
        let entry = format!("{parsed} {}\n", self.host_public_key);
        if !content.contains(&entry) {
            content.push_str(&entry);
            fs::write(&self.known_hosts_path, content).map_err(|source| ProviderError::Io {
                path: self.known_hosts_path.clone(),
                source,
            })?;
            set_private_file_mode(&self.known_hosts_path)?;
        }
        Ok(())
    }

    /// Render cloud-init `user-data` bootstrap script injecting both the
    /// ephemeral host Ed25519 keypair and the ephemeral client public key (§10.5).
    pub fn build_user_data(&self, ssh_user: &str) -> Result<String, ProviderError> {
        validate_safe_identifier("ssh_user", ssh_user)
            .map_err(|e| ls_invalid("lightsail.ssh_user", e.to_string()))?;
        validate_ssh_key_material("client_public_key", &self.client_public_key)?;
        validate_ssh_key_material("host_private_key", &self.host_private_key)?;
        validate_ssh_key_material("host_public_key", &self.host_public_key)?;

        Ok(format!(
            r#"#!/usr/bin/env bash
set -euo pipefail

# Inject ephemeral host Ed25519 keypair (verified with StrictHostKeyChecking=yes)
umask 077
rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub
cat <<'TOKIO_TUNE_HOST_PRIV_EOF' >/etc/ssh/ssh_host_ed25519_key
{host_priv}
TOKIO_TUNE_HOST_PRIV_EOF
chmod 0600 /etc/ssh/ssh_host_ed25519_key

cat <<'TOKIO_TUNE_HOST_PUB_EOF' >/etc/ssh/ssh_host_ed25519_key.pub
{host_pub}
TOKIO_TUNE_HOST_PUB_EOF
chmod 0644 /etc/ssh/ssh_host_ed25519_key.pub

mkdir -p /etc/ssh/sshd_config.d
cat <<'TOKIO_TUNE_SSHD_EOF' >/etc/ssh/sshd_config.d/99-tokio-tune-ephemeral.conf
HostKey /etc/ssh/ssh_host_ed25519_key
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
TOKIO_TUNE_SSHD_EOF

# Inject ephemeral client public key
install -d -m 0700 -o {ssh_user} -g {ssh_user} /home/{ssh_user}/.ssh
cat <<'TOKIO_TUNE_CLIENT_PUB_EOF' >/home/{ssh_user}/.ssh/authorized_keys
{client_pub}
TOKIO_TUNE_CLIENT_PUB_EOF
chown {ssh_user}:{ssh_user} /home/{ssh_user}/.ssh/authorized_keys
chmod 0600 /home/{ssh_user}/.ssh/authorized_keys

systemctl reload ssh || systemctl reload sshd || systemctl restart ssh || true
"#,
            host_priv = self.host_private_key,
            host_pub = self.host_public_key,
            client_pub = self.client_public_key,
            ssh_user = ssh_user,
        ))
    }
}

impl Drop for EphemeralSshKeys {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn validate_ssh_key_material(field: &str, text: &str) -> Result<(), ProviderError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ls_invalid(field, "SSH key material must be non-empty"));
    }
    if trimmed.contains('\0')
        || trimmed.contains("TOKIO_TUNE_")
        || trimmed
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(ls_invalid(
            field,
            "SSH key material contains forbidden control characters or heredoc sentinel",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn set_private_dir_mode(path: &Path) -> Result<(), ProviderError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| {
        ProviderError::Io {
            path: path.to_path_buf(),
            source,
        }
    })
}

#[cfg(not(unix))]
fn set_private_dir_mode(_path: &Path) -> Result<(), ProviderError> {
    Ok(())
}

#[cfg(unix)]
fn set_private_file_mode(path: &Path) -> Result<(), ProviderError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
        ProviderError::Io {
            path: path.to_path_buf(),
            source,
        }
    })
}

#[cfg(not(unix))]
fn set_private_file_mode(_path: &Path) -> Result<(), ProviderError> {
    Ok(())
}

// ============================================================================
// LightsailProvider implementing Provider (§10.2–§10.5, §10.7)
// ============================================================================

/// Runtime configuration for [`LightsailProvider`].
#[derive(Debug, Clone)]
pub struct LightsailProviderConfig {
    /// Validated `[lightsail]` harness section.
    pub lightsail: LightsailConfig,
    /// Specific `[[lightsail.topology]]` name owned by this matrix job.
    pub topology_name: String,
    /// Current GHA runner egress IP address (SSH 22 scoped strictly to this host CIDR).
    pub runner_egress_ip: IpAddr,
    /// Application ports opened on the server strictly to client node CIDRs.
    pub app_ports: Vec<AppPortSpec>,
    /// Per-job budget ceiling allocated by `lightsail-plan` (live re-estimate
    /// aborts BEFORE `CreateInstances` if exceeded, §10.7).
    pub per_job_allocation_usd: Option<f64>,
    /// Per-job hard egress cap allocated by `lightsail-plan` (GB).
    pub per_job_max_egress_gb: Option<f64>,
    /// Cost-planning options (run duration, janitor interval, cron margin, overage rate).
    pub plan_options: LightsailPlanOptions,
    /// SSH login username (default `"ubuntu"`).
    pub ssh_user: String,
    /// Maximum polling attempts waiting for an instance to reach `running`.
    pub ready_max_polls: usize,
    /// Delay between readiness polling attempts.
    pub ready_poll_interval: Duration,
}

impl LightsailProviderConfig {
    /// Construct a provider configuration for one topology job from a validated
    /// [`HarnessConfig`] and optional approved [`TopologyCostAllocation`].
    pub fn from_harness(
        harness: &HarnessConfig,
        topology_name: impl Into<String>,
        runner_egress_ip: IpAddr,
        allocation: Option<&TopologyCostAllocation>,
    ) -> Result<Self, ProviderError> {
        let ls_cfg = harness.lightsail.as_ref().ok_or_else(|| {
            ls_invalid(
                "lightsail",
                "harness config is missing `[lightsail]` section",
            )
        })?;
        ls_cfg
            .validate()
            .map_err(|e| ls_invalid("lightsail", e.to_string()))?;
        let topo_name = topology_name.into();
        if !ls_cfg.topologies.iter().any(|t| t.name == topo_name) {
            return Err(ls_invalid(
                "lightsail.topology",
                format!("topology `{topo_name}` not found in [[lightsail.topology]]"),
            ));
        }
        let _ = ip_to_strict_host_cidr(runner_egress_ip)?;
        Ok(Self {
            lightsail: ls_cfg.clone(),
            topology_name: topo_name,
            runner_egress_ip,
            app_ports: derive_app_ports_from_harness(harness),
            per_job_allocation_usd: allocation.map(|a| a.allocated_budget_usd),
            per_job_max_egress_gb: allocation.map(|a| a.max_egress_gb),
            plan_options: LightsailPlanOptions::default(),
            ssh_user: DEFAULT_LIGHTSAIL_SSH_USER.to_owned(),
            ready_max_polls: 60,
            ready_poll_interval: Duration::from_secs(5),
        })
    }

    /// Borrow the configured [`LightsailTopology`] for this job.
    pub fn topology(&self) -> Result<&LightsailTopology, ProviderError> {
        self.lightsail
            .topologies
            .iter()
            .find(|t| t.name == self.topology_name)
            .ok_or_else(|| {
                ls_invalid(
                    "lightsail.topology",
                    format!("topology `{}` not found in [lightsail]", self.topology_name),
                )
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrackedInstance {
    region: String,
    name: String,
}

/// AWS Lightsail [`Provider`] implementation (`docs/design.md` §10.2–§10.5).
pub struct LightsailProvider<A: LightsailApi, R: CommandRunner = SystemCommandRunner> {
    api: A,
    runner: R,
    config: LightsailProviderConfig,
    ssh_keys: EphemeralSshKeys,
    tracked: Mutex<BTreeMap<String, Vec<TrackedInstance>>>,
}

impl<A: LightsailApi, R: CommandRunner> LightsailProvider<A, R> {
    /// Construct a [`LightsailProvider`] generating fresh ephemeral Ed25519
    /// client + host SSH keypairs via `ssh-keygen`.
    pub fn new(api: A, runner: R, config: LightsailProviderConfig) -> Result<Self, ProviderError> {
        let ssh_keys = EphemeralSshKeys::generate(&runner)?;
        Self::with_ssh_keys(api, runner, config, ssh_keys)
    }

    /// Construct a [`LightsailProvider`] with pre-constructed [`EphemeralSshKeys`]
    /// (ideal for deterministic unit/integration tests).
    pub fn with_ssh_keys(
        api: A,
        runner: R,
        config: LightsailProviderConfig,
        ssh_keys: EphemeralSshKeys,
    ) -> Result<Self, ProviderError> {
        config
            .lightsail
            .validate()
            .map_err(|e| ls_invalid("lightsail", e.to_string()))?;
        let _ = config.topology()?;
        let _ = ip_to_strict_host_cidr(config.runner_egress_ip)?;
        config.plan_options.validate()?;
        Ok(Self {
            api,
            runner,
            config,
            ssh_keys,
            tracked: Mutex::new(BTreeMap::new()),
        })
    }

    /// Borrow the underlying [`LightsailApi`].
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

    /// Perform live `GetBundles` re-estimation for this job's topology and return
    /// the [`TopologyCostAllocation`].
    pub fn reestimate_live(
        &self,
        duration: Duration,
    ) -> Result<TopologyCostAllocation, ProviderError> {
        let topo = self.config.topology()?;
        let mut regions = BTreeSet::new();
        regions.insert(topo.server.region.clone());
        for c in &topo.clients {
            regions.insert(c.region.clone());
        }
        let mut bundles_by_region = BTreeMap::new();
        for reg in &regions {
            bundles_by_region.insert(reg.clone(), self.api.get_bundles(reg)?);
        }
        let mut opts = self.config.plan_options.clone();
        if !duration.is_zero() {
            opts.run_duration = duration;
        }
        let egress_cap = self
            .config
            .per_job_max_egress_gb
            .unwrap_or(self.config.lightsail.max_egress_gb);
        estimate_topology_cost(
            &self.config.lightsail,
            topo,
            &bundles_by_region,
            egress_cap,
            &opts,
        )
    }

    fn record_created(&self, run_id: &str, region: &str, name: &str) {
        if let Ok(mut guard) = self.tracked.lock() {
            guard
                .entry(run_id.to_owned())
                .or_default()
                .push(TrackedInstance {
                    region: region.to_owned(),
                    name: name.to_owned(),
                });
        }
    }

    fn cleanup_instances_best_effort(&self, created: &[TrackedInstance]) -> Vec<String> {
        let mut errs = Vec::new();
        for inst in created.iter().rev() {
            if let Err(e) = self.api.delete_instance(&inst.region, &inst.name) {
                errs.push(format!("{}/{}: {e}", inst.region, inst.name));
            }
        }
        errs
    }

    fn wait_instance_running_with_deadline(
        &self,
        region: &str,
        name: &str,
        deadline: Option<(Duration, &dyn Fn() -> Duration)>,
    ) -> Result<LightsailInstanceInfo, ProviderError> {
        let polls = self.config.ready_max_polls.max(1);
        for attempt in 0..polls {
            if let Some((work_budget, now_elapsed)) = deadline {
                let elapsed = now_elapsed();
                if elapsed >= work_budget {
                    return Err(ProviderError::Timeout {
                        command: format!(
                            "lightsail real-path duration budget exhausted while waiting for instance `{name}` ({region}) to become ready (work cutoff {}s, elapsed {}s, reserved for cleanup)",
                            work_budget.as_secs(),
                            elapsed.as_secs()
                        ),
                        timeout: work_budget,
                    });
                }
            }
            let info = self.api.get_instance(region, name)?;
            let has_ip = if self.config.lightsail.ip_address_type == "ipv6" {
                !info.ipv6_addresses.is_empty()
            } else {
                info.public_ip.is_some()
            };
            if info.state.eq_ignore_ascii_case("running") && has_ip {
                return Ok(info);
            }
            if matches!(
                info.state.to_ascii_lowercase().as_str(),
                "stopped" | "stopping" | "terminated" | "error"
            ) {
                return Err(ProviderError::Telemetry {
                    reason: format!(
                        "Lightsail instance `{name}` in `{region}` entered terminal state `{}`",
                        info.state
                    ),
                });
            }
            if attempt + 1 < polls {
                if let Some((work_budget, now_elapsed)) = deadline {
                    let elapsed = now_elapsed();
                    if elapsed >= work_budget {
                        return Err(ProviderError::Timeout {
                            command: format!(
                                "lightsail real-path duration budget exhausted while waiting for instance `{name}` ({region}) to become ready (work cutoff {}s, elapsed {}s, reserved for cleanup)",
                                work_budget.as_secs(),
                                elapsed.as_secs()
                            ),
                            timeout: work_budget,
                        });
                    }
                    let sleep_dur = self
                        .config
                        .ready_poll_interval
                        .min(work_budget.saturating_sub(elapsed));
                    if !sleep_dur.is_zero() {
                        std::thread::sleep(sleep_dur);
                    }
                } else if !self.config.ready_poll_interval.is_zero() {
                    std::thread::sleep(self.config.ready_poll_interval);
                }
            }
        }
        Err(ProviderError::Timeout {
            command: format!("wait Lightsail instance `{name}` ({region}) running"),
            timeout: self.config.ready_poll_interval.saturating_mul(polls as u32),
        })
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

    fn ssh_target_ip(node: &NodeHandle) -> Result<&str, ProviderError> {
        let ip = node
            .metadata
            .get("ssh_ip")
            .map(String::as_str)
            .unwrap_or(node.address.as_str());
        let _: IpAddr = ip
            .parse()
            .map_err(|_| ls_invalid("node.ssh_ip", format!("invalid SSH IP `{ip}`")))?;
        Ok(ip)
    }

    /// Push a `bin.tar` artifact to `node` via `scp` and extract it remotely into
    /// `remote_extract_dir` (preserving executable bits, §9.4 & §10.5).
    pub fn push_and_extract_bin_tar(
        &self,
        node: &NodeHandle,
        local_tar: &Path,
        remote_extract_dir: &str,
    ) -> Result<(), ProviderError> {
        if remote_extract_dir.trim().is_empty()
            || remote_extract_dir.contains('\0')
            || remote_extract_dir.contains("..")
        {
            return Err(ls_invalid(
                "remote_extract_dir",
                format!("invalid remote extract directory `{remote_extract_dir}`"),
            ));
        }
        let remote_tar = PathBuf::from(format!(
            "{}/bin.tar",
            remote_extract_dir.trim_end_matches('/')
        ));
        let mkdir_out = self.exec(
            node,
            &ExecRequest::new("mkdir").args(["-p", remote_extract_dir]),
        )?;
        if !mkdir_out.is_success() {
            return Err(ProviderError::CommandFailed {
                program: "mkdir".to_owned(),
                args: vec!["-p".to_owned(), remote_extract_dir.to_owned()],
                exit_code: mkdir_out.exit_code,
                stderr: mkdir_out.stderr,
            });
        }
        self.push(
            node,
            &[FileTransfer {
                local_path: local_tar.to_path_buf(),
                remote_path: remote_tar.clone(),
                executable: false,
            }],
        )?;
        let tar_out = self.exec(
            node,
            &ExecRequest::new("tar").args([
                "-C",
                remote_extract_dir,
                "-xf",
                &remote_tar.display().to_string(),
            ]),
        )?;
        if !tar_out.is_success() {
            return Err(ProviderError::CommandFailed {
                program: "tar".to_owned(),
                args: vec![
                    "-C".to_owned(),
                    remote_extract_dir.to_owned(),
                    "-xf".to_owned(),
                    remote_tar.display().to_string(),
                ],
                exit_code: tar_out.exit_code,
                stderr: tar_out.stderr,
            });
        }
        Ok(())
    }
    /// Provision Lightsail instances while enforcing an optional monotonic
    /// `work_budget` cutoff across instance creation, readiness polling, and
    /// firewall port scoping; any timeout or failure deletes every already-created
    /// instance before returning so cleanup never overruns into the reserve window.
    pub fn provision_with_deadline<C: Fn() -> Duration>(
        &self,
        topology: &TopologySpec,
        work_budget: Option<Duration>,
        now_elapsed: C,
    ) -> Result<ProvisionedNodes, ProviderError> {
        let deadline: Option<(Duration, &dyn Fn() -> Duration)> =
            work_budget.map(|b| (b, &now_elapsed as &dyn Fn() -> Duration));
        let check_deadline = |stage: &str| -> Result<(), ProviderError> {
            if let Some((budget, clock)) = deadline {
                let elapsed = clock();
                if elapsed >= budget {
                    return Err(ProviderError::Timeout {
                        command: format!(
                            "lightsail real-path duration budget exhausted before {stage} (work cutoff {}s, elapsed {}s, reserved for cleanup)",
                            budget.as_secs(),
                            elapsed.as_secs()
                        ),
                        timeout: budget,
                    });
                }
            }
            Ok(())
        };

        topology.validate()?;
        let ls_topo = self.config.topology()?;

        // 1. Live `GetBundles` re-estimation BEFORE any `CreateInstances` call (§10.7).
        let live_est = self.reestimate_live(self.config.plan_options.run_duration)?;
        let cap_usd = self
            .config
            .per_job_allocation_usd
            .unwrap_or(self.config.lightsail.budget_usd)
            .min(self.config.lightsail.budget_usd);
        if !live_est.estimated_usd.is_finite() || live_est.estimated_usd > cap_usd + 1e-9 {
            return Err(ls_invalid(
                "lightsail.allocation",
                format!(
                    "live re-estimate ${:.2} for topology `{}` exceeds per-job allocation ${:.2}; aborting before CreateInstances",
                    live_est.estimated_usd, ls_topo.name, cap_usd
                ),
            ));
        }

        // 2. Build creation-time tags (NEVER TagResource) and ephemeral SSH user-data.
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(1_700_000_000);
        let expires_at =
            now_secs.saturating_add(self.config.lightsail.ttl.as_duration().as_secs() as i64);
        let tags = build_creation_tags(&topology.run_id, &ls_topo.name, expires_at)?;
        let user_data = self.ssh_keys.build_user_data(&self.config.ssh_user)?;

        // 3. Create hub server + all client instances, tracking EVERY created instance
        //    immediately so any mid-provisioning error triggers DeleteInstance cleanup!
        let mut created: Vec<TrackedInstance> = Vec::with_capacity(1 + ls_topo.clients.len());
        let server_name = format!(
            "tt-{}-{}-srv",
            sanitize_name_token(&topology.run_id),
            sanitize_name_token(&ls_topo.name)
        );
        let server_az = format!("{}a", ls_topo.server.region);
        let server_req = CreateInstanceRequest {
            region: ls_topo.server.region.clone(),
            availability_zone: server_az,
            instance_name: server_name.clone(),
            blueprint_id: self.config.lightsail.blueprint.clone(),
            bundle_id: ls_topo.server.bundle.clone(),
            ip_address_type: self.config.lightsail.ip_address_type.clone(),
            user_data: user_data.clone(),
            tags: tags.clone(),
        };

        let result: Result<ProvisionedNodes, ProviderError> = (|| {
            check_deadline("create server instance")?;
            self.api.create_instance(&server_req)?;
            let srv_tracked = TrackedInstance {
                region: server_req.region.clone(),
                name: server_req.instance_name.clone(),
            };
            self.record_created(&topology.run_id, &srv_tracked.region, &srv_tracked.name);
            created.push(srv_tracked);

            let mut client_specs = Vec::with_capacity(ls_topo.clients.len());
            for (idx, client) in ls_topo.clients.iter().enumerate() {
                check_deadline("create client instance")?;
                let c_name = format!(
                    "tt-{}-{}-c{idx}",
                    sanitize_name_token(&topology.run_id),
                    sanitize_name_token(&ls_topo.name)
                );
                let c_req = CreateInstanceRequest {
                    region: client.region.clone(),
                    availability_zone: format!("{}a", client.region),
                    instance_name: c_name.clone(),
                    blueprint_id: self.config.lightsail.blueprint.clone(),
                    bundle_id: client.bundle.clone(),
                    ip_address_type: self.config.lightsail.ip_address_type.clone(),
                    user_data: user_data.clone(),
                    tags: tags.clone(),
                };
                self.api.create_instance(&c_req)?;
                let c_tracked = TrackedInstance {
                    region: c_req.region.clone(),
                    name: c_req.instance_name.clone(),
                };
                self.record_created(&topology.run_id, &c_tracked.region, &c_tracked.name);
                created.push(c_tracked);
                client_specs.push((client, c_name));
            }

            // 4. Wait until server + all clients are running with assigned IPs.
            let srv_info = self.wait_instance_running_with_deadline(
                &ls_topo.server.region,
                &server_name,
                deadline,
            )?;
            let srv_pub_ip = if self.config.lightsail.ip_address_type == "ipv6" {
                srv_info
                    .ipv6_addresses
                    .first()
                    .cloned()
                    .or_else(|| srv_info.public_ip.clone())
            } else {
                srv_info.public_ip.clone()
            }
            .ok_or_else(|| ProviderError::Telemetry {
                reason: format!("Lightsail server `{server_name}` missing reachable IP address"),
            })?;
            let srv_priv_ip = srv_info
                .private_ip
                .clone()
                .unwrap_or_else(|| srv_pub_ip.clone());
            self.ssh_keys.add_known_host(&srv_pub_ip)?;

            let mut client_infos = Vec::with_capacity(client_specs.len());
            let mut client_firewall_ips = Vec::new();
            for (client_spec, c_name) in &client_specs {
                let c_info = self.wait_instance_running_with_deadline(
                    &client_spec.region,
                    c_name,
                    deadline,
                )?;
                let c_pub_ip = if self.config.lightsail.ip_address_type == "ipv6" {
                    c_info
                        .ipv6_addresses
                        .first()
                        .cloned()
                        .or_else(|| c_info.public_ip.clone())
                } else {
                    c_info.public_ip.clone()
                }
                .ok_or_else(|| ProviderError::Telemetry {
                    reason: format!("Lightsail client `{c_name}` missing reachable IP address"),
                })?;
                self.ssh_keys.add_known_host(&c_pub_ip)?;
                let parsed_pub: IpAddr =
                    c_pub_ip.parse().map_err(|_| ProviderError::Telemetry {
                        reason: format!("invalid client publicIpAddress `{c_pub_ip}`"),
                    })?;
                client_firewall_ips.push(parsed_pub);
                // Same-region clients connect over private IP (§10.3/§10.4), so allow their
                // private IP in server firewall rules too if present.
                if client_spec.region == ls_topo.server.region
                    && let Some(ref priv_str) = c_info.private_ip
                    && let Ok(parsed_priv) = priv_str.parse::<IpAddr>()
                {
                    client_firewall_ips.push(parsed_priv);
                }
                for v6 in &c_info.ipv6_addresses {
                    if let Ok(parsed_v6) = v6.parse::<IpAddr>() {
                        client_firewall_ips.push(parsed_v6);
                    }
                }
                client_infos.push((*client_spec, c_info, c_pub_ip));
            }

            // 5. Apply strictly scoped PutInstancePublicPorts rules (SSH to runner IP only;
            //    server app ports to client IPs only; clients SSH only, §10.4).
            check_deadline("apply firewall rules")?;
            let srv_ports = build_scoped_port_rules(
                NodeRole::Server,
                self.config.runner_egress_ip,
                &client_firewall_ips,
                &self.config.app_ports,
            )?;
            self.api
                .put_instance_public_ports(&ls_topo.server.region, &server_name, &srv_ports)?;

            let cli_ports =
                build_scoped_port_rules(NodeRole::Client, self.config.runner_egress_ip, &[], &[])?;
            for (client_spec, c_info, _) in &client_infos {
                check_deadline("apply client firewall rules")?;
                self.api.put_instance_public_ports(
                    &client_spec.region,
                    &c_info.name,
                    &cli_ports,
                )?;
            }

            // 6. Assemble ProvisionedNodes handles.
            let mut srv_meta = BTreeMap::new();
            srv_meta.insert("region".to_owned(), ls_topo.server.region.clone());
            srv_meta.insert("bundle".to_owned(), ls_topo.server.bundle.clone());
            srv_meta.insert("topology".to_owned(), ls_topo.name.clone());
            srv_meta.insert("ssh_ip".to_owned(), srv_pub_ip.clone());
            srv_meta.insert("private_ip".to_owned(), srv_priv_ip.clone());
            srv_meta.insert("public_ip".to_owned(), srv_pub_ip.clone());

            let server_handle = NodeHandle {
                id: server_name.clone(),
                role: NodeRole::Server,
                address: srv_pub_ip.clone(),
                namespace: None,
                interface: None,
                allowed_cpus: topology.server_cpus.clone(),
                metadata: srv_meta,
            };

            let mut client_handles = Vec::with_capacity(client_infos.len());
            for (client_spec, c_info, c_pub_ip) in client_infos {
                let same_region = client_spec.region == ls_topo.server.region;
                let target_server_ip = if same_region {
                    srv_priv_ip.clone()
                } else {
                    srv_pub_ip.clone()
                };
                let mut c_meta = BTreeMap::new();
                c_meta.insert("region".to_owned(), client_spec.region.clone());
                c_meta.insert("bundle".to_owned(), client_spec.bundle.clone());
                c_meta.insert("topology".to_owned(), ls_topo.name.clone());
                c_meta.insert("scenario".to_owned(), client_spec.scenario.clone());
                c_meta.insert("ssh_ip".to_owned(), c_pub_ip.clone());
                c_meta.insert("target_server_ip".to_owned(), target_server_ip);
                c_meta.insert("same_region".to_owned(), same_region.to_string());
                if let Some(ref priv_ip) = c_info.private_ip {
                    c_meta.insert("private_ip".to_owned(), priv_ip.clone());
                }
                client_handles.push(NodeHandle {
                    id: c_info.name,
                    role: NodeRole::Client,
                    address: c_pub_ip,
                    namespace: None,
                    interface: None,
                    allowed_cpus: topology.client_cpus.clone(),
                    metadata: c_meta,
                });
            }

            Ok(ProvisionedNodes {
                run_id: topology.run_id.clone(),
                server: server_handle,
                clients: client_handles,
                router: None,
            })
        })();

        if let Err(err) = result {
            // Error-path automatic DeleteInstance cleanup for every instance created so far!
            let cleanup_errs = self.cleanup_instances_best_effort(&created);
            if let Ok(mut guard) = self.tracked.lock() {
                guard.remove(&topology.run_id);
            }
            if cleanup_errs.is_empty() {
                return Err(err);
            }
            return Err(ProviderError::Telemetry {
                reason: format!(
                    "{err}; error-path DeleteInstance cleanup also encountered errors: {}",
                    cleanup_errs.join("; ")
                ),
            });
        }
        result
    }
}

impl<A: LightsailApi, R: CommandRunner> Provider for LightsailProvider<A, R> {
    fn name(&self) -> &'static str {
        "lightsail"
    }

    fn provision(&self, topology: &TopologySpec) -> Result<ProvisionedNodes, ProviderError> {
        self.provision_with_deadline(topology, None, || Duration::ZERO)
    }

    fn fingerprint(&self, node: &NodeHandle) -> Result<HostFingerprint, ProviderError> {
        // Read-only Linux fingerprint probe over strict-host-key SSH.
        let script = r#"echo "ARCH=$(uname -m)"; echo "CPUS=$(nproc)"; echo "KERNEL=$(cat /proc/sys/kernel/osrelease)"; echo "VENDOR=$(awk -F': *' '/^vendor_id/{print $2; exit}' /proc/cpuinfo)"; echo "MODEL=$(awk -F': *' '/^model name/{print $2; exit}' /proc/cpuinfo)"; echo "NUMA=$(ls -d /sys/devices/system/node/node[0-9]* 2>/dev/null | wc -l)"; echo "L3=$(cat /sys/devices/system/cpu/cpu0/cache/index3/size 2>/dev/null || true)""#;
        let out = self.exec(node, &ExecRequest::new("sh").args(["-c", script]))?;
        if !out.is_success() {
            return Err(ProviderError::CommandFailed {
                program: "ssh(fingerprint)".to_owned(),
                args: vec![node.id.clone()],
                exit_code: out.exit_code,
                stderr: out.stderr,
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
        for transfer in files {
            let remote_str = transfer.remote_path.display().to_string();
            if remote_str.trim().is_empty() || remote_str.contains('\0') {
                return Err(ls_invalid("push.remote_path", "invalid remote path"));
            }
            let mut args = self.ssh_common_args();
            args.push(transfer.local_path.display().to_string());
            let scp_host = if ip.contains(':') {
                format!("[{ip}]")
            } else {
                ip.to_owned()
            };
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
            .map_err(|e| ls_invalid("run_id", e.to_string()))?;
        let mut to_delete: BTreeSet<(String, String)> = BTreeSet::new();
        if let Ok(mut guard) = self.tracked.lock()
            && let Some(list) = guard.remove(run_id)
        {
            for inst in list {
                to_delete.insert((inst.region, inst.name));
            }
        }

        let mut errs = Vec::new();

        // Also scan topology regions for any matching tagged instances so teardown
        // remains idempotent even across process restarts (always delete, never stop).
        // Accumulate discovery failures alongside deletion failures so a throttled or
        // unreachable region never silently reports Ok(()).
        match self.config.topology() {
            Ok(topo) => {
                let mut regions = BTreeSet::new();
                regions.insert(topo.server.region.clone());
                for c in &topo.clients {
                    regions.insert(c.region.clone());
                }
                for reg in regions {
                    match self.api.get_instances(&reg) {
                        Ok(instances) => {
                            for inst in instances {
                                if inst.tags.get("tokio-tune").map(String::as_str) == Some("true")
                                    && inst.tags.get("run_id").map(String::as_str) == Some(run_id)
                                    && inst.tags.get("topology").map(String::as_str)
                                        == Some(topo.name.as_str())
                                {
                                    to_delete.insert((reg.clone(), inst.name));
                                }
                            }
                        }
                        Err(e) => {
                            errs.push(format!(
                                "region `{reg}` GetInstances discovery failed (retry required): {e}"
                            ));
                        }
                    }
                }
            }
            Err(e) => {
                errs.push(format!("topology lookup failed (retry required): {e}"));
            }
        }

        for (region, name) in to_delete {
            if let Err(e) = self.api.delete_instance(&region, &name) {
                errs.push(format!("{region}/{name} DeleteInstance failed: {e}"));
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(ProviderError::Telemetry {
                reason: format!(
                    "Lightsail teardown incomplete for run `{run_id}`: {}",
                    errs.join("; ")
                ),
            })
        }
    }

    fn estimate_cost(
        &self,
        _topology: &TopologySpec,
        duration: Duration,
    ) -> Result<CostEstimate, ProviderError> {
        let est = self.reestimate_live(duration)?;
        Ok(CostEstimate {
            estimated_usd: est.estimated_usd,
            compute_usd: est.orphan_compute_usd,
            egress_usd: est.egress_usd,
            currency: "USD".to_owned(),
            notes: est.notes,
        })
    }
}

fn sanitize_name_token(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if out.len() > 28 {
        out.truncate(28);
    }
    let trimmed = out.trim_matches('-').to_owned();
    if trimmed.is_empty() {
        "run".to_owned()
    } else {
        trimmed
    }
}

/// Format an [`ExecRequest`] into a POSIX-safe single-quoted remote SSH command string.
pub fn build_posix_remote_command(cmd: &ExecRequest) -> String {
    let mut parts = Vec::new();
    if let Some(ref cwd) = cmd.cwd {
        parts.push(format!("cd {} &&", posix_quote(&cwd.display().to_string())));
    }
    if !cmd.env.is_empty() {
        parts.push("env".to_owned());
        for (k, v) in &cmd.env {
            parts.push(posix_quote(&format!("{k}={v}")));
        }
    }
    if let Some(ref cpus) = cmd.cpus
        && !cpus.is_empty()
    {
        let cpu_list = cpus
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        parts.push("taskset".to_owned());
        parts.push("-c".to_owned());
        parts.push(posix_quote(&cpu_list));
    }
    parts.push(posix_quote(&cmd.program));
    for arg in &cmd.args {
        parts.push(posix_quote(arg));
    }
    parts.join(" ")
}

fn posix_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b':' | b'=' | b',')
        })
    {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}

/// Parse the key-value stdout emitted by [`LightsailProvider::fingerprint`] into
/// a [`HostFingerprint`].
pub fn parse_remote_fingerprint(stdout: &str) -> Result<HostFingerprint, ProviderError> {
    let mut map = BTreeMap::new();
    for line in stdout.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    let arch = map
        .get("ARCH")
        .filter(|s| !s.is_empty())
        .cloned()
        .ok_or_else(|| ProviderError::Telemetry {
            reason: "remote fingerprint output missing ARCH".to_owned(),
        })?;
    let cpus: usize = map
        .get("CPUS")
        .and_then(|s| s.parse().ok())
        .filter(|&n| n >= 1)
        .ok_or_else(|| ProviderError::Telemetry {
            reason: "remote fingerprint output missing valid CPUS".to_owned(),
        })?;
    let kernel_release = map.get("KERNEL").filter(|s| !s.is_empty()).cloned();
    let kernel = kernel_release.as_deref().and_then(parse_kernel_semver);
    let cpu_vendor = map.get("VENDOR").filter(|s| !s.is_empty()).cloned();
    let cpu_model = map.get("MODEL").filter(|s| !s.is_empty()).cloned();
    let numa_nodes = map
        .get("NUMA")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n >= 1);
    let l3_cache = map
        .get("L3")
        .filter(|s| !s.is_empty())
        .and_then(|s| parse_sysfs_cache_size(s));

    Ok(HostFingerprint {
        cpu_vendor,
        cpu_model,
        arch,
        cpus,
        l3_cache,
        kernel,
        kernel_release,
        numa_nodes,
    })
}

fn parse_kernel_semver(raw: &str) -> Option<Version> {
    let prefix = raw.split(['-', '+']).next()?.trim();
    let mut nums = prefix.split('.').filter_map(|p| p.parse::<u64>().ok());
    let major = nums.next()?;
    let minor = nums.next().unwrap_or(0);
    let patch = nums.next().unwrap_or(0);
    Some(Version::new(major, minor, patch))
}

fn parse_sysfs_cache_size(raw: &str) -> Option<ByteSize> {
    let s = raw.trim();
    if let Some(k) = s.strip_suffix('K').or_else(|| s.strip_suffix('k')) {
        return k
            .trim()
            .parse::<u64>()
            .ok()
            .map(|v| ByteSize::from_bytes(v * 1024));
    }
    if let Some(m) = s.strip_suffix('M').or_else(|| s.strip_suffix('m')) {
        return m
            .trim()
            .parse::<u64>()
            .ok()
            .map(|v| ByteSize::from_bytes(v * 1024 * 1024));
    }
    s.parse::<u64>().ok().map(ByteSize::from_bytes)
}

/// Offline [`LightsailApi`] backed by a static JSON bundle catalog (loaded via
/// `--bundles-json` for deterministic dry-run / offline `lightsail-plan` tests).
#[derive(Debug, Clone)]
pub struct StaticBundleCatalogApi {
    regions: Vec<String>,
    bundles_by_region: BTreeMap<String, Vec<LightsailBundle>>,
}

impl StaticBundleCatalogApi {
    /// Load a static bundle catalog JSON file formatted either as:
    /// - `{ "regions": { "us-east-1": { "bundles": [...] }, ... } }`, or
    /// - `{ "bundles": [...] }` (applied across all configured regions).
    pub fn from_json_file(path: &Path, fallback_regions: &[String]) -> Result<Self, ProviderError> {
        let raw = fs::read_to_string(path).map_err(|source| ProviderError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let val: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| ProviderError::Telemetry {
                reason: format!("parse bundles JSON at {}: {e}", path.display()),
            })?;
        let mut bundles_by_region = BTreeMap::new();
        if let Some(reg_map) = val.get("regions").and_then(|v| v.as_object()) {
            for (reg, reg_val) in reg_map {
                bundles_by_region.insert(reg.clone(), parse_aws_bundles_json(reg_val)?);
            }
        } else {
            let shared = parse_aws_bundles_json(&val)?;
            for reg in fallback_regions {
                bundles_by_region.insert(reg.clone(), shared.clone());
            }
        }
        let regions = bundles_by_region.keys().cloned().collect();
        Ok(Self {
            regions,
            bundles_by_region,
        })
    }
}

impl LightsailApi for StaticBundleCatalogApi {
    fn get_bundles(&self, region: &str) -> Result<Vec<LightsailBundle>, ProviderError> {
        self.bundles_by_region.get(region).cloned().ok_or_else(|| {
            ls_invalid(
                "lightsail.region",
                format!("region `{region}` missing from catalog"),
            )
        })
    }

    fn get_regions(&self) -> Result<Vec<String>, ProviderError> {
        Ok(self.regions.clone())
    }

    fn create_instance(&self, _req: &CreateInstanceRequest) -> Result<(), ProviderError> {
        Err(ProviderError::Unsupported {
            reason: "StaticBundleCatalogApi is read-only (pricing only)".to_owned(),
        })
    }

    fn get_instance(
        &self,
        _region: &str,
        _name: &str,
    ) -> Result<LightsailInstanceInfo, ProviderError> {
        Err(ProviderError::Unsupported {
            reason: "StaticBundleCatalogApi is read-only (pricing only)".to_owned(),
        })
    }

    fn get_instances(&self, _region: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError> {
        Err(ProviderError::Unsupported {
            reason: "StaticBundleCatalogApi is read-only (pricing only)".to_owned(),
        })
    }

    fn put_instance_public_ports(
        &self,
        _region: &str,
        _name: &str,
        _ports: &[LightsailPortRule],
    ) -> Result<(), ProviderError> {
        Err(ProviderError::Unsupported {
            reason: "StaticBundleCatalogApi is read-only (pricing only)".to_owned(),
        })
    }

    fn delete_instance(&self, _region: &str, _name: &str) -> Result<(), ProviderError> {
        Err(ProviderError::Unsupported {
            reason: "StaticBundleCatalogApi is read-only (pricing only)".to_owned(),
        })
    }

    fn get_instance_metric_data(
        &self,
        _region: &str,
        _name: &str,
        _metric_name: &str,
        _period_secs: u32,
        _lookback_secs: u64,
    ) -> Result<Vec<MetricDatapoint>, ProviderError> {
        Err(ProviderError::Unsupported {
            reason: "StaticBundleCatalogApi is read-only (pricing only)".to_owned(),
        })
    }

    fn get_caller_identity(&self) -> Result<String, ProviderError> {
        Err(ProviderError::Unsupported {
            reason: "StaticBundleCatalogApi is read-only (pricing only)".to_owned(),
        })
    }
}

// ============================================================================
// §10.5 Hourly Lightsail Janitor (`cargo tokio-tune lightsail-janitor`, P5.3)
// ============================================================================

/// Janitor sweep scope determined by whether `dedicated_account_id` is configured
/// and verified against live `sts:GetCallerIdentity` (§10.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JanitorSweepMode {
    /// Default shared-account mode: deletes ONLY instances carrying
    /// `tokio-tune=true` with `createdAt + ttl < now` (also IAM-enforced).
    SharedTagged,
    /// Opt-in dedicated-account mode: deletes ANY instance with
    /// `createdAt + ttl < now` (ignoring tags), enabled ONLY after
    /// `sts:GetCallerIdentity` matches `dedicated_account_id`.
    DedicatedVerified,
}

/// Configuration for [`run_lightsail_janitor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JanitorOptions {
    /// Instance age threshold measured strictly from Lightsail's `createdAt`
    /// (must be `>= 1h`; creator-supplied `expires_at` tags are always ignored).
    pub ttl: Duration,
    /// Optional 12-digit AWS account ID enabling opt-in age-only sweep ONLY
    /// after verifying live `sts:GetCallerIdentity` returns this exact account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedicated_account_id: Option<String>,
    /// Specific AWS regions to sweep (when empty, sweeps all regions from `GetRegions`).
    #[serde(default)]
    pub regions: Vec<String>,
    /// Optional explicit current Unix epoch seconds (defaults to wall clock when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_unix_secs: Option<i64>,
    /// If `true`, report eligible deletions without invoking `DeleteInstance`.
    #[serde(default)]
    pub dry_run: bool,
}

impl Default for JanitorOptions {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(4 * 3600),
            dedicated_account_id: None,
            regions: Vec::new(),
            now_unix_secs: None,
            dry_run: false,
        }
    }
}

impl JanitorOptions {
    /// Validate janitor sweep parameters before making any AWS calls.
    pub fn validate(&self) -> Result<(), ProviderError> {
        if self.ttl < MIN_LIGHTSAIL_TTL {
            return Err(ls_invalid(
                "lightsail.janitor.ttl",
                format!(
                    "janitor ttl ({}s) must be >= 3600s (1h) to avoid racing active runs",
                    self.ttl.as_secs()
                ),
            ));
        }
        if let Some(ref acct) = self.dedicated_account_id
            && (acct.len() != 12 || !acct.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(ls_invalid(
                "lightsail.dedicated_account_id",
                format!("dedicated_account_id `{acct}` must be exactly 12 ASCII digits"),
            ));
        }
        for reg in &self.regions {
            validate_safe_identifier("region", reg)
                .map_err(|e| ls_invalid("lightsail.janitor.region", e.to_string()))?;
        }
        Ok(())
    }
}

/// One instance deleted (or targeted in `--dry-run`) by [`run_lightsail_janitor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JanitorInstanceAction {
    /// AWS region.
    pub region: String,
    /// Lightsail instance name.
    pub name: String,
    /// Authoritative Lightsail `createdAt` Unix epoch seconds.
    pub created_at_unix_secs: i64,
    /// Instance age in seconds (`now - createdAt`).
    pub age_secs: i64,
    /// `true` iff the instance carried `tokio-tune=true`.
    pub tagged_owned: bool,
}

/// One instance inspected and intentionally left intact by [`run_lightsail_janitor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JanitorSkippedInstance {
    /// AWS region.
    pub region: String,
    /// Lightsail instance name.
    pub name: String,
    /// Explanation of why the instance was not deleted.
    pub reason: String,
}

/// Complete audit report returned by [`run_lightsail_janitor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JanitorReport {
    /// Active sweep mode (`shared_tagged` or `dedicated_verified`).
    pub mode: JanitorSweepMode,
    /// Verified AWS account ID when running in `dedicated_verified` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_account_id: Option<String>,
    /// Configured TTL threshold in seconds.
    pub ttl_secs: u64,
    /// Evaluation timestamp in Unix seconds.
    pub now_unix_secs: i64,
    /// Whether `--dry-run` prevented actual `DeleteInstance` calls.
    pub dry_run: bool,
    /// Regions scanned.
    pub scanned_regions: Vec<String>,
    /// Total Lightsail instances inspected across all scanned regions.
    pub scanned_instances: usize,
    /// Instances deleted (or slated for deletion under `dry_run == true`).
    pub deleted: Vec<JanitorInstanceAction>,
    /// Instances skipped with reasons.
    pub skipped: Vec<JanitorSkippedInstance>,
    /// Non-fatal per-region or per-instance API errors encountered during sweep.
    #[serde(default)]
    pub errors: Vec<String>,
}

impl JanitorReport {
    /// Render a compact Markdown summary for `$GITHUB_STEP_SUMMARY`.
    #[must_use]
    pub fn render_summary_md(&self) -> String {
        let mut out = String::new();
        let mode_label = match self.mode {
            JanitorSweepMode::SharedTagged => "shared account (`tokio-tune=true` only)",
            JanitorSweepMode::DedicatedVerified => "verified dedicated account (age-only)",
        };
        let dry_suffix = if self.dry_run { " [DRY RUN]" } else { "" };
        let _ = writeln!(out, "## 🧹 AWS Lightsail Janitor Sweep{dry_suffix}\n");
        let _ = writeln!(out, "- **Mode:** {mode_label}");
        if let Some(ref acct) = self.verified_account_id {
            let _ = writeln!(out, "- **Verified AWS account:** `{acct}`");
        }
        let _ = writeln!(
            out,
            "- **TTL (`createdAt + ttl < now`, ignoring `expires_at` tag):** {}s ({:.1}h)",
            self.ttl_secs,
            (self.ttl_secs as f64) / 3600.0
        );
        let _ = writeln!(
            out,
            "- **Scanned:** {} instance(s) across {} region(s) · **Deleted:** {} · **Skipped:** {} · **Errors:** {}\n",
            self.scanned_instances,
            self.scanned_regions.len(),
            self.deleted.len(),
            self.skipped.len(),
            self.errors.len()
        );
        if !self.deleted.is_empty() {
            let _ = writeln!(
                out,
                "| Region | Instance | Age (s) | Tagged `tokio-tune=true` |"
            );
            let _ = writeln!(out, "|---|---|---:|---|");
            for d in &self.deleted {
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | {} | {} |",
                    d.region,
                    d.name,
                    d.age_secs,
                    if d.tagged_owned { "yes" } else { "no" }
                );
            }
            out.push('\n');
        }
        if !self.errors.is_empty() {
            let _ = writeln!(out, "### Errors\n");
            for err in &self.errors {
                let _ = writeln!(out, "- {err}");
            }
            out.push('\n');
        }
        out
    }
}

/// Sweep orphaned Lightsail instances across regions per `docs/design.md` §10.5:
///
/// - **Shared-account default (`dedicated_account_id == None`):** deletes ONLY
///   instances tagged `tokio-tune=true` with `createdAt + ttl < now`.
/// - **Opt-in dedicated-account mode (`dedicated_account_id == Some(id)`):**
///   verifies `sts:GetCallerIdentity` matches `id` BEFORE listing or deleting
///   any instances (aborting on any mismatch), then sweeps all instances with
///   `createdAt + ttl < now` regardless of tags.
/// - Always measures age strictly from Lightsail's `createdAt` timestamp and
///   **never** trusts creator-supplied `expires_at` tags.
pub fn run_lightsail_janitor<A: LightsailApi + ?Sized>(
    api: &A,
    opts: &JanitorOptions,
) -> Result<JanitorReport, ProviderError> {
    opts.validate()?;

    let (mode, verified_account_id) = match opts.dedicated_account_id {
        Some(ref expected_acct) => {
            let actual_acct = api.get_caller_identity()?;
            if actual_acct != *expected_acct {
                return Err(ls_invalid(
                    "lightsail.dedicated_account_id",
                    format!(
                        "sts:GetCallerIdentity returned account `{actual_acct}` which does not match configured dedicated_account_id `{expected_acct}`; aborting janitor sweep before deleting any instances"
                    ),
                ));
            }
            (JanitorSweepMode::DedicatedVerified, Some(actual_acct))
        }
        None => (JanitorSweepMode::SharedTagged, None),
    };

    let now_unix_secs = opts.now_unix_secs.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
    let ttl_secs = opts.ttl.as_secs();

    let scanned_regions = if opts.regions.is_empty() {
        api.get_regions()?
    } else {
        opts.regions.clone()
    };

    let mut scanned_instances = 0usize;
    let mut deleted = Vec::new();
    let mut skipped = Vec::new();
    let mut errors = Vec::new();

    for region in &scanned_regions {
        let instances = match api.get_instances(region) {
            Ok(list) => list,
            Err(e) => {
                errors.push(format!("{region}: get_instances failed: {e}"));
                continue;
            }
        };
        for inst in instances {
            scanned_instances += 1;
            let tagged_owned = inst.tags.get("tokio-tune").map(String::as_str) == Some("true");

            if mode == JanitorSweepMode::SharedTagged && !tagged_owned {
                skipped.push(JanitorSkippedInstance {
                    region: region.clone(),
                    name: inst.name,
                    reason: "missing `tokio-tune=true` tag in shared-account mode".to_owned(),
                });
                continue;
            }

            // Strictly use Lightsail's authoritative `createdAt`; NEVER consult `expires_at` tag!
            let Some(created_at) = inst.created_at_unix_secs else {
                skipped.push(JanitorSkippedInstance {
                    region: region.clone(),
                    name: inst.name,
                    reason: "missing authoritative Lightsail `createdAt` timestamp".to_owned(),
                });
                continue;
            };

            let deadline = created_at.saturating_add(ttl_secs as i64);
            let age_secs = now_unix_secs.saturating_sub(created_at);
            if deadline >= now_unix_secs {
                skipped.push(JanitorSkippedInstance {
                    region: region.clone(),
                    name: inst.name,
                    reason: format!(
                        "within ttl by Lightsail createdAt (age {age_secs}s <= ttl {ttl_secs}s)"
                    ),
                });
                continue;
            }

            if !opts.dry_run
                && let Err(e) = api.delete_instance(region, &inst.name)
            {
                errors.push(format!(
                    "{region}/{}: DeleteInstance failed: {e}",
                    inst.name
                ));
                continue;
            }

            deleted.push(JanitorInstanceAction {
                region: region.clone(),
                name: inst.name,
                created_at_unix_secs: created_at,
                age_secs,
                tagged_owned,
            });
        }
    }

    Ok(JanitorReport {
        mode,
        verified_account_id,
        ttl_secs,
        now_unix_secs,
        dry_run: opts.dry_run,
        scanned_regions,
        scanned_instances,
        deleted,
        skipped,
        errors,
    })
}

// ============================================================================
// §10.6–§10.7 Lightsail Real-Path Confirmation Runner
// ============================================================================

/// Default remote staging directory used on ephemeral Lightsail nodes.
pub const DEFAULT_REMOTE_REALPATH_WORK_DIR: &str = "/tmp/tokio-tune-realpath";

/// Default wall-clock duration reserved at the end of `run_duration_budget`
/// strictly for `DeleteInstance` teardown so a running job always stops work
/// before reaching its priced duration limit (`docs/design.md` §10.4, §10.7).
pub const DEFAULT_REALPATH_CLEANUP_RESERVE: Duration = Duration::from_secs(120);

/// Configuration for executing one matrix job's Lightsail real-path
/// confirmation (`cargo tokio-tune lightsail-realpath`, §10.6–§10.7).
#[derive(Debug, Clone)]
pub struct LightsailRealpathOptions {
    /// Unique tuning run identifier (must match `lightsail-plan.json`).
    pub run_id: String,
    /// Topology name matching `[[lightsail.topology]].name` and the plan matrix entry.
    pub topology: String,
    /// Per-job cost cap allocated by `lightsail-plan` (USD; must not exceed plan allocation).
    pub allocated_budget_usd: f64,
    /// Per-job hard egress cap allocated by `lightsail-plan` (GB; must not exceed plan allocation).
    pub max_egress_gb: f64,
    /// Current runner egress IP for strict `/32` or `/128` SSH firewall scoping.
    pub runner_egress_ip: IpAddr,
    /// Local path to `bin.tar` containing `bin/ref-server`, `bin/cargo-tokio-tune`, `bin/tokio-tune-loadgen`.
    pub bin_tar: PathBuf,
    /// Required committed candidate `profile.toml` evaluated against un-tuned baseline defaults.
    pub profile_path: Option<PathBuf>,
    /// Candidate identifier stamped on executed [`crate::realpath::RealpathBlockRecord`] entries.
    pub candidate_id: String,
    /// Active run duration budget matching `lightsail-plan --duration-secs` for
    /// both live re-estimation and enforced elapsed-time cutoff.
    pub run_duration_budget: Duration,
    /// Wall-clock margin reserved inside `run_duration_budget` strictly for
    /// `DeleteInstance` cleanup (`run_duration_budget` must strictly exceed this).
    pub cleanup_reserve: Duration,
    /// Per-regime measurement duration for each A/B half.
    pub trial_duration: Duration,
    /// Per-regime warmup duration excluded from latency/goodput stats.
    pub trial_warmup: Duration,
    /// Reference baseline knee rate (req/s) scaled by Idle (5%), Moderate (50%), and Peak (90%).
    pub offered_rps: f64,
    /// Number of interleaved A/B / B/A blocks per client path.
    pub blocks: usize,
    /// Remote staging directory on Lightsail server and client instances.
    pub remote_work_dir: String,
    /// Drift, steal-time, and Lightsail burst-credit block guard thresholds (§10.6).
    pub block_thresholds: BlockGuardThresholds,
    /// ICMP echo count for baseline path characterization (`ping -c`).
    pub ping_count: u32,
    /// Optional `iperf3` port probed during path characterization (`None` skips iperf3).
    pub iperf3_port: Option<u16>,
    /// Whether to collect `mtr` hop count during path characterization.
    pub run_mtr: bool,
    /// Whether to probe path MTU via DF-bit `ping -M do`.
    pub run_pmtu: bool,
    /// Whether to collect host NTP offset via `chronyc tracking`.
    pub run_clock_check: bool,
    /// Maximum instance readiness polling attempts during `provision`.
    pub ready_max_polls: usize,
    /// Polling delay between `GetInstance` readiness checks.
    pub ready_poll_interval: Duration,
}

impl LightsailRealpathOptions {
    /// Construct options with standard §10.6 defaults for a single matrix job.
    #[must_use]
    pub fn new(
        run_id: impl Into<String>,
        topology: impl Into<String>,
        allocated_budget_usd: f64,
        max_egress_gb: f64,
        runner_egress_ip: IpAddr,
        bin_tar: PathBuf,
    ) -> Self {
        Self {
            run_id: run_id.into(),
            topology: topology.into(),
            allocated_budget_usd,
            max_egress_gb,
            runner_egress_ip,
            bin_tar,
            profile_path: None,
            candidate_id: "committed-profile".to_owned(),
            run_duration_budget: Duration::from_secs(5400),
            cleanup_reserve: DEFAULT_REALPATH_CLEANUP_RESERVE,
            trial_duration: Duration::from_secs(10),
            trial_warmup: Duration::from_secs(2),
            offered_rps: 500.0,
            blocks: 4,
            remote_work_dir: DEFAULT_REMOTE_REALPATH_WORK_DIR.to_owned(),
            block_thresholds: BlockGuardThresholds::default(),
            ping_count: 20,
            iperf3_port: None,
            run_mtr: true,
            run_pmtu: true,
            run_clock_check: true,
            ready_max_polls: 60,
            ready_poll_interval: Duration::from_secs(5),
        }
    }

    /// Validate all matrix inputs against the approved `lightsail-plan.json`
    /// manifest before any AWS API call is made.
    pub fn validate_against_plan<'a>(
        &self,
        plan: &'a LightsailPlanManifest,
    ) -> Result<&'a TopologyCostAllocation, ProviderError> {
        validate_safe_identifier("run_id", &self.run_id)
            .map_err(|e| ls_invalid("lightsail.run_id", e.to_string()))?;
        validate_safe_identifier("topology", &self.topology)
            .map_err(|e| ls_invalid("lightsail.topology", e.to_string()))?;
        if self.candidate_id.trim().is_empty() {
            return Err(ls_invalid(
                "lightsail.candidate_id",
                "candidate_id must be non-empty",
            ));
        }
        plan.enforce_budget()?;
        if plan.run_id != self.run_id {
            return Err(ls_invalid(
                "lightsail.run_id",
                format!(
                    "run_id `{}` does not match lightsail-plan.json run_id `{}`",
                    self.run_id, plan.run_id
                ),
            ));
        }
        let alloc = plan.allocation_for(&self.topology).ok_or_else(|| {
            ls_invalid(
                "lightsail.topology",
                format!(
                    "topology `{}` not found in lightsail-plan.json",
                    self.topology
                ),
            )
        })?;
        if !self.allocated_budget_usd.is_finite()
            || self.allocated_budget_usd <= 0.0
            || self.allocated_budget_usd > alloc.allocated_budget_usd + 1e-9
        {
            return Err(ls_invalid(
                "lightsail.allocated_budget_usd",
                format!(
                    "allocated_budget_usd ({}) must be in (0, {:.2}] matching lightsail-plan.json",
                    self.allocated_budget_usd, alloc.allocated_budget_usd
                ),
            ));
        }
        if !self.max_egress_gb.is_finite()
            || self.max_egress_gb <= 0.0
            || self.max_egress_gb > alloc.max_egress_gb + 1e-9
        {
            return Err(ls_invalid(
                "lightsail.max_egress_gb",
                format!(
                    "max_egress_gb ({}) must be in (0, {:.3}] matching lightsail-plan.json",
                    self.max_egress_gb, alloc.max_egress_gb
                ),
            ));
        }
        if self.blocks == 0 {
            return Err(ls_invalid("lightsail.blocks", "blocks must be >= 1"));
        }
        if !self.offered_rps.is_finite() || self.offered_rps <= 0.0 {
            return Err(ls_invalid(
                "lightsail.offered_rps",
                format!(
                    "offered_rps must be finite and > 0, got {}",
                    self.offered_rps
                ),
            ));
        }
        if self.trial_duration.is_zero() {
            return Err(ls_invalid(
                "lightsail.trial_duration",
                "trial_duration must be > 0",
            ));
        }
        if self.remote_work_dir.trim().is_empty()
            || self.remote_work_dir.contains('\0')
            || self.remote_work_dir.contains("..")
        {
            return Err(ls_invalid(
                "lightsail.remote_work_dir",
                format!("invalid remote_work_dir `{}`", self.remote_work_dir),
            ));
        }
        if self.run_duration_budget.is_zero() {
            return Err(ls_invalid(
                "lightsail.run_duration_budget",
                "run_duration_budget must be > 0",
            ));
        }
        if self.cleanup_reserve.is_zero() {
            return Err(ls_invalid(
                "lightsail.cleanup_reserve",
                "cleanup_reserve must be > 0 to reserve time for DeleteInstance teardown",
            ));
        }
        if self.run_duration_budget <= self.cleanup_reserve {
            return Err(ls_invalid(
                "lightsail.run_duration_budget",
                format!(
                    "run_duration_budget ({}s) must strictly exceed cleanup_reserve ({}s) so work stops before teardown",
                    self.run_duration_budget.as_secs(),
                    self.cleanup_reserve.as_secs()
                ),
            ));
        }
        let _ = ip_to_strict_host_cidr(self.runner_egress_ip)?;
        if !self.bin_tar.is_file() {
            return Err(ls_invalid(
                "lightsail.bin_tar",
                format!(
                    "bin tarball does not exist or is not a regular file: {}",
                    self.bin_tar.display()
                ),
            ));
        }
        let Some(ref prof_path) = self.profile_path else {
            return Err(ls_invalid(
                "lightsail.profile",
                "real-path A/B confirmation requires a committed candidate profile (--profile); refusing to provision a baseline-vs-baseline run",
            ));
        };
        tokio_tune::Profile::from_file(prof_path).map_err(|e| {
            ls_invalid(
                "lightsail.profile",
                format!(
                    "failed to load candidate profile {}: {e}",
                    prof_path.display()
                ),
            )
        })?;
        Ok(alloc)
    }
}

/// Elapsed-time budget tracker reserving `cleanup_reserve` at the end of
/// `total_budget` so Lightsail instances are torn down before the priced
/// duration limit expires.
struct RealpathDeadline<C: Fn() -> Duration> {
    total_budget: Duration,
    cleanup_reserve: Duration,
    work_budget: Duration,
    now_elapsed: C,
}

impl<C: Fn() -> Duration> RealpathDeadline<C> {
    fn new(total_budget: Duration, cleanup_reserve: Duration, now_elapsed: C) -> Self {
        let work_budget = total_budget.saturating_sub(cleanup_reserve);
        Self {
            total_budget,
            cleanup_reserve,
            work_budget,
            now_elapsed,
        }
    }

    fn remaining_or_timeout(
        &self,
        stage: &str,
        min_required: Duration,
    ) -> Result<Duration, ProviderError> {
        let elapsed = (self.now_elapsed)();
        let remaining = self.work_budget.saturating_sub(elapsed);
        if elapsed >= self.work_budget || remaining < min_required {
            return Err(ProviderError::Timeout {
                command: format!(
                    "lightsail real-path duration budget ({}s total, {}s reserved for cleanup, {}s work cutoff) exhausted before {stage} (elapsed {}s, remaining {}s, need {}s)",
                    self.total_budget.as_secs(),
                    self.cleanup_reserve.as_secs(),
                    self.work_budget.as_secs(),
                    elapsed.as_secs(),
                    remaining.as_secs(),
                    min_required.as_secs()
                ),
                timeout: self.work_budget,
            });
        }
        Ok(remaining)
    }
}

/// [`CommandRunner`] wrapper enforcing a shared monotonic work deadline across
/// every remote `ssh`/`scp` invocation (deploy, fingerprint, path probes, and
/// loadgen) so no command can overrun into `cleanup_reserve`.
struct DeadlineCommandRunner<'a, R, C> {
    inner: R,
    total_budget: Duration,
    cleanup_reserve: Duration,
    work_budget: Duration,
    now_elapsed: &'a C,
}

impl<R: CommandRunner, C: Fn() -> Duration + Sync> CommandRunner
    for DeadlineCommandRunner<'_, R, C>
{
    fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        let elapsed = (self.now_elapsed)();
        let remaining = self.work_budget.saturating_sub(elapsed);
        if elapsed >= self.work_budget || remaining.is_zero() {
            return Err(ProviderError::Timeout {
                command: format!(
                    "lightsail real-path duration budget ({}s total, {}s reserved for cleanup, {}s work cutoff) exhausted before executing `{}` (elapsed {}s)",
                    self.total_budget.as_secs(),
                    self.cleanup_reserve.as_secs(),
                    self.work_budget.as_secs(),
                    req.program,
                    elapsed.as_secs()
                ),
                timeout: self.work_budget,
            });
        }
        let mut clamped = req.clone();
        clamped.timeout = Some(match req.timeout {
            Some(t) => t.min(remaining),
            None => remaining,
        });
        self.inner.run(&clamped)
    }
}

/// Bounded fallback timeout applied to cleanup AWS calls (`DeleteInstance`,
/// `GetInstances`, `GetRegions`) if total run duration has already elapsed so
/// teardown still attempts bounded instance deletion without hanging.
const CLEANUP_OVERRUN_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

struct TimeoutCapGuard<'a, A: LightsailApi + ?Sized> {
    api: &'a A,
}

impl<A: LightsailApi + ?Sized> Drop for TimeoutCapGuard<'_, A> {
    fn drop(&mut self) {
        self.api.set_request_timeout_cap(None);
    }
}

/// [`LightsailApi`] wrapper enforcing the shared monotonic work deadline on
/// all work-phase AWS control-plane calls (`GetBundles`, `CreateInstances`,
/// `GetInstance`, `PutInstancePublicPorts`, `GetInstanceMetricData`,
/// `GetCallerIdentity`) while keeping cleanup/teardown calls
/// (`DeleteInstance`, `GetInstances`, `GetRegions`) on an independent cleanup
/// deadline bounded by `cleanup_reserve` and remaining total run budget.
struct DeadlineLightsailApi<'a, A, C> {
    inner: A,
    total_budget: Duration,
    cleanup_reserve: Duration,
    work_budget: Duration,
    now_elapsed: &'a C,
}

impl<A: LightsailApi, C: Fn() -> Duration + Sync> DeadlineLightsailApi<'_, A, C> {
    fn run_work_call<T, F>(&self, op: &str, f: F) -> Result<T, ProviderError>
    where
        F: FnOnce(&A) -> Result<T, ProviderError>,
    {
        let elapsed = (self.now_elapsed)();
        let remaining = self.work_budget.saturating_sub(elapsed);
        if elapsed >= self.work_budget || remaining.is_zero() {
            return Err(ProviderError::Timeout {
                command: format!(
                    "lightsail real-path duration budget ({}s total, {}s reserved for cleanup, {}s work cutoff) exhausted before AWS `{op}` (elapsed {}s)",
                    self.total_budget.as_secs(),
                    self.cleanup_reserve.as_secs(),
                    self.work_budget.as_secs(),
                    elapsed.as_secs()
                ),
                timeout: self.work_budget,
            });
        }
        self.inner.set_request_timeout_cap(Some(remaining));
        let _guard = TimeoutCapGuard { api: &self.inner };
        f(&self.inner)
    }

    fn run_cleanup_call<T, F>(&self, f: F) -> Result<T, ProviderError>
    where
        F: FnOnce(&A) -> Result<T, ProviderError>,
    {
        let elapsed = (self.now_elapsed)();
        let remaining_total = self.total_budget.saturating_sub(elapsed);
        let cap = if remaining_total.is_zero() {
            CLEANUP_OVERRUN_REQUEST_TIMEOUT.min(self.cleanup_reserve)
        } else {
            remaining_total.min(self.cleanup_reserve)
        }
        .max(Duration::from_millis(1));
        self.inner.set_request_timeout_cap(Some(cap));
        let _guard = TimeoutCapGuard { api: &self.inner };
        f(&self.inner)
    }
}

impl<A: LightsailApi, C: Fn() -> Duration + Sync> LightsailApi for DeadlineLightsailApi<'_, A, C> {
    fn get_bundles(&self, region: &str) -> Result<Vec<LightsailBundle>, ProviderError> {
        self.run_work_call("get-bundles", |api| api.get_bundles(region))
    }

    fn get_regions(&self) -> Result<Vec<String>, ProviderError> {
        self.run_cleanup_call(|api| api.get_regions())
    }

    fn create_instance(&self, req: &CreateInstanceRequest) -> Result<(), ProviderError> {
        self.run_work_call("create-instances", |api| api.create_instance(req))
    }

    fn get_instance(
        &self,
        region: &str,
        name: &str,
    ) -> Result<LightsailInstanceInfo, ProviderError> {
        self.run_work_call("get-instance", |api| api.get_instance(region, name))
    }

    fn get_instances(&self, region: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError> {
        self.run_cleanup_call(|api| api.get_instances(region))
    }

    fn put_instance_public_ports(
        &self,
        region: &str,
        name: &str,
        ports: &[LightsailPortRule],
    ) -> Result<(), ProviderError> {
        self.run_work_call("put-instance-public-ports", |api| {
            api.put_instance_public_ports(region, name, ports)
        })
    }

    fn delete_instance(&self, region: &str, name: &str) -> Result<(), ProviderError> {
        self.run_cleanup_call(|api| api.delete_instance(region, name))
    }

    fn get_instance_metric_data(
        &self,
        region: &str,
        name: &str,
        metric_name: &str,
        period_secs: u32,
        lookback_secs: u64,
    ) -> Result<Vec<MetricDatapoint>, ProviderError> {
        self.run_work_call("get-instance-metric-data", |api| {
            api.get_instance_metric_data(region, name, metric_name, period_secs, lookback_secs)
        })
    }

    fn get_caller_identity(&self) -> Result<String, ProviderError> {
        self.run_work_call("sts get-caller-identity", |api| api.get_caller_identity())
    }

    fn set_request_timeout_cap(&self, cap: Option<Duration>) {
        self.inner.set_request_timeout_cap(cap);
    }
}

/// Execute full AWS Lightsail real-path confirmation for one topology matrix
/// entry (`docs/design.md` §10.6–§10.7), generating ephemeral SSH keys,
/// enforcing per-job budget, egress caps, and elapsed-time cutoff (reserving
/// cleanup time) before and during execution, probing each client path,
/// executing interleaved A/B blocks with burst-credit / steal / sidecar-ping
/// guards, and unconditionally calling `DeleteInstance` teardown on both
/// success and failure.
pub fn run_lightsail_realpath_confirmation<A: LightsailApi, R: CommandRunner>(
    api: A,
    runner: R,
    harness: &HarnessConfig,
    plan: &LightsailPlanManifest,
    opts: &LightsailRealpathOptions,
) -> Result<RealpathRunArtifact, ProviderError> {
    let ssh_keys = EphemeralSshKeys::generate(&runner)?;
    run_lightsail_realpath_with_ssh_keys(api, runner, harness, plan, opts, ssh_keys)
}

/// Deterministic twin of [`run_lightsail_realpath_confirmation`] accepting
/// pre-generated [`EphemeralSshKeys`] so integration tests can replay full
/// provisioning, probing, A/B execution, and error-path teardown offline.
pub fn run_lightsail_realpath_with_ssh_keys<A: LightsailApi, R: CommandRunner>(
    api: A,
    runner: R,
    harness: &HarnessConfig,
    plan: &LightsailPlanManifest,
    opts: &LightsailRealpathOptions,
    ssh_keys: EphemeralSshKeys,
) -> Result<RealpathRunArtifact, ProviderError> {
    let started = Instant::now();
    run_lightsail_realpath_with_ssh_keys_and_clock(
        api,
        runner,
        harness,
        plan,
        opts,
        ssh_keys,
        move || started.elapsed(),
    )
}

/// Fully deterministic twin of [`run_lightsail_realpath_with_ssh_keys`]
/// accepting a monotonic elapsed-time clock closure so tests can verify
/// duration-budget cutoff and cleanup-reserve enforcement offline.
pub fn run_lightsail_realpath_with_ssh_keys_and_clock<
    A: LightsailApi,
    R: CommandRunner,
    C: Fn() -> Duration + Sync,
>(
    api: A,
    runner: R,
    harness: &HarnessConfig,
    plan: &LightsailPlanManifest,
    opts: &LightsailRealpathOptions,
    ssh_keys: EphemeralSshKeys,
    now_elapsed: C,
) -> Result<RealpathRunArtifact, ProviderError> {
    let alloc = opts.validate_against_plan(plan)?;
    let mut cfg = LightsailProviderConfig::from_harness(
        harness,
        &opts.topology,
        opts.runner_egress_ip,
        Some(alloc),
    )?;
    cfg.per_job_allocation_usd = Some(opts.allocated_budget_usd);
    cfg.per_job_max_egress_gb = Some(opts.max_egress_gb);
    cfg.plan_options.run_id = opts.run_id.clone();
    cfg.plan_options.run_duration = opts.run_duration_budget;
    cfg.ready_max_polls = opts.ready_max_polls;
    cfg.ready_poll_interval = opts.ready_poll_interval;

    let work_budget = opts
        .run_duration_budget
        .saturating_sub(opts.cleanup_reserve);
    let bounded_api = DeadlineLightsailApi {
        inner: api,
        total_budget: opts.run_duration_budget,
        cleanup_reserve: opts.cleanup_reserve,
        work_budget,
        now_elapsed: &now_elapsed,
    };
    let bounded_runner = DeadlineCommandRunner {
        inner: runner,
        total_budget: opts.run_duration_budget,
        cleanup_reserve: opts.cleanup_reserve,
        work_budget,
        now_elapsed: &now_elapsed,
    };
    let provider = LightsailProvider::with_ssh_keys(bounded_api, bounded_runner, cfg, ssh_keys)?;
    let ls_topo = provider.config.topology()?.clone();
    let scenario = harness
        .scenarios
        .first()
        .cloned()
        .ok_or_else(|| ls_invalid("scenarios", "harness config has no [[scenario]] entries"))?;
    let topo_spec = TopologySpec::new(&opts.run_id, vec![0], vec![1], scenario);

    let live_est = provider.reestimate_live(opts.run_duration_budget)?;
    let deadline =
        RealpathDeadline::new(opts.run_duration_budget, opts.cleanup_reserve, &now_elapsed);
    let _ = deadline.remaining_or_timeout("provision", Duration::from_secs(1))?;
    let nodes = provider.provision_with_deadline(&topo_spec, Some(work_budget), &now_elapsed)?;

    let body_res: Result<RealpathRunArtifact, ProviderError> =
        execute_provisioned_lightsail_realpath(
            &provider,
            harness,
            &ls_topo,
            &nodes,
            opts,
            live_est.expected_compute_usd + live_est.egress_usd,
            &deadline,
        );
    let teardown_res = provider.teardown(&opts.run_id);

    match (body_res, teardown_res) {
        (Ok(artifact), Ok(())) => Ok(artifact),
        (Ok(_), Err(td_err)) => Err(td_err),
        (Err(body_err), Ok(())) => Err(body_err),
        (Err(body_err), Err(td_err)) => Err(ProviderError::Telemetry {
            reason: format!("{body_err}; Lightsail teardown also failed: {td_err}"),
        }),
    }
}

fn execute_provisioned_lightsail_realpath<
    A: LightsailApi,
    R: CommandRunner,
    C: Fn() -> Duration,
>(
    provider: &LightsailProvider<A, R>,
    harness: &HarnessConfig,
    ls_topo: &LightsailTopology,
    nodes: &ProvisionedNodes,
    opts: &LightsailRealpathOptions,
    estimated_cost_usd: f64,
    deadline: &RealpathDeadline<C>,
) -> Result<RealpathRunArtifact, ProviderError> {
    let work_dir = opts.remote_work_dir.trim_end_matches('/');

    // 1. Deploy bin.tar to hub server and every client node.
    let _ = deadline.remaining_or_timeout("deploy server bin.tar", Duration::from_secs(1))?;
    provider.push_and_extract_bin_tar(&nodes.server, &opts.bin_tar, work_dir)?;
    for client in &nodes.clients {
        let _ = deadline.remaining_or_timeout("deploy client bin.tar", Duration::from_secs(1))?;
        provider.push_and_extract_bin_tar(client, &opts.bin_tar, work_dir)?;
    }

    // 2. Push required candidate profile to the server (validated pre-provision).
    let local_prof = opts.profile_path.as_ref().ok_or_else(|| {
        ls_invalid(
            "lightsail.profile",
            "real-path A/B confirmation requires a committed candidate profile",
        )
    })?;
    let _ = deadline.remaining_or_timeout("push candidate profile", Duration::from_secs(1))?;
    let remote_profile_path = format!("{work_dir}/candidate-profile.toml");
    provider.push(
        &nodes.server,
        &[FileTransfer {
            local_path: local_prof.clone(),
            remote_path: PathBuf::from(&remote_profile_path),
            executable: false,
        }],
    )?;

    // 3. Collect server host fingerprint once for stamped TrialRecords.
    let _ = deadline.remaining_or_timeout("collect server fingerprint", Duration::from_secs(1))?;
    let server_fp = provider.fingerprint(&nodes.server)?;
    let host_class = server_fp.class_id();

    // 4. Derive hard per-half byte budget from `opts.max_egress_gb` so aggregate
    //    loadgen traffic across all clients, retries, and regimes stays bounded.
    let total_budget_bytes = (opts.max_egress_gb * 1_000_000_000.0).floor().max(1.0) as u64;
    let cross_region_clients = nodes
        .clients
        .iter()
        .filter(|c| c.metadata.get("same_region").map(String::as_str) != Some("true"))
        .count();
    let billed_clients = if cross_region_clients > 0 {
        cross_region_clients
    } else {
        nodes.clients.len().max(1)
    };
    let max_attempts_per_client = opts
        .blocks
        .saturating_mul(
            opts.block_thresholds
                .max_requeues_per_block
                .saturating_add(1),
        )
        .max(1);
    let per_half_bytes = (total_budget_bytes
        / (billed_clients
            .saturating_mul(max_attempts_per_client)
            .saturating_mul(2) as u64)
            .max(1))
    .max(1024);

    let server_region = nodes
        .server
        .metadata
        .get("region")
        .cloned()
        .unwrap_or_else(|| ls_topo.server.region.clone());

    let mut probes = Vec::with_capacity(nodes.clients.len());
    let mut blocks = Vec::new();

    for client in &nodes.clients {
        let client_region = client
            .metadata
            .get("region")
            .cloned()
            .unwrap_or_else(|| "unknown".to_owned());
        let scenario = client
            .metadata
            .get("scenario")
            .cloned()
            .unwrap_or_else(|| "real_path".to_owned());
        let same_region = client.metadata.get("same_region").map(String::as_str) == Some("true");
        let target_server_ip = client
            .metadata
            .get("target_server_ip")
            .cloned()
            .unwrap_or_else(|| nodes.server.address.clone());

        let _ = deadline.remaining_or_timeout(
            &format!("path probe ({client_region})"),
            Duration::from_secs(1),
        )?;
        let probe_opts = PathProbeOptions {
            topology: opts.topology.clone(),
            from_region: server_region.clone(),
            to_region: client_region.clone(),
            scenario: scenario.clone(),
            same_region,
            ping_count: opts.ping_count,
            iperf3_port: opts.iperf3_port,
            iperf3_secs: 5,
            run_mtr: opts.run_mtr,
            run_pmtu: opts.run_pmtu,
            run_clock_check: opts.run_clock_check,
        };
        let probe = probe_real_path_with_deadline(
            provider,
            client,
            &target_server_ip,
            &probe_opts,
            deadline.work_budget,
            &deadline.now_elapsed,
        )?;

        let outcome = execute_interleaved_ab_blocks(
            &opts.run_id,
            &opts.topology,
            &opts.candidate_id,
            &probe,
            opts.blocks,
            &opts.block_thresholds,
            |block_index, attempt, order| {
                let min_regime = opts.trial_duration + opts.trial_warmup;
                let _ = deadline.remaining_or_timeout(
                    &format!("block {block_index} attempt {attempt} ({client_region})"),
                    min_regime,
                )?;
                let srv_stat_before = read_remote_proc_stat(provider, &nodes.server);
                let cli_stat_before = read_remote_proc_stat(provider, client);

                let ab_order = match order {
                    BlockOrder::Ab => AbOrder::Ab,
                    BlockOrder::Ba => AbOrder::Ba,
                };
                let (first_is_base, second_is_base) = match order {
                    BlockOrder::Ab => (true, false),
                    BlockOrder::Ba => (false, true),
                };

                let (first_trials, first_ping) = run_lightsail_half(
                    provider,
                    harness,
                    &nodes.server,
                    client,
                    work_dir,
                    Some(remote_profile_path.as_str()),
                    &target_server_ip,
                    &server_fp,
                    &host_class,
                    &opts.run_id,
                    &opts.topology,
                    &client_region,
                    &scenario,
                    &opts.candidate_id,
                    first_is_base,
                    block_index,
                    ab_order,
                    opts.offered_rps,
                    opts.trial_duration,
                    opts.trial_warmup,
                    per_half_bytes,
                    deadline,
                )?;
                let _ = deadline.remaining_or_timeout(
                    &format!("block {block_index} second half ({client_region})"),
                    min_regime,
                )?;
                let (second_trials, second_ping) = run_lightsail_half(
                    provider,
                    harness,
                    &nodes.server,
                    client,
                    work_dir,
                    Some(remote_profile_path.as_str()),
                    &target_server_ip,
                    &server_fp,
                    &host_class,
                    &opts.run_id,
                    &opts.topology,
                    &client_region,
                    &scenario,
                    &opts.candidate_id,
                    second_is_base,
                    block_index,
                    ab_order,
                    opts.offered_rps,
                    opts.trial_duration,
                    opts.trial_warmup,
                    per_half_bytes,
                    deadline,
                )?;

                let (baseline_trials, candidate_trials, sidecar_ping_a, sidecar_ping_b) =
                    match order {
                        BlockOrder::Ab => (first_trials, second_trials, first_ping, second_ping),
                        BlockOrder::Ba => (second_trials, first_trials, second_ping, first_ping),
                    };

                let server_steal_pct = match (
                    srv_stat_before,
                    read_remote_proc_stat(provider, &nodes.server),
                ) {
                    (Some(b), Some(a)) => ProcStatCpuDelta::between(&b, &a)
                        .ok()
                        .map(|d| d.steal_ratio * 100.0),
                    _ => None,
                };
                let client_steal_pct =
                    match (cli_stat_before, read_remote_proc_stat(provider, client)) {
                        (Some(b), Some(a)) => ProcStatCpuDelta::between(&b, &a)
                            .ok()
                            .map(|d| d.steal_ratio * 100.0),
                        _ => None,
                    };

                let (server_burst_capacity_min_pct, server_burst_capacity_drop_pct) = provider
                    .api()
                    .get_instance_metric_data(
                        &server_region,
                        &nodes.server.id,
                        "BurstCapacityPercentage",
                        60,
                        300,
                    )
                    .map(|dps| extract_burst_capacity_stats(&dps))
                    .unwrap_or((None, None));
                let (client_burst_capacity_min_pct, client_burst_capacity_drop_pct) = provider
                    .api()
                    .get_instance_metric_data(
                        &client_region,
                        &client.id,
                        "BurstCapacityPercentage",
                        60,
                        300,
                    )
                    .map(|dps| extract_burst_capacity_stats(&dps))
                    .unwrap_or((None, None));

                Ok(BlockExecutionOutput {
                    baseline_trials,
                    candidate_trials,
                    telemetry: BlockTelemetry {
                        server_burst_capacity_min_pct,
                        server_burst_capacity_drop_pct,
                        client_burst_capacity_min_pct,
                        client_burst_capacity_drop_pct,
                        server_steal_pct,
                        client_steal_pct,
                        sidecar_ping_a,
                        sidecar_ping_b,
                    },
                })
            },
        )?;

        probes.push(probe);
        blocks.extend(outcome.records);
    }

    if probes.is_empty() || blocks.is_empty() {
        return Err(ProviderError::Telemetry {
            reason: format!(
                "Lightsail real-path confirmation for topology `{}` produced no probes or blocks",
                opts.topology
            ),
        });
    }

    Ok(RealpathRunArtifact {
        schema_version: REALPATH_SCHEMA_VERSION,
        run_id: opts.run_id.clone(),
        provider: "lightsail".to_owned(),
        topology: opts.topology.clone(),
        server_region,
        cost_usd: Some(estimated_cost_usd),
        probes,
        blocks,
    })
}

/// Build a POSIX `sh -eu` script that launches all mixed-workload
/// `tokio-tune-loadgen` processes concurrently on the remote client host so
/// their measurement windows overlap, waits for every child PID, and prints a
/// JSON array of [`LoadgenSummaryReport`] objects in workload order.
#[must_use]
pub fn build_concurrent_loadgen_script(lg_bin: &str, workload_arg_lists: &[Vec<String>]) -> String {
    let mut script = String::from("set -eu\nd=$(mktemp -d)\ntrap 'rm -rf \"$d\"' EXIT\n");
    let quoted_bin = posix_quote(lg_bin);
    for (idx, args) in workload_arg_lists.iter().enumerate() {
        let mut cmd_tokens = Vec::with_capacity(args.len() + 1);
        cmd_tokens.push(quoted_bin.clone());
        for a in args {
            cmd_tokens.push(posix_quote(a));
        }
        let _ = writeln!(
            script,
            "{} > \"$d/out_{idx}.json\" 2> \"$d/err_{idx}.log\" &\np{idx}=$!",
            cmd_tokens.join(" ")
        );
    }
    script.push_str("rc=0\n");
    for idx in 0..workload_arg_lists.len() {
        let _ = writeln!(
            script,
            "wrc=0\nwait \"$p{idx}\" || wrc=$?\nif [ \"$wrc\" -ne 0 ]; then if [ \"$rc\" -eq 0 ]; then rc=$wrc; fi; cat \"$d/err_{idx}.log\" >&2; fi"
        );
    }
    script.push_str("if [ \"$rc\" -ne 0 ]; then exit \"$rc\"; fi\nprintf '['\n");
    for idx in 0..workload_arg_lists.len() {
        if idx > 0 {
            script.push_str("printf ','\n");
        }
        let _ = writeln!(script, "cat \"$d/out_{idx}.json\"");
    }
    script.push_str("printf ']\\n'\n");
    script
}

#[allow(clippy::too_many_arguments)]
fn run_lightsail_half<A: LightsailApi, R: CommandRunner, C: Fn() -> Duration>(
    provider: &LightsailProvider<A, R>,
    harness: &HarnessConfig,
    server: &NodeHandle,
    client: &NodeHandle,
    work_dir: &str,
    remote_profile_path: Option<&str>,
    target_server_ip: &str,
    server_fp: &HostFingerprint,
    host_class: &str,
    run_id: &str,
    topology: &str,
    client_region: &str,
    scenario: &str,
    candidate_id: &str,
    is_baseline: bool,
    block_index: usize,
    ab_order: AbOrder,
    offered_rps: f64,
    trial_duration: Duration,
    trial_warmup: Duration,
    half_budget_bytes: u64,
    deadline: &RealpathDeadline<C>,
) -> Result<(Vec<TrialRecord>, Option<crate::realpath::PingStats>), ProviderError> {
    let min_regime = trial_duration + trial_warmup;
    let _ = deadline.remaining_or_timeout(
        &format!(
            "block {block_index} {} start",
            if is_baseline { "baseline" } else { "candidate" }
        ),
        min_regime,
    )?;

    let sidecar_ping = run_sidecar_ping(provider, client, target_server_ip);

    let profile_for_half = if is_baseline {
        None
    } else {
        remote_profile_path
    };
    let server_pid = start_remote_target(provider, harness, server, work_dir, profile_for_half)?;

    let run_res: Result<Vec<TrialRecord>, ProviderError> = (|| {
        // Sync generated Quinn CA certificate from server to client when present.
        let has_quinn = harness
            .workloads
            .iter()
            .any(|w| w.driver == WorkloadDriver::Quinn);
        let client_ca_cert = if has_quinn {
            sync_remote_ca_cert(provider, server, client, work_dir)?
        } else {
            None
        };

        let regimes = [
            (Regime::Idle, 0.05f64),
            (Regime::Moderate, 0.50f64),
            (Regime::Peak, 0.90f64),
        ];
        let regime_weight_sum: f64 = regimes.iter().map(|(_, m)| *m).sum();
        let regime_shares: Vec<f64> = regimes
            .iter()
            .map(|(_, m)| *m / regime_weight_sum)
            .collect();
        let regime_bytes = allocate_byte_budget(half_budget_bytes, &regime_shares);

        let total_wl_weight: f64 = harness.workloads.iter().map(|w| w.weight).sum();
        let wl_shares: Vec<f64> = harness
            .workloads
            .iter()
            .map(|w| w.weight / total_wl_weight.max(f64::EPSILON))
            .collect();

        let shard_id = format!("lightsail-{topology}-{client_region}");
        let rec_candidate_id = if is_baseline {
            "baseline".to_owned()
        } else {
            candidate_id.to_owned()
        };

        let lg_bin = format!("{work_dir}/bin/tokio-tune-loadgen");
        let mut records = Vec::with_capacity(regimes.len());
        for ((regime, mult), r_bytes) in regimes.into_iter().zip(regime_bytes) {
            let remaining = deadline.remaining_or_timeout(
                &format!("block {block_index} {regime:?} regime"),
                min_regime,
            )?;
            let regime_timeout = (trial_duration + trial_warmup + Duration::from_secs(60))
                .min(remaining.max(Duration::from_secs(1)));

            let regime_rate = (offered_rps * mult).max(1.0);
            let wl_bytes_alloc = allocate_byte_budget(r_bytes.max(1024), &wl_shares);

            let mut wl_arg_lists = Vec::with_capacity(harness.workloads.len());
            for (wl_idx, wl) in harness.workloads.iter().enumerate() {
                let wl_rate = (regime_rate * wl_shares[wl_idx]).max(1.0);
                let wl_cap = wl_bytes_alloc.get(wl_idx).copied().unwrap_or(1024).max(1);
                let mut rewritten_wl = wl.clone();
                if let Some(ref orig_target) = wl.target {
                    rewritten_wl.target =
                        Some(rewrite_remote_target_host(orig_target, target_server_ip));
                }
                let lg_args = build_loadgen_args(
                    &rewritten_wl,
                    wl_rate,
                    trial_duration,
                    trial_warmup,
                    target_server_ip,
                    client_ca_cert.as_deref(),
                    Some(wl_cap),
                )?;
                wl_arg_lists.push(lg_args);
            }

            let cpu_before = read_remote_pid_cpu_secs(provider, server, server_pid);

            let reports: Vec<LoadgenSummaryReport> = if wl_arg_lists.len() == 1 {
                let req = ExecRequest::new(&lg_bin)
                    .args(wl_arg_lists.remove(0))
                    .cwd(PathBuf::from(work_dir))
                    .timeout(regime_timeout);
                let out = provider.exec(client, &req)?;
                if !out.is_success() {
                    return Err(ProviderError::CommandFailed {
                        program: lg_bin.clone(),
                        args: req.args,
                        exit_code: out.exit_code,
                        stderr: out.stderr.trim().to_owned(),
                    });
                }
                let report: LoadgenSummaryReport =
                    serde_json::from_str(&out.stdout).map_err(|e| ProviderError::Telemetry {
                        reason: format!(
                            "failed to parse remote tokio-tune-loadgen JSON output for `{}`: {e}",
                            harness.workloads[0].name
                        ),
                    })?;
                vec![report]
            } else {
                // Launch all mixed workloads concurrently inside one remote `sh`
                // session so their warmup and measurement windows overlap on the
                // target server (matching `aggregate_loadgen_reports` semantics).
                let script = build_concurrent_loadgen_script(&lg_bin, &wl_arg_lists);
                let req = ExecRequest::new("sh")
                    .args(["-eu", "-c", &script])
                    .cwd(PathBuf::from(work_dir))
                    .timeout(regime_timeout);
                let out = provider.exec(client, &req)?;
                if !out.is_success() {
                    return Err(ProviderError::CommandFailed {
                        program: lg_bin.clone(),
                        args: vec![format!("concurrent-workloads({})", harness.workloads.len())],
                        exit_code: out.exit_code,
                        stderr: out.stderr.trim().to_owned(),
                    });
                }
                let parsed: Vec<LoadgenSummaryReport> =
                    serde_json::from_str(&out.stdout).map_err(|e| ProviderError::Telemetry {
                        reason: format!(
                            "failed to parse concurrent remote tokio-tune-loadgen JSON array: {e}"
                        ),
                    })?;
                if parsed.len() != harness.workloads.len() {
                    return Err(ProviderError::Telemetry {
                        reason: format!(
                            "concurrent remote tokio-tune-loadgen returned {} reports, expected {}",
                            parsed.len(),
                            harness.workloads.len()
                        ),
                    });
                }
                parsed
            };

            let cpu_after = read_remote_pid_cpu_secs(provider, server, server_pid);
            let server_cpu_secs = match (cpu_before, cpu_after) {
                (Some(b), Some(a)) if a >= b => Some(a - b),
                _ => None,
            };

            let agg = aggregate_loadgen_reports(&reports)?;
            let latency = agg.latency.unwrap_or(LatencyPercentiles {
                p50_ns: 0,
                p90_ns: 0,
                p95_ns: 0,
                p99_ns: 0,
                p999_ns: 0,
                max_ns: 0,
            });
            let timestamp_unix_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);

            records.push(TrialRecord {
                schema_version: TRIAL_SCHEMA_VERSION,
                run_id: run_id.to_owned(),
                shard_id: shard_id.clone(),
                candidate_id: rec_candidate_id.clone(),
                is_baseline,
                host_class: host_class.to_owned(),
                host_fingerprint: server_fp.clone(),
                host_page_size_bytes: None,
                scenario: scenario.to_owned(),
                regime,
                pair_index: Some(block_index),
                ab_order: Some(ab_order),
                offered_rps: regime_rate,
                goodput_rps: agg.goodput_rps,
                error_rate: agg.error_rate,
                latency,
                server_cpu_secs,
                host_steal_pct: None,
                completed_requests: agg.completed_requests,
                server_netns: None,
                client_netns: None,
                server_qdisc: None,
                client_qdisc: None,
                ebpf_cid_evidence: None,
                knobs: BTreeMap::new(),
                status: TrialStatus::Valid,
                timestamp_unix_ms,
            });
        }

        Ok(records)
    })();

    stop_remote_target(provider, server, work_dir);
    run_res.map(|records| (records, sidecar_ping))
}

fn rewrite_remote_target_host(raw: &str, target_ip: &str) -> String {
    let replacement = if target_ip.contains(':') {
        format!("[{target_ip}]")
    } else {
        target_ip.to_owned()
    };
    raw.replace(DEFAULT_SERVER_IP, &replacement)
}

fn rewrite_server_launch_tokens(
    harness: &HarnessConfig,
    server: &NodeHandle,
) -> Result<Vec<String>, ProviderError> {
    let (program, args) = split_command_line(&harness.target.run)?;
    if program.is_empty() {
        return Err(ls_invalid(
            "target.run",
            "target.run must contain an executable command",
        ));
    }
    let mut has_tls_san = false;
    let mut out = Vec::with_capacity(args.len() + 5);
    out.push(program);
    let mut prev_was_tls_san = false;
    for tok in args {
        if tok == "--tls-san" {
            has_tls_san = true;
            prev_was_tls_san = true;
            out.push(tok);
            continue;
        }
        if prev_was_tls_san && tok == DEFAULT_SERVER_IP {
            // Replace netns-local IP SAN with server's real public IP; private IP is appended below.
            out.push(
                server
                    .metadata
                    .get("public_ip")
                    .cloned()
                    .unwrap_or_else(|| server.address.clone()),
            );
            prev_was_tls_san = false;
            continue;
        }
        prev_was_tls_san = false;
        out.push(tok.replace(DEFAULT_SERVER_IP, "0.0.0.0"));
    }
    if has_tls_san {
        if let Some(pub_ip) = server.metadata.get("public_ip")
            && !out.iter().any(|t| t == pub_ip)
        {
            out.push("--tls-san".to_owned());
            out.push(pub_ip.clone());
        }
        if let Some(priv_ip) = server.metadata.get("private_ip")
            && !out.iter().any(|t| t == priv_ip)
        {
            out.push("--tls-san".to_owned());
            out.push(priv_ip.clone());
        }
    }
    Ok(out)
}

fn build_remote_ready_probe_cmd(ready: &ReadyProbe) -> Result<Vec<String>, ProviderError> {
    match ready {
        ReadyProbe::Http(http) => Ok(vec![
            "./bin/cargo-tokio-tune".to_owned(),
            "internal-probe-ready".to_owned(),
            "--http".to_owned(),
            http.replace(DEFAULT_SERVER_IP, "127.0.0.1"),
        ]),
        ReadyProbe::Tcp(tcp) => Ok(vec![
            "./bin/cargo-tokio-tune".to_owned(),
            "internal-probe-ready".to_owned(),
            "--tcp".to_owned(),
            tcp.replace(DEFAULT_SERVER_IP, "127.0.0.1"),
        ]),
        ReadyProbe::Unix(unix) => Ok(vec![
            "./bin/cargo-tokio-tune".to_owned(),
            "internal-probe-ready".to_owned(),
            "--unix".to_owned(),
            unix.display().to_string(),
        ]),
    }
}

fn start_remote_target<A: LightsailApi, R: CommandRunner>(
    provider: &LightsailProvider<A, R>,
    harness: &HarnessConfig,
    server: &NodeHandle,
    work_dir: &str,
    remote_profile_path: Option<&str>,
) -> Result<Option<u32>, ProviderError> {
    let launch_tokens = rewrite_server_launch_tokens(harness, server)?;
    let launch_cmd = launch_tokens
        .iter()
        .map(|t| posix_quote(t))
        .collect::<Vec<_>>()
        .join(" ");
    let probe_tokens = build_remote_ready_probe_cmd(&harness.target.ready)?;
    let probe_cmd = probe_tokens
        .iter()
        .map(|t| posix_quote(t))
        .collect::<Vec<_>>()
        .join(" ");
    let ready_polls =
        (harness.target.ready_timeout.as_duration().as_millis() / 250).clamp(4, 240) as usize;

    let env_stmt = match remote_profile_path {
        Some(p) => format!("export TOKIO_TUNE_PROFILE={}", posix_quote(p)),
        None => "unset TOKIO_TUNE_PROFILE".to_owned(),
    };
    let script = format!(
        "set -eu\n\
         if [ -f server.pid ]; then old=$(cat server.pid 2>/dev/null || true); [ -n \"$old\" ] && kill \"$old\" 2>/dev/null || true; rm -f server.pid; fi\n\
         mkdir -p .tokio-tune-work\n\
         rm -f .tokio-tune-work/ca.pem server.log\n\
         {env_stmt}\n\
         nohup {launch_cmd} >server.log 2>&1 </dev/null &\n\
         pid=$!\n\
         printf '%s\\n' \"$pid\" > server.pid\n\
         i=0\n\
         while [ \"$i\" -lt {ready_polls} ]; do\n\
           if ! kill -0 \"$pid\" 2>/dev/null; then\n\
             cat server.log >&2 || true\n\
             exit 1\n\
           fi\n\
           if {probe_cmd} >/dev/null 2>&1; then\n\
             printf '%s\\n' \"$pid\"\n\
             exit 0\n\
           fi\n\
           sleep 0.25\n\
           i=$((i + 1))\n\
         done\n\
         kill \"$pid\" 2>/dev/null || true\n\
         cat server.log >&2 || true\n\
         exit 1\n"
    );
    let req = ExecRequest::new("sh")
        .args(["-c", &script])
        .cwd(PathBuf::from(work_dir))
        .timeout(harness.target.ready_timeout.as_duration() + Duration::from_secs(30));
    let out = provider.exec(server, &req)?;
    if !out.is_success() {
        return Err(ProviderError::CommandFailed {
            program: "start-remote-target".to_owned(),
            args: vec![server.id.clone()],
            exit_code: out.exit_code,
            stderr: out.stderr.trim().to_owned(),
        });
    }
    let pid = out
        .stdout
        .lines()
        .last()
        .and_then(|l| l.trim().parse::<u32>().ok());
    Ok(pid)
}

fn stop_remote_target<A: LightsailApi, R: CommandRunner>(
    provider: &LightsailProvider<A, R>,
    server: &NodeHandle,
    work_dir: &str,
) {
    let script = "if [ -f server.pid ]; then pid=$(cat server.pid 2>/dev/null || true); [ -n \"$pid\" ] && kill \"$pid\" 2>/dev/null || true; rm -f server.pid; fi";
    let req = ExecRequest::new("sh")
        .args(["-c", script])
        .cwd(PathBuf::from(work_dir))
        .timeout(Duration::from_secs(15));
    let _ = provider.exec(server, &req);
}

fn sync_remote_ca_cert<A: LightsailApi, R: CommandRunner>(
    provider: &LightsailProvider<A, R>,
    server: &NodeHandle,
    client: &NodeHandle,
    work_dir: &str,
) -> Result<Option<PathBuf>, ProviderError> {
    let server_ca = format!("{work_dir}/.tokio-tune-work/ca.pem");
    let out = provider.exec(
        server,
        &ExecRequest::new("cat")
            .args([&server_ca])
            .timeout(Duration::from_secs(10)),
    )?;
    if !out.is_success() || !out.stdout.contains("BEGIN CERTIFICATE") {
        return Ok(None);
    }
    let seq = EPHEMERAL_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let local_ca =
        std::env::temp_dir().join(format!("tokio-tune-ls-ca-{}-{seq}.pem", std::process::id()));
    fs::write(&local_ca, out.stdout.as_bytes()).map_err(|source| ProviderError::Io {
        path: local_ca.clone(),
        source,
    })?;
    let remote_client_ca = PathBuf::from(format!("{work_dir}/ca.pem"));
    let push_res = provider.push(
        client,
        &[FileTransfer {
            local_path: local_ca.clone(),
            remote_path: remote_client_ca.clone(),
            executable: false,
        }],
    );
    let _ = fs::remove_file(&local_ca);
    push_res?;
    Ok(Some(remote_client_ca))
}

fn read_remote_proc_stat<A: LightsailApi, R: CommandRunner>(
    provider: &LightsailProvider<A, R>,
    node: &NodeHandle,
) -> Option<crate::netns_runner::ProcStatCpuSnapshot> {
    let out = provider
        .exec(
            node,
            &ExecRequest::new("cat")
                .args(["/proc/stat"])
                .timeout(Duration::from_secs(10)),
        )
        .ok()?;
    if !out.is_success() {
        return None;
    }
    parse_proc_stat_cpu(&out.stdout).ok()
}

fn read_remote_pid_cpu_secs<A: LightsailApi, R: CommandRunner>(
    provider: &LightsailProvider<A, R>,
    server: &NodeHandle,
    pid: Option<u32>,
) -> Option<f64> {
    let pid = pid?;
    let script = format!(
        "awk '{{print $14+$15}}' /proc/{pid}/stat 2>/dev/null && getconf CLK_TCK 2>/dev/null"
    );
    let out = provider
        .exec(
            server,
            &ExecRequest::new("sh")
                .args(["-c", &script])
                .timeout(Duration::from_secs(5)),
        )
        .ok()?;
    if !out.is_success() {
        return None;
    }
    let mut lines = out.stdout.lines().map(str::trim);
    let ticks: f64 = lines.next()?.parse().ok()?;
    let hz: f64 = lines.next().and_then(|s| s.parse().ok()).unwrap_or(100.0);
    if ticks.is_finite() && hz.is_finite() && hz > 0.0 {
        Some(ticks / hz)
    } else {
        None
    }
}

fn run_sidecar_ping<A: LightsailApi, R: CommandRunner>(
    provider: &LightsailProvider<A, R>,
    client: &NodeHandle,
    target_ip: &str,
) -> Option<crate::realpath::PingStats> {
    let req = ExecRequest::new("ping")
        .args(["-c", "5", "-i", "0.2", "-n", target_ip])
        .timeout(Duration::from_secs(15));
    let out = provider.exec(client, &req).ok()?;
    if !out.is_success() {
        return None;
    }
    parse_ping_output(&out.stdout).ok()
}
