//! Three-namespace Linux trial environment (`client` ↔ `path` router ↔ `server`),
//! `tc netem` & qdisc verification, sysctl snapshot/apply/restore, `/proc/stat`
//! steal-time & loadgen saturation contamination detection, and trial runner
//! (`docs/design.md` §8, §10.2).

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use semver::Version;
use serde::{Deserialize, Serialize};
use tokio_tune::HostFingerprint;
use tokio_tune_probe::{
    CrossCheckTolerance, NstatCrossCheckReport, ProbeClient, ProbeDelta, ProbeSnapshot,
    TransportCountersDelta, TransportCountersSnapshot, cross_check_with_nstat, parse_nstat_output,
    parse_proc_net_paired, parse_proc_net_snmp6,
};

use crate::harness_config::{
    HarnessConfig, KnobValue, NetemConfig, ReadyProbe, ScenarioConfig, WorkloadDriver,
    WorkloadSpec, parse_linux_cpu_list,
};
use crate::provider::{
    CommandRunner, CostEstimate, DEFAULT_NETNS_PREFIX, ExecOutput, ExecRequest, FileTransfer,
    MAX_LINK_MTU, MIN_LINK_MTU, NodeHandle, NodeRole, Provider, ProviderError, ProvisionedNodes,
    SystemCommandRunner, TopologySpec, format_cpu_list, invalid_input, split_command_line,
    validate_netns_prefix,
};
use crate::stats::{
    AbOrder, CrossCheckPolicy, LatencyPercentiles, NetworkHealthInput, Regime,
    TRIAL_SCHEMA_VERSION, TrialRecord, TrialStatus, evaluate_network_health_guard,
};
use crate::sysctl::{K8sSysctlBucket, K8sVersion, classify_k8s_sysctl};

/// Default client-side veth IPv4 address (`netns: client`, §8).
pub const DEFAULT_CLIENT_IP: &str = "10.200.1.2";
/// Default router IPv4 address facing `netns: client` (`netns: path`, §8).
pub const DEFAULT_PATH_CLIENT_IP: &str = "10.200.1.1";
/// Default router IPv4 address facing `netns: server` (`netns: path`, §8).
pub const DEFAULT_PATH_SERVER_IP: &str = "10.200.2.1";
/// Default server-side veth IPv4 address (`netns: server`, §8).
pub const DEFAULT_SERVER_IP: &str = "10.200.2.2";

/// Default endpoint qdisc attached explicitly to veth devices (§8).
pub const DEFAULT_ENDPOINT_QDISC: &str = "fq";

/// Allowlisted Linux qdisc kinds permitted for explicit `tc qdisc replace`.
///
/// `noqueue` is intentionally excluded: veth devices default to `noqueue`, which
/// bypasses qdisc packet accounting (`Sent 0 pkt`) and cannot be configured via
/// `net.core.default_qdisc` (§8).
pub const ALLOWED_QDISCS: &[&str] = &["fq", "fq_codel", "cake", "pfifo_fast"];

/// Validate that `qdisc` is in [`ALLOWED_QDISCS`].
pub fn validate_qdisc_name(qdisc: &str) -> Result<(), ProviderError> {
    if ALLOWED_QDISCS.contains(&qdisc) {
        Ok(())
    } else {
        Err(invalid_input(
            "qdisc",
            format!(
                "unsupported qdisc `{qdisc}` (allowed: {})",
                ALLOWED_QDISCS.join(", ")
            ),
        ))
    }
}

/// Validate a Linux network namespace name before passing it to `ip netns exec`.
pub fn validate_netns_name(ns: &str) -> Result<(), ProviderError> {
    if ns.is_empty()
        || ns.len() > 64
        || !ns.as_bytes()[0].is_ascii_alphanumeric()
        || !ns
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(invalid_input(
            "netns",
            format!("invalid Linux network namespace name `{ns}`"),
        ));
    }
    Ok(())
}

/// Validate a sysctl key (`[a-z0-9_]+(\.[a-z0-9_]+)+`) before invoking `sysctl`.
pub fn validate_sysctl_key(key: &str) -> Result<(), ProviderError> {
    let segs: Vec<&str> = key.split('.').collect();
    if segs.len() < 2
        || segs.iter().any(|s| {
            s.is_empty()
                || !s
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
    {
        return Err(invalid_input(
            "sysctl.key",
            format!("invalid sysctl key `{key}`"),
        ));
    }
    Ok(())
}

/// Validate a sysctl value before passing `key=value` to `sysctl -w`.
pub fn validate_sysctl_value(key: &str, value: &str) -> Result<(), ProviderError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(invalid_input(
            format!("sysctl.{key}"),
            "sysctl value must not be empty",
        ));
    }
    if trimmed.chars().any(|c| {
        !c.is_ascii()
            || c.is_control()
            || matches!(
                c,
                ';' | '|' | '&' | '`' | '$' | '\\' | '<' | '>' | '\'' | '"' | '(' | ')'
            )
    }) {
        return Err(invalid_input(
            format!("sysctl.{key}"),
            format!("sysctl value `{value}` contains forbidden characters"),
        ));
    }
    Ok(())
}

/// Derived Linux namespace and veth interface names for the §8 3-netns topology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetnsTopologyNames {
    /// Prefix used to derive all names (1..=8 ASCII chars).
    pub prefix: String,
    /// Client namespace (`<prefix>-client`).
    pub client_ns: String,
    /// Router / path-emulation namespace (`<prefix>-path`).
    pub path_ns: String,
    /// Server namespace (`<prefix>-server`).
    pub server_ns: String,
    /// Client endpoint veth inside `client_ns` (`<prefix>-c`).
    pub client_veth: String,
    /// Router egress veth facing `client_ns` (`<prefix>-pc`).
    pub path_client_veth: String,
    /// Router egress veth facing `server_ns` (`<prefix>-ps`).
    pub path_server_veth: String,
    /// Server endpoint veth inside `server_ns` (`<prefix>-s`).
    pub server_veth: String,
}

impl NetnsTopologyNames {
    /// Construct validated namespace and veth interface names from `prefix`.
    pub fn from_prefix(prefix: &str) -> Result<Self, ProviderError> {
        validate_netns_prefix(prefix)?;
        Ok(Self {
            prefix: prefix.to_owned(),
            client_ns: format!("{prefix}-client"),
            path_ns: format!("{prefix}-path"),
            server_ns: format!("{prefix}-server"),
            client_veth: format!("{prefix}-c"),
            path_client_veth: format!("{prefix}-pc"),
            path_server_veth: format!("{prefix}-ps"),
            server_veth: format!("{prefix}-s"),
        })
    }
}

// ============================================================================
// Linux `tc -s qdisc show` parser & pre/post verification (§8)
// ============================================================================

/// Parsed entry from `tc -s qdisc show dev <iface>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcQdiscStats {
    /// Qdisc kind (e.g. `"fq"`, `"fq_codel"`, `"netem"`, `"noqueue"`).
    pub kind: String,
    /// Qdisc handle (e.g. `"8001:"`, `"0:"`).
    pub handle: String,
    /// `true` when this qdisc is attached at `root`.
    pub is_root: bool,
    /// Total bytes sent (`Sent <bytes> bytes ...`), if reported by `tc -s`.
    pub bytes_sent: Option<u64>,
    /// Total packets sent (`... <pkts> pkt`), if reported by `tc -s`.
    pub packets_sent: Option<u64>,
    /// Dropped packets counter, if reported.
    pub dropped: Option<u64>,
    /// Overlimits counter, if reported.
    pub overlimits: Option<u64>,
    /// Requeues counter, if reported.
    pub requeues: Option<u64>,
}

/// Parse stdout of `tc -s qdisc show dev <iface>` into structured entries.
pub fn parse_tc_qdisc_stats(raw: &str) -> Result<Vec<TcQdiscStats>, ProviderError> {
    let mut entries: Vec<TcQdiscStats> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("qdisc ") {
            let tokens: Vec<&str> = trimmed.split_whitespace().collect();
            if tokens.len() < 3 {
                return Err(ProviderError::Telemetry {
                    reason: format!("malformed `tc` qdisc header line: `{trimmed}`"),
                });
            }
            let kind = tokens[1].to_owned();
            let handle = tokens[2].to_owned();
            let is_root = tokens.iter().skip(3).any(|&t| t == "root");
            entries.push(TcQdiscStats {
                kind,
                handle,
                is_root,
                bytes_sent: None,
                packets_sent: None,
                dropped: None,
                overlimits: None,
                requeues: None,
            });
        } else if trimmed.starts_with("Sent ") {
            let Some(current) = entries.last_mut() else {
                return Err(ProviderError::Telemetry {
                    reason: format!(
                        "`Sent` stats line without preceding `qdisc` header: `{trimmed}`"
                    ),
                });
            };
            // Example: "Sent 1248000 bytes 924 pkt (dropped 0, overlimits 0 requeues 0)"
            let tokens: Vec<&str> = trimmed.split_whitespace().collect();
            for idx in 0..tokens.len() {
                if tokens[idx] == "bytes"
                    && idx > 0
                    && let Ok(v) = tokens[idx - 1].parse::<u64>()
                {
                    current.bytes_sent = Some(v);
                } else if tokens[idx] == "pkt"
                    && idx > 0
                    && let Ok(v) = tokens[idx - 1].parse::<u64>()
                {
                    current.packets_sent = Some(v);
                }
            }
            if let Some(paren_start) = trimmed.find('(') {
                let inner = trimmed[paren_start + 1..].trim_end_matches(')');
                let clean: Vec<&str> = inner
                    .split(|c: char| c.is_whitespace() || c == ',')
                    .filter(|t| !t.is_empty())
                    .collect();
                for pair in clean.windows(2) {
                    match pair[0] {
                        "dropped" => {
                            if let Ok(v) = pair[1].parse::<u64>() {
                                current.dropped = Some(v);
                            }
                        }
                        "overlimits" => {
                            if let Ok(v) = pair[1].parse::<u64>() {
                                current.overlimits = Some(v);
                            }
                        }
                        "requeues" => {
                            if let Ok(v) = pair[1].parse::<u64>() {
                                current.requeues = Some(v);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    if entries.is_empty() {
        return Err(ProviderError::Telemetry {
            reason: "no `qdisc` entries found in `tc -s qdisc show` output".to_owned(),
        });
    }
    Ok(entries)
}

/// Return the first `root` qdisc entry from parsed `tc` output.
#[must_use]
pub fn find_root_qdisc(entries: &[TcQdiscStats]) -> Option<&TcQdiscStats> {
    entries.iter().find(|e| e.is_root)
}

/// Pre/post `tc -s qdisc show` verification report for a single veth endpoint (§8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QdiscVerificationReport {
    /// `true` iff `expected_qdisc` was attached as `root` both before and after
    /// the trial AND showed strictly non-zero packet progress (`packets_delta > 0`).
    pub ok: bool,
    /// Candidate qdisc expected on the endpoint veth.
    pub expected_qdisc: String,
    /// Observed root qdisc kind before the trial.
    pub before_kind: Option<String>,
    /// Observed root qdisc kind after the trial.
    pub after_kind: Option<String>,
    /// Packet counter delta (`after - before`), if valid and non-regressed.
    pub packets_delta: Option<u64>,
    /// Byte counter delta (`after - before`), if valid and non-regressed.
    pub bytes_delta: Option<u64>,
    /// Explanation when `ok == false`.
    pub failure_reason: Option<String>,
}

/// Verify pre/post `tc -s qdisc show` output for one endpoint veth (§8).
#[must_use]
pub fn verify_qdisc_trial(
    expected_qdisc: &str,
    before_raw: &str,
    after_raw: &str,
) -> QdiscVerificationReport {
    let fail = |before_kind: Option<String>,
                after_kind: Option<String>,
                packets_delta: Option<u64>,
                bytes_delta: Option<u64>,
                reason: String| QdiscVerificationReport {
        ok: false,
        expected_qdisc: expected_qdisc.to_owned(),
        before_kind,
        after_kind,
        packets_delta,
        bytes_delta,
        failure_reason: Some(reason),
    };

    let before_entries = match parse_tc_qdisc_stats(before_raw) {
        Ok(e) => e,
        Err(e) => {
            return fail(
                None,
                None,
                None,
                None,
                format!("failed to parse pre-trial `tc -s qdisc show`: {e}"),
            );
        }
    };
    let after_entries = match parse_tc_qdisc_stats(after_raw) {
        Ok(e) => e,
        Err(e) => {
            return fail(
                find_root_qdisc(&before_entries).map(|q| q.kind.clone()),
                None,
                None,
                None,
                format!("failed to parse post-trial `tc -s qdisc show`: {e}"),
            );
        }
    };

    let Some(before_root) = find_root_qdisc(&before_entries) else {
        return fail(
            None,
            find_root_qdisc(&after_entries).map(|q| q.kind.clone()),
            None,
            None,
            "missing root qdisc before trial".to_owned(),
        );
    };
    let Some(after_root) = find_root_qdisc(&after_entries) else {
        return fail(
            Some(before_root.kind.clone()),
            None,
            None,
            None,
            "missing root qdisc after trial".to_owned(),
        );
    };

    if before_root.kind != expected_qdisc {
        return fail(
            Some(before_root.kind.clone()),
            Some(after_root.kind.clone()),
            None,
            None,
            format!(
                "pre-trial root qdisc is `{}` (expected `{expected_qdisc}`)",
                before_root.kind
            ),
        );
    }
    if after_root.kind != expected_qdisc {
        return fail(
            Some(before_root.kind.clone()),
            Some(after_root.kind.clone()),
            None,
            None,
            format!(
                "post-trial root qdisc changed to `{}` (expected `{expected_qdisc}`)",
                after_root.kind
            ),
        );
    }

    let (Some(before_pkts), Some(after_pkts)) = (before_root.packets_sent, after_root.packets_sent)
    else {
        return fail(
            Some(before_root.kind.clone()),
            Some(after_root.kind.clone()),
            None,
            None,
            "missing `Sent ... pkt` counters in `tc -s qdisc show` output".to_owned(),
        );
    };

    let Some(packets_delta) = after_pkts.checked_sub(before_pkts) else {
        return fail(
            Some(before_root.kind.clone()),
            Some(after_root.kind.clone()),
            None,
            None,
            format!(
                "qdisc packet counter regressed ({before_pkts} -> {after_pkts}); qdisc may have been replaced mid-trial"
            ),
        );
    };

    let bytes_delta = match (before_root.bytes_sent, after_root.bytes_sent) {
        (Some(b), Some(a)) => a.checked_sub(b),
        _ => None,
    };

    if packets_delta == 0 {
        return fail(
            Some(before_root.kind.clone()),
            Some(after_root.kind.clone()),
            Some(0),
            bytes_delta,
            format!(
                "qdisc `{expected_qdisc}` observed 0 packets during trial (not on active data path)"
            ),
        );
    }

    QdiscVerificationReport {
        ok: true,
        expected_qdisc: expected_qdisc.to_owned(),
        before_kind: Some(before_root.kind.clone()),
        after_kind: Some(after_root.kind.clone()),
        packets_delta: Some(packets_delta),
        bytes_delta,
        failure_reason: None,
    }
}

/// Build the explicit `tc qdisc replace dev <dev> root netem ...` argument list
/// for an impaired [`NetemConfig`] using the BDP-safe [`NetemConfig::effective_limit`].
///
/// Returns `None` when `netem.is_unimpaired()` (caller deletes any prior root
/// qdisc on the router interface).
#[must_use]
pub fn build_netem_tc_args(dev: &str, netem: &NetemConfig, mtu: u16) -> Option<Vec<String>> {
    if netem.is_unimpaired() {
        return None;
    }
    let limit = netem.effective_limit(u64::from(mtu));
    let mut args = vec![
        "qdisc".to_owned(),
        "replace".to_owned(),
        "dev".to_owned(),
        dev.to_owned(),
        "root".to_owned(),
        "netem".to_owned(),
        "limit".to_owned(),
        limit.to_string(),
    ];
    if let Some(delay) = netem.delay
        && !delay.is_zero()
    {
        let delay_us = delay.as_duration().as_micros();
        args.push("delay".to_owned());
        args.push(format!("{delay_us}us"));
        if let Some(jitter) = netem.jitter
            && !jitter.is_zero()
        {
            args.push(format!("{}us", jitter.as_duration().as_micros()));
        }
    }
    if let Some(loss) = netem.loss
        && loss.as_f64() > 0.0
    {
        args.push("loss".to_owned());
        args.push(format!("{}%", loss.as_f64()));
    }
    if let Some(rate) = netem.rate {
        args.push("rate".to_owned());
        args.push(format!("{}bit", rate.bits_per_sec()));
    }
    Some(args)
}

// ============================================================================
// `/proc/stat` steal time, `/proc/self/status` affinity, & contamination (§8)
// ============================================================================

/// Aggregate CPU jiffies parsed from the `cpu ` line of Linux `/proc/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcStatCpuSnapshot {
    /// Time spent in user mode.
    pub user: u64,
    /// Time spent in niced user mode.
    pub nice: u64,
    /// Time spent in kernel mode.
    pub system: u64,
    /// Time spent idle.
    pub idle: u64,
    /// Time waiting for I/O to complete.
    pub iowait: u64,
    /// Time servicing hardware interrupts.
    pub irq: u64,
    /// Time servicing software interrupts.
    pub softirq: u64,
    /// Stolen time (time spent in other VMs under hypervisor contention).
    pub steal: u64,
}

/// Parse the aggregate `cpu ` line from `/proc/stat`.
pub fn parse_proc_stat_cpu(raw: &str) -> Result<ProcStatCpuSnapshot, ProviderError> {
    for line in raw.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed
            .strip_prefix("cpu")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            let fields: Vec<&str> = rest.split_whitespace().collect();
            if fields.len() < 8 {
                return Err(ProviderError::Telemetry {
                    reason: format!(
                        "`/proc/stat` `cpu` line has only {} fields (need at least 8 including `steal`)",
                        fields.len()
                    ),
                });
            }
            let parse_u64 = |idx: usize, name: &str| -> Result<u64, ProviderError> {
                fields[idx]
                    .parse::<u64>()
                    .map_err(|_| ProviderError::Telemetry {
                        reason: format!("invalid `/proc/stat` `{name}` value `{}`", fields[idx]),
                    })
            };
            return Ok(ProcStatCpuSnapshot {
                user: parse_u64(0, "user")?,
                nice: parse_u64(1, "nice")?,
                system: parse_u64(2, "system")?,
                idle: parse_u64(3, "idle")?,
                iowait: parse_u64(4, "iowait")?,
                irq: parse_u64(5, "irq")?,
                softirq: parse_u64(6, "softirq")?,
                steal: parse_u64(7, "steal")?,
            });
        }
    }
    Err(ProviderError::Telemetry {
        reason: "missing aggregate `cpu ` line in `/proc/stat`".to_owned(),
    })
}

/// Read the current host's `/proc/stat` aggregate CPU snapshot.
pub fn read_host_proc_stat_cpu() -> Result<ProcStatCpuSnapshot, ProviderError> {
    let path = Path::new("/proc/stat");
    let raw = fs::read_to_string(path).map_err(|source| ProviderError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_proc_stat_cpu(&raw)
}

/// CPU tick delta computed between two [`ProcStatCpuSnapshot`]s.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ProcStatCpuDelta {
    /// Sum of deltas across `user..=steal` ticks (guest ticks are already
    /// included in `user`/`nice` by Linux and not double-counted).
    pub total_ticks: u128,
    /// Delta of hypervisor `steal` ticks.
    pub steal_ticks: u64,
    /// Fraction of total host CPU time lost to hypervisor steal (`steal_ticks / total_ticks`).
    pub steal_ratio: f64,
}

impl ProcStatCpuDelta {
    /// Compute the delta between `before` and `after`, failing closed on
    /// counter regression or zero elapsed ticks.
    pub fn between(
        before: &ProcStatCpuSnapshot,
        after: &ProcStatCpuSnapshot,
    ) -> Result<Self, ProviderError> {
        let sub = |name: &str, b: u64, a: u64| -> Result<u64, ProviderError> {
            a.checked_sub(b).ok_or_else(|| ProviderError::Telemetry {
                reason: format!("`/proc/stat` `{name}` counter regressed ({b} -> {a})"),
            })
        };
        let d_user = sub("user", before.user, after.user)?;
        let d_nice = sub("nice", before.nice, after.nice)?;
        let d_system = sub("system", before.system, after.system)?;
        let d_idle = sub("idle", before.idle, after.idle)?;
        let d_iowait = sub("iowait", before.iowait, after.iowait)?;
        let d_irq = sub("irq", before.irq, after.irq)?;
        let d_softirq = sub("softirq", before.softirq, after.softirq)?;
        let d_steal = sub("steal", before.steal, after.steal)?;

        let total_ticks = u128::from(d_user)
            + u128::from(d_nice)
            + u128::from(d_system)
            + u128::from(d_idle)
            + u128::from(d_iowait)
            + u128::from(d_irq)
            + u128::from(d_softirq)
            + u128::from(d_steal);
        if total_ticks == 0 {
            return Err(ProviderError::Telemetry {
                reason: "`/proc/stat` total CPU tick delta is 0".to_owned(),
            });
        }
        let steal_ratio = (d_steal as f64) / (total_ticks as f64);
        Ok(Self {
            total_ticks,
            steal_ticks: d_steal,
            steal_ratio,
        })
    }
}

/// Parse `Cpus_allowed_list:` from Linux `/proc/self/status` or
/// `/proc/thread-self/status`.
pub fn parse_cpus_allowed_list_from_status(raw: &str) -> Result<Vec<usize>, ProviderError> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Cpus_allowed_list:") {
            return parse_linux_cpu_list(rest.trim()).map_err(|e| ProviderError::Telemetry {
                reason: e.to_string(),
            });
        }
    }
    Err(ProviderError::Telemetry {
        reason: "missing `Cpus_allowed_list:` in `/proc/self/status`".to_owned(),
    })
}

/// Detect the logical CPU IDs allowed for the current process, respecting
/// Linux cgroup/cpuset/`taskset` affinity masks (`Cpus_allowed_list`).
#[must_use]
pub fn detect_host_allowed_cpus() -> Vec<usize> {
    for path in ["/proc/thread-self/status", "/proc/self/status"] {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(list) = parse_cpus_allowed_list_from_status(&raw)
            && !list.is_empty()
        {
            return list;
        }
    }
    let count = thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    (0..count).collect()
}

/// Thresholds for §8 trial contamination detection.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ContaminationThresholds {
    /// Maximum allowed host hypervisor CPU steal ratio (default `0.02` = 2%).
    pub max_steal_ratio: f64,
    /// Maximum allowed loadgen CPU saturation ratio across `client_cpus` (default `0.80` = 80%).
    pub max_loadgen_cpu_utilization: f64,
}

impl Default for ContaminationThresholds {
    fn default() -> Self {
        Self {
            max_steal_ratio: 0.02,
            max_loadgen_cpu_utilization: 0.80,
        }
    }
}

impl ContaminationThresholds {
    /// Validate contamination thresholds.
    pub fn validate(&self) -> Result<(), ProviderError> {
        if !self.max_steal_ratio.is_finite()
            || self.max_steal_ratio <= 0.0
            || self.max_steal_ratio > 1.0
        {
            return Err(invalid_input(
                "contamination.max_steal_ratio",
                format!("must be in (0.0, 1.0], got {}", self.max_steal_ratio),
            ));
        }
        if !self.max_loadgen_cpu_utilization.is_finite()
            || self.max_loadgen_cpu_utilization <= 0.0
            || self.max_loadgen_cpu_utilization > 1.0
        {
            return Err(invalid_input(
                "contamination.max_loadgen_cpu_utilization",
                format!(
                    "must be in (0.0, 1.0], got {}",
                    self.max_loadgen_cpu_utilization
                ),
            ));
        }
        Ok(())
    }
}

/// Contamination verdict for a single trial (§8).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContaminationReport {
    /// `true` if the trial MUST be discarded and re-queued.
    pub contaminated: bool,
    /// Measured host steal ratio, if available.
    pub steal_ratio: Option<f64>,
    /// Measured loadgen CPU saturation ratio across `client_cpus`, if available.
    pub loadgen_cpu_utilization: Option<f64>,
    /// Specific contamination or missing-telemetry reasons.
    pub reasons: Vec<String>,
}

/// Evaluate §8 trial contamination (host steal time + loadgen saturation).
///
/// Fails closed (`contaminated = true`) whenever steal telemetry or loadgen CPU
/// telemetry is missing, non-finite, or exceeds its threshold, or when the load
/// generator explicitly flags scheduler-lag / self-CPU saturation.
pub fn evaluate_contamination(
    steal_delta: Option<&ProcStatCpuDelta>,
    loadgen_cpu_utilization: Option<f64>,
    loadgen_saturated_flag: bool,
    loadgen_saturation_reasons: &[String],
    thresholds: &ContaminationThresholds,
) -> Result<ContaminationReport, ProviderError> {
    thresholds.validate()?;
    let mut reasons = Vec::new();

    let steal_ratio = match steal_delta {
        None => {
            reasons.push("missing `/proc/stat` steal-time delta (fail closed)".to_owned());
            None
        }
        Some(d) if d.total_ticks == 0 || !d.steal_ratio.is_finite() || d.steal_ratio < 0.0 => {
            reasons.push("invalid `/proc/stat` steal-time delta".to_owned());
            None
        }
        Some(d) => {
            if d.steal_ratio > thresholds.max_steal_ratio {
                reasons.push(format!(
                    "host CPU steal {:.2}% exceeded threshold {:.2}%",
                    d.steal_ratio * 100.0,
                    thresholds.max_steal_ratio * 100.0
                ));
            }
            Some(d.steal_ratio)
        }
    };

    let lg_cpu = match loadgen_cpu_utilization {
        None => {
            reasons.push("missing loadgen CPU saturation telemetry (fail closed)".to_owned());
            None
        }
        Some(u) if !u.is_finite() || u < 0.0 => {
            reasons.push(format!("invalid loadgen CPU saturation value ({u})"));
            None
        }
        Some(u) => {
            if u > thresholds.max_loadgen_cpu_utilization {
                reasons.push(format!(
                    "loadgen CPU saturation {:.2}% exceeded threshold {:.2}%",
                    u * 100.0,
                    thresholds.max_loadgen_cpu_utilization * 100.0
                ));
            }
            Some(u)
        }
    };

    if loadgen_saturated_flag {
        if loadgen_saturation_reasons.is_empty() {
            reasons.push("loadgen reported self-saturation or scheduler lag".to_owned());
        } else {
            reasons.push(format!(
                "loadgen self-saturation: {}",
                loadgen_saturation_reasons.join(", ")
            ));
        }
    }

    Ok(ContaminationReport {
        contaminated: !reasons.is_empty(),
        steal_ratio,
        loadgen_cpu_utilization: lg_cpu,
        reasons,
    })
}

// ============================================================================
// Sysctl snapshot → apply → guaranteed restore (§8)
// ============================================================================

/// Namespace scope for applying a sysctl during a `LocalNetns` trial (§8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SysctlScope {
    /// Applied inside `netns: server` via `ip netns exec <server_ns> sysctl -w`.
    Netns,
    /// Applied globally on the host via `sysctl -w`.
    Host,
}

/// Classify whether a Linux sysctl key is netns-scoped or host-scoped on
/// `kernel`, reusing [`crate::sysctl::classify_k8s_sysctl`] as single source of
/// truth.
#[must_use]
pub fn classify_sysctl_scope(key: &str, kernel: Option<&Version>) -> SysctlScope {
    match classify_k8s_sysctl(key, K8sVersion::DEFAULT, kernel) {
        K8sSysctlBucket::SafeNamespaced | K8sSysctlBucket::UnsafeNamespaced => SysctlScope::Netns,
        K8sSysctlBucket::HostOnly => SysctlScope::Host,
    }
}

/// Separate `net.core.default_qdisc` (which veth devices ignore and must be
/// attached explicitly via `tc qdisc replace`, §8) from candidate sysctls.
pub fn split_qdisc_and_sysctls(
    entries: &BTreeMap<String, String>,
) -> Result<(Option<String>, BTreeMap<String, String>), ProviderError> {
    let mut qdisc = None;
    let mut sysctls = BTreeMap::new();
    for (k, v) in entries {
        validate_sysctl_key(k)?;
        validate_sysctl_value(k, v)?;
        if k == "net.core.default_qdisc" {
            let trimmed = v.trim();
            validate_qdisc_name(trimmed)?;
            qdisc = Some(trimmed.to_owned());
        } else {
            sysctls.insert(k.clone(), v.trim().to_owned());
        }
    }
    Ok((qdisc, sysctls))
}

#[derive(Debug, Clone)]
struct SavedSysctl {
    key: String,
    original_value: String,
    scope: SysctlScope,
}

/// RAII transaction that snapshots original sysctl values, applies candidate
/// settings in the right scope (netns vs host), rolls back immediately on
/// partial apply failure, and guarantees restoration on [`Self::restore`] or
/// [`Drop`] (§8).
pub struct SysctlTransaction<'a, R: CommandRunner + ?Sized> {
    runner: &'a R,
    use_sudo: bool,
    server_ns: String,
    applied: Vec<SavedSysctl>,
    restored: bool,
}

impl<'a, R: CommandRunner + ?Sized> SysctlTransaction<'a, R> {
    /// Snapshot original values and apply `entries` (rejecting
    /// `net.core.default_qdisc` so callers always route qdiscs through explicit
    /// `tc qdisc replace`).
    pub fn apply(
        runner: &'a R,
        use_sudo: bool,
        server_ns: impl Into<String>,
        kernel: Option<&Version>,
        entries: &BTreeMap<String, String>,
    ) -> Result<Self, ProviderError> {
        let server_ns = server_ns.into();
        validate_netns_name(&server_ns)?;
        for (k, v) in entries {
            validate_sysctl_key(k)?;
            validate_sysctl_value(k, v)?;
            if k == "net.core.default_qdisc" {
                return Err(invalid_input(
                    "sysctl.net.core.default_qdisc",
                    "veth devices ignore `net.core.default_qdisc`; strip it via `split_qdisc_and_sysctls` and attach explicitly with `tc qdisc replace` (§8)",
                ));
            }
        }

        // Phase 1: snapshot every original value before modifying anything.
        let mut plan: Vec<(SavedSysctl, String)> = Vec::with_capacity(entries.len());
        for (k, v) in entries {
            let scope = classify_sysctl_scope(k, kernel);
            let orig = read_sysctl_value(runner, use_sudo, &server_ns, scope, k)?;
            plan.push((
                SavedSysctl {
                    key: k.clone(),
                    original_value: orig,
                    scope,
                },
                v.trim().to_owned(),
            ));
        }

        // Phase 2: apply sequentially; immediately roll back if any write fails.
        let mut tx = Self {
            runner,
            use_sudo,
            server_ns,
            applied: Vec::with_capacity(plan.len()),
            restored: false,
        };
        for (saved, desired) in plan {
            if let Err(err) = write_sysctl_value(
                tx.runner,
                tx.use_sudo,
                &tx.server_ns,
                saved.scope,
                &saved.key,
                &desired,
            ) {
                let _ = tx.restore_in_place();
                return Err(err);
            }
            tx.applied.push(saved);
        }
        Ok(tx)
    }

    /// Return the keys currently managed by this transaction.
    #[must_use]
    pub fn applied_keys(&self) -> Vec<&str> {
        self.applied.iter().map(|s| s.key.as_str()).collect()
    }

    /// Explicitly restore all modified sysctls in reverse order and return any
    /// error encountered (always attempting every key before returning).
    pub fn restore(mut self) -> Result<(), ProviderError> {
        self.restore_in_place()
    }

    fn restore_in_place(&mut self) -> Result<(), ProviderError> {
        if self.restored {
            return Ok(());
        }
        self.restored = true;
        let mut failures = Vec::new();
        for saved in self.applied.iter().rev() {
            if let Err(err) = write_sysctl_value(
                self.runner,
                self.use_sudo,
                &self.server_ns,
                saved.scope,
                &saved.key,
                &saved.original_value,
            ) {
                failures.push(format!("{}={}: {err}", saved.key, saved.original_value));
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(ProviderError::Telemetry {
                reason: format!(
                    "failed to restore {} sysctl(s): {}",
                    failures.len(),
                    failures.join("; ")
                ),
            })
        }
    }
}

impl<R: CommandRunner + ?Sized> Drop for SysctlTransaction<'_, R> {
    fn drop(&mut self) {
        let _ = self.restore_in_place();
    }
}

fn privileged_request(use_sudo: bool, program: &str, args: Vec<String>) -> ExecRequest {
    if use_sudo {
        let mut full_args = Vec::with_capacity(args.len() + 2);
        full_args.push("-n".to_owned());
        full_args.push(program.to_owned());
        full_args.extend(args);
        ExecRequest::new("sudo").args(full_args)
    } else {
        ExecRequest::new(program).args(args)
    }
}

fn run_checked<R: CommandRunner + ?Sized>(
    runner: &R,
    req: &ExecRequest,
) -> Result<ExecOutput, ProviderError> {
    let out = runner.run(req)?;
    if out.is_success() {
        Ok(out)
    } else {
        Err(ProviderError::CommandFailed {
            program: req.program.clone(),
            args: req.args.clone(),
            exit_code: out.exit_code,
            stderr: out.stderr.trim().to_owned(),
        })
    }
}

fn read_sysctl_value<R: CommandRunner + ?Sized>(
    runner: &R,
    use_sudo: bool,
    server_ns: &str,
    scope: SysctlScope,
    key: &str,
) -> Result<String, ProviderError> {
    let req = match scope {
        SysctlScope::Netns => privileged_request(
            use_sudo,
            "ip",
            vec![
                "netns".to_owned(),
                "exec".to_owned(),
                server_ns.to_owned(),
                "sysctl".to_owned(),
                "-n".to_owned(),
                key.to_owned(),
            ],
        ),
        SysctlScope::Host => {
            privileged_request(use_sudo, "sysctl", vec!["-n".to_owned(), key.to_owned()])
        }
    };
    let out = run_checked(runner, &req)?;
    // Normalize kernel multi-tab spacing (e.g. tcp_rmem "4096\t131072\t6291456") into single spaces.
    let normalized = out.stdout.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return Err(ProviderError::Telemetry {
            reason: format!("empty value read from `sysctl -n {key}`"),
        });
    }
    Ok(normalized)
}

fn write_sysctl_value<R: CommandRunner + ?Sized>(
    runner: &R,
    use_sudo: bool,
    server_ns: &str,
    scope: SysctlScope,
    key: &str,
    value: &str,
) -> Result<(), ProviderError> {
    let assignment = format!("{key}={value}");
    let req = match scope {
        SysctlScope::Netns => privileged_request(
            use_sudo,
            "ip",
            vec![
                "netns".to_owned(),
                "exec".to_owned(),
                server_ns.to_owned(),
                "sysctl".to_owned(),
                "-w".to_owned(),
                assignment,
            ],
        ),
        SysctlScope::Host => {
            privileged_request(use_sudo, "sysctl", vec!["-w".to_owned(), assignment])
        }
    };
    let _ = run_checked(runner, &req)?;
    Ok(())
}

// ============================================================================
// `LocalNetns` Provider implementation (§8, §10.2)
// ============================================================================

/// Configuration for [`LocalNetns`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalNetnsConfig {
    /// Namespace/veth prefix (default `"tt"`).
    pub prefix: String,
    /// Link MTU in bytes (default `1500`).
    pub mtu: u16,
    /// Prefix privileged `ip`/`tc`/`sysctl`/`modprobe` commands with `sudo -n`.
    pub use_sudo: bool,
    /// Default endpoint qdisc attached to server and client veths (`"fq"`).
    pub default_qdisc: String,
}

impl Default for LocalNetnsConfig {
    fn default() -> Self {
        Self {
            prefix: DEFAULT_NETNS_PREFIX.to_owned(),
            mtu: 1500,
            use_sudo: false,
            default_qdisc: DEFAULT_ENDPOINT_QDISC.to_owned(),
        }
    }
}

/// Three-namespace Linux single-VM trial provider (`client` ↔ `path` router ↔
/// `server`, `docs/design.md` §8).
#[derive(Debug)]
pub struct LocalNetns<R: CommandRunner = SystemCommandRunner> {
    config: LocalNetnsConfig,
    runner: R,
    provisioned_prefixes: Mutex<BTreeMap<String, String>>,
}

impl LocalNetns<SystemCommandRunner> {
    /// Construct a production [`LocalNetns`] backed by [`SystemCommandRunner`].
    pub fn new(config: LocalNetnsConfig) -> Result<Self, ProviderError> {
        Self::with_runner(config, SystemCommandRunner)
    }
}

impl<R: CommandRunner> LocalNetns<R> {
    /// Construct a [`LocalNetns`] with an explicit [`CommandRunner`] (used by
    /// unit tests and dry-run planners).
    pub fn with_runner(config: LocalNetnsConfig, runner: R) -> Result<Self, ProviderError> {
        validate_netns_prefix(&config.prefix)?;
        if !(MIN_LINK_MTU..=MAX_LINK_MTU).contains(&config.mtu) {
            return Err(invalid_input(
                "local_netns.mtu",
                format!(
                    "MTU {} must be within {MIN_LINK_MTU}..={MAX_LINK_MTU}",
                    config.mtu
                ),
            ));
        }
        validate_qdisc_name(&config.default_qdisc)?;
        Ok(Self {
            config,
            runner,
            provisioned_prefixes: Mutex::new(BTreeMap::new()),
        })
    }

    /// Borrow the underlying [`CommandRunner`].
    #[must_use]
    pub const fn runner(&self) -> &R {
        &self.runner
    }

    /// Borrow the active [`LocalNetnsConfig`].
    #[must_use]
    pub const fn config(&self) -> &LocalNetnsConfig {
        &self.config
    }

    /// Return the derived namespace and veth names for this provider's default prefix.
    pub fn names(&self) -> Result<NetnsTopologyNames, ProviderError> {
        NetnsTopologyNames::from_prefix(&self.config.prefix)
    }

    /// Return the prefix recorded for `run_id`, falling back to `self.config.prefix`.
    #[must_use]
    pub fn prefix_for_run(&self, run_id: &str) -> String {
        self.provisioned_prefixes
            .lock()
            .ok()
            .and_then(|map| map.get(run_id).cloned())
            .unwrap_or_else(|| self.config.prefix.clone())
    }

    fn run_priv(&self, program: &str, args: Vec<String>) -> Result<ExecOutput, ProviderError> {
        let req = privileged_request(self.config.use_sudo, program, args);
        run_checked(&self.runner, &req)
    }

    fn run_priv_allow_fail(
        &self,
        program: &str,
        args: Vec<String>,
    ) -> Result<ExecOutput, ProviderError> {
        let req = privileged_request(self.config.use_sudo, program, args);
        self.runner.run(&req)
    }

    fn netns_exec_priv(
        &self,
        ns: &str,
        program: &str,
        args: &[&str],
    ) -> Result<ExecOutput, ProviderError> {
        let mut full = Vec::with_capacity(args.len() + 4);
        full.push("netns".to_owned());
        full.push("exec".to_owned());
        full.push(ns.to_owned());
        full.push(program.to_owned());
        full.extend(args.iter().map(|s| (*s).to_owned()));
        self.run_priv("ip", full)
    }

    /// Build the exact ordered list of setup [`ExecRequest`] commands for a
    /// [`TopologySpec`] (used for `--dry-run` inspection and tests).
    pub fn plan_setup_commands(
        &self,
        topology: &TopologySpec,
        qdisc: &str,
    ) -> Result<Vec<ExecRequest>, ProviderError> {
        topology.validate()?;
        validate_qdisc_name(qdisc)?;
        let n = NetnsTopologyNames::from_prefix(&topology.prefix)?;
        let mtu_s = topology.mtu.to_string();
        let mut cmds = Vec::new();
        let priv_cmd =
            |prog: &str, args: Vec<String>| privileged_request(self.config.use_sudo, prog, args);
        let ns_cmd = |ns: &str, prog: &str, rest: Vec<String>| {
            let mut a = vec!["netns".into(), "exec".into(), ns.into(), prog.into()];
            a.extend(rest);
            privileged_request(self.config.use_sudo, "ip", a)
        };

        // 1. Create namespaces
        for ns in [&n.client_ns, &n.path_ns, &n.server_ns] {
            cmds.push(priv_cmd(
                "ip",
                vec!["netns".into(), "add".into(), ns.clone()],
            ));
        }
        // 2. Create veth pairs with explicit MTU
        cmds.push(priv_cmd(
            "ip",
            vec![
                "link".into(),
                "add".into(),
                n.client_veth.clone(),
                "mtu".into(),
                mtu_s.clone(),
                "type".into(),
                "veth".into(),
                "peer".into(),
                "name".into(),
                n.path_client_veth.clone(),
                "mtu".into(),
                mtu_s.clone(),
            ],
        ));
        cmds.push(priv_cmd(
            "ip",
            vec![
                "link".into(),
                "add".into(),
                n.server_veth.clone(),
                "mtu".into(),
                mtu_s.clone(),
                "type".into(),
                "veth".into(),
                "peer".into(),
                "name".into(),
                n.path_server_veth.clone(),
                "mtu".into(),
                mtu_s,
            ],
        ));
        // 3. Move endpoints into namespaces
        for (dev, ns) in [
            (&n.client_veth, &n.client_ns),
            (&n.path_client_veth, &n.path_ns),
            (&n.path_server_veth, &n.path_ns),
            (&n.server_veth, &n.server_ns),
        ] {
            cmds.push(priv_cmd(
                "ip",
                vec![
                    "link".into(),
                    "set".into(),
                    dev.clone(),
                    "netns".into(),
                    ns.clone(),
                ],
            ));
        }
        // 4. Loopback + IPs + links + forwarding + default routes
        for ns in [&n.client_ns, &n.path_ns, &n.server_ns] {
            cmds.push(ns_cmd(
                ns,
                "ip",
                vec!["link".into(), "set".into(), "lo".into(), "up".into()],
            ));
        }
        cmds.push(ns_cmd(
            &n.client_ns,
            "ip",
            vec![
                "addr".into(),
                "add".into(),
                format!("{DEFAULT_CLIENT_IP}/24"),
                "dev".into(),
                n.client_veth.clone(),
            ],
        ));
        cmds.push(ns_cmd(
            &n.client_ns,
            "ip",
            vec![
                "link".into(),
                "set".into(),
                n.client_veth.clone(),
                "up".into(),
            ],
        ));
        cmds.push(ns_cmd(
            &n.client_ns,
            "ip",
            vec![
                "route".into(),
                "replace".into(),
                "default".into(),
                "via".into(),
                DEFAULT_PATH_CLIENT_IP.into(),
                "dev".into(),
                n.client_veth.clone(),
            ],
        ));

        cmds.push(ns_cmd(
            &n.path_ns,
            "ip",
            vec![
                "addr".into(),
                "add".into(),
                format!("{DEFAULT_PATH_CLIENT_IP}/24"),
                "dev".into(),
                n.path_client_veth.clone(),
            ],
        ));
        cmds.push(ns_cmd(
            &n.path_ns,
            "ip",
            vec![
                "addr".into(),
                "add".into(),
                format!("{DEFAULT_PATH_SERVER_IP}/24"),
                "dev".into(),
                n.path_server_veth.clone(),
            ],
        ));
        cmds.push(ns_cmd(
            &n.path_ns,
            "ip",
            vec![
                "link".into(),
                "set".into(),
                n.path_client_veth.clone(),
                "up".into(),
            ],
        ));
        cmds.push(ns_cmd(
            &n.path_ns,
            "ip",
            vec![
                "link".into(),
                "set".into(),
                n.path_server_veth.clone(),
                "up".into(),
            ],
        ));
        cmds.push(ns_cmd(
            &n.path_ns,
            "sysctl",
            vec!["-w".into(), "net.ipv4.ip_forward=1".into()],
        ));

        cmds.push(ns_cmd(
            &n.server_ns,
            "ip",
            vec![
                "addr".into(),
                "add".into(),
                format!("{DEFAULT_SERVER_IP}/24"),
                "dev".into(),
                n.server_veth.clone(),
            ],
        ));
        cmds.push(ns_cmd(
            &n.server_ns,
            "ip",
            vec![
                "link".into(),
                "set".into(),
                n.server_veth.clone(),
                "up".into(),
            ],
        ));
        cmds.push(ns_cmd(
            &n.server_ns,
            "ip",
            vec![
                "route".into(),
                "replace".into(),
                "default".into(),
                "via".into(),
                DEFAULT_PATH_SERVER_IP.into(),
                "dev".into(),
                n.server_veth.clone(),
            ],
        ));

        // 5. Router netem on BOTH egress interfaces (when impaired)
        for dev in [&n.path_client_veth, &n.path_server_veth] {
            if let Some(tc_args) = build_netem_tc_args(dev, &topology.scenario.netem, topology.mtu)
            {
                cmds.push(ns_cmd(&n.path_ns, "tc", tc_args));
            }
        }
        // 6. Explicit qdisc attachment on BOTH endpoint veths (§8)
        for (ns, dev) in [
            (&n.server_ns, &n.server_veth),
            (&n.client_ns, &n.client_veth),
        ] {
            cmds.push(ns_cmd(
                ns,
                "tc",
                vec![
                    "qdisc".into(),
                    "replace".into(),
                    "dev".into(),
                    dev.clone(),
                    "root".into(),
                    qdisc.into(),
                ],
            ));
        }

        Ok(cmds)
    }

    /// Tear down the 3-namespace topology and any orphaned root-namespace veths
    /// idempotently (ignoring already-absent namespaces/devices).
    pub fn teardown_prefix(&self, prefix: &str) -> Result<(), ProviderError> {
        let n = NetnsTopologyNames::from_prefix(prefix)?;
        for dev in [&n.client_veth, &n.server_veth] {
            let req = privileged_request(
                self.config.use_sudo,
                "ip",
                vec!["link".into(), "del".into(), dev.clone()],
            );
            let out = self.runner.run(&req)?;
            if !out.is_success() {
                let lower = out.stderr.to_ascii_lowercase();
                let benign = lower.contains("cannot find device")
                    || lower.contains("no such device")
                    || lower.contains("no such file")
                    || lower.contains("not found");
                if !benign {
                    return Err(ProviderError::CommandFailed {
                        program: req.program,
                        args: req.args,
                        exit_code: out.exit_code,
                        stderr: out.stderr.trim().to_owned(),
                    });
                }
            }
        }
        for ns in [&n.client_ns, &n.path_ns, &n.server_ns] {
            let req = privileged_request(
                self.config.use_sudo,
                "ip",
                vec!["netns".into(), "del".into(), ns.clone()],
            );
            let out = self.runner.run(&req)?;
            if !out.is_success() {
                let lower = out.stderr.to_ascii_lowercase();
                let benign = lower.contains("no such file")
                    || lower.contains("cannot remove")
                    || lower.contains("not found");
                if !benign {
                    return Err(ProviderError::CommandFailed {
                        program: req.program,
                        args: req.args,
                        exit_code: out.exit_code,
                        stderr: out.stderr.trim().to_owned(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Configure or clear `tc netem` symmetrically on BOTH egress interfaces of
    /// `netns: path` for `scenario` (§8).
    pub fn apply_scenario(
        &self,
        prefix: &str,
        scenario: &ScenarioConfig,
        mtu: u16,
    ) -> Result<(), ProviderError> {
        let n = NetnsTopologyNames::from_prefix(prefix)?;
        if !(MIN_LINK_MTU..=MAX_LINK_MTU).contains(&mtu) {
            return Err(invalid_input(
                "mtu",
                format!("MTU {mtu} must be within {MIN_LINK_MTU}..={MAX_LINK_MTU}"),
            ));
        }
        scenario
            .validate(0)
            .map_err(|e| invalid_input("scenario", e.to_string()))?;

        if !scenario.netem.is_unimpaired() {
            // Best-effort modprobe sch_netem; if missing, tc will surface an error with hint below.
            let _ = self.run_priv_allow_fail("modprobe", vec!["sch_netem".into()]);
        }

        for dev in [&n.path_client_veth, &n.path_server_veth] {
            if let Some(tc_args) = build_netem_tc_args(dev, &scenario.netem, mtu) {
                let mut full = vec![
                    "netns".into(),
                    "exec".into(),
                    n.path_ns.clone(),
                    "tc".into(),
                ];
                full.extend(tc_args);
                self.run_priv("ip", full).map_err(add_sch_netem_hint)?;
            } else {
                // Unimpaired LAN: remove any prior netem qdisc (tolerate already-default noqueue).
                let req = privileged_request(
                    self.config.use_sudo,
                    "ip",
                    vec![
                        "netns".into(),
                        "exec".into(),
                        n.path_ns.clone(),
                        "tc".into(),
                        "qdisc".into(),
                        "del".into(),
                        "dev".into(),
                        dev.clone(),
                        "root".into(),
                    ],
                );
                let out = self.runner.run(&req)?;
                if !out.is_success() {
                    let lower = out.stderr.to_ascii_lowercase();
                    let benign = lower.contains("no such file")
                        || lower.contains("cannot delete qdisc")
                        || lower.contains("invalid argument");
                    if !benign {
                        return Err(ProviderError::CommandFailed {
                            program: req.program,
                            args: req.args,
                            exit_code: out.exit_code,
                            stderr: out.stderr.trim().to_owned(),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Explicitly attach `qdisc` via `tc qdisc replace dev <veth> root <qdisc>`
    /// on BOTH the server and client endpoint veths (§8).
    pub fn apply_endpoint_qdisc(&self, prefix: &str, qdisc: &str) -> Result<(), ProviderError> {
        let n = NetnsTopologyNames::from_prefix(prefix)?;
        validate_qdisc_name(qdisc)?;
        for (ns, dev) in [
            (&n.server_ns, &n.server_veth),
            (&n.client_ns, &n.client_veth),
        ] {
            self.netns_exec_priv(ns, "tc", &["qdisc", "replace", "dev", dev, "root", qdisc])?;
        }
        Ok(())
    }

    /// Capture raw `tc -s qdisc show dev <veth>` stdout for `(server, client)` endpoints.
    pub fn read_endpoint_qdisc_stats(
        &self,
        prefix: &str,
    ) -> Result<(String, String), ProviderError> {
        let n = NetnsTopologyNames::from_prefix(prefix)?;
        let srv = self.netns_exec_priv(
            &n.server_ns,
            "tc",
            &["-s", "qdisc", "show", "dev", &n.server_veth],
        )?;
        let cli = self.netns_exec_priv(
            &n.client_ns,
            "tc",
            &["-s", "qdisc", "show", "dev", &n.client_veth],
        )?;
        Ok((srv.stdout, cli.stdout))
    }

    /// Capture `ip netns exec <ns> nstat -az` parsed into canonical counter map (§8).
    pub fn snapshot_nstat(&self, ns: &str) -> Result<BTreeMap<String, u64>, ProviderError> {
        validate_netns_name(ns)?;
        let out = self.netns_exec_priv(ns, "nstat", &["-az"])?;
        parse_nstat_output(&out.stdout).map_err(|e| ProviderError::Telemetry {
            reason: format!("failed to parse `nstat -az` in netns `{ns}`: {e}"),
        })
    }

    /// Capture an in-namespace `/proc/net/{snmp,netstat,snmp6}` + `/proc/self/ns/net`
    /// [`TransportCountersSnapshot`] by executing inside `ns`.
    pub fn snapshot_netns_proc(
        &self,
        ns: &str,
    ) -> Result<TransportCountersSnapshot, ProviderError> {
        validate_netns_name(ns)?;
        let inode = self
            .netns_exec_priv(ns, "readlink", &["/proc/self/ns/net"])
            .ok()
            .map(|o| o.stdout.trim().to_owned())
            .filter(|s| !s.is_empty());

        let mut counters = BTreeMap::new();
        let mut parse_errors = Vec::new();

        let snmp_available = match self.netns_exec_priv(ns, "cat", &["/proc/net/snmp"]) {
            Ok(out) => match parse_proc_net_paired(&out.stdout, "/proc/net/snmp") {
                Ok(map) => {
                    counters.extend(map);
                    true
                }
                Err(e) => {
                    parse_errors.push(e.to_string());
                    false
                }
            },
            Err(e) => {
                parse_errors.push(format!("/proc/net/snmp: {e}"));
                false
            }
        };

        let netstat_available = match self.netns_exec_priv(ns, "cat", &["/proc/net/netstat"]) {
            Ok(out) => match parse_proc_net_paired(&out.stdout, "/proc/net/netstat") {
                Ok(map) => {
                    counters.extend(map);
                    true
                }
                Err(e) => {
                    parse_errors.push(e.to_string());
                    false
                }
            },
            Err(e) => {
                parse_errors.push(format!("/proc/net/netstat: {e}"));
                false
            }
        };

        let snmp6_available = match self.run_priv_allow_fail(
            "ip",
            vec![
                "netns".into(),
                "exec".into(),
                ns.into(),
                "cat".into(),
                "/proc/net/snmp6".into(),
            ],
        ) {
            Ok(out) if out.is_success() => match parse_proc_net_snmp6(&out.stdout) {
                Ok(map) => {
                    counters.extend(map);
                    true
                }
                Err(e) => {
                    parse_errors.push(e.to_string());
                    false
                }
            },
            _ => false,
        };

        let mut snap = TransportCountersSnapshot::from_counters(
            inode,
            counters,
            snmp_available,
            netstat_available,
            snmp6_available,
        );
        snap.parse_errors = parse_errors;
        Ok(snap)
    }

    /// Build the wrapped [`ExecRequest`] that runs `cmd` inside `node.namespace`,
    /// pinned to `cmd.cpus` (or `node.allowed_cpus`) via `taskset -c`, and
    /// forwards `cmd.env` safely across `sudo -n` (`Defaults env_reset`) via
    /// `env -- KEY=VAL ... <program> <args...>`.
    pub fn wrap_node_exec(
        &self,
        node: &NodeHandle,
        cmd: &ExecRequest,
    ) -> Result<ExecRequest, ProviderError> {
        cmd.validate()?;
        if let Some(ref ns) = node.namespace {
            validate_netns_name(ns)?;
        }
        let effective_cpus =
            cmd.cpus.as_deref().filter(|c| !c.is_empty()).or_else(|| {
                (!node.allowed_cpus.is_empty()).then_some(node.allowed_cpus.as_slice())
            });

        let mut program = cmd.program.clone();
        let mut inner_args: Vec<String> = cmd.args.clone();

        // When executing under `sudo -n`, `Defaults env_reset` strips child
        // environment variables (including `TOKIO_TUNE_PROFILE`). Inject them
        // explicitly inside the target namespace via `env -- KEY=VAL ...`.
        let forward_env_via_argv =
            self.config.use_sudo && node.namespace.is_some() && !cmd.env.is_empty();
        if forward_env_via_argv {
            if program.contains('=') {
                return Err(invalid_input(
                    "exec.program",
                    format!(
                        "program `{program}` must not contain `=` when forwarding env via `env --`"
                    ),
                ));
            }
            let mut env_args = Vec::with_capacity(cmd.env.len() + inner_args.len() + 2);
            env_args.push("--".to_owned());
            for (k, v) in &cmd.env {
                env_args.push(format!("{k}={v}"));
            }
            env_args.push(program);
            env_args.extend(inner_args);
            program = "env".to_owned();
            inner_args = env_args;
        }

        if let Some(cpus) = effective_cpus {
            let cpu_list = format_cpu_list(cpus)?;
            let mut taskset_args = Vec::with_capacity(inner_args.len() + 3);
            taskset_args.push("-c".to_owned());
            taskset_args.push(cpu_list);
            taskset_args.push(program);
            taskset_args.extend(inner_args);
            program = "taskset".to_owned();
            inner_args = taskset_args;
        }

        let mut wrapped = if let Some(ref ns) = node.namespace {
            let mut ip_args = Vec::with_capacity(inner_args.len() + 4);
            ip_args.push("netns".to_owned());
            ip_args.push("exec".to_owned());
            ip_args.push(ns.clone());
            ip_args.push(program);
            ip_args.extend(inner_args);
            privileged_request(self.config.use_sudo, "ip", ip_args)
        } else {
            ExecRequest::new(program).args(inner_args)
        };
        if !forward_env_via_argv {
            wrapped.env = cmd.env.clone();
        }
        wrapped.cwd = cmd.cwd.clone();
        wrapped.timeout = cmd.timeout;
        Ok(wrapped)
    }
}

fn add_sch_netem_hint(err: ProviderError) -> ProviderError {
    match err {
        ProviderError::CommandFailed {
            program,
            args,
            exit_code,
            stderr,
        } => {
            let lower = stderr.to_ascii_lowercase();
            let is_netem = args.iter().any(|a| a == "netem");
            let stderr = if is_netem
                && (lower.contains("specified qdisc kind is unknown")
                    || lower.contains("no such file"))
            {
                format!(
                    "{stderr} (hint: install `linux-modules-extra-$(uname -r)` for `sch_netem`, §9.1)"
                )
            } else {
                stderr
            };
            ProviderError::CommandFailed {
                program,
                args,
                exit_code,
                stderr,
            }
        }
        other => other,
    }
}

impl<R: CommandRunner> Provider for LocalNetns<R> {
    fn name(&self) -> &'static str {
        "local_netns"
    }

    fn provision(&self, topology: &TopologySpec) -> Result<ProvisionedNodes, ProviderError> {
        topology.validate()?;
        let n = NetnsTopologyNames::from_prefix(&topology.prefix)?;
        // Clean any stale namespaces or root veths from a previous crashed run first.
        let _ = self.teardown_prefix(&topology.prefix);

        let setup_cmds = self.plan_setup_commands(topology, &self.config.default_qdisc)?;
        if !topology.scenario.netem.is_unimpaired() {
            let _ = self.run_priv_allow_fail("modprobe", vec!["sch_netem".into()]);
        }
        for cmd in &setup_cmds {
            if let Err(err) = run_checked(&self.runner, cmd).map_err(add_sch_netem_hint) {
                let _ = self.teardown_prefix(&topology.prefix);
                return Err(err);
            }
        }
        if let Ok(mut map) = self.provisioned_prefixes.lock() {
            map.insert(topology.run_id.clone(), topology.prefix.clone());
        }

        Ok(ProvisionedNodes {
            run_id: topology.run_id.clone(),
            server: NodeHandle {
                id: format!("{}-server", topology.prefix),
                role: NodeRole::Server,
                address: DEFAULT_SERVER_IP.to_owned(),
                namespace: Some(n.server_ns),
                interface: Some(n.server_veth),
                allowed_cpus: topology.server_cpus.clone(),
                metadata: BTreeMap::from([("prefix".to_owned(), topology.prefix.clone())]),
            },
            clients: vec![NodeHandle {
                id: format!("{}-client", topology.prefix),
                role: NodeRole::Client,
                address: DEFAULT_CLIENT_IP.to_owned(),
                namespace: Some(n.client_ns),
                interface: Some(n.client_veth),
                allowed_cpus: topology.client_cpus.clone(),
                metadata: BTreeMap::from([("prefix".to_owned(), topology.prefix.clone())]),
            }],
            router: Some(NodeHandle {
                id: format!("{}-path", topology.prefix),
                role: NodeRole::Router,
                address: DEFAULT_PATH_SERVER_IP.to_owned(),
                namespace: Some(n.path_ns),
                interface: Some(n.path_server_veth),
                allowed_cpus: Vec::new(),
                metadata: BTreeMap::from([("prefix".to_owned(), topology.prefix.clone())]),
            }),
        })
    }

    fn fingerprint(&self, _node: &NodeHandle) -> Result<HostFingerprint, ProviderError> {
        Ok(HostFingerprint::detect())
    }

    fn exec(&self, node: &NodeHandle, cmd: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        let wrapped = self.wrap_node_exec(node, cmd)?;
        self.runner.run(&wrapped)
    }

    fn push(&self, _node: &NodeHandle, files: &[FileTransfer]) -> Result<(), ProviderError> {
        for ft in files {
            if let Some(parent) = ft.remote_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|source| ProviderError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            fs::copy(&ft.local_path, &ft.remote_path).map_err(|source| ProviderError::Io {
                path: ft.remote_path.clone(),
                source,
            })?;
            #[cfg(unix)]
            if ft.executable {
                use std::os::unix::fs::PermissionsExt;
                let perms = fs::Permissions::from_mode(0o755);
                fs::set_permissions(&ft.remote_path, perms).map_err(|source| {
                    ProviderError::Io {
                        path: ft.remote_path.clone(),
                        source,
                    }
                })?;
            }
        }
        Ok(())
    }

    fn teardown(&self, run_id: &str) -> Result<(), ProviderError> {
        let prefix = self
            .provisioned_prefixes
            .lock()
            .ok()
            .and_then(|mut map| map.remove(run_id))
            .unwrap_or_else(|| self.config.prefix.clone());
        self.teardown_prefix(&prefix)
    }

    fn estimate_cost(
        &self,
        _topology: &TopologySpec,
        _duration: Duration,
    ) -> Result<CostEstimate, ProviderError> {
        Ok(CostEstimate::free(
            "LocalNetns runs on the local VM / free-tier GitHub runner ($0.00)",
        ))
    }
}

// ============================================================================
// Trial Runner: orchestrating §8 target, probe, loadgen, qdisc, nstat, guards
// ============================================================================

/// Subset of `tokio-tune-loadgen`'s JSON `LoadReport` parsed by the harness
/// without pulling heavy transport crates into `cargo-tokio-tune`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadgenSummaryReport {
    /// Target offered arrival rate (req/s).
    pub target_rate_rps: f64,
    /// Aggregate workload metrics.
    pub aggregate: LoadgenAggregateMetrics,
    /// Loadgen self-health telemetry.
    pub telemetry: LoadgenTelemetrySummary,
}

/// Aggregate workload metrics inside [`LoadgenSummaryReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadgenAggregateMetrics {
    /// Scheduled request count.
    pub scheduled: u64,
    /// Successful request count.
    pub ok: u64,
    /// Goodput (req/s).
    pub goodput_rps: f64,
    /// Error fraction in `[0.0, 1.0]`.
    pub error_rate: f64,
    /// End-to-end latency summary.
    pub latency: LoadgenLatencySummary,
}

/// Latency quantile summary inside [`LoadgenAggregateMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LoadgenLatencySummary {
    /// p50 latency (ns).
    pub p50_ns: u64,
    /// p90 latency (ns).
    pub p90_ns: u64,
    /// p95 latency (ns).
    pub p95_ns: u64,
    /// p99 latency (ns).
    pub p99_ns: u64,
    /// p99.9 latency (ns).
    pub p999_ns: u64,
    /// Maximum latency (ns).
    pub max_ns: u64,
}

impl From<LoadgenLatencySummary> for LatencyPercentiles {
    fn from(s: LoadgenLatencySummary) -> Self {
        Self {
            p50_ns: s.p50_ns,
            p90_ns: s.p90_ns,
            p95_ns: s.p95_ns,
            p99_ns: s.p99_ns,
            p999_ns: s.p999_ns,
            max_ns: s.max_ns,
        }
    }
}

/// Loadgen self-saturation telemetry inside [`LoadgenSummaryReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadgenTelemetrySummary {
    /// Whether loadgen CPU telemetry was readable.
    pub cpu_available: bool,
    /// Ratio `cpu_utilization_cores / available_cpus`.
    pub cpu_saturation_ratio: Option<f64>,
    /// `true` if loadgen flagged self-CPU or scheduler-lag saturation.
    pub saturated: bool,
    /// Human-readable saturation reasons.
    #[serde(default)]
    pub saturation_reasons: Vec<String>,
}

/// Parameters for executing a single candidate trial inside `LocalNetns` (§8).
#[derive(Debug, Clone)]
pub struct TrialExecutionSpec {
    /// Unique tuning run identifier.
    pub run_id: String,
    /// Shard identifier (e.g. `"local-0-x86_64"`).
    pub shard_id: String,
    /// Candidate identifier (`"baseline"` when `is_baseline == true`).
    pub candidate_id: String,
    /// Whether this trial runs baseline defaults.
    pub is_baseline: bool,
    /// Optional path to `candidate.toml` exported as `TOKIO_TUNE_PROFILE`.
    pub profile_path: Option<PathBuf>,
    /// Scenario to run (must exist in [`HarnessConfig::scenarios`]).
    pub scenario_name: String,
    /// Load regime under test.
    pub regime: Regime,
    /// Offered open-loop rate (req/s).
    pub offered_rps: f64,
    /// Measurement duration.
    pub duration: Duration,
    /// Warmup duration excluded from latency/goodput.
    pub warmup: Duration,
    /// Optional paired replicate index.
    pub pair_index: Option<usize>,
    /// Optional A/B order.
    pub ab_order: Option<AbOrder>,
    /// Candidate endpoint qdisc (default `"fq"`).
    pub qdisc: String,
    /// Candidate sysctls to snapshot/apply/restore during this trial.
    pub sysctls: BTreeMap<String, String>,
    /// Flat candidate knob values recorded into `TrialRecord::knobs`.
    pub knobs: BTreeMap<String, KnobValue>,
    /// Path to `tokio-tune-loadgen` binary (default `"tokio-tune-loadgen"`).
    pub loadgen_bin: PathBuf,
    /// Optional CA PEM path passed to `quinn` workloads via `--ca-cert`.
    pub quinn_ca_cert: Option<PathBuf>,
    /// Optional application-layer byte cap split across workloads (`--max-bytes`).
    pub max_bytes: Option<u64>,
    /// Optional explicit path to `cargo-tokio-tune` binary for in-netns readiness probes.
    pub probe_ready_helper: Option<PathBuf>,
    /// Contamination thresholds.
    pub contamination: ContaminationThresholds,
    /// Maximum re-queues when a trial is discarded due to contamination/qdisc/nstat.
    pub max_retries: usize,
}

/// Complete diagnostic outcome of executing one trial (including any discarded
/// attempts before a clean run or retry exhaustion).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrialExecutionOutcome {
    /// Final (or last discarded) [`TrialRecord`].
    pub record: TrialRecord,
    /// All trial attempts in chronological order (discarded retries + final).
    pub attempts: Vec<TrialRecord>,
    /// Server endpoint qdisc verification from the last attempt.
    pub server_qdisc: Option<QdiscVerificationReport>,
    /// Client endpoint qdisc verification from the last attempt.
    pub client_qdisc: Option<QdiscVerificationReport>,
    /// Server `nstat` cross-check report from the last attempt.
    pub server_cross_check: Option<NstatCrossCheckReport>,
    /// Client `nstat` cross-check report from the last attempt.
    pub client_cross_check: Option<NstatCrossCheckReport>,
    /// Contamination report from the last attempt.
    pub contamination: Option<ContaminationReport>,
}

/// Split an integer `total` budget across normalized `shares` using floor
/// allocation so `sum(allocations) <= total` always holds (never over-allocating
/// due to floating-point rounding).
#[must_use]
pub fn allocate_byte_budget(total: u64, shares: &[f64]) -> Vec<u64> {
    if shares.is_empty() {
        return Vec::new();
    }
    let mut allocs: Vec<u64> = shares
        .iter()
        .map(|&s| ((total as f64) * s.clamp(0.0, 1.0)).floor() as u64)
        .collect();
    let sum: u64 = allocs.iter().sum();
    if sum > total {
        // Guard against floating-point edge cases where sum slightly exceeds total.
        let mut excess = sum - total;
        for slot in allocs.iter_mut().rev() {
            let take = (*slot).min(excess);
            *slot -= take;
            excess -= take;
            if excess == 0 {
                break;
            }
        }
    }
    allocs
}

/// Build the explicit `tokio-tune-loadgen` argument vector for one workload
/// entry inside `netns: client`.
pub fn build_loadgen_args(
    workload: &WorkloadSpec,
    rate_rps: f64,
    duration: Duration,
    warmup: Duration,
    server_ip: &str,
    quinn_ca_cert: Option<&Path>,
    max_bytes: Option<u64>,
) -> Result<Vec<String>, ProviderError> {
    let (driver_arg, default_target) = match workload.driver {
        WorkloadDriver::Quinn => ("quinn", format!("{server_ip}:4433")),
        WorkloadDriver::Grpc => ("grpc", format!("http://{server_ip}:50051")),
        WorkloadDriver::Http1 => ("http1", format!("{server_ip}:8080")),
        other => {
            return Err(ProviderError::Unsupported {
                reason: format!(
                    "external workload driver `{other:?}` is not yet supported by `LocalNetns` built-in runner (use `quinn`, `grpc`, or `http1`)"
                ),
            });
        }
    };
    let target = workload.target.as_deref().unwrap_or(&default_target);
    let mut args = vec![
        "--driver".to_owned(),
        driver_arg.to_owned(),
        "--target".to_owned(),
        target.to_owned(),
        "--rate".to_owned(),
        format!("{rate_rps:.6}"),
        "--duration".to_owned(),
        format!("{}ms", duration.as_millis().max(1)),
        "--warmup".to_owned(),
        format!("{}ms", warmup.as_millis()),
    ];
    if let Some(payload) = workload.payload {
        args.push("--payload".to_owned());
        args.push(payload.to_string());
    }
    if let Some(conns) = workload.connections {
        args.push("--connections".to_owned());
        args.push(conns.to_string());
    }
    if let Some(spc) = workload.streams_per_conn {
        args.push("--streams-per-conn".to_owned());
        args.push(spc.to_string());
    }
    if let Some(ref method) = workload.method {
        match workload.driver {
            WorkloadDriver::Grpc => {
                args.push("--method".to_owned());
                args.push(method.clone());
            }
            WorkloadDriver::Http1 => {
                args.push("--http-method".to_owned());
                args.push(method.to_ascii_lowercase());
            }
            _ => {}
        }
    }
    if let Some(ref path) = workload.path
        && workload.driver == WorkloadDriver::Http1
    {
        args.push("--path".to_owned());
        args.push(path.clone());
    }
    if let Some(max_resp) = workload.max_response_bytes {
        args.push("--max-response-bytes".to_owned());
        args.push(max_resp.as_bytes().to_string());
    }
    if workload.driver == WorkloadDriver::Quinn
        && let Some(ca) = quinn_ca_cert
    {
        args.push("--ca-cert".to_owned());
        args.push(ca.display().to_string());
    }
    if let Some(cap) = max_bytes {
        args.push("--max-bytes".to_owned());
        args.push(cap.to_string());
    }
    Ok(args)
}

/// Combined trial-level loadgen metrics produced by [`aggregate_loadgen_reports`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AggregatedLoadgenMetrics {
    /// Total goodput across all workloads (req/s).
    pub goodput_rps: f64,
    /// Aggregate error fraction in `[0.0, 1.0]`.
    pub error_rate: f64,
    /// Total successful completed requests.
    pub completed_requests: u64,
    /// Monotonic latency percentiles (upper-bound across workloads).
    pub latency: LatencyPercentiles,
    /// Summed loadgen CPU saturation ratio across concurrent workload processes (`None` if any missing).
    pub cpu_saturation_ratio: Option<f64>,
    /// `true` if any workload generator flagged self-saturation or scheduler lag.
    pub saturated: bool,
    /// Combined saturation diagnostic reasons.
    pub saturation_reasons: Vec<String>,
}

/// Combine one or more per-workload [`LoadgenSummaryReport`]s into a unified
/// trial summary (exact pass-through for a single workload; rate/count-weighted
/// aggregation and summed CPU saturation ratio across concurrent workloads).
pub fn aggregate_loadgen_reports(
    reports: &[LoadgenSummaryReport],
) -> Result<AggregatedLoadgenMetrics, ProviderError> {
    if reports.is_empty() {
        return Err(ProviderError::Telemetry {
            reason: "no loadgen reports produced".to_owned(),
        });
    }
    if reports.len() == 1 {
        let r = &reports[0];
        return Ok(AggregatedLoadgenMetrics {
            goodput_rps: r.aggregate.goodput_rps,
            error_rate: r.aggregate.error_rate,
            completed_requests: r.aggregate.ok,
            latency: r.aggregate.latency.into(),
            cpu_saturation_ratio: r.telemetry.cpu_saturation_ratio,
            saturated: r.telemetry.saturated,
            saturation_reasons: r.telemetry.saturation_reasons.clone(),
        });
    }

    let mut total_goodput = 0.0f64;
    let mut total_scheduled = 0u64;
    let mut total_ok = 0u64;
    let mut max_p50 = 0u64;
    let mut max_p90 = 0u64;
    let mut max_p95 = 0u64;
    let mut max_p99 = 0u64;
    let mut max_p999 = 0u64;
    let mut max_max = 0u64;
    let mut cpu_sum = 0.0f64;
    let mut all_cpu_known = true;
    let mut any_saturated = false;
    let mut reasons = Vec::new();

    for r in reports {
        total_goodput += r.aggregate.goodput_rps;
        total_scheduled = total_scheduled.saturating_add(r.aggregate.scheduled);
        total_ok = total_ok.saturating_add(r.aggregate.ok);
        max_p50 = max_p50.max(r.aggregate.latency.p50_ns);
        max_p90 = max_p90.max(r.aggregate.latency.p90_ns);
        max_p95 = max_p95.max(r.aggregate.latency.p95_ns);
        max_p99 = max_p99.max(r.aggregate.latency.p99_ns);
        max_p999 = max_p999.max(r.aggregate.latency.p999_ns);
        max_max = max_max.max(r.aggregate.latency.max_ns);
        match r.telemetry.cpu_saturation_ratio {
            Some(c) if c.is_finite() => cpu_sum += c,
            _ => all_cpu_known = false,
        }
        if r.telemetry.saturated {
            any_saturated = true;
            reasons.extend(r.telemetry.saturation_reasons.iter().cloned());
        }
    }

    let error_rate = if total_scheduled == 0 {
        1.0
    } else {
        (total_scheduled.saturating_sub(total_ok) as f64) / (total_scheduled as f64)
    };
    // Enforce monotonicity across combined upper-bound percentiles.
    let p90 = max_p90.max(max_p50);
    let p95 = max_p95.max(p90);
    let p99 = max_p99.max(p95);
    let p999 = max_p999.max(p99);
    let max_ns = max_max.max(p999);

    Ok(AggregatedLoadgenMetrics {
        goodput_rps: total_goodput,
        error_rate: error_rate.clamp(0.0, 1.0),
        completed_requests: total_ok,
        latency: LatencyPercentiles {
            p50_ns: max_p50,
            p90_ns: p90,
            p95_ns: p95,
            p99_ns: p99,
            p999_ns: p999,
            max_ns,
        },
        cpu_saturation_ratio: all_cpu_known.then_some(cpu_sum),
        saturated: any_saturated,
        saturation_reasons: reasons,
    })
}

fn resolve_probe_addrs(field: &str, addr: &str) -> Result<Vec<SocketAddr>, ProviderError> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Ok(vec![sock]);
    }
    let addrs: Vec<SocketAddr> = addr
        .to_socket_addrs()
        .map_err(|e| invalid_input(field, format!("failed to resolve `{addr}`: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(invalid_input(
            field,
            format!("address `{addr}` resolved to no socket addresses"),
        ));
    }
    Ok(addrs)
}

fn connect_first_addr(
    addrs: &[SocketAddr],
    timeout: Duration,
    label: &str,
) -> Result<std::net::TcpStream, ProviderError> {
    let mut last_err = None;
    for sock in addrs {
        match std::net::TcpStream::connect_timeout(sock, timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some((*sock, err)),
        }
    }
    match last_err {
        Some((sock, err)) => Err(ProviderError::Telemetry {
            reason: format!("{label} connect to {sock} failed: {err}"),
        }),
        None => Err(ProviderError::Telemetry {
            reason: format!("{label} had no target socket addresses"),
        }),
    }
}

/// Probe a [`ReadyProbe`] once from inside the current namespace (used directly
/// for Unix sockets or invoked inside `server_ns` via the internal helper).
pub fn probe_ready_once(probe: &ReadyProbe, timeout: Duration) -> Result<(), ProviderError> {
    match probe {
        ReadyProbe::Tcp(addr) => {
            let addrs = resolve_probe_addrs("target.ready.tcp", addr)?;
            let _stream = connect_first_addr(&addrs, timeout, "TCP ready probe")?;
            Ok(())
        }
        ReadyProbe::Http(url) => {
            let rest = url
                .strip_prefix("http://")
                .ok_or_else(|| ProviderError::Unsupported {
                    reason: format!(
                        "built-in HTTP readiness probe supports plaintext `http://` URLs, got `{url}`"
                    ),
                })?;
            let (authority, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, "/"),
            };
            let has_port = if authority.starts_with('[') {
                authority.contains("]:")
            } else {
                authority.contains(':')
            };
            let sock_str = if has_port {
                authority.to_owned()
            } else {
                format!("{authority}:80")
            };
            let addrs = resolve_probe_addrs("target.ready.http", &sock_str)?;

            let mut stream = connect_first_addr(&addrs, timeout, "HTTP ready probe")?;
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
            stream
                .write_all(req.as_bytes())
                .map_err(|e| ProviderError::Telemetry {
                    reason: format!("HTTP ready probe write failed: {e}"),
                })?;
            let mut buf = [0u8; 512];
            let mut total = 0usize;
            while total < buf.len() {
                match stream.read(&mut buf[total..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        total += n;
                        if buf[..total].contains(&b'\n') {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(ProviderError::Telemetry {
                            reason: format!("HTTP ready probe read failed: {e}"),
                        });
                    }
                }
            }
            let head = String::from_utf8_lossy(&buf[..total]);
            let status_code = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok());
            match status_code {
                Some(code) if (200..300).contains(&code) => Ok(()),
                other => Err(ProviderError::Telemetry {
                    reason: format!("HTTP ready probe to `{url}` returned status {other:?}"),
                }),
            }
        }
        ReadyProbe::Unix(path) => {
            #[cfg(unix)]
            {
                std::os::unix::net::UnixStream::connect(path).map_err(|e| {
                    ProviderError::Telemetry {
                        reason: format!("Unix ready probe to {} failed: {e}", path.display()),
                    }
                })?;
                Ok(())
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                Err(ProviderError::Unsupported {
                    reason: "Unix domain sockets are unsupported on this platform".to_owned(),
                })
            }
        }
    }
}

/// Maximum target-server stderr bytes retained for failure diagnostics (64 KiB).
const MAX_TARGET_STDERR_BYTES: usize = 64 * 1024;

/// RAII child-process guard ensuring the spawned target service is always
/// killed and reaped when a trial finishes, fails, or unwinds, while draining
/// its stderr pipe in a background thread so noisy logging can never deadlock.
struct ChildGuard {
    child: Child,
    use_sudo: bool,
    stderr_thread: Option<thread::JoinHandle<Vec<u8>>>,
    captured_stderr: String,
}

impl ChildGuard {
    fn spawn(req: &ExecRequest, use_sudo: bool) -> Result<Self, ProviderError> {
        req.validate()?;
        let mut cmd = Command::new(&req.program);
        cmd.args(&req.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if let Some(ref cwd) = req.cwd {
            cmd.current_dir(cwd);
        }
        for (k, v) in &req.env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().map_err(|source| ProviderError::CommandIo {
            program: req.program.clone(),
            source,
        })?;
        let stderr_thread = child.stderr.take().map(|mut pipe| {
            thread::spawn(move || {
                let mut out = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            let rem = MAX_TARGET_STDERR_BYTES.saturating_sub(out.len());
                            if rem > 0 {
                                out.extend_from_slice(&chunk[..n.min(rem)]);
                            }
                        }
                        Err(_) => break,
                    }
                }
                out
            })
        });
        Ok(Self {
            child,
            use_sudo,
            stderr_thread,
            captured_stderr: String::new(),
        })
    }

    fn has_exited(&mut self) -> Option<i32> {
        match self.child.try_wait() {
            Ok(Some(st)) => {
                self.finish_stderr();
                Some(st.code().unwrap_or(-1))
            }
            _ => None,
        }
    }

    fn captured_stderr(&self) -> &str {
        self.captured_stderr.trim()
    }

    fn finish_stderr(&mut self) {
        if let Some(handle) = self.stderr_thread.take()
            && let Ok(bytes) = handle.join()
        {
            self.captured_stderr = String::from_utf8_lossy(&bytes).into_owned();
        }
    }

    fn stop(&mut self) {
        let pid = self.child.id();
        if self.child.kill().is_err() && self.use_sudo {
            let _ = Command::new("sudo")
                .args(["-n", "kill", "-KILL", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = self.child.wait();
        self.finish_stderr();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Fetch a point-in-time [`ProbeSnapshot`] from an in-process `tokio-tune-probe`
/// Unix domain socket (used by `LocalNetns` and Phase 3 CI runners to query the
/// server inside `netns: server` without routing across the measured veth path).
#[cfg(unix)]
pub fn fetch_probe_snapshot_unix(path: &Path) -> Result<ProbeSnapshot, ProviderError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| ProviderError::Telemetry {
            reason: format!("failed to build probe client runtime: {e}"),
        })?;
    rt.block_on(ProbeClient::fetch_unix(path))
        .map_err(|e| ProviderError::Telemetry {
            reason: format!(
                "failed to fetch probe snapshot from {}: {e}",
                path.display()
            ),
        })
}

/// Raw before/after telemetry captured during a single trial attempt, scored
/// deterministically by [`evaluate_trial_observation`].
#[derive(Debug, Clone)]
pub struct TrialAttemptObservation {
    /// Expected endpoint qdisc name (e.g. `"fq"`).
    pub expected_qdisc: String,
    /// Pre-trial `tc -s qdisc show` stdout on server veth.
    pub qdisc_server_before: String,
    /// Post-trial `tc -s qdisc show` stdout on server veth.
    pub qdisc_server_after: String,
    /// Pre-trial `tc -s qdisc show` stdout on client veth.
    pub qdisc_client_before: String,
    /// Post-trial `tc -s qdisc show` stdout on client veth.
    pub qdisc_client_after: String,
    /// Pre-trial host `/proc/stat` CPU snapshot.
    pub proc_stat_before: Option<ProcStatCpuSnapshot>,
    /// Post-trial host `/proc/stat` CPU snapshot.
    pub proc_stat_after: Option<ProcStatCpuSnapshot>,
    /// Pre-trial in-process `tokio-tune-probe` snapshot (server), if configured.
    pub probe_before: Option<ProbeSnapshot>,
    /// Post-trial in-process `tokio-tune-probe` snapshot (server), if configured.
    pub probe_after: Option<ProbeSnapshot>,
    /// Pre-trial server `/proc/net` snapshot (fallback if no probe socket).
    pub server_proc_before: Option<TransportCountersSnapshot>,
    /// Post-trial server `/proc/net` snapshot (fallback if no probe socket).
    pub server_proc_after: Option<TransportCountersSnapshot>,
    /// Pre-trial client `/proc/net` snapshot.
    pub client_proc_before: Option<TransportCountersSnapshot>,
    /// Post-trial client `/proc/net` snapshot.
    pub client_proc_after: Option<TransportCountersSnapshot>,
    /// Pre-trial server `nstat -az` counter map.
    pub nstat_server_before: Option<BTreeMap<String, u64>>,
    /// Post-trial server `nstat -az` counter map.
    pub nstat_server_after: Option<BTreeMap<String, u64>>,
    /// Pre-trial client `nstat -az` counter map.
    pub nstat_client_before: Option<BTreeMap<String, u64>>,
    /// Post-trial client `nstat -az` counter map.
    pub nstat_client_after: Option<BTreeMap<String, u64>>,
    /// Per-workload loadgen JSON reports collected during the trial.
    pub loadgen_reports: Vec<LoadgenSummaryReport>,
}

/// Evaluated single attempt produced by [`evaluate_trial_observation`].
#[derive(Debug, Clone)]
pub struct EvaluatedAttempt {
    /// Assembled [`TrialRecord`] (`Valid` or `Discarded`).
    pub record: TrialRecord,
    /// Server endpoint qdisc verification.
    pub server_qdisc: QdiscVerificationReport,
    /// Client endpoint qdisc verification.
    pub client_qdisc: QdiscVerificationReport,
    /// Server `nstat` cross-check report, if both probe/proc and `nstat` existed.
    pub server_cross_check: Option<NstatCrossCheckReport>,
    /// Client `nstat` cross-check report, if both proc and `nstat` existed.
    pub client_cross_check: Option<NstatCrossCheckReport>,
    /// Host steal-time + loadgen CPU contamination report.
    pub contamination: ContaminationReport,
}

/// Evaluate all §8 validity checks (endpoint qdiscs, server+client `nstat -az`
/// cross-check, `/proc/stat` steal time, loadgen CPU saturation) on raw trial
/// telemetry and assemble a [`TrialRecord`].
pub fn evaluate_trial_observation(
    spec: &TrialExecutionSpec,
    host_fp: &HostFingerprint,
    obs: &TrialAttemptObservation,
) -> Result<EvaluatedAttempt, ProviderError> {
    let mut discard_reasons = Vec::new();

    // 1. Verify endpoint qdiscs (server + client)
    let srv_qdisc_rep = verify_qdisc_trial(
        &obs.expected_qdisc,
        &obs.qdisc_server_before,
        &obs.qdisc_server_after,
    );
    let cli_qdisc_rep = verify_qdisc_trial(
        &obs.expected_qdisc,
        &obs.qdisc_client_before,
        &obs.qdisc_client_after,
    );
    if !srv_qdisc_rep.ok {
        discard_reasons.push(format!(
            "server qdisc check failed: {}",
            srv_qdisc_rep.failure_reason.as_deref().unwrap_or("unknown")
        ));
    }
    if !cli_qdisc_rep.ok {
        discard_reasons.push(format!(
            "client qdisc check failed: {}",
            cli_qdisc_rep.failure_reason.as_deref().unwrap_or("unknown")
        ));
    }

    // 2. Compute transport & CPU deltas (prefer in-process probe for server when present;
    //    fail closed if probe snapshots are asymmetric or fail identity/monotonicity checks).
    let (server_cpu_secs, server_netns) = match (&obs.probe_before, &obs.probe_after) {
        (Some(b), Some(a)) => match ProbeDelta::between(b, a) {
            Ok(delta) => (
                delta.cpu.map(|c| (c.total_ns as f64) / 1e9),
                Some(delta.transport),
            ),
            Err(e) => {
                discard_reasons.push(format!("in-process probe delta invalid: {e}"));
                (None, None)
            }
        },
        (Some(_), None) | (None, Some(_)) => {
            discard_reasons.push(
                "incomplete in-process probe before/after snapshots (target may have crashed mid-trial)"
                    .to_owned(),
            );
            (None, None)
        }
        (None, None) => {
            let netns = match (&obs.server_proc_before, &obs.server_proc_after) {
                (Some(b), Some(a)) => Some(TransportCountersDelta::between(b, a)),
                _ => None,
            };
            (None, netns)
        }
    };
    let client_netns = match (&obs.client_proc_before, &obs.client_proc_after) {
        (Some(b), Some(a)) => Some(TransportCountersDelta::between(b, a)),
        _ => None,
    };

    // 3. Cross-check server & client deltas against `nstat -az` (RequireBoth §8)
    let srv_xc = match (
        &server_netns,
        &obs.nstat_server_before,
        &obs.nstat_server_after,
    ) {
        (Some(d), Some(nb), Some(na)) => Some(cross_check_with_nstat(
            d,
            nb,
            na,
            CrossCheckTolerance::default(),
        )),
        _ => None,
    };
    let cli_xc = match (
        &client_netns,
        &obs.nstat_client_before,
        &obs.nstat_client_after,
    ) {
        (Some(d), Some(nb), Some(na)) => Some(cross_check_with_nstat(
            d,
            nb,
            na,
            CrossCheckTolerance::default(),
        )),
        _ => None,
    };
    let net_health = evaluate_network_health_guard(&NetworkHealthInput {
        scenario: &spec.scenario_name,
        is_lan: false, // completeness + cross-check discard check (LAN retransmit comparison runs in confirm/emit against baseline)
        cross_check_policy: CrossCheckPolicy::RequireBoth,
        candidate_server: server_netns.as_ref(),
        candidate_client: client_netns.as_ref(),
        baseline_server: None,
        baseline_client: None,
        server_cross_check: srv_xc.as_ref(),
        client_cross_check: cli_xc.as_ref(),
    });
    if net_health.verdict.is_discard() {
        discard_reasons.extend(net_health.discard_reasons.iter().cloned());
    }

    // 4. Aggregate loadgen metrics and check contamination (steal + loadgen CPU)
    let lg = aggregate_loadgen_reports(&obs.loadgen_reports)?;
    let steal_delta = match (obs.proc_stat_before.as_ref(), obs.proc_stat_after.as_ref()) {
        (Some(b), Some(a)) => ProcStatCpuDelta::between(b, a).ok(),
        _ => None,
    };
    let contam = evaluate_contamination(
        steal_delta.as_ref(),
        lg.cpu_saturation_ratio,
        lg.saturated,
        &lg.saturation_reasons,
        &spec.contamination,
    )?;
    if contam.contaminated {
        discard_reasons.extend(contam.reasons.iter().cloned());
    }

    let status = if discard_reasons.is_empty() {
        TrialStatus::Valid
    } else {
        TrialStatus::Discarded {
            reason: discard_reasons.join("; "),
        }
    };

    let timestamp_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let record = TrialRecord {
        schema_version: TRIAL_SCHEMA_VERSION,
        run_id: spec.run_id.clone(),
        shard_id: spec.shard_id.clone(),
        candidate_id: spec.candidate_id.clone(),
        is_baseline: spec.is_baseline,
        host_class: host_fp.class_id(),
        host_fingerprint: host_fp.clone(),
        scenario: spec.scenario_name.clone(),
        regime: spec.regime,
        pair_index: spec.pair_index,
        ab_order: spec.ab_order,
        offered_rps: spec.offered_rps,
        goodput_rps: lg.goodput_rps,
        error_rate: lg.error_rate,
        latency: lg.latency,
        server_cpu_secs,
        completed_requests: lg.completed_requests,
        server_netns,
        client_netns,
        knobs: spec.knobs.clone(),
        status,
        timestamp_unix_ms,
    };

    Ok(EvaluatedAttempt {
        record,
        server_qdisc: srv_qdisc_rep,
        client_qdisc: cli_qdisc_rep,
        server_cross_check: srv_xc,
        client_cross_check: cli_xc,
        contamination: contam,
    })
}

/// Run up to `1 + max_retries` trial attempts via `attempt_fn`, immediately
/// returning on the first [`TrialStatus::Valid`] attempt while preserving all
/// discarded attempts for auditability (§8).
pub fn run_trial_attempts_with_retries<F>(
    max_retries: usize,
    mut attempt_fn: F,
) -> Result<TrialExecutionOutcome, ProviderError>
where
    F: FnMut(usize) -> Result<EvaluatedAttempt, ProviderError>,
{
    let mut attempts = Vec::new();
    let mut last: Option<EvaluatedAttempt> = None;

    for attempt_idx in 0..=max_retries {
        let eval = attempt_fn(attempt_idx)?;
        let is_valid = matches!(eval.record.status, TrialStatus::Valid);
        attempts.push(eval.record.clone());
        last = Some(eval);
        if is_valid {
            break;
        }
    }

    let final_eval = last.expect("at least one attempt ran");
    Ok(TrialExecutionOutcome {
        record: final_eval.record,
        attempts,
        server_qdisc: Some(final_eval.server_qdisc),
        client_qdisc: Some(final_eval.client_qdisc),
        server_cross_check: final_eval.server_cross_check,
        client_cross_check: final_eval.client_cross_check,
        contamination: Some(final_eval.contamination),
    })
}

/// Orchestrate a single live §8 trial inside an already-provisioned `LocalNetns`
/// topology, including qdisc verification, sysctl snapshot/apply/restore,
/// before/after `nstat -az` cross-check, `/proc/stat` steal-time sampling, and
/// automatic retry on contamination.
pub fn run_local_netns_trial(
    provider: &LocalNetns<SystemCommandRunner>,
    harness: &HarnessConfig,
    nodes: &ProvisionedNodes,
    spec: &TrialExecutionSpec,
) -> Result<TrialExecutionOutcome, ProviderError> {
    harness
        .validate()
        .map_err(|e| invalid_input("harness", e.to_string()))?;
    spec.contamination.validate()?;
    if !spec.offered_rps.is_finite() || spec.offered_rps <= 0.0 {
        return Err(invalid_input("offered_rps", "must be finite and > 0"));
    }
    if spec.duration.is_zero() {
        return Err(invalid_input("duration", "must be > 0"));
    }

    let scenario = harness
        .scenarios
        .iter()
        .find(|s| s.name == spec.scenario_name)
        .ok_or_else(|| {
            invalid_input(
                "scenario",
                format!(
                    "scenario `{}` not found in harness config",
                    spec.scenario_name
                ),
            )
        })?;

    let (qdisc_from_sysctl, filtered_sysctls) = split_qdisc_and_sysctls(&spec.sysctls)?;
    let effective_qdisc = qdisc_from_sysctl.as_deref().unwrap_or(spec.qdisc.as_str());
    validate_qdisc_name(effective_qdisc)?;

    let prefix = nodes
        .server
        .metadata
        .get("prefix")
        .cloned()
        .unwrap_or_else(|| provider.prefix_for_run(&nodes.run_id));
    let mtu = provider.config().mtu;
    let host_fp = provider.fingerprint(&nodes.server)?;
    let server_ns = nodes.server.namespace.as_deref().ok_or_else(|| {
        invalid_input(
            "nodes.server.namespace",
            "LocalNetns server missing namespace",
        )
    })?;
    let client_node = nodes.clients.first().ok_or_else(|| {
        invalid_input(
            "nodes.clients",
            "LocalNetns requires at least one client node",
        )
    })?;
    let client_ns = client_node.namespace.as_deref().ok_or_else(|| {
        invalid_input(
            "nodes.clients[0].namespace",
            "LocalNetns client missing namespace",
        )
    })?;

    // Validate and pre-build all workload loadgen ExecRequests up front so a
    // bad workload spec fails immediately before spawning any threads or server.
    let weights = harness.normalized_workload_weights();
    let shares: Vec<f64> = weights.iter().map(|(_, s)| *s).collect();
    let byte_allocs = spec
        .max_bytes
        .map(|total| allocate_byte_budget(total, &shares));
    let load_timeout = spec.warmup + spec.duration + Duration::from_secs(60);
    let mut wrapped_loadgens = Vec::with_capacity(harness.workloads.len());
    for (idx, (w_spec, &share)) in harness.workloads.iter().zip(shares.iter()).enumerate() {
        let w_rate = (spec.offered_rps * share).max(0.001);
        let w_max_bytes = byte_allocs.as_ref().map(|a| a[idx]);
        let args = build_loadgen_args(
            w_spec,
            w_rate,
            spec.duration,
            spec.warmup,
            &nodes.server.address,
            spec.quinn_ca_cert.as_deref(),
            w_max_bytes,
        )?;
        let req = ExecRequest::new(spec.loadgen_bin.display().to_string())
            .args(args)
            .cpus(client_node.allowed_cpus.clone())
            .timeout(load_timeout);
        wrapped_loadgens.push(provider.wrap_node_exec(client_node, &req)?);
    }

    provider.apply_scenario(&prefix, scenario, mtu)?;
    provider.apply_endpoint_qdisc(&prefix, effective_qdisc)?;

    run_trial_attempts_with_retries(spec.max_retries, |_attempt| {
        // 1. Pre-trial qdisc snapshot on BOTH server & client endpoint veths
        let (qdisc_server_before, qdisc_client_before) =
            provider.read_endpoint_qdisc_stats(&prefix)?;

        // 2. Snapshot & apply candidate sysctls (RAII restored on exit/drop)
        let sysctl_tx = SysctlTransaction::apply(
            provider.runner(),
            provider.config().use_sudo,
            server_ns,
            host_fp.kernel.as_ref(),
            &filtered_sysctls,
        )?;

        // 3. Spawn target server inside server netns pinned to server_cpus
        let (target_prog, target_args) = split_command_line(&harness.target.run)?;
        let mut target_req = ExecRequest::new(target_prog)
            .args(target_args)
            .cpus(nodes.server.allowed_cpus.clone());
        for (k, v) in &harness.target.env {
            target_req.env.insert(k.clone(), v.clone());
        }
        if let Some(ref prof_path) = spec.profile_path {
            target_req.env.insert(
                "TOKIO_TUNE_PROFILE".to_owned(),
                prof_path.display().to_string(),
            );
        }
        let wrapped_target = provider.wrap_node_exec(&nodes.server, &target_req)?;
        let mut target_guard = ChildGuard::spawn(&wrapped_target, provider.config().use_sudo)?;

        // 4. Wait for readiness inside server netns
        wait_for_target_ready(
            provider,
            &nodes.server,
            &harness.target.ready,
            harness.target.ready_timeout.as_duration(),
            spec.probe_ready_helper.as_deref(),
            &mut target_guard,
        )?;

        // 5. Before snapshots: /proc/stat, nstat -az (server & client), probe / proc/net
        let proc_stat_before = read_host_proc_stat_cpu().ok();
        let nstat_server_before = provider.snapshot_nstat(server_ns).ok();
        let nstat_client_before = provider.snapshot_nstat(client_ns).ok();
        let server_proc_before = provider.snapshot_netns_proc(server_ns).ok();
        let client_proc_before = provider.snapshot_netns_proc(client_ns).ok();
        #[cfg(unix)]
        let probe_before = harness
            .target
            .probe_socket
            .as_deref()
            .and_then(|p| fetch_probe_snapshot_unix(p).ok());
        #[cfg(not(unix))]
        let probe_before: Option<ProbeSnapshot> = None;

        // 6. Execute weighted open-loop loadgen inside client netns pinned to client_cpus
        let mut handles = Vec::with_capacity(wrapped_loadgens.len());
        for wrapped in &wrapped_loadgens {
            let wrapped_clone = wrapped.clone();
            handles.push(thread::spawn(move || {
                let runner = SystemCommandRunner;
                let out = run_checked(&runner, &wrapped_clone)?;
                serde_json::from_str::<LoadgenSummaryReport>(&out.stdout).map_err(|e| {
                    ProviderError::Telemetry {
                        reason: format!("invalid `tokio-tune-loadgen` JSON output: {e}"),
                    }
                })
            }));
        }

        // Always join every worker thread before propagating any error so no
        // background loadgen child outlives the trial.
        let mut loadgen_reports = Vec::with_capacity(handles.len());
        let mut first_load_err: Option<ProviderError> = None;
        for h in handles {
            match h.join() {
                Ok(Ok(rep)) => loadgen_reports.push(rep),
                Ok(Err(err)) => {
                    if first_load_err.is_none() {
                        first_load_err = Some(err);
                    }
                }
                Err(_) => {
                    if first_load_err.is_none() {
                        first_load_err = Some(ProviderError::Telemetry {
                            reason: "loadgen worker thread panicked".to_owned(),
                        });
                    }
                }
            }
        }
        if let Some(err) = first_load_err {
            target_guard.stop();
            let _ = sysctl_tx.restore();
            return Err(err);
        }

        // 7. After snapshots: probe, /proc/net, nstat -az, /proc/stat, tc -s qdisc show
        #[cfg(unix)]
        let probe_after = harness
            .target
            .probe_socket
            .as_deref()
            .and_then(|p| fetch_probe_snapshot_unix(p).ok());
        #[cfg(not(unix))]
        let probe_after: Option<ProbeSnapshot> = None;
        let server_proc_after = provider.snapshot_netns_proc(server_ns).ok();
        let client_proc_after = provider.snapshot_netns_proc(client_ns).ok();
        let nstat_server_after = provider.snapshot_nstat(server_ns).ok();
        let nstat_client_after = provider.snapshot_nstat(client_ns).ok();
        let proc_stat_after = read_host_proc_stat_cpu().ok();
        let (qdisc_server_after, qdisc_client_after) =
            provider.read_endpoint_qdisc_stats(&prefix)?;

        // 8. Stop server cleanly and unconditionally restore sysctls before scoring
        target_guard.stop();
        sysctl_tx.restore()?;

        let obs = TrialAttemptObservation {
            expected_qdisc: effective_qdisc.to_owned(),
            qdisc_server_before,
            qdisc_server_after,
            qdisc_client_before,
            qdisc_client_after,
            proc_stat_before,
            proc_stat_after,
            probe_before,
            probe_after,
            server_proc_before,
            server_proc_after,
            client_proc_before,
            client_proc_after,
            nstat_server_before,
            nstat_server_after,
            nstat_client_before,
            nstat_client_after,
            loadgen_reports,
        };
        evaluate_trial_observation(spec, &host_fp, &obs)
    })
}

fn wait_for_target_ready(
    provider: &LocalNetns<SystemCommandRunner>,
    server_node: &NodeHandle,
    ready: &ReadyProbe,
    timeout: Duration,
    helper_override: Option<&Path>,
    target_guard: &mut ChildGuard,
) -> Result<(), ProviderError> {
    let deadline = Instant::now() + timeout;
    let poll_timeout = Duration::from_millis(250);
    let helper_exe = helper_override.map(Path::to_path_buf).or_else(|| {
        std::env::current_exe().ok().filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "cargo-tokio-tune" || n == "cargo-tokio-tune.exe")
        })
    });

    loop {
        if let Some(code) = target_guard.has_exited() {
            let err_snippet = target_guard.captured_stderr();
            let suffix = if err_snippet.is_empty() {
                String::new()
            } else {
                format!(" (stderr: {err_snippet})")
            };
            return Err(ProviderError::Telemetry {
                reason: format!(
                    "target process exited prematurely with code {code} before becoming ready{suffix}"
                ),
            });
        }

        let probe_ok = match ready {
            ReadyProbe::Unix(_) => probe_ready_once(ready, poll_timeout).is_ok(),
            ReadyProbe::Tcp(addr) => {
                if let Some(ref exe) = helper_exe {
                    let req = ExecRequest::new(exe.display().to_string())
                        .args(["internal-probe-ready", "--tcp", addr])
                        .timeout(Duration::from_secs(2));
                    provider
                        .exec(server_node, &req)
                        .is_ok_and(|o| o.is_success())
                } else {
                    probe_ready_once(ready, poll_timeout).is_ok()
                }
            }
            ReadyProbe::Http(url) => {
                if let Some(ref exe) = helper_exe {
                    let req = ExecRequest::new(exe.display().to_string())
                        .args(["internal-probe-ready", "--http", url])
                        .timeout(Duration::from_secs(2));
                    provider
                        .exec(server_node, &req)
                        .is_ok_and(|o| o.is_success())
                } else {
                    probe_ready_once(ready, poll_timeout).is_ok()
                }
            }
        };
        if probe_ok {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(ProviderError::Timeout {
                command: format!("target readiness probe ({ready:?})"),
                timeout,
            });
        }
        thread::sleep(Duration::from_millis(50));
    }
}
