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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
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
    CancellableExec, CommandRunner, CostEstimate, DEFAULT_NETNS_PREFIX, ExecOutput, ExecRequest,
    FileTransfer, MAX_LINK_MTU, MIN_LINK_MTU, NodeHandle, NodeRole, Provider, ProviderError,
    ProvisionedNodes, SystemCommandRunner, TRUSTED_WRAPPER_PATH, TopologySpec, apply_exec_env,
    format_cpu_list, invalid_input, split_command_line, terminate_child_process_tree,
    terminate_detached_process_group, validate_netns_prefix,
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

/// Compute how long to wait after a loadgen barrier (and, at trial end, after
/// worker exit) so in-flight `tc netem` packets, trailing ACKs, closing TCP
/// FIN/FIN-ACK/ACK waves, and (on lossy paths) a first Linux `TCP_RTO_MIN`
/// retransmit drain completely before taking paired `probe`/`/proc/net` and
/// `nstat -az` snapshots.
#[must_use]
pub fn netem_quiesce_delay(netem: &NetemConfig, after_worker_exit: bool) -> Duration {
    const MAX_QUIESCE: Duration = Duration::from_millis(1_500);

    let has_delay = netem.delay.is_some_and(|d| !d.is_zero());
    let has_loss = netem.loss.is_some_and(|l| l.as_f64() > 0.0);
    if !has_delay && !has_loss {
        return if after_worker_exit {
            Duration::from_millis(25)
        } else {
            Duration::ZERO
        };
    }

    let rtt = netem.nominal_rtt();
    let jitter = netem.jitter.map_or(Duration::ZERO, |j| j.as_duration());
    let base = rtt
        .saturating_mul(2)
        .saturating_add(jitter.saturating_mul(4))
        .saturating_add(Duration::from_millis(100));
    let raw = if has_loss {
        let rto_drain = rtt
            .saturating_mul(3)
            .saturating_add(jitter.saturating_mul(4))
            .saturating_add(Duration::from_millis(250));
        base.max(rto_drain)
    } else {
        base
    };
    raw.min(MAX_QUIESCE)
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

/// Classify whether a Linux sysctl key is network-namespaced (`SysctlScope::Netns`)
/// or host-scoped (`SysctlScope::Host`) for `LocalNetns` on `kernel`.
///
/// Only `net.*` sysctls are isolated by `ip netns exec`: non-`net.*` keys
/// (such as IPC-namespaced `kernel.shm_rmid_forced`, which Kubernetes treats as
/// pod-namespaced via the IPC namespace) are not isolated by a network
/// namespace alone and therefore fail closed to [`SysctlScope::Host`] so they
/// are serialized under the exclusive host-sysctl lease and snapshotted/restored
/// globally.
#[must_use]
pub fn classify_sysctl_scope(key: &str, kernel: Option<&Version>) -> SysctlScope {
    if !key.starts_with("net.") {
        return SysctlScope::Host;
    }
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

/// Exclusive/shared lock name coordinating host-scoped sysctl transactions
/// against both concurrent host-sysctl writers and concurrent baseline or
/// netns-only trials that depend on unmodified host sysctl defaults.
pub const HOST_SYSCTL_LOCK_NAME: &str = "__host_sysctls__";

/// Lock acquisition mode for [`HOST_SYSCTL_LOCK_NAME`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostSysctlLockMode {
    /// Shared reader lease held by baseline and netns-only trials that depend
    /// on unmodified host sysctl defaults (concurrent with other shared leases,
    /// mutually exclusive with any [`Self::Exclusive`] writer).
    Shared,
    /// Exclusive writer lease held by trials modifying at least one
    /// [`SysctlScope::Host`] sysctl (mutually exclusive with all other shared
    /// readers and exclusive writers).
    Exclusive,
}

/// RAII readers-writer lease coordinating host-scoped sysctl mutations against
/// both concurrent host writers and baseline/netns-only trials across threads
/// and processes using distinct netns prefixes.
struct HostSysctlLease {
    lock_dir: PathBuf,
    run_id: String,
    use_sudo_helper: bool,
    released: bool,
}

impl HostSysctlLease {
    fn acquire(
        lock_dir: &Path,
        mode: HostSysctlLockMode,
        run_id: &str,
        use_sudo_helper: bool,
    ) -> Result<Self, ProviderError> {
        host_sysctl_lock_acquire(lock_dir, mode, run_id, std::process::id(), use_sudo_helper)?;
        Ok(Self {
            lock_dir: lock_dir.to_path_buf(),
            run_id: run_id.to_owned(),
            use_sudo_helper,
            released: false,
        })
    }

    fn record_pending_originals(
        &self,
        originals: &BTreeMap<String, String>,
    ) -> Result<(), ProviderError> {
        if originals.is_empty() {
            return Ok(());
        }
        host_sysctl_lock_record_originals(
            &self.lock_dir,
            &self.run_id,
            std::process::id(),
            originals,
            self.use_sudo_helper,
        )
    }

    fn release_with_dirty(&mut self, dirty_host_sysctls: &BTreeMap<String, String>) {
        if self.released {
            return;
        }
        self.released = true;
        host_sysctl_lock_release_with_dirty(
            &self.lock_dir,
            &self.run_id,
            std::process::id(),
            dirty_host_sysctls,
            self.use_sudo_helper,
        );
    }

    fn release(&mut self) {
        self.release_with_dirty(&BTreeMap::new());
    }
}

impl Drop for HostSysctlLease {
    fn drop(&mut self) {
        self.release();
    }
}

/// RAII transaction that snapshots original sysctl values, applies candidate
/// settings in the right scope (netns vs host), coordinates host-wide sysctl
/// access via a readers-writer [`HOST_SYSCTL_LOCK_NAME`] lease (shared for
/// baseline/netns-only trials, exclusive for host-scoped writers), preserves
/// dirty-host recovery records whenever host restoration fails, rolls back
/// immediately on partial apply failure, and guarantees restoration on
/// [`Self::restore`] or [`Drop`] (§8).
pub struct SysctlTransaction<'a, R: CommandRunner + ?Sized> {
    runner: &'a R,
    use_sudo: bool,
    server_ns: String,
    applied: Vec<SavedSysctl>,
    restored: bool,
    host_lease: Option<HostSysctlLease>,
}

impl<'a, R: CommandRunner + ?Sized> SysctlTransaction<'a, R> {
    /// Snapshot original values and apply `entries` using the default lock
    /// directory for host-sysctl readers-writer coordination (rejecting
    /// `net.core.default_qdisc` so callers always route qdiscs through explicit
    /// `tc qdisc replace`).
    pub fn apply(
        runner: &'a R,
        use_sudo: bool,
        server_ns: impl Into<String>,
        kernel: Option<&Version>,
        entries: &BTreeMap<String, String>,
    ) -> Result<Self, ProviderError> {
        let running_as_root = matches!(detect_current_uid_gid(), Some((0, _)));
        let lock_dir = select_lock_dir(use_sudo);
        let use_sudo_helper =
            use_sudo && !running_as_root && lock_dir == default_privileged_lock_dir();
        Self::apply_with_lock_dir(
            runner,
            use_sudo,
            server_ns,
            kernel,
            entries,
            &lock_dir,
            use_sudo_helper,
        )
    }

    /// Snapshot original values and apply `entries`, first recovering any
    /// outstanding dirty host-sysctl record left by a prior failed restoration
    /// (failing closed with [`ProviderError::Conflict`] if recovery cannot
    /// restore every dirty key), then acquiring a host-wide readers-writer
    /// lease in `lock_dir` BEFORE snapshotting:
    /// - [`HostSysctlLockMode::Exclusive`] when any entry has
    ///   [`SysctlScope::Host`]
    /// - [`HostSysctlLockMode::Shared`] for baseline (`entries.is_empty()`) and
    ///   netns-only trials that depend on unmodified host defaults
    ///
    /// The lease is held across the entire measurement window and released only
    /// after restoration completes (preserving any keys whose host restoration
    /// fails in the persistent recovery record).
    pub fn apply_with_lock_dir(
        runner: &'a R,
        use_sudo: bool,
        server_ns: impl Into<String>,
        kernel: Option<&Version>,
        entries: &BTreeMap<String, String>,
        lock_dir: &Path,
        use_sudo_lock_helper: bool,
    ) -> Result<Self, ProviderError> {
        let server_ns = server_ns.into();
        validate_netns_name(&server_ns)?;
        let mut has_host_scoped = false;
        for (k, v) in entries {
            validate_sysctl_key(k)?;
            validate_sysctl_value(k, v)?;
            if k == "net.core.default_qdisc" {
                return Err(invalid_input(
                    "sysctl.net.core.default_qdisc",
                    "veth devices ignore `net.core.default_qdisc`; strip it via `split_qdisc_and_sysctls` and attach explicitly with `tc qdisc replace` (§8)",
                ));
            }
            if classify_sysctl_scope(k, kernel) == SysctlScope::Host {
                has_host_scoped = true;
            }
        }

        // Attempt recovery of any outstanding dirty host-scoped sysctls left by
        // a prior failed restoration or crashed writer before admitting ANY new
        // trial (including baseline or netns-only trials). If recovery fails,
        // this returns `ProviderError::Conflict` and preserves the dirty record.
        let _ = recover_dirty_host_sysctls(runner, use_sudo, lock_dir, use_sudo_lock_helper)?;

        // Acquire the host-wide readers-writer lease BEFORE reading any sysctl
        // so host-scoped writers cannot overlap with each other OR with
        // baseline/netns-only trials whose measurements rely on host defaults.
        let lock_mode = if has_host_scoped {
            HostSysctlLockMode::Exclusive
        } else {
            HostSysctlLockMode::Shared
        };
        let lease_id = format!(
            "sysctl-{server_ns}-{}",
            BARRIER_DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let host_lease =
            HostSysctlLease::acquire(lock_dir, lock_mode, &lease_id, use_sudo_lock_helper)?;

        // Phase 1: snapshot every original value before modifying anything.
        let mut plan: Vec<(SavedSysctl, String)> = Vec::with_capacity(entries.len());
        let mut host_originals = BTreeMap::new();
        for (k, v) in entries {
            let scope = classify_sysctl_scope(k, kernel);
            let orig = read_sysctl_value(runner, use_sudo, &server_ns, scope, k)?;
            if scope == SysctlScope::Host {
                host_originals.insert(k.clone(), orig.clone());
            }
            plan.push((
                SavedSysctl {
                    key: k.clone(),
                    original_value: orig,
                    scope,
                },
                v.trim().to_owned(),
            ));
        }

        // Persist original host defaults onto the active exclusive lease BEFORE
        // writing any host-scoped sysctl so even an abrupt crash/SIGKILL leaves
        // a recoverable original-value record for subsequent trials.
        host_lease.record_pending_originals(&host_originals)?;

        // Phase 2: apply sequentially; register each key for rollback BEFORE
        // writing because Linux vector-valued sysctl handlers (e.g.
        // `do_proc_dointvec` on `net.ipv4.udp_mem`) can mutate earlier elements
        // before rejecting a later element. Rolling back on write failure then
        // restores the attempted key too, and any failed restore preserves its
        // original in the dirty recovery record.
        let mut tx = Self {
            runner,
            use_sudo,
            server_ns,
            applied: Vec::with_capacity(plan.len()),
            restored: false,
            host_lease: Some(host_lease),
        };
        for (saved, desired) in plan {
            let scope = saved.scope;
            let key = saved.key.clone();
            tx.applied.push(saved);
            if let Err(err) =
                write_sysctl_value(tx.runner, tx.use_sudo, &tx.server_ns, scope, &key, &desired)
            {
                let _ = tx.restore_in_place();
                return Err(err);
            }
        }
        Ok(tx)
    }

    /// Return the keys currently managed by this transaction.
    #[must_use]
    pub fn applied_keys(&self) -> Vec<&str> {
        self.applied.iter().map(|s| s.key.as_str()).collect()
    }

    /// Explicitly restore all modified sysctls in reverse order and release any
    /// host-wide sysctl lease after restoration completes (persisting any
    /// unrecovered host-scoped originals into the dirty recovery record),
    /// returning any error encountered (always attempting every key before
    /// returning).
    pub fn restore(mut self) -> Result<(), ProviderError> {
        self.restore_in_place()
    }

    fn restore_in_place(&mut self) -> Result<(), ProviderError> {
        if self.restored {
            return Ok(());
        }
        self.restored = true;
        let mut failures = Vec::new();
        let mut dirty_host_sysctls = BTreeMap::new();
        for saved in self.applied.iter().rev() {
            if let Err(err) = write_sysctl_value(
                self.runner,
                self.use_sudo,
                &self.server_ns,
                saved.scope,
                &saved.key,
                &saved.original_value,
            ) {
                // Verify via readback under the active lease: a readable,
                // read-only sysctl (e.g. `kernel.osrelease`) rejects both the
                // candidate write and rollback restore without changing value.
                // Clear it only if readback succeeds and matches the saved
                // original; keep it dirty/failed if readback fails or differs
                // (including after a partial vector-valued write).
                let unchanged = read_sysctl_value(
                    self.runner,
                    self.use_sudo,
                    &self.server_ns,
                    saved.scope,
                    &saved.key,
                )
                .is_ok_and(|current| current == saved.original_value);
                if !unchanged {
                    if saved.scope == SysctlScope::Host {
                        dirty_host_sysctls.insert(saved.key.clone(), saved.original_value.clone());
                    }
                    failures.push(format!("{}={}: {err}", saved.key, saved.original_value));
                }
            }
        }
        if let Some(ref mut lease) = self.host_lease {
            lease.release_with_dirty(&dirty_host_sysctls);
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

/// Privilege-dropping policy applied after `ip netns exec` enters a network
/// namespace privileged and before launching trial workloads (`[target].run`,
/// `tokio-tune-loadgen`, and readiness probes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum WorkloadPrivilegePolicy {
    /// Drop to the invoking non-root `(uid, gid)` (detected from
    /// `/proc/self/status`, or `SUDO_UID`/`SUDO_GID` when launched via `sudo`).
    /// Fails closed when running as pure UID 0 with no non-root invoker.
    #[default]
    DropToInvoker,
    /// Drop explicitly to the non-root `(uid, gid)` via `setpriv` (`uid > 0`).
    DropTo {
        /// Target non-root numeric user ID.
        uid: u32,
        /// Target numeric group ID.
        gid: u32,
    },
    /// Explicitly permit running workloads without dropping UID 0 (only for
    /// isolated root-only containers).
    AllowRoot,
}

/// Parse real `(uid, gid)` from Linux `/proc/self/status` text.
#[must_use]
pub fn parse_proc_status_uid_gid(raw: &str) -> Option<(u32, u32)> {
    let mut uid = None;
    let mut gid = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next()?.parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            gid = rest.split_whitespace().next()?.parse::<u32>().ok();
        }
    }
    Some((uid?, gid?))
}

/// Detect the current process's real `(uid, gid)` from `/proc/self/status`
/// without `unsafe` FFI.
#[must_use]
pub fn detect_current_uid_gid() -> Option<(u32, u32)> {
    let raw = fs::read_to_string("/proc/self/status").ok()?;
    parse_proc_status_uid_gid(&raw)
}

/// Detect the invoking non-root `(uid, gid)` passed by `sudo` via `SUDO_UID`
/// and `SUDO_GID` environment variables.
#[must_use]
pub fn detect_sudo_uid_gid() -> Option<(u32, u32)> {
    let uid = std::env::var("SUDO_UID").ok()?.trim().parse::<u32>().ok()?;
    let gid = std::env::var("SUDO_GID").ok()?.trim().parse::<u32>().ok()?;
    (uid != 0).then_some((uid, gid))
}

/// Dedicated isolated unprivileged UID (`nobody` on Linux) used by default when
/// a non-root controller runs privileged trials with `--sudo` without `--run-as`,
/// ensuring config-controlled workloads never share the controller's UID.
pub const DEFAULT_ISOLATED_WORKLOAD_UID: u32 = 65534;

/// Dedicated isolated unprivileged GID (`nogroup` on Linux) paired with
/// [`DEFAULT_ISOLATED_WORKLOAD_UID`].
pub const DEFAULT_ISOLATED_WORKLOAD_GID: u32 = 65534;

/// Resolve the target `(uid, gid)` to drop to before running a workload under
/// `policy` given explicit `current_uid_gid` and `sudo_uid_gid` readings
/// (equivalent to [`resolve_workload_uid_gid_for_mode`] with `use_sudo = false`).
///
/// Returns `Ok(None)` only when `policy == WorkloadPrivilegePolicy::AllowRoot`.
pub fn resolve_workload_uid_gid_from(
    policy: WorkloadPrivilegePolicy,
    current_uid_gid: Option<(u32, u32)>,
    sudo_uid_gid: Option<(u32, u32)>,
) -> Result<Option<(u32, u32)>, ProviderError> {
    resolve_workload_uid_gid_for_mode(policy, current_uid_gid, sudo_uid_gid, false)
}

/// Mode-aware variant of [`resolve_workload_uid_gid_from`] that enforces
/// controller-vs-workload UID separation whenever a non-root controller runs
/// privileged trials with `use_sudo == true`.
///
/// - Under `sudo cargo-tokio-tune` (`current_uid == 0`), `DropToInvoker` drops
///   to `SUDO_UID:SUDO_GID` (already distinct from controller UID `0`).
/// - Under non-root `cargo-tokio-tune --sudo` (`current_uid != 0`),
///   `DropToInvoker` defaults to dedicated isolated `65534:65534` (`nobody`)
///   and explicit `DropTo` rejects `uid == current_uid` so a config-controlled
///   workload can never signal or tamper with the non-root controller (which
///   holds `SysctlTransaction` restoration state and invokes `sudo -n`).
pub fn resolve_workload_uid_gid_for_mode(
    policy: WorkloadPrivilegePolicy,
    current_uid_gid: Option<(u32, u32)>,
    sudo_uid_gid: Option<(u32, u32)>,
    use_sudo: bool,
) -> Result<Option<(u32, u32)>, ProviderError> {
    match policy {
        WorkloadPrivilegePolicy::AllowRoot => Ok(None),
        WorkloadPrivilegePolicy::DropTo { uid, gid } => {
            if uid == 0 {
                return Err(invalid_input(
                    "local_netns.privilege_policy",
                    "DropTo `uid` must be non-zero (use AllowRoot to intentionally run workloads as root)",
                ));
            }
            if use_sudo
                && let Some((cur_uid, _)) = current_uid_gid
                && cur_uid != 0
                && uid == cur_uid
            {
                return Err(invalid_input(
                    "local_netns.privilege_policy",
                    format!(
                        "refusing to run trial workload as controller UID {cur_uid} under `--sudo` (a same-UID workload could kill the controller or tamper with its files, bypassing sysctl restoration); omit `--run-as` to use isolated UID {DEFAULT_ISOLATED_WORKLOAD_UID}:{DEFAULT_ISOLATED_WORKLOAD_GID}, pass a distinct `--run-as <uid:gid>`, or invoke via `sudo cargo-tokio-tune`"
                    ),
                ));
            }
            Ok(Some((uid, gid)))
        }
        WorkloadPrivilegePolicy::DropToInvoker => {
            if let Some((uid, gid)) = current_uid_gid
                && uid != 0
            {
                if use_sudo {
                    if uid == DEFAULT_ISOLATED_WORKLOAD_UID {
                        return Err(invalid_input(
                            "local_netns.privilege_policy",
                            format!(
                                "controller is already running as UID {DEFAULT_ISOLATED_WORKLOAD_UID}; pass a distinct `--run-as <uid:gid>` or invoke via `sudo cargo-tokio-tune`"
                            ),
                        ));
                    }
                    return Ok(Some((
                        DEFAULT_ISOLATED_WORKLOAD_UID,
                        DEFAULT_ISOLATED_WORKLOAD_GID,
                    )));
                }
                return Ok(Some((uid, gid)));
            }
            if let Some((uid, gid)) = sudo_uid_gid
                && uid != 0
            {
                return Ok(Some((uid, gid)));
            }
            Err(invalid_input(
                "local_netns.privilege_policy",
                "refusing to execute trial workload as UID 0 inside netns; run as a non-root user with `--sudo`, pass `--run-as <uid:gid>`, or explicitly opt in with `--allow-root-workload`",
            ))
        }
    }
}

/// Default directory storing per-prefix ownership lockfiles for unprivileged
/// [`LocalNetns`] usage and rootless tests.
#[must_use]
pub fn default_netns_lock_dir() -> PathBuf {
    std::env::temp_dir().join("tokio-tune-netns-locks")
}

/// Default root-trusted directory storing exclusive prefix and host-sysctl
/// lockfiles for privileged (`EUID 0` or `--sudo`) operations.
///
/// Prefers `/run/tokio-tune-locks` on Linux (under root-owned `/run`, mode
/// `0700`, immune to `/tmp` squatting and untrusted workload tampering) so both
/// `sudo cargo-tokio-tune ...` and non-root `cargo-tokio-tune ... --sudo`
/// synchronize on the exact same root-trusted lock directory.
#[must_use]
pub fn default_privileged_lock_dir() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        let run_dir = Path::new("/run");
        if run_dir.is_dir() {
            return run_dir.join("tokio-tune-locks");
        }
    }
    default_netns_lock_dir()
}

/// Select the default lock directory for the current process privilege level
/// and `use_sudo` setting: root (`EUID 0`) and `--sudo` invocations share
/// [`default_privileged_lock_dir`] (`/run/tokio-tune-locks` on Linux), whereas
/// unprivileged rootless usage falls back to [`default_netns_lock_dir`].
#[must_use]
pub fn select_lock_dir(use_sudo: bool) -> PathBuf {
    let running_as_root = matches!(detect_current_uid_gid(), Some((0, _)));
    if running_as_root || use_sudo {
        default_privileged_lock_dir()
    } else {
        default_netns_lock_dir()
    }
}

/// Validate a lock resource name (`[A-Za-z0-9_-]{1,64}`) before deriving
/// `<lock_dir>/<name>.lock`.
pub fn validate_lock_name(name: &str) -> Result<(), ProviderError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(invalid_input(
            "lock.name",
            format!(
                "invalid lock name `{name}` (expected 1..=64 ASCII alphanumeric/`-`/`_` chars)"
            ),
        ));
    }
    Ok(())
}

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
    /// Privilege-dropping policy for workloads executed inside `ip netns exec`.
    #[serde(default)]
    pub privilege_policy: WorkloadPrivilegePolicy,
    /// Directory holding exclusive per-prefix ownership lockfiles so concurrent
    /// `LocalNetns` runs on the same prefix fail cleanly instead of tearing down
    /// each other's live topology.
    #[serde(default = "default_netns_lock_dir")]
    pub lock_dir: PathBuf,
}

impl Default for LocalNetnsConfig {
    fn default() -> Self {
        Self {
            prefix: DEFAULT_NETNS_PREFIX.to_owned(),
            mtu: 1500,
            use_sudo: false,
            default_qdisc: DEFAULT_ENDPOINT_QDISC.to_owned(),
            privilege_policy: WorkloadPrivilegePolicy::DropToInvoker,
            lock_dir: default_netns_lock_dir(),
        }
    }
}

/// Ownership metadata written atomically to `<lock_dir>/<name>.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PrefixLockRecord {
    prefix: String,
    run_id: String,
    pid: u32,
    #[serde(default)]
    proc_start_ticks: Option<u64>,
}

/// Parse Linux `/proc/<pid>/stat` process state and field 22 (`starttime` ticks).
pub fn parse_proc_stat_state_and_start_ticks(raw: &str) -> Option<(char, u64)> {
    let rparen = raw.rfind(')')?;
    let rest = raw.get(rparen + 1..)?.trim_start();
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    // After `)` the 1st token is field 3 (`state`); field 22 (`starttime`) is 19 tokens later.
    let start_ticks = fields.nth(18)?.parse::<u64>().ok()?;
    Some((state, start_ticks))
}

fn read_proc_start_ticks(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        parse_proc_stat_state_and_start_ticks(&raw).map(|(_, ticks)| ticks)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// Return `true` only when `(pid, expected_start_ticks)` is provably no longer
/// the live process incarnation that created a lockfile (including when Linux
/// reused `pid` for a newer process with different `/proc/<pid>/stat` start
/// ticks, even if that newer process is the current caller).
fn is_process_provably_dead(pid: u32, expected_start_ticks: Option<u64>) -> bool {
    if pid == 0 {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Ok(raw) => match parse_proc_stat_state_and_start_ticks(&raw) {
                Some(('Z' | 'X' | 'x', _)) => true,
                Some((_, actual_ticks)) => {
                    expected_start_ticks.is_some_and(|exp| actual_ticks != exp)
                }
                None => false,
            },
            Err(_) => false,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = expected_start_ticks;
        false
    }
}

/// Return `true` when a saved lock holder `(holder_pid, holder_ticks)` is
/// provably from a dead process incarnation relative to `(caller_pid, caller_ticks)`,
/// including when Linux reused `holder_pid == caller_pid` with different start ticks.
fn is_holder_stale_for_caller(
    holder_pid: u32,
    holder_ticks: Option<u64>,
    caller_pid: u32,
    caller_ticks: Option<u64>,
) -> bool {
    if holder_pid == caller_pid {
        return matches!((holder_ticks, caller_ticks), (Some(h), Some(c)) if h != c);
    }
    is_process_provably_dead(holder_pid, holder_ticks)
}

fn read_lockfile_nofollow(lock_path: &Path) -> std::io::Result<String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(lock_path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "lockfile is not a regular file",
        ));
    }
    let mut s = String::new();
    file.read_to_string(&mut s)?;
    Ok(s)
}

fn ensure_lock_dir(lock_dir: &Path) -> Result<(), ProviderError> {
    let running_as_root = matches!(detect_current_uid_gid(), Some((0, _)));
    let is_default_priv = lock_dir == default_privileged_lock_dir();
    if fs::symlink_metadata(lock_dir).is_err() {
        if is_default_priv && running_as_root {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(lock_dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(source) => {
                    return Err(ProviderError::Io {
                        path: lock_dir.to_path_buf(),
                        source,
                    });
                }
            }
        } else {
            fs::create_dir_all(lock_dir).map_err(|source| ProviderError::Io {
                path: lock_dir.to_path_buf(),
                source,
            })?;
        }
    }
    let meta = fs::symlink_metadata(lock_dir).map_err(|source| ProviderError::Io {
        path: lock_dir.to_path_buf(),
        source,
    })?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(ProviderError::Conflict {
            resource: lock_dir.display().to_string(),
            reason: format!(
                "lock directory `{}` is not a real directory",
                lock_dir.display()
            ),
        });
    }
    #[cfg(unix)]
    if running_as_root && is_default_priv {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != 0 {
            return Err(ProviderError::Conflict {
                resource: lock_dir.display().to_string(),
                reason: format!(
                    "privileged lock directory `{}` is owned by uid {} (expected root uid 0)",
                    lock_dir.display(),
                    meta.uid()
                ),
            });
        }
        let _ = fs::set_permissions(lock_dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Per-lock-directory advisory control file held via kernel `File::lock()` to
/// serialize all lock inspections, stale-holder reclamations, atomic
/// publications, and releases across processes without ever being unlinked.
const LOCK_CTL_FILENAME: &str = ".lock-ctl.flock";

fn in_process_lock_dir_mutex() -> &'static Mutex<()> {
    static MUTEX: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    MUTEX.get_or_init(|| Mutex::new(()))
}

struct LockDirMutexGuard {
    _file: fs::File,
    _in_proc: std::sync::MutexGuard<'static, ()>,
}

fn acquire_lock_dir_mutex(lock_dir: &Path) -> Result<LockDirMutexGuard, ProviderError> {
    let in_proc = in_process_lock_dir_mutex()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    ensure_lock_dir(lock_dir)?;
    let ctl_path = lock_dir.join(LOCK_CTL_FILENAME);
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(&ctl_path).map_err(|source| ProviderError::Io {
        path: ctl_path.clone(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| ProviderError::Io {
        path: ctl_path.clone(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(ProviderError::Conflict {
            resource: ctl_path.display().to_string(),
            reason: format!(
                "lock control file `{}` is not a regular file",
                ctl_path.display()
            ),
        });
    }
    file.lock().map_err(|source| ProviderError::Io {
        path: ctl_path,
        source,
    })?;
    Ok(LockDirMutexGuard {
        _file: file,
        _in_proc: in_proc,
    })
}

/// Atomically publish complete serialized lock state to `lock_path` via a
/// same-directory temporary file (`O_CREAT | O_EXCL`, `0o600`), `sync_all()`,
/// and `rename()`, ensuring a crash can never leave an empty or partial lockfile.
fn write_lockfile_atomic(
    lock_dir: &Path,
    lock_path: &Path,
    bytes: &[u8],
) -> Result<(), ProviderError> {
    let seq = BARRIER_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = lock_dir.join(format!(".tmp-{}-{seq}.lock", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path).map_err(|source| ProviderError::Io {
        path: tmp_path.clone(),
        source,
    })?;
    if let Err(source) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(ProviderError::Io {
            path: tmp_path,
            source,
        });
    }
    drop(file);
    if let Err(source) = fs::rename(&tmp_path, lock_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ProviderError::Io {
            path: lock_path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Directly acquire `<lock_dir>/<name>.lock` under a kernel-serialized
/// directory lock (`.lock-ctl.flock`) and publish the full JSON record
/// atomically via temp-file + `sync_all()` + `rename()`, reclaiming only
/// provably dead holders without any concurrent-reclamation race.
pub fn lock_file_acquire_direct(
    lock_dir: &Path,
    name: &str,
    run_id: &str,
    holder_pid: u32,
) -> Result<PathBuf, ProviderError> {
    validate_lock_name(name)?;
    if holder_pid == 0 {
        return Err(invalid_input("lock.holder_pid", "holder_pid must be > 0"));
    }
    let _dir_guard = acquire_lock_dir_mutex(lock_dir)?;
    let lock_path = lock_dir.join(format!("{name}.lock"));
    let caller_ticks = read_proc_start_ticks(holder_pid);

    match read_lockfile_nofollow(&lock_path) {
        Ok(text) => {
            if let Ok(existing) = serde_json::from_str::<PrefixLockRecord>(&text) {
                if !is_holder_stale_for_caller(
                    existing.pid,
                    existing.proc_start_ticks,
                    holder_pid,
                    caller_ticks,
                ) {
                    return Err(ProviderError::Conflict {
                        resource: name.to_owned(),
                        reason: format!(
                            "lock `{name}` is already owned by active run `{}` (pid {}, lockfile `{}`); choose a distinct `--prefix` or wait for that run to finish",
                            existing.run_id,
                            existing.pid,
                            lock_path.display()
                        ),
                    });
                }
            } else {
                return Err(ProviderError::Conflict {
                    resource: name.to_owned(),
                    reason: format!(
                        "lock `{name}` lockfile `{}` already exists and cannot be verified as stale",
                        lock_path.display()
                    ),
                });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ProviderError::Io {
                path: lock_path,
                source,
            });
        }
    }

    let record = PrefixLockRecord {
        prefix: name.to_owned(),
        run_id: run_id.to_owned(),
        pid: holder_pid,
        proc_start_ticks: caller_ticks,
    };
    let bytes = serde_json::to_vec(&record).map_err(|e| ProviderError::Telemetry {
        reason: format!("serialize lock record: {e}"),
    })?;
    write_lockfile_atomic(lock_dir, &lock_path, &bytes)?;
    Ok(lock_path)
}

/// Directly release `<lock_dir>/<name>.lock` under the kernel-serialized
/// directory lock if owned by `(holder_pid, expected_run_id)` or by a provably
/// dead PID incarnation.
pub fn lock_file_release_direct(
    lock_dir: &Path,
    name: &str,
    expected_run_id: Option<&str>,
    holder_pid: u32,
) -> Result<(), ProviderError> {
    validate_lock_name(name)?;
    if fs::symlink_metadata(lock_dir).is_err() {
        return Ok(());
    }
    let _dir_guard = acquire_lock_dir_mutex(lock_dir)?;
    let lock_path = lock_dir.join(format!("{name}.lock"));
    let caller_ticks = read_proc_start_ticks(holder_pid);
    if let Ok(text) = read_lockfile_nofollow(&lock_path)
        && let Ok(existing) = serde_json::from_str::<PrefixLockRecord>(&text)
    {
        let stale_dead = is_holder_stale_for_caller(
            existing.pid,
            existing.proc_start_ticks,
            holder_pid,
            caller_ticks,
        );
        let owned_by_caller = !stale_dead
            && existing.pid == holder_pid
            && expected_run_id.is_none_or(|rid| existing.run_id == rid);
        if owned_by_caller || stale_dead {
            let _ = fs::remove_file(&lock_path);
        }
    }
    Ok(())
}

/// Directly verify under the kernel-serialized directory lock that
/// `<lock_dir>/<name>.lock` is either absent, held by a provably dead PID
/// incarnation, or held by `(holder_pid, expected_run_id)`.
pub fn lock_file_verify_direct(
    lock_dir: &Path,
    name: &str,
    expected_run_id: Option<&str>,
    holder_pid: u32,
    owned_by_self_in_process: bool,
) -> Result<(), ProviderError> {
    validate_lock_name(name)?;
    if fs::symlink_metadata(lock_dir).is_err() {
        return Ok(());
    }
    let _dir_guard = acquire_lock_dir_mutex(lock_dir)?;
    let lock_path = lock_dir.join(format!("{name}.lock"));
    let caller_ticks = read_proc_start_ticks(holder_pid);
    let raw = match read_lockfile_nofollow(&lock_path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(ProviderError::Io {
                path: lock_path,
                source,
            });
        }
    };
    let Ok(existing) = serde_json::from_str::<PrefixLockRecord>(&raw) else {
        return Err(ProviderError::Conflict {
            resource: name.to_owned(),
            reason: format!(
                "refusing operation on `{name}`: lockfile `{}` could not be parsed",
                lock_path.display()
            ),
        });
    };
    if is_holder_stale_for_caller(
        existing.pid,
        existing.proc_start_ticks,
        holder_pid,
        caller_ticks,
    ) {
        return Ok(());
    }
    if existing.pid != holder_pid {
        return Err(ProviderError::Conflict {
            resource: name.to_owned(),
            reason: format!(
                "refusing operation on `{name}`: owned by active run `{}` (pid {})",
                existing.run_id, existing.pid
            ),
        });
    }
    match expected_run_id {
        Some(rid) if existing.run_id == rid => Ok(()),
        Some(rid) => Err(ProviderError::Conflict {
            resource: name.to_owned(),
            reason: format!(
                "refusing operation on `{name}` for run `{rid}`: owned by active run `{}`",
                existing.run_id
            ),
        }),
        None => {
            if owned_by_self_in_process {
                Ok(())
            } else {
                Err(ProviderError::Conflict {
                    resource: name.to_owned(),
                    reason: format!(
                        "refusing operation on `{name}`: owned by another active in-process run `{}`",
                        existing.run_id
                    ),
                })
            }
        }
    }
}

/// One active holder in `<lock_dir>/__host_sysctls__.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HostSysctlHolder {
    run_id: String,
    pid: u32,
    #[serde(default)]
    proc_start_ticks: Option<u64>,
    exclusive: bool,
    /// Original host-scoped sysctl defaults snapshotted by this exclusive
    /// writer prior to applying overrides. Promoted into `dirty_host_sysctls`
    /// if the writer process dies before completing restoration.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pending_host_originals: BTreeMap<String, String>,
}

/// Readers-writer state atomically stored in `<lock_dir>/__host_sysctls__.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
struct HostSysctlLockState {
    holders: Vec<HostSysctlHolder>,
    /// Host-scoped sysctls whose restoration failed (or whose exclusive writer
    /// crashed before completing restoration), mapping `key -> original_value`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    dirty_host_sysctls: BTreeMap<String, String>,
}

fn load_host_sysctl_state(lock_path: &Path) -> Result<HostSysctlLockState, ProviderError> {
    match read_lockfile_nofollow(lock_path) {
        Ok(text) => serde_json::from_str::<HostSysctlLockState>(&text).map_err(|_| {
            ProviderError::Conflict {
                resource: HOST_SYSCTL_LOCK_NAME.to_owned(),
                reason: format!(
                    "host sysctl lockfile `{}` could not be parsed",
                    lock_path.display()
                ),
            }
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HostSysctlLockState::default()),
        Err(source) => Err(ProviderError::Io {
            path: lock_path.to_path_buf(),
            source,
        }),
    }
}

fn save_or_remove_host_sysctl_state(
    lock_dir: &Path,
    lock_path: &Path,
    state: &HostSysctlLockState,
) -> Result<(), ProviderError> {
    if state.holders.is_empty() && state.dirty_host_sysctls.is_empty() {
        match fs::remove_file(lock_path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(source) => {
                return Err(ProviderError::Io {
                    path: lock_path.to_path_buf(),
                    source,
                });
            }
        }
    }
    let bytes = serde_json::to_vec(state).map_err(|e| ProviderError::Telemetry {
        reason: format!("serialize host sysctl lock state: {e}"),
    })?;
    write_lockfile_atomic(lock_dir, lock_path, &bytes)
}

/// Remove provably dead holders (including same-PID Linux PID-reuse
/// incarnations whose `proc_start_ticks` differs from the caller's live
/// `/proc/<pid>/stat` start ticks) and promote any `pending_host_originals`
/// from crashed exclusive writers into `dirty_host_sysctls` (preserving
/// earliest recorded original defaults). Returns `true` if any holder was pruned.
fn prune_dead_host_holders(state: &mut HostSysctlLockState, caller_pid: u32) -> bool {
    let caller_ticks = read_proc_start_ticks(caller_pid);
    let mut kept = Vec::with_capacity(state.holders.len());
    let mut pruned_any = false;
    for holder in state.holders.drain(..) {
        if is_holder_stale_for_caller(
            holder.pid,
            holder.proc_start_ticks,
            caller_pid,
            caller_ticks,
        ) {
            pruned_any = true;
            for (k, orig) in holder.pending_host_originals {
                state.dirty_host_sysctls.entry(k).or_insert(orig);
            }
        } else {
            kept.push(holder);
        }
    }
    state.holders = kept;
    pruned_any
}

fn format_dirty_host_summary(dirty: &BTreeMap<String, String>) -> String {
    dirty
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Inspect any outstanding dirty host-scoped sysctl recovery records in
/// `lock_dir` (including promoting crashed dead-writer records).
pub fn inspect_dirty_host_sysctls(
    lock_dir: &Path,
) -> Result<BTreeMap<String, String>, ProviderError> {
    if fs::symlink_metadata(lock_dir).is_err() {
        return Ok(BTreeMap::new());
    }
    let _dir_guard = acquire_lock_dir_mutex(lock_dir)?;
    let lock_path = lock_dir.join(format!("{HOST_SYSCTL_LOCK_NAME}.lock"));
    let mut state = load_host_sysctl_state(&lock_path)?;
    if prune_dead_host_holders(&mut state, std::process::id()) {
        save_or_remove_host_sysctl_state(lock_dir, &lock_path, &state)?;
    }
    Ok(state.dirty_host_sysctls)
}

/// Directly acquire a [`HostSysctlLockMode::Shared`] or
/// [`HostSysctlLockMode::Exclusive`] lease on `<lock_dir>/__host_sysctls__.lock`
/// under `.lock-ctl.flock` with crash-safe atomic publishing.
///
/// Refuses BOTH shared and exclusive leases with [`ProviderError::Conflict`]
/// while any unrecovered `dirty_host_sysctls` record is outstanding.
pub fn host_sysctl_lock_acquire_direct(
    lock_dir: &Path,
    mode: HostSysctlLockMode,
    run_id: &str,
    holder_pid: u32,
) -> Result<PathBuf, ProviderError> {
    if holder_pid == 0 {
        return Err(invalid_input("lock.holder_pid", "holder_pid must be > 0"));
    }
    let _dir_guard = acquire_lock_dir_mutex(lock_dir)?;
    let lock_path = lock_dir.join(format!("{HOST_SYSCTL_LOCK_NAME}.lock"));

    let mut state = load_host_sysctl_state(&lock_path)?;
    let pruned = prune_dead_host_holders(&mut state, holder_pid);

    if !state.dirty_host_sysctls.is_empty() {
        if pruned {
            save_or_remove_host_sysctl_state(lock_dir, &lock_path, &state)?;
        }
        return Err(ProviderError::Conflict {
            resource: HOST_SYSCTL_LOCK_NAME.to_owned(),
            reason: format!(
                "cannot acquire host-sysctl lease for `{run_id}`: prior host-scoped sysctl restoration failed and recovery is pending for [{}]",
                format_dirty_host_summary(&state.dirty_host_sysctls)
            ),
        });
    }

    match mode {
        HostSysctlLockMode::Exclusive => {
            if let Some(active) = state.holders.first() {
                let kind = if active.exclusive {
                    "exclusive host-sysctl writer"
                } else {
                    "shared baseline/netns-only reader"
                };
                return Err(ProviderError::Conflict {
                    resource: HOST_SYSCTL_LOCK_NAME.to_owned(),
                    reason: format!(
                        "cannot acquire exclusive host-sysctl lease for `{run_id}`: active {kind} `{}` (pid {}) holds host sysctl lease",
                        active.run_id, active.pid
                    ),
                });
            }
        }
        HostSysctlLockMode::Shared => {
            if let Some(writer) = state.holders.iter().find(|h| h.exclusive) {
                return Err(ProviderError::Conflict {
                    resource: HOST_SYSCTL_LOCK_NAME.to_owned(),
                    reason: format!(
                        "cannot acquire shared host-defaults lease for `{run_id}`: active host-sysctl writer `{}` (pid {}) is overriding host sysctls",
                        writer.run_id, writer.pid
                    ),
                });
            }
        }
    }

    state.holders.push(HostSysctlHolder {
        run_id: run_id.to_owned(),
        pid: holder_pid,
        proc_start_ticks: read_proc_start_ticks(holder_pid),
        exclusive: mode == HostSysctlLockMode::Exclusive,
        pending_host_originals: BTreeMap::new(),
    });
    save_or_remove_host_sysctl_state(lock_dir, &lock_path, &state)?;
    Ok(lock_path)
}

/// Record snapshotted original host-scoped sysctl values onto the active
/// exclusive holder `(holder_pid, run_id)` before applying overrides so an
/// abrupt crash preserves recovery state.
pub fn host_sysctl_lock_record_originals_direct(
    lock_dir: &Path,
    run_id: &str,
    holder_pid: u32,
    originals: &BTreeMap<String, String>,
) -> Result<(), ProviderError> {
    if originals.is_empty() {
        return Ok(());
    }
    let _dir_guard = acquire_lock_dir_mutex(lock_dir)?;
    let lock_path = lock_dir.join(format!("{HOST_SYSCTL_LOCK_NAME}.lock"));
    let mut state = load_host_sysctl_state(&lock_path)?;
    let Some(holder) = state
        .holders
        .iter_mut()
        .find(|h| h.pid == holder_pid && h.run_id == run_id && h.exclusive)
    else {
        return Err(ProviderError::Conflict {
            resource: HOST_SYSCTL_LOCK_NAME.to_owned(),
            reason: format!(
                "cannot record host sysctl originals: active exclusive lease `{run_id}` (pid {holder_pid}) not found"
            ),
        });
    };
    for (k, orig) in originals {
        holder
            .pending_host_originals
            .entry(k.clone())
            .or_insert_with(|| orig.clone());
    }
    save_or_remove_host_sysctl_state(lock_dir, &lock_path, &state)
}

/// Directly release a shared or exclusive host-sysctl lease owned by
/// `(holder_pid, run_id)` under `.lock-ctl.flock` without dirty entries.
pub fn host_sysctl_lock_release_direct(
    lock_dir: &Path,
    run_id: &str,
    holder_pid: u32,
) -> Result<(), ProviderError> {
    host_sysctl_lock_release_with_dirty_direct(lock_dir, run_id, holder_pid, &BTreeMap::new())
}

/// Directly release a shared or exclusive host-sysctl lease owned by
/// `(holder_pid, run_id)` under `.lock-ctl.flock`, merging any unrecovered
/// `dirty_host_sysctls` into the persistent recovery record so subsequent
/// trials cannot proceed until restoration succeeds.
pub fn host_sysctl_lock_release_with_dirty_direct(
    lock_dir: &Path,
    run_id: &str,
    holder_pid: u32,
    dirty_host_sysctls: &BTreeMap<String, String>,
) -> Result<(), ProviderError> {
    if fs::symlink_metadata(lock_dir).is_err() {
        return Ok(());
    }
    let _dir_guard = acquire_lock_dir_mutex(lock_dir)?;
    let lock_path = lock_dir.join(format!("{HOST_SYSCTL_LOCK_NAME}.lock"));
    let Ok(mut state) = load_host_sysctl_state(&lock_path) else {
        return Ok(());
    };
    let _ = prune_dead_host_holders(&mut state, holder_pid);
    state
        .holders
        .retain(|h| !(h.pid == holder_pid && h.run_id == run_id));
    for (k, orig) in dirty_host_sysctls {
        state
            .dirty_host_sysctls
            .entry(k.clone())
            .or_insert_with(|| orig.clone());
    }
    let _ = save_or_remove_host_sysctl_state(lock_dir, &lock_path, &state);
    Ok(())
}

/// Exclusively claim recovery ownership of any outstanding `dirty_host_sysctls`
/// in `lock_dir`. Returns an empty map immediately if no dirty records exist.
pub fn host_sysctl_lock_begin_recovery_direct(
    lock_dir: &Path,
    run_id: &str,
    holder_pid: u32,
) -> Result<BTreeMap<String, String>, ProviderError> {
    if holder_pid == 0 {
        return Err(invalid_input("lock.holder_pid", "holder_pid must be > 0"));
    }
    if fs::symlink_metadata(lock_dir).is_err() {
        return Ok(BTreeMap::new());
    }
    let _dir_guard = acquire_lock_dir_mutex(lock_dir)?;
    let lock_path = lock_dir.join(format!("{HOST_SYSCTL_LOCK_NAME}.lock"));
    let mut state = load_host_sysctl_state(&lock_path)?;
    let pruned = prune_dead_host_holders(&mut state, holder_pid);
    if state.dirty_host_sysctls.is_empty() {
        if pruned {
            save_or_remove_host_sysctl_state(lock_dir, &lock_path, &state)?;
        }
        return Ok(BTreeMap::new());
    }
    if let Some(active) = state.holders.first() {
        if pruned {
            save_or_remove_host_sysctl_state(lock_dir, &lock_path, &state)?;
        }
        return Err(ProviderError::Conflict {
            resource: HOST_SYSCTL_LOCK_NAME.to_owned(),
            reason: format!(
                "cannot recover dirty host sysctls [{}]: active holder `{}` (pid {}) holds host sysctl lease",
                format_dirty_host_summary(&state.dirty_host_sysctls),
                active.run_id,
                active.pid
            ),
        });
    }
    state.holders.push(HostSysctlHolder {
        run_id: run_id.to_owned(),
        pid: holder_pid,
        proc_start_ticks: read_proc_start_ticks(holder_pid),
        exclusive: true,
        pending_host_originals: BTreeMap::new(),
    });
    save_or_remove_host_sysctl_state(lock_dir, &lock_path, &state)?;
    Ok(state.dirty_host_sysctls)
}

/// Complete a recovery attempt, clearing ONLY `recovered_keys` from
/// `dirty_host_sysctls` and releasing the exclusive recovery holder
/// `(holder_pid, run_id)`. Propagates any I/O or unlink error so callers never
/// observe false success when final state persistence fails.
pub fn host_sysctl_lock_finish_recovery_direct(
    lock_dir: &Path,
    run_id: &str,
    holder_pid: u32,
    recovered_keys: &[String],
) -> Result<(), ProviderError> {
    if fs::symlink_metadata(lock_dir).is_err() {
        return Ok(());
    }
    let _dir_guard = acquire_lock_dir_mutex(lock_dir)?;
    let lock_path = lock_dir.join(format!("{HOST_SYSCTL_LOCK_NAME}.lock"));
    let mut state = load_host_sysctl_state(&lock_path)?;
    for key in recovered_keys {
        state.dirty_host_sysctls.remove(key);
    }
    state
        .holders
        .retain(|h| !(h.pid == holder_pid && h.run_id == run_id));
    save_or_remove_host_sysctl_state(lock_dir, &lock_path, &state)
}

/// Attempt to restore every outstanding dirty host-scoped sysctl recorded in
/// `lock_dir` back to its preserved original default value.
///
/// - Returns `Ok(0)` immediately if no dirty recovery record is present.
/// - Returns `Ok(n)` ONLY after all `n` dirty keys were restored AND the
///   updated recovery record was persisted/removed cleanly.
/// - Returns `Err(ProviderError::Conflict)` if any dirty key fails to restore,
///   or propagates any persistence/unlink error from finalizing the recovery
///   record.
pub fn recover_dirty_host_sysctls<R: CommandRunner + ?Sized>(
    runner: &R,
    use_sudo: bool,
    lock_dir: &Path,
    use_sudo_lock_helper: bool,
) -> Result<usize, ProviderError> {
    let recovery_run_id = format!(
        "recover-{}",
        BARRIER_DIR_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let pid = std::process::id();
    let dirty =
        host_sysctl_lock_begin_recovery(lock_dir, &recovery_run_id, pid, use_sudo_lock_helper)?;
    if dirty.is_empty() {
        return Ok(0);
    }

    let mut recovered = Vec::new();
    let mut still_dirty = Vec::new();
    for (key, orig) in &dirty {
        match write_sysctl_value(runner, use_sudo, "", SysctlScope::Host, key, orig) {
            Ok(()) => recovered.push(key.clone()),
            Err(err) => {
                // If an unwritable/read-only key was recorded (e.g. via a crash
                // after snapshotting `pending_host_originals`) and its live
                // value already equals the saved original, clear it cleanly.
                let unchanged = read_sysctl_value(runner, use_sudo, "", SysctlScope::Host, key)
                    .is_ok_and(|current| current == *orig);
                if unchanged {
                    recovered.push(key.clone());
                } else {
                    still_dirty.push(format!("{key}={orig}: {err}"));
                }
            }
        }
    }
    let finish_res = host_sysctl_lock_finish_recovery(
        lock_dir,
        &recovery_run_id,
        pid,
        &recovered,
        use_sudo_lock_helper,
    );

    if still_dirty.is_empty() {
        finish_res?;
        Ok(recovered.len())
    } else {
        let finish_note = match finish_res {
            Ok(()) => String::new(),
            Err(err) => format!("; additionally failed to persist recovery state: {err}"),
        };
        Err(ProviderError::Conflict {
            resource: HOST_SYSCTL_LOCK_NAME.to_owned(),
            reason: format!(
                "prior host-scoped sysctl restoration failed and recovery failed for {} key(s) ({}){finish_note}; refusing subsequent trials until host defaults are restored",
                still_dirty.len(),
                still_dirty.join("; ")
            ),
        })
    }
}

fn resolve_lock_helper_exe() -> PathBuf {
    std::env::current_exe()
        .ok()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "cargo-tokio-tune" || n == "cargo-tokio-tune.exe")
        })
        .unwrap_or_else(|| PathBuf::from("cargo-tokio-tune"))
}

/// Convert an absolute helper/binary path located inside the current working
/// directory into a CWD-relative `./...` path so dropped-privilege workloads
/// (such as UID `65534:65534` under non-root `--sudo`) can execute it via the
/// inherited CWD file descriptor without traversing restrictive ancestor home
/// directories (for example, Ubuntu 24.04's `0750` `/home/<user>`).
#[must_use]
pub fn relativize_path_for_workload_uid(path: &Path) -> PathBuf {
    if !path.is_absolute() {
        return path.to_path_buf();
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Ok(rel) = path.strip_prefix(&cwd)
            && !rel.as_os_str().is_empty()
        {
            return Path::new(".").join(rel);
        }
        if let (Ok(canon_cwd), Ok(canon_path)) = (fs::canonicalize(&cwd), fs::canonicalize(path))
            && let Ok(rel) = canon_path.strip_prefix(&canon_cwd)
            && !rel.as_os_str().is_empty()
        {
            return Path::new(".").join(rel);
        }
    }
    path.to_path_buf()
}

fn run_sudo_lock_helper(
    action: &str,
    lock_dir: &Path,
    name: &str,
    run_id: Option<&str>,
    holder_pid: u32,
    owned_by_self_in_process: bool,
) -> Result<(), ProviderError> {
    run_sudo_lock_helper_with_runner(
        &SystemCommandRunner,
        action,
        lock_dir,
        name,
        run_id,
        holder_pid,
        owned_by_self_in_process,
    )
}

struct SudoLockHelperReq<'a> {
    action: &'a str,
    lock_dir: &'a Path,
    name: &'a str,
    run_id: Option<&'a str>,
    holder_pid: u32,
    owned_by_self_in_process: bool,
    dirty_json: Option<&'a str>,
}

fn run_sudo_lock_helper_with_payload(
    runner: &dyn CommandRunner,
    req_info: &SudoLockHelperReq<'_>,
) -> Result<String, ProviderError> {
    let exe = resolve_lock_helper_exe();
    let mut args = vec![
        "-n".to_owned(),
        exe.display().to_string(),
        "__internal-lock".to_owned(),
        req_info.action.to_owned(),
        "--lock-dir".to_owned(),
        req_info.lock_dir.display().to_string(),
        "--name".to_owned(),
        req_info.name.to_owned(),
        "--holder-pid".to_owned(),
        req_info.holder_pid.to_string(),
    ];
    if let Some(rid) = req_info.run_id {
        args.push("--run-id".to_owned());
        args.push(rid.to_owned());
    }
    if req_info.owned_by_self_in_process {
        args.push("--owned-in-process".to_owned());
    }
    if let Some(payload) = req_info.dirty_json {
        args.push("--dirty-json".to_owned());
        args.push(payload.to_owned());
    }
    let req = ExecRequest::new("sudo")
        .args(args)
        .timeout(Duration::from_secs(10));
    let out = runner.run(&req)?;
    if out.is_success() {
        return Ok(out.stdout);
    }
    let stderr = out.stderr.trim();
    if let Some(reason) = stderr.strip_prefix("LOCK_CONFLICT:") {
        return Err(ProviderError::Conflict {
            resource: req_info.name.to_owned(),
            reason: reason.trim().to_owned(),
        });
    }
    if stderr.contains("provider resource conflict") {
        return Err(ProviderError::Conflict {
            resource: req_info.name.to_owned(),
            reason: stderr.to_owned(),
        });
    }
    Err(ProviderError::CommandFailed {
        program: req.program,
        args: req.args,
        exit_code: out.exit_code,
        stderr: stderr.to_owned(),
    })
}

/// Runner-injectable variant of the privileged `sudo -n cargo-tokio-tune __internal-lock`
/// lock helper used by non-root `--sudo` runs and deterministic unit tests.
pub fn run_sudo_lock_helper_with_runner(
    runner: &dyn CommandRunner,
    action: &str,
    lock_dir: &Path,
    name: &str,
    run_id: Option<&str>,
    holder_pid: u32,
    owned_by_self_in_process: bool,
) -> Result<(), ProviderError> {
    run_sudo_lock_helper_with_payload(
        runner,
        &SudoLockHelperReq {
            action,
            lock_dir,
            name,
            run_id,
            holder_pid,
            owned_by_self_in_process,
            dirty_json: None,
        },
    )
    .map(|_| ())
}

fn lock_file_acquire(
    lock_dir: &Path,
    name: &str,
    run_id: &str,
    holder_pid: u32,
    use_sudo_helper: bool,
) -> Result<PathBuf, ProviderError> {
    if use_sudo_helper {
        run_sudo_lock_helper("acquire", lock_dir, name, Some(run_id), holder_pid, false)?;
        Ok(lock_dir.join(format!("{name}.lock")))
    } else {
        lock_file_acquire_direct(lock_dir, name, run_id, holder_pid)
    }
}

fn lock_file_release(
    lock_dir: &Path,
    name: &str,
    expected_run_id: Option<&str>,
    holder_pid: u32,
    use_sudo_helper: bool,
) {
    if use_sudo_helper {
        let _ = run_sudo_lock_helper(
            "release",
            lock_dir,
            name,
            expected_run_id,
            holder_pid,
            false,
        );
    } else {
        let _ = lock_file_release_direct(lock_dir, name, expected_run_id, holder_pid);
    }
}

fn lock_file_verify(
    lock_dir: &Path,
    name: &str,
    expected_run_id: Option<&str>,
    holder_pid: u32,
    owned_by_self_in_process: bool,
    use_sudo_helper: bool,
) -> Result<(), ProviderError> {
    if use_sudo_helper {
        run_sudo_lock_helper(
            "verify",
            lock_dir,
            name,
            expected_run_id,
            holder_pid,
            owned_by_self_in_process,
        )
    } else {
        lock_file_verify_direct(
            lock_dir,
            name,
            expected_run_id,
            holder_pid,
            owned_by_self_in_process,
        )
    }
}

fn host_sysctl_lock_acquire(
    lock_dir: &Path,
    mode: HostSysctlLockMode,
    run_id: &str,
    holder_pid: u32,
    use_sudo_helper: bool,
) -> Result<PathBuf, ProviderError> {
    if use_sudo_helper {
        let action = match mode {
            HostSysctlLockMode::Shared => "host-acquire-shared",
            HostSysctlLockMode::Exclusive => "host-acquire-exclusive",
        };
        run_sudo_lock_helper(
            action,
            lock_dir,
            HOST_SYSCTL_LOCK_NAME,
            Some(run_id),
            holder_pid,
            false,
        )?;
        Ok(lock_dir.join(format!("{HOST_SYSCTL_LOCK_NAME}.lock")))
    } else {
        host_sysctl_lock_acquire_direct(lock_dir, mode, run_id, holder_pid)
    }
}

fn host_sysctl_lock_record_originals(
    lock_dir: &Path,
    run_id: &str,
    holder_pid: u32,
    originals: &BTreeMap<String, String>,
    use_sudo_helper: bool,
) -> Result<(), ProviderError> {
    if use_sudo_helper {
        let payload = serde_json::to_string(originals).map_err(|e| ProviderError::Telemetry {
            reason: format!("serialize host sysctl originals: {e}"),
        })?;
        run_sudo_lock_helper_with_payload(
            &SystemCommandRunner,
            &SudoLockHelperReq {
                action: "host-record-originals",
                lock_dir,
                name: HOST_SYSCTL_LOCK_NAME,
                run_id: Some(run_id),
                holder_pid,
                owned_by_self_in_process: false,
                dirty_json: Some(&payload),
            },
        )?;
        Ok(())
    } else {
        host_sysctl_lock_record_originals_direct(lock_dir, run_id, holder_pid, originals)
    }
}

fn host_sysctl_lock_release_with_dirty(
    lock_dir: &Path,
    run_id: &str,
    holder_pid: u32,
    dirty_host_sysctls: &BTreeMap<String, String>,
    use_sudo_helper: bool,
) {
    if use_sudo_helper {
        let payload = (!dirty_host_sysctls.is_empty())
            .then(|| serde_json::to_string(dirty_host_sysctls).ok())
            .flatten();
        let _ = run_sudo_lock_helper_with_payload(
            &SystemCommandRunner,
            &SudoLockHelperReq {
                action: "host-release",
                lock_dir,
                name: HOST_SYSCTL_LOCK_NAME,
                run_id: Some(run_id),
                holder_pid,
                owned_by_self_in_process: false,
                dirty_json: payload.as_deref(),
            },
        );
    } else {
        let _ = host_sysctl_lock_release_with_dirty_direct(
            lock_dir,
            run_id,
            holder_pid,
            dirty_host_sysctls,
        );
    }
}

fn host_sysctl_lock_begin_recovery(
    lock_dir: &Path,
    run_id: &str,
    holder_pid: u32,
    use_sudo_helper: bool,
) -> Result<BTreeMap<String, String>, ProviderError> {
    if use_sudo_helper {
        let stdout = run_sudo_lock_helper_with_payload(
            &SystemCommandRunner,
            &SudoLockHelperReq {
                action: "host-begin-recovery",
                lock_dir,
                name: HOST_SYSCTL_LOCK_NAME,
                run_id: Some(run_id),
                holder_pid,
                owned_by_self_in_process: false,
                dirty_json: None,
            },
        )?;
        let trimmed = stdout.trim();
        if trimmed.is_empty() {
            return Ok(BTreeMap::new());
        }
        serde_json::from_str::<BTreeMap<String, String>>(trimmed).map_err(|e| {
            ProviderError::Telemetry {
                reason: format!("invalid JSON from `__internal-lock host-begin-recovery`: {e}"),
            }
        })
    } else {
        host_sysctl_lock_begin_recovery_direct(lock_dir, run_id, holder_pid)
    }
}

fn host_sysctl_lock_finish_recovery(
    lock_dir: &Path,
    run_id: &str,
    holder_pid: u32,
    recovered_keys: &[String],
    use_sudo_helper: bool,
) -> Result<(), ProviderError> {
    if use_sudo_helper {
        let payload =
            serde_json::to_string(recovered_keys).map_err(|e| ProviderError::Telemetry {
                reason: format!("serialize recovered host sysctl keys: {e}"),
            })?;
        run_sudo_lock_helper_with_payload(
            &SystemCommandRunner,
            &SudoLockHelperReq {
                action: "host-finish-recovery",
                lock_dir,
                name: HOST_SYSCTL_LOCK_NAME,
                run_id: Some(run_id),
                holder_pid,
                owned_by_self_in_process: false,
                dirty_json: Some(&payload),
            },
        )?;
        Ok(())
    } else {
        host_sysctl_lock_finish_recovery_direct(lock_dir, run_id, holder_pid, recovered_keys)
    }
}

/// Exclusive RAII ownership lease over a `LocalNetns` prefix (`<lock_dir>/<prefix>.lock`),
/// serializing topology setup, trial execution against an existing topology,
/// and teardown across concurrent processes and in-process callers.
#[derive(Debug)]
pub struct PrefixLease<'a, R: CommandRunner = SystemCommandRunner> {
    provider: &'a LocalNetns<R>,
    prefix: String,
    run_id: String,
    released: bool,
}

impl<R: CommandRunner> PrefixLease<'_, R> {
    /// Prefix protected by this lease.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Run identifier recorded in the lease lockfile.
    #[must_use]
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Explicitly release the prefix lease before drop.
    pub fn release(mut self) {
        self.release_in_place();
    }

    fn release_in_place(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if let Ok(mut map) = self.provider.provisioned_prefixes.lock()
            && map.get(&self.run_id).is_some_and(|p| p == &self.prefix)
        {
            map.remove(&self.run_id);
        }
        self.provider
            .release_prefix_lock(&self.prefix, Some(&self.run_id));
    }
}

impl<R: CommandRunner> Drop for PrefixLease<'_, R> {
    fn drop(&mut self) {
        self.release_in_place();
    }
}

/// Three-namespace Linux single-VM trial provider (`client` ↔ `path` router ↔
/// `server`, `docs/design.md` §8).
#[derive(Debug)]
pub struct LocalNetns<R: CommandRunner = SystemCommandRunner> {
    config: LocalNetnsConfig,
    runner: R,
    use_sudo_lock_helper: bool,
    provisioned_prefixes: Mutex<BTreeMap<String, String>>,
    prefix_owners: Mutex<BTreeMap<String, String>>,
}

impl LocalNetns<SystemCommandRunner> {
    /// Construct a production [`LocalNetns`] backed by [`SystemCommandRunner`].
    ///
    /// When `config.use_sudo` is `true` and the current process is non-root,
    /// lock operations delegate to `sudo -n cargo-tokio-tune __internal-lock`
    /// so non-root `--sudo` runs seamlessly share the root-trusted lock
    /// directory with `sudo cargo-tokio-tune` invocations.
    pub fn new(mut config: LocalNetnsConfig) -> Result<Self, ProviderError> {
        let running_as_root = matches!(detect_current_uid_gid(), Some((0, _)));
        if (running_as_root || config.use_sudo) && config.lock_dir == default_netns_lock_dir() {
            config.lock_dir = default_privileged_lock_dir();
        }
        let use_sudo_lock_helper =
            config.use_sudo && !running_as_root && config.lock_dir == default_privileged_lock_dir();
        let mut provider = Self::with_runner(config, SystemCommandRunner)?;
        provider.use_sudo_lock_helper = use_sudo_lock_helper;
        Ok(provider)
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
        if let WorkloadPrivilegePolicy::DropTo { uid: 0, .. } = config.privilege_policy {
            return Err(invalid_input(
                "local_netns.privilege_policy",
                "DropTo `uid` must be non-zero",
            ));
        }
        Ok(Self {
            config,
            runner,
            use_sudo_lock_helper: false,
            provisioned_prefixes: Mutex::new(BTreeMap::new()),
            prefix_owners: Mutex::new(BTreeMap::new()),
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

    /// Whether lockfile operations delegate to `sudo -n cargo-tokio-tune __internal-lock`.
    #[must_use]
    pub const fn uses_sudo_lock_helper(&self) -> bool {
        self.use_sudo_lock_helper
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

    fn acquire_prefix_lock(&self, prefix: &str, run_id: &str) -> Result<PathBuf, ProviderError> {
        validate_netns_prefix(prefix)?;
        if let Ok(owners) = self.prefix_owners.lock()
            && let Some(active_run) = owners.get(prefix)
        {
            return Err(ProviderError::Conflict {
                resource: prefix.to_owned(),
                reason: format!(
                    "netns prefix `{prefix}` is already owned in-process by active run `{active_run}`; choose a distinct `--prefix` or tear down `{active_run}` first"
                ),
            });
        }

        let lock_path = lock_file_acquire(
            &self.config.lock_dir,
            prefix,
            run_id,
            std::process::id(),
            self.use_sudo_lock_helper,
        )?;
        if let Ok(mut owners) = self.prefix_owners.lock() {
            owners.insert(prefix.to_owned(), run_id.to_owned());
        }
        Ok(lock_path)
    }

    fn release_prefix_lock(&self, prefix: &str, run_id: Option<&str>) {
        if let Ok(mut owners) = self.prefix_owners.lock() {
            match run_id {
                Some(rid) if owners.get(prefix).is_some_and(|cur| cur == rid) => {
                    owners.remove(prefix);
                }
                None => {
                    owners.remove(prefix);
                }
                Some(_) => {}
            }
        }
        lock_file_release(
            &self.config.lock_dir,
            prefix,
            run_id,
            std::process::id(),
            self.use_sudo_lock_helper,
        );
    }

    /// Acquire an exclusive RAII [`PrefixLease`] over `prefix` for `run_id`,
    /// failing with [`ProviderError::Conflict`] if any live run already owns it.
    pub fn acquire_prefix_lease(
        &self,
        prefix: &str,
        run_id: &str,
    ) -> Result<PrefixLease<'_, R>, ProviderError> {
        let _ = self.acquire_prefix_lock(prefix, run_id)?;
        Ok(PrefixLease {
            provider: self,
            prefix: prefix.to_owned(),
            run_id: run_id.to_owned(),
            released: false,
        })
    }

    /// Adopt an already-held prefix lock (acquired by [`Provider::provision`])
    /// into an RAII [`PrefixLease`] that releases the lock when dropped.
    pub fn adopt_prefix_lease(
        &self,
        prefix: &str,
        run_id: &str,
    ) -> Result<PrefixLease<'_, R>, ProviderError> {
        validate_netns_prefix(prefix)?;
        let owned_in_process = self
            .prefix_owners
            .lock()
            .ok()
            .is_some_and(|owners| owners.get(prefix).is_some_and(|cur| cur == run_id));
        if !owned_in_process {
            return Err(ProviderError::Conflict {
                resource: prefix.to_owned(),
                reason: format!("netns prefix `{prefix}` is not currently held by run `{run_id}`"),
            });
        }
        self.verify_teardown_ownership(prefix, Some(run_id))?;
        Ok(PrefixLease {
            provider: self,
            prefix: prefix.to_owned(),
            run_id: run_id.to_owned(),
            released: false,
        })
    }

    /// Attach to an already-provisioned 3-netns topology (e.g., created by
    /// `cargo tokio-tune env setup`) while acquiring an exclusive
    /// [`PrefixLease`] for the entire operation (trial execution and any
    /// requested teardown).
    pub fn attach_existing_topology(
        &self,
        topology: &TopologySpec,
    ) -> Result<(ProvisionedNodes, PrefixLease<'_, R>), ProviderError> {
        topology.validate()?;
        let n = NetnsTopologyNames::from_prefix(&topology.prefix)?;
        let lease = self.acquire_prefix_lease(&topology.prefix, &topology.run_id)?;
        if let Ok(mut map) = self.provisioned_prefixes.lock() {
            map.insert(topology.run_id.clone(), topology.prefix.clone());
        }
        let nodes = ProvisionedNodes {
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
        };
        Ok((nodes, lease))
    }

    /// Ensure an exclusive lock is held for `(prefix, run_id)` before modifying
    /// qdiscs, sysctls, or running a trial: reuses the caller's existing lease
    /// when `self` already owns `(prefix, run_id)`, otherwise acquires a fresh
    /// [`PrefixLease`] for the scope of the trial.
    pub fn ensure_prefix_lease(
        &self,
        prefix: &str,
        run_id: &str,
    ) -> Result<Option<PrefixLease<'_, R>>, ProviderError> {
        validate_netns_prefix(prefix)?;
        let already_owned = self
            .prefix_owners
            .lock()
            .ok()
            .is_some_and(|owners| owners.get(prefix).is_some_and(|cur| cur == run_id));
        if already_owned {
            self.verify_teardown_ownership(prefix, Some(run_id))?;
            Ok(None)
        } else {
            self.acquire_prefix_lease(prefix, run_id).map(Some)
        }
    }

    fn verify_teardown_ownership(
        &self,
        prefix: &str,
        expected_run_id: Option<&str>,
    ) -> Result<(), ProviderError> {
        let owned_by_self = self
            .prefix_owners
            .lock()
            .ok()
            .is_some_and(|owners| owners.contains_key(prefix));
        lock_file_verify(
            &self.config.lock_dir,
            prefix,
            expected_run_id,
            std::process::id(),
            owned_by_self,
            self.use_sudo_lock_helper,
        )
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
    /// idempotently (ignoring already-absent namespaces/devices), refusing to
    /// tear down a prefix actively owned by another live run.
    pub fn teardown_prefix(&self, prefix: &str) -> Result<(), ProviderError> {
        let _ = NetnsTopologyNames::from_prefix(prefix)?;
        let owned_by_self = self
            .prefix_owners
            .lock()
            .ok()
            .is_some_and(|owners| owners.contains_key(prefix));
        if owned_by_self {
            self.verify_teardown_ownership(prefix, None)?;
            self.teardown_prefix_unchecked(prefix)?;
            if let Ok(mut map) = self.provisioned_prefixes.lock() {
                map.retain(|_, p| p != prefix);
            }
            self.release_prefix_lock(prefix, None);
            Ok(())
        } else {
            let _lease = self.acquire_prefix_lease(prefix, "__teardown__")?;
            self.teardown_prefix_unchecked(prefix)?;
            if let Ok(mut map) = self.provisioned_prefixes.lock() {
                map.retain(|_, p| p != prefix);
            }
            Ok(())
        }
    }

    fn teardown_prefix_unchecked(&self, prefix: &str) -> Result<(), ProviderError> {
        let n = NetnsTopologyNames::from_prefix(prefix)?;
        self.teardown_resources(
            &[n.client_veth, n.server_veth],
            &[n.client_ns, n.path_ns, n.server_ns],
        )
    }

    fn teardown_resources(
        &self,
        root_veths: &[String],
        namespaces: &[String],
    ) -> Result<(), ProviderError> {
        for dev in root_veths {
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
        for ns in namespaces {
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
    /// drops root privileges via `setpriv --reuid <uid> --regid <gid>
    /// --clear-groups --no-new-privs --` before launching the workload, pins
    /// execution to `cmd.cpus` (or `node.allowed_cpus`) via `taskset -c`, and
    /// forwards `cmd.env` strictly AFTER privilege drop via
    /// `env -- KEY=VAL ... <program> <args...>` so untrusted environment
    /// variables (such as `LD_PRELOAD` or `PATH`) never taint outer root `ip`,
    /// `sudo`, or `setpriv` wrappers.
    pub fn wrap_node_exec(
        &self,
        node: &NodeHandle,
        cmd: &ExecRequest,
    ) -> Result<ExecRequest, ProviderError> {
        self.wrap_node_exec_with_ids(node, cmd, detect_current_uid_gid(), detect_sudo_uid_gid())
    }

    /// Deterministic variant of [`Self::wrap_node_exec`] accepting explicit
    /// `(current_uid_gid, sudo_uid_gid)` readings for unit testing privileged
    /// (UID 0) and non-root wrapping behavior.
    pub fn wrap_node_exec_with_ids(
        &self,
        node: &NodeHandle,
        cmd: &ExecRequest,
        current_uid_gid: Option<(u32, u32)>,
        sudo_uid_gid: Option<(u32, u32)>,
    ) -> Result<ExecRequest, ProviderError> {
        cmd.validate()?;
        if let Some(ref ns) = node.namespace {
            validate_netns_name(ns)?;
        }
        let effective_cpus =
            cmd.cpus.as_deref().filter(|c| !c.is_empty()).or_else(|| {
                (!node.allowed_cpus.is_empty()).then_some(node.allowed_cpus.as_slice())
            });

        let needs_priv_drop = node.namespace.is_some() || matches!(current_uid_gid, Some((0, _)));
        let drop_to = if needs_priv_drop {
            resolve_workload_uid_gid_for_mode(
                self.config.privilege_policy,
                current_uid_gid,
                sudo_uid_gid,
                self.config.use_sudo,
            )?
        } else {
            None
        };

        let mut program = cmd.program.clone();
        let mut inner_args: Vec<String> = cmd.args.clone();

        // Whenever crossing a namespace or privilege boundary (`ip netns exec`,
        // `sudo -n`, or `setpriv`):
        // 1. Clear the ambient controller environment (`wrapped.clear_env = true`)
        //    so root/controller secrets (tokens, credential paths) never leak
        //    into either the wrapper or the dropped-privilege workload.
        // 2. Construct the workload environment explicitly strictly AFTER
        //    `setpriv` via `env -i -- PATH=... KEY=VAL ... <program> <args...>`
        //    so config-controlled `cmd.env` (e.g., `LD_PRELOAD`, `PATH`) never
        //    taints outer privileged wrappers and no inherited variables survive.
        let crossing_boundary = node.namespace.is_some() || drop_to.is_some();
        if crossing_boundary {
            if program.contains('=') {
                return Err(invalid_input(
                    "exec.program",
                    format!(
                        "program `{program}` must not contain `=` when forwarding env via `env -i --`"
                    ),
                ));
            }
            let mut env_args = Vec::with_capacity(cmd.env.len() + inner_args.len() + 4);
            env_args.push("-i".to_owned());
            env_args.push("--".to_owned());
            if !cmd.env.contains_key("PATH") {
                env_args.push(format!("PATH={TRUSTED_WRAPPER_PATH}"));
            }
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

        // Drop privileges immediately after entering the network + PID
        // namespaces (or when invoked directly as UID 0) so config-controlled
        // workloads never execute as host root.
        if let Some((uid, gid)) = drop_to {
            let mut setpriv_args = Vec::with_capacity(inner_args.len() + 8);
            setpriv_args.push("--reuid".to_owned());
            setpriv_args.push(uid.to_string());
            setpriv_args.push("--regid".to_owned());
            setpriv_args.push(gid.to_string());
            setpriv_args.push("--clear-groups".to_owned());
            setpriv_args.push("--no-new-privs".to_owned());
            setpriv_args.push("--".to_owned());
            setpriv_args.push(program);
            setpriv_args.extend(inner_args);
            program = "setpriv".to_owned();
            inner_args = setpriv_args;
        }

        // Isolate netns-executed workloads inside a fresh PID namespace with a
        // private `/proc` and `--kill-child`: workloads can never see, trace,
        // or SIGKILL the host controller (preserving `SysctlTransaction`
        // restoration), and every descendant dies atomically when `unshare` exits.
        if node.namespace.is_some() {
            let mut unshare_args = Vec::with_capacity(inner_args.len() + 6);
            unshare_args.push("--pid".to_owned());
            unshare_args.push("--fork".to_owned());
            unshare_args.push("--mount-proc".to_owned());
            unshare_args.push("--kill-child".to_owned());
            unshare_args.push("--".to_owned());
            unshare_args.push(program);
            unshare_args.extend(inner_args);
            program = "unshare".to_owned();
            inner_args = unshare_args;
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
        if crossing_boundary {
            wrapped.clear_env = true;
        } else {
            wrapped.env = cmd.env.clone();
            wrapped.clear_env = cmd.clear_env;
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

/// Track resources actually created by the current `LocalNetns::provision`
/// attempt so failure rollback only deletes what this attempt created.
#[derive(Default)]
struct ProvisionAttemptTracker {
    created_namespaces: Vec<String>,
    /// Pairs `(dev, peer)` created in the root netns, with `(dev_in_root, peer_in_root)`.
    root_veth_pairs: Vec<(String, String, bool, bool)>,
}

impl ProvisionAttemptTracker {
    fn record_succeeded(&mut self, cmd: &ExecRequest) {
        let ip_args: &[String] = if cmd.program == "sudo" {
            if cmd.args.len() >= 2 && cmd.args[0] == "-n" && cmd.args[1] == "ip" {
                &cmd.args[2..]
            } else {
                return;
            }
        } else if cmd.program == "ip" {
            &cmd.args[..]
        } else {
            return;
        };

        match ip_args {
            [a, b, ns] if a == "netns" && b == "add" => {
                self.created_namespaces.push(ns.clone());
            }
            [a, b, dev, rest @ ..] if a == "link" && b == "add" => {
                let peer = rest
                    .windows(3)
                    .find(|w| w[0] == "peer" && w[1] == "name")
                    .map(|w| w[2].clone())
                    .unwrap_or_default();
                let peer_in_root = !peer.is_empty();
                self.root_veth_pairs
                    .push((dev.clone(), peer, true, peer_in_root));
            }
            [a, b, dev, c, _ns] if a == "link" && b == "set" && c == "netns" => {
                for (left, right, left_in_root, right_in_root) in &mut self.root_veth_pairs {
                    if left == dev {
                        *left_in_root = false;
                    }
                    if right == dev {
                        *right_in_root = false;
                    }
                }
            }
            _ => {}
        }
    }

    /// Return one root-namespace interface name per veth pair that still has at
    /// least one end in the root namespace (deleting one end removes the pair).
    fn pending_root_veths(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (left, right, left_in_root, right_in_root) in &self.root_veth_pairs {
            if *left_in_root {
                out.push(left.clone());
            } else if *right_in_root {
                out.push(right.clone());
            }
        }
        out
    }
}

impl<R: CommandRunner> Provider for LocalNetns<R> {
    fn name(&self) -> &'static str {
        "local_netns"
    }

    fn provision(&self, topology: &TopologySpec) -> Result<ProvisionedNodes, ProviderError> {
        topology.validate()?;
        let n = NetnsTopologyNames::from_prefix(&topology.prefix)?;
        let setup_cmds = self.plan_setup_commands(topology, &self.config.default_qdisc)?;

        // Acquire exclusive ownership of this prefix BEFORE running any ip/tc commands.
        let _lock_path = self.acquire_prefix_lock(&topology.prefix, &topology.run_id)?;

        if !topology.scenario.netem.is_unimpaired() {
            let _ = self.run_priv_allow_fail("modprobe", vec!["sch_netem".into()]);
        }

        let mut tracker = ProvisionAttemptTracker::default();
        for cmd in &setup_cmds {
            match run_checked(&self.runner, cmd).map_err(add_sch_netem_hint) {
                Ok(_) => tracker.record_succeeded(cmd),
                Err(err) => {
                    // Roll back ONLY resources created by this provisioning attempt,
                    // never touching pre-existing namespaces or devices owned elsewhere.
                    let root_veths = tracker.pending_root_veths();
                    if !root_veths.is_empty() || !tracker.created_namespaces.is_empty() {
                        let _ = self.teardown_resources(&root_veths, &tracker.created_namespaces);
                    }
                    self.release_prefix_lock(&topology.prefix, Some(&topology.run_id));
                    return Err(err);
                }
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

    fn fingerprint(&self, node: &NodeHandle) -> Result<HostFingerprint, ProviderError> {
        Ok(HostFingerprint::detect_for_cpus(&node.allowed_cpus))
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
        let prefix = self.prefix_for_run(run_id);
        self.verify_teardown_ownership(&prefix, Some(run_id))?;
        self.teardown_prefix_unchecked(&prefix)?;
        if let Ok(mut map) = self.provisioned_prefixes.lock() {
            map.remove(run_id);
        }
        self.release_prefix_lock(&prefix, Some(run_id));
        Ok(())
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
    /// Configured measurement duration in milliseconds (if reported).
    #[serde(default)]
    pub configured_duration_ms: Option<u64>,
    /// Actual active measurement scheduling duration in milliseconds (may be
    /// `0` or shorter than configured when stopped early by `--max-bytes`).
    #[serde(default)]
    pub active_measure_duration_ms: Option<u64>,
    /// Total requests executed during warmup before measurement started.
    #[serde(default)]
    pub warmup_requests: u64,
    /// `true` if scheduling stopped because `--max-bytes` was reached.
    #[serde(default)]
    pub stopped_by_byte_cap: bool,
    /// Aggregate workload metrics.
    pub aggregate: LoadgenAggregateMetrics,
    /// Loadgen self-health telemetry.
    pub telemetry: LoadgenTelemetrySummary,
}

/// Sparse HDR latency histogram deserialized from `tokio-tune-loadgen` JSON
/// output for lossless cross-process percentile merging across workloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadgenLatencyHistogram {
    /// Configured HDR significant digits (`1..=4`).
    pub sig_digits: u8,
    /// Configured maximum trackable value in nanoseconds.
    pub max_value_ns: u64,
    /// Total number of recorded samples across all bins.
    pub total_count: u64,
    /// Exact minimum recorded value in nanoseconds (`0` when empty).
    pub min_ns: u64,
    /// Exact maximum recorded value in nanoseconds (`0` when empty).
    pub max_ns: u64,
    /// Non-zero `(bucket_low_ns, bucket_high_ns, count)` HDR bins.
    pub bins: Vec<(u64, u64, u64)>,
}

impl LoadgenLatencyHistogram {
    fn validate(&self) -> Result<(), ProviderError> {
        let mut sum = 0u64;
        for &(low, high, count) in &self.bins {
            if low > high {
                return Err(ProviderError::Telemetry {
                    reason: format!(
                        "invalid loadgen latency histogram bin: low ({low}) > high ({high})"
                    ),
                });
            }
            if count == 0 {
                return Err(ProviderError::Telemetry {
                    reason: "loadgen latency histogram bin count must be > 0".to_owned(),
                });
            }
            sum = sum
                .checked_add(count)
                .ok_or_else(|| ProviderError::Telemetry {
                    reason: "loadgen latency histogram bin count overflow".to_owned(),
                })?;
        }
        if sum != self.total_count {
            return Err(ProviderError::Telemetry {
                reason: format!(
                    "loadgen latency histogram total_count ({}) does not match bin sum ({sum})",
                    self.total_count
                ),
            });
        }
        if self.total_count > 0 && self.min_ns > self.max_ns {
            return Err(ProviderError::Telemetry {
                reason: format!(
                    "loadgen latency histogram min_ns ({}) > max_ns ({})",
                    self.min_ns, self.max_ns
                ),
            });
        }
        Ok(())
    }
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
    /// Optional sparse HDR latency histogram for exact multi-workload merging.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_histogram: Option<LoadgenLatencyHistogram>,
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
    /// Optional explicit path to `tokio-tune-loadgen` binary. When `None`,
    /// resolves to the installed sibling `tokio-tune-loadgen` next to the
    /// running `cargo-tokio-tune` executable (falling back to
    /// [`DEFAULT_LOADGEN_BIN`] on the restricted system `PATH`).
    pub loadgen_bin: Option<PathBuf>,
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

/// Default `tokio-tune-loadgen` executable name when no sibling binary is
/// installed next to `cargo-tokio-tune` and no explicit `--loadgen-bin` is set.
pub const DEFAULT_LOADGEN_BIN: &str = "tokio-tune-loadgen";

/// Resolve the `tokio-tune-loadgen` executable path before building a workload
/// [`ExecRequest`] whose `PATH` is restricted to system directories
/// ([`crate::provider::TRUSTED_WRAPPER_PATH`]).
///
/// - When `explicit` is `Some(path)`, honors the operator-supplied path.
/// - When `explicit` is `None`, locates an executable sibling
///   `tokio-tune-loadgen` in the same directory as the running
///   `cargo-tokio-tune` binary and returns its absolute path (so bundled
///   `./bin/{cargo-tokio-tune,tokio-tune-loadgen}` layouts work under the
///   restricted wrapper `PATH`), falling back to [`DEFAULT_LOADGEN_BIN`].
#[must_use]
pub fn resolve_loadgen_bin(explicit: Option<&Path>) -> PathBuf {
    let current_exe = std::env::current_exe().ok();
    resolve_loadgen_bin_with_exe(explicit, current_exe.as_deref())
}

/// Deterministic helper backing [`resolve_loadgen_bin`] with an injectable
/// `current_exe` path for unit tests.
#[must_use]
pub fn resolve_loadgen_bin_with_exe(
    explicit: Option<&Path>,
    current_exe: Option<&Path>,
) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    let bin_name = format!("{DEFAULT_LOADGEN_BIN}{}", std::env::consts::EXE_SUFFIX);
    if let Some(exe) = current_exe {
        let mut candidate_dirs = Vec::new();
        if let Some(parent) = exe.parent()
            && !parent.as_os_str().is_empty()
        {
            candidate_dirs.push(parent.to_path_buf());
        }
        if let Ok(canon_exe) = fs::canonicalize(exe)
            && let Some(parent) = canon_exe.parent()
            && !candidate_dirs.iter().any(|d| d == parent)
        {
            candidate_dirs.push(parent.to_path_buf());
        }
        for dir in candidate_dirs {
            let sibling = dir.join(&bin_name);
            if is_executable_file(&sibling) {
                if let Ok(canon) = fs::canonicalize(&sibling) {
                    return canon;
                }
                if sibling.is_absolute() {
                    return sibling;
                }
                if let Ok(cwd) = std::env::current_dir() {
                    return cwd.join(sibling);
                }
                return sibling;
            }
        }
    }
    PathBuf::from(bin_name)
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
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

/// Extract the host or IP literal from a workload target string (`host:port`,
/// `[ipv6]:port`, or `scheme://host:port/path`) for TLS certificate verification.
#[must_use]
pub fn extract_target_host(target: &str) -> Option<String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = match trimmed.split_once("://") {
        Some((_, rest)) => rest,
        None => trimmed,
    };
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let authority = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    if let Some(rest) = authority.strip_prefix('[') {
        let host = rest.split(']').next()?.trim();
        return (!host.is_empty()).then(|| host.to_owned());
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if !h.contains(':') && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => authority,
    };
    let host = host.trim();
    (!host.is_empty()).then(|| host.to_owned())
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
    if workload.driver == WorkloadDriver::Quinn {
        let server_name = workload
            .server_name
            .clone()
            .or_else(|| extract_target_host(target))
            .unwrap_or_else(|| server_ip.to_owned());
        args.push("--server-name".to_owned());
        args.push(server_name);
        if let Some(ca) = quinn_ca_cert {
            args.push("--ca-cert".to_owned());
            args.push(ca.display().to_string());
        }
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
    /// Total scheduled requests across all workloads.
    pub scheduled_requests: u64,
    /// Total successful completed requests.
    pub completed_requests: u64,
    /// Minimum reported active measurement duration across workloads (`None` if omitted).
    pub min_active_measure_duration_ms: Option<u64>,
    /// `true` if any workload stopped early because `--max-bytes` was reached.
    pub stopped_by_byte_cap: bool,
    /// Measured latency percentiles across active workloads (`None` when two or
    /// more active workloads produced requests and at least one omitted a valid
    /// `latency_histogram`, because summary percentiles alone cannot yield
    /// measured pooled quantiles).
    pub latency: Option<LatencyPercentiles>,
    /// Number of active (`ok > 0`) workload reports that lacked a valid
    /// `latency_histogram` during a multi-workload merge (`0` when single-workload
    /// or when all active workloads provided histograms).
    pub missing_latency_histograms: usize,
    /// Summed loadgen CPU saturation ratio across concurrent workload processes (`None` if any missing).
    pub cpu_saturation_ratio: Option<f64>,
    /// `true` if any workload generator flagged self-saturation or scheduler lag.
    pub saturated: bool,
    /// Combined saturation diagnostic reasons.
    pub saturation_reasons: Vec<String>,
}

fn combine_latency_distributions(
    reports: &[LoadgenSummaryReport],
) -> Result<(Option<LatencyPercentiles>, usize), ProviderError> {
    let active: Vec<&LoadgenSummaryReport> =
        reports.iter().filter(|r| r.aggregate.ok > 0).collect();
    if active.is_empty() {
        return Ok((
            Some(LatencyPercentiles {
                p50_ns: 0,
                p90_ns: 0,
                p95_ns: 0,
                p99_ns: 0,
                p999_ns: 0,
                max_ns: 0,
            }),
            0,
        ));
    }
    if active.len() == 1 {
        let s = active[0].aggregate.latency;
        if let Some(ref hist) = active[0].aggregate.latency_histogram {
            hist.validate()?;
        }
        let p50 = s.p50_ns;
        let p90 = s.p90_ns.max(p50);
        let p95 = s.p95_ns.max(p90);
        let p99 = s.p99_ns.max(p95);
        let p999 = s.p999_ns.max(p99);
        let max_ns = s.max_ns.max(p999);
        return Ok((
            Some(LatencyPercentiles {
                p50_ns: p50,
                p90_ns: p90,
                p95_ns: p95,
                p99_ns: p99,
                p999_ns: p999,
                max_ns,
            }),
            0,
        ));
    }

    // For multi-workload trials (`active.len() >= 2`), every active workload
    // MUST supply a valid non-empty sparse HDR histogram matching its `ok` count
    // so pooled quantiles are measured rather than approximated from 6 summary
    // points.
    let mut missing_histograms = 0usize;
    for r in &active {
        match &r.aggregate.latency_histogram {
            Some(hist) => {
                hist.validate()?;
                if hist.total_count == 0 {
                    missing_histograms += 1;
                } else if hist.total_count != r.aggregate.ok {
                    return Err(ProviderError::Telemetry {
                        reason: format!(
                            "loadgen latency_histogram total_count ({}) does not match successful request count ({})",
                            hist.total_count, r.aggregate.ok
                        ),
                    });
                }
            }
            None => missing_histograms += 1,
        }
    }

    if missing_histograms > 0 {
        return Ok((None, missing_histograms));
    }

    // Lossless exact merge of per-workload sparse HDR histograms.
    let mut total_count = 0u128;
    let mut global_min = u64::MAX;
    let mut global_max = 0u64;
    let mut merged_bins: Vec<(u64, u64, u64)> = Vec::new();
    for r in &active {
        let hist = r
            .aggregate
            .latency_histogram
            .as_ref()
            .expect("checked missing_histograms == 0");
        total_count = total_count.saturating_add(u128::from(hist.total_count));
        global_min = global_min.min(hist.min_ns);
        global_max = global_max.max(hist.max_ns);
        for &(low, high, count) in &hist.bins {
            let clamped_high = high.min(hist.max_ns).max(hist.min_ns);
            let clamped_low = low.min(clamped_high);
            merged_bins.push((clamped_low, clamped_high, count));
        }
    }
    merged_bins.sort_unstable_by_key(|&(low, high, _)| (high, low));

    let eval_q = |per_mille: u128| -> u64 {
        let target_rank = (per_mille * total_count)
            .div_ceil(1000)
            .clamp(1, total_count);
        let mut cumulative = 0u128;
        for &(_, high, count) in &merged_bins {
            cumulative = cumulative.saturating_add(u128::from(count));
            if cumulative >= target_rank {
                return high.min(global_max).max(global_min);
            }
        }
        global_max
    };

    let p50 = eval_q(500);
    let p90 = eval_q(900).max(p50);
    let p95 = eval_q(950).max(p90);
    let p99 = eval_q(990).max(p95);
    let p999 = eval_q(999).max(p99);
    let max_ns = global_max.max(p999);
    Ok((
        Some(LatencyPercentiles {
            p50_ns: p50,
            p90_ns: p90,
            p95_ns: p95,
            p99_ns: p99,
            p999_ns: p999,
            max_ns,
        }),
        0,
    ))
}

/// Combine one or more per-workload [`LoadgenSummaryReport`]s into a unified
/// trial summary using lossless merged HDR histograms for mixed workloads
/// (returning `latency: None` with `missing_latency_histograms > 0` if any
/// active workload in a multi-workload trial omitted its histogram), summed CPU
/// saturation ratio across concurrent workloads, and preserved byte-cap /
/// active-measurement-duration diagnostics.
pub fn aggregate_loadgen_reports(
    reports: &[LoadgenSummaryReport],
) -> Result<AggregatedLoadgenMetrics, ProviderError> {
    if reports.is_empty() {
        return Err(ProviderError::Telemetry {
            reason: "no loadgen reports produced".to_owned(),
        });
    }

    let (latency, missing_latency_histograms) = combine_latency_distributions(reports)?;
    if reports.len() == 1 {
        let r = &reports[0];
        return Ok(AggregatedLoadgenMetrics {
            goodput_rps: r.aggregate.goodput_rps,
            error_rate: r.aggregate.error_rate,
            scheduled_requests: r.aggregate.scheduled,
            completed_requests: r.aggregate.ok,
            min_active_measure_duration_ms: r.active_measure_duration_ms,
            stopped_by_byte_cap: r.stopped_by_byte_cap,
            latency,
            missing_latency_histograms,
            cpu_saturation_ratio: r.telemetry.cpu_saturation_ratio,
            saturated: r.telemetry.saturated,
            saturation_reasons: r.telemetry.saturation_reasons.clone(),
        });
    }

    let mut total_goodput = 0.0f64;
    let mut total_scheduled = 0u64;
    let mut total_ok = 0u64;
    let mut min_active_ms: Option<u64> = None;
    let mut any_byte_cap = false;
    let mut cpu_sum = 0.0f64;
    let mut all_cpu_known = true;
    let mut any_saturated = false;
    let mut reasons = Vec::new();

    for r in reports {
        total_goodput += r.aggregate.goodput_rps;
        total_scheduled = total_scheduled.saturating_add(r.aggregate.scheduled);
        total_ok = total_ok.saturating_add(r.aggregate.ok);
        if let Some(ms) = r.active_measure_duration_ms {
            min_active_ms = Some(min_active_ms.map_or(ms, |cur| cur.min(ms)));
        }
        if r.stopped_by_byte_cap {
            any_byte_cap = true;
        }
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

    Ok(AggregatedLoadgenMetrics {
        goodput_rps: total_goodput,
        error_rate: error_rate.clamp(0.0, 1.0),
        scheduled_requests: total_scheduled,
        completed_requests: total_ok,
        min_active_measure_duration_ms: min_active_ms,
        stopped_by_byte_cap: any_byte_cap,
        latency,
        missing_latency_histograms,
        cpu_saturation_ratio: all_cpu_known.then_some(cpu_sum),
        saturated: any_saturated,
        saturation_reasons: reasons,
    })
}

/// Validate that `probe` is supported by the built-in `LocalNetns` readiness
/// checker before provisioning namespaces or spawning the target process.
pub fn validate_supported_ready_probe(probe: &ReadyProbe) -> Result<(), ProviderError> {
    match probe {
        ReadyProbe::Tcp(_) => Ok(()),
        ReadyProbe::Http(url) => {
            if !url.starts_with("http://") {
                return Err(ProviderError::Unsupported {
                    reason: format!(
                        "built-in HTTP readiness probe supports plaintext `http://` URLs, got `{url}`; configure an `http://`, `tcp`, or `unix` readiness probe"
                    ),
                });
            }
            Ok(())
        }
        ReadyProbe::Unix(_) => {
            #[cfg(unix)]
            {
                Ok(())
            }
            #[cfg(not(unix))]
            {
                Err(ProviderError::Unsupported {
                    reason: "Unix domain sockets are unsupported on this platform".to_owned(),
                })
            }
        }
    }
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
    validate_supported_ready_probe(probe)?;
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

/// Build an [`ExecRequest`] that executes `program` with `args` under the
/// resolved workload identity `drop_to` whenever `drop_to` differs from
/// `current_uid_gid` (via `[sudo -n] setpriv --reuid U --regid G --clear-groups
/// --no-new-privs -- <program> <args...>`), or directly when running under the
/// same identity.
pub fn build_workload_helper_request(
    program: &str,
    args: Vec<String>,
    current_uid_gid: Option<(u32, u32)>,
    drop_to: Option<(u32, u32)>,
    use_sudo: bool,
) -> Result<ExecRequest, ProviderError> {
    let running_as_root = matches!(current_uid_gid, Some((0, _)));
    let needs_uid_switch = drop_to.is_some_and(|(uid, gid)| current_uid_gid != Some((uid, gid)));
    if !needs_uid_switch {
        return Ok(ExecRequest::new(program).args(args));
    }
    let (uid, gid) = drop_to.expect("checked is_some");
    if !running_as_root && !use_sudo {
        return Err(invalid_input(
            "local_netns.privilege_policy",
            format!(
                "cannot invoke workload helper `{program}` as {uid}:{gid} from non-root controller without `--sudo`"
            ),
        ));
    }
    let mut wrapped_args = Vec::with_capacity(args.len() + 10);
    let wrapper_prog = if running_as_root {
        "setpriv"
    } else {
        wrapped_args.push("-n".to_owned());
        wrapped_args.push("setpriv".to_owned());
        "sudo"
    };
    wrapped_args.push("--reuid".to_owned());
    wrapped_args.push(uid.to_string());
    wrapped_args.push("--regid".to_owned());
    wrapped_args.push(gid.to_string());
    wrapped_args.push("--clear-groups".to_owned());
    wrapped_args.push("--no-new-privs".to_owned());
    wrapped_args.push("--".to_owned());
    wrapped_args.push(program.to_owned());
    wrapped_args.extend(args);
    Ok(ExecRequest::new(wrapper_prog)
        .args(wrapped_args)
        .clear_env(true))
}

/// Safely remove a stale (non-listening) Unix stream socket file at `path`.
///
/// - Uses `symlink_metadata` so symlinks are never followed or removed.
/// - Refuses to remove non-socket files (regular files, directories, symlinks).
/// - Strictly requires `UnixStream::connect(path)` to fail with
///   [`std::io::ErrorKind::ConnectionRefused`] before unlinking, refusing to
///   touch live stream sockets (`Ok`), live datagram/seqpacket sockets
///   (`EPROTOTYPE`), or inaccessible sockets (`PermissionDenied`).
///
/// Returns `Ok(true)` if a stale socket was removed, `Ok(false)` if `path` did
/// not exist, or `Err` if `path` is not a provably stale stream socket.
pub fn cleanup_stale_unix_socket(path: &Path) -> Result<bool, ProviderError> {
    cleanup_stale_unix_socket_for_workload(path, None, None, false)
}

/// Ownership- and inode-aware variant of [`cleanup_stale_unix_socket`].
///
/// When `drop_to` names a workload `(uid, gid)` distinct from the controller
/// (such as EUID 0 dropping privileges via `setpriv` or non-root `--sudo
/// --run-as`):
/// - Refuses to touch any socket whose owner UID does not match `uid` (so root
///   never touches root-owned or foreign host sockets).
/// - Requires `expected_inode` `(dev, ino)` to match when provided.
/// - Delegates BOTH the `UnixStream::connect(path)` liveness check (strictly
///   requiring `ConnectionRefused`, rejecting live stream or datagram/seqpacket
///   sockets) AND `unlink(2)` to `__internal-probe-socket-cleanup` running
///   under the dropped workload `(uid, gid)` via `[sudo -n] setpriv`, so
///   `0755`-mode Unix sockets owned by the workload never fail with `EACCES`
///   and root never connects to or unlinks untrusted paths.
pub fn cleanup_stale_unix_socket_for_workload(
    path: &Path,
    expected_inode: Option<(u64, u64)>,
    drop_to: Option<(u32, u32)>,
    use_sudo: bool,
) -> Result<bool, ProviderError> {
    cleanup_stale_unix_socket_for_workload_with_helper(
        path,
        expected_inode,
        drop_to,
        use_sudo,
        None,
    )
}

/// Helper-path-injectable variant of [`cleanup_stale_unix_socket_for_workload`].
pub fn cleanup_stale_unix_socket_for_workload_with_helper(
    path: &Path,
    expected_inode: Option<(u64, u64)>,
    drop_to: Option<(u32, u32)>,
    use_sudo: bool,
    helper_override: Option<&Path>,
) -> Result<bool, ProviderError> {
    cleanup_stale_unix_socket_for_workload_with_runner(
        &SystemCommandRunner,
        path,
        expected_inode,
        drop_to,
        use_sudo,
        helper_override,
    )
}

/// Runner-injectable variant of [`cleanup_stale_unix_socket_for_workload_with_helper`].
pub fn cleanup_stale_unix_socket_for_workload_with_runner(
    runner: &dyn CommandRunner,
    path: &Path,
    expected_inode: Option<(u64, u64)>,
    drop_to: Option<(u32, u32)>,
    use_sudo: bool,
    helper_override: Option<&Path>,
) -> Result<bool, ProviderError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        use std::os::unix::net::UnixStream;

        let current_uid_gid = detect_current_uid_gid();
        let running_as_root = matches!(current_uid_gid, Some((0, _)));
        let needs_uid_switch =
            drop_to.is_some_and(|(uid, gid)| current_uid_gid != Some((uid, gid)));

        // When crossing UIDs (e.g. non-root `--sudo --run-as` or root dropping
        // to workload UID), pre-check metadata when readable, then run BOTH
        // `UnixStream::connect` and `remove_file` strictly under the workload
        // identity via `__internal-probe-socket-cleanup`.
        if needs_uid_switch {
            let (expected_uid, _) = drop_to.expect("checked is_some");
            let mut effective_expected_inode = expected_inode;
            match fs::symlink_metadata(path) {
                Ok(meta) => {
                    if !meta.file_type().is_socket() {
                        return Err(invalid_input(
                            "target.probe_socket",
                            format!("refusing to remove non-socket path `{}`", path.display()),
                        ));
                    }
                    let observed = (meta.dev(), meta.ino());
                    if let Some(exp) = expected_inode
                        && observed != exp
                    {
                        return Err(invalid_input(
                            "target.probe_socket",
                            format!(
                                "refusing to remove probe socket `{}`: inode changed ({observed:?} != {exp:?})",
                                path.display(),
                            ),
                        ));
                    }
                    if meta.uid() != expected_uid {
                        return Err(invalid_input(
                            "target.probe_socket",
                            format!(
                                "refusing to remove probe socket `{}` owned by uid {} (expected workload uid {expected_uid})",
                                path.display(),
                                meta.uid()
                            ),
                        ));
                    }
                    effective_expected_inode = Some(observed);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                // If parent directory is workload-owned `0700`, non-root
                // controller cannot lstat it directly; delegate cleanly to the
                // workload-UID helper below.
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && !running_as_root => {}
                Err(source) => {
                    return Err(ProviderError::Io {
                        path: path.to_path_buf(),
                        source,
                    });
                }
            }

            let exe = relativize_path_for_workload_uid(
                &helper_override
                    .map(Path::to_path_buf)
                    .unwrap_or_else(resolve_lock_helper_exe),
            );
            let mut helper_args = vec![
                "__internal-probe-socket-cleanup".to_owned(),
                "--socket".to_owned(),
                path.display().to_string(),
            ];
            if let Some((dev, ino)) = effective_expected_inode {
                helper_args.push("--expected-dev".to_owned());
                helper_args.push(dev.to_string());
                helper_args.push("--expected-ino".to_owned());
                helper_args.push(ino.to_string());
            }
            let req = build_workload_helper_request(
                &exe.display().to_string(),
                helper_args,
                current_uid_gid,
                drop_to,
                use_sudo,
            )?
            .timeout(Duration::from_secs(10));
            let out = runner.run(&req)?;
            if out.is_success() {
                return Ok(out.stdout.trim() == "removed");
            }
            let stderr = out.stderr.trim();
            return Err(invalid_input(
                "target.probe_socket",
                if stderr.is_empty() {
                    format!(
                        "probe socket cleanup helper failed for `{}` (exit {:?})",
                        path.display(),
                        out.exit_code
                    )
                } else {
                    stderr.to_owned()
                },
            ));
        }

        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(source) => {
                return Err(ProviderError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        if !meta.file_type().is_socket() {
            return Err(invalid_input(
                "target.probe_socket",
                format!("refusing to remove non-socket path `{}`", path.display()),
            ));
        }
        let observed_inode = (meta.dev(), meta.ino());
        if let Some(exp) = expected_inode
            && observed_inode != exp
        {
            return Err(invalid_input(
                "target.probe_socket",
                format!(
                    "refusing to remove probe socket `{}`: inode changed ({:?} != {:?})",
                    path.display(),
                    observed_inode,
                    exp
                ),
            ));
        }
        if let Some((cur_uid, _)) = current_uid_gid
            && meta.uid() != cur_uid
        {
            return Err(invalid_input(
                "target.probe_socket",
                format!(
                    "refusing to remove probe socket `{}` owned by uid {} (expected uid {cur_uid})",
                    path.display(),
                    meta.uid()
                ),
            ));
        }

        // Only `ConnectionRefused` proves an unbound stale stream socket.
        // Live stream sockets return `Ok`, and live datagram/seqpacket sockets
        // return `EPROTOTYPE` — neither may ever be unlinked.
        match UnixStream::connect(path) {
            Ok(_) => {
                return Err(invalid_input(
                    "target.probe_socket",
                    format!(
                        "probe socket `{}` is actively in use by another process",
                        path.display()
                    ),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
            Err(e) => {
                return Err(invalid_input(
                    "target.probe_socket",
                    format!(
                        "refusing to remove probe socket `{}`: stream probe returned `{e}` instead of ConnectionRefused (may be a live datagram/seqpacket or foreign socket)",
                        path.display()
                    ),
                ));
            }
        }

        // Re-verify the exact socket inode before unlinking under same-UID control.
        match fs::symlink_metadata(path) {
            Ok(recheck)
                if recheck.file_type().is_socket()
                    && (recheck.dev(), recheck.ino()) == observed_inode => {}
            Ok(_) => {
                return Err(invalid_input(
                    "target.probe_socket",
                    format!(
                        "refusing to remove probe socket `{}`: path changed concurrently",
                        path.display()
                    ),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(source) => {
                return Err(ProviderError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
        match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(ProviderError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (
            runner,
            path,
            expected_inode,
            drop_to,
            use_sudo,
            helper_override,
        );
        Ok(false)
    }
}

/// Inspect a Unix probe socket's `(dev, ino)` if and only if it is a real
/// socket owned by the current UID (used by `__internal-probe-socket-cleanup --stat-only`).
pub fn stat_owned_unix_socket(path: &Path) -> Result<(u64, u64), ProviderError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let meta = fs::symlink_metadata(path).map_err(|source| ProviderError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if !meta.file_type().is_socket() {
            return Err(invalid_input(
                "target.probe_socket",
                format!("path `{}` is not a Unix socket", path.display()),
            ));
        }
        if let Some((cur_uid, _)) = detect_current_uid_gid()
            && meta.uid() != cur_uid
        {
            return Err(invalid_input(
                "target.probe_socket",
                format!(
                    "probe socket `{}` owned by uid {} (expected uid {cur_uid})",
                    path.display(),
                    meta.uid()
                ),
            ));
        }
        Ok((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(ProviderError::Unsupported {
            reason: "Unix domain sockets are unsupported on this platform".to_owned(),
        })
    }
}

/// RAII guard that safely cleans up ONLY the owned Unix stream probe socket
/// `(dev, ino)` actually created by this trial run once the target process has
/// stopped (even after a `SIGKILL` or error unwind).
pub struct ProbeSocketCleanupGuard {
    path: Option<PathBuf>,
    owned_inode: Option<(u64, u64)>,
    drop_to: Option<(u32, u32)>,
    use_sudo: bool,
    helper_exe: Option<PathBuf>,
}

impl ProbeSocketCleanupGuard {
    /// Construct an armed cleanup guard (initially without a recorded inode, so
    /// nothing is removed if the target fails before creating the socket).
    #[must_use]
    pub fn new(path: Option<PathBuf>, drop_to: Option<(u32, u32)>, use_sudo: bool) -> Self {
        Self::with_helper(path, drop_to, use_sudo, None)
    }

    /// Construct an armed cleanup guard with an explicit helper binary path for
    /// cross-UID stat and stale-socket cleanup.
    #[must_use]
    pub fn with_helper(
        path: Option<PathBuf>,
        drop_to: Option<(u32, u32)>,
        use_sudo: bool,
        helper_exe: Option<PathBuf>,
    ) -> Self {
        Self {
            path,
            owned_inode: None,
            drop_to,
            use_sudo,
            helper_exe,
        }
    }

    /// Record the `(dev, ino)` of the Unix socket created by this trial's
    /// target process (verifying it is a real socket and owned by the expected
    /// workload UID when dropping privileges).
    pub fn record_created_socket(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            let Some(ref p) = self.path else {
                return;
            };
            let current_uid_gid = detect_current_uid_gid();
            let running_as_root = matches!(current_uid_gid, Some((0, _)));
            let needs_unpriv = self
                .drop_to
                .is_some_and(|(uid, gid)| current_uid_gid != Some((uid, gid)));
            match fs::symlink_metadata(p) {
                Ok(meta) => {
                    if !meta.file_type().is_socket() {
                        return;
                    }
                    if let Some((expected_uid, _)) = self.drop_to
                        && (running_as_root || needs_unpriv)
                        && meta.uid() != expected_uid
                    {
                        return;
                    }
                    self.owned_inode = Some((meta.dev(), meta.ino()));
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::PermissionDenied
                        && needs_unpriv
                        && (running_as_root || self.use_sudo) =>
                {
                    let exe = self
                        .helper_exe
                        .clone()
                        .unwrap_or_else(resolve_lock_helper_exe);
                    if let Ok(req) = build_workload_helper_request(
                        &exe.display().to_string(),
                        vec![
                            "__internal-probe-socket-cleanup".to_owned(),
                            "--socket".to_owned(),
                            p.display().to_string(),
                            "--stat-only".to_owned(),
                        ],
                        current_uid_gid,
                        self.drop_to,
                        self.use_sudo,
                    ) && let Ok(out) =
                        SystemCommandRunner.run(&req.timeout(Duration::from_secs(5)))
                        && out.is_success()
                        && let Some((dev_s, ino_s)) = out.stdout.trim().split_once(':')
                        && let (Ok(dev), Ok(ino)) = (dev_s.parse::<u64>(), ino_s.parse::<u64>())
                    {
                        self.owned_inode = Some((dev, ino));
                    }
                }
                Err(_) => {}
            }
        }
    }

    /// Return the currently tracked `(dev, ino)` if recorded.
    #[must_use]
    pub const fn owned_inode(&self) -> Option<(u64, u64)> {
        self.owned_inode
    }
}

impl Drop for ProbeSocketCleanupGuard {
    fn drop(&mut self) {
        if let (Some(p), Some(inode)) = (&self.path, self.owned_inode) {
            let _ = cleanup_stale_unix_socket_for_workload_with_helper(
                p,
                Some(inode),
                self.drop_to,
                self.use_sudo,
                self.helper_exe.as_deref(),
            );
        }
    }
}

/// RAII child-process-tree guard ensuring the spawned target service and all
/// descendants in its owned Unix process group are terminated and reaped when
/// a trial finishes, fails, or unwinds, while draining stderr without ever
/// blocking indefinitely on escaped descriptors.
pub struct ProcessTreeGuard {
    child: Child,
    use_sudo: bool,
    stopped: bool,
    stderr_rx: Option<mpsc::Receiver<Vec<u8>>>,
    stderr_thread: Option<thread::JoinHandle<()>>,
    captured_stderr: String,
}

impl ProcessTreeGuard {
    /// Spawn `req` inside its own Unix process group (`process_group(0)`).
    pub fn spawn(req: &ExecRequest, use_sudo: bool) -> Result<Self, ProviderError> {
        req.validate()?;
        let mut cmd = Command::new(&req.program);
        cmd.args(&req.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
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
        let mut child = cmd.spawn().map_err(|source| ProviderError::CommandIo {
            program: req.program.clone(),
            source,
        })?;
        let (stderr_rx, stderr_thread) = match child.stderr.take() {
            Some(mut pipe) => {
                let (tx, rx) = mpsc::channel();
                let handle = thread::spawn(move || {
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
                    let _ = tx.send(out);
                });
                (Some(rx), Some(handle))
            }
            None => (None, None),
        };
        Ok(Self {
            child,
            use_sudo,
            stopped: false,
            stderr_rx,
            stderr_thread,
            captured_stderr: String::new(),
        })
    }

    /// Return the OS process ID (and Unix process group ID) of the spawned root child.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Non-blocking check for premature child exit; terminates any surviving
    /// descendants in the child's process group and captures stderr if exited.
    pub fn has_exited(&mut self) -> Option<i32> {
        match self.child.try_wait() {
            Ok(Some(st)) => {
                self.stopped = true;
                terminate_detached_process_group(
                    self.child.id(),
                    self.use_sudo,
                    Duration::from_millis(200),
                );
                self.finish_stderr(Duration::from_millis(500));
                Some(st.code().unwrap_or(-1))
            }
            _ => None,
        }
    }

    /// Trimmed stderr captured so far (populated once stopped or exited).
    #[must_use]
    pub fn captured_stderr(&self) -> &str {
        self.captured_stderr.trim()
    }

    fn finish_stderr(&mut self, timeout: Duration) {
        if let Some(rx) = self.stderr_rx.take() {
            match rx.recv_timeout(timeout) {
                Ok(bytes) => {
                    self.captured_stderr = String::from_utf8_lossy(&bytes).into_owned();
                    if let Some(handle) = self.stderr_thread.take() {
                        let _ = handle.join();
                    }
                }
                Err(_) => {
                    // An escaped daemon (e.g. calling setsid()) kept stderr open;
                    // detach the drainer rather than deadlocking sysctl/netns cleanup.
                    let _ = self.stderr_thread.take();
                }
            }
        }
    }

    /// Terminate the entire process group (`SIGTERM` with brief grace period,
    /// then `SIGKILL`) and join stderr with a bounded timeout.
    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        terminate_child_process_tree(&mut self.child, self.use_sudo, Duration::from_millis(500));
        self.finish_stderr(Duration::from_secs(2));
    }
}

impl Drop for ProcessTreeGuard {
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

/// Workload-identity-aware variant of [`fetch_probe_snapshot_unix`].
///
/// When `drop_to` names a workload `(uid, gid)` distinct from the controller
/// (for example, non-root `--sudo` / `--sudo --run-as` or root dropping to a
/// non-root UID), executes `__internal-probe-snapshot --socket <path>` under
/// `drop_to` via `[sudo -n] setpriv --reuid U --regid G --clear-groups
/// --no-new-privs` so `0755`-mode Unix sockets bound by the workload never
/// fail with `EACCES` and root never connects directly to untrusted sockets.
#[cfg(unix)]
pub fn fetch_probe_snapshot_unix_for_workload(
    path: &Path,
    drop_to: Option<(u32, u32)>,
    use_sudo: bool,
    helper_override: Option<&Path>,
) -> Result<ProbeSnapshot, ProviderError> {
    fetch_probe_snapshot_unix_for_workload_with_runner(
        &SystemCommandRunner,
        path,
        drop_to,
        use_sudo,
        helper_override,
    )
}

/// Runner-injectable variant of [`fetch_probe_snapshot_unix_for_workload`].
#[cfg(unix)]
pub fn fetch_probe_snapshot_unix_for_workload_with_runner(
    runner: &dyn CommandRunner,
    path: &Path,
    drop_to: Option<(u32, u32)>,
    use_sudo: bool,
    helper_override: Option<&Path>,
) -> Result<ProbeSnapshot, ProviderError> {
    let current_uid_gid = detect_current_uid_gid();
    let needs_uid_switch = drop_to.is_some_and(|(uid, gid)| current_uid_gid != Some((uid, gid)));
    if !needs_uid_switch {
        return fetch_probe_snapshot_unix(path);
    }
    let exe = relativize_path_for_workload_uid(
        &helper_override
            .map(Path::to_path_buf)
            .unwrap_or_else(resolve_lock_helper_exe),
    );
    let req = build_workload_helper_request(
        &exe.display().to_string(),
        vec![
            "__internal-probe-snapshot".to_owned(),
            "--socket".to_owned(),
            path.display().to_string(),
        ],
        current_uid_gid,
        drop_to,
        use_sudo,
    )?
    .timeout(Duration::from_secs(5));
    let out = runner.run(&req)?;
    if !out.is_success() {
        let stderr = out.stderr.trim();
        return Err(ProviderError::Telemetry {
            reason: if stderr.is_empty() {
                format!(
                    "failed to fetch probe snapshot from {} under workload identity (exit {:?})",
                    path.display(),
                    out.exit_code
                )
            } else {
                format!(
                    "failed to fetch probe snapshot from {} under workload identity: {stderr}",
                    path.display()
                )
            },
        });
    }
    serde_json::from_str::<ProbeSnapshot>(&out.stdout).map_err(|e| ProviderError::Telemetry {
        reason: format!(
            "invalid JSON returned by `__internal-probe-snapshot` for {}: {e}",
            path.display()
        ),
    })
}

/// Outcome of sampling the target's optional in-process `tokio-tune-probe`
/// Unix socket before and after the measured trial window.
///
/// Explicitly separates an unconfigured probe socket (which falls back to
/// in-namespace `/proc/net` counters) from a configured probe socket whose
/// before/after reads failed (which must discard the trial with the original
/// read diagnostic rather than silently degrading to `/proc/net`).
#[derive(Debug, Clone)]
pub enum ProbeObservation {
    /// `harness.target.probe_socket` is not configured.
    Unconfigured,
    /// `harness.target.probe_socket` is configured; holds the exact before and
    /// after probe fetch results.
    Configured {
        /// Pre-measurement probe snapshot or read failure diagnostic.
        before: Result<Box<ProbeSnapshot>, String>,
        /// Post-measurement probe snapshot or read failure diagnostic.
        after: Result<Box<ProbeSnapshot>, String>,
    },
}

impl ProbeObservation {
    /// Construct a [`ProbeObservation::Configured`] from unboxed snapshot results.
    #[must_use]
    pub fn configured(
        before: Result<ProbeSnapshot, String>,
        after: Result<ProbeSnapshot, String>,
    ) -> Self {
        Self::Configured {
            before: before.map(Box::new),
            after: after.map(Box::new),
        }
    }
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
    /// Pre/post in-process `tokio-tune-probe` sampling state (server).
    pub probe: ProbeObservation,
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
    /// Optional listener-specific eBPF `sk_reuseport` CID-steering evidence
    /// captured while the candidate server was listening inside `netns: server`.
    pub ebpf_cid_evidence: Option<crate::topology::EbpfCidProbeResult>,
}

/// Evaluated single attempt produced by [`evaluate_trial_observation`].
#[derive(Debug, Clone)]
pub struct EvaluatedAttempt {
    /// Assembled [`TrialRecord`] (`Valid` or `Discarded`).
    pub record: TrialRecord,
    /// Whether a discarded attempt may be retried (`false` for deterministic
    /// budget/cap stops such as `stopped_by_byte_cap`).
    pub retryable: bool,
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
/// cross-check, configured probe completeness, byte-cap / active-measurement
/// completeness, `/proc/stat` steal time, loadgen CPU saturation) on raw trial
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

    // 2. Compute transport & CPU deltas:
    //    - When `probe_socket` is configured, fail closed on any before/after
    //      read failure and preserve the original error diagnostic instead of
    //      silently degrading to `/proc/net`.
    //    - When `probe_socket` is unconfigured, fall back to `/proc/net`.
    let (server_cpu_secs, server_netns) = match &obs.probe {
        ProbeObservation::Configured {
            before: Ok(b),
            after: Ok(a),
        } => match ProbeDelta::between(b, a) {
            Ok(delta) => (
                delta.cpu.map(|c| (c.total_ns as f64) / 1e9),
                Some(delta.transport),
            ),
            Err(e) => {
                discard_reasons.push(format!("in-process probe delta invalid: {e}"));
                (None, None)
            }
        },
        ProbeObservation::Configured {
            before: Err(b_err),
            after: Err(a_err),
        } => {
            discard_reasons.push(format!(
                "configured in-process probe failed before and after trial (before: {b_err}; after: {a_err})"
            ));
            (None, None)
        }
        ProbeObservation::Configured {
            before: Err(b_err),
            after: Ok(_),
        } => {
            discard_reasons.push(format!(
                "configured in-process probe failed before trial: {b_err}"
            ));
            (None, None)
        }
        ProbeObservation::Configured {
            before: Ok(_),
            after: Err(a_err),
        } => {
            discard_reasons.push(format!(
                "configured in-process probe failed after trial (target may have crashed mid-trial): {a_err}"
            ));
            (None, None)
        }
        ProbeObservation::Unconfigured => {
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

    // 4. Aggregate loadgen metrics, verify measurement window ran cleanly
    //    (not truncated by `--max-bytes`, zero active duration / zero scheduled,
    //    or mixed-workload reports missing sparse latency histograms), and
    //    check contamination (steal + loadgen CPU).
    let lg = aggregate_loadgen_reports(&obs.loadgen_reports)?;
    let missing_mixed_latency_histograms = lg.latency.is_none();
    if missing_mixed_latency_histograms {
        discard_reasons.push(format!(
            "mixed-workload trial cannot compute measured pooled latency percentiles: {} active workload report(s) omitted `latency_histogram`",
            lg.missing_latency_histograms
        ));
    }
    if lg.stopped_by_byte_cap {
        let active_desc = lg
            .min_active_measure_duration_ms
            .map_or_else(|| "unknown".to_owned(), |ms| format!("{ms}ms"));
        discard_reasons.push(format!(
            "loadgen stopped early by byte cap (`stopped_by_byte_cap=true`, active_measure_duration={active_desc}, scheduled={})",
            lg.scheduled_requests
        ));
    }
    if lg.min_active_measure_duration_ms == Some(0) {
        discard_reasons.push(
            "loadgen active measurement duration was 0ms (no measurement window ran)".to_owned(),
        );
    }
    if lg.scheduled_requests == 0 {
        discard_reasons
            .push("loadgen scheduled 0 requests during the measurement window".to_owned());
    }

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
    let retryable = !lg.stopped_by_byte_cap && !missing_mixed_latency_histograms;

    let timestamp_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let latency = lg.latency.unwrap_or(LatencyPercentiles {
        p50_ns: 0,
        p90_ns: 0,
        p95_ns: 0,
        p99_ns: 0,
        p999_ns: 0,
        max_ns: 0,
    });

    let record = TrialRecord {
        schema_version: TRIAL_SCHEMA_VERSION,
        run_id: spec.run_id.clone(),
        shard_id: spec.shard_id.clone(),
        candidate_id: spec.candidate_id.clone(),
        is_baseline: spec.is_baseline,
        host_class: host_fp.class_id(),
        host_fingerprint: host_fp.clone(),
        host_page_size_bytes: crate::sysctl::HostKernelCaps::detect_page_size(),
        scenario: spec.scenario_name.clone(),
        regime: spec.regime,
        pair_index: spec.pair_index,
        ab_order: spec.ab_order,
        offered_rps: spec.offered_rps,
        goodput_rps: lg.goodput_rps,
        error_rate: lg.error_rate,
        latency,
        server_cpu_secs,
        host_steal_pct: contam
            .steal_ratio
            .map(|r| (r * 100.0).clamp(0.0, 100.0))
            .filter(|p| p.is_finite()),
        completed_requests: lg.completed_requests,
        server_netns,
        client_netns,
        server_qdisc: Some(crate::stats::TrialQdiscProof {
            qdisc: srv_qdisc_rep
                .after_kind
                .clone()
                .unwrap_or_else(|| srv_qdisc_rep.expected_qdisc.clone()),
            verified_active: srv_qdisc_rep.ok,
            observed_packets: srv_qdisc_rep.packets_delta.unwrap_or(0),
        }),
        client_qdisc: Some(crate::stats::TrialQdiscProof {
            qdisc: cli_qdisc_rep
                .after_kind
                .clone()
                .unwrap_or_else(|| cli_qdisc_rep.expected_qdisc.clone()),
            verified_active: cli_qdisc_rep.ok,
            observed_packets: cli_qdisc_rep.packets_delta.unwrap_or(0),
        }),
        ebpf_cid_evidence: obs.ebpf_cid_evidence.clone(),
        knobs: spec.knobs.clone(),
        status,
        timestamp_unix_ms,
    };

    Ok(EvaluatedAttempt {
        record,
        retryable,
        server_qdisc: srv_qdisc_rep,
        client_qdisc: cli_qdisc_rep,
        server_cross_check: srv_xc,
        client_cross_check: cli_xc,
        contamination: contam,
    })
}

/// Run up to `1 + max_retries` trial attempts via `attempt_fn`, immediately
/// returning on the first [`TrialStatus::Valid`] attempt (or on a non-retryable
/// discard such as `--max-bytes` stop) while preserving all discarded attempts
/// for auditability (§8).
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
        let retryable = eval.retryable;
        attempts.push(eval.record.clone());
        last = Some(eval);
        if is_valid || !retryable {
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

/// Append measurement-boundary barrier flags (`--warmup-done-file`,
/// `--measure-go-file`, `--measure-done-file`) to a `tokio-tune-loadgen` arg vector.
pub fn append_loadgen_barrier_args(
    args: &mut Vec<String>,
    warmup_done_file: &Path,
    measure_go_file: &Path,
    measure_done_file: &Path,
) {
    args.push("--warmup-done-file".to_owned());
    args.push(warmup_done_file.display().to_string());
    args.push("--measure-go-file".to_owned());
    args.push(measure_go_file.display().to_string());
    args.push("--measure-done-file".to_owned());
    args.push(measure_done_file.display().to_string());
}

static BARRIER_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomically create a gate file (`measure.go`) inside `gate_dir` without ever
/// following a symlink or overwriting an existing path: writes a unique
/// `create_new` (`O_CREAT | O_EXCL`) temp file, sets explicit permissions, and
/// links it into place with `fs::hard_link` (which fails with `AlreadyExists`
/// if any entry or symlink already exists at `filename`).
pub fn write_gate_file_atomic_nofollow(
    gate_dir: &Path,
    filename: &str,
    contents: &[u8],
    world_readable: bool,
) -> Result<PathBuf, ProviderError> {
    let mut comps = Path::new(filename).components();
    let valid_name = matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::Normal(_)), None)
    );
    if !valid_name {
        return Err(invalid_input(
            "barrier.filename",
            format!("gate filename `{filename}` must be a single path component"),
        ));
    }

    let target = gate_dir.join(filename);
    let seq = BARRIER_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = gate_dir.join(format!(".{filename}.tmp.{}.{seq}", std::process::id()));

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(if world_readable { 0o644 } else { 0o600 });
    }
    let mut file = open_opts.open(&tmp).map_err(|source| ProviderError::Io {
        path: tmp.clone(),
        source,
    })?;
    if let Err(source) = file.write_all(contents).and_then(|()| file.flush()) {
        let _ = fs::remove_file(&tmp);
        return Err(ProviderError::Io { path: tmp, source });
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if world_readable { 0o644 } else { 0o600 };
        if let Err(source) = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)) {
            let _ = fs::remove_file(&tmp);
            return Err(ProviderError::Io { path: tmp, source });
        }
    }

    let link_res = fs::hard_link(&tmp, &target);
    let _ = fs::remove_file(&tmp);
    link_res.map_err(|source| ProviderError::Io {
        path: target.clone(),
        source,
    })?;
    Ok(target)
}

/// Planned ownership and permission layout for [`BarrierDirGuard`], separated
/// from filesystem execution so all root / `--sudo` / `--run-as` combinations
/// can be verified deterministically in unit tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BarrierPrivilegePlan {
    /// Mode applied to the controller-owned `gate_dir` (`0o755` when workload
    /// runs under a different UID, `0o700` when same UID).
    pub gate_dir_mode: u32,
    /// Whether `measure.go` inside `gate_dir` needs mode `0o644` (`true`) or
    /// `0o600` (`false`).
    pub world_readable_gate: bool,
    /// If `Some((uid, gid))`, `markers_dir` must be created and removed under
    /// that workload identity via `setpriv` (prefixed with `sudo -n` when
    /// `use_sudo_for_markers` is `true`).
    pub markers_drop_to: Option<(u32, u32)>,
    /// Mode passed to `mkdir -m` for `markers_dir` (`"700"` when controller is
    /// root or same-UID; `"711"` when controller is non-root with `--sudo` so
    /// controller can `symlink_metadata` known marker names while only the
    /// workload UID can list or write entries).
    pub markers_dir_mode: &'static str,
    /// `true` when `setpriv` for `markers_dir` must be invoked via `sudo -n`.
    pub use_sudo_for_markers: bool,
}

impl BarrierPrivilegePlan {
    /// Compute the privilege layout for barrier directories given the
    /// controller's `(uid, gid)`, resolved workload `drop_to`, and `use_sudo`.
    ///
    /// Fails closed if a non-root controller attempts to switch to a different
    /// workload `(uid, gid)` without `use_sudo`.
    pub fn resolve(
        current_uid_gid: Option<(u32, u32)>,
        drop_to: Option<(u32, u32)>,
        use_sudo: bool,
    ) -> Result<Self, ProviderError> {
        let running_as_root = matches!(current_uid_gid, Some((0, _)));
        let workload_differs =
            drop_to.is_some_and(|(uid, gid)| current_uid_gid != Some((uid, gid)));

        if !workload_differs {
            return Ok(Self {
                gate_dir_mode: 0o700,
                world_readable_gate: false,
                markers_drop_to: None,
                markers_dir_mode: "700",
                use_sudo_for_markers: false,
            });
        }

        let (uid, gid) = drop_to.expect("checked workload_differs");
        if running_as_root {
            Ok(Self {
                gate_dir_mode: 0o755,
                world_readable_gate: true,
                markers_drop_to: Some((uid, gid)),
                markers_dir_mode: "700",
                use_sudo_for_markers: false,
            })
        } else if use_sudo {
            Ok(Self {
                gate_dir_mode: 0o755,
                world_readable_gate: true,
                markers_drop_to: Some((uid, gid)),
                markers_dir_mode: "711",
                use_sudo_for_markers: true,
            })
        } else {
            Err(invalid_input(
                "local_netns.privilege_policy",
                format!(
                    "cannot switch workload execution to {uid}:{gid} from non-root controller without `--sudo`"
                ),
            ))
        }
    }

    /// Build the exact `[sudo -n] setpriv ... mkdir` command for `markers_dir`,
    /// or `None` when the controller creates `markers_dir` directly.
    #[must_use]
    pub fn markers_mkdir_command(&self, markers_dir: &Path) -> Option<ExecRequest> {
        let (uid, gid) = self.markers_drop_to?;
        let args = vec![
            "--reuid".to_owned(),
            uid.to_string(),
            "--regid".to_owned(),
            gid.to_string(),
            "--clear-groups".to_owned(),
            "--no-new-privs".to_owned(),
            "--".to_owned(),
            "mkdir".to_owned(),
            "-m".to_owned(),
            self.markers_dir_mode.to_owned(),
            "--".to_owned(),
            markers_dir.display().to_string(),
        ];
        Some(privileged_request(
            self.use_sudo_for_markers,
            "setpriv",
            args,
        ))
    }

    /// Build the exact `[sudo -n] setpriv ... rm -rf` command for `markers_dir`,
    /// or `None` when the controller removes `markers_dir` directly.
    #[must_use]
    pub fn markers_rm_command(&self, markers_dir: &Path) -> Option<ExecRequest> {
        let (uid, gid) = self.markers_drop_to?;
        let args = vec![
            "--reuid".to_owned(),
            uid.to_string(),
            "--regid".to_owned(),
            gid.to_string(),
            "--clear-groups".to_owned(),
            "--no-new-privs".to_owned(),
            "--".to_owned(),
            "rm".to_owned(),
            "-rf".to_owned(),
            "--".to_owned(),
            markers_dir.display().to_string(),
        ];
        Some(privileged_request(
            self.use_sudo_for_markers,
            "setpriv",
            args,
        ))
    }
}

/// RAII temporary barrier directories removed when the trial attempt finishes.
///
/// Strictly separates:
/// - `gate_dir`: owned by the controller process (root when EUID 0), mode
///   `0755` when the workload runs under a different UID (`0700` otherwise),
///   holding the controller-written `measure.go` gate so config-controlled
///   workloads can stat/read it but cannot plant symlinks or modify entries.
/// - `markers_dir`: owned by the workload UID:GID (mode `0700` under root or
///   same-UID controller; `0711` under non-root `--sudo --run-as` so the
///   controller can `symlink_metadata` known marker names while only the
///   workload UID can write entries).
#[derive(Debug)]
pub struct BarrierDirGuard {
    gate_dir: PathBuf,
    markers_dir: PathBuf,
    plan: BarrierPrivilegePlan,
}

impl BarrierDirGuard {
    /// Create fresh, separated `gate_dir` and `markers_dir` directories for a
    /// trial attempt.
    pub fn create(
        run_id: &str,
        attempt: usize,
        drop_to: Option<(u32, u32)>,
        use_sudo: bool,
    ) -> Result<Self, ProviderError> {
        let plan = BarrierPrivilegePlan::resolve(detect_current_uid_gid(), drop_to, use_sudo)?;

        let safe_run_id: String = run_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .take(40)
            .collect();

        let (gate_dir, markers_dir) = loop {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = BARRIER_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let suffix = format!(
                "{safe_run_id}-{}-{attempt}-{nanos}-{seq}",
                std::process::id()
            );
            let gate = std::env::temp_dir().join(format!("tokio-tune-gate-{suffix}"));
            let markers = std::env::temp_dir().join(format!("tokio-tune-markers-{suffix}"));

            // Atomic mkdir (`create_dir`, never `create_dir_all`) fails if a
            // symlink or pre-existing directory is already at `gate`.
            match fs::create_dir(&gate) {
                Ok(()) => break (gate, markers),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(ProviderError::Io { path: gate, source });
                }
            }
        };

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(source) =
                fs::set_permissions(&gate_dir, fs::Permissions::from_mode(plan.gate_dir_mode))
            {
                let _ = fs::remove_dir_all(&gate_dir);
                return Err(ProviderError::Io {
                    path: gate_dir,
                    source,
                });
            }
        }

        if let Some(mkdir_req) = plan.markers_mkdir_command(&markers_dir) {
            let status = Command::new(&mkdir_req.program)
                .args(&mkdir_req.args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|source| {
                    let _ = fs::remove_dir_all(&gate_dir);
                    ProviderError::CommandIo {
                        program: mkdir_req.program.clone(),
                        source,
                    }
                })?;
            if !status.success() {
                let _ = fs::remove_dir_all(&gate_dir);
                let (uid, gid) = plan.markers_drop_to.unwrap_or((0, 0));
                return Err(ProviderError::Telemetry {
                    reason: format!(
                        "failed to create workload markers directory `{}` as {uid}:{gid}",
                        markers_dir.display()
                    ),
                });
            }
        } else {
            if let Err(source) = fs::create_dir(&markers_dir) {
                let _ = fs::remove_dir_all(&gate_dir);
                return Err(ProviderError::Io {
                    path: markers_dir,
                    source,
                });
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(source) =
                    fs::set_permissions(&markers_dir, fs::Permissions::from_mode(0o700))
                {
                    let _ = fs::remove_dir_all(&gate_dir);
                    let _ = fs::remove_dir_all(&markers_dir);
                    return Err(ProviderError::Io {
                        path: markers_dir,
                        source,
                    });
                }
            }
        }

        Ok(Self {
            gate_dir,
            markers_dir,
            plan,
        })
    }

    /// Controller-owned directory where `measure.go` is written.
    #[must_use]
    pub fn gate_dir(&self) -> &Path {
        &self.gate_dir
    }

    /// Full path to `measure.go` inside [`Self::gate_dir`].
    #[must_use]
    pub fn gate_file(&self) -> PathBuf {
        self.gate_dir.join("measure.go")
    }

    /// Workload-owned directory where worker marker files are created.
    #[must_use]
    pub fn markers_dir(&self) -> &Path {
        &self.markers_dir
    }

    /// Whether `measure.go` needs `0644` permissions so dropped-privilege
    /// workloads can read it across UID boundaries.
    #[must_use]
    pub const fn world_readable_gate(&self) -> bool {
        self.plan.world_readable_gate
    }
}

impl Drop for BarrierDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.gate_dir);
        if let Some(rm_req) = self.plan.markers_rm_command(&self.markers_dir) {
            let removed_unpriv = Command::new(&rm_req.program)
                .args(&rm_req.args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if !removed_unpriv {
                let _ = fs::remove_dir_all(&self.markers_dir);
            }
        } else {
            let _ = fs::remove_dir_all(&self.markers_dir);
        }
    }
}

/// RAII worker-thread pool managing concurrent loadgen subprocesses for a trial
/// attempt.
///
/// Guarantees that even on early error return (`?`) or unwind (e.g. a failed
/// pre/post qdisc snapshot), every worker's measurement gate is unblocked with
/// `"abort\n"`, every active child process group is terminated, and every
/// worker thread is joined before [`BarrierDirGuard`], [`ProcessTreeGuard`], or
/// [`SysctlTransaction`] drops.
pub struct LoadgenWorkerPool {
    handles: Vec<thread::JoinHandle<CancellableExec>>,
    cancel: Arc<AtomicBool>,
    gate_dir: PathBuf,
    world_readable_gate: bool,
    gate_released: bool,
}

impl LoadgenWorkerPool {
    /// Spawn one background thread per command in `commands`, returning the
    /// RAII pool guard alongside per-worker exit flags paired 1:1 with
    /// `commands`.
    #[must_use]
    pub fn spawn(
        commands: Vec<ExecRequest>,
        gate_dir: PathBuf,
        world_readable_gate: bool,
    ) -> (Self, Vec<Arc<AtomicBool>>) {
        let cancel = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::with_capacity(commands.len());
        let mut exited_flags = Vec::with_capacity(commands.len());

        for req in commands {
            let exited = Arc::new(AtomicBool::new(false));
            let exited_ref = Arc::clone(&exited);
            let cancel_ref = Arc::clone(&cancel);
            handles.push(thread::spawn(move || {
                let runner = SystemCommandRunner;
                let res = match runner.run_cancellable(&req, Some(&cancel_ref)) {
                    CancellableExec::Cancelled => CancellableExec::Cancelled,
                    CancellableExec::Completed(Ok(out)) => {
                        if out.is_success() {
                            CancellableExec::Completed(Ok(out))
                        } else {
                            CancellableExec::Completed(Err(ProviderError::CommandFailed {
                                program: req.program,
                                args: req.args,
                                exit_code: out.exit_code,
                                stderr: out.stderr,
                            }))
                        }
                    }
                    CancellableExec::Completed(Err(err)) => CancellableExec::Completed(Err(err)),
                };
                exited_ref.store(true, Ordering::Release);
                res
            }));
            exited_flags.push(exited);
        }

        (
            Self {
                handles,
                cancel,
                gate_dir,
                world_readable_gate,
                gate_released: false,
            },
            exited_flags,
        )
    }

    /// Atomically release `measure.go` with `"go\n"` inside the controller-owned
    /// `gate_dir` without following symlinks.
    pub fn release_gate_go(&mut self) -> Result<(), ProviderError> {
        if self.gate_released {
            return Ok(());
        }
        self.gate_released = true;
        let _ = write_gate_file_atomic_nofollow(
            &self.gate_dir,
            "measure.go",
            b"go\n",
            self.world_readable_gate,
        )?;
        Ok(())
    }

    /// Signal cancellation, write `"abort\n"` to `measure.go` if not yet
    /// released, and join every worker thread, returning any outputs and the
    /// first genuine non-cancellation error observed.
    pub fn abort_and_collect(mut self) -> (Vec<ExecOutput>, Option<ProviderError>) {
        self.signal_abort();
        self.drain_join()
    }

    /// Join every worker thread normally (without cancelling), returning all
    /// successful outputs and the first error if any worker failed or panicked.
    pub fn join_all(mut self) -> (Vec<ExecOutput>, Option<ProviderError>) {
        self.drain_join()
    }

    fn signal_abort(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if !self.gate_released {
            self.gate_released = true;
            let _ = write_gate_file_atomic_nofollow(
                &self.gate_dir,
                "measure.go",
                b"abort\n",
                self.world_readable_gate,
            );
        }
    }

    fn drain_join(&mut self) -> (Vec<ExecOutput>, Option<ProviderError>) {
        let mut outputs = Vec::with_capacity(self.handles.len());
        let mut first_err: Option<ProviderError> = None;
        for h in self.handles.drain(..) {
            match h.join() {
                Ok(CancellableExec::Completed(Ok(out))) => outputs.push(out),
                Ok(CancellableExec::Completed(Err(err))) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Ok(CancellableExec::Cancelled) => {}
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(ProviderError::Telemetry {
                            reason: "loadgen worker thread panicked".to_owned(),
                        });
                    }
                }
            }
        }
        (outputs, first_err)
    }
}

impl Drop for LoadgenWorkerPool {
    fn drop(&mut self) {
        if !self.handles.is_empty() {
            self.signal_abort();
            let _ = self.drain_join();
        }
    }
}

/// Outcome of polling a set of loadgen barrier marker files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarrierWaitStatus {
    /// Every expected marker file appeared before `timeout`.
    AllReady,
    /// At least one worker thread exited while its corresponding marker file
    /// was still missing.
    WorkerExitedEarly,
    /// `timeout` elapsed before all markers appeared.
    TimedOut,
}

/// Poll until every path in `markers` exists (via `symlink_metadata`, never
/// following symlinks), or until a worker whose paired marker is still missing
/// sets its `worker_exited[idx]` flag to `true`, or until `timeout` expires.
///
/// Workers that already wrote their marker and exited cleanly do NOT trigger
/// [`BarrierWaitStatus::WorkerExitedEarly`] while peer workloads are still
/// completing.
#[must_use]
pub fn wait_for_barrier_files(
    markers: &[PathBuf],
    worker_exited: &[Arc<AtomicBool>],
    timeout: Duration,
) -> BarrierWaitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if markers.iter().all(|p| fs::symlink_metadata(p).is_ok()) {
            return BarrierWaitStatus::AllReady;
        }
        for (idx, marker) in markers.iter().enumerate() {
            if fs::symlink_metadata(marker).is_ok() {
                continue;
            }
            if let Some(flag) = worker_exited.get(idx)
                && flag.load(Ordering::Acquire)
            {
                // Re-check marker after Acquire load to eliminate TOCTOU when a
                // worker created its marker immediately before exiting.
                if fs::symlink_metadata(marker).is_err() {
                    return BarrierWaitStatus::WorkerExitedEarly;
                }
            }
        }
        if Instant::now() >= deadline {
            return BarrierWaitStatus::TimedOut;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// Orchestrate a single live §8 trial inside an already-provisioned `LocalNetns`
/// topology, including exclusive prefix lease verification, qdisc verification,
/// sysctl snapshot/apply/restore, measurement-window-aligned server probe &
/// `nstat -az` cross-check, `/proc/stat` steal-time sampling, safe stale
/// probe-socket cleanup, and automatic retry on contamination.
pub fn run_local_netns_trial(
    provider: &LocalNetns<SystemCommandRunner>,
    harness: &HarnessConfig,
    nodes: &ProvisionedNodes,
    spec: &TrialExecutionSpec,
) -> Result<TrialExecutionOutcome, ProviderError> {
    harness
        .validate()
        .map_err(|e| invalid_input("harness", e.to_string()))?;
    validate_supported_ready_probe(&harness.target.ready)?;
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
    let _trial_lease = provider.ensure_prefix_lease(&prefix, &nodes.run_id)?;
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

    // Validate workload specs and wrapping up front so bad config fails
    // immediately before touching netem, sysctls, or spawning processes.
    let weights = harness.normalized_workload_weights();
    let shares: Vec<f64> = weights.iter().map(|(_, s)| *s).collect();
    let byte_allocs = spec
        .max_bytes
        .map(|total| allocate_byte_budget(total, &shares));
    let resolved_loadgen_bin = relativize_path_for_workload_uid(&if let Some(ref helper) =
        spec.probe_ready_helper
        && spec.loadgen_bin.is_none()
    {
        resolve_loadgen_bin_with_exe(None, Some(helper))
    } else {
        resolve_loadgen_bin(spec.loadgen_bin.as_deref())
    });
    let loadgen_program = resolved_loadgen_bin.display().to_string();
    let load_timeout = spec.warmup + spec.duration + Duration::from_secs(60);
    let mut base_loadgen_args = Vec::with_capacity(harness.workloads.len());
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
        let dry_req = ExecRequest::new(loadgen_program.clone())
            .args(args.clone())
            .cpus(client_node.allowed_cpus.clone())
            .timeout(load_timeout);
        let _ = provider.wrap_node_exec(client_node, &dry_req)?;
        base_loadgen_args.push(args);
    }

    let workload_drop_to = resolve_workload_uid_gid_for_mode(
        provider.config().privilege_policy,
        detect_current_uid_gid(),
        detect_sudo_uid_gid(),
        provider.config().use_sudo,
    )?;
    // Validate barrier privilege transitions (e.g. non-root `--run-as` without
    // `--sudo`) up front before modifying netem, qdiscs, or sysctls.
    let _ = BarrierPrivilegePlan::resolve(
        detect_current_uid_gid(),
        workload_drop_to,
        provider.config().use_sudo,
    )?;

    provider.apply_scenario(&prefix, scenario, mtu)?;
    provider.apply_endpoint_qdisc(&prefix, effective_qdisc)?;

    run_trial_attempts_with_retries(spec.max_retries, |attempt| {
        // 1. Snapshot & apply candidate sysctls (acquiring exclusive host-wide
        //    lease for host-scoped writers or shared host-defaults lease for
        //    baseline/netns-only trials; RAII restored on exit/drop).
        let sysctl_tx = SysctlTransaction::apply_with_lock_dir(
            provider.runner(),
            provider.config().use_sudo,
            server_ns,
            host_fp.kernel.as_ref(),
            &filtered_sysctls,
            &provider.config().lock_dir,
            provider.uses_sudo_lock_helper(),
        )?;

        // 2. Clean any stale stream probe socket owned by the workload user
        //    from a previously killed run (executing liveness check + unlink
        //    strictly under workload identity when dropping privileges), and
        //    arm an RAII guard declared BEFORE `target_guard` so drop order
        //    stops the target first and unlinks ONLY this run's socket inode.
        if let Some(ref sock) = harness.target.probe_socket {
            let _ = cleanup_stale_unix_socket_for_workload_with_helper(
                sock,
                None,
                workload_drop_to,
                provider.config().use_sudo,
                spec.probe_ready_helper.as_deref(),
            )?;
        }
        let mut probe_socket_cleanup = ProbeSocketCleanupGuard::with_helper(
            harness.target.probe_socket.clone(),
            workload_drop_to,
            provider.config().use_sudo,
            spec.probe_ready_helper.clone(),
        );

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
        let mut target_guard =
            ProcessTreeGuard::spawn(&wrapped_target, provider.config().use_sudo)?;

        // 4. Wait for readiness inside server netns and record the created
        //    probe socket inode owned by this trial run.
        wait_for_target_ready(
            provider,
            &nodes.server,
            &harness.target.ready,
            harness.target.ready_timeout.as_duration(),
            spec.probe_ready_helper.as_deref(),
            &mut target_guard,
        )?;
        probe_socket_cleanup.record_created_socket();

        // 5. Launch weighted open-loop loadgen workers with strictly separated
        //    controller-owned gate_dir (`measure.go`) and workload-owned
        //    markers_dir (`warmup-*.done`, `measure-*.done`), managed by an
        //    RAII `LoadgenWorkerPool` declared AFTER `barrier_dir` so any early
        //    error/unwind aborts and joins all workers before cleanup.
        let barrier_dir = BarrierDirGuard::create(
            &spec.run_id,
            attempt,
            workload_drop_to,
            provider.config().use_sudo,
        )?;
        let go_file = barrier_dir.gate_file();
        let mut warmup_markers = Vec::with_capacity(base_loadgen_args.len());
        let mut done_markers = Vec::with_capacity(base_loadgen_args.len());
        let mut wrapped_loadgens = Vec::with_capacity(base_loadgen_args.len());

        for (idx, base_args) in base_loadgen_args.iter().enumerate() {
            let w_done = barrier_dir.markers_dir().join(format!("warmup-{idx}.done"));
            let m_done = barrier_dir
                .markers_dir()
                .join(format!("measure-{idx}.done"));
            let mut args = base_args.clone();
            append_loadgen_barrier_args(&mut args, &w_done, &go_file, &m_done);
            let req = ExecRequest::new(loadgen_program.clone())
                .args(args)
                .cpus(client_node.allowed_cpus.clone())
                .timeout(load_timeout);
            wrapped_loadgens.push(provider.wrap_node_exec(client_node, &req)?);
            warmup_markers.push(w_done);
            done_markers.push(m_done);
        }

        let (mut worker_pool, worker_exited) = LoadgenWorkerPool::spawn(
            wrapped_loadgens,
            barrier_dir.gate_dir().to_path_buf(),
            barrier_dir.world_readable_gate(),
        );

        // 6. Wait for all loadgen workers to finish connection setup + warmup.
        //    Reject unsuccessful warmup barrier completion immediately after
        //    aborting and joining every worker.
        let warmup_wait_timeout = spec.warmup + Duration::from_secs(45);
        let warmup_status =
            wait_for_barrier_files(&warmup_markers, &worker_exited, warmup_wait_timeout);
        if warmup_status != BarrierWaitStatus::AllReady {
            let (_, first_load_err) = worker_pool.abort_and_collect();
            drop(barrier_dir);
            target_guard.stop();
            drop(probe_socket_cleanup);
            let _ = sysctl_tx.restore();
            if let Some(err) = first_load_err {
                return Err(err);
            }
            return Err(match warmup_status {
                BarrierWaitStatus::TimedOut => ProviderError::Timeout {
                    command: "loadgen warmup-done barrier".to_owned(),
                    timeout: warmup_wait_timeout,
                },
                BarrierWaitStatus::WorkerExitedEarly => ProviderError::Telemetry {
                    reason: "loadgen worker exited before signaling warmup-done barrier".to_owned(),
                },
                BarrierWaitStatus::AllReady => unreachable!(),
            });
        }

        // Let trailing warmup ACKs/retransmits drain through `tc netem` so
        // paired `probe`/`/proc/net` and `nstat -az` snapshots see a quiescent
        // link, then capture each endpoint's pair back-to-back. Any `?` drops
        // `worker_pool` cleanly (writing `"abort\n"`, cancelling & joining all
        // workers) before `barrier_dir`, `target_guard`, and `sysctl_tx` unwind.
        let before_quiesce = netem_quiesce_delay(&scenario.netem, false);
        if !before_quiesce.is_zero() {
            thread::sleep(before_quiesce);
        }
        let (qdisc_server_before, qdisc_client_before) =
            provider.read_endpoint_qdisc_stats(&prefix)?;
        let proc_stat_before = read_host_proc_stat_cpu().ok();
        let has_probe = harness.target.probe_socket.is_some();
        #[cfg(unix)]
        let probe_before = harness.target.probe_socket.as_deref().map(|p| {
            fetch_probe_snapshot_unix_for_workload(
                p,
                workload_drop_to,
                provider.config().use_sudo,
                spec.probe_ready_helper.as_deref(),
            )
            .map_err(|e| e.to_string())
        });
        #[cfg(not(unix))]
        let probe_before: Option<Result<ProbeSnapshot, String>> = harness
            .target
            .probe_socket
            .as_ref()
            .map(|_| Err("Unix domain sockets are unsupported on this platform".to_owned()));
        let server_proc_before = if has_probe {
            None
        } else {
            provider.snapshot_netns_proc(server_ns).ok()
        };
        let nstat_server_before = provider.snapshot_nstat(server_ns).ok();
        let client_proc_before = provider.snapshot_netns_proc(client_ns).ok();
        let nstat_client_before = provider.snapshot_nstat(client_ns).ok();

        // Atomically release `measure.go` inside the controller-owned gate_dir.
        worker_pool.release_gate_go()?;

        // 7. Wait for EVERY loadgen worker to signal its `measure-*.done`
        //    marker (ignoring clean exits of peers whose markers already exist).
        //    Reject unsuccessful measurement barrier completion so post-trial
        //    snapshots can never undercount server CPU or transport activity.
        let measure_wait_timeout = spec.duration + Duration::from_secs(45);
        let measure_status =
            wait_for_barrier_files(&done_markers, &worker_exited, measure_wait_timeout);
        if measure_status != BarrierWaitStatus::AllReady {
            let (_, first_load_err) = worker_pool.abort_and_collect();
            drop(barrier_dir);
            target_guard.stop();
            drop(probe_socket_cleanup);
            let _ = sysctl_tx.restore();
            if let Some(err) = first_load_err {
                return Err(err);
            }
            return Err(match measure_status {
                BarrierWaitStatus::TimedOut => ProviderError::Timeout {
                    command: "loadgen measure-done barrier".to_owned(),
                    timeout: measure_wait_timeout,
                },
                BarrierWaitStatus::WorkerExitedEarly => ProviderError::Telemetry {
                    reason: "loadgen worker exited before signaling measure-done barrier; refusing misaligned post-measurement snapshots".to_owned(),
                },
                BarrierWaitStatus::AllReady => unreachable!(),
            });
        }

        // Join all loadgen workers first so closing TCP FINs / QUIC close
        // frames are emitted before quiescing `tc netem`; otherwise a delayed
        // FIN wave from worker exit lands right between `probe_after` and
        // `nstat_server_after` on high-RTT scenarios.
        let (worker_outputs, first_load_err) = worker_pool.join_all();
        drop(barrier_dir);
        if let Some(err) = first_load_err {
            target_guard.stop();
            drop(probe_socket_cleanup);
            let _ = sysctl_tx.restore();
            return Err(err);
        }
        let after_quiesce = netem_quiesce_delay(&scenario.netem, true);
        if !after_quiesce.is_zero() {
            thread::sleep(after_quiesce);
        }

        // Capture each endpoint's `probe`/`/proc/net` and `nstat -az` snapshots
        // immediately back-to-back on the now-quiescent link.
        #[cfg(unix)]
        let probe_after = harness.target.probe_socket.as_deref().map(|p| {
            fetch_probe_snapshot_unix_for_workload(
                p,
                workload_drop_to,
                provider.config().use_sudo,
                spec.probe_ready_helper.as_deref(),
            )
            .map_err(|e| e.to_string())
        });
        #[cfg(not(unix))]
        let probe_after: Option<Result<ProbeSnapshot, String>> = harness
            .target
            .probe_socket
            .as_ref()
            .map(|_| Err("Unix domain sockets are unsupported on this platform".to_owned()));
        let server_proc_after = if has_probe {
            None
        } else {
            provider.snapshot_netns_proc(server_ns).ok()
        };
        let nstat_server_after = provider.snapshot_nstat(server_ns).ok();
        let client_proc_after = provider.snapshot_netns_proc(client_ns).ok();
        let nstat_client_after = provider.snapshot_nstat(client_ns).ok();
        let proc_stat_after = read_host_proc_stat_cpu().ok();
        let qdisc_after_res = provider.read_endpoint_qdisc_stats(&prefix);
        let ebpf_cid_evidence =
            capture_server_ebpf_cid_evidence(provider, &nodes.server, harness, spec);

        // 8. Stop server process tree, clean stale probe socket, and restore sysctls.
        target_guard.stop();
        drop(probe_socket_cleanup);
        let (qdisc_server_after, qdisc_client_after) = match qdisc_after_res {
            Ok(pair) => pair,
            Err(err) => {
                let _ = sysctl_tx.restore();
                return Err(err);
            }
        };
        sysctl_tx.restore()?;

        let mut loadgen_reports = Vec::with_capacity(worker_outputs.len());
        for out in worker_outputs {
            let rep = serde_json::from_str::<LoadgenSummaryReport>(&out.stdout).map_err(|e| {
                ProviderError::Telemetry {
                    reason: format!("invalid `tokio-tune-loadgen` JSON output: {e}"),
                }
            })?;
            loadgen_reports.push(rep);
        }

        let probe = match (probe_before, probe_after) {
            (Some(before), Some(after)) => ProbeObservation::configured(before, after),
            _ => ProbeObservation::Unconfigured,
        };
        let obs = TrialAttemptObservation {
            expected_qdisc: effective_qdisc.to_owned(),
            qdisc_server_before,
            qdisc_server_after,
            qdisc_client_before,
            qdisc_client_after,
            proc_stat_before,
            proc_stat_after,
            probe,
            server_proc_before,
            server_proc_after,
            client_proc_before,
            client_proc_after,
            nstat_server_before,
            nstat_server_after,
            nstat_client_before,
            nstat_client_after,
            loadgen_reports,
            ebpf_cid_evidence,
        };
        evaluate_trial_observation(spec, &host_fp, &obs)
    })
}

/// Capture listener-specific `BPF_PROG_TYPE_SK_REUSEPORT` confirmation evidence
/// across every distinct multi-endpoint QUIC listener on `server_node` when a
/// non-baseline trial enables multi-endpoint QUIC sharding or
/// `[topology].ebpf_cid_routing = "verified"`.
pub fn capture_server_ebpf_cid_evidence<P: Provider>(
    provider: &P,
    server_node: &NodeHandle,
    harness: &HarnessConfig,
    spec: &TrialExecutionSpec,
) -> Option<crate::topology::EbpfCidProbeResult> {
    if spec.is_baseline {
        return None;
    }

    let mut quinn_endpoints_by_section: BTreeMap<String, usize> = BTreeMap::new();
    if let Some(prof) = spec
        .profile_path
        .as_deref()
        .and_then(|p| tokio_tune::Profile::from_file(p).ok())
    {
        for (sec, q) in &prof.quinn {
            let mut ep = q.endpoints.unwrap_or(1);
            for ov in &q.when {
                if let Some(w_ep) = ov.endpoints {
                    ep = ep.max(w_ep);
                }
            }
            quinn_endpoints_by_section.insert(sec.clone(), ep);
        }
    }
    for (k, v) in &spec.knobs {
        if let Some(sec) = k
            .strip_prefix("quinn.")
            .and_then(|rest| rest.strip_suffix(".endpoints"))
            && let KnobValue::Int(n) = v
            && *n >= 1
        {
            quinn_endpoints_by_section.insert(sec.to_owned(), *n as usize);
        }
    }

    let ebpf_verified_mode =
        harness.topology.ebpf_cid_routing == crate::harness_config::EbpfCidRoutingMode::Verified;
    let required_listeners = crate::topology::resolve_required_quic_listeners(
        &harness.workloads,
        &server_node.address,
        &quinn_endpoints_by_section,
        ebpf_verified_mode,
    );
    if required_listeners.is_empty() {
        return None;
    }

    struct ServerNetnsProbeRunner<'a, P: Provider> {
        provider: &'a P,
        server_node: &'a NodeHandle,
    }
    impl<P: Provider> CommandRunner for ServerNetnsProbeRunner<'_, P> {
        fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
            self.provider.exec(self.server_node, req)
        }
    }

    let runner = ServerNetnsProbeRunner {
        provider,
        server_node,
    };
    let targets: Vec<crate::topology::ListenerReuseportTarget> = required_listeners
        .iter()
        .map(|l| crate::topology::ListenerReuseportTarget {
            bind_addr: l.bind_addr.clone(),
            server_pid: None,
        })
        .collect();
    let per_listener = crate::topology::probe_ebpf_cid_steering_listeners(
        &runner,
        &targets,
        harness.topology.ebpf_cid_program.as_deref(),
    );
    crate::topology::aggregate_trial_ebpf_cid_listeners(
        &per_listener,
        harness.topology.ebpf_cid_program.as_deref(),
        &required_listeners,
    )
}

fn check_ready_helper_output(out: &ExecOutput) -> Result<bool, ProviderError> {
    if out.is_success() {
        return Ok(true);
    }
    let stderr = out.stderr.trim();
    if stderr.contains("unsupported provider operation") {
        return Err(ProviderError::Unsupported {
            reason: stderr.to_owned(),
        });
    }
    if stderr.contains("invalid provider input") {
        return Err(invalid_input("target.ready", stderr.to_owned()));
    }
    Ok(false)
}

fn wait_for_target_ready(
    provider: &LocalNetns<SystemCommandRunner>,
    server_node: &NodeHandle,
    ready: &ReadyProbe,
    timeout: Duration,
    helper_override: Option<&Path>,
    target_guard: &mut ProcessTreeGuard,
) -> Result<(), ProviderError> {
    validate_supported_ready_probe(ready)?;
    let deadline = Instant::now() + timeout;
    let poll_timeout = Duration::from_millis(250);
    let helper_exe = helper_override
        .map(Path::to_path_buf)
        .or_else(|| {
            std::env::current_exe().ok().filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "cargo-tokio-tune" || n == "cargo-tokio-tune.exe")
            })
        })
        .map(|p| relativize_path_for_workload_uid(&p));
    let mut last_probe_err: Option<String> = None;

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
            ReadyProbe::Unix(path) => {
                if let Some(ref exe) = helper_exe {
                    let req = ExecRequest::new(exe.display().to_string())
                        .args([
                            "internal-probe-ready",
                            "--unix",
                            &path.display().to_string(),
                        ])
                        .timeout(Duration::from_secs(2));
                    match provider.exec(server_node, &req) {
                        Ok(out) => {
                            let ok = check_ready_helper_output(&out)?;
                            if !ok {
                                let msg = out.stderr.trim();
                                last_probe_err = Some(if msg.is_empty() {
                                    format!("exit {:?}", out.exit_code)
                                } else {
                                    msg.to_owned()
                                });
                            }
                            ok
                        }
                        Err(
                            e @ (ProviderError::Unsupported { .. }
                            | ProviderError::InvalidInput { .. }),
                        ) => return Err(e),
                        Err(err) => {
                            last_probe_err = Some(err.to_string());
                            false
                        }
                    }
                } else {
                    match probe_ready_once(ready, poll_timeout) {
                        Ok(()) => true,
                        Err(
                            e @ (ProviderError::Unsupported { .. }
                            | ProviderError::InvalidInput { .. }),
                        ) => return Err(e),
                        Err(err) => {
                            last_probe_err = Some(err.to_string());
                            false
                        }
                    }
                }
            }
            ReadyProbe::Tcp(addr) => {
                if let Some(ref exe) = helper_exe {
                    let req = ExecRequest::new(exe.display().to_string())
                        .args(["internal-probe-ready", "--tcp", addr])
                        .timeout(Duration::from_secs(2));
                    match provider.exec(server_node, &req) {
                        Ok(out) => {
                            let ok = check_ready_helper_output(&out)?;
                            if !ok {
                                let msg = out.stderr.trim();
                                last_probe_err = Some(if msg.is_empty() {
                                    format!("exit {:?}", out.exit_code)
                                } else {
                                    msg.to_owned()
                                });
                            }
                            ok
                        }
                        Err(
                            e @ (ProviderError::Unsupported { .. }
                            | ProviderError::InvalidInput { .. }),
                        ) => return Err(e),
                        Err(err) => {
                            last_probe_err = Some(err.to_string());
                            false
                        }
                    }
                } else {
                    match probe_ready_once(ready, poll_timeout) {
                        Ok(()) => true,
                        Err(
                            e @ (ProviderError::Unsupported { .. }
                            | ProviderError::InvalidInput { .. }),
                        ) => return Err(e),
                        Err(err) => {
                            last_probe_err = Some(err.to_string());
                            false
                        }
                    }
                }
            }
            ReadyProbe::Http(url) => {
                if let Some(ref exe) = helper_exe {
                    let req = ExecRequest::new(exe.display().to_string())
                        .args(["internal-probe-ready", "--http", url])
                        .timeout(Duration::from_secs(2));
                    match provider.exec(server_node, &req) {
                        Ok(out) => {
                            let ok = check_ready_helper_output(&out)?;
                            if !ok {
                                let msg = out.stderr.trim();
                                last_probe_err = Some(if msg.is_empty() {
                                    format!("exit {:?}", out.exit_code)
                                } else {
                                    msg.to_owned()
                                });
                            }
                            ok
                        }
                        Err(
                            e @ (ProviderError::Unsupported { .. }
                            | ProviderError::InvalidInput { .. }),
                        ) => return Err(e),
                        Err(err) => {
                            last_probe_err = Some(err.to_string());
                            false
                        }
                    }
                } else {
                    match probe_ready_once(ready, poll_timeout) {
                        Ok(()) => true,
                        Err(
                            e @ (ProviderError::Unsupported { .. }
                            | ProviderError::InvalidInput { .. }),
                        ) => return Err(e),
                        Err(err) => {
                            last_probe_err = Some(err.to_string());
                            false
                        }
                    }
                }
            }
        };
        if probe_ok {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let mut detail_parts = Vec::new();
            if let Some(ref probe_err) = last_probe_err {
                detail_parts.push(format!("last probe: {probe_err}"));
            }
            let target_stderr = target_guard.captured_stderr();
            if !target_stderr.is_empty() {
                detail_parts.push(format!("target stderr: {target_stderr}"));
            }
            let detail = if detail_parts.is_empty() {
                String::new()
            } else {
                format!(" [{}]", detail_parts.join("; "))
            };
            return Err(ProviderError::Timeout {
                command: format!("target readiness probe ({ready:?}){detail}"),
                timeout,
            });
        }
        thread::sleep(Duration::from_millis(50));
    }
}
