//! Real-path probing, sidecar drift / Lightsail burst-credit block guards,
//! interleaved A/B/A/B confirmation, real-path veto evaluation, Kendall τ-b
//! sim-to-real rank correlation, and `tc netem` scenario calibration
//! (`docs/design.md` §10.6–§10.8; Phase 5 / P5.2).
//!
//! All parsers, block-voiding rules, statistical veto evaluations, Kendall τ-b
//! correlation, and netem calibration diffs are pure and deterministic so every
//! failure mode can be replayed offline without live AWS resources.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio_tune::{Bandwidth, DurationSpec, Percent, ValidatedOn, ValidatedPath};

use crate::harness_config::{HarnessConfig, NetemConfig, ScenarioConfig};
use crate::lightsail::MetricDatapoint;
use crate::pipeline::write_regular_file_nofollow;
use crate::provider::{ExecRequest, NodeHandle, Provider, ProviderError};
use crate::stats::{
    AbOrder, CpuRequestSample, CrossCheckPolicy, GuardVerdict, NetworkHealthInput, PairedSample,
    PairedSummary, Regime, TostVerdict, TrialRecord, TrialStatus, evaluate_idle_cpu_guard,
    evaluate_latency_equivalence, evaluate_network_health_guard,
};

/// Schema version stamped on `realpath-*.json` and `calibration.json` artifacts.
pub const REALPATH_SCHEMA_VERSION: u32 = 1;

/// Minimum Kendall's τ-b below which sim-to-real agreement is flagged as low (§10.8).
pub const LOW_KENDALL_TAU_THRESHOLD: f64 = 0.50;

fn rp_invalid(field: impl Into<String>, reason: impl Into<String>) -> ProviderError {
    ProviderError::InvalidInput {
        field: field.into(),
        reason: reason.into(),
    }
}

// ============================================================================
// §10.6 Path Probe (ping / mtr / iperf3 TCP+UDP / PMTU / clock offset)
// ============================================================================

/// Summary statistics parsed from GNU/iputils `ping` output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PingStats {
    /// Packets transmitted.
    pub transmitted: u32,
    /// Packets received.
    pub received: u32,
    /// Packet loss percentage (`0.0..=100.0`).
    pub loss_pct: f64,
    /// Median round-trip time in milliseconds.
    pub rtt_p50_ms: f64,
    /// 95th percentile round-trip time in milliseconds.
    pub rtt_p95_ms: f64,
    /// Round-trip jitter estimate in milliseconds (`mdev` or `p95 - p50`).
    pub rtt_jitter_ms: f64,
    /// Minimum observed RTT in milliseconds.
    pub rtt_min_ms: f64,
    /// Maximum observed RTT in milliseconds.
    pub rtt_max_ms: f64,
}

/// Summary statistics parsed from `iperf3 -J` (TCP or UDP) output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Iperf3Stats {
    /// Measured throughput in Mbit/s.
    pub throughput_mbps: f64,
    /// UDP jitter in milliseconds (`None` for TCP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    /// UDP packet loss percentage (`None` for TCP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost_percent: Option<f64>,
}

/// Full baseline path characterization collected before running A/B blocks (§10.6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathProbeSnapshot {
    /// Topology name (e.g. `"use1-hub"`).
    pub topology: String,
    /// Hub server AWS region (e.g. `"us-east-1"`).
    pub from_region: String,
    /// Client AWS region (e.g. `"eu-west-1"`).
    pub to_region: String,
    /// Corresponding scenario label (e.g. `"cross_region_far"`, `"same_region"`).
    pub scenario: String,
    /// Target server IP probed by the client.
    pub target_ip: String,
    /// `true` when client and server share the same region (private IP).
    pub same_region: bool,
    /// Measured median round-trip time (ms).
    pub rtt_p50_ms: f64,
    /// Measured 95th percentile RTT (ms).
    pub rtt_p95_ms: f64,
    /// Measured round-trip jitter (ms).
    pub rtt_jitter_ms: f64,
    /// Measured round-trip packet loss percentage (`0.0..=100.0`).
    pub loss_pct: f64,
    /// Measured TCP throughput in Mbit/s (if `iperf3` TCP probe ran).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_throughput_mbps: Option<f64>,
    /// Measured UDP throughput in Mbit/s (if `iperf3 -u` probe ran).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_throughput_mbps: Option<f64>,
    /// Measured UDP jitter in ms (if `iperf3 -u` probe ran).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_jitter_ms: Option<f64>,
    /// Measured UDP packet loss % (if `iperf3 -u` probe ran).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_loss_pct: Option<f64>,
    /// Discovered path MTU in bytes (`576..=1500`), or `None` when DF-bit PMTU
    /// probing was disabled or every DF probe failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pmtu_bytes: Option<u16>,
    /// Observed L3 hop count from `mtr` (if available).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hop_count: Option<u32>,
    /// Observed host NTP/chrony clock offset in ms (signed: positive = fast, negative = slow).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_offset_ms: Option<f64>,
    /// Unix epoch timestamp when probe completed.
    pub probed_at_unix_secs: i64,
}

/// Options controlling [`probe_real_path`].
#[derive(Debug, Clone)]
pub struct PathProbeOptions {
    /// Topology name.
    pub topology: String,
    /// Hub server region.
    pub from_region: String,
    /// Client region.
    pub to_region: String,
    /// Scenario name mapped to `[[scenario]]`.
    pub scenario: String,
    /// `true` iff client and server share the same region.
    pub same_region: bool,
    /// Number of ICMP echo probes for baseline `ping` (default `20`).
    pub ping_count: u32,
    /// Optional `iperf3` server port (default `5201`; `None` skips iperf3 probes).
    pub iperf3_port: Option<u16>,
    /// Duration of each `iperf3` probe in seconds (default `5`).
    pub iperf3_secs: u32,
    /// Whether to run `mtr` hop-count probe (default `true`).
    pub run_mtr: bool,
    /// Whether to probe PMTU via DF-bit `ping` binary search (default `true`).
    pub run_pmtu: bool,
    /// Whether to query clock offset via `chronyc tracking` (default `true`).
    pub run_clock_check: bool,
}

impl Default for PathProbeOptions {
    fn default() -> Self {
        Self {
            topology: "default".to_owned(),
            from_region: "us-east-1".to_owned(),
            to_region: "us-east-1".to_owned(),
            scenario: "same_region".to_owned(),
            same_region: true,
            ping_count: 20,
            iperf3_port: Some(5201),
            iperf3_secs: 5,
            run_mtr: true,
            run_pmtu: true,
            run_clock_check: true,
        }
    }
}

/// Parse GNU/iputils `ping` stdout into [`PingStats`].
///
/// Extracts exact empirical `p50` / `p95` from per-packet `time=... ms` lines
/// when present, falling back to the `rtt min/avg/max/mdev` summary line.
pub fn parse_ping_output(stdout: &str) -> Result<PingStats, ProviderError> {
    let mut samples_ms: Vec<f64> = Vec::new();
    let mut transmitted: Option<u32> = None;
    let mut received: Option<u32> = None;
    let mut loss_pct: Option<f64> = None;
    let mut summary_rtt: Option<(f64, f64, f64, f64)> = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        // Per-packet sample: `64 bytes from ... icmp_seq=1 ttl=52 time=68.2 ms`
        if let Some(pos) = trimmed.find("time=") {
            let after = &trimmed[pos + 5..];
            if let Some(num_str) = after.split_whitespace().next()
                && let Ok(val) = num_str.parse::<f64>()
                && val.is_finite()
                && val >= 0.0
            {
                samples_ms.push(val);
            }
        }
        // Packet summary: `20 packets transmitted, 20 received, 0% packet loss, time 3810ms`
        if trimmed.contains("packets transmitted") && trimmed.contains("packet loss") {
            for part in trimmed.split(',') {
                let p = part.trim();
                if p.ends_with("packets transmitted") {
                    transmitted = p
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u32>().ok());
                } else if p.ends_with("received") || p.ends_with("packets received") {
                    received = p
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u32>().ok());
                } else if p.contains("packet loss") {
                    loss_pct = p
                        .split('%')
                        .next()
                        .and_then(|s| s.split_whitespace().last())
                        .and_then(|s| s.parse::<f64>().ok())
                        .filter(|v| v.is_finite() && (0.0..=100.0).contains(v));
                }
            }
        }
        // RTT summary: `rtt min/avg/max/mdev = 67.800/68.200/69.100/0.410 ms`
        if (trimmed.starts_with("rtt ") || trimmed.starts_with("round-trip "))
            && let Some((_, rhs)) = trimmed.split_once('=')
        {
            let nums_part = rhs.split_whitespace().next().unwrap_or("");
            let parts: Vec<f64> = nums_part
                .split('/')
                .filter_map(|s| s.parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v >= 0.0)
                .collect();
            if parts.len() == 4 {
                summary_rtt = Some((parts[0], parts[1], parts[2], parts[3]));
            }
        }
    }

    let tx = transmitted.unwrap_or(samples_ms.len() as u32);
    let rx = received.unwrap_or(samples_ms.len() as u32);
    let loss = loss_pct.unwrap_or_else(|| {
        if tx == 0 {
            100.0
        } else {
            ((tx.saturating_sub(rx) as f64) / (tx as f64)) * 100.0
        }
    });

    if !samples_ms.is_empty() {
        samples_ms.sort_by(|a, b| a.total_cmp(b));
        let p50 = percentile_sorted(&samples_ms, 0.50);
        let p95 = percentile_sorted(&samples_ms, 0.95);
        let min = samples_ms[0];
        let max = *samples_ms.last().unwrap_or(&p50);
        let jitter = summary_rtt
            .map(|(_, _, _, mdev)| mdev)
            .unwrap_or_else(|| (p95 - p50).max(0.0));
        return Ok(PingStats {
            transmitted: tx,
            received: rx,
            loss_pct: loss,
            rtt_p50_ms: p50,
            rtt_p95_ms: p95,
            rtt_jitter_ms: jitter,
            rtt_min_ms: min,
            rtt_max_ms: max,
        });
    }

    if let Some((min, avg, max, mdev)) = summary_rtt {
        return Ok(PingStats {
            transmitted: tx,
            received: rx,
            loss_pct: loss,
            rtt_p50_ms: avg,
            rtt_p95_ms: (avg + 1.645 * mdev).min(max),
            rtt_jitter_ms: mdev,
            rtt_min_ms: min,
            rtt_max_ms: max,
        });
    }

    Err(ProviderError::Telemetry {
        reason: "failed to parse ping RTT statistics from output".to_owned(),
    })
}

/// Parse `mtr --report --json` or text `mtr --report` stdout for hop count.
#[must_use]
pub fn parse_mtr_hop_count(stdout: &str) -> Option<u32> {
    let trimmed = stdout.trim();
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(hubs) = val
            .get("report")
            .and_then(|r| r.get("hubs"))
            .and_then(|h| h.as_array())
    {
        return Some(hubs.len() as u32);
    }
    let mut count = 0u32;
    for line in trimmed.lines() {
        let l = line.trim();
        if l.contains("|--") {
            count += 1;
        }
    }
    (count > 0).then_some(count)
}

/// Parse `iperf3 -J` JSON output for TCP or UDP throughput, jitter, and loss.
pub fn parse_iperf3_json(stdout: &str) -> Result<Iperf3Stats, ProviderError> {
    let val: serde_json::Value =
        serde_json::from_str(stdout).map_err(|e| ProviderError::Telemetry {
            reason: format!("failed to parse iperf3 JSON output: {e}"),
        })?;
    let end = val.get("end").ok_or_else(|| ProviderError::Telemetry {
        reason: "iperf3 JSON missing `end` object".to_owned(),
    })?;
    // UDP reports `end.sum`; TCP reports `end.sum_received` / `end.sum_sent`.
    if let Some(sum) = end.get("sum")
        && let Some(bps) = sum
            .get("bits_per_second")
            .and_then(serde_json::Value::as_f64)
        && bps.is_finite()
        && bps >= 0.0
    {
        return Ok(Iperf3Stats {
            throughput_mbps: bps / 1_000_000.0,
            jitter_ms: sum.get("jitter_ms").and_then(serde_json::Value::as_f64),
            lost_percent: sum.get("lost_percent").and_then(serde_json::Value::as_f64),
        });
    }
    let tcp_obj = end.get("sum_received").or_else(|| end.get("sum_sent"));
    if let Some(obj) = tcp_obj
        && let Some(bps) = obj
            .get("bits_per_second")
            .and_then(serde_json::Value::as_f64)
        && bps.is_finite()
        && bps >= 0.0
    {
        return Ok(Iperf3Stats {
            throughput_mbps: bps / 1_000_000.0,
            jitter_ms: None,
            lost_percent: None,
        });
    }
    Err(ProviderError::Telemetry {
        reason: "iperf3 JSON missing `end.sum` or `end.sum_received` throughput".to_owned(),
    })
}

/// Parse host NTP clock offset in milliseconds from `chronyc tracking` or
/// `timedatectl timesync-status` output.
#[must_use]
pub fn parse_clock_offset_ms(stdout: &str) -> Option<f64> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        // `System time     : 0.000412345 seconds fast of NTP time`
        if let Some((_, rhs)) = trimmed.split_once(':')
            && trimmed.starts_with("System time")
        {
            let parts: Vec<&str> = rhs.split_whitespace().collect();
            if let Some(val) = parts.first().and_then(|s| s.parse::<f64>().ok())
                && val.is_finite()
            {
                let sign = if rhs.contains("slow") { -1.0 } else { 1.0 };
                return Some(sign * val * 1000.0);
            }
        }
        // `Offset: +1.234ms` or `Offset: -450us`
        if let Some(rest) = trimmed.strip_prefix("Offset:") {
            let tok = rest.trim();
            if let Some(ms) = tok.strip_suffix("ms")
                && let Ok(v) = ms.trim().parse::<f64>()
                && v.is_finite()
            {
                return Some(v);
            }
            if let Some(us) = tok.strip_suffix("us")
                && let Ok(v) = us.trim().parse::<f64>()
                && v.is_finite()
            {
                return Some(v / 1000.0);
            }
            if let Some(s) = tok.strip_suffix('s')
                && let Ok(v) = s.trim().parse::<f64>()
                && v.is_finite()
            {
                return Some(v * 1000.0);
            }
        }
    }
    None
}

/// Discover path MTU (`576..=1500` bytes) via binary-search DF-bit `ping -M do`.
///
/// Returns `None` when no DF probe payload succeeds (instead of fabricating a
/// 576-byte minimum MTU that would distort calibration queue sizing).
pub fn probe_pmtu_via_ping<P: Provider + ?Sized>(
    provider: &P,
    client: &NodeHandle,
    target_ip: &str,
) -> Option<u16> {
    probe_pmtu_via_ping_with_deadline(provider, client, target_ip, None).unwrap_or(None)
}

fn check_probe_deadline(
    stage: &str,
    deadline: Option<(Duration, &dyn Fn() -> Duration)>,
) -> Result<Option<Duration>, ProviderError> {
    let Some((work_budget, now_elapsed)) = deadline else {
        return Ok(None);
    };
    let elapsed = now_elapsed();
    if elapsed >= work_budget {
        return Err(ProviderError::Timeout {
            command: format!(
                "lightsail real-path work deadline ({}s) exhausted during path probe `{stage}` (elapsed {}s)",
                work_budget.as_secs(),
                elapsed.as_secs()
            ),
            timeout: work_budget,
        });
    }
    Ok(Some(work_budget.saturating_sub(elapsed)))
}

fn clamp_probe_timeout(desired: Duration, remaining: Option<Duration>) -> Duration {
    match remaining {
        Some(rem) => desired.min(rem),
        None => desired,
    }
}

fn probe_pmtu_via_ping_with_deadline<P: Provider + ?Sized>(
    provider: &P,
    client: &NodeHandle,
    target_ip: &str,
    deadline: Option<(Duration, &dyn Fn() -> Duration)>,
) -> Result<Option<u16>, ProviderError> {
    let mut lo: u16 = 548; // 548 + 28 = 576 bytes min IPv4 MTU
    let mut hi: u16 = 1472; // 1472 + 28 = 1500 bytes Ethernet MTU
    let mut best: Option<u16> = None;

    // Quick check for full 1500-byte MTU first (common fast path).
    let check_payload = |payload: u16| -> Result<bool, ProviderError> {
        let remaining = check_probe_deadline("pmtu-ping", deadline)?;
        let req = ExecRequest::new("ping")
            .args([
                "-M",
                "do",
                "-c",
                "1",
                "-W",
                "1",
                "-s",
                &payload.to_string(),
                "-n",
                target_ip,
            ])
            .timeout(clamp_probe_timeout(Duration::from_secs(5), remaining));
        match provider.exec(client, &req) {
            Ok(o) => Ok(o.is_success()),
            Err(err @ ProviderError::Timeout { .. }) if deadline.is_some() => {
                // If the overall work budget expired, abort immediately instead of
                // continuing binary-search iterations.
                let _ = check_probe_deadline("pmtu-ping", deadline)?;
                let _ = err;
                Ok(false)
            }
            Err(_) => Ok(false),
        }
    };

    if check_payload(hi)? {
        return Ok(Some(hi + 28));
    }
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        if check_payload(mid)? {
            best = Some(mid);
            lo = mid.saturating_add(1);
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    Ok(best.map(|b| (b + 28).clamp(576, 1500)))
}

/// Run the full §10.6 path characterization probe from `client` to `target_ip`:
/// `ping`, `mtr`, `iperf3` TCP + UDP, PMTU, and NTP clock offset.
pub fn probe_real_path<P: Provider + ?Sized>(
    provider: &P,
    client: &NodeHandle,
    target_ip: &str,
    opts: &PathProbeOptions,
) -> Result<PathProbeSnapshot, ProviderError> {
    probe_real_path_inner(provider, client, target_ip, opts, None)
}

/// Deadline-bounded variant of [`probe_real_path`] that propagates remaining
/// `work_budget` into every probe command (`ping`, `mtr`, `iperf3`, PMTU binary
/// search, and `chronyc`) and aborts immediately with [`ProviderError::Timeout`]
/// if the deadline expires mid-probe so cleanup can start on time.
pub fn probe_real_path_with_deadline<P: Provider + ?Sized, C: Fn() -> Duration>(
    provider: &P,
    client: &NodeHandle,
    target_ip: &str,
    opts: &PathProbeOptions,
    work_budget: Duration,
    now_elapsed: C,
) -> Result<PathProbeSnapshot, ProviderError> {
    probe_real_path_inner(
        provider,
        client,
        target_ip,
        opts,
        Some((work_budget, &now_elapsed)),
    )
}

fn probe_real_path_inner<P: Provider + ?Sized>(
    provider: &P,
    client: &NodeHandle,
    target_ip: &str,
    opts: &PathProbeOptions,
    deadline: Option<(Duration, &dyn Fn() -> Duration)>,
) -> Result<PathProbeSnapshot, ProviderError> {
    if target_ip.trim().is_empty() {
        return Err(rp_invalid("target_ip", "target_ip must be non-empty"));
    }
    let rem = check_probe_deadline("ping", deadline)?;
    let ping_req = ExecRequest::new("ping")
        .args([
            "-c",
            &opts.ping_count.max(3).to_string(),
            "-i",
            "0.2",
            "-n",
            target_ip,
        ])
        .timeout(clamp_probe_timeout(Duration::from_secs(30), rem));
    let ping_out = provider.exec(client, &ping_req)?;
    if !ping_out.is_success() {
        return Err(ProviderError::CommandFailed {
            program: "ping".to_owned(),
            args: ping_req.args,
            exit_code: ping_out.exit_code,
            stderr: ping_out.stderr,
        });
    }
    let ping = parse_ping_output(&ping_out.stdout)?;

    let hop_count = if opts.run_mtr {
        let rem = check_probe_deadline("mtr", deadline)?;
        let mtr_req = ExecRequest::new("mtr")
            .args([
                "--report",
                "--report-cycles",
                "5",
                "--json",
                "-n",
                target_ip,
            ])
            .timeout(clamp_probe_timeout(Duration::from_secs(30), rem));
        match provider.exec(client, &mtr_req) {
            Ok(o) if o.is_success() => parse_mtr_hop_count(&o.stdout),
            Err(ProviderError::Timeout { .. }) if deadline.is_some() => {
                let _ = check_probe_deadline("mtr", deadline)?;
                None
            }
            _ => None,
        }
    } else {
        None
    };

    let mut tcp_throughput_mbps = None;
    let mut udp_throughput_mbps = None;
    let mut udp_jitter_ms = None;
    let mut udp_loss_pct = None;
    if let Some(port) = opts.iperf3_port {
        let secs = opts.iperf3_secs.max(1).to_string();
        let port_str = port.to_string();
        let rem = check_probe_deadline("iperf3-tcp", deadline)?;
        let tcp_req = ExecRequest::new("iperf3")
            .args(["-c", target_ip, "-p", &port_str, "-t", &secs, "-J"])
            .timeout(clamp_probe_timeout(
                Duration::from_secs(u64::from(opts.iperf3_secs) + 15),
                rem,
            ));
        match provider.exec(client, &tcp_req) {
            Ok(out) if out.is_success() => {
                if let Ok(stats) = parse_iperf3_json(&out.stdout) {
                    tcp_throughput_mbps = Some(stats.throughput_mbps);
                }
            }
            Err(ProviderError::Timeout { .. }) if deadline.is_some() => {
                let _ = check_probe_deadline("iperf3-tcp", deadline)?;
            }
            _ => {}
        }

        let rem = check_probe_deadline("iperf3-udp", deadline)?;
        let udp_req = ExecRequest::new("iperf3")
            .args([
                "-c", target_ip, "-p", &port_str, "-u", "-b", "0", "-t", &secs, "-J",
            ])
            .timeout(clamp_probe_timeout(
                Duration::from_secs(u64::from(opts.iperf3_secs) + 15),
                rem,
            ));
        match provider.exec(client, &udp_req) {
            Ok(out) if out.is_success() => {
                if let Ok(stats) = parse_iperf3_json(&out.stdout) {
                    udp_throughput_mbps = Some(stats.throughput_mbps);
                    udp_jitter_ms = stats.jitter_ms;
                    udp_loss_pct = stats.lost_percent;
                }
            }
            Err(ProviderError::Timeout { .. }) if deadline.is_some() => {
                let _ = check_probe_deadline("iperf3-udp", deadline)?;
            }
            _ => {}
        }
    }

    let pmtu_bytes = if opts.run_pmtu {
        probe_pmtu_via_ping_with_deadline(provider, client, target_ip, deadline)?
    } else {
        None
    };

    let clock_offset_ms = if opts.run_clock_check {
        let rem = check_probe_deadline("chronyc", deadline)?;
        let clk_req = ExecRequest::new("chronyc")
            .args(["tracking"])
            .timeout(clamp_probe_timeout(Duration::from_secs(5), rem));
        match provider.exec(client, &clk_req) {
            Ok(o) if o.is_success() => parse_clock_offset_ms(&o.stdout),
            Err(ProviderError::Timeout { .. }) if deadline.is_some() => {
                let _ = check_probe_deadline("chronyc", deadline)?;
                None
            }
            _ => None,
        }
    } else {
        None
    };

    let probed_at_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    Ok(PathProbeSnapshot {
        topology: opts.topology.clone(),
        from_region: opts.from_region.clone(),
        to_region: opts.to_region.clone(),
        scenario: opts.scenario.clone(),
        target_ip: target_ip.to_owned(),
        same_region: opts.same_region,
        rtt_p50_ms: ping.rtt_p50_ms,
        rtt_p95_ms: ping.rtt_p95_ms,
        rtt_jitter_ms: ping.rtt_jitter_ms,
        loss_pct: ping.loss_pct,
        tcp_throughput_mbps,
        udp_throughput_mbps,
        udp_jitter_ms,
        udp_loss_pct,
        pmtu_bytes,
        hop_count,
        clock_offset_ms,
        probed_at_unix_secs,
    })
}

// ============================================================================
// §10.6 Block Guards (BurstCapacityPercentage, /proc/stat steal, RTT/loss drift)
// ============================================================================

/// Thresholds controlling when an interleaved A/B real-path block is voided and
/// re-queued (§10.6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockGuardThresholds {
    /// Minimum acceptable Lightsail `BurstCapacityPercentage` (default `80.0%`).
    pub min_burst_capacity_pct: f64,
    /// Maximum acceptable single-block drop in `BurstCapacityPercentage` (default `10.0%`).
    pub max_burst_capacity_drop_pct: f64,
    /// Maximum acceptable `/proc/stat` host CPU steal % on server or client (default `2.0%`).
    pub max_host_steal_pct: f64,
    /// Maximum acceptable relative median RTT shift vs baseline probe or between A & B halves (default `0.15` = 15%).
    pub max_rtt_drift_rel: f64,
    /// Absolute RTT shift floor in ms below which relative drift does not void (prevents noise on sub-ms LAN, default `1.0` ms).
    pub max_rtt_drift_abs_ms: f64,
    /// Maximum acceptable increase in sidecar `ping` loss percentage above baseline probe loss (default `0.5%`).
    pub max_loss_spike_pct: f64,
    /// Maximum number of re-queues per logical block index before giving up (default `3`).
    pub max_requeues_per_block: usize,
}

impl Default for BlockGuardThresholds {
    fn default() -> Self {
        Self {
            min_burst_capacity_pct: 80.0,
            max_burst_capacity_drop_pct: 10.0,
            max_host_steal_pct: 2.0,
            max_rtt_drift_rel: 0.15,
            max_rtt_drift_abs_ms: 1.0,
            max_loss_spike_pct: 0.5,
            max_requeues_per_block: 3,
        }
    }
}

/// Telemetry sampled during one interleaved A/B block to detect bursts, steal,
/// and internet path shifts (§10.6).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BlockTelemetry {
    /// Minimum observed `BurstCapacityPercentage` on the hub server during the block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_burst_capacity_min_pct: Option<f64>,
    /// Drop in `BurstCapacityPercentage` on the hub server across the block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_burst_capacity_drop_pct: Option<f64>,
    /// Minimum observed `BurstCapacityPercentage` on the client during the block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_burst_capacity_min_pct: Option<f64>,
    /// Drop in `BurstCapacityPercentage` on the client across the block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_burst_capacity_drop_pct: Option<f64>,
    /// Observed `/proc/stat` steal % on the server during the block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_steal_pct: Option<f64>,
    /// Observed `/proc/stat` steal % on the client during the block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_steal_pct: Option<f64>,
    /// Sidecar `ping` statistics collected during the baseline (A) half.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidecar_ping_a: Option<PingStats>,
    /// Sidecar `ping` statistics collected during the candidate (B) half.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidecar_ping_b: Option<PingStats>,
}

/// Extract `(min_pct, drop_pct)` from Lightsail `GetInstanceMetricData`
/// `BurstCapacityPercentage` datapoints.
#[must_use]
pub fn extract_burst_capacity_stats(datapoints: &[MetricDatapoint]) -> (Option<f64>, Option<f64>) {
    let mut ordered: Vec<(i64, f64, f64)> = datapoints
        .iter()
        .filter_map(|dp| {
            let min_v = dp.minimum.or(dp.average)?;
            let max_v = dp.maximum.or(dp.average).unwrap_or(min_v);
            if min_v.is_finite() && max_v.is_finite() {
                Some((dp.timestamp_unix_secs, min_v, max_v))
            } else {
                None
            }
        })
        .collect();
    if ordered.is_empty() {
        return (None, None);
    }
    ordered.sort_by_key(|(ts, _, _)| *ts);
    let overall_min = ordered
        .iter()
        .map(|(_, mn, _)| *mn)
        .fold(f64::INFINITY, f64::min);
    let start_val = ordered[0].2;
    let end_val = ordered.last().map(|(_, mn, _)| *mn).unwrap_or(overall_min);
    let drop = (start_val - end_val).max(0.0);
    (Some(overall_min), Some(drop))
}

/// Reason why a real-path A/B block was voided and re-queued (§10.6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VoidReason {
    /// Lightsail burstable CPU credit reserve dropped below floor or drained rapidly.
    BurstCreditDrain {
        /// Node role (`"server"` or `"client"`).
        node: String,
        /// Observed minimum `BurstCapacityPercentage`.
        observed_min_pct: f64,
        /// Configured threshold.
        threshold_pct: f64,
        /// Observed drop across the block (if available).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        drop_pct: Option<f64>,
    },
    /// Host hypervisor CPU steal spike exceeded threshold.
    HostStealSpike {
        /// Node role (`"server"` or `"client"`).
        node: String,
        /// Observed steal percentage.
        steal_pct: f64,
        /// Configured threshold.
        threshold_pct: f64,
    },
    /// Internet path median RTT shifted materially during the block.
    PathRttShift {
        /// Destination region or path label.
        path: String,
        /// Reference RTT (ms).
        reference_rtt_ms: f64,
        /// Observed RTT (ms).
        observed_rtt_ms: f64,
        /// Relative shift (`|obs - ref| / ref`).
        rel_shift: f64,
    },
    /// Internet path packet loss spiked above baseline probe loss.
    PathLossSpike {
        /// Destination region or path label.
        path: String,
        /// Baseline probe loss percentage.
        baseline_loss_pct: f64,
        /// Observed sidecar ping loss percentage.
        observed_loss_pct: f64,
    },
}

impl VoidReason {
    /// Compact human-readable grouping label used in §10.8 summary counts
    /// (e.g. `"burst-credit drain on server"`, `"RTT shift on ap-northeast-1"`).
    #[must_use]
    pub fn summary_bucket(&self) -> String {
        match self {
            Self::BurstCreditDrain { node, .. } => format!("burst-credit drain on {node}"),
            Self::HostStealSpike { node, .. } => format!("CPU steal spike on {node}"),
            Self::PathRttShift { path, .. } => format!("RTT shift on {path}"),
            Self::PathLossSpike { path, .. } => format!("loss spike on {path}"),
        }
    }
}

/// Evaluate all §10.6 contamination & path-drift guards on one completed block.
///
/// Returns `Some(VoidReason)` if the block MUST be voided and re-queued, or
/// `None` if the block is clean.
#[must_use]
pub fn evaluate_block_guards(
    path_label: &str,
    baseline_probe: &PathProbeSnapshot,
    telemetry: &BlockTelemetry,
    thresholds: &BlockGuardThresholds,
) -> Option<VoidReason> {
    // 1. Lightsail BurstCapacityPercentage guards (server & client).
    for (node, min_opt, drop_opt) in [
        (
            "server",
            telemetry.server_burst_capacity_min_pct,
            telemetry.server_burst_capacity_drop_pct,
        ),
        (
            "client",
            telemetry.client_burst_capacity_min_pct,
            telemetry.client_burst_capacity_drop_pct,
        ),
    ] {
        if let Some(min_pct) = min_opt
            && min_pct.is_finite()
            && min_pct < thresholds.min_burst_capacity_pct
        {
            return Some(VoidReason::BurstCreditDrain {
                node: node.to_owned(),
                observed_min_pct: min_pct,
                threshold_pct: thresholds.min_burst_capacity_pct,
                drop_pct: drop_opt,
            });
        }
        if let Some(drop_pct) = drop_opt
            && drop_pct.is_finite()
            && drop_pct > thresholds.max_burst_capacity_drop_pct
        {
            return Some(VoidReason::BurstCreditDrain {
                node: node.to_owned(),
                observed_min_pct: min_opt.unwrap_or(100.0 - drop_pct),
                threshold_pct: thresholds.min_burst_capacity_pct,
                drop_pct: Some(drop_pct),
            });
        }
    }

    // 2. Host `/proc/stat` steal-time spike guards (server & client).
    for (node, steal_opt) in [
        ("server", telemetry.server_steal_pct),
        ("client", telemetry.client_steal_pct),
    ] {
        if let Some(steal) = steal_opt
            && steal.is_finite()
            && steal > thresholds.max_host_steal_pct
        {
            return Some(VoidReason::HostStealSpike {
                node: node.to_owned(),
                steal_pct: steal,
                threshold_pct: thresholds.max_host_steal_pct,
            });
        }
    }

    // 3. Sidecar `ping` RTT drift and packet-loss spike guards.
    let base_rtt = baseline_probe.rtt_p50_ms.max(0.01);
    let check_ping_drift = |ping: &PingStats| -> Option<VoidReason> {
        let abs_diff = (ping.rtt_p50_ms - base_rtt).abs();
        let rel_shift = abs_diff / base_rtt;
        if abs_diff > thresholds.max_rtt_drift_abs_ms && rel_shift > thresholds.max_rtt_drift_rel {
            return Some(VoidReason::PathRttShift {
                path: path_label.to_owned(),
                reference_rtt_ms: baseline_probe.rtt_p50_ms,
                observed_rtt_ms: ping.rtt_p50_ms,
                rel_shift,
            });
        }
        if ping.loss_pct > baseline_probe.loss_pct + thresholds.max_loss_spike_pct {
            return Some(VoidReason::PathLossSpike {
                path: path_label.to_owned(),
                baseline_loss_pct: baseline_probe.loss_pct,
                observed_loss_pct: ping.loss_pct,
            });
        }
        None
    };

    if let Some(ref ping_a) = telemetry.sidecar_ping_a
        && let Some(void) = check_ping_drift(ping_a)
    {
        return Some(void);
    }
    if let Some(ref ping_b) = telemetry.sidecar_ping_b
        && let Some(void) = check_ping_drift(ping_b)
    {
        return Some(void);
    }

    // Also check intra-block RTT shift between the A half and B half so sudden
    // mid-block route flips cannot bias a single A/B pair.
    if let (Some(ping_a), Some(ping_b)) = (&telemetry.sidecar_ping_a, &telemetry.sidecar_ping_b) {
        let ref_ab = ping_a.rtt_p50_ms.max(0.01);
        let abs_ab = (ping_b.rtt_p50_ms - ping_a.rtt_p50_ms).abs();
        let rel_ab = abs_ab / ref_ab;
        if abs_ab > thresholds.max_rtt_drift_abs_ms && rel_ab > thresholds.max_rtt_drift_rel {
            return Some(VoidReason::PathRttShift {
                path: path_label.to_owned(),
                reference_rtt_ms: ping_a.rtt_p50_ms,
                observed_rtt_ms: ping_b.rtt_p50_ms,
                rel_shift: rel_ab,
            });
        }
    }

    None
}

/// Execution order of baseline (A) vs candidate (B) inside one short block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum BlockOrder {
    /// Baseline first, then candidate.
    Ab,
    /// Candidate first, then baseline (alternated to cancel slow linear drift).
    Ba,
}

/// Outcome of one real-path block after applying §10.6 drift & credit guards.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BlockStatus {
    /// Block passed all path-drift, burst-credit, and steal guards.
    Valid,
    /// Block was voided and scheduled for re-queue.
    Voided {
        /// Specific guard violation that voided the block.
        reason: VoidReason,
    },
}

/// One interleaved A/B or B/A confirmation block executed over a real path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealpathBlockRecord {
    /// Run identifier.
    pub run_id: String,
    /// Topology name (e.g. `"use1-hub"`).
    pub topology: String,
    /// Candidate identifier being validated (e.g. `"cand-003"` or `"committed-profile"`).
    pub candidate_id: String,
    /// Destination client region (e.g. `"eu-west-1"`).
    pub path_to: String,
    /// Scenario name (e.g. `"cross_region_far"`).
    pub scenario: String,
    /// `true` iff client and server share the same region.
    pub same_region: bool,
    /// Logical paired block index (`0..target_blocks`).
    pub block_index: usize,
    /// Attempt number (`0` for initial run, `1..` for re-queued attempts).
    pub attempt: usize,
    /// Interleaving order (`AB` or `BA`).
    pub order: BlockOrder,
    /// Baseline (A) trial records across regimes executed in this block.
    pub baseline_trials: Vec<TrialRecord>,
    /// Candidate (B) trial records across regimes executed in this block.
    pub candidate_trials: Vec<TrialRecord>,
    /// Sidecar `ping`, Lightsail burst credits, and `/proc/stat` steal telemetry.
    pub telemetry: BlockTelemetry,
    /// Block validity status after §10.6 guards.
    pub status: BlockStatus,
}

/// Raw outcome returned by a block execution closure passed to
/// [`execute_interleaved_ab_blocks`].
#[derive(Debug, Clone)]
pub struct BlockExecutionOutput {
    /// Baseline (A) trials from this block.
    pub baseline_trials: Vec<TrialRecord>,
    /// Candidate (B) trials from this block.
    pub candidate_trials: Vec<TrialRecord>,
    /// Block telemetry (burst credits, steal %, sidecar ping A/B).
    pub telemetry: BlockTelemetry,
}

/// Summary of running [`execute_interleaved_ab_blocks`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterleavedRunOutcome {
    /// All executed block records (both `Valid` and `Voided`, in chronological order).
    pub records: Vec<RealpathBlockRecord>,
    /// Count of `Valid` blocks completed.
    pub valid_blocks: usize,
    /// Count of `Voided` blocks re-queued.
    pub voided_blocks: usize,
    /// `true` iff all `target_blocks` logical blocks achieved a valid measurement.
    pub complete: bool,
}

/// Execute `target_blocks` short interleaved A/B / B/A blocks for one
/// `(candidate, path)` pair, automatically voiding and re-queuing any block
/// that trips §10.6 burst-credit, steal, RTT-drift, or loss-spike guards.
#[allow(clippy::too_many_arguments)]
pub fn execute_interleaved_ab_blocks<F>(
    run_id: &str,
    topology: &str,
    candidate_id: &str,
    baseline_probe: &PathProbeSnapshot,
    target_blocks: usize,
    thresholds: &BlockGuardThresholds,
    mut exec_block: F,
) -> Result<InterleavedRunOutcome, ProviderError>
where
    F: FnMut(usize, usize, BlockOrder) -> Result<BlockExecutionOutput, ProviderError>,
{
    let mut records = Vec::new();
    let mut valid_blocks = 0usize;
    let mut voided_blocks = 0usize;

    for block_index in 0..target_blocks {
        let max_attempts = thresholds.max_requeues_per_block.saturating_add(1);
        for attempt in 0..max_attempts {
            // Alternate AB / BA on logical block parity AND attempt parity so
            // re-queued blocks also cancel monotonic drift.
            let order = if (block_index + attempt) % 2 == 0 {
                BlockOrder::Ab
            } else {
                BlockOrder::Ba
            };
            let out = exec_block(block_index, attempt, order)?;
            let void_reason = evaluate_block_guards(
                &baseline_probe.to_region,
                baseline_probe,
                &out.telemetry,
                thresholds,
            );
            let status = match void_reason {
                None => {
                    valid_blocks += 1;
                    BlockStatus::Valid
                }
                Some(reason) => {
                    voided_blocks += 1;
                    BlockStatus::Voided { reason }
                }
            };
            let is_valid = matches!(status, BlockStatus::Valid);
            records.push(RealpathBlockRecord {
                run_id: run_id.to_owned(),
                topology: topology.to_owned(),
                candidate_id: candidate_id.to_owned(),
                path_to: baseline_probe.to_region.clone(),
                scenario: baseline_probe.scenario.clone(),
                same_region: baseline_probe.same_region,
                block_index,
                attempt,
                order,
                baseline_trials: out.baseline_trials,
                candidate_trials: out.candidate_trials,
                telemetry: out.telemetry,
                status,
            });
            if is_valid {
                break;
            }
        }
    }

    Ok(InterleavedRunOutcome {
        records,
        valid_blocks,
        voided_blocks,
        complete: valid_blocks == target_blocks,
    })
}

// ============================================================================
// §10.7 / §10.8 Real-Path Artifacts, Veto Evaluation, Kendall τ-b, Provenance
// ============================================================================

/// Persisted artifact written by one Lightsail real-path topology job
/// (`realpath-<topology>.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealpathRunArtifact {
    /// Schema version ([`REALPATH_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Tuning run identifier.
    pub run_id: String,
    /// Provider name (e.g. `"lightsail"`).
    pub provider: String,
    /// Topology identifier (e.g. `"use1-hub"`).
    pub topology: String,
    /// Hub server AWS region (e.g. `"us-east-1"`).
    pub server_region: String,
    /// Actual or estimated run cost for this topology (USD).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    /// Baseline path characterization probes collected before A/B blocks.
    pub probes: Vec<PathProbeSnapshot>,
    /// All executed interleaved A/B blocks (valid + voided).
    pub blocks: Vec<RealpathBlockRecord>,
}

impl RealpathRunArtifact {
    /// Write `realpath-<topology>.json` safely without following symlinks.
    pub fn write_to_file(&self, path: &Path) -> Result<(), ProviderError> {
        let json = serde_json::to_string_pretty(self).map_err(|e| ProviderError::Telemetry {
            reason: format!("serialize realpath artifact: {e}"),
        })?;
        write_regular_file_nofollow(path, format!("{json}\n").as_bytes()).map_err(|e| {
            ProviderError::Telemetry {
                reason: format!("write realpath artifact {}: {e}", path.display()),
            }
        })
    }

    /// Read a `realpath-*.json` artifact from disk.
    pub fn from_file(path: &Path) -> Result<Self, ProviderError> {
        let raw = fs::read_to_string(path).map_err(|source| ProviderError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_str(&raw).map_err(|e| ProviderError::Telemetry {
            reason: format!("parse realpath artifact {}: {e}", path.display()),
        })
    }
}

/// Discover sorted `realpath-*.json` files inside `dir` (recursively up to depth 2
/// so `actions/download-artifact` with or without `merge-multiple` works cleanly).
pub fn discover_realpath_files(dir: &Path) -> Result<Vec<PathBuf>, ProviderError> {
    let mut found = Vec::new();
    collect_realpath_files(dir, 0, &mut found)?;
    found.sort();
    Ok(found)
}

fn collect_realpath_files(
    dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), ProviderError> {
    if depth > 2 {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|source| ProviderError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| ProviderError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|source| ProviderError::Io {
            path: path.clone(),
            source,
        })?;
        if file_type.is_dir() {
            collect_realpath_files(&path, depth + 1, out)?;
        } else if file_type.is_file()
            && let Some(name) = path.file_name().and_then(|s| s.to_str())
            && name.starts_with("realpath-")
            && name.ends_with(".json")
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Per-path real-path confirmation verdict (§10.7, §10.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealpathVerdict {
    /// Real path passed all guards with no regression (adoptable).
    Adopt,
    /// Real path passed all guards with neutral/no clear gain.
    KeepDefaults,
    /// Candidate regressed on this real path → triggers §10.7 real-path veto!
    VetoedRegression,
    /// Insufficient valid blocks after voiding to verify this path.
    InsufficientData,
}

impl RealpathVerdict {
    /// Canonical string stored in `[[meta.validated_on]].paths[].verdict`.
    #[must_use]
    pub const fn as_meta_str(self) -> &'static str {
        match self {
            Self::Adopt => "adopt",
            Self::KeepDefaults => "keep_defaults",
            Self::VetoedRegression => "reject",
            Self::InsufficientData => "insufficient_data",
        }
    }
}

/// Evaluated real-path performance & guard outcome for one `(topology, path)`
/// rendered in the §10.8 summary table and `[[meta.validated_on]]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealpathPathSummary {
    /// Topology name (e.g. `"use1-hub"`).
    pub topology: String,
    /// Provider name (e.g. `"lightsail"`).
    pub provider: String,
    /// Hub server region (e.g. `"us-east-1"`).
    pub from_region: String,
    /// Destination client region (e.g. `"eu-west-1"`).
    pub to_region: String,
    /// Scenario name (e.g. `"cross_region_far"`).
    pub scenario: String,
    /// `true` iff `from_region == to_region`.
    pub same_region: bool,
    /// Measured median RTT from path probe (ms).
    pub rtt_p50_ms: f64,
    /// Measured packet loss from path probe (%).
    pub loss_pct: f64,
    /// Discovered path MTU in bytes, or `None` when PMTU probing was unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pmtu_bytes: Option<u16>,
    /// Number of valid paired blocks evaluated.
    pub valid_blocks: usize,
    /// Baseline Peak p99 latency (ns), if measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_peak_p99_ns: Option<f64>,
    /// Candidate Peak p99 latency (ns), if measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_peak_p99_ns: Option<f64>,
    /// Relative Peak p99 change `(cand - base) / base` (negative = faster).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_p99_rel_change: Option<f64>,
    /// `true` iff low-load TOST equivalence passed on `Idle` & `Moderate`.
    pub low_load_equivalent: bool,
    /// `true` iff idle CPU/request guard passed.
    pub idle_cpu_guard_passed: bool,
    /// `true` iff network health guard passed (zero UDP buffer errors, no same-region TCP retransmit increase).
    pub network_health_passed: bool,
    /// `true` iff candidate regressed on this real path (triggers veto!).
    pub regressed: bool,
    /// Final per-path verdict.
    pub verdict: RealpathVerdict,
    /// Specific guard failure or regression reasons.
    #[serde(default)]
    pub reasons: Vec<String>,
}

/// Complete real-path evaluation for a single candidate across all topologies/paths.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateRealpathEvaluation {
    /// Candidate identifier.
    pub candidate_id: String,
    /// Per-path evaluation results.
    pub paths: Vec<RealpathPathSummary>,
    /// `true` iff ANY real path regressed (§10.7 veto rule).
    pub vetoed: bool,
    /// Human-readable veto reasons when `vetoed == true`.
    #[serde(default)]
    pub veto_reasons: Vec<String>,
    /// Aggregate real-path score (`mean(cand_peak_p99 / base_peak_p99)` across
    /// valid paths; lower is better, used for Kendall τ-b sim-to-real ranking).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realpath_loss: Option<f64>,
}

/// Record of a free-tier winning candidate downgraded by real-path veto (§10.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VetoedCandidateNotice {
    /// Host class where the candidate won the free tier (or `"verify"`).
    pub host_class: String,
    /// Vetoed candidate ID.
    pub candidate_id: String,
    /// Replacement decision (e.g. `"downgraded to cand-002"` or `"downgraded to keep_defaults"`).
    pub resolution: String,
    /// Real-path regression reasons that triggered the veto.
    pub reasons: Vec<String>,
}

/// Kendall's τ-b sim-to-real rank correlation report (§10.8).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KendallTauReport {
    /// Kendall's τ-b in `[-1.0, 1.0]`.
    pub tau: f64,
    /// Number of common candidates ranked in both free tier and real paths.
    pub common_candidates: usize,
    /// Concordant pair count.
    pub concordant_pairs: usize,
    /// Discordant pair count.
    pub discordant_pairs: usize,
    /// `true` when `tau < LOW_KENDALL_TAU_THRESHOLD` (signals emulation drift finding).
    pub low_agreement: bool,
}

/// Per-topology metadata attached to [`RealpathValidationSummary`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealpathTopologySummary {
    /// Provider name (e.g. `"lightsail"`).
    pub provider: String,
    /// Topology name (e.g. `"use1-hub"`).
    pub topology: String,
    /// Hub server region.
    pub server_region: String,
    /// Total cost in USD (if recorded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    /// Per-path rows for the selected (or evaluated) candidate.
    pub paths: Vec<RealpathPathSummary>,
}

/// Structured §10.8 real-path validation summary embedded in `EmitReport` and
/// rendered by `cargo tokio-tune summary --report`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealpathValidationSummary {
    /// Candidate whose per-path rows are displayed (selected winner or evaluated committed profile).
    pub evaluated_candidate_id: String,
    /// Per-topology real-path tables.
    pub topologies: Vec<RealpathTopologySummary>,
    /// Sim-to-real rank agreement across top-K candidates (Kendall's τ-b).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kendall_tau: Option<KendallTauReport>,
    /// Free-tier winners downgraded by real-path veto (§10.7).
    #[serde(default)]
    pub vetoed_candidates: Vec<VetoedCandidateNotice>,
    /// Netem calibration summary lines (§10.8).
    #[serde(default)]
    pub calibration_lines: Vec<String>,
    /// Total blocks executed across all topologies (valid + voided).
    pub total_blocks: usize,
    /// Total voided blocks across all topologies.
    pub voided_blocks: usize,
    /// Breakdown of voided block counts by human-readable bucket
    /// (e.g. `"burst-credit drain on server" -> 2`).
    #[serde(default)]
    pub voided_breakdown: BTreeMap<String, usize>,
}

/// Intermediate evaluation bundle returned by [`evaluate_realpath_artifacts`].
#[derive(Debug, Clone)]
pub struct RealpathEvaluationBundle {
    /// Loaded artifacts.
    pub artifacts: Vec<RealpathRunArtifact>,
    /// Per-candidate real-path evaluations keyed by `candidate_id`.
    pub candidates: BTreeMap<String, CandidateRealpathEvaluation>,
    /// Total executed blocks (valid + voided).
    pub total_blocks: usize,
    /// Total voided blocks.
    pub voided_blocks: usize,
    /// Voided block counts grouped by [`VoidReason::summary_bucket`].
    pub voided_breakdown: BTreeMap<String, usize>,
}

impl RealpathEvaluationBundle {
    /// Build the [`RealpathValidationSummary`] for `selected_candidate_id`,
    /// incorporating Kendall's τ-b against `free_tier_losses`, any veto notices,
    /// and any netem calibration drift summaries.
    #[must_use]
    pub fn build_summary(
        &self,
        selected_candidate_id: &str,
        free_tier_losses: &BTreeMap<String, f64>,
        vetoed_candidates: Vec<VetoedCandidateNotice>,
        calibration: Option<&CalibrationReport>,
    ) -> RealpathValidationSummary {
        let realpath_losses: BTreeMap<String, f64> = self
            .candidates
            .iter()
            .filter_map(|(cid, eval)| eval.realpath_loss.map(|v| (cid.clone(), v)))
            .collect();
        let kendall_tau = compute_kendall_tau(free_tier_losses, &realpath_losses);

        let display_eval = self
            .candidates
            .get(selected_candidate_id)
            .or_else(|| self.candidates.values().next());
        let display_cid = display_eval
            .map(|e| e.candidate_id.clone())
            .unwrap_or_else(|| selected_candidate_id.to_owned());

        let mut topologies = Vec::new();
        for art in &self.artifacts {
            let paths = display_eval
                .map(|e| {
                    e.paths
                        .iter()
                        .filter(|p| p.topology == art.topology)
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            topologies.push(RealpathTopologySummary {
                provider: art.provider.clone(),
                topology: art.topology.clone(),
                server_region: art.server_region.clone(),
                cost_usd: art.cost_usd,
                paths,
            });
        }

        let calibration_lines = calibration
            .map(|c| {
                c.entries
                    .iter()
                    .filter(|e| e.drifted)
                    .map(CalibrationDiffEntry::summary_line)
                    .collect()
            })
            .unwrap_or_default();

        RealpathValidationSummary {
            evaluated_candidate_id: display_cid,
            topologies,
            kendall_tau,
            vetoed_candidates,
            calibration_lines,
            total_blocks: self.total_blocks,
            voided_blocks: self.voided_blocks,
            voided_breakdown: self.voided_breakdown.clone(),
        }
    }
}

/// Evaluate all real-path artifacts against the exact §6.2 statistical guards
/// (low-load TOST on p50/p99, idle CPU/req guard, network health guard, and
/// Peak p99 / Knee rps regression check) to enforce §10.7 real-path veto power.
pub fn evaluate_realpath_artifacts(
    harness: &HarnessConfig,
    artifacts: &[RealpathRunArtifact],
) -> Result<RealpathEvaluationBundle, ProviderError> {
    let mut total_blocks = 0usize;
    let mut voided_blocks = 0usize;
    let mut voided_breakdown: BTreeMap<String, usize> = BTreeMap::new();

    // Index baseline probes by `(topology, to_region, scenario)`.
    let mut probe_map: BTreeMap<
        (String, String, String),
        (&RealpathRunArtifact, &PathProbeSnapshot),
    > = BTreeMap::new();
    for art in artifacts {
        for probe in &art.probes {
            probe_map.insert(
                (
                    art.topology.clone(),
                    probe.to_region.clone(),
                    probe.scenario.clone(),
                ),
                (art, probe),
            );
        }
    }

    // Group valid blocks by `(candidate_id, (topology, to_region, scenario))`.
    type PathKey = (String, String, String);
    let mut grouped: BTreeMap<String, BTreeMap<PathKey, Vec<&RealpathBlockRecord>>> =
        BTreeMap::new();
    let mut all_candidates: BTreeSet<String> = BTreeSet::new();

    for art in artifacts {
        for block in &art.blocks {
            total_blocks += 1;
            all_candidates.insert(block.candidate_id.clone());
            match &block.status {
                BlockStatus::Voided { reason } => {
                    voided_blocks += 1;
                    *voided_breakdown.entry(reason.summary_bucket()).or_insert(0) += 1;
                }
                BlockStatus::Valid => {
                    grouped
                        .entry(block.candidate_id.clone())
                        .or_default()
                        .entry((
                            art.topology.clone(),
                            block.path_to.clone(),
                            block.scenario.clone(),
                        ))
                        .or_default()
                        .push(block);
                }
            }
        }
    }

    let mut candidates = BTreeMap::new();
    for cand_id in all_candidates {
        let mut path_summaries = Vec::new();
        let mut veto_reasons = Vec::new();
        let mut path_losses = Vec::new();

        // Evaluate every probed path (so even paths where ALL blocks voided show
        // up cleanly as InsufficientData rather than being silently dropped!).
        let cand_paths = grouped.get(&cand_id);
        for (key, (art, probe)) in &probe_map {
            let blocks = cand_paths
                .and_then(|m| m.get(key))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let summary = evaluate_single_real_path(harness, art, probe, blocks)?;
            if summary.regressed {
                for r in &summary.reasons {
                    veto_reasons.push(format!("{} ({}): {r}", summary.to_region, summary.scenario));
                }
            }
            if let (Some(base), Some(cand)) =
                (summary.baseline_peak_p99_ns, summary.candidate_peak_p99_ns)
                && base > 0.0
            {
                path_losses.push(cand / base);
            }
            path_summaries.push(summary);
        }

        let vetoed = !veto_reasons.is_empty();
        let realpath_loss = if path_losses.is_empty() {
            None
        } else {
            Some(path_losses.iter().sum::<f64>() / (path_losses.len() as f64))
        };

        candidates.insert(
            cand_id.clone(),
            CandidateRealpathEvaluation {
                candidate_id: cand_id,
                paths: path_summaries,
                vetoed,
                veto_reasons,
                realpath_loss,
            },
        );
    }

    Ok(RealpathEvaluationBundle {
        artifacts: artifacts.to_vec(),
        candidates,
        total_blocks,
        voided_blocks,
        voided_breakdown,
    })
}

fn evaluate_single_real_path(
    harness: &HarnessConfig,
    art: &RealpathRunArtifact,
    probe: &PathProbeSnapshot,
    blocks: &[&RealpathBlockRecord],
) -> Result<RealpathPathSummary, ProviderError> {
    if blocks.is_empty() {
        return Ok(RealpathPathSummary {
            topology: art.topology.clone(),
            provider: art.provider.clone(),
            from_region: probe.from_region.clone(),
            to_region: probe.to_region.clone(),
            scenario: probe.scenario.clone(),
            same_region: probe.same_region,
            rtt_p50_ms: probe.rtt_p50_ms,
            loss_pct: probe.loss_pct,
            pmtu_bytes: probe.pmtu_bytes,
            valid_blocks: 0,
            baseline_peak_p99_ns: None,
            candidate_peak_p99_ns: None,
            peak_p99_rel_change: None,
            low_load_equivalent: false,
            idle_cpu_guard_passed: false,
            network_health_passed: false,
            regressed: false,
            verdict: RealpathVerdict::InsufficientData,
            reasons: vec!["no valid real-path blocks survived drift/credit guards".to_owned()],
        });
    }

    let mut idle_p50_pairs = Vec::new();
    let mut idle_p99_pairs = Vec::new();
    let mut mod_p50_pairs = Vec::new();
    let mut mod_p99_pairs = Vec::new();
    let mut peak_p99_pairs = Vec::new();
    let mut knee_rps_pairs = Vec::new();
    let mut idle_base_cpu = Vec::new();
    let mut idle_cand_cpu = Vec::new();

    let mut reasons = Vec::new();
    let mut network_health_passed = true;

    for block in blocks {
        let base_by_regime: BTreeMap<Regime, &TrialRecord> = block
            .baseline_trials
            .iter()
            .filter(|r| matches!(r.status, TrialStatus::Valid))
            .map(|r| (r.regime, r))
            .collect();
        let cand_by_regime: BTreeMap<Regime, &TrialRecord> = block
            .candidate_trials
            .iter()
            .filter(|r| matches!(r.status, TrialStatus::Valid))
            .map(|r| (r.regime, r))
            .collect();

        let ab_order = match block.order {
            BlockOrder::Ab => AbOrder::Ab,
            BlockOrder::Ba => AbOrder::Ba,
        };

        for (&regime, &cand) in &cand_by_regime {
            let Some(&base) = base_by_regime.get(&regime) else {
                continue;
            };

            // Network health guard on every valid paired regime trial.
            if cand.server_netns.is_some() && cand.client_netns.is_some() {
                let net_report = evaluate_network_health_guard(&NetworkHealthInput {
                    scenario: &probe.scenario,
                    is_lan: probe.same_region && probe.loss_pct == 0.0,
                    cross_check_policy: CrossCheckPolicy::ProbeOnly,
                    candidate_server: cand.server_netns.as_ref(),
                    candidate_client: cand.client_netns.as_ref(),
                    baseline_server: base.server_netns.as_ref(),
                    baseline_client: base.client_netns.as_ref(),
                    server_cross_check: None,
                    client_cross_check: None,
                });
                if !net_report.verdict.is_pass() {
                    network_health_passed = false;
                    for v in net_report.violations {
                        reasons.push(format!("network health ({regime:?}): {v}"));
                    }
                    for d in net_report.discard_reasons {
                        reasons.push(format!("network telemetry ({regime:?}): {d}"));
                    }
                }
            }

            match regime {
                Regime::Idle => {
                    idle_p50_pairs.push(PairedSample::new(
                        block.block_index,
                        ab_order,
                        base.latency.p50_ns as f64,
                        cand.latency.p50_ns as f64,
                    ));
                    idle_p99_pairs.push(PairedSample::new(
                        block.block_index,
                        ab_order,
                        base.latency.p99_ns as f64,
                        cand.latency.p99_ns as f64,
                    ));
                    idle_base_cpu.push(CpuRequestSample {
                        cpu_secs: base.server_cpu_secs,
                        completed_requests: base.completed_requests,
                    });
                    idle_cand_cpu.push(CpuRequestSample {
                        cpu_secs: cand.server_cpu_secs,
                        completed_requests: cand.completed_requests,
                    });
                }
                Regime::Moderate => {
                    mod_p50_pairs.push(PairedSample::new(
                        block.block_index,
                        ab_order,
                        base.latency.p50_ns as f64,
                        cand.latency.p50_ns as f64,
                    ));
                    mod_p99_pairs.push(PairedSample::new(
                        block.block_index,
                        ab_order,
                        base.latency.p99_ns as f64,
                        cand.latency.p99_ns as f64,
                    ));
                }
                Regime::Peak => {
                    peak_p99_pairs.push(PairedSample::new(
                        block.block_index,
                        ab_order,
                        base.latency.p99_ns as f64,
                        cand.latency.p99_ns as f64,
                    ));
                }
                Regime::Knee => {
                    knee_rps_pairs.push(PairedSample::new(
                        block.block_index,
                        ab_order,
                        base.goodput_rps,
                        cand.goodput_rps,
                    ));
                }
                Regime::Overload => {}
            }
        }
    }

    let alpha = harness.objective.alpha;
    let min_pairs = harness.objective.min_pairs.min(blocks.len().max(2));

    // Low-load latency equivalence check (Idle and Moderate when present).
    let mut low_load_equivalent = true;
    let mut low_load_regressed = false;
    for (label, p50s, p99s) in [
        ("idle", &idle_p50_pairs, &idle_p99_pairs),
        ("moderate", &mod_p50_pairs, &mod_p99_pairs),
    ] {
        if p50s.is_empty() {
            continue;
        }
        let eq = evaluate_latency_equivalence(
            p50s,
            p99s,
            &harness.objective.equivalence_margin,
            alpha,
            min_pairs,
        )
        .map_err(|e| ProviderError::Telemetry {
            reason: format!("real-path TOST error on {label}: {e}"),
        })?;
        if !eq.passed {
            low_load_equivalent = false;
            let p50_diff = eq.p50.summary.map(|s| s.mean_diff).unwrap_or(0.0);
            let p99_diff = eq.p99.summary.map(|s| s.mean_diff).unwrap_or(0.0);
            let p50_reg = eq.p50.verdict == TostVerdict::NotEquivalent && p50_diff > 0.0;
            let p99_reg = eq.p99.verdict == TostVerdict::NotEquivalent && p99_diff > 0.0;
            if p50_reg || p99_reg {
                low_load_regressed = true;
                reasons.push(format!(
                    "{label} latency regressed beyond equivalence margin (p50_diff={:+.1}µs, p99_diff={:+.1}µs)",
                    p50_diff / 1_000.0,
                    p99_diff / 1_000.0
                ));
            }
        }
    }

    // Idle CPU/request guard (`<= cpu_guard_idle`).
    let mut idle_cpu_guard_passed = true;
    if !idle_base_cpu.is_empty() {
        let cpu_report = evaluate_idle_cpu_guard(
            &idle_base_cpu,
            &idle_cand_cpu,
            harness.objective.cpu_guard_idle,
        )
        .map_err(|e| ProviderError::Telemetry {
            reason: format!("real-path idle CPU guard error: {e}"),
        })?;
        if !cpu_report.verdict.is_pass() {
            idle_cpu_guard_passed = false;
            match cpu_report.verdict {
                GuardVerdict::Fail { reason } | GuardVerdict::Discard { reason } => {
                    reasons.push(format!("idle CPU guard failed: {reason}"));
                }
                GuardVerdict::Pass => {}
            }
        }
    }

    // Peak p99 paired CI check (regression if lower CI > 0 and candidate exceeds
    // baseline beyond equivalence margin with positive mean diff).
    let (
        baseline_peak_p99_ns,
        candidate_peak_p99_ns,
        peak_p99_rel_change,
        peak_regressed,
        peak_improved,
    ) = if peak_p99_pairs.len() >= 2 {
        let summary = PairedSummary::from_samples(&peak_p99_pairs, alpha).map_err(|e| {
            ProviderError::Telemetry {
                reason: format!("real-path peak summary error: {e}"),
            }
        })?;
        let rel = if summary.mean_baseline > 0.0 {
            Some(summary.mean_diff / summary.mean_baseline)
        } else {
            None
        };
        let margin = harness
            .objective
            .equivalence_margin
            .margin_ns(summary.mean_baseline);
        // Statistically significant regression: candidate worse than baseline
        // with 95% CI strictly > 0 and mean degradation > equivalence margin.
        let reg = summary.ci_lower > 0.0 && summary.mean_diff > margin;
        let imp = summary.ci_upper < 0.0;
        if reg {
            reasons.push(format!(
                "peak p99 regressed from {:.2}ms to {:.2}ms ({:+.1}%)",
                summary.mean_baseline / 1_000_000.0,
                summary.mean_candidate / 1_000_000.0,
                rel.unwrap_or(0.0) * 100.0
            ));
        }
        (
            Some(summary.mean_baseline),
            Some(summary.mean_candidate),
            rel,
            reg,
            imp,
        )
    } else if peak_p99_pairs.len() == 1 {
        let s = peak_p99_pairs[0];
        let rel = (s.baseline > 0.0).then_some((s.candidate - s.baseline) / s.baseline);
        let margin = harness.objective.equivalence_margin.margin_ns(s.baseline);
        let reg = (s.candidate - s.baseline) > margin;
        if reg {
            reasons.push(format!(
                "peak p99 regressed from {:.2}ms to {:.2}ms",
                s.baseline / 1_000_000.0,
                s.candidate / 1_000_000.0
            ));
        }
        (
            Some(s.baseline),
            Some(s.candidate),
            rel,
            reg,
            s.candidate < s.baseline,
        )
    } else {
        (None, None, None, false, false)
    };

    // Knee rps paired regression check (higher is better; regression if ci_upper < 0).
    let mut knee_regressed = false;
    if knee_rps_pairs.len() >= 2 {
        let ksum = PairedSummary::from_samples(&knee_rps_pairs, alpha).map_err(|e| {
            ProviderError::Telemetry {
                reason: format!("real-path knee summary error: {e}"),
            }
        })?;
        let rel_drop = if ksum.mean_baseline > 0.0 {
            -ksum.mean_diff / ksum.mean_baseline
        } else {
            0.0
        };
        let rel_margin = harness.objective.equivalence_margin.rel.as_f64() / 100.0;
        if ksum.ci_upper < 0.0 && rel_drop > rel_margin {
            knee_regressed = true;
            reasons.push(format!(
                "knee throughput regressed from {:.0} to {:.0} rps (-{:.1}%)",
                ksum.mean_baseline,
                ksum.mean_candidate,
                rel_drop * 100.0
            ));
        }
    }

    let regressed = low_load_regressed
        || !idle_cpu_guard_passed
        || !network_health_passed
        || peak_regressed
        || knee_regressed;

    let verdict = if regressed {
        RealpathVerdict::VetoedRegression
    } else if !low_load_equivalent {
        RealpathVerdict::KeepDefaults
    } else if peak_improved || peak_p99_rel_change.is_some_and(|r| r <= 0.0) {
        RealpathVerdict::Adopt
    } else {
        RealpathVerdict::KeepDefaults
    };

    Ok(RealpathPathSummary {
        topology: art.topology.clone(),
        provider: art.provider.clone(),
        from_region: probe.from_region.clone(),
        to_region: probe.to_region.clone(),
        scenario: probe.scenario.clone(),
        same_region: probe.same_region,
        rtt_p50_ms: probe.rtt_p50_ms,
        loss_pct: probe.loss_pct,
        pmtu_bytes: probe.pmtu_bytes,
        valid_blocks: blocks.len(),
        baseline_peak_p99_ns,
        candidate_peak_p99_ns,
        peak_p99_rel_change,
        low_load_equivalent,
        idle_cpu_guard_passed,
        network_health_passed,
        regressed,
        verdict,
        reasons,
    })
}

/// Compute exact Kendall's τ-b rank correlation between free-tier candidate
/// scores and real-path candidate scores (§10.8).
///
/// Both maps store candidate loss scores where **lower is better**. Returns
/// `None` if fewer than 2 common finite candidates exist or all values in either
/// vector are tied.
#[must_use]
pub fn compute_kendall_tau(
    free_tier_scores: &BTreeMap<String, f64>,
    real_path_scores: &BTreeMap<String, f64>,
) -> Option<KendallTauReport> {
    let pairs: Vec<(f64, f64)> = free_tier_scores
        .iter()
        .filter_map(|(cid, &x)| {
            let &y = real_path_scores.get(cid)?;
            if x.is_finite() && y.is_finite() {
                Some((x, y))
            } else {
                None
            }
        })
        .collect();

    let n = pairs.len();
    if n < 2 {
        return None;
    }

    let eps = 1e-12;
    let mut concordant = 0usize;
    let mut discordant = 0usize;
    let mut ties_x = 0usize;
    let mut ties_y = 0usize;
    let mut ties_xy = 0usize;

    for i in 0..n {
        for j in (i + 1)..n {
            let dx = pairs[i].0 - pairs[j].0;
            let dy = pairs[i].1 - pairs[j].1;
            let tx = dx.abs() <= eps;
            let ty = dy.abs() <= eps;
            match (tx, ty) {
                (true, true) => {
                    ties_xy += 1;
                    ties_x += 1;
                    ties_y += 1;
                }
                (true, false) => ties_x += 1,
                (false, true) => ties_y += 1,
                (false, false) => {
                    if dx * dy > 0.0 {
                        concordant += 1;
                    } else {
                        discordant += 1;
                    }
                }
            }
        }
    }

    let n0 = n * (n - 1) / 2;
    let _ = ties_xy;
    let denom_x = n0.saturating_sub(ties_x) as f64;
    let denom_y = n0.saturating_sub(ties_y) as f64;
    let denom = (denom_x * denom_y).sqrt();
    if denom <= 0.0 || !denom.is_finite() {
        return None;
    }

    let tau = ((concordant as f64) - (discordant as f64)) / denom;
    let tau_clamped = tau.clamp(-1.0, 1.0);
    Some(KendallTauReport {
        tau: tau_clamped,
        common_candidates: n,
        concordant_pairs: concordant,
        discordant_pairs: discordant,
        low_agreement: tau_clamped < LOW_KENDALL_TAU_THRESHOLD,
    })
}

/// Convert a [`RealpathValidationSummary`] into Schema v2 `[[meta.validated_on]]`
/// entries stamped onto emitted `profile.toml` (§10.8).
#[must_use]
pub fn build_validated_on_entries(summary: &RealpathValidationSummary) -> Vec<ValidatedOn> {
    let mut out = Vec::new();
    for topo in &summary.topologies {
        let mut paths = Vec::new();
        for p in &topo.paths {
            let rtt_us = (p.rtt_p50_ms * 1000.0).round().max(1.0) as u64;
            let loss_clamped = p.loss_pct.clamp(0.0, 100.0);
            let loss = Percent::new(loss_clamped).unwrap_or_else(|_| Percent::new(0.0).unwrap());
            paths.push(ValidatedPath {
                to: p.to_region.clone(),
                rtt_p50: DurationSpec::new(Duration::from_micros(rtt_us)),
                loss,
                pmtu: p.pmtu_bytes.map(|m| m.max(576)),
                verdict: p.verdict.as_meta_str().to_owned(),
            });
        }
        out.push(ValidatedOn {
            provider: topo.provider.clone(),
            topology: topo.topology.clone(),
            paths,
            cost_usd: topo.cost_usd.filter(|c| c.is_finite() && *c >= 0.0),
        });
    }
    out
}

// ============================================================================
// §10.7 / §10.8 Netem Calibration (`cargo tokio-tune calibrate`)
// ============================================================================

/// Calibration drift comparison for one `[[scenario]]` entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibrationDiffEntry {
    /// Scenario name matching `[[scenario]].name`.
    pub scenario: String,
    /// Number of real-path probes aggregated for this scenario.
    pub probe_count: usize,
    /// Emulated round-trip delay in current `tokio-tune.toml` (ms).
    pub emulated_rtt_ms: f64,
    /// Measured median real-path RTT (ms).
    pub measured_rtt_ms: f64,
    /// Emulated round-trip loss percentage (`1 - (1 - p_oneway)^2`, in `%`).
    pub emulated_loss_pct: f64,
    /// Measured median real-path loss percentage (`%`).
    pub measured_loss_pct: f64,
    /// Emulated round-trip jitter (`2 * one_way_jitter`, ms).
    pub emulated_jitter_ms: f64,
    /// Measured real-path jitter (ms).
    pub measured_jitter_ms: f64,
    /// Emulated bottleneck rate (Mbit/s), if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emulated_rate_mbps: Option<f64>,
    /// Measured TCP throughput (Mbit/s), if observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_rate_mbps: Option<f64>,
    /// `true` iff measured path drifted materially from emulated netem settings.
    pub drifted: bool,
    /// Current `[[scenario]]` netem config.
    pub before: NetemConfig,
    /// Proposed calibrated `[[scenario]]` netem config.
    pub after: NetemConfig,
}

impl CalibrationDiffEntry {
    /// Render the concise §10.8 single-line drift summary, e.g.:
    /// `cross_region_far emulated 80 ms / 0.05% vs measured 68 ms / 0.01% → PR updates scenario`.
    #[must_use]
    pub fn summary_line(&self) -> String {
        let action = if self.drifted {
            "PR updates scenario"
        } else {
            "within tolerance (no update needed)"
        };
        format!(
            "{} emulated {} / {} vs measured {} / {} → {action}",
            self.scenario,
            format_ms_compact(self.emulated_rtt_ms),
            format_pct_compact(self.emulated_loss_pct),
            format_ms_compact(self.measured_rtt_ms),
            format_pct_compact(self.measured_loss_pct),
        )
    }
}

/// Complete netem calibration proposal produced by `cargo tokio-tune calibrate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibrationReport {
    /// Schema version ([`REALPATH_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Per-scenario drift evaluations and proposed netem updates.
    pub entries: Vec<CalibrationDiffEntry>,
    /// `true` iff at least one scenario drifted materially and warrants updating.
    pub any_drift: bool,
    /// Proposed complete `[[scenario]]` list (preserving unprobed scenarios).
    pub proposed_scenarios: Vec<ScenarioConfig>,
    /// Human-readable unified-style diff showing proposed `[[scenario]]` updates.
    pub unified_diff: String,
    /// Standalone TOML snippet of updated `[[scenario]]` blocks.
    pub proposed_toml_snippet: String,
}

impl CalibrationReport {
    /// Write `calibration.json` safely without following symlinks.
    pub fn write_to_file(&self, path: &Path) -> Result<(), ProviderError> {
        let json = serde_json::to_string_pretty(self).map_err(|e| ProviderError::Telemetry {
            reason: format!("serialize calibration report: {e}"),
        })?;
        write_regular_file_nofollow(path, format!("{json}\n").as_bytes()).map_err(|e| {
            ProviderError::Telemetry {
                reason: format!("write calibration report {}: {e}", path.display()),
            }
        })
    }

    /// Read a `calibration.json` report from disk.
    pub fn from_file(path: &Path) -> Result<Self, ProviderError> {
        let raw = fs::read_to_string(path).map_err(|source| ProviderError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_str(&raw).map_err(|e| ProviderError::Telemetry {
            reason: format!("parse calibration report {}: {e}", path.display()),
        })
    }
}

/// Compare measured [`PathProbeSnapshot`]s against `harness.scenarios` and
/// propose calibrated `tc netem` parameters (`delay`, `jitter`, `loss`, `rate`,
/// BDP-safe `limit`) for inclusion in the same tuning PR (§10.7, §10.8).
pub fn calibrate_scenarios_from_probes(
    harness: &HarnessConfig,
    probes: &[PathProbeSnapshot],
) -> Result<CalibrationReport, ProviderError> {
    let mut by_scenario: BTreeMap<&str, Vec<&PathProbeSnapshot>> = BTreeMap::new();
    for p in probes {
        by_scenario.entry(p.scenario.as_str()).or_default().push(p);
    }

    let mut entries = Vec::new();
    let mut proposed_scenarios = Vec::with_capacity(harness.scenarios.len());
    let mut diff_out = String::new();
    let mut snippet_out = String::new();

    for scen in &harness.scenarios {
        let Some(matched) = by_scenario.get(scen.name.as_str()) else {
            proposed_scenarios.push(scen.clone());
            continue;
        };

        let mut rtts: Vec<f64> = matched.iter().map(|p| p.rtt_p50_ms).collect();
        let mut jitters: Vec<f64> = matched.iter().map(|p| p.rtt_jitter_ms).collect();
        let mut losses: Vec<f64> = matched.iter().map(|p| p.loss_pct).collect();
        let mut rates: Vec<f64> = matched
            .iter()
            .filter_map(|p| p.tcp_throughput_mbps)
            .filter(|v| v.is_finite() && *v > 0.0)
            .collect();
        let min_pmtu = matched
            .iter()
            .filter_map(|p| p.pmtu_bytes)
            .min()
            .map_or(crate::harness_config::DEFAULT_NETEM_MTU_BYTES, |m| {
                u64::from(m.max(576))
            });

        rtts.sort_by(|a, b| a.total_cmp(b));
        jitters.sort_by(|a, b| a.total_cmp(b));
        losses.sort_by(|a, b| a.total_cmp(b));
        rates.sort_by(|a, b| a.total_cmp(b));

        let measured_rtt_ms = percentile_sorted(&rtts, 0.50);
        let measured_jitter_ms = percentile_sorted(&jitters, 0.50);
        let measured_loss_pct = percentile_sorted(&losses, 0.50).clamp(0.0, 100.0);
        let measured_rate_mbps = (!rates.is_empty()).then(|| percentile_sorted(&rates, 0.50));

        // Emulated values in current `[[scenario]]` (netem is applied symmetrically
        // on both router egress interfaces, so RTT = 2 * delay and round-trip
        // loss = 1 - (1 - p)^2).
        let emulated_rtt_ms = scen.netem.nominal_rtt().as_secs_f64() * 1000.0;
        let emulated_jitter_ms = scen
            .netem
            .jitter
            .map(|j| j.as_duration().as_secs_f64() * 2000.0)
            .unwrap_or(0.0);
        let em_one_way_p = scen.netem.loss.map(|l| l.as_f64() / 100.0).unwrap_or(0.0);
        let emulated_loss_pct = (1.0 - (1.0 - em_one_way_p).powi(2)) * 100.0;
        let emulated_rate_mbps = scen
            .netem
            .rate
            .map(|r| (r.bits_per_sec() as f64) / 1_000_000.0);

        // Compute calibrated one-way symmetric netem parameters.
        let one_way_delay_us = ((measured_rtt_ms / 2.0) * 1000.0).round().max(0.0) as u64;
        let delay = if one_way_delay_us >= 100 {
            // Round to nearest 0.5ms when >= 2ms for clean human-readable TOML.
            let clean_us = if one_way_delay_us >= 2000 {
                ((one_way_delay_us + 250) / 500) * 500
            } else {
                one_way_delay_us
            };
            Some(DurationSpec::new(Duration::from_micros(clean_us)))
        } else {
            None
        };

        let one_way_jitter_us = ((measured_jitter_ms / 2.0) * 1000.0).round().max(0.0) as u64;
        let jitter = if delay.is_some() && one_way_jitter_us >= 100 {
            let clean_us = if one_way_jitter_us >= 2000 {
                ((one_way_jitter_us + 250) / 500) * 500
            } else {
                one_way_jitter_us
            };
            Some(DurationSpec::new(Duration::from_micros(clean_us)))
        } else {
            None
        };

        // Inverse of symmetric two-egress loss: p_one_way = 1 - sqrt(1 - p_rt).
        let p_rt = (measured_loss_pct / 100.0).clamp(0.0, 0.999);
        let one_way_loss_pct = ((1.0 - (1.0 - p_rt).sqrt()) * 100.0 * 10_000.0).round() / 10_000.0;
        let loss = if one_way_loss_pct >= 0.0001 {
            Some(
                Percent::new(one_way_loss_pct)
                    .map_err(|e| rp_invalid("calibrate.loss", e.to_string()))?,
            )
        } else {
            None
        };

        let rate = match measured_rate_mbps {
            Some(mbps) if mbps >= 1.0 => {
                let rounded_mbps = mbps.round().max(1.0) as u64;
                Some(Bandwidth::from_bits_per_sec(rounded_mbps * 1_000_000))
            }
            _ => scen.netem.rate,
        };

        let mut after = NetemConfig {
            delay,
            jitter,
            loss,
            rate,
            limit: None,
        };
        if !after.is_unimpaired() {
            after.limit = Some(after.effective_limit(min_pmtu));
        }

        // Determine material calibration drift.
        let rtt_diff = (measured_rtt_ms - emulated_rtt_ms).abs();
        let rtt_rel = if emulated_rtt_ms > 0.0 {
            rtt_diff / emulated_rtt_ms
        } else if measured_rtt_ms > 0.0 {
            1.0
        } else {
            0.0
        };
        let rtt_drifted = rtt_diff >= 2.0 && rtt_rel >= 0.10;

        let loss_diff = (measured_loss_pct - emulated_loss_pct).abs();
        let loss_drifted = loss_diff >= 0.01;

        let jitter_drifted = (measured_jitter_ms - emulated_jitter_ms).abs() >= 1.0;

        let rate_drifted = match (emulated_rate_mbps, measured_rate_mbps) {
            (Some(em), Some(me)) if em > 0.0 => ((me - em).abs() / em) >= 0.15,
            (None, Some(_)) if !scen.is_lan() => true,
            _ => false,
        };

        let drifted = rtt_drifted || loss_drifted || jitter_drifted || rate_drifted;

        let proposed_scen = if drifted {
            ScenarioConfig {
                name: scen.name.clone(),
                netem: after.clone(),
            }
        } else {
            scen.clone()
        };

        if drifted {
            let before_toml = toml::to_string_pretty(scen).unwrap_or_default();
            let after_toml = toml::to_string_pretty(&proposed_scen).unwrap_or_default();
            let _ = writeln!(
                diff_out,
                "--- a/tokio-tune.toml ([[scenario]] {})",
                scen.name
            );
            let _ = writeln!(
                diff_out,
                "+++ b/tokio-tune.toml ([[scenario]] {})",
                scen.name
            );
            for line in before_toml.lines() {
                let _ = writeln!(diff_out, "-{line}");
            }
            for line in after_toml.lines() {
                let _ = writeln!(diff_out, "+{line}");
            }
            let _ = writeln!(snippet_out, "[[scenario]]\n{after_toml}");
        }

        proposed_scenarios.push(proposed_scen);
        entries.push(CalibrationDiffEntry {
            scenario: scen.name.clone(),
            probe_count: matched.len(),
            emulated_rtt_ms,
            measured_rtt_ms,
            emulated_loss_pct,
            measured_loss_pct,
            emulated_jitter_ms,
            measured_jitter_ms,
            emulated_rate_mbps,
            measured_rate_mbps,
            drifted,
            before: scen.netem.clone(),
            after,
        });
    }

    let any_drift = entries.iter().any(|e| e.drifted);
    Ok(CalibrationReport {
        schema_version: REALPATH_SCHEMA_VERSION,
        entries,
        any_drift,
        proposed_scenarios,
        unified_diff: diff_out,
        proposed_toml_snippet: snippet_out,
    })
}

/// Apply a [`CalibrationReport`] onto a copy of `harness`, returning an updated
/// [`HarnessConfig`] ready to write into the same PR (§10.7).
#[must_use]
pub fn apply_calibration_to_harness(
    harness: &HarnessConfig,
    report: &CalibrationReport,
) -> HarnessConfig {
    let mut updated = harness.clone();
    updated.scenarios = report.proposed_scenarios.clone();
    updated
}

// ============================================================================
// Formatting & numeric helpers
// ============================================================================

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let idx = p.clamp(0.0, 1.0) * ((sorted.len() - 1) as f64);
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    let frac = idx - (lo as f64);
    sorted[lo] * (1.0 - frac) + sorted[hi] * frac
}

/// Format milliseconds cleanly for §10.8 Markdown tables (`0.4 ms`, `68 ms`).
#[must_use]
pub fn format_ms_compact(ms: f64) -> String {
    if !ms.is_finite() {
        return "n/a".to_owned();
    }
    if ms < 10.0 {
        format!("{ms:.1} ms")
    } else {
        format!("{ms:.0} ms")
    }
}

/// Format packet loss percentage cleanly (`0%`, `0.01%`, `0.5%`).
#[must_use]
pub fn format_pct_compact(pct: f64) -> String {
    if !pct.is_finite() {
        return "n/a".to_owned();
    }
    if pct.abs() < 1e-6 {
        "0%".to_owned()
    } else if pct < 0.1 {
        format!("{pct:.2}%")
    } else {
        let trimmed = format!("{pct:.2}");
        let trimmed = trimmed.trim_end_matches('0').trim_end_matches('.');
        format!("{trimmed}%")
    }
}
