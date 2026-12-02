//! Phase 5 / P5.2 offline replay and integration tests:
//! - Path probe parsers (`ping`, `mtr`, `iperf3` TCP+UDP, PMTU binary search, clock offset)
//! - Interleaved A/B/A/B block voiding & re-queuing on Lightsail `BurstCapacityPercentage`
//!   drain, `/proc/stat` steal spike, sidecar `ping` RTT drift, and loss spike (§10.6)
//! - Real-path veto rule downgrading a free-tier winning candidate in `emit` (both to a
//!   safe runner-up and to `KeepDefaults`), plus `verify` regression gating (§10.7)
//! - `[[meta.validated_on]]` provenance emission on `profile.toml` (§10.8)
//! - Exact Kendall's τ-b sim-to-real rank correlation & low-agreement warning (§10.8)
//! - `cargo tokio-tune calibrate` netem calibration diffs and same-PR config update (§10.7–§10.8)
//! - §10.8 `### 🌍 Real-path validation` workflow summary rendering.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cargo_tokio_tune::cli::run_with_args;
use cargo_tokio_tune::harness_config::{HarnessConfig, KnobValue};
use cargo_tokio_tune::lightsail::MetricDatapoint;
use cargo_tokio_tune::pipeline::{
    COMMITTED_CANDIDATE_ID, ClassVerdict, EmitOptions, FitOptions, PipelineMode, PlanOptions,
    ReportSummaryOptions, build_plan, render_report_summary_md, run_emit, run_fit,
};
use cargo_tokio_tune::provider::{
    CostEstimate, ExecOutput, ExecRequest, FileTransfer, NodeHandle, NodeRole, Provider,
    ProviderError, ProvisionedNodes, TopologySpec,
};
use cargo_tokio_tune::realpath::{
    BlockExecutionOutput, BlockGuardThresholds, BlockOrder, BlockStatus, BlockTelemetry,
    CalibrationReport, PathProbeOptions, PathProbeSnapshot, PingStats, REALPATH_SCHEMA_VERSION,
    RealpathBlockRecord, RealpathRunArtifact, VoidReason, apply_calibration_to_harness,
    calibrate_scenarios_from_probes, compute_kendall_tau, evaluate_block_guards,
    execute_interleaved_ab_blocks, extract_burst_capacity_stats, parse_clock_offset_ms,
    parse_iperf3_json, parse_mtr_hop_count, parse_ping_output, probe_real_path,
};
use cargo_tokio_tune::stats::{
    AbOrder, LatencyPercentiles, Regime, TrialRecord, TrialStatus, write_trials_jsonl,
};
use semver::Version;
use tokio_tune::{HostFingerprint, Profile};
use tokio_tune_probe::netns::TransportCountersDelta;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("tt-p52-{label}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_harness() -> HarnessConfig {
    let raw = r#"
[target]
run = "./bin/ref-server --quic 0.0.0.0:4433 --grpc 0.0.0.0:50051 --http 0.0.0.0:8080"
ready = { tcp = "127.0.0.1:8080" }

[[workload]]
name = "quic"
driver = "quinn"
target = "10.200.2.2:4433"
weight = 1.0

[[scenario]]
name = "lan"
netem = {}

[[scenario]]
name = "cross_region_far"
netem = { delay = "40ms", jitter = "2ms", loss = "0.025%", rate = "1Gbit" }

[slo]
p99 = "250ms"

[objective]
min_pairs = 3

[space.tokio.main]
event_interval = [31, 61, 127]
"#;
    HarnessConfig::from_toml_str(raw).unwrap()
}

fn intel_fp() -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("GenuineIntel".to_owned()),
        cpu_model: Some("Intel(R) Xeon(R) Platinum 8370C".to_owned()),
        arch: "x86_64".to_owned(),
        cpus: 4,
        l3_cache: None,
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
        numa_nodes: Some(1),
    }
}

fn clean_counters() -> TransportCountersDelta {
    let mut deltas = BTreeMap::new();
    for key in [
        "UdpRcvbufErrors",
        "UdpSndbufErrors",
        "UdpInErrors",
        "TcpRetransSegs",
        "TcpInSegs",
        "TcpOutSegs",
    ] {
        deltas.insert(key.to_owned(), 0);
    }
    deltas.insert("TcpOutSegs".to_owned(), 10_000);
    TransportCountersDelta {
        before_netns_inode: Some("net:[1]".to_owned()),
        after_netns_inode: Some("net:[1]".to_owned()),
        netns_verified: true,
        netns_mismatch: false,
        deltas,
        missing_counters: Vec::new(),
        regressed_counters: Vec::new(),
        parse_errors: Vec::new(),
        complete: true,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_trial(
    run_id: &str,
    shard_id: &str,
    cand_id: &str,
    is_baseline: bool,
    scenario: &str,
    regime: Regime,
    pair_index: Option<usize>,
    p50_ns: u64,
    p99_ns: u64,
    rps: f64,
    cpu_secs: f64,
    knobs: BTreeMap<String, KnobValue>,
) -> TrialRecord {
    let fp = intel_fp();
    TrialRecord {
        schema_version: 1,
        run_id: run_id.to_owned(),
        shard_id: shard_id.to_owned(),
        host_class: fp.class_id(),
        host_fingerprint: fp,
        host_page_size_bytes: Some(4096),
        candidate_id: cand_id.to_owned(),
        is_baseline,
        pair_index,
        ab_order: pair_index.map(|i| if i % 2 == 0 { AbOrder::Ab } else { AbOrder::Ba }),
        scenario: scenario.to_owned(),
        regime,
        knobs,
        offered_rps: rps,
        goodput_rps: rps,
        error_rate: 0.0,
        completed_requests: 10_000,
        latency: LatencyPercentiles {
            p50_ns,
            p90_ns: (p50_ns + p99_ns) / 2,
            p95_ns: (p50_ns + 3 * p99_ns) / 4,
            p99_ns,
            p999_ns: p99_ns + 100_000,
            max_ns: p99_ns + 500_000,
        },
        server_cpu_secs: Some(cpu_secs),
        host_steal_pct: Some(0.1),
        server_netns: Some(clean_counters()),
        client_netns: Some(clean_counters()),
        server_qdisc: None,
        client_qdisc: None,
        ebpf_cid_evidence: None,
        status: TrialStatus::Valid,
        timestamp_unix_ms: 1_700_000_000_000,
    }
}

fn probe_eu_west() -> PathProbeSnapshot {
    PathProbeSnapshot {
        topology: "use1-hub".to_owned(),
        from_region: "us-east-1".to_owned(),
        to_region: "eu-west-1".to_owned(),
        scenario: "cross_region_far".to_owned(),
        target_ip: "198.51.100.10".to_owned(),
        same_region: false,
        rtt_p50_ms: 68.0,
        rtt_p95_ms: 70.4,
        rtt_jitter_ms: 1.2,
        loss_pct: 0.01,
        tcp_throughput_mbps: Some(650.0),
        udp_throughput_mbps: Some(610.0),
        udp_jitter_ms: Some(0.8),
        udp_loss_pct: Some(0.02),
        pmtu_bytes: Some(1500),
        hop_count: Some(11),
        clock_offset_ms: Some(0.35),
        probed_at_unix_secs: 1_700_000_000,
    }
}

fn probe_same_region() -> PathProbeSnapshot {
    PathProbeSnapshot {
        topology: "use1-hub".to_owned(),
        from_region: "us-east-1".to_owned(),
        to_region: "us-east-1".to_owned(),
        scenario: "lan".to_owned(),
        target_ip: "10.10.0.10".to_owned(),
        same_region: true,
        rtt_p50_ms: 0.4,
        rtt_p95_ms: 0.6,
        rtt_jitter_ms: 0.1,
        loss_pct: 0.0,
        tcp_throughput_mbps: Some(4800.0),
        udp_throughput_mbps: Some(4200.0),
        udp_jitter_ms: Some(0.05),
        udp_loss_pct: Some(0.0),
        pmtu_bytes: Some(1500),
        hop_count: Some(2),
        clock_offset_ms: Some(-0.12),
        probed_at_unix_secs: 1_700_000_000,
    }
}

// ============================================================================
// Test 1: Path probe parsers & mocked Provider probe (including PMTU search)
// ============================================================================

struct MockProbeProvider {
    max_pmtu_payload: Option<u16>,
}

impl Provider for MockProbeProvider {
    fn name(&self) -> &'static str {
        "mock-lightsail"
    }
    fn provision(&self, _t: &TopologySpec) -> Result<ProvisionedNodes, ProviderError> {
        Err(ProviderError::Unsupported {
            reason: "probe test only".to_owned(),
        })
    }
    fn fingerprint(&self, _n: &NodeHandle) -> Result<HostFingerprint, ProviderError> {
        Ok(intel_fp())
    }
    fn exec(&self, _node: &NodeHandle, cmd: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        match cmd.program.as_str() {
            "ping" => {
                // PMTU DF-bit probe: `ping -M do -c 1 -W 1 -s <payload> -n <ip>`
                if cmd.args.iter().any(|a| a == "do")
                    && let Some(pos) = cmd.args.iter().position(|a| a == "-s")
                    && let Some(sz) = cmd.args.get(pos + 1).and_then(|s| s.parse::<u16>().ok())
                {
                    let ok = self.max_pmtu_payload.is_some_and(|max| sz <= max);
                    return Ok(ExecOutput {
                        exit_code: if ok { 0 } else { 1 },
                        stdout: String::new(),
                        stderr: if ok {
                            String::new()
                        } else {
                            "Frag needed and DF set".to_owned()
                        },
                    });
                }
                Ok(ExecOutput {
                    exit_code: 0,
                    stdout: "\
PING 198.51.100.10 (198.51.100.10) 56(84) bytes of data.
64 bytes from 198.51.100.10: icmp_seq=1 ttl=52 time=67.8 ms
64 bytes from 198.51.100.10: icmp_seq=2 ttl=52 time=68.0 ms
64 bytes from 198.51.100.10: icmp_seq=3 ttl=52 time=68.4 ms
64 bytes from 198.51.100.10: icmp_seq=4 ttl=52 time=69.2 ms
--- 198.51.100.10 ping statistics ---
5 packets transmitted, 4 received, 20% packet loss, time 804ms
rtt min/avg/max/mdev = 67.800/68.350/69.200/0.540 ms
"
                    .to_owned(),
                    stderr: String::new(),
                })
            }
            "mtr" => Ok(ExecOutput {
                exit_code: 0,
                stdout: r#"{"report":{"hubs":[{"count":1},{"count":2},{"count":3},{"count":4}]}}"#
                    .to_owned(),
                stderr: String::new(),
            }),
            "iperf3" => {
                if cmd.args.iter().any(|a| a == "-u") {
                    Ok(ExecOutput {
                        exit_code: 0,
                        stdout: r#"{"end":{"sum":{"bits_per_second":610000000.0,"jitter_ms":0.85,"lost_percent":0.02}}}"#.to_owned(),
                        stderr: String::new(),
                    })
                } else {
                    Ok(ExecOutput {
                        exit_code: 0,
                        stdout: r#"{"end":{"sum_received":{"bits_per_second":650000000.0}}}"#
                            .to_owned(),
                        stderr: String::new(),
                    })
                }
            }
            "chronyc" => Ok(ExecOutput {
                exit_code: 0,
                stdout: "Reference ID    : A9FEA97B (169.254.169.123)\nSystem time     : 0.000420 seconds slow of NTP time\n".to_owned(),
                stderr: String::new(),
            }),
            other => Err(ProviderError::Unsupported {
                reason: format!("unexpected command `{other}`"),
            }),
        }
    }
    fn push(&self, _n: &NodeHandle, _f: &[FileTransfer]) -> Result<(), ProviderError> {
        Ok(())
    }
    fn teardown(&self, _r: &str) -> Result<(), ProviderError> {
        Ok(())
    }
    fn estimate_cost(
        &self,
        _t: &TopologySpec,
        _d: Duration,
    ) -> Result<CostEstimate, ProviderError> {
        Ok(CostEstimate::free("mock"))
    }
}

#[test]
fn path_probe_parsers_and_mocked_provider_probe() {
    let prov = MockProbeProvider {
        max_pmtu_payload: Some(1392), // 1392 + 28 = 1420 bytes PMTU
    };
    let client = NodeHandle {
        id: "tt-c1".to_owned(),
        role: NodeRole::Client,
        address: "198.51.100.20".to_owned(),
        namespace: None,
        interface: None,
        allowed_cpus: vec![0],
        metadata: BTreeMap::new(),
    };
    let opts = PathProbeOptions {
        topology: "use1-hub".to_owned(),
        from_region: "us-east-1".to_owned(),
        to_region: "eu-west-1".to_owned(),
        scenario: "cross_region_far".to_owned(),
        same_region: false,
        ..PathProbeOptions::default()
    };

    let snap = probe_real_path(&prov, &client, "198.51.100.10", &opts).unwrap();
    assert!((snap.rtt_p50_ms - 68.2).abs() < 0.05);
    assert!((snap.loss_pct - 20.0).abs() < 1e-6);
    assert!((snap.rtt_jitter_ms - 0.54).abs() < 1e-6);
    assert_eq!(snap.pmtu_bytes, Some(1420));
    assert_eq!(snap.hop_count, Some(4));
    assert_eq!(snap.tcp_throughput_mbps, Some(650.0));
    assert_eq!(snap.udp_throughput_mbps, Some(610.0));
    assert_eq!(snap.udp_jitter_ms, Some(0.85));
    assert_eq!(snap.udp_loss_pct, Some(0.02));
    assert!((snap.clock_offset_ms.unwrap() + 0.42).abs() < 1e-6);

    // When ordinary `ping` works but EVERY DF probe fails, `pmtu_bytes` MUST be `None`
    // (NOT fabricated 576!) and calibration MUST exclude it when sizing netem `limit`.
    let no_df_prov = MockProbeProvider {
        max_pmtu_payload: None,
    };
    let no_df_snap = probe_real_path(&no_df_prov, &client, "198.51.100.10", &opts).unwrap();
    assert_eq!(
        no_df_snap.pmtu_bytes, None,
        "all-failing DF probes must yield pmtu_bytes=None, not fabricated 576"
    );
    let harness = sample_harness();
    let cal_no_df =
        calibrate_scenarios_from_probes(&harness, std::slice::from_ref(&no_df_snap)).unwrap();
    let diff_no_df = cal_no_df
        .entries
        .iter()
        .find(|s| s.scenario == "cross_region_far")
        .unwrap();
    let mut unpinned = diff_no_df.after.clone();
    unpinned.limit = None;
    let expected_limit_1500 = unpinned.effective_limit(1500);
    let bogus_limit_576 = unpinned.effective_limit(576);
    assert_eq!(
        diff_no_df.after.limit,
        Some(expected_limit_1500),
        "calibration must exclude unavailable PMTU (use 1500 default, not 576)"
    );
    assert_ne!(
        expected_limit_1500, bogus_limit_576,
        "test must distinguish 1500-byte vs 576-byte queue sizing"
    );
    let cal_mixed = calibrate_scenarios_from_probes(&harness, &[no_df_snap, snap]).unwrap();
    let diff_mixed = cal_mixed
        .entries
        .iter()
        .find(|s| s.scenario == "cross_region_far")
        .unwrap();
    let mut unpinned_mixed = diff_mixed.after.clone();
    unpinned_mixed.limit = None;
    assert_eq!(
        diff_mixed.after.limit,
        Some(unpinned_mixed.effective_limit(1420))
    );

    // Summary-only ping fallback & error case:
    let sum_ping = parse_ping_output(
        "10 packets transmitted, 10 received, 0% packet loss\nrtt min/avg/max/mdev = 10.0/12.0/15.0/1.0 ms\n",
    )
    .unwrap();
    assert_eq!(sum_ping.rtt_p50_ms, 12.0);
    assert_eq!(sum_ping.loss_pct, 0.0);
    assert!(parse_ping_output("no ping data here").is_err());

    // Text mtr report + timedatectl offsets + invalid iperf3:
    assert_eq!(
        parse_mtr_hop_count("HOST: client\n  1.|-- 10.0.0.1\n  2.|-- 198.51.100.10\n"),
        Some(2)
    );
    assert_eq!(parse_clock_offset_ms("Offset: +1.5ms\n"), Some(1.5));
    assert_eq!(parse_clock_offset_ms("Offset: -500us\n"), Some(-0.5));
    assert_eq!(parse_clock_offset_ms("Offset: 0.002s\n"), Some(2.0));
    assert!(parse_iperf3_json("{}").is_err());
    assert!(probe_real_path(&prov, &client, " ", &opts).is_err());
}

// ============================================================================
// Test 2: Burst-credit drain, steal spike, RTT drift, & loss spike voiding
// ============================================================================

#[test]
fn burst_credit_drain_steal_and_rtt_loss_drift_void_and_requeue_interleaved_blocks() {
    let baseline_probe = probe_eu_west(); // 68ms RTT, 0.01% loss
    let thresholds = BlockGuardThresholds::default();

    // Verify `extract_burst_capacity_stats` parses GetInstanceMetricData datapoints:
    let (min_b, drop_b) = extract_burst_capacity_stats(&[
        MetricDatapoint {
            timestamp_unix_secs: 100,
            average: Some(98.0),
            minimum: Some(96.0),
            maximum: Some(100.0),
        },
        MetricDatapoint {
            timestamp_unix_secs: 160,
            average: Some(74.0),
            minimum: Some(72.0),
            maximum: Some(76.0),
        },
    ]);
    assert_eq!(min_b, Some(72.0));
    assert_eq!(drop_b, Some(28.0));

    let clean_ping = || PingStats {
        transmitted: 10,
        received: 10,
        loss_pct: 0.0,
        rtt_p50_ms: 68.5,
        rtt_p95_ms: 70.0,
        rtt_jitter_ms: 0.8,
        rtt_min_ms: 67.5,
        rtt_max_ms: 71.0,
    };

    let mut observed_orders = Vec::new();
    let outcome = execute_interleaved_ab_blocks(
        "rp-run-1",
        "use1-hub",
        "cand-001",
        &baseline_probe,
        3,
        &thresholds,
        |block_idx, attempt, order| {
            observed_orders.push((block_idx, attempt, order));
            let telemetry = match (block_idx, attempt) {
                // Block 0, attempt 0: Lightsail BurstCapacityPercentage drops to 72% on server -> VOID!
                (0, 0) => BlockTelemetry {
                    server_burst_capacity_min_pct: min_b,
                    server_burst_capacity_drop_pct: drop_b,
                    server_steal_pct: Some(0.2),
                    sidecar_ping_a: Some(clean_ping()),
                    sidecar_ping_b: Some(clean_ping()),
                    ..BlockTelemetry::default()
                },
                // Block 1, attempt 0: Sidecar ping median RTT shifts 68ms -> 95ms (+39.7%) -> VOID!
                (1, 0) => {
                    let mut shifted = clean_ping();
                    shifted.rtt_p50_ms = 95.0;
                    BlockTelemetry {
                        server_burst_capacity_min_pct: Some(99.0),
                        server_steal_pct: Some(0.2),
                        sidecar_ping_a: Some(clean_ping()),
                        sidecar_ping_b: Some(shifted),
                        ..BlockTelemetry::default()
                    }
                }
                // Block 2, attempt 0: `/proc/stat` CPU steal spike on server (4.5%) -> VOID!
                (2, 0) => BlockTelemetry {
                    server_burst_capacity_min_pct: Some(99.0),
                    server_steal_pct: Some(4.5),
                    sidecar_ping_a: Some(clean_ping()),
                    sidecar_ping_b: Some(clean_ping()),
                    ..BlockTelemetry::default()
                },
                // Block 2, attempt 1: Sidecar ping packet loss spike (1.2% vs 0.01%) -> VOID!
                (2, 1) => {
                    let mut lossy = clean_ping();
                    lossy.loss_pct = 1.2;
                    BlockTelemetry {
                        server_burst_capacity_min_pct: Some(99.0),
                        server_steal_pct: Some(0.1),
                        sidecar_ping_a: Some(lossy),
                        sidecar_ping_b: Some(clean_ping()),
                        ..BlockTelemetry::default()
                    }
                }
                // Block 2, attempt 2: Intra-block A vs B route shift (62ms vs 76ms -> +22.6%) -> VOID!
                (2, 2) => {
                    let mut p_a = clean_ping();
                    p_a.rtt_p50_ms = 62.0; // within 15% of 68ms
                    let mut p_b = clean_ping();
                    p_b.rtt_p50_ms = 76.0; // within 15% of 68ms, but >15% shift from A!
                    BlockTelemetry {
                        server_burst_capacity_min_pct: Some(99.0),
                        server_steal_pct: Some(0.1),
                        sidecar_ping_a: Some(p_a),
                        sidecar_ping_b: Some(p_b),
                        ..BlockTelemetry::default()
                    }
                }
                // All other attempts clean!
                _ => BlockTelemetry {
                    server_burst_capacity_min_pct: Some(99.0),
                    server_burst_capacity_drop_pct: Some(1.0),
                    client_burst_capacity_min_pct: Some(98.0),
                    client_burst_capacity_drop_pct: Some(1.0),
                    server_steal_pct: Some(0.1),
                    client_steal_pct: Some(0.1),
                    sidecar_ping_a: Some(clean_ping()),
                    sidecar_ping_b: Some(clean_ping()),
                },
            };
            Ok(BlockExecutionOutput {
                baseline_trials: Vec::new(),
                candidate_trials: Vec::new(),
                telemetry,
            })
        },
    )
    .unwrap();

    assert!(outcome.complete);
    assert_eq!(outcome.valid_blocks, 3);
    assert_eq!(outcome.voided_blocks, 5);
    assert_eq!(outcome.records.len(), 8);

    // Verify alternating AB/BA order across both block index and retry attempts:
    assert_eq!(observed_orders[0], (0, 0, BlockOrder::Ab));
    assert_eq!(observed_orders[1], (0, 1, BlockOrder::Ba));
    assert_eq!(observed_orders[2], (1, 0, BlockOrder::Ba));
    assert_eq!(observed_orders[3], (1, 1, BlockOrder::Ab));

    // Verify exact VoidReason variants & summary buckets:
    assert!(matches!(
        outcome.records[0].status,
        BlockStatus::Voided {
            reason: VoidReason::BurstCreditDrain { ref node, .. }
        } if node == "server"
    ));
    assert_eq!(
        match &outcome.records[0].status {
            BlockStatus::Voided { reason } => reason.summary_bucket(),
            BlockStatus::Valid => unreachable!(),
        },
        "burst-credit drain on server"
    );
    assert!(matches!(
        outcome.records[2].status,
        BlockStatus::Voided {
            reason: VoidReason::PathRttShift { .. }
        }
    ));
    assert!(matches!(
        outcome.records[4].status,
        BlockStatus::Voided {
            reason: VoidReason::HostStealSpike { .. }
        }
    ));
    assert!(matches!(
        outcome.records[5].status,
        BlockStatus::Voided {
            reason: VoidReason::PathLossSpike { .. }
        }
    ));
    assert!(matches!(
        outcome.records[6].status,
        BlockStatus::Voided {
            reason: VoidReason::PathRttShift { .. }
        }
    ));

    // Verify sub-ms same-region jitter (0.4ms -> 0.55ms) is NOT false-positively voided
    // thanks to `max_rtt_drift_abs_ms = 1.0`:
    let lan_probe = probe_same_region();
    let mut lan_ping = clean_ping();
    lan_ping.rtt_p50_ms = 0.55;
    let lan_tel = BlockTelemetry {
        sidecar_ping_a: Some(lan_ping.clone()),
        sidecar_ping_b: Some(lan_ping),
        ..BlockTelemetry::default()
    };
    assert!(evaluate_block_guards("us-east-1", &lan_probe, &lan_tel, &thresholds).is_none());
}

// ============================================================================
// Test 3: Real-path veto rule, [[meta.validated_on]], Kendall τ, & summary
// ============================================================================

#[test]
fn realpath_veto_downgrades_free_tier_winner_populates_validated_on_kendall_tau_and_summary() {
    let dir = temp_dir("veto-e2e");
    let harness = sample_harness();

    let plan_opts = PlanOptions {
        mode: PipelineMode::Tune,
        run_id: "run-rp-veto".to_owned(),
        service: Some("api-server".to_owned()),
        shards: 1,
        confirm_shards: Some(1),
        points: Some(3),
        runners: vec!["ubuntu-24.04".to_owned()],
        min_shards_per_class: 1,
        top_k: 3,
        ..PlanOptions::default()
    };
    let plan = build_plan(&harness, &plan_opts).unwrap();
    let cands = &plan.explore_shards[0].candidates;
    assert_eq!(cands.len(), 3);
    let c0 = &cands[0];
    let c1 = &cands[1];
    let c2 = &cands[2];

    // Step 1: Explore trials where c0 wins free tier (fastest), c1 is 2nd, c2 is 3rd.
    let mut explore_recs = Vec::new();
    for scen in ["lan", "cross_region_far"] {
        let base_peak = if scen == "lan" {
            10_000_000
        } else {
            120_000_000
        };
        let base_idle = if scen == "lan" { 1_000_000 } else { 80_000_000 };
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            let (b_p50, b_p99, rps, cpu) = match regime {
                Regime::Idle => (base_idle, base_idle + 200_000, 100.0, 0.10),
                Regime::Moderate => (base_idle + 300_000, base_idle + 600_000, 1000.0, 0.50),
                Regime::Peak => (base_peak / 2, base_peak, 2000.0, 1.0),
                Regime::Overload => (base_peak, base_peak + 10_000_000, 2200.0, 1.1),
                Regime::Knee => unreachable!(),
            };
            explore_recs.push(make_trial(
                &plan.run_id,
                "shard-0-X64",
                "baseline",
                true,
                scen,
                regime,
                None,
                b_p50,
                b_p99,
                rps,
                cpu,
                BTreeMap::new(),
            ));
            for (cand, peak_mult) in [(c0, 0.65), (c1, 0.72), (c2, 0.85)] {
                let (c_p50, c_p99) = match regime {
                    Regime::Peak => (
                        ((b_p50 as f64) * peak_mult) as u64,
                        ((b_p99 as f64) * peak_mult) as u64,
                    ),
                    _ => (b_p50, b_p99),
                };
                explore_recs.push(make_trial(
                    &plan.run_id,
                    "shard-0-X64",
                    &cand.candidate_id,
                    false,
                    scen,
                    regime,
                    None,
                    c_p50,
                    c_p99,
                    rps,
                    cpu,
                    cand.knobs.clone(),
                ));
            }
        }
    }
    let explore_path = dir.join("trials-0-X64.jsonl");
    write_trials_jsonl(&explore_path, &explore_recs).unwrap();

    let fit_opts = FitOptions {
        trials_files: vec![explore_path],
        ..FitOptions::default()
    };
    let fit = run_fit(&harness, &plan, &fit_opts).unwrap();
    let fit_path = dir.join("fit.json");
    fit.write_to_file(&fit_path).unwrap();

    // Step 2: Free-tier confirm shards (4 pairs) where c0 is #1, c1 is #2, c2 is #3.
    let mut confirm_recs = Vec::new();
    for pair in 0..4usize {
        let jitter = (pair as u64) * 10_000;
        for scen in ["lan", "cross_region_far"] {
            let base_peak = if scen == "lan" {
                10_000_000
            } else {
                120_000_000
            };
            let base_idle = if scen == "lan" { 1_000_000 } else { 80_000_000 };
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                let (b_p50, b_p99) = match regime {
                    Regime::Idle => (base_idle + jitter, base_idle + 200_000 + jitter),
                    Regime::Moderate => {
                        (base_idle + 300_000 + jitter, base_idle + 800_000 + jitter)
                    }
                    Regime::Peak => (base_peak / 2 + jitter, base_peak + jitter),
                    Regime::Overload => (base_peak + jitter, base_peak + 10_000_000 + jitter),
                    Regime::Knee => unreachable!(),
                };
                confirm_recs.push(make_trial(
                    &plan.run_id,
                    "shard-0-X64",
                    "baseline",
                    true,
                    scen,
                    regime,
                    Some(pair),
                    b_p50,
                    b_p99,
                    1000.0,
                    0.10,
                    BTreeMap::new(),
                ));
                for (cand, mult) in [(c0, 0.65), (c1, 0.72), (c2, 0.85)] {
                    let (c_p50, c_p99) = match regime {
                        Regime::Peak => (
                            ((b_p50 as f64) * mult) as u64,
                            ((b_p99 as f64) * mult) as u64,
                        ),
                        _ => (b_p50, b_p99),
                    };
                    confirm_recs.push(make_trial(
                        &plan.run_id,
                        "shard-0-X64",
                        &cand.candidate_id,
                        false,
                        scen,
                        regime,
                        Some(pair),
                        c_p50,
                        c_p99,
                        1000.0,
                        0.10,
                        cand.knobs.clone(),
                    ));
                }
            }
        }
    }
    let confirm_path = dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(&confirm_path, &confirm_recs).unwrap();

    // Step 3: Real-path artifact (`use1-hub`: us-east-1 same-region + eu-west-1 cross-region):
    //   - c0 (free-tier #1!) REGRESSES on `eu-west-1` (Peak p99 121ms -> 155ms, +28%) -> VETOED!
    //   - c1 (free-tier #2) IMPROVES cleanly on BOTH paths (eu-west-1 121ms -> 84ms, -31%; us-east-1 3.1ms -> 2.7ms)!
    //   - c2 (free-tier #3) improves slightly (121ms -> 108ms, -11%)!
    //   - Plus 2 voided blocks (1 burst-credit drain on server, 1 RTT shift on eu-west-1)!
    let mut blocks = Vec::new();
    let make_rp_blocks =
        |cand_id: &str, lan_mult: f64, eu_mult: f64, out: &mut Vec<RealpathBlockRecord>| {
            for (probe, mult, base_peak, base_idle) in [
                (probe_same_region(), lan_mult, 3_100_000u64, 500_000u64),
                (probe_eu_west(), eu_mult, 121_000_000u64, 68_000_000u64),
            ] {
                for blk in 0..4usize {
                    let jit = (blk as u64) * 5_000;
                    let base_idle_t = make_trial(
                        &plan.run_id,
                        "ls-0",
                        "baseline",
                        true,
                        &probe.scenario,
                        Regime::Idle,
                        Some(blk),
                        base_idle + jit,
                        base_idle + 100_000 + jit,
                        100.0,
                        0.10,
                        BTreeMap::new(),
                    );
                    let cand_idle_t = make_trial(
                        &plan.run_id,
                        "ls-0",
                        cand_id,
                        false,
                        &probe.scenario,
                        Regime::Idle,
                        Some(blk),
                        base_idle + jit,
                        base_idle + 100_000 + jit,
                        100.0,
                        0.10,
                        BTreeMap::new(),
                    );
                    let base_peak_t = make_trial(
                        &plan.run_id,
                        "ls-0",
                        "baseline",
                        true,
                        &probe.scenario,
                        Regime::Peak,
                        Some(blk),
                        base_peak / 2 + jit,
                        base_peak + jit,
                        2000.0,
                        1.0,
                        BTreeMap::new(),
                    );
                    let cand_peak_t = make_trial(
                        &plan.run_id,
                        "ls-0",
                        cand_id,
                        false,
                        &probe.scenario,
                        Regime::Peak,
                        Some(blk),
                        ((base_peak as f64 * mult) / 2.0) as u64 + jit,
                        (base_peak as f64 * mult) as u64 + jit,
                        2000.0,
                        1.0,
                        BTreeMap::new(),
                    );
                    out.push(RealpathBlockRecord {
                        run_id: plan.run_id.clone(),
                        topology: "use1-hub".to_owned(),
                        candidate_id: cand_id.to_owned(),
                        path_to: probe.to_region.clone(),
                        scenario: probe.scenario.clone(),
                        same_region: probe.same_region,
                        block_index: blk,
                        attempt: 0,
                        order: if blk % 2 == 0 {
                            BlockOrder::Ab
                        } else {
                            BlockOrder::Ba
                        },
                        baseline_trials: vec![base_idle_t, base_peak_t],
                        candidate_trials: vec![cand_idle_t, cand_peak_t],
                        telemetry: BlockTelemetry::default(),
                        status: BlockStatus::Valid,
                    });
                }
            }
        };

    make_rp_blocks(&c0.candidate_id, 0.90, 1.28, &mut blocks); // REGRESSES on eu-west-1!
    make_rp_blocks(&c1.candidate_id, 0.87, 0.69, &mut blocks); // WINS cleanly on both paths!
    make_rp_blocks(&c2.candidate_id, 0.95, 0.89, &mut blocks); // Improves modestly.

    // Add 2 voided blocks for summary reporting:
    blocks.push(RealpathBlockRecord {
        run_id: plan.run_id.clone(),
        topology: "use1-hub".to_owned(),
        candidate_id: c1.candidate_id.clone(),
        path_to: "eu-west-1".to_owned(),
        scenario: "cross_region_far".to_owned(),
        same_region: false,
        block_index: 0,
        attempt: 0,
        order: BlockOrder::Ab,
        baseline_trials: Vec::new(),
        candidate_trials: Vec::new(),
        telemetry: BlockTelemetry::default(),
        status: BlockStatus::Voided {
            reason: VoidReason::BurstCreditDrain {
                node: "server".to_owned(),
                observed_min_pct: 70.0,
                threshold_pct: 80.0,
                drop_pct: Some(25.0),
            },
        },
    });
    blocks.push(RealpathBlockRecord {
        run_id: plan.run_id.clone(),
        topology: "use1-hub".to_owned(),
        candidate_id: c1.candidate_id.clone(),
        path_to: "eu-west-1".to_owned(),
        scenario: "cross_region_far".to_owned(),
        same_region: false,
        block_index: 1,
        attempt: 0,
        order: BlockOrder::Ba,
        baseline_trials: Vec::new(),
        candidate_trials: Vec::new(),
        telemetry: BlockTelemetry::default(),
        status: BlockStatus::Voided {
            reason: VoidReason::PathRttShift {
                path: "eu-west-1".to_owned(),
                reference_rtt_ms: 68.0,
                observed_rtt_ms: 92.0,
                rel_shift: 0.35,
            },
        },
    });

    let rp_art = RealpathRunArtifact {
        schema_version: REALPATH_SCHEMA_VERSION,
        run_id: plan.run_id.clone(),
        provider: "lightsail".to_owned(),
        topology: "use1-hub".to_owned(),
        server_region: "us-east-1".to_owned(),
        cost_usd: Some(6.40),
        probes: vec![probe_same_region(), probe_eu_west()],
        blocks,
    };
    let rp_path = dir.join("realpath-use1-hub.json");
    rp_art.write_to_file(&rp_path).unwrap();

    // Step 4: Run `emit` with real-path artifact!
    let out_dir = dir.join("tuning/api-server");
    let mut emit_opts = EmitOptions::new(PipelineMode::Tune, "api-server");
    emit_opts.confirm_files = vec![confirm_path.clone()];
    emit_opts.fit_path = Some(fit_path.clone());
    emit_opts.out_dir = Some(out_dir.clone());
    emit_opts.realpath_files = vec![rp_path.clone()];

    let outcome = run_emit(&harness, &plan, &emit_opts).unwrap();
    let cls = outcome.report.per_class.values().next().unwrap();

    // Free-tier winner `c0` MUST be vetoed & downgraded to safe runner-up `c1`!
    assert_eq!(cls.verdict, ClassVerdict::Adopt);
    assert_eq!(
        cls.selected_candidate_id, c1.candidate_id,
        "free-tier #1 `{}` regressed on eu-west-1 and must be downgraded to `{}`",
        c0.candidate_id, c1.candidate_id
    );
    let rp_summary = outcome
        .report
        .realpath_validation
        .as_ref()
        .expect("realpath_validation must be populated");
    assert_eq!(rp_summary.vetoed_candidates.len(), 1);
    assert_eq!(
        rp_summary.vetoed_candidates[0].candidate_id,
        c0.candidate_id
    );
    assert!(
        rp_summary.vetoed_candidates[0]
            .resolution
            .contains(&c1.candidate_id)
    );
    assert_eq!(rp_summary.voided_blocks, 2);
    assert_eq!(rp_summary.total_blocks, 26);

    // Kendall's τ-b across the 3 candidates (free: c0 < c1 < c2; real: c1 < c2 < c0 -> 1 concordant, 2 discordant -> τ = -1/3):
    let kt = rp_summary
        .kendall_tau
        .as_ref()
        .expect("Kendall tau must be computed across 3 candidates");
    assert_eq!(kt.common_candidates, 3);
    assert!((kt.tau - (-1.0 / 3.0)).abs() < 1e-6);
    assert!(
        kt.low_agreement,
        "negative Kendall tau must flag low agreement"
    );

    // Verify `[[meta.validated_on]]` stamped on emitted `profile.toml` & round-trips cleanly:
    let emitted_profile = Profile::from_file(out_dir.join("profile.toml")).unwrap();
    let meta = emitted_profile.meta.as_ref().expect("meta must be present");
    assert_eq!(meta.validated_on.len(), 1);
    let vo = &meta.validated_on[0];
    assert_eq!(vo.provider, "lightsail");
    assert_eq!(vo.topology, "use1-hub");
    assert_eq!(vo.cost_usd, Some(6.40));
    assert_eq!(vo.paths.len(), 2);
    assert!(
        vo.paths
            .iter()
            .all(|p| p.verdict == "adopt" && p.pmtu == Some(1500))
    );

    // Verify calibrated scenario proposal written into same output bundle (§10.7):
    assert!(out_dir.join("calibrated-tokio-tune.toml").exists());
    assert!(out_dir.join("calibration.diff").exists());
    let cal_harness =
        HarnessConfig::from_file(&out_dir.join("calibrated-tokio-tune.toml")).unwrap();
    let cal_far = cal_harness
        .scenarios
        .iter()
        .find(|s| s.name == "cross_region_far")
        .unwrap();
    // Measured RTT = 68ms -> one-way delay = 34ms (was 40ms)!
    assert_eq!(cal_far.netem.nominal_rtt(), Duration::from_millis(68));

    // Verify §10.8 Markdown summary section rendered cleanly:
    let md = render_report_summary_md(
        &outcome.report,
        &ReportSummaryOptions {
            fit: Some(&fit),
            pr_ref: Some("42"),
            artifacts: &[],
        },
    );
    assert!(md.contains("### 🌍 Real-path validation (Lightsail · use1-hub · $6.40)"));
    assert!(md.contains("us-east-1 (same region)"));
    assert!(md.contains("→ eu-west-1"));
    assert!(md.contains("**Sim-to-real agreement:** Kendall τ = -0.33 across top-3 candidates"));
    assert!(md.contains("low agreement"));
    assert!(md.contains("**Netem calibration drift:** cross_region_far emulated 80 ms / 0.05% vs measured 68 ms / 0.01%"));
    assert!(md.contains("**Voided blocks:** 2 / 26"));
    assert!(md.contains("burst-credit drain on server"));
    assert!(md.contains("RTT shift on eu-west-1"));
    assert!(md.contains("**Real-path vetoes (downgraded):**"));

    // Step 5: Verify case where ALL free-tier winners regress on real path -> KeepDefaults!
    let mut all_regress_art = rp_art.clone();
    all_regress_art.blocks.clear();
    make_rp_blocks(&c0.candidate_id, 1.0, 1.30, &mut all_regress_art.blocks);
    make_rp_blocks(&c1.candidate_id, 1.0, 1.25, &mut all_regress_art.blocks);
    make_rp_blocks(&c2.candidate_id, 1.0, 1.22, &mut all_regress_art.blocks);
    let rp_all_bad = dir.join("realpath-all-bad.json");
    all_regress_art.write_to_file(&rp_all_bad).unwrap();

    let mut emit_all_bad = emit_opts.clone();
    emit_all_bad.out_dir = None;
    emit_all_bad.realpath_files = vec![rp_all_bad];
    let bad_out = run_emit(&harness, &plan, &emit_all_bad).unwrap();
    let bad_cls = bad_out.report.per_class.values().next().unwrap();
    assert_eq!(bad_cls.verdict, ClassVerdict::KeepDefaults);
    assert_eq!(bad_cls.selected_candidate_id, "baseline");
    assert_eq!(
        bad_out
            .report
            .realpath_validation
            .as_ref()
            .unwrap()
            .vetoed_candidates
            .len(),
        3
    );

    // Step 6: Verify `PipelineMode::Verify` fails gate if committed profile regresses on real path!
    let ver_plan_opts = PlanOptions {
        mode: PipelineMode::Verify,
        run_id: "run-rp-verify".to_owned(),
        service: Some("api-server".to_owned()),
        shards: 1,
        runners: vec!["ubuntu-24.04".to_owned()],
        min_shards_per_class: 1,
        profile_path: Some(out_dir.join("profile.toml")),
        ..PlanOptions::default()
    };
    let ver_plan = build_plan(&harness, &ver_plan_opts).unwrap();

    let mut ver_confirm = Vec::new();
    for pair in 0..4usize {
        let jit = (pair as u64) * 5_000;
        for scen in ["lan", "cross_region_far"] {
            let base_peak = if scen == "lan" {
                10_000_000
            } else {
                120_000_000
            };
            let base_idle = if scen == "lan" { 1_000_000 } else { 80_000_000 };
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                let (p50, p99) = match regime {
                    Regime::Idle => (base_idle + jit, base_idle + 100_000 + jit),
                    Regime::Moderate => (base_idle + 200_000 + jit, base_idle + 400_000 + jit),
                    Regime::Peak => (base_peak / 2 + jit, base_peak + jit),
                    Regime::Overload => (base_peak + jit, base_peak + 10_000_000 + jit),
                    Regime::Knee => unreachable!(),
                };
                ver_confirm.push(make_trial(
                    &ver_plan.run_id,
                    "shard-0-X64",
                    "baseline",
                    true,
                    scen,
                    regime,
                    Some(pair),
                    p50,
                    p99,
                    1000.0,
                    0.10,
                    BTreeMap::new(),
                ));
                ver_confirm.push(make_trial(
                    &ver_plan.run_id,
                    "shard-0-X64",
                    COMMITTED_CANDIDATE_ID,
                    false,
                    scen,
                    regime,
                    Some(pair),
                    p50,
                    p99,
                    1000.0,
                    0.10,
                    BTreeMap::new(),
                ));
            }
        }
    }
    let ver_dir = dir.join("verify");
    fs::create_dir_all(&ver_dir).unwrap();
    let ver_confirm_path = ver_dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(&ver_confirm_path, &ver_confirm).unwrap();

    let mut ver_rp_blocks = Vec::new();
    // Committed profile passes free tier cleanly, but regresses on real eu-west-1 path!
    make_rp_blocks(COMMITTED_CANDIDATE_ID, 0.98, 1.30, &mut ver_rp_blocks);
    for b in &mut ver_rp_blocks {
        b.run_id = ver_plan.run_id.clone();
    }
    let ver_rp_art = RealpathRunArtifact {
        schema_version: REALPATH_SCHEMA_VERSION,
        run_id: ver_plan.run_id.clone(),
        provider: "lightsail".to_owned(),
        topology: "use1-hub".to_owned(),
        server_region: "us-east-1".to_owned(),
        cost_usd: Some(4.20),
        probes: vec![probe_same_region(), probe_eu_west()],
        blocks: ver_rp_blocks,
    };
    let ver_rp_path = dir.join("realpath-verify.json");
    ver_rp_art.write_to_file(&ver_rp_path).unwrap();

    let mut ver_emit_opts = EmitOptions::new(PipelineMode::Verify, "api-server");
    ver_emit_opts.confirm_files = vec![ver_confirm_path];
    ver_emit_opts.profile_path = Some(out_dir.join("profile.toml"));
    ver_emit_opts.realpath_files = vec![ver_rp_path];
    let ver_out = run_emit(&harness, &ver_plan, &ver_emit_opts).unwrap();
    assert!(!ver_out.report.overall_passed);
    let ver_cls = ver_out.report.per_class.values().next().unwrap();
    assert_eq!(ver_cls.verdict, ClassVerdict::Regressed);

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Test 4: Exact Kendall's τ-b rank correlation (concordant, inverted, ties)
// ============================================================================

#[test]
fn kendall_tau_computation_exact_ties_inversion_and_low_agreement_flag() {
    // Perfect concordance: τ = +1.0
    let free = BTreeMap::from([
        ("a".to_owned(), 0.70),
        ("b".to_owned(), 0.80),
        ("c".to_owned(), 0.90),
        ("d".to_owned(), 1.00),
    ]);
    let real_same = BTreeMap::from([
        ("a".to_owned(), 0.65),
        ("b".to_owned(), 0.75),
        ("c".to_owned(), 0.85),
        ("d".to_owned(), 0.95),
    ]);
    let kt_pos = compute_kendall_tau(&free, &real_same).unwrap();
    assert!((kt_pos.tau - 1.0).abs() < 1e-12);
    assert_eq!(kt_pos.concordant_pairs, 6);
    assert_eq!(kt_pos.discordant_pairs, 0);
    assert!(!kt_pos.low_agreement);

    // Perfect inversion: τ = -1.0 (low_agreement = true)
    let real_inv = BTreeMap::from([
        ("a".to_owned(), 1.00),
        ("b".to_owned(), 0.90),
        ("c".to_owned(), 0.80),
        ("d".to_owned(), 0.70),
    ]);
    let kt_neg = compute_kendall_tau(&free, &real_inv).unwrap();
    assert!((kt_neg.tau + 1.0).abs() < 1e-12);
    assert!(kt_neg.low_agreement);

    // Partial agreement with a tie in real_path:
    // Pairs among (a,b,c,d): 6 total.
    // Free: a < b < c < d. Real: a(0.7) < b(0.8) == c(0.8) < d(0.9).
    // Concordant = 5, Discordant = 0, ties_x = 0, ties_y = 1 -> τ_b = 5 / sqrt(6 * 5) = sqrt(5/6)
    let real_tied = BTreeMap::from([
        ("a".to_owned(), 0.70),
        ("b".to_owned(), 0.80),
        ("c".to_owned(), 0.80),
        ("d".to_owned(), 0.90),
    ]);
    let kt_tie = compute_kendall_tau(&free, &real_tied).unwrap();
    let expected_tie = 5.0 / (6.0_f64 * 5.0_f64).sqrt();
    assert!((kt_tie.tau - expected_tie).abs() < 1e-12);

    // Fewer than 2 common candidates -> None:
    let one = BTreeMap::from([("a".to_owned(), 0.7)]);
    assert!(compute_kendall_tau(&free, &one).is_none());

    // All tied in one vector -> denominator 0 -> None:
    let all_tied = BTreeMap::from([
        ("a".to_owned(), 0.8),
        ("b".to_owned(), 0.8),
        ("c".to_owned(), 0.8),
    ]);
    assert!(compute_kendall_tau(&free, &all_tied).is_none());
}

// ============================================================================
// Test 5: Netem calibration diffs & `cargo tokio-tune calibrate` CLI
// ============================================================================

#[test]
fn netem_calibration_diffs_and_cli_subcommand() {
    let dir = temp_dir("calibrate-cli");
    let harness = sample_harness();

    // `cross_region_far` emulated: delay=40ms (RTT 80ms), jitter=2ms (RT 4ms),
    // loss=0.025% one-way (RT ≈ 0.05%), rate=1Gbit.
    // Measured: RTT 68ms, jitter 1.2ms, loss 0.01% RT, TCP 650 Mbps, PMTU 1500.
    let report =
        calibrate_scenarios_from_probes(&harness, &[probe_same_region(), probe_eu_west()]).unwrap();
    assert!(report.any_drift);
    assert_eq!(report.entries.len(), 2);

    let lan_entry = report.entries.iter().find(|e| e.scenario == "lan").unwrap();
    assert!(!lan_entry.drifted, "LAN 0.4ms/0% should not drift");

    let far_entry = report
        .entries
        .iter()
        .find(|e| e.scenario == "cross_region_far")
        .unwrap();
    assert!(far_entry.drifted);
    assert!((far_entry.emulated_rtt_ms - 80.0).abs() < 1e-6);
    assert!((far_entry.measured_rtt_ms - 68.0).abs() < 1e-6);
    assert_eq!(
        far_entry.after.delay.unwrap().as_duration(),
        Duration::from_millis(34)
    );
    // Symmetric one-way loss = 1 - sqrt(1 - 0.0001) ≈ 0.005%:
    assert!((far_entry.after.loss.unwrap().as_f64() - 0.005).abs() < 0.0005);
    assert_eq!(far_entry.after.rate.unwrap().bits_per_sec(), 650_000_000);
    assert!(far_entry.after.limit.unwrap() >= 1000);
    assert!(far_entry.summary_line().contains(
        "cross_region_far emulated 80 ms / 0.05% vs measured 68 ms / 0.01% → PR updates scenario"
    ));
    assert!(report.unified_diff.contains("--- a/tokio-tune.toml"));
    assert!(report.unified_diff.contains("+++ b/tokio-tune.toml"));

    // Verify `apply_calibration_to_harness` produces a valid updated config:
    let updated = apply_calibration_to_harness(&harness, &report);
    updated.validate().unwrap();
    let upd_far = updated
        .scenarios
        .iter()
        .find(|s| s.name == "cross_region_far")
        .unwrap();
    assert_eq!(upd_far.netem.nominal_rtt(), Duration::from_millis(68));

    // Verify `cargo tokio-tune calibrate` CLI end-to-end (with `--realpath-dir`, `--out`, `--write-config`, `--diff-out`):
    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, toml::to_string_pretty(&harness).unwrap()).unwrap();
    let rp_dir = dir.join("realpath-artifacts/use1-hub");
    fs::create_dir_all(&rp_dir).unwrap();
    let rp_art = RealpathRunArtifact {
        schema_version: REALPATH_SCHEMA_VERSION,
        run_id: "cal-cli-1".to_owned(),
        provider: "lightsail".to_owned(),
        topology: "use1-hub".to_owned(),
        server_region: "us-east-1".to_owned(),
        cost_usd: Some(5.0),
        probes: vec![probe_same_region(), probe_eu_west()],
        blocks: Vec::new(),
    };
    rp_art
        .write_to_file(&rp_dir.join("realpath-use1-hub.json"))
        .unwrap();

    let cal_out = dir.join("calibration.json");
    let new_cfg_out = dir.join("updated-tokio-tune.toml");
    let diff_out = dir.join("scenario.diff");
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "calibrate",
            "--config",
            cfg_path.to_str().unwrap(),
            "--realpath-dir",
            dir.join("realpath-artifacts").to_str().unwrap(),
            "--out",
            cal_out.to_str().unwrap(),
            "--write-config",
            new_cfg_out.to_str().unwrap(),
            "--diff-out",
            diff_out.to_str().unwrap(),
        ],
        &mut out_buf,
        &mut err_buf,
    )
    .unwrap();
    let stdout_str = String::from_utf8(out_buf).unwrap();
    assert!(stdout_str.contains("cross_region_far"));
    assert!(Path::new(&cal_out).exists());
    assert!(Path::new(&new_cfg_out).exists());
    assert!(Path::new(&diff_out).exists());

    let loaded_cal = CalibrationReport::from_file(&cal_out).unwrap();
    assert!(loaded_cal.any_drift);
    let loaded_cfg = HarnessConfig::from_file(&new_cfg_out).unwrap();
    assert_eq!(
        loaded_cfg
            .scenarios
            .iter()
            .find(|s| s.name == "cross_region_far")
            .unwrap()
            .netem
            .nominal_rtt(),
        Duration::from_millis(68)
    );

    // Re-running calibrate against the ALREADY-updated config reports zero drift!
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "calibrate",
            "--config",
            new_cfg_out.to_str().unwrap(),
            "--realpath",
            rp_dir.join("realpath-use1-hub.json").to_str().unwrap(),
            "--out",
            cal_out.to_str().unwrap(),
        ],
        &mut out2,
        &mut err2,
    )
    .unwrap();
    assert!(
        String::from_utf8(out2)
            .unwrap()
            .contains("within calibration tolerance")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn validated_on_preserves_missing_pmtu_while_calibration_keeps_local_fallback() {
    use cargo_tokio_tune::realpath::{
        RealpathPathSummary, RealpathTopologySummary, RealpathValidationSummary, RealpathVerdict,
        build_validated_on_entries,
    };

    let summary = RealpathValidationSummary {
        evaluated_candidate_id: "cand-001".to_owned(),
        topologies: vec![RealpathTopologySummary {
            provider: "lightsail".to_owned(),
            topology: "use1-hub".to_owned(),
            server_region: "us-east-1".to_owned(),
            cost_usd: Some(2.50),
            paths: vec![
                RealpathPathSummary {
                    topology: "use1-hub".to_owned(),
                    provider: "lightsail".to_owned(),
                    from_region: "us-east-1".to_owned(),
                    to_region: "eu-west-1".to_owned(),
                    scenario: "cross_region_far".to_owned(),
                    same_region: false,
                    rtt_p50_ms: 68.0,
                    loss_pct: 0.01,
                    pmtu_bytes: None,
                    valid_blocks: 4,
                    baseline_peak_p99_ns: Some(80_000_000.0),
                    candidate_peak_p99_ns: Some(72_000_000.0),
                    peak_p99_rel_change: Some(-0.10),
                    low_load_equivalent: true,
                    idle_cpu_guard_passed: true,
                    network_health_passed: true,
                    regressed: false,
                    verdict: RealpathVerdict::Adopt,
                    reasons: Vec::new(),
                },
                RealpathPathSummary {
                    topology: "use1-hub".to_owned(),
                    provider: "lightsail".to_owned(),
                    from_region: "us-east-1".to_owned(),
                    to_region: "ap-northeast-1".to_owned(),
                    scenario: "cross_region_far".to_owned(),
                    same_region: false,
                    rtt_p50_ms: 147.0,
                    loss_pct: 0.03,
                    pmtu_bytes: Some(1500),
                    valid_blocks: 4,
                    baseline_peak_p99_ns: Some(160_000_000.0),
                    candidate_peak_p99_ns: Some(145_000_000.0),
                    peak_p99_rel_change: Some(-0.09375),
                    low_load_equivalent: true,
                    idle_cpu_guard_passed: true,
                    network_health_passed: true,
                    regressed: false,
                    verdict: RealpathVerdict::Adopt,
                    reasons: Vec::new(),
                },
            ],
        }],
        kendall_tau: None,
        vetoed_candidates: Vec::new(),
        calibration_lines: Vec::new(),
        total_blocks: 8,
        voided_blocks: 0,
        voided_breakdown: BTreeMap::new(),
    };

    let entries = build_validated_on_entries(&summary);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].paths.len(), 2);
    // Missing DF probe MUST stay `None` (never fabricated as 1500).
    assert_eq!(entries[0].paths[0].pmtu, None);
    // Measured 1500-byte path keeps `Some(1500)`.
    assert_eq!(entries[0].paths[1].pmtu, Some(1500));

    // Emitting into a Schema v2 profile preserves missing vs measured distinction on round-trip.
    let mut profile = Profile::from_toml_str("schema_version = 2\n[meta]\n").unwrap();
    profile.meta.as_mut().unwrap().validated_on = entries;
    let rendered = toml::to_string_pretty(&profile).unwrap();
    let reparsed = Profile::from_toml_str(&rendered).unwrap();
    let re_paths = &reparsed.meta.as_ref().unwrap().validated_on[0].paths;
    assert_eq!(re_paths[0].pmtu, None);
    assert_eq!(re_paths[1].pmtu, Some(1500));
    assert_eq!(rendered.matches("pmtu").count(), 1);

    // Meanwhile, calibration queue sizing still uses the local 1500-byte fallback when all probes lack PMTU.
    let harness = HarnessConfig::from_toml_str(
        r#"
[target]
run = "./bin/ref-server"
ready = { http = "http://10.200.2.2:8080/healthz" }
[[workload]]
name = "http"
driver = "http1"
target = "10.200.2.2:8080"
path = "/echo"
weight = 1.0
[[scenario]]
name = "cross_region_far"
netem = { delay = "40ms", jitter = "2ms", loss = "0.05%", rate = "100Mbit" }
[slo]
p99 = "200ms"
"#,
    )
    .unwrap();
    let no_pmtu_probe = PathProbeSnapshot {
        topology: "use1-hub".to_owned(),
        from_region: "us-east-1".to_owned(),
        to_region: "eu-west-1".to_owned(),
        scenario: "cross_region_far".to_owned(),
        target_ip: "198.51.100.10".to_owned(),
        same_region: false,
        rtt_p50_ms: 68.0,
        rtt_p95_ms: 72.0,
        rtt_jitter_ms: 2.0,
        loss_pct: 0.01,
        hop_count: Some(12),
        tcp_throughput_mbps: Some(200.0),
        udp_throughput_mbps: None,
        udp_loss_pct: Some(0.0),
        udp_jitter_ms: None,
        pmtu_bytes: None,
        clock_offset_ms: Some(0.2),
        probed_at_unix_secs: 1_800_000_000,
    };
    let mut with_1500_probe = no_pmtu_probe.clone();
    with_1500_probe.pmtu_bytes = Some(1500);

    let cal_none = calibrate_scenarios_from_probes(&harness, &[no_pmtu_probe]).unwrap();
    let cal_1500 = calibrate_scenarios_from_probes(&harness, &[with_1500_probe]).unwrap();
    assert_eq!(
        cal_none.entries[0].after.limit, cal_1500.entries[0].after.limit,
        "calibration queue sizing must keep the local 1500-byte fallback when PMTU is None"
    );
}
