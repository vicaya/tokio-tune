//! Comprehensive unit and offline end-to-end simulation tests for the P3.1
//! GitHub Actions fan-out pipeline (`plan`, `explore`, `fit`, `confirm`, `emit`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use semver::Version;
use tokio_tune::{
    ByteSize, CongestionControl, HostFingerprint, Profile, ProfileSource, RuntimeFlavor,
};
use tokio_tune_probe::TransportCountersDelta;

use cargo_tokio_tune::cli::{CliError, run_with_args};
use cargo_tokio_tune::harness_config::{HarnessConfig, KnobDomain, KnobValue, RangeDomain};
use cargo_tokio_tune::netns_runner::LocalNetnsConfig;
use cargo_tokio_tune::pipeline::{
    BASELINE_CANDIDATE_ID, COMMITTED_CANDIDATE_ID, ClassVerdict, ConfirmOptions,
    DEFAULT_CONFIRM_REPLICATES, EmitOptions, EmitReport, ExploreOptions, FitOptions, FitResult,
    GhaRunner, GhaRunnerMetadata, PipelineError, PipelineMode, PlanManifest, PlanOptions,
    SearchDimension, SobolGenerator, TrialExecutor, TrialRequest, apply_knobs_to_profile,
    baseline_defaults_profile, baseline_defaults_profile_for_host, build_plan,
    derive_trial_sysctls_for_profile, extract_profile_knobs_for_host, flatten_search_space,
    infer_runner_arch, map_unit_to_knob, normalize_runner_arch, run_confirm, run_emit, run_explore,
    run_fit, sample_sobol_design, sha256_hex, synthesize_emitted_profile, validate_safe_identifier,
};
use cargo_tokio_tune::provider::{
    CommandRunner, ExecOutput, ExecRequest, FileTransfer, NodeHandle, NodeRole, Provider,
    ProviderError, TopologySpec,
};
use cargo_tokio_tune::stats::{
    AbOrder, LatencyPercentiles, Regime, TRIAL_SCHEMA_VERSION, TrialQdiscProof, TrialRecord,
    TrialStatus, append_trial_jsonl, read_trials_jsonl,
};
use cargo_tokio_tune::sysctl::{DEFAULT_EXPECTED_CONNECTIONS, HostKernelCaps};

const SAMPLE_TUNE_HARNESS: &str = r#"
[target]
run = "./bin/api --http 0.0.0.0:8080"
ready = { tcp = "127.0.0.1:8080" }
server_cpus = "half"

[[workload]]
name = "rest-get"
driver = "http1"
weight = 1.0
path = "/items/1"

[[scenario]]
name = "lan"
netem = {}

[[scenario]]
name = "cross_region"
netem = { delay = "40ms", jitter = "2ms", loss = "0.05%", rate = "1gbit", limit = 20000 }

[slo]
p99 = "50ms"
max_error_rate = "1%"

[objective]
equivalence_margin = { rel = "3%", abs = "50us" }
cpu_guard_idle = 1.05
aggregate = "minimax_regret"
alpha = 0.05
min_pairs = 4

[space.tokio.main]
event_interval = [31, 61, 127]
global_queue_interval = ["auto", 31]

[space.quinn.public]
congestion = ["cubic", "bbr"]
receive_window = ["bdp", "bdp * 2"]

[space.sysctl]
"net.ipv4.tcp_notsent_lowat" = [4294967295, 131072]
"net.core.busy_poll" = [0, 50]
"#;

const SAMPLE_COMMITTED_PROFILE: &str = r#"
schema_version = 2

[network]
target_rtt = "80ms"
target_bandwidth = "1Gbit"

[runtime.main]
event_interval = 61
global_queue_interval = "auto"

[socket.quic_udp]
recv_buffer = "bdp"
send_buffer = "bdp"

[quinn.public]
socket = "quic_udp"
congestion = "bbr"
receive_window = "bdp * 2"
"#;

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tokio-tune-p31-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn fp_intel() -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("GenuineIntel".to_owned()),
        cpu_model: Some("Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz".to_owned()),
        arch: "x86_64".to_owned(),
        cpus: 4,
        l3_cache: Some(ByteSize::from_bytes(48 * 1024 * 1024)),
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
        numa_nodes: Some(1),
    }
}

fn fp_amd() -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("AuthenticAMD".to_owned()),
        cpu_model: Some("AMD EPYC 7763 64-Core Processor".to_owned()),
        arch: "x86_64".to_owned(),
        cpus: 4,
        l3_cache: Some(ByteSize::from_bytes(32 * 1024 * 1024)),
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
        numa_nodes: Some(1),
    }
}

fn fp_arm() -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("ARM".to_owned()),
        cpu_model: Some("Neoverse-N2".to_owned()),
        arch: "aarch64".to_owned(),
        cpus: 4,
        l3_cache: Some(ByteSize::from_bytes(16 * 1024 * 1024)),
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
        numa_nodes: Some(1),
    }
}

fn clean_netns_delta(tcp_retrans: u64, udp_rcv_err: u64) -> TransportCountersDelta {
    let mut deltas = BTreeMap::new();
    deltas.insert("UdpRcvbufErrors".to_owned(), udp_rcv_err);
    deltas.insert("UdpSndbufErrors".to_owned(), 0);
    deltas.insert("TcpRetransSegs".to_owned(), tcp_retrans);
    TransportCountersDelta {
        before_netns_inode: Some("net:[4026532000]".to_owned()),
        after_netns_inode: Some("net:[4026532000]".to_owned()),
        netns_verified: true,
        netns_mismatch: false,
        complete: true,
        deltas,
        missing_counters: Vec::new(),
        regressed_counters: Vec::new(),
        parse_errors: Vec::new(),
    }
}

/// Deterministic offline [`TrialExecutor`] modeling realistic host-class
/// performance responses, optional contamination discards, and regressions.
struct SyntheticExecutor {
    fp: HostFingerprint,
    mode: SyntheticProfile,
    call_counter: usize,
    discard_every_n: Option<usize>,
    page_size_bytes: Option<u64>,
}

#[derive(Clone, Copy)]
enum SyntheticProfile {
    /// Realistic multi-class tuning behavior:
    /// - `busy_poll > 0` increases idle CPU/req by +38% (violates 1.05x guard).
    /// - Intel prefers `event_interval <= 61` + `bbr` + `tcp_notsent_lowat = 131072`.
    /// - AMD prefers `event_interval >= 127` + `bbr` + `tcp_notsent_lowat = 131072`.
    /// - ARM shows negligible noise-only difference (so `emit` keeps defaults).
    TuneMultiClass,
    /// Every non-baseline candidate improves peak p99 (-20%) on all host classes.
    TuneAlwaysImprove,
    /// Non-baseline candidates show negligible noise-only difference -> KeepDefaults.
    TuneNoImprovement,
    /// Committed profile passes all §6.2 guards and improves peak p99 (-20%).
    VerifyPass,
    /// Committed profile regresses peak p99 (+28%) and idle CPU (+22%), while
    /// any non-committed candidate (e.g. `cand-better`) would strongly win.
    VerifyRegress,
}

impl SyntheticExecutor {
    fn new(fp: HostFingerprint, mode: SyntheticProfile) -> Self {
        Self {
            fp,
            mode,
            call_counter: 0,
            discard_every_n: None,
            page_size_bytes: HostKernelCaps::detect_page_size(),
        }
    }

    fn with_discard_every(mut self, n: usize) -> Self {
        self.discard_every_n = Some(n);
        self
    }

    fn with_page_size(mut self, page_size_bytes: u64) -> Self {
        self.page_size_bytes = Some(page_size_bytes);
        self
    }

    fn score_multiplier(&self, req: &TrialRequest) -> (f64, f64, f64, f64) {
        // Returns (peak_p99_mult, low_load_mult, idle_cpu_mult, knee_mult)
        if req.is_baseline || req.candidate_id == BASELINE_CANDIDATE_ID {
            return (1.0, 1.0, 1.0, 1.0);
        }
        match self.mode {
            SyntheticProfile::TuneAlwaysImprove | SyntheticProfile::VerifyPass => {
                (0.80, 1.002, 1.00, 1.12)
            }
            SyntheticProfile::TuneNoImprovement => (1.001, 1.001, 1.00, 1.00),
            SyntheticProfile::VerifyRegress => {
                if req.candidate_id == COMMITTED_CANDIDATE_ID {
                    (1.28, 1.08, 1.22, 0.82)
                } else {
                    // Alternative candidate would win if mistakenly considered!
                    (0.70, 1.001, 1.00, 1.20)
                }
            }
            SyntheticProfile::TuneMultiClass => {
                let busy_poll = match req.knobs.get("sysctl.net.core.busy_poll") {
                    Some(KnobValue::Int(v)) => *v,
                    _ => 0,
                };
                if busy_poll > 0 {
                    return (0.95, 1.001, 1.38, 1.02);
                }
                let event_interval = match req.knobs.get("tokio.main.event_interval") {
                    Some(KnobValue::Int(v)) => *v,
                    _ => 61,
                };
                let is_bbr = matches!(
                    req.knobs.get("quinn.public.congestion"),
                    Some(KnobValue::String(s)) if s == "bbr"
                );
                let lowat_tuned = matches!(
                    req.knobs.get("sysctl.net.ipv4.tcp_notsent_lowat"),
                    Some(KnobValue::Int(131_072))
                );
                match self.fp.cpu_vendor.as_deref() {
                    Some("GenuineIntel") => {
                        let mut mult = 1.0;
                        if event_interval == 31 {
                            mult *= 0.82;
                        } else if event_interval == 61 {
                            mult *= 0.90;
                        }
                        if is_bbr {
                            mult *= 0.88;
                        }
                        if lowat_tuned {
                            mult *= 0.94;
                        }
                        (mult, 1.002, 1.00, 1.0 / mult)
                    }
                    Some("AuthenticAMD") => {
                        let mut mult = 1.0;
                        if event_interval == 127 {
                            mult *= 0.80;
                        } else if event_interval == 61 {
                            mult *= 0.92;
                        }
                        if is_bbr {
                            mult *= 0.88;
                        }
                        if lowat_tuned {
                            mult *= 0.94;
                        }
                        (mult, 1.002, 1.00, 1.0 / mult)
                    }
                    // ARM64: negligible difference -> `emit` should keep defaults.
                    _ => (1.005, 1.001, 1.00, 0.998),
                }
            }
        }
    }
}

impl TrialExecutor for SyntheticExecutor {
    fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
        Ok(self.fp.clone())
    }

    fn page_size_bytes(&self) -> Option<u64> {
        self.page_size_bytes
    }

    fn execute_trial(
        &mut self,
        _harness: &HarnessConfig,
        req: &TrialRequest,
    ) -> Result<TrialRecord, PipelineError> {
        self.call_counter += 1;
        let is_lan = req.scenario_name == "lan";
        let (peak_mult, low_mult, idle_cpu_mult, knee_mult) = self.score_multiplier(req);

        // Deterministic small jitter per replicate so Student-t std_err > 0.
        let jitter_idx = req.pair_index.unwrap_or(self.call_counter) % 4;
        let jitter = 1.0 + (jitter_idx as f64 - 1.5) * 0.002;

        // Knee calibration response: latency stays under SLO up to true knee.
        let true_knee = if is_lan { 10_000.0 } else { 6_000.0 } * knee_mult;
        let base_rtt_ns: f64 = if is_lan { 1_000_000.0 } else { 80_000_000.0 };

        let (p50_ns, p99_ns, goodput_rps, error_rate, cpu_secs) = match req.regime {
            Regime::Knee => {
                let p99 = if req.offered_rps <= true_knee {
                    (base_rtt_ns + 15_000_000.0) * jitter
                } else {
                    (base_rtt_ns + 95_000_000.0) * jitter
                };
                let p50 = p99 * 0.6;
                let err = if req.offered_rps <= true_knee {
                    0.0
                } else {
                    0.05
                };
                (p50, p99, req.offered_rps.min(true_knee), err, 1.0)
            }
            Regime::Idle => {
                let p50 = (base_rtt_ns + 400_000.0) * low_mult * jitter;
                let p99 = (base_rtt_ns + 1_200_000.0) * low_mult * jitter;
                (p50, p99, req.offered_rps, 0.0, 0.50 * idle_cpu_mult)
            }
            Regime::Moderate => {
                let p50 = (base_rtt_ns + 1_000_000.0) * low_mult * jitter;
                let p99 = (base_rtt_ns + 3_500_000.0) * low_mult * jitter;
                (p50, p99, req.offered_rps, 0.0, 2.0)
            }
            Regime::Peak => {
                let p99 = (base_rtt_ns + 35_000_000.0) * peak_mult * jitter;
                let p50 = p99 * 0.55;
                (p50, p99, req.offered_rps, 0.001, 4.0)
            }
            Regime::Overload => {
                let p99 = (base_rtt_ns + 70_000_000.0) * peak_mult * jitter;
                let p50 = p99 * 0.60;
                // Keep overload goodput >= baseline unless regressed.
                let gp = if peak_mult > 1.15 {
                    req.offered_rps * 0.72
                } else {
                    req.offered_rps * 0.92
                };
                (p50, p99, gp, 0.004, 5.0)
            }
        };

        let p50_u = p50_ns.round().max(1.0) as u64;
        let p99_u = p99_ns.round().max(p50_u as f64) as u64;
        let p90_u = p50_u + (p99_u - p50_u) * 6 / 10;
        let p95_u = p50_u + (p99_u - p50_u) * 8 / 10;
        let p999_u = p99_u + 500_000;
        let max_u = p999_u + 1_000_000;

        let status = if let Some(n) = self.discard_every_n
            && req.regime != Regime::Knee
            && !req.is_baseline
            && self.call_counter.is_multiple_of(n)
        {
            TrialStatus::Discarded {
                reason: "synthetic host steal 4.2% exceeded 2.0%".to_owned(),
            }
        } else {
            TrialStatus::Valid
        };

        Ok(TrialRecord {
            schema_version: TRIAL_SCHEMA_VERSION,
            run_id: req.run_id.clone(),
            shard_id: req.shard_id.clone(),
            candidate_id: req.candidate_id.clone(),
            is_baseline: req.is_baseline,
            host_class: self.fp.class_id(),
            host_fingerprint: self.fp.clone(),
            host_page_size_bytes: self.page_size_bytes,
            scenario: req.scenario_name.clone(),
            regime: req.regime,
            pair_index: req.pair_index,
            ab_order: req.ab_order,
            offered_rps: req.offered_rps,
            goodput_rps,
            error_rate,
            latency: LatencyPercentiles {
                p50_ns: p50_u,
                p90_ns: p90_u,
                p95_ns: p95_u,
                p99_ns: p99_u,
                p999_ns: p999_u,
                max_ns: max_u,
            },
            server_cpu_secs: Some(cpu_secs),
            host_steal_pct: None,
            completed_requests: 10_000,
            server_netns: Some(clean_netns_delta(0, 0)),
            client_netns: Some(clean_netns_delta(0, 0)),
            server_qdisc: Some(TrialQdiscProof {
                qdisc: req.qdisc.clone(),
                verified_active: true,
                observed_packets: 256,
            }),
            client_qdisc: Some(TrialQdiscProof {
                qdisc: req.qdisc.clone(),
                verified_active: true,
                observed_packets: 256,
            }),
            ebpf_cid_evidence: None,
            knobs: req.knobs.clone(),
            status,
            timestamp_unix_ms: 1_700_000_000_000 + self.call_counter as u64,
        })
    }
}

// ============================================================================
// 1. Sobol quasi-random design, SHA-256 vectors, and knob materialization
// ============================================================================

#[test]
fn sobol_design_stratification_determinism_and_sha256_vectors() {
    // Official FIPS 180-4 SHA-256 test vectors.
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // Zero dimensions fails cleanly.
    assert!(SobolGenerator::new(0, 0).is_err());

    // 52 dimensions exercises both Joe & Kuo rows (1..=48) AND on-demand GF(2)
    // primitive polynomial generation (49..=52), with exact dyadic balance on 16 points.
    let mut gen_a = SobolGenerator::new(52, 0).unwrap();
    let mut gen_b = SobolGenerator::new(52, 0).unwrap();
    let mut low_half_counts = vec![0usize; 52];
    for _ in 0..16 {
        let p1 = gen_a.next_point();
        let p2 = gen_b.next_point();
        assert_eq!(p1, p2, "Sobol sequence must be deterministic");
        assert_eq!(p1.len(), 52);
        for (d, &u) in p1.iter().enumerate() {
            assert!((0.0..1.0).contains(&u));
            if u < 0.5 {
                low_half_counts[d] += 1;
            }
        }
    }
    for (d, &cnt) in low_half_counts.iter().enumerate() {
        assert_eq!(
            cnt, 8,
            "dim {d} must hit [0, 0.5) exactly 8/16 times for Sobol base-2 stratification"
        );
    }

    // Seeded digital shift preserves stratification while changing points.
    let mut shifted = SobolGenerator::new(6, 0x1234_5678).unwrap();
    let first_shifted = shifted.next_point();
    assert!(first_shifted.iter().any(|&v| v > 0.0));

    // Range domains (linear, log, stepped, float) + finite categorical deduplication.
    let mut harness = HarnessConfig::from_toml_str(SAMPLE_TUNE_HARNESS).unwrap();
    harness.space.tokio.get_mut("main").unwrap().insert(
        "max_io_events_per_tick".to_owned(),
        KnobDomain::Range(RangeDomain {
            range: [256.0, 4096.0],
            log: true,
            step: Some(256.0),
        }),
    );
    harness.space.tokio.get_mut("main").unwrap().insert(
        "max_blocking_threads".to_owned(),
        KnobDomain::Range(RangeDomain {
            range: [64.0, 512.0],
            log: false,
            step: Some(64.0),
        }),
    );
    let pts = sample_sobol_design(&harness.space, 12, 7).unwrap();
    assert_eq!(pts.len(), 12);
    for pt in &pts {
        if let Some(KnobValue::Int(ev)) = pt.get("tokio.main.max_io_events_per_tick") {
            assert!((256..=4096).contains(ev));
            assert_eq!((ev - 256) % 256, 0);
        } else {
            panic!("expected integer range knob");
        }
    }

    // Empty search space or 0 points fails cleanly.
    let empty_space = cargo_tokio_tune::harness_config::SearchSpaceConfig::default();
    assert!(sample_sobol_design(&empty_space, 4, 0).is_err());
    assert!(sample_sobol_design(&harness.space, 0, 0).is_err());
}

#[test]
fn apply_knobs_and_synthesize_profile_across_all_sections() {
    let base = Profile::from_toml_str(SAMPLE_COMMITTED_PROFILE).unwrap();
    let mut ack_tbl = BTreeMap::new();
    ack_tbl.insert("ack_eliciting_threshold".to_owned(), KnobValue::Int(2));
    ack_tbl.insert(
        "max_ack_delay".to_owned(),
        KnobValue::String("25ms".to_owned()),
    );

    let mut knobs = BTreeMap::new();
    knobs.insert("tokio.main.worker_threads".to_owned(), KnobValue::Int(4));
    knobs.insert(
        "tokio.main.max_blocking_threads".to_owned(),
        KnobValue::Int(256),
    );
    knobs.insert("tokio.main.event_interval".to_owned(), KnobValue::Int(31));
    knobs.insert(
        "tokio.main.global_queue_interval".to_owned(),
        KnobValue::Int(61),
    );
    knobs.insert(
        "tokio.main.max_io_events_per_tick".to_owned(),
        KnobValue::Int(2048),
    );
    knobs.insert(
        "tokio.main.disable_lifo_slot".to_owned(),
        KnobValue::Bool(true),
    );
    knobs.insert(
        "quinn.public.congestion".to_owned(),
        KnobValue::String("new_reno".to_owned()),
    );
    knobs.insert(
        "quinn.public.initial_rtt".to_owned(),
        KnobValue::String("60ms".to_owned()),
    );
    knobs.insert(
        "quinn.public.receive_window".to_owned(),
        KnobValue::String("bdp * 4".to_owned()),
    );
    knobs.insert(
        "quinn.public.stream_receive_window".to_owned(),
        KnobValue::String("bdp".to_owned()),
    );
    knobs.insert(
        "quinn.public.send_window".to_owned(),
        KnobValue::String("bdp * 2".to_owned()),
    );
    knobs.insert(
        "quinn.public.max_concurrent_bidi_streams".to_owned(),
        KnobValue::Int(512),
    );
    knobs.insert("quinn.public.initial_mtu".to_owned(), KnobValue::Int(1400));
    knobs.insert(
        "quinn.public.mtu_discovery".to_owned(),
        KnobValue::Bool(true),
    );
    knobs.insert(
        "quinn.public.keep_alive_interval".to_owned(),
        KnobValue::String("10s".to_owned()),
    );
    knobs.insert(
        "quinn.public.max_idle_timeout".to_owned(),
        KnobValue::String("30s".to_owned()),
    );
    knobs.insert(
        "quinn.public.ack_frequency".to_owned(),
        KnobValue::Table(ack_tbl),
    );
    knobs.insert("quinn.public.endpoints".to_owned(), KnobValue::Int(1));
    knobs.insert("h2.grpc.tcp_nodelay".to_owned(), KnobValue::Bool(true));
    knobs.insert("h2.grpc.adaptive_window".to_owned(), KnobValue::Bool(false));
    knobs.insert(
        "h2.grpc.initial_stream_window".to_owned(),
        KnobValue::String("bdp".to_owned()),
    );
    knobs.insert(
        "h2.grpc.initial_connection_window".to_owned(),
        KnobValue::String("bdp * 4".to_owned()),
    );
    knobs.insert(
        "h2.grpc.max_concurrent_streams".to_owned(),
        KnobValue::Int(256),
    );
    knobs.insert(
        "h2.grpc.max_frame_size".to_owned(),
        KnobValue::String("64KiB".to_owned()),
    );
    knobs.insert(
        "h2.grpc.keepalive_interval".to_owned(),
        KnobValue::String("15s".to_owned()),
    );
    knobs.insert("http1.rest.tcp_nodelay".to_owned(), KnobValue::Bool(true));
    knobs.insert(
        "http1.rest.max_buf_size".to_owned(),
        KnobValue::String("64KiB".to_owned()),
    );
    knobs.insert(
        "socket.quic_udp.recv_buffer".to_owned(),
        KnobValue::String("bdp * 2".to_owned()),
    );
    knobs.insert(
        "socket.quic_udp.send_buffer".to_owned(),
        KnobValue::String("bdp".to_owned()),
    );
    knobs.insert(
        "socket.quic_udp.reuse_port".to_owned(),
        KnobValue::Bool(false),
    );
    knobs.insert(
        "socket.quic_udp.tcp_nodelay".to_owned(),
        KnobValue::Bool(true),
    );
    knobs.insert(
        "sysctl.net.core.default_qdisc".to_owned(),
        KnobValue::String("fq".to_owned()),
    );
    knobs.insert(
        "sysctl.net.ipv4.tcp_notsent_lowat".to_owned(),
        KnobValue::Int(131_072),
    );

    let mat = apply_knobs_to_profile(&base, &knobs).unwrap();
    assert_eq!(mat.qdisc.as_deref(), Some("fq"));
    assert_eq!(
        mat.sysctls
            .get("net.ipv4.tcp_notsent_lowat")
            .map(String::as_str),
        Some("131072")
    );
    assert_eq!(mat.profile.runtime["main"].event_interval, Some(31));
    assert_eq!(mat.profile.http1["rest"].tcp_nodelay, Some(true));
    assert_eq!(mat.profile.h2["grpc"].adaptive_window, Some(false));

    // Invalid family / knob / malformed key errors.
    let bad_family = BTreeMap::from([("unknown.a.b".to_owned(), KnobValue::Int(1))]);
    assert!(apply_knobs_to_profile(&base, &bad_family).is_err());
    let bad_key = BTreeMap::from([("tokio.missing_leaf".to_owned(), KnobValue::Int(1))]);
    assert!(apply_knobs_to_profile(&base, &bad_key).is_err());
    let bad_type = BTreeMap::from([(
        "tokio.main.event_interval".to_owned(),
        KnobValue::Bool(true),
    )]);
    assert!(apply_knobs_to_profile(&base, &bad_type).is_err());

    // Synthesize multi-class profile with shared + divergent knobs and resolve
    // back against each host fingerprint.
    let intel = fp_intel();
    let amd = fp_amd();
    let arm = fp_arm();
    let mut adopted = BTreeMap::new();
    adopted.insert(
        intel.class_id(),
        (
            intel.clone(),
            BTreeMap::from([
                ("tokio.main.event_interval".to_owned(), KnobValue::Int(31)),
                (
                    "quinn.public.congestion".to_owned(),
                    KnobValue::String("bbr".to_owned()),
                ),
            ]),
        ),
    );
    adopted.insert(
        amd.class_id(),
        (
            amd.clone(),
            BTreeMap::from([
                ("tokio.main.event_interval".to_owned(), KnobValue::Int(127)),
                (
                    "quinn.public.congestion".to_owned(),
                    KnobValue::String("bbr".to_owned()),
                ),
            ]),
        ),
    );
    let synthesized =
        synthesize_emitted_profile(&base, &adopted, false, tokio_tune::Meta::default()).unwrap();
    let toml_roundtrip = toml::to_string_pretty(&synthesized).unwrap();
    let reparsed = Profile::from_toml_str(&toml_roundtrip).unwrap();

    // Intel gets 31, AMD gets 127, ARM falls back to base 61!
    assert_eq!(
        reparsed.resolve(&intel).unwrap().runtime["main"].event_interval,
        Some(31)
    );
    assert_eq!(
        reparsed.resolve(&amd).unwrap().runtime["main"].event_interval,
        Some(127)
    );
    assert_eq!(
        reparsed.resolve(&arm).unwrap().runtime["main"].event_interval,
        Some(61)
    );
}

#[test]
fn gha_runner_provider_wrapper_and_arch_helpers() {
    struct NoopRunner(Arc<Mutex<Vec<String>>>);
    impl CommandRunner for NoopRunner {
        fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
            self.0.lock().unwrap().push(req.program.clone());
            Ok(ExecOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    let calls = Arc::new(Mutex::new(Vec::new()));
    let meta = GhaRunnerMetadata {
        runner_arch: "ARM64".to_owned(),
        github_run_id: Some("98765".to_owned()),
        runner_name: Some("GitHub Actions 42".to_owned()),
        github_sha: Some("abc1234".to_owned()),
    };
    let runner = GhaRunner::with_runner(
        LocalNetnsConfig::default(),
        NoopRunner(Arc::clone(&calls)),
        meta.clone(),
    )
    .unwrap();
    assert_eq!(runner.name(), "gha_runner");
    assert_eq!(runner.metadata(), &meta);
    assert_eq!(runner.shard_id(3), "shard-3-ARM64");

    let harness = HarnessConfig::from_toml_str(SAMPLE_TUNE_HARNESS).unwrap();
    let topo = TopologySpec::new("run-1", vec![0], vec![1], harness.scenarios[0].clone());
    let cost = runner
        .estimate_cost(&topo, Duration::from_secs(60))
        .unwrap();
    assert_eq!(cost.estimated_usd, 0.0);

    // Delegate exec/fingerprint/push/teardown cleanly.
    let node = NodeHandle {
        id: "tt-server".to_owned(),
        role: NodeRole::Server,
        address: "10.200.2.2".to_owned(),
        namespace: None,
        interface: None,
        allowed_cpus: vec![0],
        metadata: BTreeMap::new(),
    };
    let _ = runner.fingerprint(&node).unwrap();
    let _ = runner.exec(&node, &ExecRequest::new("true")).unwrap();
    assert!(runner.push(&node, &[] as &[FileTransfer]).is_ok());

    assert_eq!(normalize_runner_arch("x86_64"), "X64");
    assert_eq!(normalize_runner_arch("aarch64"), "ARM64");
    assert_eq!(infer_runner_arch("ubuntu-24.04"), "X64");
    assert_eq!(infer_runner_arch("ubuntu-24.04-arm"), "ARM64");
    assert!(validate_safe_identifier("svc", "api-server").is_ok());
    assert!(validate_safe_identifier("svc", "../escape").is_err());
    assert!(validate_safe_identifier("svc", "a/b").is_err());
}

// ============================================================================
// 2. Full offline E2E `tune` pipeline simulation (plan -> explore -> fit -> confirm -> emit)
// ============================================================================

#[test]
fn offline_e2e_tune_pipeline_multi_class_missing_shard_and_bundle_emission() {
    let dir = temp_dir("e2e-tune");
    let cfg_path = dir.join("tokio-tune.toml");
    let base_profile_path = dir.join("base-profile.toml");
    let plan_path = dir.join("plan.json");
    let trials_dir = dir.join("trials");
    let fit_path = dir.join("fit.json");
    let confirm_dir = dir.join("confirm");
    let out_bundle_dir = dir.join("tuning/api-server");
    fs::create_dir_all(&trials_dir).unwrap();
    fs::create_dir_all(&confirm_dir).unwrap();
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    fs::write(&base_profile_path, SAMPLE_COMMITTED_PROFILE).unwrap();

    // Step 1: `plan --mode tune --shards 3 --points 9 --gha-output` via CLI.
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "plan",
            "-c",
            cfg_path.to_str().unwrap(),
            "--mode",
            "tune",
            "--run-id",
            "tune-e2e-1",
            "--shards",
            "3",
            "--confirm-shards",
            "4",
            "--min-shards-per-class",
            "2",
            "--points",
            "9",
            "--seed",
            "11",
            "--profile",
            base_profile_path.to_str().unwrap(),
            "--out",
            plan_path.to_str().unwrap(),
            "--gha-output",
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let gha_text = String::from_utf8(out).unwrap();
    let gha_kv: BTreeMap<&str, &str> = gha_text.lines().filter_map(|l| l.split_once('=')).collect();
    assert!(
        gha_kv.contains_key("matrix"),
        "expected matrix= output for GITHUB_OUTPUT, got: {gha_text}"
    );
    let matrix_val: serde_json::Value = serde_json::from_str(gha_kv["matrix"]).unwrap();
    assert_eq!(matrix_val["shard"], serde_json::json!([0, 1, 2]));
    assert_eq!(
        matrix_val["runner"],
        serde_json::json!(["ubuntu-24.04", "ubuntu-24.04-arm"])
    );
    let confirm_matrix_val: serde_json::Value =
        serde_json::from_str(gha_kv["confirm_matrix"]).unwrap();
    assert_eq!(confirm_matrix_val["shard"], serde_json::json!([0, 1, 2, 3]));
    assert_eq!(gha_kv.get("mode").copied(), Some("tune"));
    assert_eq!(gha_kv.get("run_id").copied(), Some("tune-e2e-1"));

    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let plan = PlanManifest::from_file(&plan_path).unwrap();
    assert_eq!(plan.mode, PipelineMode::Tune);
    assert_eq!(plan.explore_shards.len(), 3);
    assert_eq!(plan.expected_explore_shards.len(), 6);
    // Every shard carries balanced work for all host classes.
    assert!(plan.explore_shards.iter().all(|s| !s.candidates.is_empty()));

    // Step 2: Synthetic multi-class `explore`:
    // - X64 shard 0 -> Intel, shard 1 -> Intel, shard 2 -> AMD
    // - ARM64 shard 0 -> ARM, shard 1 -> ARM
    // - ARM64 shard 2 is DELIBERATELY OMITTED to verify missing-shard reporting!
    let explore_assignments = [
        (0usize, "X64", fp_intel()),
        (1usize, "X64", fp_intel()),
        (2usize, "X64", fp_amd()),
        (0usize, "ARM64", fp_arm()),
        (1usize, "ARM64", fp_arm()),
    ];
    for (shard, arch, fp) in explore_assignments {
        let out_file = trials_dir.join(format!("trials-{shard}-{arch}.jsonl"));
        let mut exec =
            SyntheticExecutor::new(fp, SyntheticProfile::TuneMultiClass).with_discard_every(19);
        let exp_opts = ExploreOptions {
            shard,
            runner_arch: arch.to_owned(),
            base_profile: Some(base_profile_path.clone()),
            duration: Duration::from_secs(1),
            warmup: Duration::from_millis(100),
            initial_rate_rps: 2_000.0,
            max_rate_rps: 20_000.0,
            fixed_knee_rps: BTreeMap::new(),
            out_path: Some(out_file.clone()),
        };
        let outcome = run_explore(&harness, &plan, &exp_opts, &mut exec).unwrap();
        assert!(!outcome.records.is_empty());
        assert!(!read_trials_jsonl(&out_file).unwrap().is_empty());
    }

    // Step 3a: `fit --strict-shards` MUST fail because `trials-2-ARM64.jsonl` is missing!
    let mut strict_out = Vec::new();
    let mut strict_err = Vec::new();
    let strict_res = run_with_args(
        [
            "cargo-tokio-tune",
            "fit",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--trials-dir",
            trials_dir.to_str().unwrap(),
            "--strict-shards",
            "--out",
            fit_path.to_str().unwrap(),
        ],
        &mut strict_out,
        &mut strict_err,
    );
    assert!(
        matches!(
            strict_res,
            Err(CliError::Pipeline(PipelineError::MissingShards { .. }))
        ),
        "fit --strict-shards must fail on missing shard: {strict_res:?}"
    );

    // Step 3b: Non-strict `fit` via CLI explicitly reports missing shard AND coverage gaps!
    let mut fit_out = Vec::new();
    let mut fit_err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "fit",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--trials-dir",
            trials_dir.to_str().unwrap(),
            "--out",
            fit_path.to_str().unwrap(),
        ],
        &mut fit_out,
        &mut fit_err,
    )
    .unwrap();
    let fit_stderr = String::from_utf8(fit_err).unwrap();
    assert!(
        fit_stderr.contains("trials-2-ARM64.jsonl"),
        "fit must report missing shard explicitly on stderr: {fit_stderr}"
    );
    let fit = FitResult::from_file(&fit_path).unwrap();
    assert_eq!(fit.missing_shards.len(), 1);
    assert_eq!(fit.missing_shards[0].shard_id, "shard-2-ARM64");
    assert_eq!(fit.missing_shards[0].expected_file, "trials-2-ARM64.jsonl");
    assert_eq!(
        fit.per_class.len(),
        3,
        "must bucket into 3 distinct full host classes (Intel, AMD, ARM)"
    );
    assert!(!fit.coverage_gaps.is_empty());
    assert!(fit.total_discarded_trials > 0);
    assert!(!fit.global_top_k.is_empty());

    // Step 4: Paired A/B/A/B `confirm` across all 3 host classes (4 shards × 2
    // architectures so each class meets `--min-shards-per-class 2`: Intel on
    // X64 shards 0 & 1, AMD on X64 shards 2 & 3, ARM on ARM64 shards 0..=3).
    let confirm_assignments = [
        (0usize, "X64", fp_intel()),
        (1usize, "X64", fp_intel()),
        (2usize, "X64", fp_amd()),
        (3usize, "X64", fp_amd()),
        (0usize, "ARM64", fp_arm()),
        (1usize, "ARM64", fp_arm()),
        (2usize, "ARM64", fp_arm()),
        (3usize, "ARM64", fp_arm()),
    ];
    for (shard, arch, fp) in confirm_assignments {
        let out_file = confirm_dir.join(format!("confirm-{shard}-{arch}.jsonl"));
        let mut exec = SyntheticExecutor::new(fp, SyntheticProfile::TuneMultiClass);
        let conf_opts = ConfirmOptions {
            shard,
            runner_arch: arch.to_owned(),
            replicates: 4,
            profile_path: Some(base_profile_path.clone()),
            duration: Duration::from_secs(1),
            warmup: Duration::from_millis(100),
            initial_rate_rps: 2_000.0,
            max_rate_rps: 20_000.0,
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            measure_knee: true,
            out_path: Some(out_file.clone()),
        };
        let conf = run_confirm(&harness, &plan, Some(&fit), &conf_opts, &mut exec).unwrap();
        assert!(!conf.records.is_empty());
        // Verify interleaved Ab/Ba ordering was stamped onto paired records.
        assert!(conf.records.iter().any(|r| r.ab_order == Some(AbOrder::Ab)));
        assert!(conf.records.iter().any(|r| r.ab_order == Some(AbOrder::Ba)));
    }

    // Step 5: `emit --mode tune` via CLI writes full `tuning/api-server/` bundle.
    let mut emit_out = Vec::new();
    let mut emit_err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "emit",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--mode",
            "tune",
            "--service",
            "api-server",
            "--confirm-dir",
            confirm_dir.to_str().unwrap(),
            "--fit",
            fit_path.to_str().unwrap(),
            "--profile",
            base_profile_path.to_str().unwrap(),
            "--out-dir",
            out_bundle_dir.to_str().unwrap(),
            "--git-rev",
            "abc1234",
            "--workflow-run",
            "https://github.com/vicaya/tokio-tune/actions/runs/42",
        ],
        &mut emit_out,
        &mut emit_err,
    )
    .unwrap();

    let report = EmitReport::from_file(&out_bundle_dir.join("emit-report.json")).unwrap();
    assert!(report.overall_passed);
    assert!(report.missing_shards.is_empty());
    assert_eq!(
        report.per_class[&fp_intel().class_id()].verdict,
        ClassVerdict::Adopt
    );
    assert_eq!(
        report.per_class[&fp_amd().class_id()].verdict,
        ClassVerdict::Adopt
    );
    assert_eq!(
        report.per_class[&fp_arm().class_id()].verdict,
        ClassVerdict::KeepDefaults
    );

    // Verify all expected bundle files exist and parse cleanly!
    let emitted_profile_path = out_bundle_dir.join("profile.toml");
    let sysctl_conf_path = out_bundle_dir.join("sysctl/99-api-server.conf");
    let k8s_safe_path = out_bundle_dir.join("k8s-sysctls.yaml");
    let host_notes_path = out_bundle_dir.join("host-notes.md");
    let report_md_path = out_bundle_dir.join("report.md");
    for path in [
        &emitted_profile_path,
        &sysctl_conf_path,
        &k8s_safe_path,
        &host_notes_path,
        &report_md_path,
    ] {
        assert!(path.exists(), "expected emitted file {}", path.display());
    }

    let emitted_profile = Profile::from_file(&emitted_profile_path).unwrap();
    assert_eq!(
        emitted_profile
            .meta
            .as_ref()
            .and_then(|m| m.git_rev.as_deref()),
        Some("abc1234")
    );
    // Resolving emitted profile against all 3 host classes succeeds cleanly,
    // and ARM (which got KeepDefaults) receives the measured untuned defaults
    // (`baseline_defaults_profile`) rather than unconfirmed knobs from `--profile`,
    // while Intel and AMD receive their exact confirmed configs + companions.
    let base_parsed = Profile::from_file(&base_profile_path).unwrap();
    let defaults_expected = baseline_defaults_profile(&base_parsed, &harness);
    let arm_resolved = emitted_profile.resolve(&fp_arm()).unwrap();
    let arm_defaults_resolved = defaults_expected.resolve(&fp_arm()).unwrap();
    assert_eq!(
        arm_resolved.runtime["main"].event_interval,
        arm_defaults_resolved.runtime["main"].event_interval
    );
    assert_eq!(arm_resolved.runtime["main"].event_interval, None);
    assert_eq!(
        arm_resolved.quinn["public"].congestion,
        arm_defaults_resolved.quinn["public"].congestion
    );
    assert_eq!(arm_resolved.quinn["public"].congestion, None);
    let _ = emitted_profile.resolve(&fp_intel()).unwrap();
    let _ = emitted_profile.resolve(&fp_amd()).unwrap();

    let base_conf = fs::read_to_string(&sysctl_conf_path).unwrap();
    assert!(
        !base_conf.contains("net.ipv4.tcp_notsent_lowat"),
        "shared base sysctl conf must not leak searched sysctls onto KeepDefaults ARM class: {base_conf}"
    );
    for adopting_fp in [fp_intel(), fp_amd()] {
        let cls_conf = out_bundle_dir.join(format!(
            "sysctl/99-api-server.{}.conf",
            adopting_fp.class_id()
        ));
        assert!(
            cls_conf.exists(),
            "expected class-specific sysctl companion {}",
            cls_conf.display()
        );
    }

    let report_md = fs::read_to_string(&report_md_path).unwrap();
    assert!(report_md.contains("api-server"));
    assert!(report_md.contains("<details><summary>Per-regime detail"));
    assert!(report_md.contains("Transferability caveats"));

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 3. Full offline E2E `verify` pipeline simulation (pass + regression + coherence)
// ============================================================================

#[test]
fn offline_e2e_verify_pipeline_pass_regression_with_decoy_winner_and_coherence_fail() {
    let dir = temp_dir("e2e-verify");
    let cfg_path = dir.join("tokio-tune.toml");
    let committed_path = dir.join("committed/profile.toml");
    fs::create_dir_all(committed_path.parent().unwrap()).unwrap();
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    fs::write(&committed_path, SAMPLE_COMMITTED_PROFILE).unwrap();
    let committed_bytes_before = fs::read(&committed_path).unwrap();

    let plan_path = dir.join("plan-verify.json");

    // Step 1: `plan --mode verify --profile committed/profile.toml` via CLI.
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "plan",
            "-c",
            cfg_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--run-id",
            "verify-e2e-1",
            "--shards",
            "1",
            "--min-shards-per-class",
            "1",
            "--runner",
            "ubuntu-24.04",
            "--profile",
            committed_path.to_str().unwrap(),
            "--out",
            plan_path.to_str().unwrap(),
            "--gha-output",
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let plan = PlanManifest::from_file(&plan_path).unwrap();
    assert_eq!(plan.mode, PipelineMode::Verify);
    assert!(plan.explore_shards.is_empty());
    assert_eq!(plan.explore_shard_count, 0);
    assert_eq!(plan.confirm_shard_count, 1);
    assert!(plan.committed_profile_sha256.is_some());

    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    // `explore` and `fit` MUST fail closed on a `verify` plan!
    let mut dummy_exec = SyntheticExecutor::new(fp_intel(), SyntheticProfile::VerifyPass);
    assert!(matches!(
        run_explore(&harness, &plan, &ExploreOptions::default(), &mut dummy_exec),
        Err(PipelineError::ModeViolation { .. })
    ));
    assert!(matches!(
        run_fit(&harness, &plan, &FitOptions::default()),
        Err(PipelineError::ModeViolation { .. })
    ));

    // Sub-case A: Passing committed profile -> `emit --mode verify` exits 0
    // and emits ONLY report files (NEVER `profile.toml` or `sysctl/`).
    let pass_confirm_dir = dir.join("confirm-pass");
    let pass_out_dir = dir.join("out-pass");
    fs::create_dir_all(&pass_confirm_dir).unwrap();
    let pass_jsonl = pass_confirm_dir.join("confirm-0-X64.jsonl");
    let mut pass_exec = SyntheticExecutor::new(fp_intel(), SyntheticProfile::VerifyPass);
    let pass_conf = run_confirm(
        &harness,
        &plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(committed_path.clone()),
            duration: Duration::from_secs(1),
            warmup: Duration::from_millis(100),
            initial_rate_rps: 2_000.0,
            max_rate_rps: 20_000.0,
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            measure_knee: false,
            out_path: Some(pass_jsonl),
        },
        &mut pass_exec,
    )
    .unwrap();
    assert_eq!(
        pass_conf.evaluated_candidates,
        vec![COMMITTED_CANDIDATE_ID.to_owned()]
    );

    let mut emit_pass_out = Vec::new();
    let mut emit_pass_err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "emit",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--service",
            "api-server",
            "--confirm-dir",
            pass_confirm_dir.to_str().unwrap(),
            "--profile",
            committed_path.to_str().unwrap(),
            "--out-dir",
            pass_out_dir.to_str().unwrap(),
        ],
        &mut emit_pass_out,
        &mut emit_pass_err,
    )
    .unwrap();
    let pass_report = EmitReport::from_file(&pass_out_dir.join("emit-report.json")).unwrap();
    assert!(pass_report.overall_passed);
    assert_eq!(
        pass_report.per_class[&fp_intel().class_id()].verdict,
        ClassVerdict::Verified
    );
    assert!(!pass_out_dir.join("profile.toml").exists());
    assert!(!pass_out_dir.join("sysctl").exists());

    // Sub-case B (explicit P3.1 acceptance criterion):
    // Committed profile REGRESSES against baseline defaults WHILE an alternative
    // candidate (`cand-better`) that WOULD beat baseline is ALSO present in the
    // confirm JSONL. `verify` MUST exit non-zero and MUST NEITHER select
    // `cand-better` NOR emit any replacement `profile.toml` or `sysctl/`.
    let reg_confirm_dir = dir.join("confirm-regress");
    let reg_out_dir = dir.join("out-regress");
    fs::create_dir_all(&reg_confirm_dir).unwrap();
    let reg_jsonl = reg_confirm_dir.join("confirm-0-X64.jsonl");
    let mut reg_exec = SyntheticExecutor::new(fp_intel(), SyntheticProfile::VerifyRegress);
    let _ = run_confirm(
        &harness,
        &plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(committed_path.clone()),
            duration: Duration::from_secs(1),
            warmup: Duration::from_millis(100),
            initial_rate_rps: 2_000.0,
            max_rate_rps: 20_000.0,
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            measure_knee: false,
            out_path: Some(reg_jsonl.clone()),
        },
        &mut reg_exec,
    )
    .unwrap();

    // Inject decoy winning candidate `cand-better` with paired baseline records
    // into the exact same confirm JSONL file!
    for scen in ["lan", "cross_region"] {
        for rep in 0..4usize {
            let pair_index = 100 + rep;
            let order = if rep % 2 == 0 {
                AbOrder::Ab
            } else {
                AbOrder::Ba
            };
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                for (cid, is_base) in [(BASELINE_CANDIDATE_ID, true), ("cand-better", false)] {
                    let req = TrialRequest {
                        run_id: plan.run_id.clone(),
                        shard_id: "shard-0-X64".to_owned(),
                        candidate_id: cid.to_owned(),
                        is_baseline: is_base,
                        scenario_name: scen.to_owned(),
                        regime,
                        offered_rps: 5_000.0,
                        duration: Duration::from_secs(1),
                        warmup: Duration::from_millis(100),
                        pair_index: Some(pair_index),
                        ab_order: Some(order),
                        profile: None,
                        sysctls: BTreeMap::new(),
                        qdisc: "fq".to_owned(),
                        expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
                        sysctls_materialized: false,
                        knobs: BTreeMap::from([(
                            "tokio.main.event_interval".to_owned(),
                            KnobValue::Int(31),
                        )]),
                    };
                    let rec = reg_exec.execute_trial(&harness, &req).unwrap();
                    append_trial_jsonl(&reg_jsonl, &rec).unwrap();
                }
            }
        }
    }

    let mut emit_reg_out = Vec::new();
    let mut emit_reg_err = Vec::new();
    let reg_cli_res = run_with_args(
        [
            "cargo-tokio-tune",
            "emit",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--service",
            "api-server",
            "--confirm-dir",
            reg_confirm_dir.to_str().unwrap(),
            "--profile",
            committed_path.to_str().unwrap(),
            "--out-dir",
            reg_out_dir.to_str().unwrap(),
        ],
        &mut emit_reg_out,
        &mut emit_reg_err,
    );
    assert!(
        matches!(reg_cli_res, Err(CliError::VerifyFailed { .. })),
        "emit --mode verify MUST exit non-zero on regression even when a decoy winning candidate is present: {reg_cli_res:?}"
    );
    let reg_report = EmitReport::from_file(&reg_out_dir.join("emit-report.json")).unwrap();
    assert!(!reg_report.overall_passed);
    let intel_rep = &reg_report.per_class[&fp_intel().class_id()];
    assert_eq!(intel_rep.verdict, ClassVerdict::Regressed);
    assert_eq!(intel_rep.selected_candidate_id, COMMITTED_CANDIDATE_ID);
    assert!(
        reg_report
            .notes
            .iter()
            .any(|n| n.contains("ignored non-committed candidate") && n.contains("cand-better"))
    );
    assert!(
        !reg_out_dir.join("profile.toml").exists(),
        "verify mode must NEVER emit a replacement profile.toml"
    );
    assert!(
        !reg_out_dir.join("sysctl").exists(),
        "verify mode must NEVER emit a replacement sysctl/ bundle"
    );
    assert_eq!(
        fs::read(&committed_path).unwrap(),
        committed_bytes_before,
        "committed profile.toml must remain completely untouched"
    );

    // Sub-case C: §7.2 coherence failure on committed profile fails `verify`!
    let mut coh_opts = EmitOptions::new(PipelineMode::Verify, "api-server");
    coh_opts.confirm_dir = Some(pass_confirm_dir);
    coh_opts.profile_path = Some(committed_path);
    coh_opts.host_caps = HostKernelCaps {
        live_rmem_max: Some(64 * 1024), // Far below socket.quic_udp recv_buffer = bdp (~10 MB)
        live_wmem_max: Some(64 * 1024),
        enforce_live_buffer_limits: true,
        ..HostKernelCaps::default()
    };
    let coh_outcome = run_emit(&harness, &plan, &coh_opts).unwrap();
    assert!(!coh_outcome.report.overall_passed);
    assert!(coh_outcome.emitted_profile.is_none());
    assert_eq!(
        coh_outcome.report.per_class[&fp_intel().class_id()].verdict,
        ClassVerdict::CoherenceFailed
    );
    assert!(
        !coh_outcome.report.per_class[&fp_intel().class_id()]
            .coherence_errors
            .is_empty()
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 4. Integrity, mode separation, dry-run, and symlink-safety negative tests
// ============================================================================

#[test]
fn pipeline_security_integrity_mode_mismatch_and_dry_run_checks() {
    let dir = temp_dir("security-checks");
    let cfg_path = dir.join("tokio-tune.toml");
    let committed_path = dir.join("profile.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    fs::write(&committed_path, SAMPLE_COMMITTED_PROFILE).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    // Build verify plan pinning SHA-256 of `committed_path`.
    let verify_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "sec-run-1".to_owned(),
            shards: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(committed_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let verify_plan_path = dir.join("verify-plan.json");
    verify_plan.write_to_file(&verify_plan_path).unwrap();

    // 1. Tampering committed `profile.toml` after `plan` fails SHA-256 integrity!
    fs::write(
        &committed_path,
        format!("{SAMPLE_COMMITTED_PROFILE}\n# tampered\n"),
    )
    .unwrap();
    let mut exec = SyntheticExecutor::new(fp_intel(), SyntheticProfile::VerifyPass);
    let tamper_err = run_confirm(
        &harness,
        &verify_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 2,
            profile_path: Some(committed_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            ..ConfirmOptions::default()
        },
        &mut exec,
    );
    assert!(
        matches!(tamper_err, Err(PipelineError::Integrity { .. })),
        "tampered committed profile must fail SHA-256 check: {tamper_err:?}"
    );
    // Restore original bytes.
    fs::write(&committed_path, SAMPLE_COMMITTED_PROFILE).unwrap();

    // 2. Mode mismatch (`emit --mode tune` on a `verify` plan) fails closed.
    let mut emit_mismatch = EmitOptions::new(PipelineMode::Tune, "api-server");
    emit_mismatch.profile_path = Some(committed_path.clone());
    assert!(matches!(
        run_emit(&harness, &verify_plan, &emit_mismatch),
        Err(PipelineError::ModeViolation { .. })
    ));

    // 3. Stale `run_id` and spoofed `host_class` in JSONL fail closed with Integrity.
    let bad_dir = dir.join("bad-confirm");
    fs::create_dir_all(&bad_dir).unwrap();
    let bad_run_file = bad_dir.join("confirm-0-X64.jsonl");
    let mut rec = exec
        .execute_trial(
            &harness,
            &TrialRequest {
                run_id: "wrong-run-id".to_owned(),
                shard_id: "shard-0-X64".to_owned(),
                candidate_id: BASELINE_CANDIDATE_ID.to_owned(),
                is_baseline: true,
                scenario_name: "lan".to_owned(),
                regime: Regime::Idle,
                offered_rps: 500.0,
                duration: Duration::from_secs(1),
                warmup: Duration::from_millis(100),
                pair_index: Some(0),
                ab_order: Some(AbOrder::Ab),
                profile: None,
                sysctls: BTreeMap::new(),
                qdisc: "fq".to_owned(),
                expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
                sysctls_materialized: false,
                knobs: BTreeMap::new(),
            },
        )
        .unwrap();
    append_trial_jsonl(&bad_run_file, &rec).unwrap();
    let mut emit_bad = EmitOptions::new(PipelineMode::Verify, "api-server");
    emit_bad.confirm_dir = Some(bad_dir.clone());
    emit_bad.profile_path = Some(committed_path.clone());
    assert!(matches!(
        run_emit(&harness, &verify_plan, &emit_bad),
        Err(PipelineError::Integrity { .. })
    ));

    // Spoofed `host_class` != `host_fingerprint.class_id()`.
    fs::remove_file(&bad_run_file).unwrap();
    rec.run_id = verify_plan.run_id.clone();
    rec.host_class = "spoofed-host-class".to_owned();
    append_trial_jsonl(&bad_run_file, &rec).unwrap();
    assert!(matches!(
        run_emit(&harness, &verify_plan, &emit_bad),
        Err(PipelineError::Integrity { .. })
    ));

    // Duplicate `(shard_id, pair_index)` within the same shard fails closed.
    fs::remove_file(&bad_run_file).unwrap();
    rec.host_class = rec.host_fingerprint.class_id();
    append_trial_jsonl(&bad_run_file, &rec).unwrap();
    append_trial_jsonl(&bad_run_file, &rec).unwrap();
    assert!(matches!(
        run_emit(&harness, &verify_plan, &emit_bad),
        Err(PipelineError::Integrity { .. })
    ));

    // 4. Path traversal in `--service` fails closed.
    let mut bad_svc = EmitOptions::new(PipelineMode::Verify, "../escape");
    bad_svc.profile_path = Some(committed_path.clone());
    assert!(matches!(
        run_emit(&harness, &verify_plan, &bad_svc),
        Err(PipelineError::InvalidInput { .. })
    ));

    // 5. CLI `explore --dry-run` and `confirm --dry-run` validate cleanly offline.
    let tune_plan_path = dir.join("tune-plan.json");
    let tune_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "dry-run-1".to_owned(),
            shards: 2,
            points: Some(4),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(committed_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    tune_plan.write_to_file(&tune_plan_path).unwrap();

    let mut dry_out = Vec::new();
    let mut dry_err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "explore",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            tune_plan_path.to_str().unwrap(),
            "--shard",
            "0",
            "--runner-arch",
            "X64",
            "--dry-run",
        ],
        &mut dry_out,
        &mut dry_err,
    )
    .unwrap();
    let dry_exp_json: serde_json::Value = serde_json::from_slice(&dry_out).unwrap();
    assert_eq!(dry_exp_json["dry_run"], true);
    assert_eq!(dry_exp_json["stage"], "explore");
    assert_eq!(dry_exp_json["out"], "trials-0-X64.jsonl");

    dry_out.clear();
    dry_err.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "confirm",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            verify_plan_path.to_str().unwrap(),
            "--shard",
            "0",
            "--runner-arch",
            "X64",
            "--dry-run",
        ],
        &mut dry_out,
        &mut dry_err,
    )
    .unwrap();
    let dry_conf_json: serde_json::Value = serde_json::from_slice(&dry_out).unwrap();
    assert_eq!(dry_conf_json["dry_run"], true);
    assert_eq!(dry_conf_json["stage"], "confirm");
    assert_eq!(dry_conf_json["mode"], "verify");
    assert_eq!(dry_conf_json["out"], "confirm-0-X64.jsonl");

    // 6. Symlink ancestor on `--out` fails closed (`plan.write_to_file`).
    #[cfg(unix)]
    {
        let victim_dir = dir.join("victim");
        fs::create_dir_all(&victim_dir).unwrap();
        let sym = dir.join("sym_out");
        std::os::unix::fs::symlink(&victim_dir, &sym).unwrap();
        assert!(tune_plan.write_to_file(&sym.join("plan.json")).is_err());
        assert!(!victim_dir.join("plan.json").exists());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_mode_plan_without_profile_and_confirm_with_fit_fail_closed() {
    let dir = temp_dir("verify-neg");
    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    // `plan --mode verify` without `--profile` MUST fail.
    assert!(build_plan(&harness, &PlanOptions::default()).is_err());

    // `plan --mode tune` with duplicate runners fails.
    assert!(
        build_plan(
            &harness,
            &PlanOptions {
                mode: PipelineMode::Tune,
                runners: vec!["ubuntu-24.04".to_owned(), "ubuntu-24.04".to_owned()],
                ..PlanOptions::default()
            }
        )
        .is_err()
    );

    // `confirm` in `verify` mode rejecting `--fit` via CLI.
    let committed = dir.join("profile.toml");
    fs::write(&committed, SAMPLE_COMMITTED_PROFILE).unwrap();
    let plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            profile_path: Some(committed),
            shards: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let plan_path = dir.join("plan.json");
    plan.write_to_file(&plan_path).unwrap();
    let fake_fit = dir.join("fit.json");
    fs::write(&fake_fit, "{}").unwrap();

    let mut out = Vec::new();
    let mut err = Vec::new();
    let res = run_with_args(
        [
            "cargo-tokio-tune",
            "confirm",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--fit",
            fake_fit.to_str().unwrap(),
            "--shard",
            "0",
            "--dry-run",
        ],
        &mut out,
        &mut err,
    );
    assert!(matches!(
        res,
        Err(CliError::Pipeline(PipelineError::ModeViolation { .. }))
    ));

    // Checking `Path::new` helper usage avoids unused import.
    assert!(Path::new(&plan_path).exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sobol_edge_cases_and_all_family_when_overrides() {
    let base = Profile::from_toml_str(SAMPLE_COMMITTED_PROFILE).unwrap();

    // Float range (non-integer bounds) + sysctl integer range.
    let float_dim = SearchDimension {
        key: "custom.sec.ratio".to_owned(),
        domain: KnobDomain::Range(RangeDomain {
            range: [0.5, 2.5],
            log: false,
            step: None,
        }),
    };
    let mapped_float = map_unit_to_knob(&float_dim, 0.5);
    assert!(matches!(mapped_float, KnobValue::Float(v) if (v - 1.5).abs() < 1e-6));

    let sysctl_dim = SearchDimension {
        key: "sysctl.net.core.netdev_budget".to_owned(),
        domain: KnobDomain::Range(RangeDomain {
            range: [300.0, 900.0],
            log: false,
            step: Some(150.0),
        }),
    };
    assert_eq!(map_unit_to_knob(&sysctl_dim, 0.5), KnobValue::Int(600));

    // flatten_search_space across all 6 families.
    let mut space = cargo_tokio_tune::harness_config::SearchSpaceConfig::default();
    let choice = KnobDomain::Categorical(vec![KnobValue::Bool(true)]);
    space
        .tokio
        .entry("main".to_owned())
        .or_default()
        .insert("disable_lifo_slot".to_owned(), choice.clone());
    space
        .quinn
        .entry("public".to_owned())
        .or_default()
        .insert("mtu_discovery".to_owned(), choice.clone());
    space
        .h2
        .entry("grpc".to_owned())
        .or_default()
        .insert("tcp_nodelay".to_owned(), choice.clone());
    space
        .http1
        .entry("rest".to_owned())
        .or_default()
        .insert("tcp_nodelay".to_owned(), choice.clone());
    space
        .socket
        .entry("quic_udp".to_owned())
        .or_default()
        .insert("reuse_port".to_owned(), choice.clone());
    space
        .sysctl
        .insert("net.ipv4.tcp_autocorking".to_owned(), choice);
    assert_eq!(flatten_search_space(&space).len(), 6);

    // `ack_frequency = "off"`, `global_queue_interval = "auto"`, `congestion = "cubic"`,
    // integer ByteExpr/ByteSize, and Bool/Float sysctl conversion.
    let valid_edge_knobs = BTreeMap::from([
        (
            "tokio.main.global_queue_interval".to_owned(),
            KnobValue::String("auto".to_owned()),
        ),
        (
            "tokio.main.worker_threads".to_owned(),
            KnobValue::String("cgroup".to_owned()),
        ),
        (
            "quinn.public.congestion".to_owned(),
            KnobValue::String("cubic".to_owned()),
        ),
        (
            "quinn.public.ack_frequency".to_owned(),
            KnobValue::String("off".to_owned()),
        ),
        (
            "quinn.public.receive_window".to_owned(),
            KnobValue::Int(4 * 1024 * 1024),
        ),
        ("http1.rest.max_buf_size".to_owned(), KnobValue::Int(65_536)),
        (
            "sysctl.net.ipv4.tcp_slow_start_after_idle".to_owned(),
            KnobValue::Bool(false),
        ),
        (
            "sysctl.net.ipv4.tcp_autocorking".to_owned(),
            KnobValue::Bool(true),
        ),
        (
            "sysctl.net.ipv4.tcp_congestion_control".to_owned(),
            KnobValue::String("bbr".to_owned()),
        ),
        (
            "sysctl.net.core.netdev_budget".to_owned(),
            KnobValue::Int(600),
        ),
    ]);
    let mat = apply_knobs_to_profile(&base, &valid_edge_knobs).unwrap();
    assert_eq!(
        mat.sysctls
            .get("net.ipv4.tcp_slow_start_after_idle")
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(
        mat.sysctls
            .get("net.ipv4.tcp_autocorking")
            .map(String::as_str),
        Some("1")
    );

    // Exhaustive error branches for knob parsing, sysctl allowlist, & unknown knob names.
    let invalid_cases: Vec<(&str, KnobValue)> = vec![
        (
            "sysctl.kernel.modprobe",
            KnobValue::String("/tmp/tt-helper".to_owned()),
        ),
        (
            "sysctl.kernel.core_pattern",
            KnobValue::String("|/tmp/pwn".to_owned()),
        ),
        ("sysctl.net.core.rmem_default", KnobValue::Int(262_144)),
        ("sysctl.net.core.default_qdisc", KnobValue::Int(1)),
        (
            "sysctl.net.core.default_qdisc",
            KnobValue::String("fq; rm -rf /".to_owned()),
        ),
        ("sysctl.net.ipv4.tcp_congestion_control", KnobValue::Int(1)),
        (
            "sysctl.net.ipv4.tcp_congestion_control",
            KnobValue::String("BBR BAD".to_owned()),
        ),
        (
            "sysctl.net.ipv4.tcp_slow_start_after_idle",
            KnobValue::Int(2),
        ),
        (
            "sysctl.net.core.busy_poll",
            KnobValue::Table(BTreeMap::new()),
        ),
        ("tokio.main.disable_lifo_slot", KnobValue::Int(1)),
        ("tokio.main.event_interval", KnobValue::Int(-1)),
        ("tokio.main.event_interval", KnobValue::Int(i64::MAX)),
        ("quinn.public.initial_mtu", KnobValue::Int(100_000)),
        ("tokio.main.max_blocking_threads", KnobValue::Int(-5)),
        ("tokio.main.worker_threads", KnobValue::Bool(true)),
        (
            "tokio.main.worker_threads",
            KnobValue::String("???".to_owned()),
        ),
        ("quinn.public.receive_window", KnobValue::Bool(false)),
        (
            "quinn.public.receive_window",
            KnobValue::String("not-a-byte-expr".to_owned()),
        ),
        ("http1.rest.max_buf_size", KnobValue::Bool(true)),
        (
            "http1.rest.max_buf_size",
            KnobValue::String("bad-size".to_owned()),
        ),
        ("quinn.public.initial_rtt", KnobValue::Int(50)),
        (
            "quinn.public.initial_rtt",
            KnobValue::String("bad-dur".to_owned()),
        ),
        ("tokio.main.global_queue_interval", KnobValue::Bool(false)),
        (
            "quinn.public.congestion",
            KnobValue::String("reno_unknown".to_owned()),
        ),
        ("quinn.public.congestion", KnobValue::Int(1)),
        ("quinn.public.ack_frequency", KnobValue::Int(2)),
        (
            "quinn.public.ack_frequency",
            KnobValue::Table(BTreeMap::new()),
        ),
        (
            "quinn.public.ack_frequency",
            KnobValue::Table(BTreeMap::from([(
                "ack_eliciting_threshold".to_owned(),
                KnobValue::Int(2),
            )])),
        ),
        ("tokio.main.unknown_knob", KnobValue::Int(1)),
        ("quinn.public.unknown_knob", KnobValue::Int(1)),
        ("h2.grpc.unknown_knob", KnobValue::Int(1)),
        ("http1.rest.unknown_knob", KnobValue::Int(1)),
        ("socket.quic_udp.unknown_knob", KnobValue::Int(1)),
    ];
    for (k, v) in invalid_cases {
        let m = BTreeMap::from([(k.to_owned(), v)]);
        assert!(
            apply_knobs_to_profile(&base, &m).is_err(),
            "expected error for invalid knob {k}"
        );
    }

    // Empty adopted map synthesizes valid base profile cleanly.
    let empty_synth =
        synthesize_emitted_profile(&base, &BTreeMap::new(), true, tokio_tune::Meta::default())
            .unwrap();
    assert_eq!(empty_synth.schema_version, 2);

    // Divergent overrides across ALL 5 families (`tokio`, `quinn`, `h2`, `http1`, `socket`).
    let intel = fp_intel();
    let amd = fp_amd();
    let mut adopted = BTreeMap::new();
    adopted.insert(
        intel.class_id(),
        (
            intel.clone(),
            BTreeMap::from([
                ("tokio.main.event_interval".to_owned(), KnobValue::Int(31)),
                (
                    "quinn.public.congestion".to_owned(),
                    KnobValue::String("bbr".to_owned()),
                ),
                (
                    "h2.grpc.max_concurrent_streams".to_owned(),
                    KnobValue::Int(128),
                ),
                ("http1.rest.tcp_nodelay".to_owned(), KnobValue::Bool(true)),
                (
                    "socket.quic_udp.recv_buffer".to_owned(),
                    KnobValue::String("bdp * 2".to_owned()),
                ),
            ]),
        ),
    );
    adopted.insert(
        amd.class_id(),
        (
            amd.clone(),
            BTreeMap::from([
                ("tokio.main.event_interval".to_owned(), KnobValue::Int(127)),
                (
                    "quinn.public.congestion".to_owned(),
                    KnobValue::String("cubic".to_owned()),
                ),
                (
                    "h2.grpc.max_concurrent_streams".to_owned(),
                    KnobValue::Int(512),
                ),
                ("http1.rest.tcp_nodelay".to_owned(), KnobValue::Bool(false)),
                (
                    "socket.quic_udp.recv_buffer".to_owned(),
                    KnobValue::String("bdp".to_owned()),
                ),
            ]),
        ),
    );
    let synth =
        synthesize_emitted_profile(&base, &adopted, true, tokio_tune::Meta::default()).unwrap();
    let intel_res = synth.resolve(&intel).unwrap();
    let amd_res = synth.resolve(&amd).unwrap();
    assert_eq!(intel_res.runtime["main"].event_interval, Some(31));
    assert_eq!(amd_res.runtime["main"].event_interval, Some(127));
    assert_eq!(intel_res.h2["grpc"].max_concurrent_streams, Some(128));
    assert_eq!(amd_res.h2["grpc"].max_concurrent_streams, Some(512));
    assert_eq!(intel_res.http1["rest"].tcp_nodelay, Some(true));
    assert_eq!(amd_res.http1["rest"].tcp_nodelay, Some(false));
    assert!(
        intel_res.socket["quic_udp"]
            .recv_buffer
            .as_ref()
            .unwrap()
            .value
            .effective
            > amd_res.socket["quic_udp"]
                .recv_buffer
                .as_ref()
                .unwrap()
                .value
                .effective
    );
}

#[test]
fn stages_searched_sysctls_multi_class_floors_global_fallback_and_guards() {
    let dir = temp_dir("stages-deep");
    let cfg_path = dir.join("tokio-tune.toml");
    let base_profile_path = dir.join("profile.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    fs::write(&base_profile_path, SAMPLE_COMMITTED_PROFILE).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    // 1. Validate build_plan error paths (shards=0, min_shards=0, top_k=0, confirm_shards=0).
    for bad_opts in [
        PlanOptions {
            shards: 0,
            ..PlanOptions::default()
        },
        PlanOptions {
            min_shards_per_class: 0,
            ..PlanOptions::default()
        },
        PlanOptions {
            top_k: 0,
            ..PlanOptions::default()
        },
        PlanOptions {
            mode: PipelineMode::Tune,
            confirm_shards: Some(0),
            ..PlanOptions::default()
        },
        PlanOptions {
            mode: PipelineMode::Verify,
            profile_path: Some(base_profile_path.clone()),
            confirm_shards: Some(0),
            ..PlanOptions::default()
        },
    ] {
        assert!(build_plan(&harness, &bad_opts).is_err());
    }

    // 2. Build tune plan + test run_explore/run_confirm timing & shard error paths.
    let mut plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "deep-run-1".to_owned(),
            min_shards_per_class: 1,
            shards: 1,
            confirm_shards: Some(2),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(base_profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let mut dummy_exec = SyntheticExecutor::new(fp_intel(), SyntheticProfile::TuneMultiClass);
    assert!(
        run_explore(
            &harness,
            &plan,
            &ExploreOptions {
                duration: Duration::ZERO,
                ..ExploreOptions::default()
            },
            &mut dummy_exec,
        )
        .is_err()
    );
    assert!(
        run_explore(
            &harness,
            &plan,
            &ExploreOptions {
                initial_rate_rps: 0.0,
                ..ExploreOptions::default()
            },
            &mut dummy_exec,
        )
        .is_err()
    );
    assert!(
        run_explore(
            &harness,
            &plan,
            &ExploreOptions {
                initial_rate_rps: 5000.0,
                max_rate_rps: 1000.0,
                ..ExploreOptions::default()
            },
            &mut dummy_exec,
        )
        .is_err()
    );
    assert!(
        run_explore(
            &harness,
            &plan,
            &ExploreOptions {
                shard: 9,
                ..ExploreOptions::default()
            },
            &mut dummy_exec,
        )
        .is_err()
    );
    assert!(
        run_confirm(
            &harness,
            &plan,
            None,
            &ConfirmOptions::default(),
            &mut dummy_exec,
        )
        .is_err()
    );
    assert!(
        run_confirm(
            &harness,
            &plan,
            None,
            &ConfirmOptions {
                replicates: 0,
                ..ConfirmOptions::default()
            },
            &mut dummy_exec,
        )
        .is_err()
    );

    // 3. Test `run_fit` network-health & overload guard failures + multi-delta aggregation.
    let trials_dir = dir.join("trials-guard");
    fs::create_dir_all(&trials_dir).unwrap();
    let trials_file = trials_dir.join("trials-0-X64.jsonl");
    let intel = fp_intel();
    let plan_run_id = plan.run_id.clone();
    let make_rec = |fp: &HostFingerprint,
                    shard: &str,
                    cand_id: &str,
                    is_base: bool,
                    scen: &str,
                    regime: Regime,
                    pair_index: Option<usize>,
                    ab_order: Option<AbOrder>,
                    p99_ns: u64,
                    goodput: f64,
                    udp_err: u64,
                    knobs: BTreeMap<String, KnobValue>| TrialRecord {
        schema_version: TRIAL_SCHEMA_VERSION,
        run_id: plan_run_id.clone(),
        shard_id: shard.to_owned(),
        candidate_id: cand_id.to_owned(),
        is_baseline: is_base,
        host_class: fp.class_id(),
        host_fingerprint: fp.clone(),
        host_page_size_bytes: Some(4096),
        scenario: scen.to_owned(),
        regime,
        pair_index,
        ab_order,
        offered_rps: 5_000.0,
        goodput_rps: goodput,
        error_rate: 0.0,
        latency: LatencyPercentiles {
            p50_ns: p99_ns / 2,
            p90_ns: p99_ns * 8 / 10,
            p95_ns: p99_ns * 9 / 10,
            p99_ns,
            p999_ns: p99_ns + 500_000,
            max_ns: p99_ns + 1_000_000,
        },
        server_cpu_secs: Some(1.0),
        host_steal_pct: None,
        completed_requests: 10_000,
        server_netns: Some(clean_netns_delta(0, udp_err)),
        client_netns: Some(clean_netns_delta(0, 0)),
        server_qdisc: Some(TrialQdiscProof {
            qdisc: match knobs.get("sysctl.net.core.default_qdisc") {
                Some(KnobValue::String(q)) => q.clone(),
                _ => "fq".to_owned(),
            },
            verified_active: true,
            observed_packets: 256,
        }),
        client_qdisc: Some(TrialQdiscProof {
            qdisc: match knobs.get("sysctl.net.core.default_qdisc") {
                Some(KnobValue::String(q)) => q.clone(),
                _ => "fq".to_owned(),
            },
            verified_active: true,
            observed_packets: 256,
        }),
        ebpf_cid_evidence: None,
        knobs,
        status: TrialStatus::Valid,
        timestamp_unix_ms: 1_700_000_000_000,
    };

    let good_knobs = BTreeMap::from([("tokio.main.event_interval".to_owned(), KnobValue::Int(31))]);
    let bad_knobs = BTreeMap::new();
    authorize_synthetic_candidates(
        &mut plan,
        &dir.join("fit-seed.json"),
        &[
            (&intel, "cand-000", &good_knobs),
            (&intel, "cand-bad", &bad_knobs),
        ],
    );
    for scen in ["lan", "cross_region"] {
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            // Baseline + good candidate + broken candidate (UDP errors + overload collapse + low-load regression)
            append_trial_jsonl(
                &trials_file,
                &make_rec(
                    &intel,
                    "shard-0-X64",
                    BASELINE_CANDIDATE_ID,
                    true,
                    scen,
                    regime,
                    None,
                    None,
                    20_000_000,
                    5_000.0,
                    0,
                    BTreeMap::new(),
                ),
            )
            .unwrap();
            append_trial_jsonl(
                &trials_file,
                &make_rec(
                    &intel,
                    "shard-0-X64",
                    "cand-000",
                    false,
                    scen,
                    regime,
                    None,
                    None,
                    if regime == Regime::Peak {
                        15_000_000
                    } else {
                        20_000_000
                    },
                    5_000.0,
                    0,
                    good_knobs.clone(),
                ),
            )
            .unwrap();
            let mut bad_rec = make_rec(
                &intel,
                "shard-0-X64",
                "cand-bad",
                false,
                scen,
                regime,
                None,
                None,
                if matches!(regime, Regime::Idle | Regime::Moderate) {
                    25_000_000
                } else {
                    18_000_000
                },
                if regime == Regime::Overload {
                    1_500.0
                } else {
                    5_000.0
                },
                if regime == Regime::Peak { 12 } else { 0 },
                bad_knobs.clone(),
            );
            if let Some(ref mut sn) = bad_rec.server_netns {
                sn.missing_counters.push("TcpExtFake".to_owned());
                sn.regressed_counters.push("UdpInErrors".to_owned());
                sn.parse_errors.push("synthetic warning".to_owned());
            }
            // Write two records for cand-bad to exercise multi-delta aggregation.
            append_trial_jsonl(&trials_file, &bad_rec).unwrap();
            append_trial_jsonl(&trials_file, &bad_rec).unwrap();
        }
    }

    let fit = run_fit(
        &harness,
        &plan,
        &FitOptions {
            trials_dir: Some(trials_dir),
            ..FitOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        fit.per_class[&intel.class_id()].top_k[0]
            .candidate
            .candidate_id,
        "cand-000"
    );
    assert!(
        fit.per_class[&intel.class_id()]
            .rejected
            .iter()
            .any(|r| r.candidate_id == "cand-bad")
    );

    // 4. `run_confirm` on an unseen class (ARM64) falls back to `fit.global_top_k`.
    let mut arm_exec = SyntheticExecutor::new(fp_arm(), SyntheticProfile::TuneMultiClass);
    let arm_conf = run_confirm(
        &harness,
        &plan,
        Some(&fit),
        &ConfirmOptions {
            shard: 0,
            runner_arch: "ARM64".to_owned(),
            replicates: 2,
            profile_path: Some(base_profile_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            ..ConfirmOptions::default()
        },
        &mut arm_exec,
    )
    .unwrap();
    assert!(arm_conf.used_global_fallback);
    assert_eq!(arm_conf.evaluated_candidates, vec!["cand-000".to_owned()]);

    // 5. `run_emit` `tune` mode with ALL 9 searched sysctls + divergent multi-class
    //    `socket.quic_udp.{recv,send}_buffer` verifying merged worst-case ceilings in 99-svc.conf!
    let all_sys_dir = dir.join("confirm-all-sys");
    let all_sys_out = dir.join("bundle-all-sys");
    fs::create_dir_all(&all_sys_dir).unwrap();
    let shared_sysctls = BTreeMap::from([
        (
            "sysctl.net.core.default_qdisc".to_owned(),
            KnobValue::String("fq".to_owned()),
        ),
        (
            "sysctl.net.ipv4.tcp_congestion_control".to_owned(),
            KnobValue::String("cubic".to_owned()),
        ),
        (
            "sysctl.net.ipv4.tcp_notsent_lowat".to_owned(),
            KnobValue::Int(131_072),
        ),
        (
            "sysctl.net.ipv4.tcp_slow_start_after_idle".to_owned(),
            KnobValue::Bool(false),
        ),
        (
            "sysctl.net.ipv4.tcp_autocorking".to_owned(),
            KnobValue::Bool(true),
        ),
        ("sysctl.net.core.busy_poll".to_owned(), KnobValue::Int(0)),
        ("sysctl.net.core.busy_read".to_owned(), KnobValue::Int(0)),
        (
            "sysctl.net.core.netdev_max_backlog".to_owned(),
            KnobValue::Int(8192),
        ),
        (
            "sysctl.net.core.netdev_budget".to_owned(),
            KnobValue::Int(600),
        ),
    ]);
    let mut intel_knobs = shared_sysctls.clone();
    intel_knobs.insert(
        "socket.quic_udp.recv_buffer".to_owned(),
        KnobValue::String("bdp * 2".to_owned()),
    );
    intel_knobs.insert(
        "socket.quic_udp.send_buffer".to_owned(),
        KnobValue::String("bdp".to_owned()),
    );
    let mut amd_knobs = shared_sysctls;
    amd_knobs.insert(
        "socket.quic_udp.recv_buffer".to_owned(),
        KnobValue::String("bdp".to_owned()),
    );
    amd_knobs.insert(
        "socket.quic_udp.send_buffer".to_owned(),
        KnobValue::String("bdp * 2".to_owned()),
    );

    let amd = fp_amd();
    let all_sys_fit_path = dir.join("fit-all-sys.json");
    authorize_synthetic_candidates(
        &mut plan,
        &all_sys_fit_path,
        &[
            (&intel, "cand-all-sys-intel", &intel_knobs),
            (&amd, "cand-all-sys-amd", &amd_knobs),
        ],
    );
    for (shard_idx, fp, cand_id, knobs) in [
        (0usize, &intel, "cand-all-sys-intel", &intel_knobs),
        (1usize, &amd, "cand-all-sys-amd", &amd_knobs),
    ] {
        let fpath = all_sys_dir.join(format!("confirm-{shard_idx}-X64.jsonl"));
        let sid = format!("shard-{shard_idx}-X64");
        for scen in ["lan", "cross_region"] {
            for rep in 0..4usize {
                let order = if rep % 2 == 0 {
                    AbOrder::Ab
                } else {
                    AbOrder::Ba
                };
                let jitter = (rep as u64) * 10_000;
                for regime in [
                    Regime::Idle,
                    Regime::Moderate,
                    Regime::Peak,
                    Regime::Overload,
                ] {
                    append_trial_jsonl(
                        &fpath,
                        &make_rec(
                            fp,
                            &sid,
                            BASELINE_CANDIDATE_ID,
                            true,
                            scen,
                            regime,
                            Some(rep),
                            Some(order),
                            20_000_000 + jitter,
                            5_000.0,
                            0,
                            BTreeMap::new(),
                        ),
                    )
                    .unwrap();
                    append_trial_jsonl(
                        &fpath,
                        &make_rec(
                            fp,
                            &sid,
                            cand_id,
                            false,
                            scen,
                            regime,
                            Some(rep),
                            Some(order),
                            if regime == Regime::Peak {
                                14_000_000 + jitter
                            } else {
                                20_000_000 + jitter
                            },
                            5_000.0,
                            0,
                            knobs.clone(),
                        ),
                    )
                    .unwrap();
                }
            }
        }
    }

    let mut emit_opts = EmitOptions::new(PipelineMode::Tune, "edge-gw");
    emit_opts.confirm_dir = Some(all_sys_dir.clone());
    emit_opts.fit_path = Some(all_sys_fit_path.clone());
    emit_opts.profile_path = Some(base_profile_path.clone());
    emit_opts.out_dir = Some(all_sys_out.clone());
    let emit_out = run_emit(&harness, &plan, &emit_opts).unwrap();
    assert!(emit_out.report.overall_passed);
    let conf_text = fs::read_to_string(all_sys_out.join("sysctl/99-edge-gw.conf")).unwrap();
    assert!(conf_text.contains("net.core.default_qdisc = fq"));
    assert!(conf_text.contains("net.ipv4.tcp_congestion_control = cubic"));
    assert!(conf_text.contains("net.ipv4.tcp_notsent_lowat = 131072"));
    assert!(conf_text.contains("net.ipv4.tcp_slow_start_after_idle = 0"));
    assert!(conf_text.contains("net.ipv4.tcp_autocorking = 1"));
    assert!(conf_text.contains("net.core.netdev_max_backlog = 8192"));
    assert!(conf_text.contains("net.core.netdev_budget = 600"));
    // Both rmem_max (from Intel's recv_buffer = bdp * 2) AND wmem_max (from AMD's
    // send_buffer = bdp * 2) must be >= 20_000_000 (2 * 10MB BDP).
    for key in ["net.core.rmem_max", "net.core.wmem_max"] {
        let line = conf_text
            .lines()
            .find(|l| l.starts_with(key))
            .unwrap_or_else(|| panic!("missing {key} in {conf_text}"));
        let val: u64 = line.split('=').nth(1).unwrap().trim().parse().unwrap();
        assert!(
            val >= 20_000_000,
            "{key} must cover max across all host classes, got {val}"
        );
    }

    // 6. Coherence failure in `tune` mode refuses to write bundle files.
    let bad_coh_out = dir.join("bundle-coh-fail");
    let mut coh_opts = EmitOptions::new(PipelineMode::Tune, "edge-gw");
    coh_opts.confirm_dir = Some(all_sys_dir.clone());
    coh_opts.fit_path = Some(all_sys_fit_path);
    coh_opts.profile_path = Some(base_profile_path.clone());
    coh_opts.out_dir = Some(bad_coh_out.clone());
    coh_opts.host_caps = HostKernelCaps {
        live_rmem_max: Some(64 * 1024),
        live_wmem_max: Some(64 * 1024),
        enforce_live_buffer_limits: true,
        ..HostKernelCaps::default()
    };
    assert!(run_emit(&harness, &plan, &coh_opts).is_err());
    assert!(!bad_coh_out.join("profile.toml").exists());

    // 7. `InsufficientCoverage` (only 2 pairs < min_pairs=4) + `strict_shards` missing shard + empty confirm error.
    let sparse_dir = dir.join("confirm-sparse");
    fs::create_dir_all(&sparse_dir).unwrap();
    let sparse_fit_path = dir.join("fit-sparse.json");
    authorize_synthetic_candidates(
        &mut plan,
        &sparse_fit_path,
        &[(&intel, "cand-sparse", &good_knobs)],
    );
    let sparse_file = sparse_dir.join("confirm-0-X64.jsonl");
    for scen in ["lan", "cross_region"] {
        for rep in 0..2usize {
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                append_trial_jsonl(
                    &sparse_file,
                    &make_rec(
                        &intel,
                        "shard-0-X64",
                        BASELINE_CANDIDATE_ID,
                        true,
                        scen,
                        regime,
                        Some(rep),
                        Some(AbOrder::Ab),
                        20_000_000,
                        5_000.0,
                        0,
                        BTreeMap::new(),
                    ),
                )
                .unwrap();
                append_trial_jsonl(
                    &sparse_file,
                    &make_rec(
                        &intel,
                        "shard-0-X64",
                        "cand-sparse",
                        false,
                        scen,
                        regime,
                        Some(rep),
                        Some(AbOrder::Ab),
                        16_000_000,
                        5_000.0,
                        0,
                        good_knobs.clone(),
                    ),
                )
                .unwrap();
            }
        }
    }
    let mut strict_emit = EmitOptions::new(PipelineMode::Tune, "edge-gw");
    strict_emit.confirm_dir = Some(sparse_dir.clone());
    strict_emit.fit_path = Some(sparse_fit_path.clone());
    strict_emit.profile_path = Some(base_profile_path.clone());
    strict_emit.strict_shards = true;
    assert!(matches!(
        run_emit(&harness, &plan, &strict_emit),
        Err(PipelineError::MissingShards { .. })
    ));

    strict_emit.strict_shards = false;
    let sparse_outcome = run_emit(&harness, &plan, &strict_emit).unwrap();
    assert_eq!(
        sparse_outcome.report.per_class[&intel.class_id()].verdict,
        ClassVerdict::InsufficientCoverage
    );
    assert!(sparse_outcome.report_markdown.contains("Missing shards"));
    assert!(
        sparse_outcome
            .report_markdown
            .contains("insufficient coverage")
    );

    let empty_dir = dir.join("confirm-empty");
    fs::create_dir_all(&empty_dir).unwrap();
    let mut empty_tune = EmitOptions::new(PipelineMode::Tune, "edge-gw");
    empty_tune.confirm_dir = Some(empty_dir);
    empty_tune.fit_path = Some(sparse_fit_path);
    empty_tune.profile_path = Some(base_profile_path);
    assert!(run_emit(&harness, &plan, &empty_tune).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_pipeline_json_outputs_and_validation_error_paths() {
    let dir = temp_dir("cli-paths");
    let cfg_path = dir.join("tokio-tune.toml");
    let profile_path = dir.join("profile.toml");
    let plan_path = dir.join("plan.json");
    let verify_plan_path = dir.join("verify-plan.json");
    let empty_dir = dir.join("empty");
    fs::create_dir_all(&empty_dir).unwrap();
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    fs::write(&profile_path, SAMPLE_COMMITTED_PROFILE).unwrap();

    // 1. `plan` without `--gha-output` prints pretty JSON manifest.
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "plan",
            "-c",
            cfg_path.to_str().unwrap(),
            "--mode",
            "tune",
            "--shards",
            "1",
            "--points",
            "2",
            "--runner",
            "ubuntu-24.04",
            "--out",
            plan_path.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let parsed_plan: PlanManifest = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed_plan.mode, PipelineMode::Tune);

    // 2. `fit --json` emits full FitResult JSON.
    let fit_path = dir.join("fit.json");
    out.clear();
    err.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "fit",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--trials-dir",
            empty_dir.to_str().unwrap(),
            "--out",
            fit_path.to_str().unwrap(),
            "--json",
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let fit_json: FitResult = serde_json::from_slice(&out).unwrap();
    assert_eq!(fit_json.missing_shards.len(), 1);

    // 3. `plan --mode verify` + `emit --mode verify --json` with empty confirm dir fails with VerifyFailed.
    out.clear();
    err.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "plan",
            "-c",
            cfg_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--shards",
            "1",
            "--runner",
            "ubuntu-24.04",
            "--profile",
            profile_path.to_str().unwrap(),
            "--out",
            verify_plan_path.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    )
    .unwrap();

    out.clear();
    err.clear();
    let verify_empty_res = run_with_args(
        [
            "cargo-tokio-tune",
            "emit",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            verify_plan_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--confirm-dir",
            empty_dir.to_str().unwrap(),
            "--profile",
            profile_path.to_str().unwrap(),
            "--json",
        ],
        &mut out,
        &mut err,
    );
    assert!(matches!(
        verify_empty_res,
        Err(CliError::VerifyFailed { .. })
    ));
    let rep_json: EmitReport = serde_json::from_slice(&out).unwrap();
    assert!(!rep_json.overall_passed);

    // 4. `explore` and `confirm` validation errors (mode violation, out-of-range shard,
    //    zero duration, invalid initial/max rate).
    let bad_cli_invocations: Vec<Vec<&str>> = vec![
        vec![
            "cargo-tokio-tune",
            "explore",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            verify_plan_path.to_str().unwrap(),
            "--shard",
            "0",
            "--dry-run",
        ],
        vec![
            "cargo-tokio-tune",
            "explore",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--shard",
            "9",
            "--dry-run",
        ],
        vec![
            "cargo-tokio-tune",
            "explore",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--shard",
            "0",
            "--duration",
            "0s",
            "--dry-run",
        ],
        vec![
            "cargo-tokio-tune",
            "explore",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--shard",
            "0",
            "--initial-rate",
            "0",
            "--dry-run",
        ],
        vec![
            "cargo-tokio-tune",
            "explore",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--shard",
            "0",
            "--initial-rate",
            "5000",
            "--max-rate",
            "1000",
            "--dry-run",
        ],
        vec![
            "cargo-tokio-tune",
            "confirm",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            verify_plan_path.to_str().unwrap(),
            "--shard",
            "9",
            "--dry-run",
        ],
        // `run --dry-run` privilege-policy error paths via shared `parse_privilege_policy`.
        vec![
            "cargo-tokio-tune",
            "run",
            "-c",
            cfg_path.to_str().unwrap(),
            "--run-as",
            "1000:1000",
            "--allow-root-workload",
            "--dry-run",
        ],
        vec![
            "cargo-tokio-tune",
            "run",
            "-c",
            cfg_path.to_str().unwrap(),
            "--run-as",
            "missing_colon",
            "--dry-run",
        ],
        vec![
            "cargo-tokio-tune",
            "run",
            "-c",
            cfg_path.to_str().unwrap(),
            "--run-as",
            "abc:1000",
            "--dry-run",
        ],
        vec![
            "cargo-tokio-tune",
            "run",
            "-c",
            cfg_path.to_str().unwrap(),
            "--run-as",
            "1000:xyz",
            "--dry-run",
        ],
    ];
    for argv in bad_cli_invocations {
        out.clear();
        err.clear();
        assert!(
            run_with_args(argv.clone(), &mut out, &mut err).is_err(),
            "expected CLI error for {argv:?}"
        );
    }

    // Valid `--run-as 1000:1000` and `--allow-root-workload` on `run --dry-run`.
    for extra in [
        ["--run-as", "1000:1000"].as_slice(),
        &["--allow-root-workload"],
    ] {
        out.clear();
        err.clear();
        let mut argv = vec![
            "cargo-tokio-tune",
            "run",
            "-c",
            cfg_path.to_str().unwrap(),
            "--dry-run",
        ];
        argv.extend_from_slice(extra);
        run_with_args(argv, &mut out, &mut err).unwrap();
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn emit_scopes_knobs_to_adopting_classes_and_preserves_divergent_sysctls() {
    let dir = temp_dir("codex-p1-regressions");
    let cfg_path = dir.join("tokio-tune.toml");
    let base_profile_path = dir.join("base-profile.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    // Base profile intentionally uses cubic + event_interval = 61 so we can prove
    // non-adopting classes (KeepDefaults) NEVER inherit Intel/AMD's adopted bbr / 31.
    fs::write(
        &base_profile_path,
        r#"
schema_version = 2

[network]
target_rtt = "80ms"
target_bandwidth = "1Gbit"

[runtime.main]
event_interval = 61

[socket.quic_udp]
recv_buffer = "bdp"
send_buffer = "bdp"

[quinn.public]
socket = "quic_udp"
congestion = "cubic"
receive_window = "bdp"
"#,
    )
    .unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    let intel = fp_intel();
    let amd = fp_amd();
    let arm = fp_arm();

    let write_class_confirm = |dir: &Path,
                               run_id: &str,
                               shard_idx: usize,
                               arch: &str,
                               fp: &HostFingerprint,
                               cand_id: &str,
                               beats_baseline: bool,
                               knobs: &BTreeMap<String, KnobValue>| {
        let fpath = dir.join(format!("confirm-{shard_idx}-{arch}.jsonl"));
        let sid = format!("shard-{shard_idx}-{arch}");
        for scen in ["lan", "cross_region"] {
            for rep in 0..4usize {
                let order = if rep % 2 == 0 {
                    AbOrder::Ab
                } else {
                    AbOrder::Ba
                };
                let jitter = (rep as u64) * 10_000;
                for regime in [
                    Regime::Idle,
                    Regime::Moderate,
                    Regime::Peak,
                    Regime::Overload,
                ] {
                    let cand_p99 = if regime == Regime::Peak {
                        if beats_baseline {
                            14_000_000 + jitter
                        } else {
                            20_100_000 + jitter
                        }
                    } else {
                        20_000_000 + jitter
                    };
                    for (cid, is_base, p99, rec_knobs) in [
                        (
                            BASELINE_CANDIDATE_ID,
                            true,
                            20_000_000 + jitter,
                            BTreeMap::new(),
                        ),
                        (cand_id, false, cand_p99, knobs.clone()),
                    ] {
                        let rec = TrialRecord {
                            schema_version: TRIAL_SCHEMA_VERSION,
                            run_id: run_id.to_owned(),
                            shard_id: sid.clone(),
                            candidate_id: cid.to_owned(),
                            is_baseline: is_base,
                            host_class: fp.class_id(),
                            host_fingerprint: fp.clone(),
                            host_page_size_bytes: Some(4096),
                            scenario: scen.to_owned(),
                            regime,
                            pair_index: Some(rep),
                            ab_order: Some(order),
                            offered_rps: 5_000.0,
                            goodput_rps: 5_000.0,
                            error_rate: 0.0,
                            latency: LatencyPercentiles {
                                p50_ns: p99 / 2,
                                p90_ns: p99 * 8 / 10,
                                p95_ns: p99 * 9 / 10,
                                p99_ns: p99,
                                p999_ns: p99 + 500_000,
                                max_ns: p99 + 1_000_000,
                            },
                            server_cpu_secs: Some(1.0),
                            host_steal_pct: None,
                            completed_requests: 10_000,
                            server_netns: Some(clean_netns_delta(0, 0)),
                            client_netns: Some(clean_netns_delta(0, 0)),
                            server_qdisc: None,
                            client_qdisc: None,
                            ebpf_cid_evidence: None,
                            knobs: rec_knobs,
                            status: TrialStatus::Valid,
                            timestamp_unix_ms: 1_700_000_000_000,
                        };
                        append_trial_jsonl(&fpath, &rec).unwrap();
                    }
                }
            }
        }
    };

    // Case 1: Intel and AMD BOTH adopt identical `event_interval = 31` +
    // `congestion = "bbr"` + `tcp_notsent_lowat = 131072`, while ARM receives
    // `KeepDefaults`. ARM MUST retain base `event_interval = 61`, `cubic`, and
    // base `99-svc.conf` MUST NOT apply Intel/AMD's searched sysctl to ARM.
    let mut plan_keep_defaults = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "scope-run-1".to_owned(),
            min_shards_per_class: 1,
            shards: 1,
            confirm_shards: Some(2),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned(), "ubuntu-24.04-arm".to_owned()],
            profile_path: Some(base_profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let cdir1 = dir.join("confirm-scope");
    let out1 = dir.join("out-scope");
    fs::create_dir_all(&cdir1).unwrap();
    let shared_winner_knobs = BTreeMap::from([
        ("tokio.main.event_interval".to_owned(), KnobValue::Int(31)),
        (
            "quinn.public.congestion".to_owned(),
            KnobValue::String("bbr".to_owned()),
        ),
        (
            "sysctl.net.ipv4.tcp_notsent_lowat".to_owned(),
            KnobValue::Int(131_072),
        ),
    ]);
    let fit1_path = dir.join("fit-scope-1.json");
    authorize_synthetic_candidates(
        &mut plan_keep_defaults,
        &fit1_path,
        &[
            (&intel, "cand-win", &shared_winner_knobs),
            (&amd, "cand-win", &shared_winner_knobs),
            (&arm, "cand-win", &shared_winner_knobs),
        ],
    );
    write_class_confirm(
        &cdir1,
        &plan_keep_defaults.run_id,
        0,
        "X64",
        &intel,
        "cand-win",
        true,
        &shared_winner_knobs,
    );
    write_class_confirm(
        &cdir1,
        &plan_keep_defaults.run_id,
        1,
        "X64",
        &amd,
        "cand-win",
        true,
        &shared_winner_knobs,
    );
    write_class_confirm(
        &cdir1,
        &plan_keep_defaults.run_id,
        0,
        "ARM64",
        &arm,
        "cand-win",
        false,
        &shared_winner_knobs,
    );
    write_class_confirm(
        &cdir1,
        &plan_keep_defaults.run_id,
        1,
        "ARM64",
        &arm,
        "cand-win",
        false,
        &shared_winner_knobs,
    );

    let mut emit1 = EmitOptions::new(PipelineMode::Tune, "scoped-svc");
    emit1.confirm_dir = Some(cdir1);
    emit1.fit_path = Some(fit1_path);
    emit1.profile_path = Some(base_profile_path.clone());
    emit1.out_dir = Some(out1.clone());
    let res1 = run_emit(&harness, &plan_keep_defaults, &emit1).unwrap();
    assert_eq!(
        res1.report.per_class[&intel.class_id()].verdict,
        ClassVerdict::Adopt
    );
    assert_eq!(
        res1.report.per_class[&amd.class_id()].verdict,
        ClassVerdict::Adopt
    );
    assert_eq!(
        res1.report.per_class[&arm.class_id()].verdict,
        ClassVerdict::KeepDefaults
    );

    let emitted1 = Profile::from_file(out1.join("profile.toml")).unwrap();
    // Base sections resolve to the measured untuned defaults for ARM (`KeepDefaults`)!
    assert_eq!(
        emitted1.resolve(&arm).unwrap().runtime["main"].event_interval,
        None
    );
    assert_eq!(
        emitted1.resolve(&arm).unwrap().quinn["public"].congestion,
        None
    );
    // Adopting classes Intel & AMD both receive their exact-class overrides!
    for adopting in [&intel, &amd] {
        let r = emitted1.resolve(adopting).unwrap();
        assert_eq!(r.runtime["main"].event_interval, Some(31));
        assert_eq!(
            r.quinn["public"].congestion,
            Some(tokio_tune::CongestionControl::Bbr)
        );
        let cls_conf = fs::read_to_string(
            out1.join(format!("sysctl/99-scoped-svc.{}.conf", adopting.class_id())),
        )
        .unwrap();
        assert!(cls_conf.contains("net.ipv4.tcp_notsent_lowat = 131072"));
    }
    let base_conf1 = fs::read_to_string(out1.join("sysctl/99-scoped-svc.conf")).unwrap();
    assert!(!base_conf1.contains("net.ipv4.tcp_notsent_lowat"));

    // Case 2: Divergent searched sysctls across two adopting classes (`bbr` on
    // Intel vs `cubic` on AMD, shared `tcp_notsent_lowat = 131072`). Both
    // divergent CC settings MUST be preserved in class-specific companions AND
    // enforced by per-class §7.2 coherence checks!
    let mut plan_div = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "div-sysctl-1".to_owned(),
            min_shards_per_class: 1,
            shards: 1,
            confirm_shards: Some(2),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(base_profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let cdir2 = dir.join("confirm-divergent");
    let out2 = dir.join("out-divergent");
    fs::create_dir_all(&cdir2).unwrap();
    let intel_div_knobs = BTreeMap::from([
        (
            "sysctl.net.ipv4.tcp_congestion_control".to_owned(),
            KnobValue::String("bbr".to_owned()),
        ),
        (
            "sysctl.net.ipv4.tcp_notsent_lowat".to_owned(),
            KnobValue::Int(131_072),
        ),
    ]);
    let amd_div_knobs = BTreeMap::from([
        (
            "sysctl.net.ipv4.tcp_congestion_control".to_owned(),
            KnobValue::String("cubic".to_owned()),
        ),
        (
            "sysctl.net.ipv4.tcp_notsent_lowat".to_owned(),
            KnobValue::Int(131_072),
        ),
    ]);
    let fit2_path = dir.join("fit-div-2.json");
    authorize_synthetic_candidates(
        &mut plan_div,
        &fit2_path,
        &[
            (&intel, "cand-intel-cc", &intel_div_knobs),
            (&amd, "cand-amd-cc", &amd_div_knobs),
        ],
    );
    write_class_confirm(
        &cdir2,
        &plan_div.run_id,
        0,
        "X64",
        &intel,
        "cand-intel-cc",
        true,
        &intel_div_knobs,
    );
    write_class_confirm(
        &cdir2,
        &plan_div.run_id,
        1,
        "X64",
        &amd,
        "cand-amd-cc",
        true,
        &amd_div_knobs,
    );

    let mut emit2 = EmitOptions::new(PipelineMode::Tune, "div-svc");
    emit2.confirm_dir = Some(cdir2.clone());
    emit2.fit_path = Some(fit2_path.clone());
    emit2.profile_path = Some(base_profile_path.clone());
    emit2.out_dir = Some(out2.clone());
    let res2 = run_emit(&harness, &plan_div, &emit2).unwrap();
    assert!(res2.report.overall_passed);
    let base_conf2 = fs::read_to_string(out2.join("sysctl/99-div-svc.conf")).unwrap();
    assert!(base_conf2.contains("net.ipv4.tcp_notsent_lowat = 131072"));
    assert!(!base_conf2.contains("net.ipv4.tcp_congestion_control"));

    let intel_conf2 =
        fs::read_to_string(out2.join(format!("sysctl/99-div-svc.{}.conf", intel.class_id())))
            .unwrap();
    assert!(intel_conf2.contains("net.ipv4.tcp_congestion_control = bbr"));
    assert!(intel_conf2.contains("net.ipv4.tcp_notsent_lowat = 131072"));

    let amd_conf2 =
        fs::read_to_string(out2.join(format!("sysctl/99-div-svc.{}.conf", amd.class_id())))
            .unwrap();
    assert!(amd_conf2.contains("net.ipv4.tcp_congestion_control = cubic"));
    assert!(amd_conf2.contains("net.ipv4.tcp_notsent_lowat = 131072"));
    assert!(res2.report_markdown.contains("### Notes"));

    // Per-class §7.2 coherence check must fail if `bbr` is unavailable even though
    // `tcp_congestion_control` was divergent across Intel and AMD!
    let mut emit2_coh_fail = EmitOptions::new(PipelineMode::Tune, "div-svc");
    emit2_coh_fail.confirm_dir = Some(cdir2);
    emit2_coh_fail.fit_path = Some(fit2_path);
    emit2_coh_fail.profile_path = Some(base_profile_path.clone());
    emit2_coh_fail.host_caps = HostKernelCaps {
        available_congestion_controls: Some(vec!["cubic".to_owned(), "reno".to_owned()]),
        ..HostKernelCaps::default()
    };
    assert!(run_emit(&harness, &plan_div, &emit2_coh_fail).is_err());

    // Case 3: Unrepresentable adopted `sysctl.*` key fails closed instead of silently dropping!
    let cdir3 = dir.join("confirm-unrep");
    fs::create_dir_all(&cdir3).unwrap();
    let bad_sysctl_knobs = BTreeMap::from([(
        "sysctl.net.ipv4.tcp_unsupported_custom_key".to_owned(),
        KnobValue::Int(42),
    )]);
    let fit3_path = dir.join("fit-unrep-3.json");
    authorize_synthetic_candidates(
        &mut plan_div,
        &fit3_path,
        &[(&intel, "cand-bad-sys", &bad_sysctl_knobs)],
    );
    write_class_confirm(
        &cdir3,
        &plan_div.run_id,
        0,
        "X64",
        &intel,
        "cand-bad-sys",
        true,
        &bad_sysctl_knobs,
    );
    let mut emit3 = EmitOptions::new(PipelineMode::Tune, "div-svc");
    emit3.confirm_dir = Some(cdir3);
    emit3.fit_path = Some(fit3_path);
    emit3.profile_path = Some(base_profile_path);
    assert!(matches!(
        run_emit(&harness, &plan_div, &emit3),
        Err(PipelineError::InvalidInput { ref field, .. }) if field == "sysctl.net.ipv4.tcp_unsupported_custom_key"
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn astra_regressions_runner_arch_collision_retry_truncation_and_passing_knee_probe() {
    let dir = temp_dir("astra-regressions");
    let cfg_path = dir.join("tokio-tune.toml");
    let profile_path = dir.join("profile.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    fs::write(&profile_path, SAMPLE_COMMITTED_PROFILE).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    // 1. Two runner labels mapping to the same architecture (`ubuntu-22.04` and
    //    `ubuntu-24.04` both -> `X64`) MUST be rejected so jobs never collide on
    //    `shard-0-X64` / `confirm-0-X64.jsonl`.
    let collide_err = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "arch-collide-1".to_owned(),
            shards: 1,
            runners: vec!["ubuntu-22.04".to_owned(), "ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    );
    assert!(
        matches!(
            collide_err,
            Err(PipelineError::InvalidInput { ref field, .. }) if field == "runners"
        ),
        "expected runner arch collision error, got: {collide_err:?}"
    );

    // Hand-constructed PlanManifest with colliding expected shards must also fail validate().
    let mut bad_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "arch-collide-2".to_owned(),
            shards: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let dup_shard = bad_plan.expected_confirm_shards[0].clone();
    bad_plan.expected_confirm_shards.push(dup_shard);
    assert!(bad_plan.validate().is_err());

    // 2. Retrying `explore` and `confirm` onto an existing output file (e.g.
    //    after an interrupted run) MUST truncate stale records cleanly so
    //    `fit` does not double-count trials and `emit` never sees duplicate
    //    `(shard_id, pair_index)` records.
    let tune_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "retry-run-1".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let trials_dir = dir.join("trials-retry");
    fs::create_dir_all(&trials_dir).unwrap();
    let trials_file = trials_dir.join("trials-0-X64.jsonl");
    let exp_opts = ExploreOptions {
        shard: 0,
        runner_arch: "X64".to_owned(),
        base_profile: Some(profile_path.clone()),
        duration: Duration::from_secs(1),
        warmup: Duration::from_millis(100),
        fixed_knee_rps: BTreeMap::from([
            ("lan".to_owned(), 10_000.0),
            ("cross_region".to_owned(), 6_000.0),
        ]),
        out_path: Some(trials_file.clone()),
        ..ExploreOptions::default()
    };
    let mut exp_exec_1 = SyntheticExecutor::new(fp_intel(), SyntheticProfile::TuneMultiClass);
    let first_exp = run_explore(&harness, &tune_plan, &exp_opts, &mut exp_exec_1).unwrap();
    let first_len = read_trials_jsonl(&trials_file).unwrap().len();
    assert_eq!(first_len, first_exp.records.len());

    // Retry explore onto the exact same path -> file count stays identical!
    let mut exp_exec_2 = SyntheticExecutor::new(fp_intel(), SyntheticProfile::TuneMultiClass);
    let _ = run_explore(&harness, &tune_plan, &exp_opts, &mut exp_exec_2).unwrap();
    assert_eq!(
        read_trials_jsonl(&trials_file).unwrap().len(),
        first_len,
        "retrying explore must truncate stale records rather than duplicating them"
    );

    let verify_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "retry-verify-1".to_owned(),
            shards: 1,
            min_shards_per_class: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let confirm_dir = dir.join("confirm-retry");
    fs::create_dir_all(&confirm_dir).unwrap();
    let confirm_file = confirm_dir.join("confirm-0-X64.jsonl");

    // 3. Custom executor for `--measure-knee` where passing probes report
    //    `error_rate = 0.0` and `goodput_rps = offered_rps * 0.96`, while
    //    above-knee binary-search probes report `error_rate = 0.05` and high p99.
    //    Also exercises retrying confirm twice onto `confirm_file`!
    struct KneeAuditExecutor {
        inner: SyntheticExecutor,
    }
    impl TrialExecutor for KneeAuditExecutor {
        fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
            self.inner.fingerprint()
        }

        fn execute_trial(
            &mut self,
            harness: &HarnessConfig,
            req: &TrialRequest,
        ) -> Result<TrialRecord, PipelineError> {
            let mut rec = self.inner.execute_trial(harness, req)?;
            if req.regime == Regime::Knee && rec.error_rate == 0.0 {
                // Distinct authentic goodput (< offered_rps) to prove we never
                // fabricate/overwrite goodput_rps with cal.knee_rps.
                rec.goodput_rps = req.offered_rps * 0.96;
            }
            Ok(rec)
        }
    }

    let conf_opts = ConfirmOptions {
        shard: 0,
        runner_arch: "X64".to_owned(),
        replicates: 4,
        profile_path: Some(profile_path.clone()),
        duration: Duration::from_secs(1),
        warmup: Duration::from_millis(100),
        initial_rate_rps: 2_000.0,
        max_rate_rps: 20_000.0,
        fixed_knee_rps: BTreeMap::from([
            ("lan".to_owned(), 10_000.0),
            ("cross_region".to_owned(), 6_000.0),
        ]),
        measure_knee: true,
        out_path: Some(confirm_file.clone()),
    };

    let mut audit_exec_1 = KneeAuditExecutor {
        inner: SyntheticExecutor::new(fp_intel(), SyntheticProfile::VerifyPass),
    };
    let first_conf =
        run_confirm(&harness, &verify_plan, None, &conf_opts, &mut audit_exec_1).unwrap();
    let conf_len = read_trials_jsonl(&confirm_file).unwrap().len();
    assert_eq!(conf_len, first_conf.records.len());

    // Retry confirm onto the exact same path -> no duplicate pair_index!
    let mut audit_exec_2 = KneeAuditExecutor {
        inner: SyntheticExecutor::new(fp_intel(), SyntheticProfile::VerifyPass),
    };
    let _ = run_confirm(&harness, &verify_plan, None, &conf_opts, &mut audit_exec_2).unwrap();
    let on_disk = read_trials_jsonl(&confirm_file).unwrap();
    assert_eq!(
        on_disk.len(),
        conf_len,
        "retrying confirm must truncate stale records rather than causing duplicate pair_index"
    );

    // Every recorded Regime::Knee trial must come from a passing probe:
    // error_rate == 0.0 (never the failing probe's 5%!), p99 within effective SLO,
    // and authentic goodput_rps == offered_rps * 0.96 preserved untouched.
    let knee_recs: Vec<&TrialRecord> = on_disk
        .iter()
        .filter(|r| r.regime == Regime::Knee)
        .collect();
    assert!(!knee_recs.is_empty());
    for rec in knee_recs {
        let scen = harness
            .scenarios
            .iter()
            .find(|s| s.name == rec.scenario)
            .unwrap();
        let slo_ns = harness.slo.effective_p99_for(scen).as_nanos() as u64;
        assert_eq!(
            rec.error_rate, 0.0,
            "selected knee probe must not carry a failing probe's error_rate: {rec:?}"
        );
        assert!(
            rec.latency.p99_ns <= slo_ns,
            "selected knee probe p99 {} must satisfy SLO {}",
            rec.latency.p99_ns,
            slo_ns
        );
        assert!(
            (rec.goodput_rps - rec.offered_rps * 0.96).abs() < 1e-6,
            "selected knee probe must preserve authentic goodput_rps ({}) vs offered_rps ({})",
            rec.goodput_rps,
            rec.offered_rps
        );
    }

    // `run_emit` succeeds cleanly on the retried confirm shard and computes knee CI!
    let mut emit_opts = EmitOptions::new(PipelineMode::Verify, "retry-svc");
    emit_opts.confirm_dir = Some(confirm_dir);
    emit_opts.profile_path = Some(profile_path);
    let outcome = run_emit(&harness, &verify_plan, &emit_opts).unwrap();
    assert!(outcome.report.overall_passed);
    assert!(
        outcome.report.per_class[&fp_intel().class_id()]
            .scenarios
            .iter()
            .all(|s| s.baseline_knee_rps.is_some() && s.candidate_knee_rps.is_some())
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round2_regressions_verify_coverage_gate_override_precedence_stale_retirement_and_sysctl_allowlist()
 {
    let dir = temp_dir("round2-regressions");
    let cfg_path = dir.join("tokio-tune.toml");
    let profile_path = dir.join("profile.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    fs::write(&profile_path, SAMPLE_COMMITTED_PROFILE).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let intel = fp_intel();
    let amd = fp_amd();

    // 1. Codex Security P2: `[space.sysctl]` with dangerous non-allowlisted key
    //    (e.g. `kernel.modprobe`) MUST fail closed at `plan` time before any
    //    privileged trial can ever run.
    let mut attacker_harness = harness.clone();
    attacker_harness.space.sysctl.insert(
        "kernel.modprobe".to_owned(),
        KnobDomain::Categorical(vec![KnobValue::String("/tmp/tt-helper".to_owned())]),
    );
    let sec_err = build_plan(
        &attacker_harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "sec-modprobe-1".to_owned(),
            shards: 1,
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    );
    assert!(
        matches!(
            sec_err,
            Err(PipelineError::InvalidInput { ref field, .. }) if field == "sysctl.kernel.modprobe"
        ),
        "non-allowlisted sysctl must be rejected at plan time: {sec_err:?}"
    );

    // 2. Codex P1 + Astra: Pre-existing `[[...when]]` overrides in base profile
    //    MUST NOT mask candidate knobs during trial materialization, so trial
    //    resolution matches emitted resolution identically across all 5 families.
    let pre_tuned_profile = Profile::from_toml_str(
        r#"
schema_version = 2

[network]
target_rtt = "80ms"
target_bandwidth = "1Gbit"

[runtime.main]
event_interval = 61
[[runtime.main.when]]
match = { cpu_vendor = "GenuineIntel", cpu_model = "^Intel\\(R\\) Xeon\\(R\\) Platinum 8370C CPU @ 2\\.80GHz$", arch = "x86_64", cpus = 4 }
worker_threads = "cgroup"
max_blocking_threads = 128
event_interval = 127
global_queue_interval = 61
max_io_events_per_tick = 2048
disable_lifo_slot = false

[socket.quic_udp]
recv_buffer = "bdp"
send_buffer = "bdp"
[[socket.quic_udp.when]]
match = { cpu_vendor = "GenuineIntel", cpu_model = "^Intel\\(R\\) Xeon\\(R\\) Platinum 8370C CPU @ 2\\.80GHz$", arch = "x86_64", cpus = 4 }
recv_buffer = "bdp"
send_buffer = "bdp"
reuse_port = false
tcp_nodelay = false

[quinn.public]
socket = "quic_udp"
congestion = "cubic"
[[quinn.public.when]]
match = { cpu_vendor = "GenuineIntel", cpu_model = "^Intel\\(R\\) Xeon\\(R\\) Platinum 8370C CPU @ 2\\.80GHz$", arch = "x86_64", cpus = 4 }
congestion = "cubic"
initial_rtt = "80ms"
receive_window = "bdp"
stream_receive_window = "bdp"
send_window = "bdp"
max_concurrent_bidi_streams = 100
initial_mtu = 1200
mtu_discovery = false
keep_alive_interval = "5s"
max_idle_timeout = "20s"
ack_frequency = "off"
endpoints = 1

[h2.grpc]
max_concurrent_streams = 256
[[h2.grpc.when]]
match = { cpu_vendor = "GenuineIntel", cpu_model = "^Intel\\(R\\) Xeon\\(R\\) Platinum 8370C CPU @ 2\\.80GHz$", arch = "x86_64", cpus = 4 }
tcp_nodelay = false
adaptive_window = true
initial_stream_window = "bdp"
initial_connection_window = "bdp * 2"
max_concurrent_streams = 512
max_frame_size = "16KiB"
keepalive_interval = "10s"

[http1.rest]
tcp_nodelay = false
[[http1.rest.when]]
match = { cpu_vendor = "GenuineIntel", cpu_model = "^Intel\\(R\\) Xeon\\(R\\) Platinum 8370C CPU @ 2\\.80GHz$", arch = "x86_64", cpus = 4 }
tcp_nodelay = false
max_buf_size = "32KiB"
"#,
    )
    .unwrap();

    // Candidate changing `event_interval = 31` + `congestion = "bbr"` + `max_concurrent_streams = 128`
    // + `http1.rest.tcp_nodelay = true` + `socket.quic_udp.recv_buffer = "bdp * 2"`,
    // while leaving `max_io_events_per_tick = 2048` unsearched.
    let cand_knobs = BTreeMap::from([
        ("tokio.main.event_interval".to_owned(), KnobValue::Int(31)),
        (
            "quinn.public.congestion".to_owned(),
            KnobValue::String("bbr".to_owned()),
        ),
        (
            "h2.grpc.max_concurrent_streams".to_owned(),
            KnobValue::Int(128),
        ),
        ("http1.rest.tcp_nodelay".to_owned(), KnobValue::Bool(true)),
        (
            "socket.quic_udp.recv_buffer".to_owned(),
            KnobValue::String("bdp * 2".to_owned()),
        ),
    ]);
    let trial_mat = apply_knobs_to_profile(&pre_tuned_profile, &cand_knobs).unwrap();
    let trial_intel = trial_mat.profile.resolve(&intel).unwrap();
    assert_eq!(trial_intel.runtime["main"].event_interval, Some(31));
    assert_eq!(
        trial_intel.runtime["main"].max_io_events_per_tick,
        Some(2048)
    );
    assert_eq!(
        trial_intel.quinn["public"].congestion,
        Some(tokio_tune::CongestionControl::Bbr)
    );
    assert_eq!(trial_intel.h2["grpc"].max_concurrent_streams, Some(128));
    assert_eq!(trial_intel.http1["rest"].tcp_nodelay, Some(true));

    let adopted_intel = BTreeMap::from([(intel.class_id(), (intel.clone(), cand_knobs.clone()))]);
    for promote in [false, true] {
        let emitted = synthesize_emitted_profile(
            &pre_tuned_profile,
            &adopted_intel,
            promote,
            tokio_tune::Meta::default(),
        )
        .unwrap();
        let emit_intel = emitted.resolve(&intel).unwrap();
        assert_eq!(
            emit_intel.runtime["main"].event_interval,
            trial_intel.runtime["main"].event_interval
        );
        assert_eq!(
            emit_intel.runtime["main"].max_io_events_per_tick,
            Some(2048)
        );
        assert_eq!(
            emit_intel.quinn["public"].congestion,
            trial_intel.quinn["public"].congestion
        );
        assert_eq!(
            emit_intel.h2["grpc"].max_concurrent_streams,
            trial_intel.h2["grpc"].max_concurrent_streams
        );
        assert_eq!(
            emit_intel.http1["rest"].tcp_nodelay,
            trial_intel.http1["rest"].tcp_nodelay
        );
        assert_eq!(
            emit_intel.socket["quic_udp"]
                .recv_buffer
                .as_ref()
                .unwrap()
                .value
                .effective,
            trial_intel.socket["quic_udp"]
                .recv_buffer
                .as_ref()
                .unwrap()
                .value
                .effective
        );
    }

    // Exercise clearing every single field across all 5 families' existing `when`
    // blocks so empty `when` overrides get pruned cleanly.
    let mut ack_tbl = BTreeMap::new();
    ack_tbl.insert("ack_eliciting_threshold".to_owned(), KnobValue::Int(4));
    ack_tbl.insert(
        "max_ack_delay".to_owned(),
        KnobValue::String("20ms".to_owned()),
    );
    let all_clear_knobs = BTreeMap::from([
        ("tokio.main.worker_threads".to_owned(), KnobValue::Int(4)),
        (
            "tokio.main.max_blocking_threads".to_owned(),
            KnobValue::Int(256),
        ),
        ("tokio.main.event_interval".to_owned(), KnobValue::Int(31)),
        (
            "tokio.main.global_queue_interval".to_owned(),
            KnobValue::String("auto".to_owned()),
        ),
        (
            "tokio.main.max_io_events_per_tick".to_owned(),
            KnobValue::Int(1024),
        ),
        (
            "tokio.main.disable_lifo_slot".to_owned(),
            KnobValue::Bool(true),
        ),
        (
            "quinn.public.congestion".to_owned(),
            KnobValue::String("bbr".to_owned()),
        ),
        (
            "quinn.public.initial_rtt".to_owned(),
            KnobValue::String("40ms".to_owned()),
        ),
        (
            "quinn.public.receive_window".to_owned(),
            KnobValue::String("bdp * 2".to_owned()),
        ),
        (
            "quinn.public.stream_receive_window".to_owned(),
            KnobValue::String("bdp * 2".to_owned()),
        ),
        (
            "quinn.public.send_window".to_owned(),
            KnobValue::String("bdp * 2".to_owned()),
        ),
        (
            "quinn.public.max_concurrent_bidi_streams".to_owned(),
            KnobValue::Int(256),
        ),
        ("quinn.public.initial_mtu".to_owned(), KnobValue::Int(1350)),
        (
            "quinn.public.mtu_discovery".to_owned(),
            KnobValue::Bool(true),
        ),
        (
            "quinn.public.keep_alive_interval".to_owned(),
            KnobValue::String("10s".to_owned()),
        ),
        (
            "quinn.public.max_idle_timeout".to_owned(),
            KnobValue::String("30s".to_owned()),
        ),
        (
            "quinn.public.ack_frequency".to_owned(),
            KnobValue::Table(ack_tbl),
        ),
        ("quinn.public.endpoints".to_owned(), KnobValue::Int(2)),
        ("h2.grpc.tcp_nodelay".to_owned(), KnobValue::Bool(true)),
        ("h2.grpc.adaptive_window".to_owned(), KnobValue::Bool(false)),
        (
            "h2.grpc.initial_stream_window".to_owned(),
            KnobValue::String("bdp * 2".to_owned()),
        ),
        (
            "h2.grpc.initial_connection_window".to_owned(),
            KnobValue::String("bdp * 4".to_owned()),
        ),
        (
            "h2.grpc.max_concurrent_streams".to_owned(),
            KnobValue::Int(128),
        ),
        (
            "h2.grpc.max_frame_size".to_owned(),
            KnobValue::String("64KiB".to_owned()),
        ),
        (
            "h2.grpc.keepalive_interval".to_owned(),
            KnobValue::String("20s".to_owned()),
        ),
        ("http1.rest.tcp_nodelay".to_owned(), KnobValue::Bool(true)),
        (
            "http1.rest.max_buf_size".to_owned(),
            KnobValue::String("64KiB".to_owned()),
        ),
        (
            "socket.quic_udp.recv_buffer".to_owned(),
            KnobValue::String("bdp * 2".to_owned()),
        ),
        (
            "socket.quic_udp.send_buffer".to_owned(),
            KnobValue::String("bdp * 2".to_owned()),
        ),
        (
            "socket.quic_udp.reuse_port".to_owned(),
            KnobValue::Bool(true),
        ),
        (
            "socket.quic_udp.tcp_nodelay".to_owned(),
            KnobValue::Bool(true),
        ),
    ]);
    let full_cleared = apply_knobs_to_profile(&pre_tuned_profile, &all_clear_knobs).unwrap();
    assert!(full_cleared.profile.runtime["main"].when.is_empty());
    assert!(full_cleared.profile.quinn["public"].when.is_empty());
    assert!(full_cleared.profile.h2["grpc"].when.is_empty());
    assert!(full_cleared.profile.http1["rest"].when.is_empty());
    assert!(full_cleared.profile.socket["quic_udp"].when.is_empty());

    // 3. Codex P1: `verify` mode MUST fail when required shard coverage is
    //    missing (either `shards_observed < plan.min_shards_per_class` OR a
    //    planned runner architecture shard is missing), even when `strict_shards`
    //    is false and all statistical guards passed!
    let verify_plan_3 = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "verify-cov-1".to_owned(),
            shards: 3,
            min_shards_per_class: 3,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let verify_plan_3_path = dir.join("verify-plan-3.json");
    verify_plan_3.write_to_file(&verify_plan_3_path).unwrap();
    let vdir_gap = dir.join("confirm-verify-gap");
    fs::create_dir_all(&vdir_gap).unwrap();
    let mut pass_exec = SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyPass);
    let _ = run_confirm(
        &harness,
        &verify_plan_3,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(profile_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(vdir_gap.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut pass_exec,
    )
    .unwrap();

    let mut cli_out = Vec::new();
    let mut cli_err = Vec::new();
    let gap_cli = run_with_args(
        [
            "cargo-tokio-tune",
            "emit",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            verify_plan_3_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--confirm-dir",
            vdir_gap.to_str().unwrap(),
            "--profile",
            profile_path.to_str().unwrap(),
            "--json",
        ],
        &mut cli_out,
        &mut cli_err,
    );
    assert!(
        matches!(gap_cli, Err(CliError::VerifyFailed { ref reason }) if reason.contains("missing confirm shard") && reason.contains("coverage gaps")),
        "verify must fail on missing shards and coverage gaps: {gap_cli:?}"
    );
    let gap_report: EmitReport = serde_json::from_slice(&cli_out).unwrap();
    assert!(!gap_report.overall_passed);
    assert_eq!(
        gap_report.per_class[&intel.class_id()].verdict,
        ClassVerdict::InsufficientCoverage
    );

    // Sub-case 3b: `min_shards_per_class = 1` met on X64 (`Verified`), but
    // planned `ARM64` shard is completely missing -> `overall_passed` MUST be false!
    let verify_plan_dual = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "verify-cov-dual".to_owned(),
            shards: 1,
            min_shards_per_class: 1,
            runners: vec!["ubuntu-24.04".to_owned(), "ubuntu-24.04-arm".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let vdir_dual = dir.join("confirm-verify-dual");
    fs::create_dir_all(&vdir_dual).unwrap();
    let _ = run_confirm(
        &harness,
        &verify_plan_dual,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(profile_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(vdir_dual.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut pass_exec,
    )
    .unwrap();
    let mut dual_emit = EmitOptions::new(PipelineMode::Verify, "cov-svc");
    dual_emit.confirm_dir = Some(vdir_dual);
    dual_emit.profile_path = Some(profile_path.clone());
    let dual_res = run_emit(&harness, &verify_plan_dual, &dual_emit).unwrap();
    assert_eq!(
        dual_res.report.per_class[&intel.class_id()].verdict,
        ClassVerdict::Verified
    );
    assert!(!dual_res.report.missing_shards.is_empty());
    assert!(
        !dual_res.report.overall_passed,
        "verify must fail overall_passed when an entire planned arch shard is missing"
    );

    // 4. Astra: Re-emitting a bundle into the same directory retires stale
    //    class-specific `.conf` and `k8s-*.yaml` files while preserving unrelated files!
    let mut retire_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "retire-run-1".to_owned(),
            min_shards_per_class: 1,
            shards: 1,
            confirm_shards: Some(2),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let bbr_knobs = BTreeMap::from([(
        "sysctl.net.ipv4.tcp_congestion_control".to_owned(),
        KnobValue::String("bbr".to_owned()),
    )]);
    let cubic_knobs = BTreeMap::from([(
        "sysctl.net.ipv4.tcp_congestion_control".to_owned(),
        KnobValue::String("cubic".to_owned()),
    )]);
    let retire_fit_r1 = dir.join("fit-retire-r1.json");
    authorize_synthetic_candidates(
        &mut retire_plan,
        &retire_fit_r1,
        &[
            (&intel, "cand-bbr", &bbr_knobs),
            (&amd, "cand-cubic", &cubic_knobs),
        ],
    );
    let retire_fit_r2 = dir.join("fit-retire-r2.json");
    authorize_synthetic_candidates(
        &mut retire_plan,
        &retire_fit_r2,
        &[
            (&intel, "cand-bbr", &bbr_knobs),
            (&amd, "cand-bbr", &bbr_knobs),
        ],
    );

    let write_pair_file =
        |dir: &Path, shard_idx: usize, fp: &HostFingerprint, cand_id: &str, cc: &str| {
            let fpath = dir.join(format!("confirm-{shard_idx}-X64.jsonl"));
            let sid = format!("shard-{shard_idx}-X64");
            let knobs = BTreeMap::from([(
                "sysctl.net.ipv4.tcp_congestion_control".to_owned(),
                KnobValue::String(cc.to_owned()),
            )]);
            for scen in ["lan", "cross_region"] {
                for rep in 0..4usize {
                    let order = if rep % 2 == 0 {
                        AbOrder::Ab
                    } else {
                        AbOrder::Ba
                    };
                    let jitter = (rep as u64) * 10_000;
                    for regime in [
                        Regime::Idle,
                        Regime::Moderate,
                        Regime::Peak,
                        Regime::Overload,
                    ] {
                        for (cid, is_base, p99, rec_knobs) in [
                            (
                                BASELINE_CANDIDATE_ID,
                                true,
                                20_000_000 + jitter,
                                BTreeMap::new(),
                            ),
                            (
                                cand_id,
                                false,
                                if regime == Regime::Peak {
                                    14_000_000 + jitter
                                } else {
                                    20_000_000 + jitter
                                },
                                knobs.clone(),
                            ),
                        ] {
                            append_trial_jsonl(
                                &fpath,
                                &TrialRecord {
                                    schema_version: TRIAL_SCHEMA_VERSION,
                                    run_id: retire_plan.run_id.clone(),
                                    shard_id: sid.clone(),
                                    candidate_id: cid.to_owned(),
                                    is_baseline: is_base,
                                    host_class: fp.class_id(),
                                    host_fingerprint: fp.clone(),
                                    host_page_size_bytes: Some(4096),
                                    scenario: scen.to_owned(),
                                    regime,
                                    pair_index: Some(rep),
                                    ab_order: Some(order),
                                    offered_rps: 5_000.0,
                                    goodput_rps: 5_000.0,
                                    error_rate: 0.0,
                                    latency: LatencyPercentiles {
                                        p50_ns: p99 / 2,
                                        p90_ns: p99 * 8 / 10,
                                        p95_ns: p99 * 9 / 10,
                                        p99_ns: p99,
                                        p999_ns: p99 + 500_000,
                                        max_ns: p99 + 1_000_000,
                                    },
                                    server_cpu_secs: Some(1.0),
                                    host_steal_pct: None,
                                    completed_requests: 10_000,
                                    server_netns: Some(clean_netns_delta(0, 0)),
                                    client_netns: Some(clean_netns_delta(0, 0)),
                                    server_qdisc: None,
                                    client_qdisc: None,
                                    ebpf_cid_evidence: None,
                                    knobs: rec_knobs,
                                    status: TrialStatus::Valid,
                                    timestamp_unix_ms: 1_700_000_000_000,
                                },
                            )
                            .unwrap();
                        }
                    }
                }
            }
        };

    let cdir_div = dir.join("confirm-retire-1");
    let cdir_uni = dir.join("confirm-retire-2");
    let bundle_dir = dir.join("bundle-retire");
    fs::create_dir_all(&cdir_div).unwrap();
    fs::create_dir_all(&cdir_uni).unwrap();
    write_pair_file(&cdir_div, 0, &intel, "cand-bbr", "bbr");
    write_pair_file(&cdir_div, 1, &amd, "cand-cubic", "cubic");

    let mut emit_r1 = EmitOptions::new(PipelineMode::Tune, "retire-svc");
    emit_r1.confirm_dir = Some(cdir_div);
    emit_r1.fit_path = Some(retire_fit_r1);
    emit_r1.profile_path = Some(profile_path.clone());
    emit_r1.out_dir = Some(bundle_dir.clone());
    let _ = run_emit(&harness, &retire_plan, &emit_r1).unwrap();

    let intel_conf = bundle_dir.join(format!("sysctl/99-retire-svc.{}.conf", intel.class_id()));
    let amd_conf = bundle_dir.join(format!("sysctl/99-retire-svc.{}.conf", amd.class_id()));
    let intel_k8s = bundle_dir.join(format!("k8s-sysctls.{}.yaml", intel.class_id()));
    let amd_k8s = bundle_dir.join(format!("k8s-sysctls.{}.yaml", amd.class_id()));
    assert!(intel_conf.exists());
    assert!(amd_conf.exists());
    assert!(intel_k8s.exists());
    assert!(amd_k8s.exists());

    // Place unrelated AND prefix-colliding repository-owned files in `bundle_dir`
    // and `bundle_dir/sysctl/` that were never listed in Run 1's `emit-report.json`:
    // ALL of them MUST survive Run 2 untouched!
    let unrelated_readme = bundle_dir.join("README.md");
    let unrelated_other_svc = bundle_dir.join("sysctl/99-other-svc.conf");
    let repo_owned_k8s_prod = bundle_dir.join("k8s-sysctls.production.yaml");
    let repo_owned_sysctl_custom = bundle_dir.join("sysctl/99-retire-svc.custom.conf");
    fs::write(&unrelated_readme, "# keep me\n").unwrap();
    fs::write(&unrelated_other_svc, "net.core.somaxconn = 4096\n").unwrap();
    fs::write(&repo_owned_k8s_prod, "kind: Pod\n# production\n").unwrap();
    fs::write(&repo_owned_sysctl_custom, "# hand-maintained\n").unwrap();

    // Run 2: Both classes now converge on `bbr` (shared only -> class files disappear!).
    write_pair_file(&cdir_uni, 0, &intel, "cand-bbr", "bbr");
    write_pair_file(&cdir_uni, 1, &amd, "cand-bbr", "bbr");
    let mut emit_r2 = EmitOptions::new(PipelineMode::Tune, "retire-svc");
    emit_r2.confirm_dir = Some(cdir_uni);
    emit_r2.fit_path = Some(retire_fit_r2);
    emit_r2.profile_path = Some(profile_path);
    emit_r2.out_dir = Some(bundle_dir.clone());
    let _ = run_emit(&harness, &retire_plan, &emit_r2).unwrap();

    assert!(
        !intel_conf.exists() && !amd_conf.exists(),
        "stale class-specific sysctl .conf files tracked in prior manifest must be retired on re-emit"
    );
    assert!(
        !intel_k8s.exists() && !amd_k8s.exists(),
        "stale class-specific k8s YAML files tracked in prior manifest must be retired on re-emit"
    );
    assert!(bundle_dir.join("sysctl/99-retire-svc.conf").exists());
    assert_eq!(
        fs::read_to_string(&unrelated_readme).unwrap(),
        "# keep me\n"
    );
    assert!(unrelated_other_svc.exists());
    assert_eq!(
        fs::read_to_string(&repo_owned_k8s_prod).unwrap(),
        "kind: Pod\n# production\n",
        "repo-owned k8s-sysctls.production.yaml never listed in prior manifest must survive"
    );
    assert_eq!(
        fs::read_to_string(&repo_owned_sysctl_custom).unwrap(),
        "# hand-maintained\n",
        "repo-owned sysctl/99-retire-svc.custom.conf never listed in prior manifest must survive"
    );

    let _ = fs::remove_dir_all(&dir);
}

fn authorize_synthetic_candidates(
    plan: &mut PlanManifest,
    fit_path: &Path,
    entries: &[(&HostFingerprint, &str, &BTreeMap<String, KnobValue>)],
) {
    use std::collections::BTreeSet;

    use cargo_tokio_tune::pipeline::{
        CandidateFitScore, CandidateSpec, ClassFitSummary, FitResult, PIPELINE_SCHEMA_VERSION,
    };

    let mut per_class: BTreeMap<String, ClassFitSummary> = BTreeMap::new();
    let mut global_top_k: Vec<CandidateSpec> = Vec::new();
    let mut seen_plan: BTreeSet<String> = plan
        .explore_shards
        .iter()
        .flat_map(|s| s.candidates.iter().map(|c| c.candidate_id.clone()))
        .collect();
    let mut seen_global = BTreeSet::new();

    for &(fp, cand_id, knobs) in entries {
        let spec = CandidateSpec {
            candidate_id: cand_id.to_owned(),
            knobs: knobs.clone(),
        };
        if seen_plan.insert(cand_id.to_owned()) {
            plan.explore_shards[0].candidates.push(spec.clone());
        } else {
            for shard in &mut plan.explore_shards {
                for c in &mut shard.candidates {
                    if c.candidate_id == cand_id {
                        c.knobs = knobs.clone();
                    }
                }
            }
        }
        if seen_global.insert(cand_id.to_owned()) {
            global_top_k.push(spec.clone());
        }
        let cls = per_class
            .entry(fp.class_id())
            .or_insert_with(|| ClassFitSummary {
                host_class: fp.class_id(),
                host_fingerprint: fp.clone(),
                shards_observed: vec!["shard-0-X64".to_owned()],
                valid_trials: 8,
                discarded_trials: 0,
                top_k: Vec::new(),
                rejected: Vec::new(),
                knob_importance: Vec::new(),
                surrogate_proposals: Vec::new(),
            });
        if !cls
            .top_k
            .iter()
            .any(|item| item.candidate.candidate_id == cand_id)
        {
            cls.top_k.push(CandidateFitScore {
                candidate: spec,
                max_regret: 0.0,
                mean_loss: 0.8,
                scenario_loss: BTreeMap::new(),
                valid_trials: 8,
            });
        }
    }

    let fit = FitResult {
        schema_version: PIPELINE_SCHEMA_VERSION,
        run_id: plan.run_id.clone(),
        mode: PipelineMode::Tune,
        ingested_files: Vec::new(),
        missing_shards: Vec::new(),
        coverage_gaps: Vec::new(),
        total_valid_trials: 8 * entries.len(),
        total_discarded_trials: 0,
        per_class,
        global_top_k,
        surrogate_model: cargo_tokio_tune::pipeline::SurrogateKind::default(),
        knob_importance: Vec::new(),
        surrogate_global_proposals: Vec::new(),
    };
    fit.write_to_file(fit_path).unwrap();
}

#[test]
fn round3_review_invariants_affinity_fingerprint_exact_match_manifest_retire_and_complete_shards() {
    use cargo_tokio_tune::netns_runner::{ContaminationThresholds, LocalNetns, LocalNetnsConfig};
    use cargo_tokio_tune::pipeline::{
        BASELINE_CANDIDATE_ID, COMMITTED_CANDIDATE_ID, ClassVerdict, EmitOptions, EmitReport,
        LocalNetnsExecutor, PipelineMode, PlanOptions, TrialExecutor, build_plan,
        exact_host_match_for_fingerprint, run_emit, synthesize_emitted_profile,
    };
    use cargo_tokio_tune::provider::{NodeHandle, NodeRole, ProvisionedNodes};
    use tokio_tune::{HostFingerprint, Meta, Profile};

    let dir = temp_dir("round3-review");
    let harness = HarnessConfig::from_toml_str(SAMPLE_TUNE_HARNESS).unwrap();
    let profile_path = dir.join("profile.toml");
    fs::write(
        &profile_path,
        "schema_version = 2\n[network]\ntarget_rtt = \"50ms\"\ntarget_bandwidth = \"1Gbps\"\n[runtime.main]\nevent_interval = 61\n",
    )
    .unwrap();

    // 1. Codex Code P1: LocalNetns::fingerprint and LocalNetnsExecutor::fingerprint
    //    must reflect `server.allowed_cpus` (matching taskset-pinned workload detection).
    let netns = LocalNetns::new(LocalNetnsConfig::default()).unwrap();
    let single_cpu_server = NodeHandle {
        id: "tt-server".to_owned(),
        role: NodeRole::Server,
        address: "10.200.2.2".to_owned(),
        namespace: Some("tt-server".to_owned()),
        interface: Some("tt-s".to_owned()),
        allowed_cpus: vec![0],
        metadata: BTreeMap::new(),
    };
    let server_fp = netns.fingerprint(&single_cpu_server).unwrap();
    assert_eq!(
        server_fp.cpus, 1,
        "LocalNetns::fingerprint must reflect single pinned server CPU"
    );
    assert!(server_fp.class_id().ends_with("-1vcpu"));
    let gha_runner = GhaRunner::new(LocalNetnsConfig::default()).unwrap();
    let exec = LocalNetnsExecutor::new(
        &gha_runner,
        ProvisionedNodes {
            run_id: "r3-fp".to_owned(),
            server: single_cpu_server,
            clients: vec![NodeHandle {
                id: "tt-client".to_owned(),
                role: NodeRole::Client,
                address: "10.200.1.2".to_owned(),
                namespace: Some("tt-client".to_owned()),
                interface: Some("tt-c".to_owned()),
                allowed_cpus: vec![1],
                metadata: BTreeMap::new(),
            }],
            router: None,
        },
        None,
        None,
        None,
        ContaminationThresholds::default(),
        1,
    );
    let exec_fp = exec.fingerprint().unwrap();
    assert_eq!(exec_fp, server_fp);
    assert_eq!(exec_fp.cpus, 1);

    // 2. Codex Code P2: Reject incomplete fingerprints before emitting exact matches.
    let mut missing_model = fp_intel();
    missing_model.cpu_model = None;
    assert!(
        exact_host_match_for_fingerprint(&missing_model).is_err(),
        "missing cpu_model must be rejected before emitting exact HostMatch"
    );
    let mut missing_vendor = fp_intel();
    missing_vendor.cpu_vendor = None;
    assert!(
        exact_host_match_for_fingerprint(&missing_vendor).is_err(),
        "missing cpu_vendor must be rejected before emitting exact HostMatch"
    );
    let mut zero_cpus = fp_intel();
    zero_cpus.cpus = 0;
    assert!(exact_host_match_for_fingerprint(&zero_cpus).is_err());

    let base_profile = Profile::from_toml_str("schema_version = 2\n[runtime.main]\n").unwrap();
    let incomplete_adopted = BTreeMap::from([(
        missing_model.class_id(),
        (
            missing_model.clone(),
            BTreeMap::from([("tokio.main.event_interval".to_owned(), KnobValue::Int(31))]),
        ),
    )]);
    assert!(
        synthesize_emitted_profile(&base_profile, &incomplete_adopted, false, Meta::default())
            .is_err(),
        "class-scoped emission must fail closed when fingerprint lacks cpu_model"
    );

    // 3. Astra: Without a prior manifest (or with repo-owned files / cross-checkout manifest),
    //    never delete untracked files, and cleanly retire manifest-tracked files across paths.
    let fresh_out = dir.join("fresh-out-no-manifest");
    fs::create_dir_all(fresh_out.join("sysctl")).unwrap();
    let keep_prod_k8s = fresh_out.join("k8s-sysctls.production.yaml");
    let keep_unsafe_k8s = fresh_out.join("k8s-unsafe-sysctls.yaml");
    let keep_legacy_conf = fresh_out.join("sysctl/99-fresh-svc.legacy.conf");
    fs::write(&keep_prod_k8s, "kind: Pod # production\n").unwrap();
    fs::write(&keep_unsafe_k8s, "kind: Pod # manual\n").unwrap();
    fs::write(&keep_legacy_conf, "# manual legacy\n").unwrap();

    let intel = fp_intel();
    let mut simple_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "manifest-run-1".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            min_shards_per_class: 1,
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let win_knobs = BTreeMap::from([("tokio.main.event_interval".to_owned(), KnobValue::Int(31))]);
    let simple_fit_path = dir.join("fit-simple.json");
    authorize_synthetic_candidates(
        &mut simple_plan,
        &simple_fit_path,
        &[(&intel, "cand-win", &win_knobs)],
    );
    let cdir_simple = dir.join("confirm-simple");
    fs::create_dir_all(&cdir_simple).unwrap();
    let write_complete_shard = |fpath: &Path,
                                run_id: &str,
                                shard_id: &str,
                                cand_id: &str,
                                fp: &HostFingerprint,
                                knobs: BTreeMap<String, KnobValue>,
                                reps: usize| {
        for scen in ["lan", "cross_region"] {
            for rep in 0..reps {
                let order = if rep % 2 == 0 {
                    AbOrder::Ab
                } else {
                    AbOrder::Ba
                };
                let jitter = (rep as u64) * 10_000;
                for regime in [
                    Regime::Idle,
                    Regime::Moderate,
                    Regime::Peak,
                    Regime::Overload,
                ] {
                    for (cid, is_base, p99, rec_knobs) in [
                        (
                            BASELINE_CANDIDATE_ID,
                            true,
                            20_000_000 + jitter,
                            BTreeMap::new(),
                        ),
                        (
                            cand_id,
                            false,
                            if regime == Regime::Peak {
                                14_000_000 + jitter
                            } else {
                                20_000_000 + jitter
                            },
                            knobs.clone(),
                        ),
                    ] {
                        append_trial_jsonl(
                            fpath,
                            &TrialRecord {
                                schema_version: TRIAL_SCHEMA_VERSION,
                                run_id: run_id.to_owned(),
                                shard_id: shard_id.to_owned(),
                                candidate_id: cid.to_owned(),
                                is_baseline: is_base,
                                host_class: fp.class_id(),
                                host_fingerprint: fp.clone(),
                                host_page_size_bytes: Some(4096),
                                scenario: scen.to_owned(),
                                regime,
                                pair_index: Some(rep),
                                ab_order: Some(order),
                                offered_rps: 5_000.0,
                                goodput_rps: 5_000.0,
                                error_rate: 0.0,
                                latency: LatencyPercentiles {
                                    p50_ns: p99 / 2,
                                    p90_ns: p99 * 8 / 10,
                                    p95_ns: p99 * 9 / 10,
                                    p99_ns: p99,
                                    p999_ns: p99 + 500_000,
                                    max_ns: p99 + 1_000_000,
                                },
                                server_cpu_secs: Some(1.0),
                                host_steal_pct: None,
                                completed_requests: 10_000,
                                server_netns: Some(clean_netns_delta(0, 0)),
                                client_netns: Some(clean_netns_delta(0, 0)),
                                server_qdisc: None,
                                client_qdisc: None,
                                ebpf_cid_evidence: None,
                                knobs: rec_knobs,
                                status: TrialStatus::Valid,
                                timestamp_unix_ms: 1_700_000_000_000,
                            },
                        )
                        .unwrap();
                    }
                }
            }
        }
    };
    write_complete_shard(
        &cdir_simple.join("confirm-0-X64.jsonl"),
        &simple_plan.run_id,
        "shard-0-X64",
        "cand-win",
        &intel,
        win_knobs,
        4,
    );

    let mut fresh_emit = EmitOptions::new(PipelineMode::Tune, "fresh-svc");
    fresh_emit.confirm_dir = Some(cdir_simple.clone());
    fresh_emit.fit_path = Some(simple_fit_path);
    fresh_emit.profile_path = Some(profile_path.clone());
    fresh_emit.out_dir = Some(fresh_out.clone());
    let _ = run_emit(&harness, &simple_plan, &fresh_emit).unwrap();
    assert!(
        keep_prod_k8s.exists() && keep_unsafe_k8s.exists() && keep_legacy_conf.exists(),
        "when no prior emit-report.json exists, pre-existing files must NEVER be deleted"
    );

    // Simulate a legacy prior manifest (without `tune_bundle`) written from a different
    // checkout path that lists a stale generated file AND tampered traversal / README entries:
    // only the legitimate stale bundle file inside `fresh_out` may be retired.
    let stale_tracked = fresh_out.join("k8s-sysctls.old-class.yaml");
    let keep_readme = fresh_out.join("README.md");
    let outside_victim = dir.join("k8s-unsafe-sysctls.yaml");
    fs::write(&stale_tracked, "stale\n").unwrap();
    fs::write(&keep_readme, "keep\n").unwrap();
    fs::write(&outside_victim, "outside\n").unwrap();

    let manifest_path = fresh_out.join("emit-report.json");
    let mut prev_rep = EmitReport::from_file(&manifest_path).unwrap();
    prev_rep.tune_bundle = None;
    prev_rep.written_files = vec![
        PathBuf::from("/other/ci/checkout/tunings/k8s-sysctls.old-class.yaml"),
        PathBuf::from("/other/ci/checkout/tunings/README.md"),
        PathBuf::from("/other/ci/checkout/tunings/../k8s-unsafe-sysctls.yaml"),
        PathBuf::from("/other/ci/checkout/tunings/emit-report.json"),
    ];
    prev_rep.write_to_file(&manifest_path).unwrap();

    let _ = run_emit(&harness, &simple_plan, &fresh_emit).unwrap();
    assert!(
        !stale_tracked.exists(),
        "manifest-tracked stale file must retire even across different checkout path prefixes"
    );
    assert!(
        keep_readme.exists() && outside_victim.exists() && keep_prod_k8s.exists(),
        "tampered traversal, non-bundle README, and untracked production YAML must never be deleted"
    );

    // 4. Astra: Verify must count only shards that supplied usable committed-vs-baseline
    //    pairs for EVERY required scenario and regime.
    let verify_plan_3 = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "verify-partial-shards".to_owned(),
            shards: 3,
            min_shards_per_class: 3,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let vdir_partial = dir.join("confirm-verify-partial");
    fs::create_dir_all(&vdir_partial).unwrap();

    // Shard 0: 4 complete committed-vs-baseline replicates across all scenarios & regimes.
    write_complete_shard(
        &vdir_partial.join("confirm-0-X64.jsonl"),
        &verify_plan_3.run_id,
        "shard-0-X64",
        COMMITTED_CANDIDATE_ID,
        &intel,
        BTreeMap::new(),
        4,
    );
    // Shards 1 and 2: interrupted after only their first baseline record!
    for shard_idx in [1usize, 2usize] {
        append_trial_jsonl(
            &vdir_partial.join(format!("confirm-{shard_idx}-X64.jsonl")),
            &TrialRecord {
                schema_version: TRIAL_SCHEMA_VERSION,
                run_id: verify_plan_3.run_id.clone(),
                shard_id: format!("shard-{shard_idx}-X64"),
                candidate_id: BASELINE_CANDIDATE_ID.to_owned(),
                is_baseline: true,
                host_class: intel.class_id(),
                host_fingerprint: intel.clone(),
                host_page_size_bytes: Some(4096),
                scenario: "lan".to_owned(),
                regime: Regime::Idle,
                pair_index: Some(0),
                ab_order: Some(AbOrder::Ab),
                offered_rps: 5_000.0,
                goodput_rps: 5_000.0,
                error_rate: 0.0,
                latency: LatencyPercentiles {
                    p50_ns: 10_000_000,
                    p90_ns: 16_000_000,
                    p95_ns: 18_000_000,
                    p99_ns: 20_000_000,
                    p999_ns: 20_500_000,
                    max_ns: 21_000_000,
                },
                server_cpu_secs: Some(1.0),
                host_steal_pct: None,
                completed_requests: 10_000,
                server_netns: Some(clean_netns_delta(0, 0)),
                client_netns: Some(clean_netns_delta(0, 0)),
                server_qdisc: None,
                client_qdisc: None,
                ebpf_cid_evidence: None,
                knobs: BTreeMap::new(),
                status: TrialStatus::Valid,
                timestamp_unix_ms: 1_700_000_000_000,
            },
        )
        .unwrap();
    }

    let mut verify_emit = EmitOptions::new(PipelineMode::Verify, "verify-partial-svc");
    verify_emit.confirm_dir = Some(vdir_partial);
    verify_emit.profile_path = Some(profile_path);
    let vres = run_emit(&harness, &verify_plan_3, &verify_emit).unwrap();
    assert!(
        vres.report.missing_shards.is_empty(),
        "all 3 shard artifacts are present"
    );
    let cls = &vres.report.per_class[&intel.class_id()];
    assert_eq!(cls.shards_observed.len(), 3);
    assert_eq!(
        cls.shards_with_complete_pairs,
        vec!["shard-0-X64".to_owned()],
        "only shard 0 supplied usable paired committed-vs-baseline coverage across all scenarios & regimes"
    );
    assert_eq!(cls.verdict, ClassVerdict::InsufficientCoverage);
    assert!(!vres.report.overall_passed);
    assert_eq!(vres.report.coverage_gaps.len(), 1);
    assert_eq!(vres.report.coverage_gaps[0].observed, 1);
    assert_eq!(vres.report.coverage_gaps[0].required, 3);
    assert!(
        vres.report_markdown.contains("| 1/3 |"),
        "report markdown should distinguish complete/present shards (1/3):\n{}",
        vres.report_markdown
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round4_review_invariants_same_shard_fit_tune_verify_tune_retire_and_confirm_provenance() {
    let dir = temp_dir("round4-review");
    let harness = HarnessConfig::from_toml_str(SAMPLE_TUNE_HARNESS).unwrap();
    let profile_path = dir.join("profile.toml");
    fs::write(&profile_path, SAMPLE_COMMITTED_PROFILE).unwrap();
    let intel = fp_intel();
    let amd = fp_amd();
    let arm = fp_arm();

    // 1. Codex Code P2: `run_fit` compares each explore candidate strictly against
    //    baselines calibrated on its OWN shard (not pooled across heterogeneous shards).
    let fit_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r4-same-shard".to_owned(),
            shards: 2,
            confirm_shards: Some(2),
            min_shards_per_class: 1,
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let cand0 = &fit_plan.explore_shards[0].candidates[0];
    let cand1 = &fit_plan.explore_shards[1].candidates[0];
    let trials_dir = dir.join("trials-same-shard");
    fs::create_dir_all(&trials_dir).unwrap();

    let append_explore = |fpath: &Path,
                          shard_id: &str,
                          cid: &str,
                          is_base: bool,
                          scen: &str,
                          regime: Regime,
                          p99_ns: u64,
                          goodput: f64,
                          knobs: &BTreeMap<String, KnobValue>| {
        append_trial_jsonl(
            fpath,
            &TrialRecord {
                schema_version: TRIAL_SCHEMA_VERSION,
                run_id: fit_plan.run_id.clone(),
                shard_id: shard_id.to_owned(),
                candidate_id: cid.to_owned(),
                is_baseline: is_base,
                host_class: intel.class_id(),
                host_fingerprint: intel.clone(),
                host_page_size_bytes: Some(4096),
                scenario: scen.to_owned(),
                regime,
                pair_index: None,
                ab_order: None,
                offered_rps: goodput,
                goodput_rps: goodput,
                error_rate: 0.0,
                latency: LatencyPercentiles {
                    p50_ns: p99_ns / 2,
                    p90_ns: p99_ns * 8 / 10,
                    p95_ns: p99_ns * 9 / 10,
                    p99_ns,
                    p999_ns: p99_ns + 500_000,
                    max_ns: p99_ns + 1_000_000,
                },
                server_cpu_secs: Some(1.0),
                host_steal_pct: None,
                completed_requests: 10_000,
                server_netns: Some(clean_netns_delta(0, 0)),
                client_netns: Some(clean_netns_delta(0, 0)),
                server_qdisc: None,
                client_qdisc: None,
                ebpf_cid_evidence: None,
                knobs: knobs.clone(),
                status: TrialStatus::Valid,
                timestamp_unix_ms: 1_700_000_000_000,
            },
        )
        .unwrap();
    };

    // Shard 0 (fast runner): baseline Idle=5ms, Peak=12ms, Overload=11k rps; cand0 = 1.00x baseline.
    // Shard 1 (slower runner on same Intel class): baseline Idle=12ms, Peak=28ms, Overload=6.6k rps;
    // cand1 matches Shard 1 Idle/Moderate/Overload exactly and cuts Peak p99 to 20ms (-28.6%)!
    let t0 = trials_dir.join("trials-0-X64.jsonl");
    let t1 = trials_dir.join("trials-1-X64.jsonl");
    for scen in ["lan", "cross_region"] {
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            let s0_p99 = if regime == Regime::Peak {
                12_000_000
            } else {
                5_000_000
            };
            let s1_base_p99 = if regime == Regime::Peak {
                28_000_000
            } else {
                12_000_000
            };
            let s1_cand_p99 = if regime == Regime::Peak {
                20_000_000
            } else {
                12_000_000
            };
            append_explore(
                &t0,
                "shard-0-X64",
                BASELINE_CANDIDATE_ID,
                true,
                scen,
                regime,
                s0_p99,
                11_000.0,
                &BTreeMap::new(),
            );
            append_explore(
                &t0,
                "shard-0-X64",
                &cand0.candidate_id,
                false,
                scen,
                regime,
                s0_p99,
                11_000.0,
                &cand0.knobs,
            );
            append_explore(
                &t1,
                "shard-1-X64",
                BASELINE_CANDIDATE_ID,
                true,
                scen,
                regime,
                s1_base_p99,
                6_600.0,
                &BTreeMap::new(),
            );
            append_explore(
                &t1,
                "shard-1-X64",
                &cand1.candidate_id,
                false,
                scen,
                regime,
                s1_cand_p99,
                6_600.0,
                &cand1.knobs,
            );
        }
    }

    let fit_same_shard = run_fit(
        &harness,
        &fit_plan,
        &FitOptions {
            trials_dir: Some(trials_dir),
            ..FitOptions::default()
        },
    )
    .unwrap();
    let intel_fit = &fit_same_shard.per_class[&intel.class_id()];
    assert!(
        intel_fit.rejected.is_empty(),
        "cand1 on slower shard 1 must NOT fail low-load or overload guards against shard 0's faster baseline: {:?}",
        intel_fit.rejected
    );
    assert_eq!(
        intel_fit.top_k[0].candidate.candidate_id,
        cand1.candidate_id
    );
    assert!(
        (intel_fit.top_k[0].mean_loss - (20.0 / 28.0)).abs() < 1e-6,
        "cand1 normalized peak loss must reflect shard 1's own 28ms baseline, got {}",
        intel_fit.top_k[0].mean_loss
    );

    // 2. Astra: Preserve the last tune bundle's file inventory across an intervening
    //    `emit --mode verify --out-dir <bundle>` run so a subsequent tune still retires stale files!
    let mut tvt_tune_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r4-tvt-tune".to_owned(),
            shards: 1,
            confirm_shards: Some(2),
            min_shards_per_class: 1,
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let bbr_knobs = BTreeMap::from([(
        "sysctl.net.ipv4.tcp_congestion_control".to_owned(),
        KnobValue::String("bbr".to_owned()),
    )]);
    let cubic_knobs = BTreeMap::from([(
        "sysctl.net.ipv4.tcp_congestion_control".to_owned(),
        KnobValue::String("cubic".to_owned()),
    )]);
    let fit_tvt_1 = dir.join("fit-tvt-1.json");
    authorize_synthetic_candidates(
        &mut tvt_tune_plan,
        &fit_tvt_1,
        &[
            (&intel, "cand-bbr", &bbr_knobs),
            (&amd, "cand-cubic", &cubic_knobs),
        ],
    );
    let fit_tvt_2 = dir.join("fit-tvt-2.json");
    authorize_synthetic_candidates(
        &mut tvt_tune_plan,
        &fit_tvt_2,
        &[
            (&intel, "cand-bbr", &bbr_knobs),
            (&amd, "cand-bbr", &bbr_knobs),
        ],
    );

    let write_paired_confirm = |fpath: &Path,
                                run_id: &str,
                                shard_id: &str,
                                fp: &HostFingerprint,
                                cand_id: &str,
                                knobs: &BTreeMap<String, KnobValue>,
                                improve_peak: bool| {
        for scen in ["lan", "cross_region"] {
            for rep in 0..4usize {
                let order = if rep % 2 == 0 {
                    AbOrder::Ab
                } else {
                    AbOrder::Ba
                };
                let jitter = (rep as u64) * 10_000;
                for regime in [
                    Regime::Idle,
                    Regime::Moderate,
                    Regime::Peak,
                    Regime::Overload,
                ] {
                    for (cid, is_base, p99, rec_knobs) in [
                        (
                            BASELINE_CANDIDATE_ID,
                            true,
                            20_000_000 + jitter,
                            BTreeMap::new(),
                        ),
                        (
                            cand_id,
                            false,
                            if improve_peak && regime == Regime::Peak {
                                14_000_000 + jitter
                            } else {
                                20_000_000 + jitter
                            },
                            knobs.clone(),
                        ),
                    ] {
                        append_trial_jsonl(
                            fpath,
                            &TrialRecord {
                                schema_version: TRIAL_SCHEMA_VERSION,
                                run_id: run_id.to_owned(),
                                shard_id: shard_id.to_owned(),
                                candidate_id: cid.to_owned(),
                                is_baseline: is_base,
                                host_class: fp.class_id(),
                                host_fingerprint: fp.clone(),
                                host_page_size_bytes: Some(4096),
                                scenario: scen.to_owned(),
                                regime,
                                pair_index: Some(rep),
                                ab_order: Some(order),
                                offered_rps: 5_000.0,
                                goodput_rps: 5_000.0,
                                error_rate: 0.0,
                                latency: LatencyPercentiles {
                                    p50_ns: p99 / 2,
                                    p90_ns: p99 * 8 / 10,
                                    p95_ns: p99 * 9 / 10,
                                    p99_ns: p99,
                                    p999_ns: p99 + 500_000,
                                    max_ns: p99 + 1_000_000,
                                },
                                server_cpu_secs: Some(1.0),
                                host_steal_pct: None,
                                completed_requests: 10_000,
                                server_netns: Some(clean_netns_delta(0, 0)),
                                client_netns: Some(clean_netns_delta(0, 0)),
                                server_qdisc: None,
                                client_qdisc: None,
                                ebpf_cid_evidence: None,
                                knobs: rec_knobs,
                                status: TrialStatus::Valid,
                                timestamp_unix_ms: 1_700_000_000_000,
                            },
                        )
                        .unwrap();
                    }
                }
            }
        }
    };

    let bundle_dir = dir.join("tvt-bundle");
    let cdir_tvt_1 = dir.join("confirm-tvt-1");
    let cdir_tvt_verify = dir.join("confirm-tvt-verify");
    let cdir_tvt_2 = dir.join("confirm-tvt-2");
    fs::create_dir_all(&cdir_tvt_1).unwrap();
    fs::create_dir_all(&cdir_tvt_verify).unwrap();
    fs::create_dir_all(&cdir_tvt_2).unwrap();

    // Tune #1: Intel=bbr, AMD=cubic -> creates per-class AMD/Intel sysctl confs.
    write_paired_confirm(
        &cdir_tvt_1.join("confirm-0-X64.jsonl"),
        &tvt_tune_plan.run_id,
        "shard-0-X64",
        &intel,
        "cand-bbr",
        &bbr_knobs,
        true,
    );
    write_paired_confirm(
        &cdir_tvt_1.join("confirm-1-X64.jsonl"),
        &tvt_tune_plan.run_id,
        "shard-1-X64",
        &amd,
        "cand-cubic",
        &cubic_knobs,
        true,
    );
    let mut tvt_emit_1 = EmitOptions::new(PipelineMode::Tune, "tvt-svc");
    tvt_emit_1.confirm_dir = Some(cdir_tvt_1);
    tvt_emit_1.fit_path = Some(fit_tvt_1);
    tvt_emit_1.profile_path = Some(profile_path.clone());
    tvt_emit_1.out_dir = Some(bundle_dir.clone());
    let _ = run_emit(&harness, &tvt_tune_plan, &tvt_emit_1).unwrap();

    let amd_conf = bundle_dir.join(format!("sysctl/99-tvt-svc.{}.conf", amd.class_id()));
    let intel_conf = bundle_dir.join(format!("sysctl/99-tvt-svc.{}.conf", intel.class_id()));
    assert!(amd_conf.exists() && intel_conf.exists());

    // Add repo-owned files that MUST survive all runs.
    let repo_prod_yaml = bundle_dir.join("k8s-sysctls.production.yaml");
    fs::write(&repo_prod_yaml, "kind: Pod # repo-owned\n").unwrap();

    // Verify run into the SAME `bundle_dir`: overwrites `emit-report.json` while
    // carrying forward `tune_bundle` inventory!
    let committed_bundle_profile = bundle_dir.join("profile.toml");
    let tvt_verify_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r4-tvt-verify".to_owned(),
            shards: 1,
            min_shards_per_class: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(committed_bundle_profile.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    write_paired_confirm(
        &cdir_tvt_verify.join("confirm-0-X64.jsonl"),
        &tvt_verify_plan.run_id,
        "shard-0-X64",
        &intel,
        COMMITTED_CANDIDATE_ID,
        &BTreeMap::new(),
        false,
    );
    let mut tvt_verify_emit = EmitOptions::new(PipelineMode::Verify, "tvt-svc");
    tvt_verify_emit.confirm_dir = Some(cdir_tvt_verify);
    tvt_verify_emit.profile_path = Some(committed_bundle_profile);
    tvt_verify_emit.out_dir = Some(bundle_dir.clone());
    let verify_out = run_emit(&harness, &tvt_verify_plan, &tvt_verify_emit).unwrap();
    assert!(verify_out.report.overall_passed);
    assert!(
        verify_out.report.tune_bundle.is_some(),
        "verify emit must carry forward the last tune bundle's file inventory"
    );
    assert!(amd_conf.exists() && intel_conf.exists());

    // Tune #2: Both Intel & AMD now adopt shared `bbr` -> stale AMD/Intel class confs
    // MUST still be retired even after the intervening verify run!
    write_paired_confirm(
        &cdir_tvt_2.join("confirm-0-X64.jsonl"),
        &tvt_tune_plan.run_id,
        "shard-0-X64",
        &intel,
        "cand-bbr",
        &bbr_knobs,
        true,
    );
    write_paired_confirm(
        &cdir_tvt_2.join("confirm-1-X64.jsonl"),
        &tvt_tune_plan.run_id,
        "shard-1-X64",
        &amd,
        "cand-bbr",
        &bbr_knobs,
        true,
    );
    let mut tvt_emit_2 = EmitOptions::new(PipelineMode::Tune, "tvt-svc");
    tvt_emit_2.confirm_dir = Some(cdir_tvt_2.clone());
    tvt_emit_2.fit_path = Some(fit_tvt_2.clone());
    tvt_emit_2.profile_path = Some(profile_path.clone());
    tvt_emit_2.out_dir = Some(bundle_dir.clone());
    let _ = run_emit(&harness, &tvt_tune_plan, &tvt_emit_2).unwrap();
    assert!(
        !amd_conf.exists() && !intel_conf.exists(),
        "stale class-specific .conf files must retire after tune -> verify -> tune"
    );
    assert!(repo_prod_yaml.exists());

    // 3. Codex Security P2: Reject unplanned candidates, knob tampering, forged shard IDs,
    //    unexpected shard filenames, arch mismatches, and mixed-host shard files.
    // 3a. Missing `--fit` in `tune` mode fails closed.
    let mut no_fit_emit = EmitOptions::new(PipelineMode::Tune, "sec-svc");
    no_fit_emit.confirm_dir = Some(cdir_tvt_2);
    no_fit_emit.profile_path = Some(profile_path.clone());
    assert!(matches!(
        run_emit(&harness, &tvt_tune_plan, &no_fit_emit),
        Err(PipelineError::InvalidInput { ref field, .. }) if field == "fit"
    ));

    // 3b. Forged candidate ID absent from fit.json top-K fails closed with Integrity.
    let forged_cand_dir = dir.join("confirm-forged-cand");
    fs::create_dir_all(&forged_cand_dir).unwrap();
    write_paired_confirm(
        &forged_cand_dir.join("confirm-0-X64.jsonl"),
        &tvt_tune_plan.run_id,
        "shard-0-X64",
        &intel,
        "cand-forged-arbitrary",
        &bbr_knobs,
        true,
    );
    let mut forged_emit = EmitOptions::new(PipelineMode::Tune, "sec-svc");
    forged_emit.confirm_dir = Some(forged_cand_dir);
    forged_emit.fit_path = Some(fit_tvt_2.clone());
    forged_emit.profile_path = Some(profile_path.clone());
    assert!(matches!(
        run_emit(&harness, &tvt_tune_plan, &forged_emit),
        Err(PipelineError::Integrity { .. })
    ));

    // 3c. Authorized candidate ID (`cand-bbr`) with tampered record knobs fails closed.
    let tampered_knobs_dir = dir.join("confirm-tampered-knobs");
    fs::create_dir_all(&tampered_knobs_dir).unwrap();
    write_paired_confirm(
        &tampered_knobs_dir.join("confirm-0-X64.jsonl"),
        &tvt_tune_plan.run_id,
        "shard-0-X64",
        &intel,
        "cand-bbr",
        &cubic_knobs, // differs from authorized `bbr_knobs`!
        true,
    );
    let mut tampered_emit = EmitOptions::new(PipelineMode::Tune, "sec-svc");
    tampered_emit.confirm_dir = Some(tampered_knobs_dir);
    tampered_emit.fit_path = Some(fit_tvt_2.clone());
    tampered_emit.profile_path = Some(profile_path.clone());
    assert!(matches!(
        run_emit(&harness, &tvt_tune_plan, &tampered_emit),
        Err(PipelineError::Integrity { .. })
    ));

    // 3d. Single forged file `confirm-0-X64.jsonl` claiming records for `shard-1-X64` fails closed.
    let forged_shard_dir = dir.join("confirm-forged-shard");
    fs::create_dir_all(&forged_shard_dir).unwrap();
    write_paired_confirm(
        &forged_shard_dir.join("confirm-0-X64.jsonl"),
        &tvt_tune_plan.run_id,
        "shard-1-X64", // does not match `confirm-0-X64.jsonl`!
        &intel,
        "cand-bbr",
        &bbr_knobs,
        true,
    );
    let mut forged_shard_emit = EmitOptions::new(PipelineMode::Tune, "sec-svc");
    forged_shard_emit.confirm_dir = Some(forged_shard_dir);
    forged_shard_emit.fit_path = Some(fit_tvt_2.clone());
    forged_shard_emit.profile_path = Some(profile_path.clone());
    assert!(matches!(
        run_emit(&harness, &tvt_tune_plan, &forged_shard_emit),
        Err(PipelineError::Integrity { .. })
    ));

    // 3e. Unexpected shard filename `confirm-99-X64.jsonl` fails closed.
    let unexp_file_dir = dir.join("confirm-unexp-file");
    fs::create_dir_all(&unexp_file_dir).unwrap();
    write_paired_confirm(
        &unexp_file_dir.join("confirm-99-X64.jsonl"),
        &tvt_tune_plan.run_id,
        "shard-0-X64",
        &intel,
        "cand-bbr",
        &bbr_knobs,
        true,
    );
    let mut unexp_emit = EmitOptions::new(PipelineMode::Tune, "sec-svc");
    unexp_emit.confirm_dir = Some(unexp_file_dir);
    unexp_emit.fit_path = Some(fit_tvt_2.clone());
    unexp_emit.profile_path = Some(profile_path.clone());
    assert!(matches!(
        run_emit(&harness, &tvt_tune_plan, &unexp_emit),
        Err(PipelineError::Integrity { .. })
    ));

    // 3f. Arch mismatch (`ARM64` fingerprint inside `confirm-0-X64.jsonl`) fails closed.
    let wrong_arch_dir = dir.join("confirm-wrong-arch");
    fs::create_dir_all(&wrong_arch_dir).unwrap();
    write_paired_confirm(
        &wrong_arch_dir.join("confirm-0-X64.jsonl"),
        &tvt_tune_plan.run_id,
        "shard-0-X64",
        &arm,
        "cand-bbr",
        &bbr_knobs,
        true,
    );
    let mut wrong_arch_emit = EmitOptions::new(PipelineMode::Tune, "sec-svc");
    wrong_arch_emit.confirm_dir = Some(wrong_arch_dir);
    wrong_arch_emit.fit_path = Some(fit_tvt_2.clone());
    wrong_arch_emit.profile_path = Some(profile_path.clone());
    assert!(matches!(
        run_emit(&harness, &tvt_tune_plan, &wrong_arch_emit),
        Err(PipelineError::Integrity { .. })
    ));

    // 3g. Single shard file mixing two host fingerprints (Intel + AMD) fails closed.
    let mixed_fp_dir = dir.join("confirm-mixed-fp");
    fs::create_dir_all(&mixed_fp_dir).unwrap();
    let mixed_path = mixed_fp_dir.join("confirm-0-X64.jsonl");
    write_paired_confirm(
        &mixed_path,
        &tvt_tune_plan.run_id,
        "shard-0-X64",
        &intel,
        "cand-bbr",
        &bbr_knobs,
        true,
    );
    write_paired_confirm(
        &mixed_path,
        &tvt_tune_plan.run_id,
        "shard-0-X64",
        &amd,
        "cand-bbr",
        &bbr_knobs,
        true,
    );
    let mut mixed_fp_emit = EmitOptions::new(PipelineMode::Tune, "sec-svc");
    mixed_fp_emit.confirm_dir = Some(mixed_fp_dir);
    mixed_fp_emit.fit_path = Some(fit_tvt_2.clone());
    mixed_fp_emit.profile_path = Some(profile_path.clone());
    assert!(matches!(
        run_emit(&harness, &tvt_tune_plan, &mixed_fp_emit),
        Err(PipelineError::Integrity { .. })
    ));

    // 3h. Tampered `fit.json` with an unplanned candidate absent from `plan.json` fails closed
    //     in BOTH `run_confirm` and `run_emit`.
    let mut bad_fit = FitResult::from_file(&fit_tvt_2).unwrap();
    bad_fit
        .global_top_k
        .push(cargo_tokio_tune::pipeline::CandidateSpec {
            candidate_id: "cand-unplanned-in-fit".to_owned(),
            knobs: bbr_knobs,
        });
    let bad_fit_path = dir.join("fit-tampered.json");
    bad_fit.write_to_file(&bad_fit_path).unwrap();
    let mut dummy_exec = SyntheticExecutor::new(intel, SyntheticProfile::TuneMultiClass);
    assert!(matches!(
        run_confirm(
            &harness,
            &tvt_tune_plan,
            Some(&bad_fit),
            &ConfirmOptions {
                shard: 0,
                runner_arch: "X64".to_owned(),
                ..ConfirmOptions::default()
            },
            &mut dummy_exec,
        ),
        Err(PipelineError::Integrity { .. })
    ));
    let mut bad_fit_emit = EmitOptions::new(PipelineMode::Tune, "sec-svc");
    bad_fit_emit.confirm_dir = Some(dir.join("confirm-tvt-2"));
    bad_fit_emit.fit_path = Some(bad_fit_path);
    bad_fit_emit.profile_path = Some(profile_path);
    assert!(matches!(
        run_emit(&harness, &tvt_tune_plan, &bad_fit_emit),
        Err(PipelineError::Integrity { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round5_review_invariants_derived_trial_sysctls_all_fixed_regimes_and_canonical_out() {
    use cargo_tokio_tune::pipeline::{
        derive_trial_sysctls_for_profile, validate_shard_output_path,
    };

    let dir = temp_dir("round5-review");
    let cfg_path = dir.join("tokio-tune.toml");
    let profile_path = dir.join("profile.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    fs::write(&profile_path, SAMPLE_COMMITTED_PROFILE).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let intel = fp_intel();

    // 1. Codex Code P1: Candidate and committed trials receive Tier-1 derived
    //    kernel buffer ceilings (`rmem_max`, `wmem_max`, `tcp_rmem`, `tcp_wmem`,
    //    `udp_mem`, `optmem_max`) transactionally while baselines remain unmodified.
    let big_buf_profile = Profile::from_toml_str(
        r#"
schema_version = 2
[network]
target_rtt = "80ms"
target_bandwidth = "1Gbit"
[socket.quic_udp]
recv_buffer = "32MiB"
send_buffer = "16MiB"
[quinn.public]
socket = "quic_udp"
receive_window = "bdp * 2"
send_window = "bdp"
"#,
    )
    .unwrap();
    let searched = BTreeMap::from([("net.ipv4.tcp_notsent_lowat".to_owned(), "131072".to_owned())]);
    let derived = derive_trial_sysctls_for_profile(
        &big_buf_profile,
        &intel,
        Some(4096),
        DEFAULT_EXPECTED_CONNECTIONS,
        &searched,
    )
    .unwrap();
    assert_eq!(
        derived.get("net.core.rmem_max").map(String::as_str),
        Some("33554432"),
        "derived rmem_max must cover 32MiB socket recv_buffer"
    );
    assert_eq!(
        derived.get("net.core.wmem_max").map(String::as_str),
        Some("16777216"),
        "derived wmem_max must cover 16MiB socket send_buffer"
    );
    assert!(derived.contains_key("net.ipv4.tcp_rmem"));
    assert!(derived.contains_key("net.ipv4.tcp_wmem"));
    assert!(derived.contains_key("net.ipv4.udp_mem"));
    assert!(derived.contains_key("net.core.optmem_max"));
    assert_eq!(
        derived
            .get("net.ipv4.tcp_notsent_lowat")
            .map(String::as_str),
        Some("131072")
    );

    // Runtime-only profile without `[network]`, `[socket.*]`, or `[quinn.*]` emits
    // zero derived buffer ceilings while still applying the 6 curated baseline
    // sysctls emitted in every `99-<svc>.conf`.
    let rt_only =
        Profile::from_toml_str("schema_version = 2\n[runtime.main]\nevent_interval = 31\n")
            .unwrap();
    let rt_sysctls = derive_trial_sysctls_for_profile(
        &rt_only,
        &intel,
        Some(4096),
        DEFAULT_EXPECTED_CONNECTIONS,
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(rt_sysctls.len(), 6);
    assert_eq!(
        rt_sysctls.get("net.core.somaxconn").map(String::as_str),
        Some("4096")
    );
    assert_eq!(
        rt_sysctls
            .get("net.ipv4.tcp_max_syn_backlog")
            .map(String::as_str),
        Some("8192")
    );
    assert_eq!(
        rt_sysctls
            .get("net.ipv4.ip_local_port_range")
            .map(String::as_str),
        Some("10240 65535")
    );
    assert_eq!(
        rt_sysctls.get("net.ipv4.tcp_fastopen").map(String::as_str),
        Some("3")
    );
    assert_eq!(
        rt_sysctls
            .get("net.ipv4.tcp_mtu_probing")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        rt_sysctls
            .get("net.core.netdev_max_backlog")
            .map(String::as_str),
        Some("16384")
    );
    for derived_key in [
        "net.core.rmem_max",
        "net.core.wmem_max",
        "net.ipv4.tcp_rmem",
        "net.ipv4.tcp_wmem",
        "net.ipv4.udp_mem",
        "net.core.optmem_max",
    ] {
        assert!(
            !rt_sysctls.contains_key(derived_key),
            "runtime-only profile must not emit derived key `{derived_key}`"
        );
    }

    // Capturing executor verifies `run_explore` and `run_confirm` (both Tune & Verify)
    // attach derived buffer ceilings to candidate/committed TrialRequests and NEVER to baselines.
    struct CapturingExecutor {
        inner: SyntheticExecutor,
        captured: Vec<(String, bool, BTreeMap<String, String>)>,
    }
    impl TrialExecutor for CapturingExecutor {
        fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
            self.inner.fingerprint()
        }
        fn page_size_bytes(&self) -> Option<u64> {
            self.inner.page_size_bytes()
        }
        fn execute_trial(
            &mut self,
            harness: &HarnessConfig,
            req: &TrialRequest,
        ) -> Result<TrialRecord, PipelineError> {
            self.captured.push((
                req.candidate_id.clone(),
                req.is_baseline,
                req.sysctls.clone(),
            ));
            self.inner.execute_trial(harness, req)
        }
    }

    let tune_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r5-derived-sysctls".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            min_shards_per_class: 1,
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let mut cap_exec = CapturingExecutor {
        inner: SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneMultiClass),
        captured: Vec::new(),
    };
    let _ = run_explore(
        &harness,
        &tune_plan,
        &ExploreOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            base_profile: Some(profile_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            ..ExploreOptions::default()
        },
        &mut cap_exec,
    )
    .unwrap();
    assert!(
        cap_exec
            .captured
            .iter()
            .filter(|(_, is_base, _)| *is_base)
            .all(|(_, _, sys)| sys.is_empty()),
        "baseline explore trials must run with unmodified sysctls"
    );
    assert!(
        cap_exec
            .captured
            .iter()
            .filter(|(_, is_base, _)| !*is_base)
            .all(|(_, _, sys)| sys.contains_key("net.core.rmem_max")
                && sys.contains_key("net.core.wmem_max")
                && sys.contains_key("net.ipv4.tcp_rmem")),
        "candidate explore trials must include derived buffer ceilings"
    );

    // Verify-mode confirm on a standalone `profile.toml` (no committed `sysctl/`
    // companion) MUST preserve untouched OS kernel defaults, whereas a committed
    // bundle WITH `sysctl/99-<svc>.conf` applies its derived buffer ceilings.
    let standalone_verify_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r5-verify-standalone".to_owned(),
            shards: 1,
            min_shards_per_class: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    cap_exec.captured.clear();
    let _ = run_confirm(
        &harness,
        &standalone_verify_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 1,
            profile_path: Some(profile_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            ..ConfirmOptions::default()
        },
        &mut cap_exec,
    )
    .unwrap();
    assert!(
        cap_exec
            .captured
            .iter()
            .filter(|(cid, _, _)| cid == COMMITTED_CANDIDATE_ID)
            .all(|(_, _, sys)| sys.is_empty()),
        "standalone profile without sysctl companion must preserve untouched kernel defaults"
    );

    let committed_bundle_dir = dir.join("r5-committed-bundle");
    fs::create_dir_all(committed_bundle_dir.join("sysctl")).unwrap();
    let committed_bundle_profile = committed_bundle_dir.join("profile.toml");
    fs::write(&committed_bundle_profile, SAMPLE_COMMITTED_PROFILE).unwrap();
    fs::write(
        committed_bundle_dir.join("sysctl/99-api-server.conf"),
        "net.core.rmem_max = 16777216\nnet.core.wmem_max = 16777216\n",
    )
    .unwrap();
    let verify_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r5-verify-derived".to_owned(),
            service: Some("api-server".to_owned()),
            shards: 1,
            min_shards_per_class: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(committed_bundle_profile.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    cap_exec.captured.clear();
    let _ = run_confirm(
        &harness,
        &verify_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 1,
            profile_path: Some(committed_bundle_profile),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            ..ConfirmOptions::default()
        },
        &mut cap_exec,
    )
    .unwrap();
    assert!(
        cap_exec
            .captured
            .iter()
            .filter(|(cid, _, _)| cid == COMMITTED_CANDIDATE_ID)
            .all(|(_, _, sys)| sys.contains_key("net.core.rmem_max")
                && sys.contains_key("net.core.wmem_max")),
        "committed bundle confirm trials must apply committed derived buffer ceilings"
    );

    // 2. Astra: `fit` MUST reject a peak-only candidate missing Idle/Moderate/Overload
    //    observations instead of letting it displace a fully measured candidate!
    let c0 = &tune_plan.explore_shards[0].candidates[0];
    let c1 = &tune_plan.explore_shards[0].candidates[1];
    let peak_only_dir = dir.join("trials-peak-only");
    fs::create_dir_all(&peak_only_dir).unwrap();
    let peak_only_file = peak_only_dir.join("trials-0-X64.jsonl");
    for scen in ["lan", "cross_region"] {
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            let write_row =
                |cid: &str, is_base: bool, p99_ns: u64, knobs: &BTreeMap<String, KnobValue>| {
                    append_trial_jsonl(
                        &peak_only_file,
                        &TrialRecord {
                            schema_version: TRIAL_SCHEMA_VERSION,
                            run_id: tune_plan.run_id.clone(),
                            shard_id: "shard-0-X64".to_owned(),
                            candidate_id: cid.to_owned(),
                            is_baseline: is_base,
                            host_class: intel.class_id(),
                            host_fingerprint: intel.clone(),
                            host_page_size_bytes: Some(4096),
                            scenario: scen.to_owned(),
                            regime,
                            pair_index: None,
                            ab_order: None,
                            offered_rps: 5_000.0,
                            goodput_rps: 5_000.0,
                            error_rate: 0.0,
                            latency: LatencyPercentiles {
                                p50_ns: p99_ns / 2,
                                p90_ns: p99_ns * 8 / 10,
                                p95_ns: p99_ns * 9 / 10,
                                p99_ns,
                                p999_ns: p99_ns + 500_000,
                                max_ns: p99_ns + 1_000_000,
                            },
                            server_cpu_secs: Some(1.0),
                            host_steal_pct: None,
                            completed_requests: 10_000,
                            server_netns: Some(clean_netns_delta(0, 0)),
                            client_netns: Some(clean_netns_delta(0, 0)),
                            server_qdisc: None,
                            client_qdisc: None,
                            ebpf_cid_evidence: None,
                            knobs: knobs.clone(),
                            status: TrialStatus::Valid,
                            timestamp_unix_ms: 1_700_000_000_000,
                        },
                    )
                    .unwrap();
                };
            // Complete baseline across all 4 fixed regimes.
            write_row(BASELINE_CANDIDATE_ID, true, 20_000_000, &BTreeMap::new());
            // c0: PEAK ONLY (apparently 2x faster, 10ms vs 20ms, but zero Idle/Moderate/Overload!)
            if regime == Regime::Peak {
                write_row(&c0.candidate_id, false, 10_000_000, &c0.knobs);
            }
            // c1: fully measured across ALL 4 fixed regimes (16ms Peak vs 20ms baseline).
            let c1_p99 = if regime == Regime::Peak {
                16_000_000
            } else {
                20_000_000
            };
            write_row(&c1.candidate_id, false, c1_p99, &c1.knobs);
        }
    }
    let fit_complete = run_fit(
        &harness,
        &tune_plan,
        &FitOptions {
            trials_dir: Some(peak_only_dir),
            ..FitOptions::default()
        },
    )
    .unwrap();
    let cls_fit = &fit_complete.per_class[&intel.class_id()];
    assert_eq!(
        cls_fit.top_k.len(),
        1,
        "only the fully measured candidate may enter top_k"
    );
    assert_eq!(cls_fit.top_k[0].candidate.candidate_id, c1.candidate_id);
    assert!(
        cls_fit
            .rejected
            .iter()
            .any(|r| r.candidate_id == c0.candidate_id
                && r.reasons
                    .iter()
                    .any(|msg| msg.contains("missing same-shard"))),
        "peak-only candidate must be rejected with missing-regime reason: {:?}",
        cls_fit.rejected
    );

    // 3. Astra: Non-canonical `--out` filenames fail IMMEDIATELY before executing
    //    any trials (both in library stages and in CLI) and name the canonical filename!
    let bad_explore_out = dir.join("nightly-results.jsonl");
    cap_exec.captured.clear();
    let err = run_explore(
        &harness,
        &tune_plan,
        &ExploreOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            base_profile: Some(profile_path.clone()),
            out_path: Some(bad_explore_out.clone()),
            ..ExploreOptions::default()
        },
        &mut cap_exec,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("trials-0-X64.jsonl"),
        "error must name expected canonical filename: {err}"
    );
    assert!(
        cap_exec.captured.is_empty(),
        "must execute zero trials when --out filename is non-canonical"
    );
    assert!(!bad_explore_out.exists());

    let bad_confirm_out = dir.join("nightly-confirm.jsonl");
    let err_conf = run_confirm(
        &harness,
        &verify_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            profile_path: Some(profile_path),
            out_path: Some(bad_confirm_out.clone()),
            ..ConfirmOptions::default()
        },
        &mut cap_exec,
    )
    .unwrap_err();
    assert!(
        err_conf.to_string().contains("confirm-0-X64.jsonl"),
        "error must name expected canonical filename: {err_conf}"
    );
    assert!(cap_exec.captured.is_empty());
    assert!(!bad_confirm_out.exists());

    // Unplanned arch with explicit `--out` also fails closed naming planned files.
    assert!(
        validate_shard_output_path(
            "explore",
            0,
            "ARM64",
            &tune_plan.expected_explore_shards,
            Some(&dir.join("trials-0-ARM64.jsonl")),
        )
        .is_err()
    );

    // CLI `--dry-run` rejects non-canonical `--out` up front too.
    let tune_plan_path = dir.join("tune-plan.json");
    tune_plan.write_to_file(&tune_plan_path).unwrap();
    let mut cli_out = Vec::new();
    let mut cli_err = Vec::new();
    let cli_res = run_with_args(
        [
            "cargo-tokio-tune",
            "explore",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            tune_plan_path.to_str().unwrap(),
            "--shard",
            "0",
            "--runner-arch",
            "X64",
            "--out",
            bad_explore_out.to_str().unwrap(),
            "--dry-run",
        ],
        &mut cli_out,
        &mut cli_err,
    );
    assert!(cli_res.is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round6_review_invariants_verify_searched_sysctls_base_pinning_and_expected_conns() {
    use cargo_tokio_tune::pipeline::{
        derive_trial_sysctls_for_profile, load_committed_searched_sysctls,
    };

    let dir = temp_dir("round6-review");
    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let intel = fp_intel();
    let amd = fp_amd();
    let intel_class = intel.class_id();
    let amd_class = amd.class_id();

    // -------------------------------------------------------------------------
    // 1. Codex Code P1: Verify mode pins, loads, applies, and coherence-checks
    //    committed class-specific (and base-fallback) searched sysctls + qdisc.
    // -------------------------------------------------------------------------
    let bundle_dir = dir.join("committed-bundle");
    let sysctl_dir = bundle_dir.join("sysctl");
    fs::create_dir_all(&sysctl_dir).unwrap();
    let committed_profile = bundle_dir.join("profile.toml");
    fs::write(&committed_profile, SAMPLE_COMMITTED_PROFILE).unwrap();

    // Base companion: searched `cubic` + `fq`, plus Tier-3 baseline `netdev_max_backlog = 16384`
    // (which MUST NOT be misclassified as a searched sysctl!).
    let base_conf = sysctl_dir.join("99-api-server.conf");
    fs::write(
        &base_conf,
        "\
# /etc/sysctl.d/99-api-server.conf
# --- derived (from profile.toml) ---
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216

# --- searched ---
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = cubic

# --- baseline ---
net.core.somaxconn = 4096
net.core.netdev_max_backlog = 16384
",
    )
    .unwrap();

    // Class-specific Intel companion: overrides qdisc (`fq_codel`), congestion control (`bbr`),
    // and every other searched sysctl field.
    let intel_conf = sysctl_dir.join(format!("99-api-server.{intel_class}.conf"));
    fs::write(
        &intel_conf,
        "\
# /etc/sysctl.d/99-api-server.conf
# --- derived (from profile.toml) ---
net.core.rmem_max = 16777216

# --- searched ---
net.core.default_qdisc = fq_codel
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_autocorking = 0
net.core.busy_poll = 0
net.core.busy_read = 0
net.core.netdev_max_backlog = 32768
net.core.netdev_budget = 600

# --- baseline ---
net.core.somaxconn = 4096
",
    )
    .unwrap();

    let verify_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r6-verify-sysctls".to_owned(),
            shards: 2,
            min_shards_per_class: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(committed_profile.clone()),
            expected_connections: 2_000,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(verify_plan.committed_sysctl_sha256.len(), 2);
    assert!(
        verify_plan
            .committed_sysctl_sha256
            .contains_key("99-api-server.conf")
    );
    assert!(
        verify_plan
            .committed_sysctl_sha256
            .contains_key(&format!("99-api-server.{intel_class}.conf"))
    );

    // Capturing executor recording sysctls, qdisc, and expected_connections on every trial.
    struct CapturedTrial {
        candidate_id: String,
        is_baseline: bool,
        qdisc: String,
        expected_connections: u64,
        profile: Option<Profile>,
        sysctls: BTreeMap<String, String>,
    }
    struct DetailedCaptureExecutor {
        inner: SyntheticExecutor,
        captured: Vec<CapturedTrial>,
    }
    impl TrialExecutor for DetailedCaptureExecutor {
        fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
            self.inner.fingerprint()
        }
        fn page_size_bytes(&self) -> Option<u64> {
            self.inner.page_size_bytes()
        }
        fn execute_trial(
            &mut self,
            harness: &HarnessConfig,
            req: &TrialRequest,
        ) -> Result<TrialRecord, PipelineError> {
            self.captured.push(CapturedTrial {
                candidate_id: req.candidate_id.clone(),
                is_baseline: req.is_baseline,
                qdisc: req.qdisc.clone(),
                expected_connections: req.expected_connections,
                profile: req.profile.clone(),
                sysctls: req.sysctls.clone(),
            });
            self.inner.execute_trial(harness, req)
        }
    }

    let confirm_dir = dir.join("verify-confirm");
    fs::create_dir_all(&confirm_dir).unwrap();

    // Shard 0 runs on Intel -> MUST load class-specific `99-api-server.<intel>.conf`.
    let mut intel_cap = DetailedCaptureExecutor {
        inner: SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyPass),
        captured: Vec::new(),
    };
    let _ = run_confirm(
        &harness,
        &verify_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(committed_profile.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(confirm_dir.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut intel_cap,
    )
    .unwrap();
    let intel_committed_reqs: Vec<_> = intel_cap
        .captured
        .iter()
        .filter(|t| t.candidate_id == COMMITTED_CANDIDATE_ID && !t.is_baseline)
        .collect();
    assert!(!intel_committed_reqs.is_empty());
    for t in &intel_committed_reqs {
        assert_eq!(
            t.qdisc, "fq_codel",
            "Intel verify must apply committed qdisc"
        );
        assert_eq!(t.expected_connections, 2_000);
        assert_eq!(
            t.sysctls
                .get("net.ipv4.tcp_congestion_control")
                .map(String::as_str),
            Some("bbr")
        );
        assert_eq!(
            t.sysctls
                .get("net.ipv4.tcp_notsent_lowat")
                .map(String::as_str),
            Some("16384")
        );
        assert_eq!(
            t.sysctls
                .get("net.ipv4.tcp_slow_start_after_idle")
                .map(String::as_str),
            Some("0")
        );
        assert_eq!(
            t.sysctls
                .get("net.ipv4.tcp_autocorking")
                .map(String::as_str),
            Some("0")
        );
        assert_eq!(
            t.sysctls
                .get("net.core.netdev_max_backlog")
                .map(String::as_str),
            Some("32768")
        );
        assert_eq!(
            t.sysctls.get("net.core.netdev_budget").map(String::as_str),
            Some("600")
        );
        assert!(t.sysctls.contains_key("net.core.rmem_max"));
        assert!(
            !t.sysctls.contains_key("net.ipv4.udp_mem"),
            "omitted derived udp_mem must not be synthesized during verify"
        );
    }

    // Shard 1 runs on AMD -> falls back to base `99-api-server.conf` (`cubic`, `fq`,
    // plus committed Tier-3 baseline `somaxconn = 4096` and `netdev_max_backlog = 16384`,
    // while NOT re-injecting omitted baseline keys like `tcp_fastopen` and keeping
    // `netdev_max_backlog = 16384` classified as Baseline, not Searched!).
    let amd_loaded = load_committed_searched_sysctls(
        &committed_profile,
        &amd_class,
        verify_plan.service.as_deref(),
        &verify_plan.committed_sysctl_sha256,
    )
    .unwrap();
    assert_eq!(amd_loaded.searched.netdev_max_backlog, None);
    assert_eq!(amd_loaded.baseline.netdev_max_backlog, Some(16_384));
    assert_eq!(amd_loaded.baseline.somaxconn, Some(4096));
    assert_eq!(amd_loaded.baseline.tcp_fastopen, None);
    let mut amd_cap = DetailedCaptureExecutor {
        inner: SyntheticExecutor::new(amd.clone(), SyntheticProfile::VerifyPass),
        captured: Vec::new(),
    };
    let _ = run_confirm(
        &harness,
        &verify_plan,
        None,
        &ConfirmOptions {
            shard: 1,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(committed_profile.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(confirm_dir.join("confirm-1-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut amd_cap,
    )
    .unwrap();
    let amd_committed_reqs: Vec<_> = amd_cap
        .captured
        .iter()
        .filter(|t| t.candidate_id == COMMITTED_CANDIDATE_ID && !t.is_baseline)
        .collect();
    assert!(!amd_committed_reqs.is_empty());
    for t in &amd_committed_reqs {
        assert_eq!(t.qdisc, "fq");
        assert_eq!(t.expected_connections, 2_000);
        assert_eq!(
            t.sysctls
                .get("net.ipv4.tcp_congestion_control")
                .map(String::as_str),
            Some("cubic")
        );
        assert_eq!(
            t.sysctls.get("net.core.somaxconn").map(String::as_str),
            Some("4096"),
            "committed baseline somaxconn must be applied during verify"
        );
        assert_eq!(
            t.sysctls
                .get("net.core.netdev_max_backlog")
                .map(String::as_str),
            Some("16384"),
            "committed baseline netdev_max_backlog must be applied during verify"
        );
        assert!(
            !t.sysctls.contains_key("net.ipv4.tcp_fastopen"),
            "baseline keys omitted from committed .conf must not be re-injected"
        );
    }

    // Emit verify with kernel supporting both `cubic` and `bbr` -> PASSES!
    // Also surfaces BbrWithoutFqQdisc coherence warning for Intel (`bbr` + `fq_codel`).
    let mut emit_ok = EmitOptions::new(PipelineMode::Verify, "api-server");
    emit_ok.confirm_dir = Some(confirm_dir.clone());
    emit_ok.profile_path = Some(committed_profile.clone());
    emit_ok.host_caps = HostKernelCaps {
        available_congestion_controls: Some(vec!["cubic".to_owned(), "bbr".to_owned()]),
        ..HostKernelCaps::default()
    };
    let ok_outcome = run_emit(&harness, &verify_plan, &emit_ok).unwrap();
    assert!(ok_outcome.report.overall_passed);
    assert_eq!(
        ok_outcome.report.per_class[&intel_class].verdict,
        ClassVerdict::Verified
    );
    assert_eq!(
        ok_outcome.report.per_class[&amd_class].verdict,
        ClassVerdict::Verified
    );
    assert!(
        ok_outcome.report.per_class[&intel_class]
            .coherence_warnings
            .iter()
            .any(|w| w.contains("bbr") && w.contains("fq_codel")),
        "Intel verify coherence must inspect committed bbr + fq_codel"
    );

    // Kernel upgrade drops `bbr` (`available_congestion_controls = ["cubic", "reno"]`):
    // Intel MUST fail verify with `ClassVerdict::CoherenceFailed` and `overall_passed = false`
    // while AMD (`cubic`) still passes!
    let mut emit_no_bbr = emit_ok.clone();
    emit_no_bbr.host_caps.available_congestion_controls =
        Some(vec!["cubic".to_owned(), "reno".to_owned()]);
    let no_bbr_outcome = run_emit(&harness, &verify_plan, &emit_no_bbr).unwrap();
    assert!(!no_bbr_outcome.report.overall_passed);
    assert_eq!(
        no_bbr_outcome.report.per_class[&intel_class].verdict,
        ClassVerdict::CoherenceFailed
    );
    assert!(
        no_bbr_outcome.report.per_class[&intel_class]
            .coherence_errors
            .iter()
            .any(|e| e.contains("bbr") && e.contains("not available"))
    );
    assert_eq!(
        no_bbr_outcome.report.per_class[&amd_class].verdict,
        ClassVerdict::Verified
    );

    // Modifying a committed companion `.conf` after `plan` fails closed with Integrity!
    let orig_intel_conf = fs::read_to_string(&intel_conf).unwrap();
    fs::write(
        &intel_conf,
        orig_intel_conf.replace(
            "tcp_congestion_control = bbr",
            "tcp_congestion_control = cubic",
        ),
    )
    .unwrap();
    assert!(matches!(
        run_emit(&harness, &verify_plan, &emit_ok),
        Err(PipelineError::Integrity { .. })
    ));
    assert!(matches!(
        load_committed_searched_sysctls(
            &committed_profile,
            &intel_class,
            None,
            &verify_plan.committed_sysctl_sha256,
        ),
        Err(PipelineError::Integrity { .. })
    ));
    fs::write(&intel_conf, &orig_intel_conf).unwrap();

    // Adding an unplanned `.conf` file after `plan` also fails closed with Integrity!
    let extra_conf = sysctl_dir.join("99-api-server.unplanned.conf");
    fs::write(&extra_conf, "net.ipv4.tcp_congestion_control = reno\n").unwrap();
    assert!(matches!(
        run_emit(&harness, &verify_plan, &emit_ok),
        Err(PipelineError::Integrity { .. })
    ));
    fs::remove_file(&extra_conf).unwrap();

    // Copying `profile.toml` out of the bundle directory (missing `sysctl/`) fails closed!
    let detached_profile = dir.join("detached-profile.toml");
    fs::copy(&committed_profile, &detached_profile).unwrap();
    let mut emit_detached = emit_ok.clone();
    emit_detached.profile_path = Some(detached_profile);
    assert!(matches!(
        run_emit(&harness, &verify_plan, &emit_detached),
        Err(PipelineError::Integrity { .. })
    ));

    // Malformed searched entries in companion `.conf` fail fast at `plan` time!
    let bad_bundle = dir.join("bad-bundle");
    fs::create_dir_all(bad_bundle.join("sysctl")).unwrap();
    let bad_prof = bad_bundle.join("profile.toml");
    fs::write(&bad_prof, SAMPLE_COMMITTED_PROFILE).unwrap();
    let bad_conf = bad_bundle.join("sysctl/99-api-server.conf");
    for bad_body in [
        "# --- searched ---\nkernel.core_pattern = |/bin/true\n",
        "# --- searched ---\nnet.ipv4.tcp_notsent_lowat = 16384\nnet.ipv4.tcp_notsent_lowat = 32768\n",
        "# --- searched ---\nnet.ipv4.tcp_slow_start_after_idle = 2\n",
        "# --- searched ---\nnet.core.netdev_max_backlog = 0\n",
        "# --- searched ---\nnet.core.netdev_budget = 0\n",
        "# --- searched ---\nnet.ipv4.tcp_congestion_control = BAD!\n",
        "malformed_line_without_equals\n",
    ] {
        fs::write(&bad_conf, bad_body).unwrap();
        assert!(
            build_plan(
                &harness,
                &PlanOptions {
                    mode: PipelineMode::Verify,
                    run_id: "r6-bad-conf".to_owned(),
                    shards: 1,
                    runners: vec!["ubuntu-24.04".to_owned()],
                    profile_path: Some(bad_prof.clone()),
                    ..PlanOptions::default()
                },
            )
            .is_err(),
            "malformed companion must be rejected: {bad_body}"
        );
    }

    // Symlinked companion `.conf` fails closed with Integrity!
    #[cfg(unix)]
    {
        fs::remove_file(&bad_conf).unwrap();
        std::os::unix::fs::symlink(&base_conf, &bad_conf).unwrap();
        assert!(matches!(
            build_plan(
                &harness,
                &PlanOptions {
                    mode: PipelineMode::Verify,
                    run_id: "r6-symlink-conf".to_owned(),
                    shards: 1,
                    runners: vec!["ubuntu-24.04".to_owned()],
                    profile_path: Some(bad_prof.clone()),
                    ..PlanOptions::default()
                },
            ),
            Err(PipelineError::Integrity { .. })
        ));
    }

    // Committed `busy_poll = 50` fails §7.2 coherence when idle CPU guard fails during verify!
    let bp_bundle = dir.join("busy-poll-bundle");
    fs::create_dir_all(bp_bundle.join("sysctl")).unwrap();
    let bp_profile = bp_bundle.join("profile.toml");
    fs::write(&bp_profile, SAMPLE_COMMITTED_PROFILE).unwrap();
    fs::write(
        bp_bundle.join("sysctl/99-api-server.conf"),
        "# --- searched ---\nnet.core.busy_poll = 50\n",
    )
    .unwrap();
    let bp_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r6-busy-poll".to_owned(),
            shards: 1,
            min_shards_per_class: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(bp_profile.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let bp_confirm_dir = dir.join("bp-confirm");
    fs::create_dir_all(&bp_confirm_dir).unwrap();
    let bp_jsonl = bp_confirm_dir.join("confirm-0-X64.jsonl");
    // Write paired verify records where candidate burns 2x idle CPU/req (fails idle CPU guard).
    for scen in ["lan", "cross_region"] {
        for rep in 0..4usize {
            let order = if rep % 2 == 0 {
                AbOrder::Ab
            } else {
                AbOrder::Ba
            };
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                for (cid, is_base, cpu_secs) in [
                    (BASELINE_CANDIDATE_ID, true, 0.5),
                    (
                        COMMITTED_CANDIDATE_ID,
                        false,
                        if regime == Regime::Idle { 1.2 } else { 0.5 },
                    ),
                ] {
                    append_trial_jsonl(
                        &bp_jsonl,
                        &TrialRecord {
                            schema_version: TRIAL_SCHEMA_VERSION,
                            run_id: bp_plan.run_id.clone(),
                            shard_id: "shard-0-X64".to_owned(),
                            candidate_id: cid.to_owned(),
                            is_baseline: is_base,
                            host_class: intel_class.clone(),
                            host_fingerprint: intel.clone(),
                            host_page_size_bytes: Some(4096),
                            scenario: scen.to_owned(),
                            regime,
                            pair_index: Some(rep),
                            ab_order: Some(order),
                            offered_rps: 5_000.0,
                            goodput_rps: 5_000.0,
                            error_rate: 0.0,
                            latency: LatencyPercentiles {
                                p50_ns: 1_000_000,
                                p90_ns: 1_500_000,
                                p95_ns: 1_800_000,
                                p99_ns: 2_000_000,
                                p999_ns: 2_200_000,
                                max_ns: 2_500_000,
                            },
                            server_cpu_secs: Some(cpu_secs),
                            host_steal_pct: None,
                            completed_requests: 5_000,
                            server_netns: Some(clean_netns_delta(0, 0)),
                            client_netns: Some(clean_netns_delta(0, 0)),
                            server_qdisc: None,
                            client_qdisc: None,
                            ebpf_cid_evidence: None,
                            knobs: BTreeMap::new(),
                            status: TrialStatus::Valid,
                            timestamp_unix_ms: 1_700_000_000_000,
                        },
                    )
                    .unwrap();
                }
            }
        }
    }
    let mut bp_emit = EmitOptions::new(PipelineMode::Verify, "api-server");
    bp_emit.confirm_dir = Some(bp_confirm_dir);
    bp_emit.profile_path = Some(bp_profile);
    let bp_out = run_emit(&harness, &bp_plan, &bp_emit).unwrap();
    assert!(!bp_out.report.overall_passed);
    assert_eq!(
        bp_out.report.per_class[&intel_class].verdict,
        ClassVerdict::CoherenceFailed
    );
    assert!(
        bp_out.report.per_class[&intel_class]
            .coherence_errors
            .iter()
            .any(|e| e.contains("busy_poll") && e.contains("idle CPU"))
    );

    // -------------------------------------------------------------------------
    // 2. Codex Code P2 & 3. Astra:
    //    - Tune mode pins base `profile.toml` SHA-256 across explore/confirm/emit.
    //    - `plan --expected-conns 2000` carries expected connections end-to-end
    //      so measured `net.ipv4.udp_mem` matches emitted `99-<svc>.conf` verbatim
    //      and `emit --expected-conns 4000` mismatches fail closed.
    // -------------------------------------------------------------------------
    let quic_base_path = dir.join("quic-base.toml");
    let quic_base_alt = dir.join("quic-base-different.toml");
    let quic_base_copy = dir.join("quic-base-copy.toml");
    let quic_base_body = r#"
schema_version = 2

[network]
target_rtt = "80ms"
target_bandwidth = "1Gbit"

[runtime.main]
worker_threads = 4

[socket.quic_udp]
recv_buffer = "bdp"
send_buffer = "bdp"

[quinn.public]
socket = "quic_udp"
receive_window = "bdp * 2"
send_window = "bdp"
"#;
    fs::write(&quic_base_path, quic_base_body).unwrap();
    fs::copy(&quic_base_path, &quic_base_copy).unwrap();
    fs::write(
        &quic_base_alt,
        quic_base_body.replace("worker_threads = 4", "worker_threads = 8"),
    )
    .unwrap();

    // Direct check of exact `net.ipv4.udp_mem` derivation values on 4 KiB pages.
    let quic_prof = Profile::from_toml_str(quic_base_body).unwrap();
    let d1000 =
        derive_trial_sysctls_for_profile(&quic_prof, &intel, Some(4096), 1_000, &BTreeMap::new())
            .unwrap();
    let d2000 =
        derive_trial_sysctls_for_profile(&quic_prof, &intel, Some(4096), 2_000, &BTreeMap::new())
            .unwrap();
    assert_eq!(
        d1000.get("net.ipv4.udp_mem").map(String::as_str),
        Some("1831055 3662110 7324219")
    );
    assert_eq!(
        d2000.get("net.ipv4.udp_mem").map(String::as_str),
        Some("3662110 7324219 14648438")
    );
    assert!(
        derive_trial_sysctls_for_profile(&quic_prof, &intel, Some(4096), 0, &BTreeMap::new())
            .is_err()
    );

    // Plan tune with `--expected-conns 2000` and pinned base profile via CLI.
    let tune_plan_path = dir.join("tune-2000-plan.json");
    let mut plan_out = Vec::new();
    let mut plan_err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "plan",
            "-c",
            cfg_path.to_str().unwrap(),
            "--mode",
            "tune",
            "--run-id",
            "r6-conns-2000",
            "--shards",
            "1",
            "--points",
            "4",
            "--runner",
            "ubuntu-24.04",
            "--profile",
            quic_base_path.to_str().unwrap(),
            "--expected-conns",
            "2000",
            "--min-shards-per-class",
            "1",
            "-o",
            tune_plan_path.to_str().unwrap(),
        ],
        &mut plan_out,
        &mut plan_err,
    )
    .unwrap();
    let tune_plan = PlanManifest::from_file(&tune_plan_path).unwrap();
    assert_eq!(tune_plan.expected_connections, 2_000);
    assert!(tune_plan.committed_profile_sha256.is_some());

    // Explore with a DIFFERENT base profile fails closed with Integrity!
    let mut tune_cap = DetailedCaptureExecutor {
        inner: SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneMultiClass),
        captured: Vec::new(),
    };
    let explore_dir = dir.join("tune-explore");
    fs::create_dir_all(&explore_dir).unwrap();
    assert!(matches!(
        run_explore(
            &harness,
            &tune_plan,
            &ExploreOptions {
                shard: 0,
                runner_arch: "X64".to_owned(),
                base_profile: Some(quic_base_alt.clone()),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(explore_dir.join("trials-0-X64.jsonl")),
                ..ExploreOptions::default()
            },
            &mut tune_cap,
        ),
        Err(PipelineError::Integrity { .. })
    ));

    // Explore with identical copy at a different path succeeds AND uses expected_connections = 2000!
    let _ = run_explore(
        &harness,
        &tune_plan,
        &ExploreOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            base_profile: Some(quic_base_copy.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(explore_dir.join("trials-0-X64.jsonl")),
            ..ExploreOptions::default()
        },
        &mut tune_cap,
    )
    .unwrap();
    let host_page_size = HostKernelCaps::detect_page_size();
    let explore_cand_reqs: Vec<_> = tune_cap
        .captured
        .iter()
        .filter(|t| !t.is_baseline)
        .collect();
    assert!(!explore_cand_reqs.is_empty());
    for t in &explore_cand_reqs {
        assert_eq!(t.expected_connections, 2_000);
        let expected_udp = derive_trial_sysctls_for_profile(
            t.profile.as_ref().expect("candidate profile"),
            &intel,
            host_page_size,
            2_000,
            &BTreeMap::new(),
        )
        .unwrap()
        .remove("net.ipv4.udp_mem")
        .unwrap();
        assert_eq!(
            t.sysctls.get("net.ipv4.udp_mem"),
            Some(&expected_udp),
            "explore trials must derive udp_mem for plan.expected_connections = 2000"
        );
    }

    let fit_path = dir.join("tune-2000-fit.json");
    let fit_res = run_fit(
        &harness,
        &tune_plan,
        &FitOptions {
            trials_dir: Some(explore_dir),
            out_path: Some(fit_path.clone()),
            ..FitOptions::default()
        },
    )
    .unwrap();

    // Confirm with a different base profile fails closed with Integrity!
    let tune_confirm_dir = dir.join("tune-confirm");
    fs::create_dir_all(&tune_confirm_dir).unwrap();
    assert!(matches!(
        run_confirm(
            &harness,
            &tune_plan,
            Some(&fit_res),
            &ConfirmOptions {
                shard: 0,
                runner_arch: "X64".to_owned(),
                replicates: 4,
                profile_path: Some(quic_base_alt.clone()),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(tune_confirm_dir.join("confirm-0-X64.jsonl")),
                ..ConfirmOptions::default()
            },
            &mut tune_cap,
        ),
        Err(PipelineError::Integrity { .. })
    ));

    // Confirm with matching base profile runs with expected_connections = 2000!
    tune_cap.captured.clear();
    let _ = run_confirm(
        &harness,
        &tune_plan,
        Some(&fit_res),
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(quic_base_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(tune_confirm_dir.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut tune_cap,
    )
    .unwrap();
    let mut confirm_udp_by_cand: BTreeMap<String, String> = BTreeMap::new();
    for t in tune_cap.captured.iter().filter(|t| !t.is_baseline) {
        assert_eq!(t.expected_connections, 2_000);
        let expected_udp = derive_trial_sysctls_for_profile(
            t.profile.as_ref().expect("candidate profile"),
            &intel,
            host_page_size,
            2_000,
            &BTreeMap::new(),
        )
        .unwrap()
        .remove("net.ipv4.udp_mem")
        .unwrap();
        assert_eq!(t.sysctls.get("net.ipv4.udp_mem"), Some(&expected_udp));
        confirm_udp_by_cand.insert(t.candidate_id.clone(), expected_udp);
    }

    // Emit with a DIFFERENT base profile (or modified on disk) fails closed with Integrity!
    let tune_out_dir = dir.join("tune-2000-out");
    let mut emit_bad_base = EmitOptions::new(PipelineMode::Tune, "quic-api");
    emit_bad_base.confirm_dir = Some(tune_confirm_dir.clone());
    emit_bad_base.fit_path = Some(fit_path.clone());
    emit_bad_base.profile_path = Some(quic_base_alt.clone());
    emit_bad_base.out_dir = Some(tune_out_dir.clone());
    assert!(matches!(
        run_emit(&harness, &tune_plan, &emit_bad_base),
        Err(PipelineError::Integrity { .. })
    ));

    // Emit with mismatched `--expected-conns 4000` fails closed with InvalidInput!
    let mut emit_bad_conns = EmitOptions::new(PipelineMode::Tune, "quic-api");
    emit_bad_conns.confirm_dir = Some(tune_confirm_dir.clone());
    emit_bad_conns.fit_path = Some(fit_path.clone());
    emit_bad_conns.profile_path = Some(quic_base_path.clone());
    emit_bad_conns.expected_connections = Some(4_000);
    emit_bad_conns.out_dir = Some(tune_out_dir.clone());
    assert!(matches!(
        run_emit(&harness, &tune_plan, &emit_bad_conns),
        Err(PipelineError::InvalidInput { .. })
    ));

    // Emit inheriting `plan.expected_connections` (None) succeeds and emits the
    // EXACT same `net.ipv4.udp_mem` that confirmation measured for the winning candidate!
    let mut emit_match = EmitOptions::new(PipelineMode::Tune, "quic-api");
    emit_match.confirm_dir = Some(tune_confirm_dir.clone());
    emit_match.fit_path = Some(fit_path.clone());
    emit_match.profile_path = Some(quic_base_copy);
    emit_match.host_caps.page_size_bytes = host_page_size;
    emit_match.out_dir = Some(tune_out_dir.clone());
    let emitted = run_emit(&harness, &tune_plan, &emit_match).unwrap();
    assert!(emitted.report.overall_passed);
    let emitted_conf = fs::read_to_string(tune_out_dir.join("sysctl/99-quic-api.conf")).unwrap();
    let winner_id = &emitted.report.per_class[&intel_class].selected_candidate_id;
    let measured_udp = confirm_udp_by_cand
        .get(winner_id)
        .cloned()
        .unwrap_or_else(|| {
            derive_trial_sysctls_for_profile(
                &quic_prof,
                &intel,
                host_page_size,
                2_000,
                &BTreeMap::new(),
            )
            .unwrap()
            .remove("net.ipv4.udp_mem")
            .unwrap()
        });
    assert!(
        emitted_conf.contains(&format!("net.ipv4.udp_mem = {measured_udp}")),
        "emitted sysctl conf must match confirmation's exact udp_mem (`{measured_udp}`):\n{emitted_conf}"
    );

    // Tune plan built WITHOUT a base profile MUST reject an unplanned `--profile`
    // injected in explore, confirm, or emit!
    let nobase_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r6-no-base".to_owned(),
            shards: 1,
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: None,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert!(nobase_plan.committed_profile_sha256.is_none());
    assert!(matches!(
        run_explore(
            &harness,
            &nobase_plan,
            &ExploreOptions {
                shard: 0,
                runner_arch: "X64".to_owned(),
                base_profile: Some(quic_base_path),
                ..ExploreOptions::default()
            },
            &mut tune_cap,
        ),
        Err(PipelineError::Integrity { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round7_review_invariants_baseline_derived_service_pinning_and_knee_min_pairs() {
    use cargo_tokio_tune::pipeline::{
        derive_trial_sysctls_for_profile, load_committed_searched_sysctls,
    };

    let dir = temp_dir("round7-review");
    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let intel = fp_intel();
    let intel_class = intel.class_id();

    struct CapturedReq {
        candidate_id: String,
        is_baseline: bool,
        qdisc: String,
        sysctls: BTreeMap<String, String>,
        sysctls_materialized: bool,
    }
    struct ReqCaptureExecutor {
        inner: SyntheticExecutor,
        captured: Vec<CapturedReq>,
    }
    impl TrialExecutor for ReqCaptureExecutor {
        fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
            self.inner.fingerprint()
        }
        fn page_size_bytes(&self) -> Option<u64> {
            self.inner.page_size_bytes()
        }
        fn execute_trial(
            &mut self,
            harness: &HarnessConfig,
            req: &TrialRequest,
        ) -> Result<TrialRecord, PipelineError> {
            self.captured.push(CapturedReq {
                candidate_id: req.candidate_id.clone(),
                is_baseline: req.is_baseline,
                qdisc: req.qdisc.clone(),
                sysctls: req.sysctls.clone(),
                sysctls_materialized: req.sysctls_materialized,
            });
            self.inner.execute_trial(harness, req)
        }
    }

    // -------------------------------------------------------------------------
    // 1. Codex Code P1 (4751620221) + Astra (4751813158):
    //    - Explore & confirm (Tune) apply all 6 BaselineSysctls::default() entries
    //      alongside derived ceilings & searched sysctls (with searched
    //      netdev_max_backlog overriding baseline 16384), while baselines remain empty.
    //    - Verify (confirm + emit) reproduces custom committed derived AND baseline
    //      values verbatim (e.g. pinned rmem_max = 67108864 instead of locally
    //      recomputed 16777216), omits omitted baseline keys, rejects malformed/
    //      wrong-section entries, and catches incoherent pinned derived limits
    //      (rmem_max = 65536 < socket.quic_udp.recv_buffer) in both confirm and emit!
    // -------------------------------------------------------------------------
    let prof = Profile::from_toml_str(SAMPLE_COMMITTED_PROFILE).unwrap();
    let tune_sysctls = derive_trial_sysctls_for_profile(
        &prof,
        &intel,
        Some(4096),
        DEFAULT_EXPECTED_CONNECTIONS,
        &BTreeMap::from([("net.core.netdev_max_backlog".to_owned(), "32768".to_owned())]),
    )
    .unwrap();
    assert_eq!(
        tune_sysctls.get("net.core.somaxconn").map(String::as_str),
        Some("4096")
    );
    assert_eq!(
        tune_sysctls
            .get("net.ipv4.tcp_max_syn_backlog")
            .map(String::as_str),
        Some("8192")
    );
    assert_eq!(
        tune_sysctls
            .get("net.ipv4.ip_local_port_range")
            .map(String::as_str),
        Some("10240 65535")
    );
    assert_eq!(
        tune_sysctls
            .get("net.ipv4.tcp_fastopen")
            .map(String::as_str),
        Some("3")
    );
    assert_eq!(
        tune_sysctls
            .get("net.ipv4.tcp_mtu_probing")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        tune_sysctls
            .get("net.core.netdev_max_backlog")
            .map(String::as_str),
        Some("32768"),
        "searched netdev_max_backlog must override baseline 16384"
    );
    assert_eq!(
        tune_sysctls.get("net.core.rmem_max").map(String::as_str),
        Some("16777216"),
        "locally derived rmem_max on 4 KiB fixture is 16777216"
    );

    let tune_prof_path = dir.join("tune-base.toml");
    fs::write(&tune_prof_path, SAMPLE_COMMITTED_PROFILE).unwrap();
    let tune_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            service: Some("api-server".to_owned()),
            run_id: "r7-tune-baseline".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            min_shards_per_class: 1,
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(tune_prof_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(tune_plan.service.as_deref(), Some("api-server"));

    let mut tune_cap = ReqCaptureExecutor {
        inner: SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneMultiClass),
        captured: Vec::new(),
    };
    let explore_dir = dir.join("r7-explore");
    fs::create_dir_all(&explore_dir).unwrap();
    let _ = run_explore(
        &harness,
        &tune_plan,
        &ExploreOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            base_profile: Some(tune_prof_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(explore_dir.join("trials-0-X64.jsonl")),
            ..ExploreOptions::default()
        },
        &mut tune_cap,
    )
    .unwrap();
    assert!(
        tune_cap
            .captured
            .iter()
            .filter(|r| r.is_baseline)
            .all(|r| r.sysctls.is_empty() && r.sysctls_materialized)
    );
    assert!(
        tune_cap
            .captured
            .iter()
            .filter(|r| !r.is_baseline)
            .all(|r| r.sysctls_materialized
                && r.sysctls.get("net.core.somaxconn").map(String::as_str) == Some("4096")
                && r.sysctls
                    .get("net.ipv4.tcp_max_syn_backlog")
                    .map(String::as_str)
                    == Some("8192")
                && r.sysctls
                    .get("net.ipv4.ip_local_port_range")
                    .map(String::as_str)
                    == Some("10240 65535")
                && r.sysctls.get("net.ipv4.tcp_fastopen").map(String::as_str) == Some("3")
                && r.sysctls
                    .get("net.ipv4.tcp_mtu_probing")
                    .map(String::as_str)
                    == Some("1")
                && r.sysctls.contains_key("net.core.netdev_max_backlog")),
        "candidate explore trials must include all 6 emitted baseline sysctls"
    );

    let fit_res = run_fit(
        &harness,
        &tune_plan,
        &FitOptions {
            trials_dir: Some(explore_dir),
            ..FitOptions::default()
        },
    )
    .unwrap();
    tune_cap.captured.clear();
    let _ = run_confirm(
        &harness,
        &tune_plan,
        Some(&fit_res),
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 1,
            profile_path: Some(tune_prof_path),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            ..ConfirmOptions::default()
        },
        &mut tune_cap,
    )
    .unwrap();
    assert!(
        tune_cap
            .captured
            .iter()
            .filter(|r| !r.is_baseline)
            .all(|r| r.sysctls_materialized
                && r.sysctls.get("net.core.somaxconn").map(String::as_str) == Some("4096")
                && r.sysctls
                    .get("net.ipv4.tcp_max_syn_backlog")
                    .map(String::as_str)
                    == Some("8192")
                && r.sysctls
                    .get("net.ipv4.ip_local_port_range")
                    .map(String::as_str)
                    == Some("10240 65535")
                && r.sysctls.get("net.ipv4.tcp_fastopen").map(String::as_str) == Some("3")
                && r.sysctls
                    .get("net.ipv4.tcp_mtu_probing")
                    .map(String::as_str)
                    == Some("1")),
        "candidate confirm trials must include all 6 emitted baseline sysctls"
    );

    // Verify bundle pinning larger derived ceilings (67108864 vs locally derived 16777216)
    // AND custom baseline sysctls (omitting `tcp_fastopen`).
    let pinned_bundle = dir.join("pinned-derived-baseline");
    fs::create_dir_all(pinned_bundle.join("sysctl")).unwrap();
    let pinned_prof = pinned_bundle.join("profile.toml");
    fs::write(&pinned_prof, SAMPLE_COMMITTED_PROFILE).unwrap();
    fs::write(
        pinned_bundle.join("sysctl/99-api-server.conf"),
        "\
# /etc/sysctl.d/99-api-server.conf
# --- derived (from profile.toml) ---
net.core.rmem_max = 67108864
net.core.wmem_max = 33554432
net.ipv4.tcp_rmem = 4096 131072 67108864
net.ipv4.tcp_wmem = 4096 16384 33554432
net.ipv4.udp_mem = 2000000 4000000 8000000
net.core.optmem_max = 131072

# --- searched ---
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = cubic

# --- baseline ---
net.core.somaxconn = 8192
net.ipv4.tcp_max_syn_backlog = 16384
net.ipv4.ip_local_port_range = 20000 60000
net.ipv4.tcp_mtu_probing = 2
net.core.netdev_max_backlog = 24576
",
    )
    .unwrap();
    let pinned_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r7-verify-pinned".to_owned(),
            shards: 1,
            min_shards_per_class: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(pinned_prof.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        pinned_plan.service.as_deref(),
        Some("api-server"),
        "single-service sysctl directory must auto-pin plan.service"
    );

    let mut verify_cap = ReqCaptureExecutor {
        inner: SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyPass),
        captured: Vec::new(),
    };
    let pinned_confirm_dir = dir.join("r7-pinned-confirm");
    fs::create_dir_all(&pinned_confirm_dir).unwrap();
    let _ = run_confirm(
        &harness,
        &pinned_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(pinned_prof.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(pinned_confirm_dir.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut verify_cap,
    )
    .unwrap();
    let committed_reqs: Vec<_> = verify_cap
        .captured
        .iter()
        .filter(|r| r.candidate_id == COMMITTED_CANDIDATE_ID && !r.is_baseline)
        .collect();
    assert!(!committed_reqs.is_empty());
    for req in &committed_reqs {
        assert!(req.sysctls_materialized);
        // Pinned derived limits honored verbatim (NOT downgraded to 16777216)!
        assert_eq!(
            req.sysctls.get("net.core.rmem_max").map(String::as_str),
            Some("67108864")
        );
        assert_eq!(
            req.sysctls.get("net.core.wmem_max").map(String::as_str),
            Some("33554432")
        );
        assert_eq!(
            req.sysctls.get("net.ipv4.tcp_rmem").map(String::as_str),
            Some("4096 131072 67108864")
        );
        assert_eq!(
            req.sysctls.get("net.ipv4.tcp_wmem").map(String::as_str),
            Some("4096 16384 33554432")
        );
        assert_eq!(
            req.sysctls.get("net.ipv4.udp_mem").map(String::as_str),
            Some("2000000 4000000 8000000")
        );
        assert_eq!(
            req.sysctls.get("net.core.optmem_max").map(String::as_str),
            Some("131072")
        );
        // Custom committed baseline sysctls reproduced verbatim, omitted key NOT injected!
        assert_eq!(
            req.sysctls.get("net.core.somaxconn").map(String::as_str),
            Some("8192")
        );
        assert_eq!(
            req.sysctls
                .get("net.ipv4.tcp_max_syn_backlog")
                .map(String::as_str),
            Some("16384")
        );
        assert_eq!(
            req.sysctls
                .get("net.ipv4.ip_local_port_range")
                .map(String::as_str),
            Some("20000 60000")
        );
        assert_eq!(
            req.sysctls
                .get("net.ipv4.tcp_mtu_probing")
                .map(String::as_str),
            Some("2")
        );
        assert_eq!(
            req.sysctls
                .get("net.core.netdev_max_backlog")
                .map(String::as_str),
            Some("24576")
        );
        assert!(
            !req.sysctls.contains_key("net.ipv4.tcp_fastopen"),
            "omitted baseline tcp_fastopen must not be re-injected during verify"
        );
    }

    // Incoherent committed derived limit (`rmem_max = 65536` < `socket.quic_udp.recv_buffer`)
    // MUST fail fast in verify `confirm` AND produce `ClassVerdict::CoherenceFailed` in verify `emit`!
    let low_rmem_bundle = dir.join("low-rmem-bundle");
    fs::create_dir_all(low_rmem_bundle.join("sysctl")).unwrap();
    let low_rmem_prof = low_rmem_bundle.join("profile.toml");
    fs::write(&low_rmem_prof, SAMPLE_COMMITTED_PROFILE).unwrap();
    fs::write(
        low_rmem_bundle.join("sysctl/99-api-server.conf"),
        "# --- derived (from profile.toml) ---\nnet.core.rmem_max = 65536\n",
    )
    .unwrap();
    let low_rmem_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r7-verify-pinned".to_owned(), // reuse confirm JSONL run_id for emit check
            shards: 1,
            min_shards_per_class: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(low_rmem_prof.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert!(
        run_confirm(
            &harness,
            &low_rmem_plan,
            None,
            &ConfirmOptions {
                shard: 0,
                runner_arch: "X64".to_owned(),
                replicates: 1,
                profile_path: Some(low_rmem_prof.clone()),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                ..ConfirmOptions::default()
            },
            &mut verify_cap,
        )
        .is_err(),
        "verify confirm must reject committed rmem_max below socket recv_buffer"
    );
    let mut low_rmem_emit = EmitOptions::new(PipelineMode::Verify, "api-server");
    low_rmem_emit.confirm_dir = Some(pinned_confirm_dir.clone());
    low_rmem_emit.profile_path = Some(low_rmem_prof);
    let low_rmem_out = run_emit(&harness, &low_rmem_plan, &low_rmem_emit).unwrap();
    assert!(!low_rmem_out.report.overall_passed);
    assert_eq!(
        low_rmem_out.report.per_class[&intel_class].verdict,
        ClassVerdict::CoherenceFailed
    );
    assert!(
        low_rmem_out.report.per_class[&intel_class]
            .coherence_errors
            .iter()
            .any(|e| e.contains("rmem_max") && e.contains("65536")),
        "verify emit must catch incoherent pinned rmem_max: {:?}",
        low_rmem_out.report.per_class[&intel_class].coherence_errors
    );

    // Malformed / wrong-section baseline & derived entries must be rejected at `plan` time!
    let bad_bundle = dir.join("r7-bad-sysctls");
    fs::create_dir_all(bad_bundle.join("sysctl")).unwrap();
    let bad_prof = bad_bundle.join("profile.toml");
    fs::write(&bad_prof, SAMPLE_COMMITTED_PROFILE).unwrap();
    let bad_conf = bad_bundle.join("sysctl/99-api-server.conf");
    for bad_body in [
        "# --- baseline ---\nnet.ipv4.ip_local_port_range = 80 100\n",
        "# --- baseline ---\nnet.ipv4.tcp_mtu_probing = 3\n",
        "# --- baseline ---\nkernel.core_pattern = |/bin/true\n",
        "# --- baseline ---\nnet.core.rmem_max = 16777216\n",
        "# --- searched ---\nnet.core.somaxconn = 4096\n",
        "# --- derived (from profile.toml) ---\nnet.ipv4.tcp_rmem = 131072 4096 16777216\n",
        "# --- derived (from profile.toml) ---\nnet.core.rmem_max = 0\n",
        "# --- unknown ---\nnet.core.somaxconn = 4096\n",
    ] {
        fs::write(&bad_conf, bad_body).unwrap();
        assert!(
            build_plan(
                &harness,
                &PlanOptions {
                    mode: PipelineMode::Verify,
                    run_id: "r7-bad-conf".to_owned(),
                    shards: 1,
                    runners: vec!["ubuntu-24.04".to_owned()],
                    profile_path: Some(bad_prof.clone()),
                    ..PlanOptions::default()
                },
            )
            .is_err(),
            "malformed/wrong-section companion must be rejected: {bad_body}"
        );
    }

    // -------------------------------------------------------------------------
    // 2. Astra (4751813148):
    //    Service-first selection + single pinned service identity across
    //    plan -> confirm -> emit!
    //    With `99-app.conf` (cubic, fq) and `99-other.<intel_class>.conf`
    //    (bbr, fq_codel):
    //      - `plan --mode verify` without `--service` fails closed as ambiguous.
    //      - `plan --mode verify --service app` pins `plan.service = Some("app")`.
    //      - `load_committed_searched_sysctls(..., Some("app"), ...)` selects
    //        `99-app.conf` (cubic), NEVER `99-other.<intel_class>.conf` (bbr).
    //      - `confirm` applies `99-app.conf` (cubic, fq).
    //      - `emit --service other` fails closed (service mismatch vs plan.json).
    //      - CLI `emit --mode verify` without `--service` inherits `plan.service`
    //        ("app") and passes cleanly!
    // -------------------------------------------------------------------------
    let multi_svc_bundle = dir.join("multi-svc-bundle");
    fs::create_dir_all(multi_svc_bundle.join("sysctl")).unwrap();
    let multi_prof = multi_svc_bundle.join("profile.toml");
    fs::write(&multi_prof, SAMPLE_COMMITTED_PROFILE).unwrap();
    fs::write(
        multi_svc_bundle.join("sysctl/99-app.conf"),
        "# --- searched ---\nnet.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = cubic\n",
    )
    .unwrap();
    fs::write(
        multi_svc_bundle.join(format!("sysctl/99-other.{intel_class}.conf")),
        "# --- searched ---\nnet.core.default_qdisc = fq_codel\nnet.ipv4.tcp_congestion_control = bbr\n",
    )
    .unwrap();

    // Without `--service`, planning against a multi-service sysctl dir fails closed!
    assert!(matches!(
        build_plan(
            &harness,
            &PlanOptions {
                mode: PipelineMode::Verify,
                service: None,
                run_id: "r7-multi-ambig".to_owned(),
                shards: 1,
                runners: vec!["ubuntu-24.04".to_owned()],
                profile_path: Some(multi_prof.clone()),
                ..PlanOptions::default()
            },
        ),
        Err(PipelineError::Integrity { .. })
    ));

    // With `--service app`, plan pins `service = Some("app")`!
    let app_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            service: Some("app".to_owned()),
            run_id: "r7-multi-app".to_owned(),
            shards: 1,
            min_shards_per_class: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(multi_prof.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(app_plan.service.as_deref(), Some("app"));

    // Direct loader with `Some("app")` selects `99-app.conf` (cubic), NOT `99-other.<cls>.conf` (bbr)!
    let app_loaded = load_committed_searched_sysctls(
        &multi_prof,
        &intel_class,
        Some("app"),
        &app_plan.committed_sysctl_sha256,
    )
    .unwrap();
    assert_eq!(app_loaded.source_file.as_deref(), Some("99-app.conf"));
    assert_eq!(
        app_loaded.searched.tcp_congestion_control.as_deref(),
        Some("cubic")
    );
    assert_eq!(app_loaded.qdisc.as_deref(), Some("fq"));

    // Direct loader with `None` fails closed on multi-service sysctl dir!
    assert!(matches!(
        load_committed_searched_sysctls(
            &multi_prof,
            &intel_class,
            None,
            &app_plan.committed_sysctl_sha256,
        ),
        Err(PipelineError::Integrity { .. })
    ));

    // Confirm uses `plan.service` ("app") -> applies `cubic` + `fq`, NEVER `bbr` + `fq_codel`!
    let app_confirm_dir = dir.join("r7-app-confirm");
    fs::create_dir_all(&app_confirm_dir).unwrap();
    verify_cap.captured.clear();
    let _ = run_confirm(
        &harness,
        &app_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(multi_prof.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(app_confirm_dir.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut verify_cap,
    )
    .unwrap();
    let app_committed: Vec<_> = verify_cap
        .captured
        .iter()
        .filter(|r| r.candidate_id == COMMITTED_CANDIDATE_ID && !r.is_baseline)
        .collect();
    assert!(!app_committed.is_empty());
    for req in &app_committed {
        assert_eq!(req.qdisc, "fq");
        assert_eq!(
            req.sysctls
                .get("net.ipv4.tcp_congestion_control")
                .map(String::as_str),
            Some("cubic")
        );
    }

    // Emit with mismatched `--service other` fails closed!
    let mut wrong_svc_emit = EmitOptions::new(PipelineMode::Verify, "other");
    wrong_svc_emit.confirm_dir = Some(app_confirm_dir.clone());
    wrong_svc_emit.profile_path = Some(multi_prof.clone());
    assert!(matches!(
        run_emit(&harness, &app_plan, &wrong_svc_emit),
        Err(PipelineError::InvalidInput { ref field, .. }) if field == "service"
    ));

    // Emit with matching service `"app"` evaluates `99-app.conf` (`cubic`), passing even when
    // host kernel only supports `cubic` (would fail with CoherenceFailed if it read `other`'s `bbr`)!
    let mut app_emit = EmitOptions::new(PipelineMode::Verify, "app");
    app_emit.confirm_dir = Some(app_confirm_dir.clone());
    app_emit.profile_path = Some(multi_prof.clone());
    app_emit.host_caps.available_congestion_controls = Some(vec!["cubic".to_owned()]);
    let app_out = run_emit(&harness, &app_plan, &app_emit).unwrap();
    assert!(app_out.report.overall_passed);
    assert_eq!(
        app_out.report.per_class[&intel_class].verdict,
        ClassVerdict::Verified
    );

    // CLI `plan --service app` + CLI `emit` (omitting `--service`) inherits `plan.service`!
    let cli_plan_path = dir.join("cli-app-plan.json");
    let mut cli_out = Vec::new();
    let mut cli_err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "plan",
            "-c",
            cfg_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--service",
            "app",
            "--run-id",
            "r7-multi-app",
            "--shards",
            "1",
            "--min-shards-per-class",
            "1",
            "--runner",
            "ubuntu-24.04",
            "--profile",
            multi_prof.to_str().unwrap(),
            "-o",
            cli_plan_path.to_str().unwrap(),
        ],
        &mut cli_out,
        &mut cli_err,
    )
    .unwrap();
    cli_out.clear();
    cli_err.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "emit",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            cli_plan_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--confirm-dir",
            app_confirm_dir.to_str().unwrap(),
            "--profile",
            multi_prof.to_str().unwrap(),
            "--json",
        ],
        &mut cli_out,
        &mut cli_err,
    )
    .unwrap();
    let cli_report: EmitReport = serde_json::from_slice(&cli_out).unwrap();
    assert_eq!(cli_report.service, "app");
    assert!(cli_report.overall_passed);

    // -------------------------------------------------------------------------
    // 3. Codex Code P2 (4751620226):
    //    Enforce `harness.objective.min_pairs` (4) for `Regime::Knee` evidence!
    //      - In Tune mode: 4 neutral fixed-regime pairs + ONLY 2 wildly improved
    //        knee pairs MUST NOT adopt (`KeepDefaults`, `candidate_knee_rps = None`,
    //        diagnostic note recorded).
    //      - In Verify mode: 4 passing fixed-regime pairs + ONLY 2 regressed knee
    //        pairs MUST NOT fail verify (`Verified`), whereas 4 regressed knee pairs
    //        (`>= min_pairs`) DO fail verify (`Regressed`).
    // -------------------------------------------------------------------------
    assert_eq!(harness.objective.min_pairs, 4);
    let write_pair = |path: &Path,
                      run_id: &str,
                      cand_id: &str,
                      knobs: &BTreeMap<String, KnobValue>,
                      scen: &str,
                      regime: Regime,
                      pair_idx: usize,
                      base_rps: f64,
                      cand_rps: f64,
                      base_p99_ns: u64,
                      cand_p99_ns: u64| {
        let order = if pair_idx.is_multiple_of(2) {
            AbOrder::Ab
        } else {
            AbOrder::Ba
        };
        for (cid, is_base, rps, p99_ns) in [
            (BASELINE_CANDIDATE_ID, true, base_rps, base_p99_ns),
            (cand_id, false, cand_rps, cand_p99_ns),
        ] {
            append_trial_jsonl(
                path,
                &TrialRecord {
                    schema_version: TRIAL_SCHEMA_VERSION,
                    run_id: run_id.to_owned(),
                    shard_id: "shard-0-X64".to_owned(),
                    candidate_id: cid.to_owned(),
                    is_baseline: is_base,
                    host_class: intel_class.clone(),
                    host_fingerprint: intel.clone(),
                    host_page_size_bytes: Some(4096),
                    scenario: scen.to_owned(),
                    regime,
                    pair_index: Some(pair_idx),
                    ab_order: Some(order),
                    offered_rps: rps,
                    goodput_rps: rps,
                    error_rate: 0.0,
                    latency: LatencyPercentiles {
                        p50_ns: p99_ns / 2,
                        p90_ns: p99_ns * 8 / 10,
                        p95_ns: p99_ns * 9 / 10,
                        p99_ns,
                        p999_ns: p99_ns + 100_000,
                        max_ns: p99_ns + 200_000,
                    },
                    server_cpu_secs: Some(0.5),
                    host_steal_pct: None,
                    completed_requests: 5_000,
                    server_netns: Some(clean_netns_delta(0, 0)),
                    client_netns: Some(clean_netns_delta(0, 0)),
                    server_qdisc: Some(TrialQdiscProof {
                        qdisc: "fq".to_owned(),
                        verified_active: true,
                        observed_packets: 256,
                    }),
                    client_qdisc: Some(TrialQdiscProof {
                        qdisc: "fq".to_owned(),
                        verified_active: true,
                        observed_packets: 256,
                    }),
                    ebpf_cid_evidence: None,
                    knobs: if is_base {
                        BTreeMap::new()
                    } else {
                        knobs.clone()
                    },
                    status: TrialStatus::Valid,
                    timestamp_unix_ms: 1_700_000_000_000,
                },
            )
            .unwrap();
        }
    };

    // 3a. Tune mode: candidate has 4 neutral fixed pairs + 2 huge knee pairs (2x rps).
    //     Must NOT adopt because knee_pairs (2) < min_pairs (4)!
    let fit_path = dir.join("r7-knee-fit.json");
    fit_res.write_to_file(&fit_path).unwrap();
    let cand0 = &fit_res.per_class[&intel_class].top_k[0].candidate;
    let tune_knee_dir = dir.join("r7-tune-knee-confirm");
    fs::create_dir_all(&tune_knee_dir).unwrap();
    let tune_knee_file = tune_knee_dir.join("confirm-0-X64.jsonl");
    for scen in ["lan", "cross_region"] {
        for rep in 0..4usize {
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                write_pair(
                    &tune_knee_file,
                    &tune_plan.run_id,
                    &cand0.candidate_id,
                    &cand0.knobs,
                    scen,
                    regime,
                    rep,
                    5_000.0,
                    5_000.0,
                    2_000_000,
                    2_000_000,
                );
            }
            if rep < 2 {
                // Only 2 knee pairs (< min_pairs = 4), with massive 2x knee gain!
                write_pair(
                    &tune_knee_file,
                    &tune_plan.run_id,
                    &cand0.candidate_id,
                    &cand0.knobs,
                    scen,
                    Regime::Knee,
                    rep,
                    10_000.0,
                    20_000.0 + (rep as f64) * 50.0,
                    2_000_000,
                    2_000_000,
                );
            }
        }
    }
    let mut tune_knee_emit = EmitOptions::new(PipelineMode::Tune, "api-server");
    tune_knee_emit.confirm_dir = Some(tune_knee_dir);
    tune_knee_emit.fit_path = Some(fit_path);
    tune_knee_emit.profile_path = Some(dir.join("tune-base.toml"));
    let tune_knee_out = run_emit(&harness, &tune_plan, &tune_knee_emit).unwrap();
    let tune_cls = &tune_knee_out.report.per_class[&intel_class];
    assert_eq!(
        tune_cls.verdict,
        ClassVerdict::KeepDefaults,
        "undersampled knee pairs (2 < 4) must NOT supply sole improvement for adoption"
    );
    assert!(
        tune_cls
            .scenarios
            .iter()
            .all(|s| s.candidate_knee_rps.is_none() && !s.knee_significantly_better)
    );
    assert!(
        tune_knee_out
            .report
            .notes
            .iter()
            .any(|n| n.contains("ignored undersampled knee evidence") && n.contains("2 < 4")),
        "report.notes must document ignored undersampled knee evidence: {:?}",
        tune_knee_out.report.notes
    );

    // 3b. Verify mode: 4 passing fixed pairs + 2 regressed knee pairs -> Verified (ignored);
    //     4 regressed knee pairs (`>= min_pairs`) -> Regressed!
    let verify_knee_dir = dir.join("r7-verify-knee-confirm");
    fs::create_dir_all(&verify_knee_dir).unwrap();
    let verify_knee_file = verify_knee_dir.join("confirm-0-X64.jsonl");
    for scen in ["lan", "cross_region"] {
        for rep in 0..4usize {
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                write_pair(
                    &verify_knee_file,
                    &pinned_plan.run_id,
                    COMMITTED_CANDIDATE_ID,
                    &BTreeMap::new(),
                    scen,
                    regime,
                    rep,
                    5_000.0,
                    5_000.0,
                    2_000_000,
                    2_000_000,
                );
            }
            if rep < 2 {
                // Only 2 regressed knee pairs (50% drop) -> undersampled, must be ignored!
                write_pair(
                    &verify_knee_file,
                    &pinned_plan.run_id,
                    COMMITTED_CANDIDATE_ID,
                    &BTreeMap::new(),
                    scen,
                    Regime::Knee,
                    rep,
                    10_000.0,
                    5_000.0 + (rep as f64) * 20.0,
                    2_000_000,
                    2_000_000,
                );
            }
        }
    }
    let mut vk_emit = EmitOptions::new(PipelineMode::Verify, "api-server");
    vk_emit.confirm_dir = Some(verify_knee_dir.clone());
    vk_emit.profile_path = Some(pinned_prof.clone());
    let vk_under = run_emit(&harness, &pinned_plan, &vk_emit).unwrap();
    assert!(
        vk_under.report.overall_passed,
        "2 undersampled knee pairs (< min_pairs=4) must not fail verify"
    );
    assert_eq!(
        vk_under.report.per_class[&intel_class].verdict,
        ClassVerdict::Verified
    );
    assert!(
        vk_under
            .report
            .notes
            .iter()
            .any(|n| n.contains("ignored undersampled knee evidence") && n.contains("2 < 4"))
    );

    // Add 2 more regressed knee pairs (reaching `4 >= min_pairs`) -> MUST fail verify!
    for scen in ["lan", "cross_region"] {
        for rep in 2..4usize {
            write_pair(
                &verify_knee_file,
                &pinned_plan.run_id,
                COMMITTED_CANDIDATE_ID,
                &BTreeMap::new(),
                scen,
                Regime::Knee,
                rep,
                10_000.0,
                5_000.0 + (rep as f64) * 20.0,
                2_000_000,
                2_000_000,
            );
        }
    }
    let vk_full = run_emit(&harness, &pinned_plan, &vk_emit).unwrap();
    assert!(!vk_full.report.overall_passed);
    assert_eq!(
        vk_full.report.per_class[&intel_class].verdict,
        ClassVerdict::Regressed
    );
    assert!(
        vk_full.report.per_class[&intel_class]
            .scenarios
            .iter()
            .all(|s| s.knee_significantly_worse && s.candidate_knee_rps.is_some())
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round8_review_invariants_worker_page_size_service_hashing_and_shard_coverage() {
    let dir = temp_dir("round8-review");
    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let intel = fp_intel();
    let arm = fp_arm();
    let intel_class = intel.class_id();
    let arm_class = arm.class_id();

    // -------------------------------------------------------------------------
    // 1. Codex Code P2 (4752003954):
    //    Preserve worker kernel page sizes (e.g. 64 KiB ARM64) across trial
    //    artifacts so `emit` running on a 4 KiB aggregate runner (without
    //    `--check-host`) emits exact worker-measured `net.ipv4.udp_mem` page
    //    thresholds instead of inflating them 16x!
    // -------------------------------------------------------------------------
    let quic_prof_path = dir.join("quic-profile.toml");
    fs::write(&quic_prof_path, SAMPLE_COMMITTED_PROFILE).unwrap();

    struct UdpCaptureExec {
        inner: SyntheticExecutor,
        udp_mem_by_cand: BTreeMap<String, String>,
    }
    impl TrialExecutor for UdpCaptureExec {
        fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
            self.inner.fingerprint()
        }
        fn page_size_bytes(&self) -> Option<u64> {
            self.inner.page_size_bytes()
        }
        fn execute_trial(
            &mut self,
            harness: &HarnessConfig,
            req: &TrialRequest,
        ) -> Result<TrialRecord, PipelineError> {
            if !req.is_baseline
                && let Some(udp) = req.sysctls.get("net.ipv4.udp_mem")
            {
                self.udp_mem_by_cand
                    .insert(req.candidate_id.clone(), udp.clone());
            }
            self.inner.execute_trial(harness, req)
        }
    }

    // 1a. Single 64 KiB ARM64 worker emitted on default (4 KiB) aggregate runner.
    let arm_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            service: Some("quic-arm".to_owned()),
            run_id: "r8-arm-64k".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            min_shards_per_class: 1,
            points: Some(2),
            runners: vec!["ubuntu-24.04-arm".to_owned()],
            profile_path: Some(quic_prof_path.clone()),
            expected_connections: 2_000,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let arm_trials_dir = dir.join("r8-arm-trials");
    let arm_confirm_dir = dir.join("r8-arm-confirm");
    let arm_out_dir = dir.join("r8-arm-out");
    fs::create_dir_all(&arm_trials_dir).unwrap();
    fs::create_dir_all(&arm_confirm_dir).unwrap();

    let mut arm_exec = UdpCaptureExec {
        inner: SyntheticExecutor::new(arm.clone(), SyntheticProfile::TuneAlwaysImprove)
            .with_page_size(65_536),
        udp_mem_by_cand: BTreeMap::new(),
    };
    let arm_explore = run_explore(
        &harness,
        &arm_plan,
        &ExploreOptions {
            shard: 0,
            runner_arch: "ARM64".to_owned(),
            base_profile: Some(quic_prof_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(arm_trials_dir.join("trials-0-ARM64.jsonl")),
            ..ExploreOptions::default()
        },
        &mut arm_exec,
    )
    .unwrap();
    assert!(
        arm_explore
            .records
            .iter()
            .all(|r| r.host_page_size_bytes == Some(65_536)),
        "explore records must preserve worker 64 KiB page size"
    );

    let arm_fit = run_fit(
        &harness,
        &arm_plan,
        &FitOptions {
            trials_dir: Some(arm_trials_dir),
            ..FitOptions::default()
        },
    )
    .unwrap();
    let arm_fit_path = dir.join("r8-arm-fit.json");
    arm_fit.write_to_file(&arm_fit_path).unwrap();

    arm_exec.udp_mem_by_cand.clear();
    let arm_confirm = run_confirm(
        &harness,
        &arm_plan,
        Some(&arm_fit),
        &ConfirmOptions {
            shard: 0,
            runner_arch: "ARM64".to_owned(),
            replicates: 4,
            profile_path: Some(quic_prof_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(arm_confirm_dir.join("confirm-0-ARM64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut arm_exec,
    )
    .unwrap();
    assert!(
        arm_confirm
            .records
            .iter()
            .all(|r| r.host_page_size_bytes == Some(65_536))
    );

    // Emit with default `HostKernelCaps::default()` (NO `--check-host`, simulating a
    // 4 KiB x86_64 aggregate runner) -> MUST emit exact 64 KiB `net.ipv4.udp_mem`!
    let mut arm_emit = EmitOptions::new(PipelineMode::Tune, "quic-arm");
    arm_emit.confirm_dir = Some(arm_confirm_dir.clone());
    arm_emit.fit_path = Some(arm_fit_path);
    arm_emit.profile_path = Some(quic_prof_path.clone());
    arm_emit.out_dir = Some(arm_out_dir.clone());
    arm_emit.host_caps = HostKernelCaps::default();
    let arm_emitted = run_emit(&harness, &arm_plan, &arm_emit).unwrap();
    let arm_winner = &arm_emitted.report.per_class[&arm_class];
    assert_eq!(arm_winner.verdict, ClassVerdict::Adopt);
    let measured_64k_udp = &arm_exec.udp_mem_by_cand[&arm_winner.selected_candidate_id];
    let arm_conf_text = fs::read_to_string(arm_out_dir.join("sysctl/99-quic-arm.conf")).unwrap();
    assert!(
        arm_conf_text.contains(&format!("net.ipv4.udp_mem = {measured_64k_udp}")),
        "base sysctl conf must match 64 KiB worker udp_mem (`{measured_64k_udp}`), not 16x 4 KiB pages:\n{arm_conf_text}"
    );
    assert!(
        arm_conf_text.contains("65536-byte"),
        "base sysctl conf comment must reflect 64 KiB pages:\n{arm_conf_text}"
    );

    // 1b. Mixed 4 KiB Intel + 64 KiB ARM64 QUIC run (identical searched sysctls):
    //     Base `99-quic-mixed.conf` gets 4 KiB `udp_mem` AND ARM64 automatically gets
    //     `sysctl/99-quic-mixed.<arm_class>.conf` with its exact 64 KiB `udp_mem`!
    let mixed_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            service: Some("quic-mixed".to_owned()),
            run_id: "r8-mixed-pages".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            min_shards_per_class: 1,
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned(), "ubuntu-24.04-arm".to_owned()],
            profile_path: Some(quic_prof_path.clone()),
            expected_connections: 2_000,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let mixed_trials = dir.join("r8-mixed-trials");
    let mixed_confirm = dir.join("r8-mixed-confirm");
    let mixed_out = dir.join("r8-mixed-out");
    fs::create_dir_all(&mixed_trials).unwrap();
    fs::create_dir_all(&mixed_confirm).unwrap();

    let mut intel_4k = UdpCaptureExec {
        inner: SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneAlwaysImprove)
            .with_page_size(4096),
        udp_mem_by_cand: BTreeMap::new(),
    };
    let mut arm_64k = UdpCaptureExec {
        inner: SyntheticExecutor::new(arm.clone(), SyntheticProfile::TuneAlwaysImprove)
            .with_page_size(65_536),
        udp_mem_by_cand: BTreeMap::new(),
    };
    for (arch, exec) in [("X64", &mut intel_4k), ("ARM64", &mut arm_64k)] {
        let _ = run_explore(
            &harness,
            &mixed_plan,
            &ExploreOptions {
                shard: 0,
                runner_arch: arch.to_owned(),
                base_profile: Some(quic_prof_path.clone()),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(mixed_trials.join(format!("trials-0-{arch}.jsonl"))),
                ..ExploreOptions::default()
            },
            exec,
        )
        .unwrap();
    }
    let mixed_fit = run_fit(
        &harness,
        &mixed_plan,
        &FitOptions {
            trials_dir: Some(mixed_trials),
            ..FitOptions::default()
        },
    )
    .unwrap();
    let mixed_fit_path = dir.join("r8-mixed-fit.json");
    mixed_fit.write_to_file(&mixed_fit_path).unwrap();

    intel_4k.udp_mem_by_cand.clear();
    arm_64k.udp_mem_by_cand.clear();
    for (arch, exec) in [("X64", &mut intel_4k), ("ARM64", &mut arm_64k)] {
        let _ = run_confirm(
            &harness,
            &mixed_plan,
            Some(&mixed_fit),
            &ConfirmOptions {
                shard: 0,
                runner_arch: arch.to_owned(),
                replicates: 4,
                profile_path: Some(quic_prof_path.clone()),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(mixed_confirm.join(format!("confirm-0-{arch}.jsonl"))),
                ..ConfirmOptions::default()
            },
            exec,
        )
        .unwrap();
    }
    let mut mixed_emit = EmitOptions::new(PipelineMode::Tune, "quic-mixed");
    mixed_emit.confirm_dir = Some(mixed_confirm);
    mixed_emit.fit_path = Some(mixed_fit_path);
    mixed_emit.profile_path = Some(quic_prof_path.clone());
    mixed_emit.out_dir = Some(mixed_out.clone());
    mixed_emit.host_caps = HostKernelCaps::default();
    let mixed_res = run_emit(&harness, &mixed_plan, &mixed_emit).unwrap();
    let intel_win_id = &mixed_res.report.per_class[&intel_class].selected_candidate_id;
    let arm_win_id = &mixed_res.report.per_class[&arm_class].selected_candidate_id;
    let intel_4k_udp = &intel_4k.udp_mem_by_cand[intel_win_id];
    let arm_64k_udp = &arm_64k.udp_mem_by_cand[arm_win_id];
    assert_ne!(
        intel_4k_udp, arm_64k_udp,
        "4 KiB and 64 KiB page counts must differ by ~16x"
    );

    let base_mixed_conf = fs::read_to_string(mixed_out.join("sysctl/99-quic-mixed.conf")).unwrap();
    assert!(
        base_mixed_conf.contains(&format!("net.ipv4.udp_mem = {intel_4k_udp}")),
        "base mixed conf must use 4 KiB udp_mem (`{intel_4k_udp}`):\n{base_mixed_conf}"
    );
    let arm_mixed_conf_path = mixed_out.join(format!("sysctl/99-quic-mixed.{arm_class}.conf"));
    assert!(
        arm_mixed_conf_path.exists(),
        "mixed page-size run must emit dedicated 64 KiB companion for ARM64"
    );
    let arm_mixed_conf = fs::read_to_string(&arm_mixed_conf_path).unwrap();
    assert!(
        arm_mixed_conf.contains(&format!("net.ipv4.udp_mem = {arm_64k_udp}")),
        "ARM64 companion must match exact 64 KiB udp_mem (`{arm_64k_udp}`):\n{arm_mixed_conf}"
    );

    // 1c. Integrity: mixed page sizes within one shard or invalid page size fail closed!
    let mut bad_ps_rec = arm_confirm.records[0].clone();
    bad_ps_rec.host_page_size_bytes = Some(5_000);
    assert!(bad_ps_rec.validate().is_err());

    let mixed_shard_dir = dir.join("r8-mixed-shard-ps");
    fs::create_dir_all(&mixed_shard_dir).unwrap();
    let mixed_shard_file = mixed_shard_dir.join("confirm-0-ARM64.jsonl");
    let mut rec_a = arm_confirm.records[0].clone();
    rec_a.host_page_size_bytes = Some(4096);
    let mut rec_b = arm_confirm.records[1].clone();
    rec_b.host_page_size_bytes = Some(65_536);
    append_trial_jsonl(&mixed_shard_file, &rec_a).unwrap();
    append_trial_jsonl(&mixed_shard_file, &rec_b).unwrap();
    let mut bad_emit = arm_emit.clone();
    bad_emit.confirm_dir = Some(mixed_shard_dir);
    bad_emit.out_dir = None;
    assert!(matches!(
        run_emit(&harness, &arm_plan, &bad_emit),
        Err(PipelineError::Integrity { .. })
    ));

    // -------------------------------------------------------------------------
    // 2. Astra (4752038832):
    //    Companion-file hashing and rechecking are strictly scoped to the
    //    service selected in `plan.json`!
    //    Modifying, adding, or deleting `99-worker*.conf` MUST NOT break
    //    verification of `app`, while modifying, adding, or deleting any
    //    `99-app*.conf` MUST fail closed with `PipelineError::Integrity`!
    // -------------------------------------------------------------------------
    let svc_bundle = dir.join("r8-service-scope");
    fs::create_dir_all(svc_bundle.join("sysctl")).unwrap();
    let svc_prof = svc_bundle.join("profile.toml");
    fs::write(&svc_prof, SAMPLE_COMMITTED_PROFILE).unwrap();
    let app_conf = svc_bundle.join("sysctl/99-app.conf");
    let worker_conf = svc_bundle.join("sysctl/99-worker.conf");
    fs::write(
        &app_conf,
        "# --- searched ---\nnet.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = cubic\n",
    )
    .unwrap();
    fs::write(
        &worker_conf,
        "# --- searched ---\nnet.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n",
    )
    .unwrap();

    let app_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            service: Some("app".to_owned()),
            run_id: "r8-svc-scope".to_owned(),
            shards: 1,
            min_shards_per_class: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(svc_prof.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(app_plan.service.as_deref(), Some("app"));
    assert_eq!(
        app_plan.committed_sysctl_sha256.keys().collect::<Vec<_>>(),
        vec!["99-app.conf"],
        "plan.committed_sysctl_sha256 must pin ONLY companions belonging to `app`"
    );

    // Mutate `99-worker.conf` AND add `99-worker.<intel_class>.conf` after `plan`:
    // verification of `app` MUST succeed completely undisturbed!
    fs::write(
        &worker_conf,
        "# --- searched ---\nnet.ipv4.tcp_congestion_control = reno\n",
    )
    .unwrap();
    fs::write(
        svc_bundle.join(format!("sysctl/99-worker.{intel_class}.conf")),
        "# --- searched ---\nnet.ipv4.tcp_congestion_control = bbr\n",
    )
    .unwrap();

    let svc_confirm_dir = dir.join("r8-svc-confirm");
    fs::create_dir_all(&svc_confirm_dir).unwrap();
    let mut svc_exec = SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyPass);
    let _ = run_confirm(
        &harness,
        &app_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(svc_prof.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(svc_confirm_dir.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut svc_exec,
    )
    .unwrap();
    let mut svc_emit = EmitOptions::new(PipelineMode::Verify, "app");
    svc_emit.confirm_dir = Some(svc_confirm_dir.clone());
    svc_emit.profile_path = Some(svc_prof.clone());
    let svc_out = run_emit(&harness, &app_plan, &svc_emit).unwrap();
    assert!(svc_out.report.overall_passed);

    // Delete `99-worker.conf`: verification of `app` STILL succeeds!
    fs::remove_file(&worker_conf).unwrap();
    assert!(
        run_emit(&harness, &app_plan, &svc_emit)
            .unwrap()
            .report
            .overall_passed
    );

    // Add an unplanned companion belonging to `app` (`99-app.<intel_class>.conf`):
    // MUST fail closed with `Integrity`!
    let app_cls_conf = svc_bundle.join(format!("sysctl/99-app.{intel_class}.conf"));
    fs::write(
        &app_cls_conf,
        "# --- searched ---\nnet.ipv4.tcp_congestion_control = bbr\n",
    )
    .unwrap();
    assert!(matches!(
        run_emit(&harness, &app_plan, &svc_emit),
        Err(PipelineError::Integrity { .. })
    ));
    fs::remove_file(&app_cls_conf).unwrap();

    // Modify `99-app.conf`: MUST fail closed with `Integrity`!
    fs::write(
        &app_conf,
        "# --- searched ---\nnet.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n",
    )
    .unwrap();
    assert!(matches!(
        run_emit(&harness, &app_plan, &svc_emit),
        Err(PipelineError::Integrity { .. })
    ));

    // -------------------------------------------------------------------------
    // 3. Codex Security P2 (4752062278):
    //    Require independent shard coverage (`complete_shards >= min_shards_per_class`)
    //    before adopting ANY winner in `tune` mode (even without `--strict-shards`)!
    //    A single artifact with 4 winning pairs MUST return `InsufficientCoverage`
    //    and leave base defaults untouched when `min_shards_per_class = 3`.
    // -------------------------------------------------------------------------
    let cov_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            service: Some("cov-gate".to_owned()),
            run_id: "r8-cov-gate".to_owned(),
            shards: 1,
            confirm_shards: Some(3),
            min_shards_per_class: 3,
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(quic_prof_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let cov_trials = dir.join("r8-cov-trials");
    let cov_confirm = dir.join("r8-cov-confirm");
    let cov_out_insufficient = dir.join("r8-cov-out-1");
    let cov_out_sufficient = dir.join("r8-cov-out-3");
    fs::create_dir_all(&cov_trials).unwrap();
    fs::create_dir_all(&cov_confirm).unwrap();

    let mut cov_exec = SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneAlwaysImprove);
    let _ = run_explore(
        &harness,
        &cov_plan,
        &ExploreOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            base_profile: Some(quic_prof_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(cov_trials.join("trials-0-X64.jsonl")),
            ..ExploreOptions::default()
        },
        &mut cov_exec,
    )
    .unwrap();
    let cov_fit = run_fit(
        &harness,
        &cov_plan,
        &FitOptions {
            trials_dir: Some(cov_trials),
            ..FitOptions::default()
        },
    )
    .unwrap();
    let cov_fit_path = dir.join("r8-cov-fit.json");
    cov_fit.write_to_file(&cov_fit_path).unwrap();

    // Only shard 0 supplies 4 valid winning pairs (`1 < min_shards_per_class = 3`).
    let _ = run_confirm(
        &harness,
        &cov_plan,
        Some(&cov_fit),
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(quic_prof_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(cov_confirm.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut cov_exec,
    )
    .unwrap();

    let mut cov_emit = EmitOptions::new(PipelineMode::Tune, "cov-gate");
    cov_emit.confirm_dir = Some(cov_confirm.clone());
    cov_emit.fit_path = Some(cov_fit_path);
    cov_emit.profile_path = Some(quic_prof_path.clone());
    cov_emit.out_dir = Some(cov_out_insufficient);
    cov_emit.strict_shards = false;
    let cov_res_1 = run_emit(&harness, &cov_plan, &cov_emit).unwrap();
    let cls_1 = &cov_res_1.report.per_class[&intel_class];
    assert_eq!(
        cls_1.verdict,
        ClassVerdict::InsufficientCoverage,
        "1 shard < min_shards_per_class=3 must NEVER adopt even with 4 winning pairs"
    );
    assert_eq!(cls_1.selected_candidate_id, BASELINE_CANDIDATE_ID);
    assert!(cls_1.selected_knobs.is_empty());
    assert_eq!(cov_res_1.report.coverage_gaps.len(), 1);
    assert_eq!(cov_res_1.report.coverage_gaps[0].observed, 1);
    assert_eq!(cov_res_1.report.coverage_gaps[0].required, 3);
    assert!(
        cls_1.rejected.iter().any(|r| r
            .reasons
            .iter()
            .any(|m| m.contains("confirm shard coverage"))),
        "rejected summary must explain insufficient independent confirm shard coverage: {:?}",
        cls_1.rejected
    );
    // Non-adopting class (`InsufficientCoverage`) must receive measured untuned
    // defaults rather than uncorroborated knob changes or unconfirmed base knobs!
    let emitted_1 = cov_res_1.emitted_profile.as_ref().unwrap();
    assert_eq!(
        emitted_1.resolve(&intel).unwrap().runtime["main"].event_interval,
        None
    );

    // Now add shards 1 and 2 (reaching 3 independent corroborating shards >= 3):
    // `emit --mode tune` MUST now adopt!
    for shard in [1usize, 2usize] {
        let _ = run_confirm(
            &harness,
            &cov_plan,
            Some(&cov_fit),
            &ConfirmOptions {
                shard,
                runner_arch: "X64".to_owned(),
                replicates: 4,
                profile_path: Some(quic_prof_path.clone()),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(cov_confirm.join(format!("confirm-{shard}-X64.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut cov_exec,
        )
        .unwrap();
    }
    cov_emit.out_dir = Some(cov_out_sufficient);
    let cov_res_3 = run_emit(&harness, &cov_plan, &cov_emit).unwrap();
    assert_eq!(
        cov_res_3.report.per_class[&intel_class].verdict,
        ClassVerdict::Adopt
    );
    assert!(cov_res_3.report.coverage_gaps.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round9_review_invariants_legacy_plan_hash_filter_and_explored_unconfirmed_class_gate() {
    use cargo_tokio_tune::pipeline::{load_committed_searched_sysctls, sha256_hex};

    let dir = temp_dir("round9-review");
    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let intel = fp_intel();
    let amd = fp_amd();
    let intel_class = intel.class_id();
    let amd_class = amd.class_id();

    // -------------------------------------------------------------------------
    // 1. Astra (4752301862):
    //    Existing schema-v1 plans with `service = Some("app")` that stored
    //    hashes for multiple services (`99-app.conf` AND `99-worker.conf`)
    //    remain compatible because both disk reads AND `expected_hashes` are
    //    filtered by the pinned service, while strict checks on `app` remain!
    // -------------------------------------------------------------------------
    let compat_bundle = dir.join("r9-legacy-plan");
    fs::create_dir_all(compat_bundle.join("sysctl")).unwrap();
    let compat_prof = compat_bundle.join("profile.toml");
    fs::write(&compat_prof, SAMPLE_COMMITTED_PROFILE).unwrap();
    let app_conf = compat_bundle.join("sysctl/99-app.conf");
    let worker_conf = compat_bundle.join("sysctl/99-worker.conf");
    let app_bytes =
        b"# --- searched ---\nnet.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = cubic\n";
    let worker_bytes =
        b"# --- searched ---\nnet.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n";
    fs::write(&app_conf, app_bytes).unwrap();
    fs::write(&worker_conf, worker_bytes).unwrap();

    let mut legacy_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            service: Some("app".to_owned()),
            run_id: "r9-legacy-hashes".to_owned(),
            shards: 1,
            min_shards_per_class: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(compat_prof.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    // Simulate a schema-v1 plan generated by `40ff145` containing both services' hashes!
    legacy_plan
        .committed_sysctl_sha256
        .insert("99-worker.conf".to_owned(), sha256_hex(worker_bytes));
    assert_eq!(legacy_plan.committed_sysctl_sha256.len(), 2);

    // Direct loader, confirm, and emit MUST all succeed with both files unchanged,
    // AND even after mutating or removing `99-worker.conf`!
    let loaded = load_committed_searched_sysctls(
        &compat_prof,
        &intel_class,
        legacy_plan.service.as_deref(),
        &legacy_plan.committed_sysctl_sha256,
    )
    .unwrap();
    assert_eq!(loaded.source_file.as_deref(), Some("99-app.conf"));
    assert_eq!(
        loaded.searched.tcp_congestion_control.as_deref(),
        Some("cubic")
    );

    let compat_confirm_dir = dir.join("r9-compat-confirm");
    fs::create_dir_all(&compat_confirm_dir).unwrap();
    let mut compat_exec = SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyPass);
    let _ = run_confirm(
        &harness,
        &legacy_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(compat_prof.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(compat_confirm_dir.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut compat_exec,
    )
    .unwrap();

    let mut compat_emit = EmitOptions::new(PipelineMode::Verify, "app");
    compat_emit.confirm_dir = Some(compat_confirm_dir);
    compat_emit.profile_path = Some(compat_prof.clone());
    assert!(
        run_emit(&harness, &legacy_plan, &compat_emit)
            .unwrap()
            .report
            .overall_passed
    );

    // Deleting `99-worker.conf` still passes verification of `app` under the legacy plan.
    fs::remove_file(&worker_conf).unwrap();
    assert!(
        run_emit(&harness, &legacy_plan, &compat_emit)
            .unwrap()
            .report
            .overall_passed
    );

    // Modifying `99-app.conf` STILL fails closed with `Integrity`!
    fs::write(
        &app_conf,
        "# --- searched ---\nnet.ipv4.tcp_congestion_control = bbr\n",
    )
    .unwrap();
    assert!(matches!(
        run_emit(&harness, &legacy_plan, &compat_emit),
        Err(PipelineError::Integrity { .. })
    ));

    // -------------------------------------------------------------------------
    // 2. Codex Code P1 (4752316847):
    //    If `explore` discovers BOTH Intel and AMD (`fit.per_class` has both),
    //    and all planned `confirm` shards subsequently land ONLY on Intel
    //    (0 missing shards, 0 confirm shards for AMD):
    //      - AMD MUST appear in `report.per_class` as `InsufficientCoverage`
    //        and in `report.coverage_gaps` (`observed = 0`).
    //      - Intel's winning knobs and searched sysctls MUST NOT be promoted
    //        into the unconditional base `profile.toml` or base `99-<svc>.conf`!
    //      - AMD resolves untouched base defaults; Intel gets exact `[[...when]]`
    //        and class-specific `sysctl/99-<svc>.<intel_class>.conf`.
    // -------------------------------------------------------------------------
    let base_prof_path = dir.join("r9-base.toml");
    fs::write(&base_prof_path, SAMPLE_COMMITTED_PROFILE).unwrap();
    let tune_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            service: Some("api-r9".to_owned()),
            run_id: "r9-explored-gap".to_owned(),
            shards: 2,
            confirm_shards: Some(2),
            min_shards_per_class: 1,
            points: Some(6),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(base_prof_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let r9_trials = dir.join("r9-trials");
    let r9_confirm = dir.join("r9-confirm");
    let r9_out = dir.join("r9-out");
    fs::create_dir_all(&r9_trials).unwrap();
    fs::create_dir_all(&r9_confirm).unwrap();

    // Explore shard 0 lands on Intel; explore shard 1 lands on AMD.
    for (shard, fp) in [(0usize, intel.clone()), (1usize, amd.clone())] {
        let mut exec = SyntheticExecutor::new(fp, SyntheticProfile::TuneMultiClass);
        let _ = run_explore(
            &harness,
            &tune_plan,
            &ExploreOptions {
                shard,
                runner_arch: "X64".to_owned(),
                base_profile: Some(base_prof_path.clone()),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(r9_trials.join(format!("trials-{shard}-X64.jsonl"))),
                ..ExploreOptions::default()
            },
            &mut exec,
        )
        .unwrap();
    }
    let r9_fit = run_fit(
        &harness,
        &tune_plan,
        &FitOptions {
            trials_dir: Some(r9_trials),
            ..FitOptions::default()
        },
    )
    .unwrap();
    assert!(r9_fit.per_class.contains_key(&intel_class));
    assert!(r9_fit.per_class.contains_key(&amd_class));
    let r9_fit_path = dir.join("r9-fit.json");
    r9_fit.write_to_file(&r9_fit_path).unwrap();

    // BOTH planned confirm shards land on Intel (zero missing shards, zero AMD confirms!).
    for shard in [0usize, 1usize] {
        let mut intel_exec =
            SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneMultiClass);
        let _ = run_confirm(
            &harness,
            &tune_plan,
            Some(&r9_fit),
            &ConfirmOptions {
                shard,
                runner_arch: "X64".to_owned(),
                replicates: 4,
                profile_path: Some(base_prof_path.clone()),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(r9_confirm.join(format!("confirm-{shard}-X64.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut intel_exec,
        )
        .unwrap();
    }

    let mut r9_emit = EmitOptions::new(PipelineMode::Tune, "api-r9");
    r9_emit.confirm_dir = Some(r9_confirm);
    r9_emit.fit_path = Some(r9_fit_path);
    r9_emit.profile_path = Some(base_prof_path.clone());
    r9_emit.out_dir = Some(r9_out.clone());
    let r9_res = run_emit(&harness, &tune_plan, &r9_emit).unwrap();

    assert!(r9_res.report.missing_shards.is_empty());
    assert_eq!(
        r9_res.report.per_class[&intel_class].verdict,
        ClassVerdict::Adopt
    );
    let amd_rep = &r9_res.report.per_class[&amd_class];
    assert_eq!(amd_rep.verdict, ClassVerdict::InsufficientCoverage);
    assert!(amd_rep.shards_observed.is_empty());
    assert_eq!(amd_rep.valid_pairs, 0);
    assert!(
        r9_res
            .report
            .coverage_gaps
            .iter()
            .any(|g| g.host_class == amd_class && g.observed == 0 && g.required == 1),
        "coverage_gaps must report explored-only AMD class with 0 confirm shards: {:?}",
        r9_res.report.coverage_gaps
    );

    // Emitted profile must leave unconfirmed AMD at the measured untuned defaults
    // and NOT promote Intel's knobs (or unconfirmed base knobs) into the base!
    let emitted = r9_res.emitted_profile.as_ref().unwrap();
    assert_eq!(
        emitted.resolve(&amd).unwrap().runtime["main"].event_interval,
        None,
        "unconfirmed AMD class must receive measured untuned defaults"
    );
    assert_eq!(
        emitted.resolve(&amd).unwrap().quinn["public"].congestion,
        None,
        "unconfirmed AMD class must not inherit Intel-only or unconfirmed congestion control"
    );
    let meta = emitted.meta.as_ref().unwrap();
    assert!(meta.classes.contains(&intel_class));
    assert!(
        !meta.classes.contains(&amd_class),
        "meta.classes must not claim unconfirmed AMD class was validated"
    );

    // Base `99-api-r9.conf` must NOT leak Intel's searched sysctls; Intel must get
    // a dedicated class-specific companion `sysctl/99-api-r9.<intel_class>.conf`.
    let base_conf = fs::read_to_string(r9_out.join("sysctl/99-api-r9.conf")).unwrap();
    assert!(
        !base_conf.contains("net.ipv4.tcp_notsent_lowat"),
        "base sysctl conf must not leak Intel-only searched sysctls to unconfirmed AMD:\n{base_conf}"
    );
    let intel_cls_conf = r9_out.join(format!("sysctl/99-api-r9.{intel_class}.conf"));
    assert!(
        intel_cls_conf.exists(),
        "Intel must receive dedicated class-specific sysctl companion"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round10_review_invariants_baseline_defaults_profile_and_per_shard_replicate_caps() {
    let dir = temp_dir("round10-invariants");
    let mut harness = HarnessConfig::from_toml_str(SAMPLE_TUNE_HARNESS).unwrap();
    // `tuned_multi_section` below intentionally configures `quinn.public.endpoints = 4`
    // with `reuse_port = true` to verify multi-section baseline stripping & emit.
    harness.topology.allow_unsafe_reuseport_migration = true;
    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    let intel = fp_intel();
    let intel_class = intel.class_id();

    // -------------------------------------------------------------------------
    // 1. Codex Code P1: Explicit defaults profile materialized for all baseline
    //    trials (calibration, explore, confirm fixed regimes, and paired knee).
    // -------------------------------------------------------------------------
    let tuned_multi_section = r#"
schema_version = 2

[network]
target_rtt = "40ms"
target_bandwidth = "1Gbit"

[runtime.main]
flavor = "multi_thread"
worker_threads = "cgroup"
event_interval = 31
global_queue_interval = 61
max_io_events_per_tick = 2048

[[runtime.main.when]]
match = { arch = "x86_64" }
event_interval = 15

[runtime.bg]
flavor = "current_thread"
event_interval = 127

[socket.quic_public]
recv_buffer = "8MiB"
send_buffer = "8MiB"
reuse_port = true

[quinn.public]
socket = "quic_public"
endpoints = 4
congestion = "bbr"
receive_window = "bdp * 2"
send_window = "bdp * 2"

[[quinn.public.when]]
match = { arch = "x86_64" }
congestion = "cubic"

[h2.grpc]
tcp_nodelay = true
adaptive_window = false
initial_stream_window = "bdp"
initial_connection_window = "bdp * 4"

[http1.rest]
tcp_nodelay = true
max_buf_size = "1MiB"
"#;
    let tuned_prof = Profile::from_toml_str(tuned_multi_section).unwrap();
    let baseline_prof = baseline_defaults_profile(&tuned_prof, &harness);
    baseline_prof.validate().unwrap();

    // Every section is present; structural wiring (runtime flavor, quinn.socket)
    // is preserved, while EVERY tunable field and `when` override is cleared!
    assert_eq!(
        baseline_prof.runtime["main"].flavor,
        Some(RuntimeFlavor::MultiThread)
    );
    assert_eq!(baseline_prof.runtime["main"].worker_threads, None);
    assert_eq!(baseline_prof.runtime["main"].event_interval, None);
    assert_eq!(baseline_prof.runtime["main"].global_queue_interval, None);
    assert_eq!(baseline_prof.runtime["main"].max_io_events_per_tick, None);
    assert!(baseline_prof.runtime["main"].when.is_empty());
    assert_eq!(
        baseline_prof.runtime["bg"].flavor,
        Some(RuntimeFlavor::CurrentThread)
    );
    assert_eq!(baseline_prof.runtime["bg"].event_interval, None);
    assert_eq!(baseline_prof.socket["quic_public"].recv_buffer, None);
    assert_eq!(baseline_prof.socket["quic_public"].send_buffer, None);
    assert_eq!(baseline_prof.socket["quic_public"].reuse_port, None);
    assert_eq!(
        baseline_prof.quinn["public"].socket.as_deref(),
        Some("quic_public")
    );
    assert_eq!(baseline_prof.quinn["public"].endpoints, None);
    assert_eq!(baseline_prof.quinn["public"].congestion, None);
    assert_eq!(baseline_prof.quinn["public"].receive_window, None);
    assert!(baseline_prof.quinn["public"].when.is_empty());
    assert_eq!(baseline_prof.h2["grpc"].tcp_nodelay, None);
    assert_eq!(baseline_prof.h2["grpc"].initial_stream_window, None);
    assert_eq!(baseline_prof.http1["rest"].tcp_nodelay, None);
    assert_eq!(baseline_prof.http1["rest"].max_buf_size, None);

    // Serialize baseline defaults profile to disk and prove `Profile::discover`
    // loads it via `TOKIO_TUNE_PROFILE` (both with `embedded = None`, preventing
    // `#[tokio_tune::main]` startup panics, and with `embedded = Some(tuned)`,
    // overriding embedded tuned settings with defaults!) and builds runtime `main`.
    let baseline_file = dir.join("baseline-defaults.toml");
    fs::write(
        &baseline_file,
        toml::to_string_pretty(&baseline_prof).unwrap(),
    )
    .unwrap();
    let (disc_no_embed, src_no_embed) = Profile::discover_with_env(
        |k| (k == tokio_tune::ENV_PROFILE_PATH).then(|| baseline_file.as_os_str().to_os_string()),
        None,
    )
    .unwrap();
    assert_eq!(src_no_embed, ProfileSource::EnvPath(baseline_file.clone()));
    assert_eq!(disc_no_embed.runtime["main"].event_interval, None);
    let _rt = disc_no_embed.build_runtime("main").unwrap();

    let (disc_with_embed, src_with_embed) = Profile::discover_with_env(
        |k| (k == tokio_tune::ENV_PROFILE_PATH).then(|| baseline_file.as_os_str().to_os_string()),
        Some(tuned_multi_section),
    )
    .unwrap();
    assert_eq!(
        src_with_embed,
        ProfileSource::EnvPath(baseline_file.clone())
    );
    assert_eq!(
        disc_with_embed.runtime["main"].event_interval, None,
        "TOKIO_TUNE_PROFILE baseline defaults must override embedded tuned profile"
    );
    assert_eq!(disc_with_embed.quinn["public"].congestion, None);

    // Capture all TrialRequests emitted across calibration, explore, confirm (tune + verify)
    // and paired knee trials, verifying EVERY baseline trial carries an explicit untuned profile.
    struct BaselineCaptureExec {
        inner: SyntheticExecutor,
        baseline_profiles: Vec<(Regime, Option<Profile>)>,
    }
    impl TrialExecutor for BaselineCaptureExec {
        fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
            self.inner.fingerprint()
        }
        fn page_size_bytes(&self) -> Option<u64> {
            self.inner.page_size_bytes()
        }
        fn execute_trial(
            &mut self,
            harness: &HarnessConfig,
            req: &TrialRequest,
        ) -> Result<TrialRecord, PipelineError> {
            if req.is_baseline {
                self.baseline_profiles
                    .push((req.regime, req.profile.clone()));
            }
            self.inner.execute_trial(harness, req)
        }
    }

    let tuned_path = dir.join("tuned-profile.toml");
    fs::write(&tuned_path, tuned_multi_section).unwrap();

    // 1a. Explore WITHOUT `--profile` (live calibration + fixed regimes).
    let no_prof_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r10-noprof".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            points: Some(2),
            seed: 5,
            profile_path: None,
            min_shards_per_class: 1,
            top_k: 2,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let mut cap_noprof = BaselineCaptureExec {
        inner: SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneAlwaysImprove),
        baseline_profiles: Vec::new(),
    };
    let _ = run_explore(
        &harness,
        &no_prof_plan,
        &ExploreOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            initial_rate_rps: 500.0,
            max_rate_rps: 2_000.0,
            ..ExploreOptions::default()
        },
        &mut cap_noprof,
    )
    .unwrap();
    assert!(
        cap_noprof
            .baseline_profiles
            .iter()
            .any(|(r, _)| *r == Regime::Knee),
        "live calibration must execute Regime::Knee baseline probes"
    );
    assert!(
        cap_noprof
            .baseline_profiles
            .iter()
            .any(|(r, _)| *r == Regime::Peak),
        "explore must execute fixed-regime baseline probes"
    );
    for (regime, prof_opt) in &cap_noprof.baseline_profiles {
        let p = prof_opt.as_ref().unwrap_or_else(|| {
            panic!("baseline trial ({regime:?}) without --profile must still materialize explicit defaults profile")
        });
        assert!(
            p.runtime.contains_key("main"),
            "baseline profile must contain [runtime.main]"
        );
        assert_eq!(p.runtime["main"].event_interval, None);
    }

    // 1b. Confirm in Verify mode WITH committed multi-section profile + live calibration + measure_knee.
    let v_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r10-verify-base".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(tuned_path.clone()),
            min_shards_per_class: 1,
            confirm_replicates: 2,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let mut cap_verify = BaselineCaptureExec {
        inner: SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyPass),
        baseline_profiles: Vec::new(),
    };
    let _ = run_confirm(
        &harness,
        &v_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 2,
            profile_path: Some(tuned_path.clone()),
            initial_rate_rps: 500.0,
            max_rate_rps: 2_000.0,
            measure_knee: true,
            ..ConfirmOptions::default()
        },
        &mut cap_verify,
    )
    .unwrap();
    assert!(
        cap_verify
            .baseline_profiles
            .iter()
            .any(|(r, _)| *r == Regime::Knee)
    );
    for (regime, prof_opt) in &cap_verify.baseline_profiles {
        let p = prof_opt.as_ref().unwrap_or_else(|| {
            panic!("verify baseline trial ({regime:?}) must materialize explicit defaults profile")
        });
        assert_eq!(p.runtime["main"].event_interval, None);
        assert!(p.runtime["main"].when.is_empty());
        assert_eq!(p.quinn["public"].socket.as_deref(), Some("quic_public"));
        assert_eq!(p.quinn["public"].congestion, None);
        assert_eq!(p.socket["quic_public"].recv_buffer, None);
        assert_eq!(p.h2["grpc"].tcp_nodelay, None);
        assert_eq!(p.http1["rest"].max_buf_size, None);
    }

    // -------------------------------------------------------------------------
    // 2. Codex Security P2: Persist `confirm_replicates` in `plan.json` and
    //    enforce strict per-shard replicate count caps & pair_index bounds.
    // -------------------------------------------------------------------------

    // 2a. Plan validation rejects confirm_replicates == 0; CLI plan persists it,
    //     CLI confirm inherits it when omitted, and rejects > plan.confirm_replicates.
    assert!(matches!(
        build_plan(
            &harness,
            &PlanOptions {
                mode: PipelineMode::Verify,
                run_id: "r10-bad-rep".to_owned(),
                shards: 1,
                runners: vec!["ubuntu-24.04".to_owned()],
                profile_path: Some(tuned_path.clone()),
                confirm_replicates: 0,
                ..PlanOptions::default()
            }
        ),
        Err(PipelineError::InvalidInput { ref field, .. }) if field == "confirm_replicates"
    ));

    let cli_plan_path = dir.join("cli-plan-rep3.json");
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "plan",
            "-c",
            cfg_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--run-id",
            "r10-cli-rep3",
            "--shards",
            "2",
            "--runner",
            "ubuntu-24.04",
            "--profile",
            tuned_path.to_str().unwrap(),
            "--confirm-replicates",
            "3",
            "-o",
            cli_plan_path.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let cli_plan = PlanManifest::from_file(&cli_plan_path).unwrap();
    assert_eq!(cli_plan.confirm_replicates, 3);

    // Confirm dry-run omits `--replicates` -> inherits 3 from plan.json.
    out.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "confirm",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            cli_plan_path.to_str().unwrap(),
            "--shard",
            "0",
            "--runner-arch",
            "X64",
            "--dry-run",
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let dry_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(dry_json["replicates"].as_u64(), Some(3));

    // Confirm CLI rejects `--replicates 4` when plan.confirm_replicates == 3.
    out.clear();
    let over_cli = run_with_args(
        [
            "cargo-tokio-tune",
            "confirm",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            cli_plan_path.to_str().unwrap(),
            "--shard",
            "0",
            "--runner-arch",
            "X64",
            "--replicates",
            "4",
            "--dry-run",
        ],
        &mut out,
        &mut err,
    );
    assert!(
        matches!(
            over_cli,
            Err(CliError::Pipeline(PipelineError::InvalidInput { ref field, .. }))
                if field == "replicates"
        ),
        "confirm CLI must reject replicates > plan.confirm_replicates: {over_cli:?}"
    );

    // Direct run_confirm also rejects opts.replicates > plan.confirm_replicates.
    let mut exec_over = SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyPass);
    assert!(matches!(
        run_confirm(
            &harness,
            &cli_plan,
            None,
            &ConfirmOptions {
                shard: 0,
                runner_arch: "X64".to_owned(),
                replicates: 4,
                profile_path: Some(tuned_path.clone()),
                ..ConfirmOptions::default()
            },
            &mut exec_over,
        ),
        Err(PipelineError::InvalidInput { ref field, .. }) if field == "replicates"
    ));

    // 2b. Verify mode attack: 2 honest regressing shards (`shard-1`, `shard-2`, 4 pairs each)
    //     + 1 compromised shard (`shard-0`) trying to flood 24 clean pairs (`pair_index = 0..24`)
    //     to statistically outweigh the honest regressing shards -> MUST fail closed with Integrity!
    let verify_cap_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r10-verify-flood".to_owned(),
            shards: 3,
            confirm_shards: Some(3),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(tuned_path.clone()),
            min_shards_per_class: 3,
            confirm_replicates: DEFAULT_CONFIRM_REPLICATES,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let vf_dir = dir.join("verify-flood-confirm");
    fs::create_dir_all(&vf_dir).unwrap();
    for shard in [1usize, 2] {
        let mut honest_reg = SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyRegress);
        run_confirm(
            &harness,
            &verify_cap_plan,
            None,
            &ConfirmOptions {
                shard,
                runner_arch: "X64".to_owned(),
                replicates: 4,
                profile_path: Some(tuned_path.clone()),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(vf_dir.join(format!("confirm-{shard}-X64.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut honest_reg,
        )
        .unwrap();
    }
    // Compromised shard-0 fabricates 24 clean passing pairs (pair_index = 0..24).
    let evil_s0 = vf_dir.join("confirm-0-X64.jsonl");
    let mut evil_exec = SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyPass);
    for scen in ["lan", "cross_region"] {
        for pair_idx in 0..24usize {
            let order = if pair_idx.is_multiple_of(2) {
                AbOrder::Ab
            } else {
                AbOrder::Ba
            };
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                for (cid, is_base) in [
                    (BASELINE_CANDIDATE_ID, true),
                    (COMMITTED_CANDIDATE_ID, false),
                ] {
                    let req = TrialRequest {
                        run_id: verify_cap_plan.run_id.clone(),
                        shard_id: "shard-0-X64".to_owned(),
                        candidate_id: cid.to_owned(),
                        is_baseline: is_base,
                        scenario_name: scen.to_owned(),
                        regime,
                        offered_rps: 5_000.0,
                        duration: Duration::from_secs(1),
                        warmup: Duration::from_millis(100),
                        pair_index: Some(pair_idx),
                        ab_order: Some(order),
                        profile: Some(if is_base {
                            baseline_prof.clone()
                        } else {
                            tuned_prof.clone()
                        }),
                        sysctls: BTreeMap::new(),
                        qdisc: "fq".to_owned(),
                        expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
                        sysctls_materialized: true,
                        knobs: BTreeMap::new(),
                    };
                    let rec = evil_exec.execute_trial(&harness, &req).unwrap();
                    append_trial_jsonl(&evil_s0, &rec).unwrap();
                }
            }
        }
    }
    let mut vf_emit = EmitOptions::new(PipelineMode::Verify, "api-r10");
    vf_emit.confirm_dir = Some(vf_dir.clone());
    vf_emit.profile_path = Some(tuned_path.clone());
    let vf_err = run_emit(&harness, &verify_cap_plan, &vf_emit);
    assert!(
        matches!(vf_err, Err(PipelineError::Integrity { ref reason }) if reason.contains("pair_index") || reason.contains("confirm_replicates")),
        "compromised shard flooding > confirm_replicates pairs in Verify mode MUST fail closed with Integrity: {vf_err:?}"
    );

    // 2c. Tune mode attack: 2 authorized candidates (`max_pair_index = 2 * 4 = 8`),
    //     compromised shard-0 supplies 8 pairs (`pair_index = 0..8`, ALL `< max_pair_index`!)
    //     for ONE candidate (`cand-000`), trying to outweigh honest shards while staying
    //     under `max_pair_index` -> MUST fail closed because per-candidate count 8 > 4!
    let tune_cap_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r10-tune-flood".to_owned(),
            shards: 1,
            confirm_shards: Some(3),
            runners: vec!["ubuntu-24.04".to_owned()],
            points: Some(4),
            seed: 9,
            profile_path: Some(tuned_path.clone()),
            min_shards_per_class: 3,
            top_k: 2,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let tf_explore = dir.join("tune-flood-explore");
    let tf_confirm = dir.join("tune-flood-confirm");
    fs::create_dir_all(&tf_explore).unwrap();
    fs::create_dir_all(&tf_confirm).unwrap();
    let mut tf_exec = SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneAlwaysImprove);
    run_explore(
        &harness,
        &tune_cap_plan,
        &ExploreOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            base_profile: Some(tuned_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(tf_explore.join("trials-0-X64.jsonl")),
            ..ExploreOptions::default()
        },
        &mut tf_exec,
    )
    .unwrap();
    let tf_fit = run_fit(
        &harness,
        &tune_cap_plan,
        &FitOptions {
            trials_dir: Some(tf_explore),
            top_k: Some(2),
            ..FitOptions::default()
        },
    )
    .unwrap();
    assert_eq!(tf_fit.per_class[&intel_class].top_k.len(), 2);
    let tf_fit_path = dir.join("tune-flood-fit.json");
    tf_fit.write_to_file(&tf_fit_path).unwrap();

    for shard in 0..3usize {
        run_confirm(
            &harness,
            &tune_cap_plan,
            Some(&tf_fit),
            &ConfirmOptions {
                shard,
                runner_arch: "X64".to_owned(),
                replicates: 4,
                profile_path: Some(tuned_path.clone()),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(tf_confirm.join(format!("confirm-{shard}-X64.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut tf_exec,
        )
        .unwrap();
    }
    // Sanity: clean 3-shard confirm succeeds.
    let mut tf_emit = EmitOptions::new(PipelineMode::Tune, "api-r10-tune");
    tf_emit.confirm_dir = Some(tf_confirm.clone());
    tf_emit.fit_path = Some(tf_fit_path.clone());
    tf_emit.profile_path = Some(tuned_path.clone());
    assert!(run_emit(&harness, &tune_cap_plan, &tf_emit).is_ok());

    // Now rewrite shard-0 so `top_cand` gets 5 pairs (`pair_index = 0..5`, ALL `< max_pair_index = 8`!).
    let top_cand = &tf_fit.per_class[&intel_class].top_k[0].candidate;
    let tf_s0 = tf_confirm.join("confirm-0-X64.jsonl");
    let orig_s0_bytes = fs::read(&tf_s0).unwrap();
    fs::write(&tf_s0, b"").unwrap();
    for scen in ["lan", "cross_region"] {
        for pair_idx in 0..5usize {
            let order = if pair_idx.is_multiple_of(2) {
                AbOrder::Ab
            } else {
                AbOrder::Ba
            };
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                for (cid, is_base, knobs) in [
                    (BASELINE_CANDIDATE_ID, true, BTreeMap::new()),
                    (
                        top_cand.candidate_id.as_str(),
                        false,
                        top_cand.knobs.clone(),
                    ),
                ] {
                    let req = TrialRequest {
                        run_id: tune_cap_plan.run_id.clone(),
                        shard_id: "shard-0-X64".to_owned(),
                        candidate_id: cid.to_owned(),
                        is_baseline: is_base,
                        scenario_name: scen.to_owned(),
                        regime,
                        offered_rps: 5_000.0,
                        duration: Duration::from_secs(1),
                        warmup: Duration::from_millis(100),
                        pair_index: Some(pair_idx),
                        ab_order: Some(order),
                        profile: Some(baseline_prof.clone()),
                        sysctls: BTreeMap::new(),
                        qdisc: "fq".to_owned(),
                        expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
                        sysctls_materialized: true,
                        knobs,
                    };
                    let rec = tf_exec.execute_trial(&harness, &req).unwrap();
                    append_trial_jsonl(&tf_s0, &rec).unwrap();
                }
            }
        }
    }
    let tf_over_err = run_emit(&harness, &tune_cap_plan, &tf_emit);
    assert!(
        matches!(tf_over_err, Err(PipelineError::Integrity { ref reason }) if reason.contains("confirm_replicates")),
        "Tune mode MUST reject > confirm_replicates pairs for one candidate even when pair_index < max_pair_index: {tf_over_err:?}"
    );

    // Restore clean shard-0 and test Regime::Knee flooding (> confirm_replicates knee pairs).
    fs::write(&tf_s0, &orig_s0_bytes).unwrap();
    for pair_idx in 0..5usize {
        let order = if pair_idx.is_multiple_of(2) {
            AbOrder::Ab
        } else {
            AbOrder::Ba
        };
        for (cid, is_base, knobs) in [
            (BASELINE_CANDIDATE_ID, true, BTreeMap::new()),
            (
                top_cand.candidate_id.as_str(),
                false,
                top_cand.knobs.clone(),
            ),
        ] {
            let req = TrialRequest {
                run_id: tune_cap_plan.run_id.clone(),
                shard_id: "shard-0-X64".to_owned(),
                candidate_id: cid.to_owned(),
                is_baseline: is_base,
                scenario_name: "lan".to_owned(),
                regime: Regime::Knee,
                offered_rps: 10_000.0,
                duration: Duration::from_secs(1),
                warmup: Duration::from_millis(100),
                pair_index: Some(pair_idx),
                ab_order: Some(order),
                profile: Some(baseline_prof.clone()),
                sysctls: BTreeMap::new(),
                qdisc: "fq".to_owned(),
                expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
                sysctls_materialized: true,
                knobs,
            };
            let rec = tf_exec.execute_trial(&harness, &req).unwrap();
            append_trial_jsonl(&tf_s0, &rec).unwrap();
        }
    }
    let knee_flood_err = run_emit(&harness, &tune_cap_plan, &tf_emit);
    assert!(
        matches!(knee_flood_err, Err(PipelineError::Integrity { ref reason }) if reason.contains("confirm_replicates")),
        "Regime::Knee flooding beyond confirm_replicates MUST fail closed with Integrity: {knee_flood_err:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines)]
fn round11_review_invariants_host_structural_baseline_measured_fallback_and_derived_companions() {
    use cargo_tokio_tune::pipeline::default_base_profile_for_harness;
    use tokio_tune::AckFrequencySetting;

    let dir = temp_dir("round11-invariants");
    let intel = fp_intel();
    let arm = fp_arm();
    let amd = fp_amd();
    let intel_class = intel.class_id();
    let arm_class = arm.class_id();
    let amd_class = amd.class_id();

    // -------------------------------------------------------------------------
    // 1. Astra (4752919853): Host-conditional structural overrides
    //    (`runtime.<n>.flavor` and `quinn.<n>.socket`) MUST be resolved against
    //    the host fingerprint before stripping tuning knobs in baseline trials.
    // -------------------------------------------------------------------------
    let structural_toml = r#"
schema_version = 2

[network]
target_rtt = "60ms"
target_bandwidth = "1Gbit"

[runtime.main]
flavor = "multi_thread"
event_interval = 61
max_io_events_per_tick = 2048
global_queue_interval = "auto"
disable_lifo_slot = false
max_blocking_threads = 512

[[runtime.main.when]]
match = { arch = "x86_64" }
flavor = "current_thread"
event_interval = 31

[runtime.worker]
flavor = "multi_thread"
worker_threads = "cgroup"

[socket.general]
recv_buffer = "4MiB"
send_buffer = "4MiB"
reuse_port = true
tcp_nodelay = false

[socket.special]
recv_buffer = "8MiB"
send_buffer = "8MiB"

[quinn.public]
socket = "general"
endpoints = 2
congestion = "bbr"
initial_rtt = "25ms"
receive_window = "bdp * 2"
stream_receive_window = "bdp"
send_window = "bdp * 2"
max_concurrent_bidi_streams = 200
initial_mtu = 1400
mtu_discovery = true
keep_alive_interval = "15s"
max_idle_timeout = "60s"
ack_frequency = "off"

[[quinn.public.when]]
match = { arch = "x86_64" }
socket = "special"
congestion = "cubic"
ack_frequency = { ack_eliciting_threshold = 4, max_ack_delay = "5ms" }

[h2.grpc]
tcp_nodelay = true
adaptive_window = true
initial_stream_window = "1MiB"
initial_connection_window = "4MiB"
max_concurrent_streams = 512
max_frame_size = "32KiB"
keepalive_interval = "30s"

[http1.rest]
tcp_nodelay = true
max_buf_size = "64KiB"
"#;
    let structural_path = dir.join("structural-profile.toml");
    fs::write(&structural_path, structural_toml).unwrap();
    let structural_prof = Profile::from_file(&structural_path).unwrap();

    let cfg_toml = r#"
[target]
run = "./bin/api --http 0.0.0.0:8080"
ready = { tcp = "127.0.0.1:8080" }
server_cpus = "half"

[[workload]]
name = "rest-get"
driver = "http1"
weight = 1.0
path = "/items/1"

[[scenario]]
name = "lan"
netem = { delay = "2ms", rate = "1gbit" }

[slo]
p99 = "50ms"
max_error_rate = "1%"

[objective]
equivalence_margin = { rel = "3%", abs = "50us" }
cpu_guard_idle = 1.05
aggregate = "minimax_regret"
alpha = 0.05
min_pairs = 4

[space.tokio.main]
event_interval = [31, 61]

[space.quinn.public]
receive_window = ["4MiB", "32MiB"]
send_window = ["4MiB", "32MiB"]
"#;
    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, cfg_toml).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    // 1a. Multi-host `baseline_defaults_profile` preserves ONLY structural `when` rules
    //     and strips all tuning knobs.
    let multi_defaults = baseline_defaults_profile(&structural_prof, &harness);
    assert_eq!(multi_defaults.runtime["main"].event_interval, None);
    assert_eq!(
        multi_defaults.runtime["main"].flavor,
        Some(RuntimeFlavor::MultiThread)
    );
    assert_eq!(multi_defaults.runtime["main"].when.len(), 1);
    assert_eq!(
        multi_defaults.runtime["main"].when[0].flavor,
        Some(RuntimeFlavor::CurrentThread)
    );
    assert_eq!(multi_defaults.runtime["main"].when[0].event_interval, None);
    assert_eq!(
        multi_defaults.quinn["public"].socket.as_deref(),
        Some("general")
    );
    assert_eq!(multi_defaults.quinn["public"].congestion, None);
    assert_eq!(multi_defaults.quinn["public"].when.len(), 1);
    assert_eq!(
        multi_defaults.quinn["public"].when[0].socket.as_deref(),
        Some("special")
    );
    assert_eq!(multi_defaults.quinn["public"].when[0].congestion, None);
    assert!(multi_defaults.socket.contains_key("special"));
    assert_eq!(multi_defaults.socket["special"].recv_buffer, None);

    // 1b. Host-specific `baseline_defaults_profile_for_host` resolves structural
    //     flavor/socket per host and flattens `when = []`.
    let intel_base =
        baseline_defaults_profile_for_host(&structural_prof, &harness, &intel).unwrap();
    assert_eq!(
        intel_base.runtime["main"].flavor,
        Some(RuntimeFlavor::CurrentThread)
    );
    assert!(intel_base.runtime["main"].when.is_empty());
    assert_eq!(intel_base.runtime["main"].event_interval, None);
    assert_eq!(
        intel_base.quinn["public"].socket.as_deref(),
        Some("special")
    );
    assert!(intel_base.quinn["public"].when.is_empty());
    assert_eq!(intel_base.quinn["public"].congestion, None);

    let arm_base = baseline_defaults_profile_for_host(&structural_prof, &harness, &arm).unwrap();
    assert_eq!(
        arm_base.runtime["main"].flavor,
        Some(RuntimeFlavor::MultiThread)
    );
    assert!(arm_base.runtime["main"].when.is_empty());
    assert_eq!(arm_base.quinn["public"].socket.as_deref(), Some("general"));
    assert!(arm_base.quinn["public"].when.is_empty());

    // Verify `extract_profile_knobs_for_host` faithfully captures all non-None tuning
    // knobs across both hosts (including `ack_frequency = "off"` on ARM and Enabled on Intel).
    let intel_extracted = extract_profile_knobs_for_host(&structural_prof, &intel).unwrap();
    assert_eq!(
        intel_extracted.get("tokio.main.event_interval"),
        Some(&KnobValue::Int(31))
    );
    assert_eq!(
        intel_extracted.get("quinn.public.congestion"),
        Some(&KnobValue::String("cubic".to_owned()))
    );
    assert!(matches!(
        intel_extracted.get("quinn.public.ack_frequency"),
        Some(KnobValue::Table(_))
    ));
    let arm_extracted = extract_profile_knobs_for_host(&structural_prof, &arm).unwrap();
    assert_eq!(
        arm_extracted.get("tokio.main.event_interval"),
        Some(&KnobValue::Int(61))
    );
    assert_eq!(
        arm_extracted.get("quinn.public.congestion"),
        Some(&KnobValue::String("bbr".to_owned()))
    );
    assert_eq!(
        arm_extracted.get("quinn.public.ack_frequency"),
        Some(&KnobValue::String("off".to_owned()))
    );

    // 1c. Live `run_confirm` in Verify mode with `measure_knee = true` passes
    //     host-resolved structural baseline profiles on every baseline TrialRequest.
    struct CaptureBaselineExec {
        inner: SyntheticExecutor,
        baseline_profiles: Vec<(Regime, Option<Profile>)>,
    }
    impl TrialExecutor for CaptureBaselineExec {
        fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
            self.inner.fingerprint()
        }
        fn page_size_bytes(&self) -> Option<u64> {
            self.inner.page_size_bytes()
        }
        fn execute_trial(
            &mut self,
            h: &HarnessConfig,
            req: &TrialRequest,
        ) -> Result<TrialRecord, PipelineError> {
            if req.is_baseline {
                self.baseline_profiles
                    .push((req.regime, req.profile.clone()));
            }
            self.inner.execute_trial(h, req)
        }
    }

    let verify_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r11-structural-verify".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(structural_path.clone()),
            min_shards_per_class: 1,
            confirm_replicates: 1,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let mut cap_x64 = CaptureBaselineExec {
        inner: SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyPass),
        baseline_profiles: Vec::new(),
    };
    let _ = run_confirm(
        &harness,
        &verify_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 1,
            profile_path: Some(structural_path.clone()),
            initial_rate_rps: 500.0,
            max_rate_rps: 2_000.0,
            measure_knee: true,
            ..ConfirmOptions::default()
        },
        &mut cap_x64,
    )
    .unwrap();
    assert!(!cap_x64.baseline_profiles.is_empty());
    assert!(
        cap_x64
            .baseline_profiles
            .iter()
            .any(|(r, _)| *r == Regime::Knee)
    );
    for (regime, prof_opt) in &cap_x64.baseline_profiles {
        let p = prof_opt
            .as_ref()
            .unwrap_or_else(|| panic!("missing baseline profile for {regime:?}"));
        assert_eq!(
            p.runtime["main"].flavor,
            Some(RuntimeFlavor::CurrentThread),
            "x86_64 baseline ({regime:?}) must resolve host-specific CurrentThread flavor"
        );
        assert_eq!(
            p.quinn["public"].socket.as_deref(),
            Some("special"),
            "x86_64 baseline ({regime:?}) must resolve host-specific `special` socket"
        );
        assert_eq!(p.runtime["main"].event_interval, None);
        assert_eq!(p.quinn["public"].congestion, None);
        assert!(p.runtime["main"].when.is_empty());
        assert!(p.quinn["public"].when.is_empty());
    }

    // -------------------------------------------------------------------------
    // 2. Codex Code P1 (4752886813): Non-adopting (`KeepDefaults`) classes MUST
    //    emit measured untuned defaults rather than unconfirmed `--profile` knobs,
    //    while adopting classes reproduce their exact confirmed configuration.
    // -------------------------------------------------------------------------
    let p1_base_toml = r#"
schema_version = 2

[network]
target_rtt = "60ms"
target_bandwidth = "1Gbit"

[runtime.main]
flavor = "multi_thread"
event_interval = 61
max_io_events_per_tick = 2048

[socket.quic_public]
recv_buffer = "8MiB"

[quinn.public]
socket = "quic_public"
congestion = "bbr"
ack_frequency = "off"

[h2.grpc]
max_concurrent_streams = 512
"#;
    let p1_base_path = dir.join("p1-tuned-base.toml");
    fs::write(&p1_base_path, p1_base_toml).unwrap();

    let p1_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r11-p1-fallback".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned(), "ubuntu-24.04-arm".to_owned()],
            points: Some(2),
            seed: 5,
            profile_path: Some(p1_base_path.clone()),
            min_shards_per_class: 1,
            top_k: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let p1_explore = dir.join("p1-explore");
    let p1_confirm = dir.join("p1-confirm");
    let p1_out = dir.join("p1-out");
    fs::create_dir_all(&p1_explore).unwrap();
    fs::create_dir_all(&p1_confirm).unwrap();

    // `TuneMultiClass` gives ARM negligible noise-only difference -> KeepDefaults,
    // while Intel with `TuneAlwaysImprove` strongly adopts!
    for (fp, arch, syn_prof) in [
        (&intel, "X64", SyntheticProfile::TuneAlwaysImprove),
        (&arm, "ARM64", SyntheticProfile::TuneMultiClass),
    ] {
        let mut ex = SyntheticExecutor::new(fp.clone(), syn_prof);
        run_explore(
            &harness,
            &p1_plan,
            &ExploreOptions {
                shard: 0,
                runner_arch: arch.to_owned(),
                base_profile: Some(p1_base_path.clone()),
                fixed_knee_rps: BTreeMap::from([("lan".to_owned(), 10_000.0)]),
                out_path: Some(p1_explore.join(format!("trials-0-{arch}.jsonl"))),
                ..ExploreOptions::default()
            },
            &mut ex,
        )
        .unwrap();
    }
    let p1_fit = run_fit(
        &harness,
        &p1_plan,
        &FitOptions {
            trials_dir: Some(p1_explore),
            top_k: Some(1),
            ..FitOptions::default()
        },
    )
    .unwrap();
    let p1_fit_path = dir.join("p1-fit.json");
    p1_fit.write_to_file(&p1_fit_path).unwrap();

    for (fp, arch, syn_prof) in [
        (&intel, "X64", SyntheticProfile::TuneAlwaysImprove),
        (&arm, "ARM64", SyntheticProfile::TuneMultiClass),
    ] {
        let mut ex = SyntheticExecutor::new(fp.clone(), syn_prof);
        run_confirm(
            &harness,
            &p1_plan,
            Some(&p1_fit),
            &ConfirmOptions {
                shard: 0,
                runner_arch: arch.to_owned(),
                replicates: 4,
                profile_path: Some(p1_base_path.clone()),
                fixed_knee_rps: BTreeMap::from([("lan".to_owned(), 10_000.0)]),
                out_path: Some(p1_confirm.join(format!("confirm-0-{arch}.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut ex,
        )
        .unwrap();
    }

    let mut p1_emit_opts = EmitOptions::new(PipelineMode::Tune, "api-r11-p1");
    p1_emit_opts.confirm_dir = Some(p1_confirm.clone());
    p1_emit_opts.fit_path = Some(p1_fit_path.clone());
    p1_emit_opts.profile_path = Some(p1_base_path.clone());
    p1_emit_opts.out_dir = Some(p1_out.clone());
    let p1_res = run_emit(&harness, &p1_plan, &p1_emit_opts).unwrap();
    assert_eq!(
        p1_res.report.per_class[&intel_class].verdict,
        ClassVerdict::Adopt
    );
    assert_eq!(
        p1_res.report.per_class[&arm_class].verdict,
        ClassVerdict::KeepDefaults
    );

    let emitted = p1_res.emitted_profile.as_ref().unwrap();
    // ARM (KeepDefaults) MUST resolve to measured untuned defaults (None for every tuning knob),
    // while retaining structural wiring (`flavor = MultiThread`, `socket = "quic_public"`).
    let arm_resolved = emitted.resolve(&arm).unwrap();
    assert_eq!(
        arm_resolved.runtime["main"].flavor,
        RuntimeFlavor::MultiThread
    );
    assert_eq!(arm_resolved.runtime["main"].event_interval, None);
    assert_eq!(arm_resolved.runtime["main"].max_io_events_per_tick, None);
    assert_eq!(
        arm_resolved.quinn["public"].socket.as_deref(),
        Some("quic_public")
    );
    assert_eq!(arm_resolved.quinn["public"].congestion, None);
    assert_eq!(arm_resolved.quinn["public"].ack_frequency, None);
    assert_eq!(arm_resolved.socket["quic_public"].recv_buffer, None);
    assert_eq!(arm_resolved.h2["grpc"].max_concurrent_streams, None);

    // Intel (Adopt) MUST reproduce its exact confirmed configuration (both searched
    // winning knobs and unsearched active base settings).
    let intel_resolved = emitted.resolve(&intel).unwrap();
    let intel_win_knobs = &p1_fit.per_class[&intel_class].top_k[0].candidate.knobs;
    let expected_intel_ei = match intel_win_knobs["tokio.main.event_interval"] {
        KnobValue::Int(v) => u32::try_from(v).unwrap(),
        ref other => panic!("unexpected event_interval: {other:?}"),
    };
    assert_eq!(
        intel_resolved.runtime["main"].event_interval,
        Some(expected_intel_ei)
    );
    assert_eq!(
        intel_resolved.runtime["main"].max_io_events_per_tick,
        Some(2048)
    );
    assert_eq!(
        intel_resolved.quinn["public"].congestion,
        Some(CongestionControl::Bbr)
    );
    assert_eq!(intel_resolved.quinn["public"].ack_frequency, None);
    assert!(
        emitted.quinn["public"]
            .when
            .iter()
            .any(|ov| ov.ack_frequency == Some(AckFrequencySetting::Off)),
        "Intel adopting class should preserve explicit `ack_frequency = \"off\"` in emitted when rule"
    );
    assert_eq!(
        intel_resolved.socket["quic_public"]
            .recv_buffer
            .as_ref()
            .map(|r| r.value.effective),
        Some(8 * 1024 * 1024)
    );
    assert_eq!(intel_resolved.h2["grpc"].max_concurrent_streams, Some(512));

    // Also test ALL classes receiving KeepDefaults -> emitted profile resolves to untuned defaults everywhere.
    let p1_all_keep_confirm = dir.join("p1-all-keep-confirm");
    fs::create_dir_all(&p1_all_keep_confirm).unwrap();
    for (fp, arch) in [(&intel, "X64"), (&arm, "ARM64")] {
        let mut ex = SyntheticExecutor::new(fp.clone(), SyntheticProfile::TuneNoImprovement);
        run_confirm(
            &harness,
            &p1_plan,
            Some(&p1_fit),
            &ConfirmOptions {
                shard: 0,
                runner_arch: arch.to_owned(),
                replicates: 4,
                profile_path: Some(p1_base_path.clone()),
                fixed_knee_rps: BTreeMap::from([("lan".to_owned(), 10_000.0)]),
                out_path: Some(p1_all_keep_confirm.join(format!("confirm-0-{arch}.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut ex,
        )
        .unwrap();
    }
    let mut p1_all_keep_opts = EmitOptions::new(PipelineMode::Tune, "api-r11-allkeep");
    p1_all_keep_opts.confirm_dir = Some(p1_all_keep_confirm);
    p1_all_keep_opts.fit_path = Some(p1_fit_path);
    p1_all_keep_opts.profile_path = Some(p1_base_path);
    let p1_all_keep_res = run_emit(&harness, &p1_plan, &p1_all_keep_opts).unwrap();
    assert_eq!(
        p1_all_keep_res.report.per_class[&intel_class].verdict,
        ClassVerdict::KeepDefaults
    );
    assert_eq!(
        p1_all_keep_res.report.per_class[&arm_class].verdict,
        ClassVerdict::KeepDefaults
    );
    let all_keep_prof = p1_all_keep_res.emitted_profile.as_ref().unwrap();
    for fp in [&intel, &arm] {
        let resolved = all_keep_prof.resolve(fp).unwrap();
        assert_eq!(resolved.runtime["main"].event_interval, None);
        assert_eq!(resolved.runtime["main"].max_io_events_per_tick, None);
        assert_eq!(resolved.quinn["public"].congestion, None);
        assert_eq!(resolved.socket["quic_public"].recv_buffer, None);
        assert_eq!(resolved.h2["grpc"].max_concurrent_streams, None);
    }

    // -------------------------------------------------------------------------
    // 3. Codex Code P2 (4752886832): When two adopting classes share the same
    //    page size and identical searched sysctls, differing derived sysctls
    //    (e.g. `net.ipv4.udp_mem` from differing adopted `receive_window`/`send_window`)
    //    MUST trigger a dedicated `sysctl/99-<svc>.<class>.conf` companion!
    // -------------------------------------------------------------------------
    let mut p2_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r11-p2-derived".to_owned(),
            shards: 2,
            confirm_shards: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            points: Some(4),
            seed: 17,
            min_shards_per_class: 1,
            top_k: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();

    let big_knobs = BTreeMap::from([
        ("tokio.main.event_interval".to_owned(), KnobValue::Int(31)),
        (
            "quinn.public.receive_window".to_owned(),
            KnobValue::String("32MiB".to_owned()),
        ),
        (
            "quinn.public.send_window".to_owned(),
            KnobValue::String("32MiB".to_owned()),
        ),
    ]);
    let small_knobs = BTreeMap::from([
        ("tokio.main.event_interval".to_owned(), KnobValue::Int(31)),
        (
            "quinn.public.receive_window".to_owned(),
            KnobValue::String("4MiB".to_owned()),
        ),
        (
            "quinn.public.send_window".to_owned(),
            KnobValue::String("4MiB".to_owned()),
        ),
    ]);
    let p2_fit_path = dir.join("p2-fit.json");
    authorize_synthetic_candidates(
        &mut p2_plan,
        &p2_fit_path,
        &[
            (&intel, "cand-r11-big", &big_knobs),
            (&amd, "cand-r11-small", &small_knobs),
        ],
    );
    let p2_fit = FitResult::from_file(&p2_fit_path).unwrap();

    let p2_confirm = dir.join("p2-confirm");
    let p2_out = dir.join("p2-out");
    fs::create_dir_all(&p2_confirm).unwrap();

    // Shard 0 -> Intel (4 KiB page size, adopts 32MiB windows);
    // Shard 1 -> AMD (4 KiB page size, adopts 4MiB windows).
    for (shard, fp) in [(0usize, &intel), (1usize, &amd)] {
        let mut ex = SyntheticExecutor::new(fp.clone(), SyntheticProfile::TuneAlwaysImprove)
            .with_page_size(4096);
        run_confirm(
            &harness,
            &p2_plan,
            Some(&p2_fit),
            &ConfirmOptions {
                shard,
                runner_arch: "X64".to_owned(),
                replicates: 4,
                fixed_knee_rps: BTreeMap::from([("lan".to_owned(), 10_000.0)]),
                out_path: Some(p2_confirm.join(format!("confirm-{shard}-X64.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut ex,
        )
        .unwrap();
    }

    let mut p2_emit_opts = EmitOptions::new(PipelineMode::Tune, "api-r11-p2");
    p2_emit_opts.confirm_dir = Some(p2_confirm);
    p2_emit_opts.fit_path = Some(p2_fit_path);
    p2_emit_opts.out_dir = Some(p2_out.clone());
    let p2_res = run_emit(&harness, &p2_plan, &p2_emit_opts).unwrap();
    assert_eq!(
        p2_res.report.per_class[&intel_class].verdict,
        ClassVerdict::Adopt
    );
    assert_eq!(
        p2_res.report.per_class[&amd_class].verdict,
        ClassVerdict::Adopt
    );

    let amd_companion_rel = format!("sysctl/99-api-r11-p2.{amd_class}.conf");
    assert!(
        p2_res
            .report
            .written_files
            .iter()
            .any(|f| f.ends_with(&amd_companion_rel)),
        "AMD class with smaller derived `net.ipv4.udp_mem` MUST get its own companion `{amd_companion_rel}` even with matching 4 KiB page size and empty searched sysctls; written={:?}",
        p2_res.report.written_files
    );

    // Confirm the companion's `net.ipv4.udp_mem` matches AMD's exact confirmed trial derivation,
    // and is strictly different from the merged base `sysctl/99-api-r11-p2.conf` (Intel's 32MiB ceiling).
    let base_conf = fs::read_to_string(p2_out.join("sysctl/99-api-r11-p2.conf")).unwrap();
    let amd_conf = fs::read_to_string(p2_out.join(&amd_companion_rel)).unwrap();
    let base_udp_line = base_conf
        .lines()
        .find(|l| l.starts_with("net.ipv4.udp_mem"))
        .expect("base conf must contain net.ipv4.udp_mem");
    let amd_udp_line = amd_conf
        .lines()
        .find(|l| l.starts_with("net.ipv4.udp_mem"))
        .expect("AMD companion conf must contain net.ipv4.udp_mem");
    assert_ne!(
        base_udp_line, amd_udp_line,
        "AMD companion net.ipv4.udp_mem must differ from Intel's merged base threshold"
    );

    let default_base = default_base_profile_for_harness(&harness);
    let amd_mat = apply_knobs_to_profile(&default_base, &small_knobs).unwrap();
    let expected_amd_derived = derive_trial_sysctls_for_profile(
        &amd_mat.profile,
        &amd,
        Some(4096),
        DEFAULT_EXPECTED_CONNECTIONS,
        &BTreeMap::new(),
    )
    .unwrap();
    let expected_amd_udp = &expected_amd_derived["net.ipv4.udp_mem"];
    assert!(
        amd_udp_line.ends_with(expected_amd_udp),
        "AMD companion `{amd_udp_line}` must match AMD's confirmed derived `net.ipv4.udp_mem = {expected_amd_udp}`"
    );

    // 4. Verify `synthesize_emitted_profile` never promotes `worker_threads` into a
    //    `current_thread` base section (and preserves resolved `multi_thread` flavor
    //    on the host-class `when` override so Schema v2 validation succeeds).
    let ct_base_toml = r#"
schema_version = 2

[runtime.main]
flavor = "current_thread"

[[runtime.main.when]]
match = { arch = "x86_64" }
flavor = "multi_thread"
worker_threads = "cgroup"
"#;
    let ct_base_path = dir.join("ct-base.toml");
    fs::write(&ct_base_path, ct_base_toml).unwrap();
    let ct_prof = Profile::from_file(&ct_base_path).unwrap();
    let ct_defaults = baseline_defaults_profile(&ct_prof, &harness);
    let intel_ct_knobs = extract_profile_knobs_for_host(&ct_prof, &intel).unwrap();
    let synth_ct = synthesize_emitted_profile(
        &ct_defaults,
        &BTreeMap::from([(intel_class, (intel.clone(), intel_ct_knobs))]),
        true,
        tokio_tune::Meta::default(),
    )
    .unwrap();
    assert_eq!(synth_ct.runtime["main"].worker_threads, None);
    let ct_intel_res = synth_ct.resolve(&intel).unwrap();
    assert_eq!(
        ct_intel_res.runtime["main"].flavor,
        RuntimeFlavor::MultiThread
    );
    assert_eq!(
        ct_intel_res.runtime["main"]
            .worker_threads
            .as_ref()
            .map(|w| w.expr.as_str()),
        Some("cgroup")
    );
    let ct_arm_res = synth_ct.resolve(&arm).unwrap();
    assert_eq!(
        ct_arm_res.runtime["main"].flavor,
        RuntimeFlavor::CurrentThread
    );
    assert_eq!(ct_arm_res.runtime["main"].worker_threads, None);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines)]
fn round12_review_invariants_default_out_kernel_predicates_knee_net_health_and_shard_consensus() {
    let dir = temp_dir("round12-invariants");
    let intel = fp_intel();
    let intel_class = intel.class_id();

    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    // -------------------------------------------------------------------------
    // 1. Codex Code P2 (4758727087): `explore` and `confirm` default `--out` to
    //    canonical `trials-<shard>-<arch>.jsonl` / `confirm-<shard>-<arch>.jsonl`
    //    and validate that canonical path against plan.json expected shards.
    // -------------------------------------------------------------------------
    let p1_plan_path = dir.join("p1-plan.json");
    let p1_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r12-default-out".to_owned(),
            shards: 2,
            confirm_shards: Some(2),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            ..PlanOptions::default()
        },
    )
    .unwrap();
    p1_plan.write_to_file(&p1_plan_path).unwrap();

    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "explore",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            p1_plan_path.to_str().unwrap(),
            "--shard",
            "1",
            "--runner-arch",
            "X64",
            "--dry-run",
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let exp_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(exp_json["out"], "trials-1-X64.jsonl");

    // Unplanned arch (`ARM64` not in plan) is rejected even when `--out` is omitted.
    out.clear();
    let bad_arch = run_with_args(
        [
            "cargo-tokio-tune",
            "explore",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            p1_plan_path.to_str().unwrap(),
            "--shard",
            "0",
            "--runner-arch",
            "ARM64",
            "--dry-run",
        ],
        &mut out,
        &mut err,
    );
    assert!(matches!(
        bad_arch,
        Err(CliError::Pipeline(PipelineError::InvalidInput { ref field, .. })) if field == "out"
    ));

    out.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "confirm",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            p1_plan_path.to_str().unwrap(),
            "--shard",
            "1",
            "--runner-arch",
            "X64",
            "--dry-run",
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let conf_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(conf_json["out"], "confirm-1-X64.jsonl");

    // -------------------------------------------------------------------------
    // 2. Codex Code P2 (4758727093): Preserve non-CPU-class host predicates
    //    (`kernel`, `l3_cache`, `numa_nodes`) on untouched base-profile overrides
    //    and reject class aggregation when shards resolve divergent configs.
    // -------------------------------------------------------------------------
    let kernel_base_toml = r#"
schema_version = 2

[network]
target_rtt = "60ms"
target_bandwidth = "1Gbit"

[runtime.main]
max_blocking_threads = 256

[[runtime.main.when]]
match = { kernel = ">=6.8" }
max_blocking_threads = 512
"#;
    let kernel_base_path = dir.join("kernel-base.toml");
    fs::write(&kernel_base_path, kernel_base_toml).unwrap();

    let mut intel_k61 = intel.clone();
    intel_k61.kernel = Some(Version::new(6, 1, 0));
    let mut intel_k68 = intel.clone();
    intel_k68.kernel = Some(Version::new(6, 8, 0));
    let mut intel_k69 = intel.clone();
    intel_k69.kernel = Some(Version::new(6, 9, 0));
    assert_eq!(intel_k61.class_id(), intel_class);
    assert_eq!(intel_k68.class_id(), intel_class);
    assert_eq!(intel_k69.class_id(), intel_class);

    let mut k_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r12-kernel-pred".to_owned(),
            shards: 2,
            confirm_shards: Some(2),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(kernel_base_path.clone()),
            min_shards_per_class: 2,
            top_k: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let k_knobs = BTreeMap::from([("tokio.main.event_interval".to_owned(), KnobValue::Int(31))]);
    let k_fit_path = dir.join("k-fit.json");
    authorize_synthetic_candidates(
        &mut k_plan,
        &k_fit_path,
        &[(&intel_k68, "cand-k", &k_knobs)],
    );
    let k_fit = FitResult::from_file(&k_fit_path).unwrap();

    // 2a. Divergent kernels (6.1 -> 256 vs 6.8 -> 512) in the same CPU class -> FAIL CLOSED!
    let k_div_confirm = dir.join("k-div-confirm");
    fs::create_dir_all(&k_div_confirm).unwrap();
    for (shard, fp) in [(0usize, &intel_k61), (1usize, &intel_k68)] {
        let mut ex = SyntheticExecutor::new(fp.clone(), SyntheticProfile::TuneAlwaysImprove);
        run_confirm(
            &harness,
            &k_plan,
            Some(&k_fit),
            &ConfirmOptions {
                shard,
                runner_arch: "X64".to_owned(),
                replicates: 4,
                profile_path: Some(kernel_base_path.clone()),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(k_div_confirm.join(format!("confirm-{shard}-X64.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut ex,
        )
        .unwrap();
    }
    let mut k_div_emit = EmitOptions::new(PipelineMode::Tune, "api-r12-kdiv");
    k_div_emit.confirm_dir = Some(k_div_confirm);
    k_div_emit.fit_path = Some(k_fit_path.clone());
    k_div_emit.profile_path = Some(kernel_base_path.clone());
    let k_div_err = run_emit(&harness, &k_plan, &k_div_emit);
    assert!(
        matches!(k_div_err, Err(PipelineError::InvalidInput { ref field, .. }) if field == "profile"),
        "shards in same CPU class resolving different kernel-dependent base settings MUST fail closed: {k_div_err:?}"
    );

    // 2b. Compatible kernels (6.8 and 6.9, both matching `>=6.8`) -> preserve `kernel = ">=6.8"`
    //     on emitted `[[runtime.main.when]]` and do NOT promote to unconditional base!
    let k_ok_confirm = dir.join("k-ok-confirm");
    fs::create_dir_all(&k_ok_confirm).unwrap();
    for (shard, fp) in [(0usize, &intel_k68), (1usize, &intel_k69)] {
        let mut ex = SyntheticExecutor::new(fp.clone(), SyntheticProfile::TuneAlwaysImprove);
        run_confirm(
            &harness,
            &k_plan,
            Some(&k_fit),
            &ConfirmOptions {
                shard,
                runner_arch: "X64".to_owned(),
                replicates: 4,
                profile_path: Some(kernel_base_path.clone()),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(k_ok_confirm.join(format!("confirm-{shard}-X64.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut ex,
        )
        .unwrap();
    }
    let mut k_ok_emit = EmitOptions::new(PipelineMode::Tune, "api-r12-kok");
    k_ok_emit.confirm_dir = Some(k_ok_confirm);
    k_ok_emit.fit_path = Some(k_fit_path);
    k_ok_emit.profile_path = Some(kernel_base_path);
    let k_ok_res = run_emit(&harness, &k_plan, &k_ok_emit).unwrap();
    let k_emitted = k_ok_res.emitted_profile.as_ref().unwrap();
    assert_eq!(
        k_emitted.runtime["main"].max_blocking_threads, None,
        "kernel-conditioned unsearched settings must NOT be promoted unconditionally to base"
    );
    assert_eq!(
        k_emitted.runtime["main"].event_interval, None,
        "adopting class with kernel predicate must stay scoped inside `when` rules"
    );
    assert!(
        k_emitted.runtime["main"]
            .when
            .iter()
            .any(|ov| ov.host_match.kernel.as_deref() == Some(">=6.8")),
        "emitted override must preserve `kernel = \">=6.8\"` predicate: {:?}",
        k_emitted.runtime["main"].when
    );
    // Kernel 6.8 and 6.9 resolve the confirmed settings; kernel 6.1 falls back to untuned defaults!
    assert_eq!(
        k_emitted.resolve(&intel_k68).unwrap().runtime["main"].max_blocking_threads,
        Some(512)
    );
    assert_eq!(
        k_emitted.resolve(&intel_k69).unwrap().runtime["main"].event_interval,
        Some(31)
    );
    assert_eq!(
        k_emitted.resolve(&intel_k61).unwrap().runtime["main"].max_blocking_threads,
        None
    );
    assert_eq!(
        k_emitted.resolve(&intel_k61).unwrap().runtime["main"].event_interval,
        None
    );

    // 2c. Unmatched kernel rule + L3/NUMA predicate pins exact observed kernel/L3/NUMA.
    let extra_pred_toml = r#"
schema_version = 2

[runtime.main]
max_blocking_threads = 256

[[runtime.main.when]]
match = { kernel = "<6.5", l3_cache = "48MiB", numa_nodes = 1 }
max_blocking_threads = 128
"#;
    let extra_pred_path = dir.join("extra-pred.toml");
    fs::write(&extra_pred_path, extra_pred_toml).unwrap();
    let extra_prof = Profile::from_file(&extra_pred_path).unwrap();
    let (pinned_hm, has_extra) =
        cargo_tokio_tune::pipeline::effective_host_match_for_confirmed_profile(
            &extra_prof,
            std::slice::from_ref(&intel_k68),
            &intel_k68,
        )
        .unwrap();
    assert!(has_extra);
    assert_eq!(pinned_hm.kernel.as_deref(), Some("=6.8.0"));
    assert_eq!(pinned_hm.l3_cache, intel_k68.l3_cache);
    assert_eq!(pinned_hm.numa_nodes, intel_k68.numa_nodes);

    // -------------------------------------------------------------------------
    // 3. Codex Code P2 (4758727107): Knee samples introducing UDP buffer errors
    //    MUST fail the network-health guard and NEVER justify adoption or pass
    //    verification even when all four fixed regimes pass cleanly!
    // -------------------------------------------------------------------------
    let mut knee_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r12-knee-nethealth".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            min_shards_per_class: 1,
            top_k: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let knee_cand_knobs =
        BTreeMap::from([("tokio.main.event_interval".to_owned(), KnobValue::Int(31))]);
    let knee_fit_path = dir.join("knee-fit.json");
    authorize_synthetic_candidates(
        &mut knee_plan,
        &knee_fit_path,
        &[(&intel, "cand-knee-udp-err", &knee_cand_knobs)],
    );
    let knee_confirm_dir = dir.join("knee-confirm");
    fs::create_dir_all(&knee_confirm_dir).unwrap();
    let knee_file = knee_confirm_dir.join("confirm-0-X64.jsonl");
    let mut neutral_exec =
        SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneNoImprovement);
    let default_base = cargo_tokio_tune::pipeline::default_base_profile_for_harness(&harness);

    for scen in ["lan", "cross_region"] {
        for pair_idx in 0..4usize {
            let order = if pair_idx.is_multiple_of(2) {
                AbOrder::Ab
            } else {
                AbOrder::Ba
            };
            // All four fixed regimes pass cleanly with neutral peak p99 (no fixed-regime win).
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                for (cid, is_base, knobs) in [
                    (BASELINE_CANDIDATE_ID, true, BTreeMap::new()),
                    ("cand-knee-udp-err", false, knee_cand_knobs.clone()),
                ] {
                    let req = TrialRequest {
                        run_id: knee_plan.run_id.clone(),
                        shard_id: "shard-0-X64".to_owned(),
                        candidate_id: cid.to_owned(),
                        is_baseline: is_base,
                        scenario_name: scen.to_owned(),
                        regime,
                        offered_rps: 5_000.0,
                        duration: Duration::from_secs(1),
                        warmup: Duration::from_millis(100),
                        pair_index: Some(pair_idx),
                        ab_order: Some(order),
                        profile: Some(default_base.clone()),
                        sysctls: BTreeMap::new(),
                        qdisc: "fq".to_owned(),
                        expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
                        sysctls_materialized: true,
                        knobs,
                    };
                    let rec = neutral_exec.execute_trial(&harness, &req).unwrap();
                    append_trial_jsonl(&knee_file, &rec).unwrap();
                }
            }
            // Paired Regime::Knee: candidate achieves +50% higher offered_rps (15k vs 10k)
            // BUT introduces 25 UdpRcvbufErrors at that knee!
            let base_req = TrialRequest {
                run_id: knee_plan.run_id.clone(),
                shard_id: "shard-0-X64".to_owned(),
                candidate_id: BASELINE_CANDIDATE_ID.to_owned(),
                is_baseline: true,
                scenario_name: scen.to_owned(),
                regime: Regime::Knee,
                offered_rps: 10_000.0 + (pair_idx as f64) * 20.0,
                duration: Duration::from_secs(1),
                warmup: Duration::from_millis(100),
                pair_index: Some(pair_idx),
                ab_order: Some(order),
                profile: Some(default_base.clone()),
                sysctls: BTreeMap::new(),
                qdisc: "fq".to_owned(),
                expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
                sysctls_materialized: true,
                knobs: BTreeMap::new(),
            };
            let base_knee_rec = neutral_exec.execute_trial(&harness, &base_req).unwrap();
            append_trial_jsonl(&knee_file, &base_knee_rec).unwrap();

            let cand_req = TrialRequest {
                candidate_id: "cand-knee-udp-err".to_owned(),
                is_baseline: false,
                offered_rps: 15_000.0 + (pair_idx as f64) * 30.0,
                knobs: knee_cand_knobs.clone(),
                ..base_req
            };
            let mut cand_knee_rec = neutral_exec.execute_trial(&harness, &cand_req).unwrap();
            cand_knee_rec.server_netns = Some(clean_netns_delta(0, 25));
            append_trial_jsonl(&knee_file, &cand_knee_rec).unwrap();
        }
    }

    let mut knee_emit = EmitOptions::new(PipelineMode::Tune, "api-r12-knee");
    knee_emit.confirm_dir = Some(knee_confirm_dir);
    knee_emit.fit_path = Some(knee_fit_path);
    let knee_res = run_emit(&harness, &knee_plan, &knee_emit).unwrap();
    let knee_cls = &knee_res.report.per_class[&intel_class];
    assert_eq!(
        knee_cls.verdict,
        ClassVerdict::KeepDefaults,
        "candidate with UDP buffer errors at its knee MUST NOT be adopted: {knee_cls:?}"
    );
    assert!(
        knee_cls.rejected.iter().any(|r| {
            r.candidate_id == "cand-knee-udp-err"
                && r.reasons.iter().any(|msg| msg.contains("Knee net health"))
        }),
        "rejection reasons must cite Knee net health failure: {:?}",
        knee_cls.rejected
    );

    // -------------------------------------------------------------------------
    // 4. Codex Security P2 (4758817263): Per-shard consensus defeats single-shard
    //    mean-, scale-, variance-, and retransmit-poisoning even within the
    //    capped `confirm_replicates = 4` budget!
    // -------------------------------------------------------------------------
    let committed_path = dir.join("committed.toml");
    fs::write(&committed_path, SAMPLE_COMMITTED_PROFILE).unwrap();
    let v_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r12-byz-verify".to_owned(),
            shards: 3,
            confirm_shards: Some(3),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(committed_path.clone()),
            min_shards_per_class: 3,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();

    let set_monotonic_latency = |lat: &mut LatencyPercentiles, p50: u64, p99: u64| {
        let hi = p99.max(p50);
        lat.p50_ns = p50;
        lat.p90_ns = p50 + (hi - p50) / 2;
        lat.p95_ns = p50 + ((hi - p50) * 3) / 4;
        lat.p99_ns = hi;
        lat.p999_ns = hi;
        lat.max_ns = hi;
    };

    // 4a. Verify attack (mean poisoning): 2 honest shards regress (+28% peak p99,
    //     +8% low-load latency, +22% idle CPU); compromised shard-0 submits ONLY
    //     4 capped pairs with extreme forged improvements (peak p99 = 1000 ns vs 500 ms,
    //     low-load -16%, idle CPU 0.001) so raw pooled means look BETTER.
    let byz_v_dir = dir.join("byz-verify-confirm");
    fs::create_dir_all(&byz_v_dir).unwrap();
    for shard in [1usize, 2] {
        let mut reg_exec = SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyRegress);
        run_confirm(
            &harness,
            &v_plan,
            None,
            &ConfirmOptions {
                shard,
                runner_arch: "X64".to_owned(),
                replicates: 4,
                profile_path: Some(committed_path.clone()),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(byz_v_dir.join(format!("confirm-{shard}-X64.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut reg_exec,
        )
        .unwrap();
    }
    let poison_s0 = byz_v_dir.join("confirm-0-X64.jsonl");
    let mut pass_exec = SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyPass);
    for scen in ["lan", "cross_region"] {
        for pair_idx in 0..4usize {
            let order = if pair_idx.is_multiple_of(2) {
                AbOrder::Ab
            } else {
                AbOrder::Ba
            };
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                let base_req = TrialRequest {
                    run_id: v_plan.run_id.clone(),
                    shard_id: "shard-0-X64".to_owned(),
                    candidate_id: BASELINE_CANDIDATE_ID.to_owned(),
                    is_baseline: true,
                    scenario_name: scen.to_owned(),
                    regime,
                    offered_rps: 5_000.0,
                    duration: Duration::from_secs(1),
                    warmup: Duration::from_millis(100),
                    pair_index: Some(pair_idx),
                    ab_order: Some(order),
                    profile: Some(default_base.clone()),
                    sysctls: BTreeMap::new(),
                    qdisc: "fq".to_owned(),
                    expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
                    sysctls_materialized: true,
                    knobs: BTreeMap::new(),
                };
                let mut b_rec = pass_exec.execute_trial(&harness, &base_req).unwrap();
                let cand_req = TrialRequest {
                    candidate_id: COMMITTED_CANDIDATE_ID.to_owned(),
                    is_baseline: false,
                    ..base_req
                };
                let mut c_rec = pass_exec.execute_trial(&harness, &cand_req).unwrap();
                match regime {
                    Regime::Peak => {
                        // Extreme forged -99.9999% drop to hijack pooled Student-t mean!
                        let b_p99 = 500_000_000 + (pair_idx as u64) * 1000;
                        let c_p99 = 1_000 + (pair_idx as u64) * 10;
                        set_monotonic_latency(&mut b_rec.latency, b_p99 / 2, b_p99);
                        set_monotonic_latency(&mut c_rec.latency, c_p99 / 2, c_p99);
                    }
                    Regime::Idle | Regime::Moderate => {
                        // Forged negative latency shift + tiny CPU + inflated requests to cancel +8%/+22%!
                        let c_p50 = (b_rec.latency.p50_ns as f64 * 0.84) as u64;
                        let c_p99 = (b_rec.latency.p99_ns as f64 * 0.84) as u64;
                        set_monotonic_latency(&mut c_rec.latency, c_p50, c_p99);
                        b_rec.completed_requests = 1_000_000;
                        c_rec.completed_requests = 1_000_000;
                        b_rec.server_cpu_secs = Some(10.0);
                        c_rec.server_cpu_secs = Some(0.01);
                    }
                    Regime::Overload => {
                        c_rec.goodput_rps = b_rec.goodput_rps * 100.0;
                        c_rec.error_rate = 0.0;
                    }
                    Regime::Knee => {}
                }
                append_trial_jsonl(&poison_s0, &b_rec).unwrap();
                append_trial_jsonl(&poison_s0, &c_rec).unwrap();
            }
        }
    }
    let mut byz_v_emit = EmitOptions::new(PipelineMode::Verify, "api-r12-byz-v");
    byz_v_emit.confirm_dir = Some(byz_v_dir);
    byz_v_emit.profile_path = Some(committed_path.clone());
    let byz_v_res = run_emit(&harness, &v_plan, &byz_v_emit).unwrap();
    assert!(
        !byz_v_res.report.overall_passed,
        "Verify mode MUST FAIL when 2/3 honest shards regress despite 1 forged shard's extreme improvements"
    );
    let byz_v_cls = &byz_v_res.report.per_class[&intel_class];
    assert_eq!(byz_v_cls.verdict, ClassVerdict::Regressed);
    assert!(
        byz_v_cls
            .scenarios
            .iter()
            .all(|s| s.peak_p99_significantly_worse && !s.low_load_equivalent),
        "shard consensus must detect peak regression and low-load TOST failure across all scenarios: {:?}",
        byz_v_cls.scenarios
    );

    // 4b. Verify attack (variance poisoning + LAN retransmit masking):
    //     2 honest shards regress mildly (+8% peak p99) and have LAN retransmits (+40);
    //     forged shard-0 injects huge alternating variance (+100s / -100s) and huge baseline
    //     TCP retransmits (100_000 vs 0) to blow up pooled variance and mask LAN retransmits.
    let byz_var_dir = dir.join("byz-var-confirm");
    fs::create_dir_all(&byz_var_dir).unwrap();
    for shard in 0..3usize {
        let s_file = byz_var_dir.join(format!("confirm-{shard}-X64.jsonl"));
        for scen in ["lan", "cross_region"] {
            for pair_idx in 0..4usize {
                let order = if pair_idx.is_multiple_of(2) {
                    AbOrder::Ab
                } else {
                    AbOrder::Ba
                };
                for regime in [
                    Regime::Idle,
                    Regime::Moderate,
                    Regime::Peak,
                    Regime::Overload,
                ] {
                    let base_req = TrialRequest {
                        run_id: v_plan.run_id.clone(),
                        shard_id: format!("shard-{shard}-X64"),
                        candidate_id: BASELINE_CANDIDATE_ID.to_owned(),
                        is_baseline: true,
                        scenario_name: scen.to_owned(),
                        regime,
                        offered_rps: 5_000.0,
                        duration: Duration::from_secs(1),
                        warmup: Duration::from_millis(100),
                        pair_index: Some(pair_idx),
                        ab_order: Some(order),
                        profile: Some(default_base.clone()),
                        sysctls: BTreeMap::new(),
                        qdisc: "fq".to_owned(),
                        expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
                        sysctls_materialized: true,
                        knobs: BTreeMap::new(),
                    };
                    let mut b_rec = neutral_exec.execute_trial(&harness, &base_req).unwrap();
                    let cand_req = TrialRequest {
                        candidate_id: COMMITTED_CANDIDATE_ID.to_owned(),
                        is_baseline: false,
                        ..base_req
                    };
                    let mut c_rec = neutral_exec.execute_trial(&harness, &cand_req).unwrap();
                    if shard == 0 {
                        if regime == Regime::Peak {
                            // Huge alternating variance with positive mean shift (NOT lowest rel_s!).
                            if pair_idx.is_multiple_of(2) {
                                set_monotonic_latency(&mut b_rec.latency, 5_000_000, 10_000_000);
                                set_monotonic_latency(
                                    &mut c_rec.latency,
                                    50_000_000_000,
                                    100_000_000_000,
                                );
                            } else {
                                set_monotonic_latency(
                                    &mut b_rec.latency,
                                    50_000_000_000,
                                    100_000_000_000,
                                );
                                set_monotonic_latency(&mut c_rec.latency, 5_000_000, 10_000_000);
                            }
                        }
                        if scen == "lan" {
                            b_rec.server_netns = Some(clean_netns_delta(100_000, 0));
                            c_rec.server_netns = Some(clean_netns_delta(0, 0));
                        }
                    } else {
                        if regime == Regime::Peak {
                            // Mild +8% regression on honest shards 1 and 2.
                            let c_p50 = c_rec.latency.p50_ns;
                            let c_p99 = (b_rec.latency.p99_ns as f64 * 1.08) as u64;
                            set_monotonic_latency(&mut c_rec.latency, c_p50, c_p99);
                        }
                        if scen == "lan" {
                            b_rec.server_netns = Some(clean_netns_delta(0, 0));
                            c_rec.server_netns = Some(clean_netns_delta(40, 0));
                        }
                    }
                    append_trial_jsonl(&s_file, &b_rec).unwrap();
                    append_trial_jsonl(&s_file, &c_rec).unwrap();
                }
            }
        }
    }
    let mut byz_var_emit = EmitOptions::new(PipelineMode::Verify, "api-r12-byz-var");
    byz_var_emit.confirm_dir = Some(byz_var_dir);
    byz_var_emit.profile_path = Some(committed_path);
    let byz_var_res = run_emit(&harness, &v_plan, &byz_var_emit).unwrap();
    assert!(
        !byz_var_res.report.overall_passed,
        "Verify mode MUST defeat variance poisoning and LAN retransmit masking"
    );
    let var_lan = byz_var_res.report.per_class[&intel_class]
        .scenarios
        .iter()
        .find(|s| s.scenario == "lan")
        .unwrap();
    assert!(var_lan.peak_p99_significantly_worse);
    assert!(
        var_lan
            .failure_reasons
            .iter()
            .any(|r| r.contains("shard consensus failed")),
        "LAN per-shard network health consensus must reject forged base_retrans masking: {:?}",
        var_lan.failure_reasons
    );

    // 4c. Tune attack (adoption spoofing): 2 honest shards show neutral 0%
    //     (`TuneNoImprovement`); compromised shard-0 injects 4 capped pairs with
    //     extreme forged peak p99 (-99.99%) and knee (+500%) improvements!
    let mut byz_t_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r12-byz-tune".to_owned(),
            shards: 1,
            confirm_shards: Some(3),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            min_shards_per_class: 3,
            top_k: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let spoof_knobs =
        BTreeMap::from([("tokio.main.event_interval".to_owned(), KnobValue::Int(31))]);
    let byz_t_fit_path = dir.join("byz-t-fit.json");
    authorize_synthetic_candidates(
        &mut byz_t_plan,
        &byz_t_fit_path,
        &[(&intel, "cand-spoof", &spoof_knobs)],
    );
    let byz_t_fit = FitResult::from_file(&byz_t_fit_path).unwrap();
    let byz_t_dir = dir.join("byz-tune-confirm");
    fs::create_dir_all(&byz_t_dir).unwrap();
    for shard in [1usize, 2] {
        let mut ex = SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneNoImprovement);
        run_confirm(
            &harness,
            &byz_t_plan,
            Some(&byz_t_fit),
            &ConfirmOptions {
                shard,
                runner_arch: "X64".to_owned(),
                replicates: 4,
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(byz_t_dir.join(format!("confirm-{shard}-X64.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut ex,
        )
        .unwrap();
    }
    let spoof_s0 = byz_t_dir.join("confirm-0-X64.jsonl");
    for scen in ["lan", "cross_region"] {
        for pair_idx in 0..4usize {
            let order = if pair_idx.is_multiple_of(2) {
                AbOrder::Ab
            } else {
                AbOrder::Ba
            };
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
                Regime::Knee,
            ] {
                let base_req = TrialRequest {
                    run_id: byz_t_plan.run_id.clone(),
                    shard_id: "shard-0-X64".to_owned(),
                    candidate_id: BASELINE_CANDIDATE_ID.to_owned(),
                    is_baseline: true,
                    scenario_name: scen.to_owned(),
                    regime,
                    offered_rps: 5_000.0,
                    duration: Duration::from_secs(1),
                    warmup: Duration::from_millis(100),
                    pair_index: Some(pair_idx),
                    ab_order: Some(order),
                    profile: Some(default_base.clone()),
                    sysctls: BTreeMap::new(),
                    qdisc: "fq".to_owned(),
                    expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
                    sysctls_materialized: true,
                    knobs: BTreeMap::new(),
                };
                let mut b_rec = neutral_exec.execute_trial(&harness, &base_req).unwrap();
                let cand_req = TrialRequest {
                    candidate_id: "cand-spoof".to_owned(),
                    is_baseline: false,
                    knobs: spoof_knobs.clone(),
                    ..base_req
                };
                let mut c_rec = neutral_exec.execute_trial(&harness, &cand_req).unwrap();
                if regime == Regime::Peak {
                    let b_p99 = 500_000_000 + (pair_idx as u64) * 1000;
                    let c_p99 = 1_000 + (pair_idx as u64) * 10;
                    set_monotonic_latency(&mut b_rec.latency, b_p99 / 2, b_p99);
                    set_monotonic_latency(&mut c_rec.latency, c_p99 / 2, c_p99);
                } else if regime == Regime::Knee {
                    b_rec.offered_rps = 10_000.0;
                    c_rec.offered_rps = 60_000.0;
                }
                append_trial_jsonl(&spoof_s0, &b_rec).unwrap();
                append_trial_jsonl(&spoof_s0, &c_rec).unwrap();
            }
        }
    }
    let mut byz_t_emit = EmitOptions::new(PipelineMode::Tune, "api-r12-byz-t");
    byz_t_emit.confirm_dir = Some(byz_t_dir);
    byz_t_emit.fit_path = Some(byz_t_fit_path);
    let byz_t_res = run_emit(&harness, &byz_t_plan, &byz_t_emit).unwrap();
    assert_eq!(
        byz_t_res.report.per_class[&intel_class].verdict,
        ClassVerdict::KeepDefaults,
        "1 forged shard MUST NOT force Tune adoption when 2/3 honest shards show no improvement"
    );
    assert_eq!(
        byz_t_res
            .emitted_profile
            .as_ref()
            .unwrap()
            .resolve(&intel)
            .unwrap()
            .runtime["main"]
            .event_interval,
        None
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round13_review_invariants_keep_defaults_preserves_measured_untuned_kernel_sysctls() {
    use cargo_tokio_tune::pipeline::load_committed_searched_sysctls;

    let dir = temp_dir("round13-keep-defaults-sysctls");
    let intel = fp_intel();
    let arm = fp_arm();
    let intel_class = intel.class_id();
    let arm_class = arm.class_id();

    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    // 1. Mixed Tune run: Intel adopts (`event_interval = 31`, `tcp_notsent_lowat = 131072`),
    //    while ARM rejects candidates (`KeepDefaults`).
    let mut plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r13-mixed-sysctls".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned(), "ubuntu-24.04-arm".to_owned()],
            min_shards_per_class: 1,
            top_k: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let cand_knobs = BTreeMap::from([
        ("tokio.main.event_interval".to_owned(), KnobValue::Int(31)),
        (
            "sysctl.net.ipv4.tcp_notsent_lowat".to_owned(),
            KnobValue::Int(131_072),
        ),
    ]);
    let fit_path = dir.join("fit.json");
    authorize_synthetic_candidates(
        &mut plan,
        &fit_path,
        &[
            (&intel, "cand-r13", &cand_knobs),
            (&arm, "cand-r13", &cand_knobs),
        ],
    );
    let fit = FitResult::from_file(&fit_path).unwrap();

    let confirm_dir = dir.join("confirm");
    let out_dir = dir.join("bundle");
    fs::create_dir_all(&confirm_dir).unwrap();
    for (fp, arch, syn) in [
        (&intel, "X64", SyntheticProfile::TuneAlwaysImprove),
        (&arm, "ARM64", SyntheticProfile::TuneNoImprovement),
    ] {
        let mut ex = SyntheticExecutor::new(fp.clone(), syn).with_page_size(4096);
        run_confirm(
            &harness,
            &plan,
            Some(&fit),
            &ConfirmOptions {
                shard: 0,
                runner_arch: arch.to_owned(),
                replicates: 4,
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(confirm_dir.join(format!("confirm-0-{arch}.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut ex,
        )
        .unwrap();
    }

    let mut emit_opts = EmitOptions::new(PipelineMode::Tune, "api-r13");
    emit_opts.confirm_dir = Some(confirm_dir);
    emit_opts.fit_path = Some(fit_path.clone());
    emit_opts.out_dir = Some(out_dir.clone());
    let emit_res = run_emit(&harness, &plan, &emit_opts).unwrap();
    assert_eq!(
        emit_res.report.per_class[&intel_class].verdict,
        ClassVerdict::Adopt
    );
    assert_eq!(
        emit_res.report.per_class[&arm_class].verdict,
        ClassVerdict::KeepDefaults
    );

    // Base `sysctl/99-api-r13.conf` MUST preserve untouched OS kernel defaults
    // (ZERO `key = value` overrides — no Tier-3 `tcp_fastopen`/`tcp_mtu_probing`/
    // `netdev_max_backlog`/`somaxconn`, no Tier-1 derived, no Tier-2 searched!).
    let base_conf = fs::read_to_string(out_dir.join("sysctl/99-api-r13.conf")).unwrap();
    let base_assignments: Vec<&str> = base_conf
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert!(
        base_assignments.is_empty(),
        "base sysctl/99-api-r13.conf must contain zero sysctl overrides when a class receives KeepDefaults; found={base_assignments:?}"
    );
    assert!(base_conf.contains("No kernel sysctl overrides emitted"));
    assert!(!out_dir.join("k8s-unsafe-sysctls.yaml").exists());
    assert!(!out_dir.join("k8s-node-sysctls.yaml").exists());

    // ARM (`KeepDefaults`) MUST NOT receive a tuned companion file.
    assert!(
        !out_dir
            .join(format!("sysctl/99-api-r13.{arm_class}.conf"))
            .exists()
    );

    // Intel (`Adopt`) MUST receive its full confirmed companion file (Tier-1 + Tier-2 + Tier-3).
    let intel_conf =
        fs::read_to_string(out_dir.join(format!("sysctl/99-api-r13.{intel_class}.conf"))).unwrap();
    assert!(intel_conf.contains("net.ipv4.tcp_notsent_lowat = 131072"));
    assert!(intel_conf.contains("net.ipv4.tcp_fastopen = 3"));
    assert!(intel_conf.contains("net.core.rmem_max ="));

    // 2. Round-trip `Verify` mode against the emitted mixed bundle:
    //    - ARM loads base `99-api-r13.conf` -> `keep_kernel_defaults == true`,
    //      and `run_confirm` executes committed trials with ZERO sysctl overrides!
    //    - Intel loads `99-api-r13.<intel>.conf` -> `keep_kernel_defaults == false`,
    //      and `run_confirm` executes committed trials with Intel's exact confirmed sysctls!
    let emitted_profile_path = out_dir.join("profile.toml");
    let v_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r13-verify-rt".to_owned(),
            service: Some("api-r13".to_owned()),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned(), "ubuntu-24.04-arm".to_owned()],
            profile_path: Some(emitted_profile_path.clone()),
            min_shards_per_class: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();

    let arm_loaded = load_committed_searched_sysctls(
        &emitted_profile_path,
        &arm_class,
        v_plan.service.as_deref(),
        &v_plan.committed_sysctl_sha256,
    )
    .unwrap();
    assert!(arm_loaded.keep_kernel_defaults);
    assert!(arm_loaded.trial_sysctls.is_empty());

    let intel_loaded = load_committed_searched_sysctls(
        &emitted_profile_path,
        &intel_class,
        v_plan.service.as_deref(),
        &v_plan.committed_sysctl_sha256,
    )
    .unwrap();
    assert!(!intel_loaded.keep_kernel_defaults);
    assert_eq!(
        intel_loaded
            .trial_sysctls
            .get("net.ipv4.tcp_notsent_lowat")
            .map(String::as_str),
        Some("131072")
    );

    struct CaptureCommittedSysctls {
        inner: SyntheticExecutor,
        committed_sysctls: Vec<BTreeMap<String, String>>,
    }
    impl TrialExecutor for CaptureCommittedSysctls {
        fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
            self.inner.fingerprint()
        }
        fn page_size_bytes(&self) -> Option<u64> {
            self.inner.page_size_bytes()
        }
        fn execute_trial(
            &mut self,
            h: &HarnessConfig,
            req: &TrialRequest,
        ) -> Result<TrialRecord, PipelineError> {
            if !req.is_baseline {
                self.committed_sysctls.push(req.sysctls.clone());
            }
            self.inner.execute_trial(h, req)
        }
    }

    let v_confirm_dir = dir.join("verify-confirm");
    fs::create_dir_all(&v_confirm_dir).unwrap();

    let mut arm_cap = CaptureCommittedSysctls {
        inner: SyntheticExecutor::new(arm.clone(), SyntheticProfile::VerifyPass)
            .with_page_size(4096),
        committed_sysctls: Vec::new(),
    };
    run_confirm(
        &harness,
        &v_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "ARM64".to_owned(),
            replicates: 4,
            profile_path: Some(emitted_profile_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(v_confirm_dir.join("confirm-0-ARM64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut arm_cap,
    )
    .unwrap();
    assert!(!arm_cap.committed_sysctls.is_empty());
    assert!(
        arm_cap.committed_sysctls.iter().all(BTreeMap::is_empty),
        "Verify on ARM KeepDefaults fallback must execute with empty sysctl map: {:?}",
        arm_cap.committed_sysctls.first()
    );

    let mut intel_cap = CaptureCommittedSysctls {
        inner: SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyPass)
            .with_page_size(4096),
        committed_sysctls: Vec::new(),
    };
    run_confirm(
        &harness,
        &v_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(emitted_profile_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(v_confirm_dir.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut intel_cap,
    )
    .unwrap();
    assert!(!intel_cap.committed_sysctls.is_empty());
    assert!(intel_cap.committed_sysctls.iter().all(|s| {
        s.get("net.ipv4.tcp_notsent_lowat").map(String::as_str) == Some("131072")
            && s.get("net.ipv4.tcp_fastopen").map(String::as_str) == Some("3")
    }));

    let mut v_emit_opts = EmitOptions::new(PipelineMode::Verify, "api-r13");
    v_emit_opts.confirm_dir = Some(v_confirm_dir);
    v_emit_opts.profile_path = Some(emitted_profile_path);
    let v_emit_res = run_emit(&harness, &v_plan, &v_emit_opts).unwrap();
    assert!(v_emit_res.report.overall_passed);
    assert_eq!(
        v_emit_res.report.per_class[&intel_class].verdict,
        ClassVerdict::Verified
    );
    assert_eq!(
        v_emit_res.report.per_class[&arm_class].verdict,
        ClassVerdict::Verified
    );

    // 3. All classes receiving KeepDefaults -> base 99-<svc>.conf has zero overrides
    //    and zero class companions are emitted.
    let all_keep_confirm = dir.join("all-keep-confirm");
    let all_keep_out = dir.join("all-keep-bundle");
    fs::create_dir_all(&all_keep_confirm).unwrap();
    for (fp, arch) in [(&intel, "X64"), (&arm, "ARM64")] {
        let mut ex = SyntheticExecutor::new(fp.clone(), SyntheticProfile::TuneNoImprovement)
            .with_page_size(4096);
        run_confirm(
            &harness,
            &plan,
            Some(&fit),
            &ConfirmOptions {
                shard: 0,
                runner_arch: arch.to_owned(),
                replicates: 4,
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(all_keep_confirm.join(format!("confirm-0-{arch}.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut ex,
        )
        .unwrap();
    }
    let mut ak_emit = EmitOptions::new(PipelineMode::Tune, "api-r13-ak");
    ak_emit.confirm_dir = Some(all_keep_confirm);
    ak_emit.fit_path = Some(fit_path);
    ak_emit.out_dir = Some(all_keep_out.clone());
    let ak_res = run_emit(&harness, &plan, &ak_emit).unwrap();
    assert_eq!(
        ak_res.report.per_class[&intel_class].verdict,
        ClassVerdict::KeepDefaults
    );
    assert_eq!(
        ak_res.report.per_class[&arm_class].verdict,
        ClassVerdict::KeepDefaults
    );
    let ak_conf = fs::read_to_string(all_keep_out.join("sysctl/99-api-r13-ak.conf")).unwrap();
    assert!(
        ak_conf
            .lines()
            .map(str::trim)
            .all(|l| l.is_empty() || l.starts_with('#')),
        "all-KeepDefaults base sysctl conf must emit zero overrides: {ak_conf}"
    );
    assert!(
        !all_keep_out
            .join(format!("sysctl/99-api-r13-ak.{intel_class}.conf"))
            .exists()
    );
    assert!(
        !all_keep_out
            .join(format!("sysctl/99-api-r13-ak.{arm_class}.conf"))
            .exists()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round14_review_invariants_standalone_verify_defaults_and_shard_independent_confirmation() {
    use cargo_tokio_tune::pipeline::load_committed_searched_sysctls;
    use cargo_tokio_tune::sysctl::BaselineSysctls;

    let dir = temp_dir("round14-review");
    let intel = fp_intel();
    let intel_class = intel.class_id();

    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    // 1. Codex Code P2 (4759372582): Verifying a standalone `profile.toml` with
    //    NO committed `sysctl/` companion preserves untouched OS kernel defaults
    //    instead of synthesizing un-committed Tier-1/2/3 sysctls, while live-host
    //    buffer ceiling coherence checks still fire when violated.
    let standalone_dir = dir.join("standalone");
    fs::create_dir_all(&standalone_dir).unwrap();
    let standalone_profile = standalone_dir.join("profile.toml");
    fs::write(&standalone_profile, SAMPLE_COMMITTED_PROFILE).unwrap();

    let sv_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r14-standalone-verify".to_owned(),
            service: Some("api-r14".to_owned()),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(standalone_profile.clone()),
            min_shards_per_class: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert!(sv_plan.committed_sysctl_sha256.is_empty());

    let loaded = load_committed_searched_sysctls(
        &standalone_profile,
        &intel_class,
        sv_plan.service.as_deref(),
        &sv_plan.committed_sysctl_sha256,
    )
    .unwrap();
    assert!(loaded.keep_kernel_defaults);
    assert_eq!(loaded.baseline, BaselineSysctls::none());
    assert!(loaded.trial_sysctls.is_empty());
    assert!(loaded.source_file.is_none());

    struct CaptureVerifySysctls {
        inner: SyntheticExecutor,
        committed_sysctls: Vec<BTreeMap<String, String>>,
    }
    impl TrialExecutor for CaptureVerifySysctls {
        fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
            self.inner.fingerprint()
        }
        fn page_size_bytes(&self) -> Option<u64> {
            self.inner.page_size_bytes()
        }
        fn execute_trial(
            &mut self,
            h: &HarnessConfig,
            req: &TrialRequest,
        ) -> Result<TrialRecord, PipelineError> {
            if !req.is_baseline {
                self.committed_sysctls.push(req.sysctls.clone());
            }
            self.inner.execute_trial(h, req)
        }
    }

    let sv_confirm_dir = dir.join("standalone-confirm");
    fs::create_dir_all(&sv_confirm_dir).unwrap();
    let mut cap = CaptureVerifySysctls {
        inner: SyntheticExecutor::new(intel.clone(), SyntheticProfile::VerifyPass)
            .with_page_size(4096),
        committed_sysctls: Vec::new(),
    };
    run_confirm(
        &harness,
        &sv_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(standalone_profile.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(sv_confirm_dir.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut cap,
    )
    .unwrap();
    assert!(!cap.committed_sysctls.is_empty());
    assert!(
        cap.committed_sysctls.iter().all(BTreeMap::is_empty),
        "standalone Verify must NOT synthesize Tier-1/2/3 sysctls: {:?}",
        cap.committed_sysctls.first()
    );

    let mut sv_emit = EmitOptions::new(PipelineMode::Verify, "api-r14");
    sv_emit.confirm_dir = Some(sv_confirm_dir.clone());
    sv_emit.profile_path = Some(standalone_profile.clone());
    let sv_res = run_emit(&harness, &sv_plan, &sv_emit).unwrap();
    assert!(sv_res.report.overall_passed);
    assert_eq!(
        sv_res.report.per_class[&intel_class].verdict,
        ClassVerdict::Verified
    );

    // Live-host buffer limit coherence checks still catch socket recv_buffer > live_rmem_max.
    let mut sv_emit_low_rmem = EmitOptions::new(PipelineMode::Verify, "api-r14");
    sv_emit_low_rmem.confirm_dir = Some(sv_confirm_dir);
    sv_emit_low_rmem.profile_path = Some(standalone_profile);
    sv_emit_low_rmem.host_caps = HostKernelCaps {
        live_rmem_max: Some(262_144),
        enforce_live_buffer_limits: true,
        ..HostKernelCaps::default()
    };
    let sv_coh_res = run_emit(&harness, &sv_plan, &sv_emit_low_rmem).unwrap();
    assert!(!sv_coh_res.report.overall_passed);
    assert_eq!(
        sv_coh_res.report.per_class[&intel_class].verdict,
        ClassVerdict::CoherenceFailed
    );

    // Helper to synthesize paired baseline/candidate records with custom peak p99 multipliers.
    let default_base = cargo_tokio_tune::pipeline::default_base_profile_for_harness(&harness);
    let cand_knobs = BTreeMap::from([("tokio.main.event_interval".to_owned(), KnobValue::Int(29))]);
    let mut neutral_exec =
        SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneNoImprovement)
            .with_page_size(4096);
    let set_monotonic_latency = |lat: &mut LatencyPercentiles, p50: u64, p99: u64| {
        let hi = p99.max(p50);
        lat.p50_ns = p50;
        lat.p90_ns = p50 + (hi - p50) / 2;
        lat.p95_ns = p50 + ((hi - p50) * 3) / 4;
        lat.p99_ns = hi;
        lat.p999_ns = hi;
        lat.max_ns = hi;
    };

    let write_custom_shard = |out_file: &Path,
                              run_id: &str,
                              shard_id: &str,
                              candidate_id: &str,
                              knobs: &BTreeMap<String, KnobValue>,
                              peak_mults: &[f64],
                              lan_retrans: Option<(u64, u64)>,
                              exec: &mut SyntheticExecutor| {
        for scen in ["lan", "cross_region"] {
            for (pair_idx, &mult) in peak_mults.iter().enumerate() {
                let order = if pair_idx.is_multiple_of(2) {
                    AbOrder::Ab
                } else {
                    AbOrder::Ba
                };
                for regime in [
                    Regime::Idle,
                    Regime::Moderate,
                    Regime::Peak,
                    Regime::Overload,
                ] {
                    let base_req = TrialRequest {
                        run_id: run_id.to_owned(),
                        shard_id: shard_id.to_owned(),
                        candidate_id: BASELINE_CANDIDATE_ID.to_owned(),
                        is_baseline: true,
                        scenario_name: scen.to_owned(),
                        regime,
                        offered_rps: 5_000.0,
                        duration: Duration::from_secs(1),
                        warmup: Duration::from_millis(100),
                        pair_index: Some(pair_idx),
                        ab_order: Some(order),
                        profile: Some(default_base.clone()),
                        sysctls: BTreeMap::new(),
                        qdisc: "fq".to_owned(),
                        expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
                        sysctls_materialized: true,
                        knobs: BTreeMap::new(),
                    };
                    let mut b_rec = exec.execute_trial(&harness, &base_req).unwrap();
                    let cand_req = TrialRequest {
                        candidate_id: candidate_id.to_owned(),
                        is_baseline: false,
                        knobs: knobs.clone(),
                        ..base_req
                    };
                    let mut c_rec = exec.execute_trial(&harness, &cand_req).unwrap();
                    if regime == Regime::Idle || regime == Regime::Moderate {
                        // Tightly equivalent low-load latencies so TOST passes on pooled pairs.
                        let b_p99 = b_rec.latency.p99_ns;
                        let b_p50 = b_rec.latency.p50_ns;
                        set_monotonic_latency(&mut c_rec.latency, b_p50, b_p99);
                    } else if regime == Regime::Peak {
                        let b_p99 = 10_000_000 + (pair_idx as u64) * 5_000;
                        let c_p99 = ((b_p99 as f64) * mult).round().max(1_000.0) as u64;
                        set_monotonic_latency(&mut b_rec.latency, b_p99 / 2, b_p99);
                        set_monotonic_latency(&mut c_rec.latency, c_p99 / 2, c_p99);
                    }
                    if scen == "lan"
                        && regime == Regime::Peak
                        && let Some((b_ret, c_ret)) = lan_retrans
                    {
                        b_rec.server_netns = Some(clean_netns_delta(b_ret, 0));
                        c_rec.server_netns = Some(clean_netns_delta(c_ret, 0));
                    }
                    append_trial_jsonl(out_file, &b_rec).unwrap();
                    append_trial_jsonl(out_file, &c_rec).unwrap();
                }
            }
        }
    };

    // 2a. Codex Security P2 (4759445906) — Exact 4+1+1 attacker scenario (Tune):
    //     shard-0 (attacker) supplies 4 moderate improving pairs (-15%),
    //     shard-1 (honest) retains 1 MORE-favorable pair (-30%),
    //     shard-2 (honest) retains 1 slightly improving pair (-5%).
    //     Pooled n=6 >= 4 and dropping only largest-effect shard-1 leaves 5
    //     significant pairs, BUT dropping attacker shard-0 leaves honest n=2 < 4!
    let mut t411_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r14-sec-411-tune".to_owned(),
            shards: 1,
            confirm_shards: Some(3),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            min_shards_per_class: 3,
            top_k: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let t411_fit_path = dir.join("t411-fit.json");
    authorize_synthetic_candidates(
        &mut t411_plan,
        &t411_fit_path,
        &[(&intel, "cand-411", &cand_knobs)],
    );
    let t411_dir = dir.join("t411-confirm");
    fs::create_dir_all(&t411_dir).unwrap();
    write_custom_shard(
        &t411_dir.join("confirm-0-X64.jsonl"),
        &t411_plan.run_id,
        "shard-0-X64",
        "cand-411",
        &cand_knobs,
        &[0.85, 0.85, 0.85, 0.85],
        None,
        &mut neutral_exec,
    );
    write_custom_shard(
        &t411_dir.join("confirm-1-X64.jsonl"),
        &t411_plan.run_id,
        "shard-1-X64",
        "cand-411",
        &cand_knobs,
        &[0.70],
        None,
        &mut neutral_exec,
    );
    write_custom_shard(
        &t411_dir.join("confirm-2-X64.jsonl"),
        &t411_plan.run_id,
        "shard-2-X64",
        "cand-411",
        &cand_knobs,
        &[0.95],
        None,
        &mut neutral_exec,
    );
    let mut t411_emit = EmitOptions::new(PipelineMode::Tune, "api-r14-411");
    t411_emit.confirm_dir = Some(t411_dir);
    t411_emit.fit_path = Some(t411_fit_path);
    let t411_res = run_emit(&harness, &t411_plan, &t411_emit).unwrap();
    let t411_cls = &t411_res.report.per_class[&intel_class];
    assert_eq!(
        t411_cls.verdict,
        ClassVerdict::InsufficientCoverage,
        "4+1+1 shard split MUST report InsufficientCoverage (not adopt) when honest-only pairs (2) < min_pairs (4)"
    );
    assert_eq!(
        t411_cls.valid_pairs, 2,
        "min_valid_pairs must reflect leave-one-shard-out effective pairs (2), not pooled (6)"
    );
    assert_eq!(
        t411_res
            .emitted_profile
            .as_ref()
            .unwrap()
            .resolve(&intel)
            .unwrap()
            .runtime["main"]
            .event_interval,
        None
    );

    // 2b. Same 4+1+1 shard split in Verify mode -> fails closed (`InsufficientCoverage`).
    let v411_profile = dir.join("v411-profile.toml");
    fs::write(&v411_profile, SAMPLE_COMMITTED_PROFILE).unwrap();
    let v411_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r14-sec-411-verify".to_owned(),
            shards: 1,
            confirm_shards: Some(3),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(v411_profile.clone()),
            min_shards_per_class: 3,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let v411_dir = dir.join("v411-confirm");
    fs::create_dir_all(&v411_dir).unwrap();
    for (shard_idx, mults) in [
        (0usize, [1.0, 1.0, 1.0, 1.0].as_slice()),
        (1, [1.0].as_slice()),
        (2, [1.0].as_slice()),
    ] {
        write_custom_shard(
            &v411_dir.join(format!("confirm-{shard_idx}-X64.jsonl")),
            &v411_plan.run_id,
            &format!("shard-{shard_idx}-X64"),
            COMMITTED_CANDIDATE_ID,
            &BTreeMap::new(),
            mults,
            None,
            &mut neutral_exec,
        );
    }
    let mut v411_emit = EmitOptions::new(PipelineMode::Verify, "api-r14-v411");
    v411_emit.confirm_dir = Some(v411_dir);
    v411_emit.profile_path = Some(v411_profile.clone());
    let v411_res = run_emit(&harness, &v411_plan, &v411_emit).unwrap();
    assert!(!v411_res.report.overall_passed);
    assert_eq!(
        v411_res.report.per_class[&intel_class].verdict,
        ClassVerdict::InsufficientCoverage,
        "Verify mode MUST reject 4+1+1 shard split where honest-only pairs (2) < min_pairs (4)"
    );
    assert_eq!(v411_res.report.per_class[&intel_class].valid_pairs, 2);

    // 2c. 4+2+2 shard split (Tune) where honest-only n=4 meets min_pairs, shard-1
    //     (-20%) is MORE favorable than attacker shard-0 (-15%), yet honest-only
    //     (shard-1 + shard-2) has wide variance crossing zero (not significant).
    //     Exhaustive leave-EVERY-shard-out drops shard-0 and blocks adoption!
    let mut t422_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r14-sec-422-tune".to_owned(),
            shards: 1,
            confirm_shards: Some(3),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            min_shards_per_class: 3,
            top_k: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let t422_fit_path = dir.join("t422-fit.json");
    authorize_synthetic_candidates(
        &mut t422_plan,
        &t422_fit_path,
        &[(&intel, "cand-422", &cand_knobs)],
    );
    let t422_dir = dir.join("t422-confirm");
    fs::create_dir_all(&t422_dir).unwrap();
    write_custom_shard(
        &t422_dir.join("confirm-0-X64.jsonl"),
        &t422_plan.run_id,
        "shard-0-X64",
        "cand-422",
        &cand_knobs,
        &[0.85, 0.85, 0.85, 0.85],
        None,
        &mut neutral_exec,
    );
    write_custom_shard(
        &t422_dir.join("confirm-1-X64.jsonl"),
        &t422_plan.run_id,
        "shard-1-X64",
        "cand-422",
        &cand_knobs,
        &[0.75, 0.85],
        None,
        &mut neutral_exec,
    );
    write_custom_shard(
        &t422_dir.join("confirm-2-X64.jsonl"),
        &t422_plan.run_id,
        "shard-2-X64",
        "cand-422",
        &cand_knobs,
        &[0.85, 1.13],
        None,
        &mut neutral_exec,
    );
    let mut t422_emit = EmitOptions::new(PipelineMode::Tune, "api-r14-422");
    t422_emit.confirm_dir = Some(t422_dir);
    t422_emit.fit_path = Some(t422_fit_path);
    let t422_res = run_emit(&harness, &t422_plan, &t422_emit).unwrap();
    let t422_cls = &t422_res.report.per_class[&intel_class];
    assert_eq!(
        t422_cls.verdict,
        ClassVerdict::KeepDefaults,
        "exhaustive leave-one-shard-out MUST reject adoption when removing attacker shard-0 eliminates statistical significance"
    );
    assert_eq!(t422_cls.valid_pairs, 4);
    assert!(
        t422_cls
            .scenarios
            .iter()
            .all(|s| !s.peak_p99_significantly_better)
    );

    // 2d. 3-shard Verify network-health subsidy: shard-0 (attacker) inflates LAN
    //     baseline retransmits (100 vs 0) while shard-1 is clean (0 vs 0) and
    //     shard-2 regresses (0 vs 3). Pooled and 2/3 per-shard both pass, yet
    //     leave-one-shard-out excluding shard-0 catches honest cand=3 > base=0!
    let vnh_dir = dir.join("vnh-confirm");
    fs::create_dir_all(&vnh_dir).unwrap();
    for (shard_idx, retrans) in [(0usize, (100, 0)), (1, (0, 0)), (2, (0, 3))] {
        write_custom_shard(
            &vnh_dir.join(format!("confirm-{shard_idx}-X64.jsonl")),
            &v411_plan.run_id,
            &format!("shard-{shard_idx}-X64"),
            COMMITTED_CANDIDATE_ID,
            &BTreeMap::new(),
            &[1.0, 1.0, 1.0, 1.0],
            Some(retrans),
            &mut neutral_exec,
        );
    }
    let mut vnh_emit = EmitOptions::new(PipelineMode::Verify, "api-r14-vnh");
    vnh_emit.confirm_dir = Some(vnh_dir);
    vnh_emit.profile_path = Some(v411_profile);
    let vnh_res = run_emit(&harness, &v411_plan, &vnh_emit).unwrap();
    assert!(!vnh_res.report.overall_passed);
    assert_eq!(
        vnh_res.report.per_class[&intel_class].verdict,
        ClassVerdict::Regressed
    );
    let nh_failures: Vec<&str> = vnh_res.report.per_class[&intel_class]
        .scenarios
        .iter()
        .flat_map(|s| s.failure_reasons.iter().map(String::as_str))
        .collect();
    assert!(
        nh_failures
            .iter()
            .any(|r| r.contains("leave-one-shard-out network health")),
        "expected leave-one-shard-out network health failure, got: {nh_failures:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round15_cli_emit_tune_defaults_to_tuning_service_dir_while_verify_stays_report_only() {
    use std::process::Command;

    let dir = temp_dir("round15-emit-default-outdir");
    let intel = fp_intel();

    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    // 1. Tune mode without `--out-dir` writes full bundle under `<cwd>/tuning/<svc>/`.
    let mut tune_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r15-default-tune-out".to_owned(),
            service: Some("api-r15".to_owned()),
            shards: 1,
            confirm_shards: Some(1),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            min_shards_per_class: 1,
            top_k: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let cand_knobs = BTreeMap::from([("tokio.main.event_interval".to_owned(), KnobValue::Int(31))]);
    let fit_path = dir.join("fit.json");
    authorize_synthetic_candidates(
        &mut tune_plan,
        &fit_path,
        &[(&intel, "cand-r15", &cand_knobs)],
    );
    let tune_plan_path = dir.join("tune-plan.json");
    tune_plan.write_to_file(&tune_plan_path).unwrap();
    let fit = FitResult::from_file(&fit_path).unwrap();

    let tune_confirm_dir = dir.join("tune-confirm");
    fs::create_dir_all(&tune_confirm_dir).unwrap();
    let mut tune_exec = SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneAlwaysImprove)
        .with_page_size(4096);
    run_confirm(
        &harness,
        &tune_plan,
        Some(&fit),
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(tune_confirm_dir.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut tune_exec,
    )
    .unwrap();

    let tune_cwd = dir.join("tune-cwd");
    fs::create_dir_all(&tune_cwd).unwrap();
    let tune_bin = Command::new(env!("CARGO_BIN_EXE_cargo-tokio-tune"))
        .current_dir(&tune_cwd)
        .args([
            "emit",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            tune_plan_path.to_str().unwrap(),
            "--mode",
            "tune",
            "--confirm-dir",
            tune_confirm_dir.to_str().unwrap(),
            "--fit",
            fit_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        tune_bin.status.success(),
        "emit --mode tune without --out-dir must succeed; stderr={}",
        String::from_utf8_lossy(&tune_bin.stderr)
    );
    let tune_report: EmitReport = serde_json::from_slice(&tune_bin.stdout).unwrap();
    assert_eq!(tune_report.service, "api-r15");
    assert!(!tune_report.written_files.is_empty());

    let expected_bundle = tune_cwd.join("tuning/api-r15");
    assert!(expected_bundle.join("profile.toml").is_file());
    assert!(expected_bundle.join("sysctl/99-api-r15.conf").is_file());
    assert!(expected_bundle.join("k8s-sysctls.yaml").is_file());
    assert!(expected_bundle.join("host-notes.md").is_file());
    assert!(expected_bundle.join("report.md").is_file());
    assert!(expected_bundle.join("emit-report.json").is_file());

    // Emitted profile reflects the adopted knob.
    let emitted = Profile::from_file(expected_bundle.join("profile.toml")).unwrap();
    assert_eq!(
        emitted.resolve(&intel).unwrap().runtime["main"].event_interval,
        Some(31)
    );

    // 2. Unsafe `--service` without `--out-dir` fails closed before creating any directory.
    let mut bad_out = Vec::new();
    let mut bad_err = Vec::new();
    let bad_res = run_with_args(
        [
            "cargo-tokio-tune",
            "emit",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            tune_plan_path.to_str().unwrap(),
            "--mode",
            "tune",
            "--service",
            "../escape",
            "--confirm-dir",
            tune_confirm_dir.to_str().unwrap(),
            "--fit",
            fit_path.to_str().unwrap(),
        ],
        &mut bad_out,
        &mut bad_err,
    );
    assert!(
        matches!(
            bad_res,
            Err(CliError::Pipeline(PipelineError::InvalidInput { ref field, .. }))
                if field == "service"
        ),
        "unsafe service name without --out-dir must fail closed: {bad_res:?}"
    );

    // 3. Verify mode without `--out-dir` remains report-only (creates NO `tuning/` directory).
    let committed_profile = expected_bundle.join("profile.toml");
    let verify_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r15-default-verify-out".to_owned(),
            service: Some("api-r15".to_owned()),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(committed_profile.clone()),
            min_shards_per_class: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let verify_plan_path = dir.join("verify-plan.json");
    verify_plan.write_to_file(&verify_plan_path).unwrap();

    let verify_confirm_dir = dir.join("verify-confirm");
    fs::create_dir_all(&verify_confirm_dir).unwrap();
    let mut verify_exec =
        SyntheticExecutor::new(intel, SyntheticProfile::VerifyPass).with_page_size(4096);
    run_confirm(
        &harness,
        &verify_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(committed_profile.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(verify_confirm_dir.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut verify_exec,
    )
    .unwrap();

    let verify_cwd = dir.join("verify-cwd");
    fs::create_dir_all(&verify_cwd).unwrap();
    let verify_bin = Command::new(env!("CARGO_BIN_EXE_cargo-tokio-tune"))
        .current_dir(&verify_cwd)
        .args([
            "emit",
            "-c",
            cfg_path.to_str().unwrap(),
            "--plan",
            verify_plan_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--confirm-dir",
            verify_confirm_dir.to_str().unwrap(),
            "--profile",
            committed_profile.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        verify_bin.status.success(),
        "emit --mode verify without --out-dir must succeed; stderr={}",
        String::from_utf8_lossy(&verify_bin.stderr)
    );
    let verify_report: EmitReport = serde_json::from_slice(&verify_bin.stdout).unwrap();
    assert!(verify_report.overall_passed);
    assert!(verify_report.written_files.is_empty());
    assert!(
        !verify_cwd.join("tuning").exists(),
        "emit --mode verify without --out-dir must remain report-only and not create tuning/"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round16_review_invariants_absent_network_envelope_and_partial_verify_companion() {
    let dir = temp_dir("round16-review");
    let intel = fp_intel();
    let intel_class = intel.class_id();

    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    struct CaptureTrialSysctls {
        inner: SyntheticExecutor,
        cand_sysctls: Vec<BTreeMap<String, String>>,
    }
    impl TrialExecutor for CaptureTrialSysctls {
        fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
            self.inner.fingerprint()
        }
        fn page_size_bytes(&self) -> Option<u64> {
            self.inner.page_size_bytes()
        }
        fn execute_trial(
            &mut self,
            h: &HarnessConfig,
            req: &TrialRequest,
        ) -> Result<TrialRecord, PipelineError> {
            if !req.is_baseline {
                self.cand_sysctls.push(req.sysctls.clone());
            }
            self.inner.execute_trial(h, req)
        }
    }

    // 1. Codex Code P2 (4759791833): A supplied base `profile.toml` without
    //    `[network]` MUST keep `network = None` through `baseline_defaults_profile`,
    //    confirm trials, and `run_emit` synthesis so emitted sysctl companions do
    //    not gain BDP-derived buffer ceilings never applied during confirmation.
    //    Use a harness with `[space.h2.grpc]` (fixed window sizes, no `bdp`
    //    expressions) so `default_base_profile_for_harness` would synthesize
    //    `[network]`, whereas the supplied runtime-only base profile omits it.
    let no_bdp_harness_toml = r#"
[target]
run = "./bin/api --http 0.0.0.0:8080"
ready = { tcp = "127.0.0.1:8080" }
server_cpus = "half"

[[workload]]
name = "rest-get"
driver = "http1"
weight = 1.0
path = "/items/1"

[[scenario]]
name = "lan"
netem = {}

[[scenario]]
name = "cross_region"
netem = { delay = "40ms", jitter = "2ms", loss = "0.05%", rate = "1gbit", limit = 20000 }

[slo]
p99 = "50ms"
max_error_rate = "1%"

[objective]
min_pairs = 4

[space.tokio.main]
event_interval = [31, 61]

[space.h2.grpc]
initial_stream_window = ["64KiB", "256KiB"]
"#;
    let no_bdp_cfg_path = dir.join("no-bdp-tokio-tune.toml");
    fs::write(&no_bdp_cfg_path, no_bdp_harness_toml).unwrap();
    let no_bdp_harness = HarnessConfig::from_file(&no_bdp_cfg_path).unwrap();
    assert!(
        cargo_tokio_tune::pipeline::default_base_profile_for_harness(&no_bdp_harness)
            .network
            .is_some(),
        "default_base_profile_for_harness synthesizes [network] when [space.h2] is present"
    );

    let no_net_profile_path = dir.join("runtime-only-base.toml");
    fs::write(
        &no_net_profile_path,
        "schema_version = 2\n[runtime.main]\nevent_interval = 61\n",
    )
    .unwrap();
    let no_net_prof = Profile::from_file(&no_net_profile_path).unwrap();
    assert!(no_net_prof.network.is_none());
    assert!(
        baseline_defaults_profile(&no_net_prof, &no_bdp_harness)
            .network
            .is_none(),
        "baseline_defaults_profile must preserve absent [network] envelope"
    );

    let mut tune_plan = build_plan(
        &no_bdp_harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r16-no-net-tune".to_owned(),
            service: Some("api-r16".to_owned()),
            shards: 1,
            confirm_shards: Some(1),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(no_net_profile_path.clone()),
            min_shards_per_class: 1,
            top_k: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let rt_knobs = BTreeMap::from([("tokio.main.event_interval".to_owned(), KnobValue::Int(31))]);
    let fit_path = dir.join("r16-fit.json");
    authorize_synthetic_candidates(
        &mut tune_plan,
        &fit_path,
        &[(&intel, "cand-rt-only", &rt_knobs)],
    );
    let fit = FitResult::from_file(&fit_path).unwrap();

    let tune_confirm_dir = dir.join("r16-tune-confirm");
    fs::create_dir_all(&tune_confirm_dir).unwrap();
    let mut tune_cap = CaptureTrialSysctls {
        inner: SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneAlwaysImprove)
            .with_page_size(4096),
        cand_sysctls: Vec::new(),
    };
    run_confirm(
        &no_bdp_harness,
        &tune_plan,
        Some(&fit),
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            profile_path: Some(no_net_profile_path.clone()),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(tune_confirm_dir.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut tune_cap,
    )
    .unwrap();
    assert!(!tune_cap.cand_sysctls.is_empty());
    for derived_key in [
        "net.core.rmem_max",
        "net.core.wmem_max",
        "net.ipv4.tcp_rmem",
        "net.ipv4.tcp_wmem",
    ] {
        assert!(
            tune_cap
                .cand_sysctls
                .iter()
                .all(|m| !m.contains_key(derived_key)),
            "candidate confirm trials without [network] must not apply `{derived_key}`"
        );
    }

    let tune_out_dir = dir.join("r16-tune-out");
    let mut tune_emit = EmitOptions::new(PipelineMode::Tune, "api-r16");
    tune_emit.confirm_dir = Some(tune_confirm_dir);
    tune_emit.fit_path = Some(fit_path);
    tune_emit.profile_path = Some(no_net_profile_path);
    tune_emit.out_dir = Some(tune_out_dir.clone());
    let tune_res = run_emit(&no_bdp_harness, &tune_plan, &tune_emit).unwrap();
    assert_eq!(
        tune_res.report.per_class[&intel_class].verdict,
        ClassVerdict::Adopt
    );
    assert!(
        tune_res.emitted_profile.as_ref().unwrap().network.is_none(),
        "emitted profile must preserve absent [network] envelope"
    );
    let emitted_conf = fs::read_to_string(tune_out_dir.join("sysctl/99-api-r16.conf")).unwrap();
    for derived_key in [
        "net.core.rmem_max",
        "net.core.wmem_max",
        "net.ipv4.tcp_rmem",
        "net.ipv4.tcp_wmem",
    ] {
        assert!(
            !emitted_conf.contains(derived_key),
            "emitted companion must not add unconfirmed `{derived_key}` when base profile omitted [network]:\n{emitted_conf}"
        );
    }

    // 2. Codex Code P2 (4759791843): Verifying a committed profile with a partial
    //    sysctl companion (e.g. only `net.ipv4.tcp_congestion_control = bbr`
    //    alongside a profile containing `[network]`) MUST apply ONLY the parsed
    //    companion map verbatim without synthesizing uncommitted derived limits.
    let partial_bundle = dir.join("r16-partial-bundle");
    fs::create_dir_all(partial_bundle.join("sysctl")).unwrap();
    let partial_profile = partial_bundle.join("profile.toml");
    fs::write(&partial_profile, SAMPLE_COMMITTED_PROFILE).unwrap();
    fs::write(
        partial_bundle.join("sysctl/99-api-r16-partial.conf"),
        "# --- searched ---\nnet.ipv4.tcp_congestion_control = bbr\n",
    )
    .unwrap();
    let partial_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "r16-partial-verify".to_owned(),
            service: Some("api-r16-partial".to_owned()),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(partial_profile.clone()),
            min_shards_per_class: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();

    let mut verify_cap = CaptureTrialSysctls {
        inner: SyntheticExecutor::new(intel, SyntheticProfile::VerifyPass).with_page_size(4096),
        cand_sysctls: Vec::new(),
    };
    run_confirm(
        &harness,
        &partial_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 2,
            profile_path: Some(partial_profile),
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            ..ConfirmOptions::default()
        },
        &mut verify_cap,
    )
    .unwrap();
    assert!(!verify_cap.cand_sysctls.is_empty());
    let expected_partial = BTreeMap::from([(
        "net.ipv4.tcp_congestion_control".to_owned(),
        "bbr".to_owned(),
    )]);
    assert!(
        verify_cap
            .cand_sysctls
            .iter()
            .all(|m| m == &expected_partial),
        "partial companion Verify must apply ONLY committed sysctls verbatim, got: {:?}",
        verify_cap.cand_sysctls.first()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round17_generated_base_profile_pinning_rejects_harness_drift_across_stages() {
    let dir = temp_dir("round17-generated-base-pinning");
    let intel = fp_intel();

    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    // Plan in tune mode WITHOUT `--profile` -> must pin `generated_base_profile_sha256`.
    let mut plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r17-gen-pin".to_owned(),
            service: Some("api-r17".to_owned()),
            shards: 1,
            confirm_shards: Some(1),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            min_shards_per_class: 1,
            top_k: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert!(plan.committed_profile_sha256.is_none());
    assert!(plan.generated_base_profile_sha256.is_some());

    let cand_knobs = BTreeMap::from([("tokio.main.event_interval".to_owned(), KnobValue::Int(31))]);
    let fit_path = dir.join("fit.json");
    authorize_synthetic_candidates(&mut plan, &fit_path, &[(&intel, "cand-r17", &cand_knobs)]);
    let fit = FitResult::from_file(&fit_path).unwrap();

    // Matching harness succeeds across explore, confirm, and emit.
    let confirm_dir = dir.join("confirm");
    fs::create_dir_all(&confirm_dir).unwrap();
    let mut exec_ok = SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneAlwaysImprove)
        .with_page_size(4096);
    run_confirm(
        &harness,
        &plan,
        Some(&fit),
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            replicates: 4,
            fixed_knee_rps: BTreeMap::from([
                ("lan".to_owned(), 10_000.0),
                ("cross_region".to_owned(), 6_000.0),
            ]),
            out_path: Some(confirm_dir.join("confirm-0-X64.jsonl")),
            ..ConfirmOptions::default()
        },
        &mut exec_ok,
    )
    .unwrap();

    let mut emit_ok = EmitOptions::new(PipelineMode::Tune, "api-r17");
    emit_ok.confirm_dir = Some(confirm_dir.clone());
    emit_ok.fit_path = Some(fit_path.clone());
    let ok_res = run_emit(&harness, &plan, &emit_ok).unwrap();
    assert_eq!(
        ok_res.report.per_class[&intel.class_id()].verdict,
        ClassVerdict::Adopt
    );

    // Mutate scenario RTT (`40ms` -> `120ms`) and bandwidth (`1gbit` -> `10gbit`)
    // while keeping scenario names identical (`lan`, `cross_region`).
    let drifted_rtt_toml = SAMPLE_TUNE_HARNESS.replace("delay = \"40ms\"", "delay = \"120ms\"");
    let drifted_rtt_harness = HarnessConfig::from_toml_str(&drifted_rtt_toml).unwrap();
    let drifted_bw_toml = SAMPLE_TUNE_HARNESS.replace("rate = \"1gbit\"", "rate = \"10gbit\"");
    let drifted_bw_harness = HarnessConfig::from_toml_str(&drifted_bw_toml).unwrap();

    for drifted in [&drifted_rtt_harness, &drifted_bw_harness] {
        let mut ex = SyntheticExecutor::new(intel.clone(), SyntheticProfile::TuneAlwaysImprove);
        let exp_err = run_explore(
            drifted,
            &plan,
            &ExploreOptions {
                shard: 0,
                runner_arch: "X64".to_owned(),
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                ..ExploreOptions::default()
            },
            &mut ex,
        );
        assert!(
            matches!(exp_err, Err(PipelineError::Integrity { ref reason }) if reason.contains("generated base profile")),
            "explore must reject drifted generated base profile: {exp_err:?}"
        );

        let conf_err = run_confirm(
            drifted,
            &plan,
            Some(&fit),
            &ConfirmOptions {
                shard: 0,
                runner_arch: "X64".to_owned(),
                replicates: 4,
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                ..ConfirmOptions::default()
            },
            &mut ex,
        );
        assert!(
            matches!(conf_err, Err(PipelineError::Integrity { ref reason }) if reason.contains("generated base profile")),
            "confirm must reject drifted generated base profile: {conf_err:?}"
        );

        let emit_err = run_emit(drifted, &plan, &emit_ok);
        assert!(
            matches!(emit_err, Err(PipelineError::Integrity { ref reason }) if reason.contains("generated base profile")),
            "emit must reject drifted generated base profile: {emit_err:?}"
        );
    }

    // Stripping `generated_base_profile_sha256` from a no-profile tune plan fails validation.
    let mut unpinned_plan = plan.clone();
    unpinned_plan.generated_base_profile_sha256 = None;
    assert!(unpinned_plan.validate().is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round18_host_notes_emit_class_specific_companion_and_live_qdisc_instructions() {
    let dir = temp_dir("round18-host-notes-companions");
    let intel = fp_intel();
    let amd = fp_amd();
    let arm = fp_arm();
    let intel_class = intel.class_id();
    let amd_class = amd.class_id();
    let arm_class = arm.class_id();

    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(&cfg_path, SAMPLE_TUNE_HARNESS).unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();

    // Case 1: Divergent qdiscs across two adopting classes (Intel -> fq_codel, AMD -> fq).
    let mut div_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r18-divergent-qdisc".to_owned(),
            service: Some("api-r18-div".to_owned()),
            shards: 1,
            confirm_shards: Some(2),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            min_shards_per_class: 1,
            top_k: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let intel_knobs = BTreeMap::from([(
        "sysctl.net.core.default_qdisc".to_owned(),
        KnobValue::String("fq_codel".to_owned()),
    )]);
    let amd_knobs = BTreeMap::from([(
        "sysctl.net.core.default_qdisc".to_owned(),
        KnobValue::String("fq".to_owned()),
    )]);
    let div_fit_path = dir.join("div-fit.json");
    authorize_synthetic_candidates(
        &mut div_plan,
        &div_fit_path,
        &[
            (&intel, "cand-intel-qdisc", &intel_knobs),
            (&amd, "cand-amd-qdisc", &amd_knobs),
        ],
    );
    let div_fit = FitResult::from_file(&div_fit_path).unwrap();

    let div_confirm = dir.join("div-confirm");
    fs::create_dir_all(&div_confirm).unwrap();
    for (shard, fp) in [(0usize, &intel), (1usize, &amd)] {
        let mut ex = SyntheticExecutor::new(fp.clone(), SyntheticProfile::TuneAlwaysImprove)
            .with_page_size(4096);
        run_confirm(
            &harness,
            &div_plan,
            Some(&div_fit),
            &ConfirmOptions {
                shard,
                runner_arch: "X64".to_owned(),
                replicates: 4,
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(div_confirm.join(format!("confirm-{shard}-X64.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut ex,
        )
        .unwrap();
    }

    let div_out = dir.join("div-bundle");
    let mut div_emit = EmitOptions::new(PipelineMode::Tune, "api-r18-div");
    div_emit.confirm_dir = Some(div_confirm);
    div_emit.fit_path = Some(div_fit_path);
    div_emit.out_dir = Some(div_out.clone());
    let div_res = run_emit(&harness, &div_plan, &div_emit).unwrap();
    assert_eq!(
        div_res.report.per_class[&intel_class].verdict,
        ClassVerdict::Adopt
    );
    assert_eq!(
        div_res.report.per_class[&amd_class].verdict,
        ClassVerdict::Adopt
    );

    let div_notes = fs::read_to_string(div_out.join("host-notes.md")).unwrap();
    assert!(div_notes.contains("Class-specific companions present"));
    assert!(div_notes.contains("## Host-class companion deployment"));
    assert!(div_notes.contains(&format!(
        "sudo install -m 0644 sysctl/99-api-r18-div.{intel_class}.conf /etc/sysctl.d/99-api-r18-div.conf"
    )));
    assert!(div_notes.contains("sudo tc qdisc replace dev <nic> root fq_codel"));
    assert!(div_notes.contains(&format!(
        "sudo install -m 0644 sysctl/99-api-r18-div.{amd_class}.conf /etc/sysctl.d/99-api-r18-div.conf"
    )));
    assert!(div_notes.contains("sudo tc qdisc replace dev <nic> root fq\n"));

    // Case 2: Mixed Adopt (Intel -> fq_codel) + KeepDefaults (ARM -> untouched OS defaults).
    let mut mix_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r18-mixed-qdisc".to_owned(),
            service: Some("api-r18-mix".to_owned()),
            shards: 1,
            confirm_shards: Some(1),
            points: Some(2),
            runners: vec!["ubuntu-24.04".to_owned(), "ubuntu-24.04-arm".to_owned()],
            min_shards_per_class: 1,
            top_k: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let mix_fit_path = dir.join("mix-fit.json");
    authorize_synthetic_candidates(
        &mut mix_plan,
        &mix_fit_path,
        &[
            (&intel, "cand-mix-qdisc", &intel_knobs),
            (&arm, "cand-mix-qdisc", &intel_knobs),
        ],
    );
    let mix_fit = FitResult::from_file(&mix_fit_path).unwrap();

    let mix_confirm = dir.join("mix-confirm");
    fs::create_dir_all(&mix_confirm).unwrap();
    for (fp, arch, syn) in [
        (&intel, "X64", SyntheticProfile::TuneAlwaysImprove),
        (&arm, "ARM64", SyntheticProfile::TuneNoImprovement),
    ] {
        let mut ex = SyntheticExecutor::new(fp.clone(), syn).with_page_size(4096);
        run_confirm(
            &harness,
            &mix_plan,
            Some(&mix_fit),
            &ConfirmOptions {
                shard: 0,
                runner_arch: arch.to_owned(),
                replicates: 4,
                fixed_knee_rps: BTreeMap::from([
                    ("lan".to_owned(), 10_000.0),
                    ("cross_region".to_owned(), 6_000.0),
                ]),
                out_path: Some(mix_confirm.join(format!("confirm-0-{arch}.jsonl"))),
                ..ConfirmOptions::default()
            },
            &mut ex,
        )
        .unwrap();
    }

    let mix_out = dir.join("mix-bundle");
    let mut mix_emit = EmitOptions::new(PipelineMode::Tune, "api-r18-mix");
    mix_emit.confirm_dir = Some(mix_confirm);
    mix_emit.fit_path = Some(mix_fit_path);
    mix_emit.out_dir = Some(mix_out.clone());
    let mix_res = run_emit(&harness, &mix_plan, &mix_emit).unwrap();
    assert_eq!(
        mix_res.report.per_class[&intel_class].verdict,
        ClassVerdict::Adopt
    );
    assert_eq!(
        mix_res.report.per_class[&arm_class].verdict,
        ClassVerdict::KeepDefaults
    );

    let mix_notes = fs::read_to_string(mix_out.join("host-notes.md")).unwrap();
    assert!(mix_notes.contains("Class-specific companions required"));
    assert!(mix_notes.contains("preserves untouched OS kernel defaults"));
    assert!(mix_notes.contains(&format!(
        "sudo install -m 0644 sysctl/99-api-r18-mix.{intel_class}.conf /etc/sysctl.d/99-api-r18-mix.conf"
    )));
    assert!(mix_notes.contains("sudo tc qdisc replace dev <nic> root fq_codel"));
    assert!(mix_notes.contains(&format!("`k8s-node-sysctls.{intel_class}.yaml`")));
    assert!(!mix_notes.contains(&format!("99-api-r18-mix.{arm_class}.conf")));

    let _ = fs::remove_dir_all(&dir);
}
