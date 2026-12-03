//! Phase 4 / P4.2 integration tests: full `[space.sysctl]` exploration across
//! all 9 §7.1 searched sysctls, real trial-level `default_qdisc` packet-counter
//! gating, `busy_poll` / `busy_read` idle CPU guard rejection & gating, strict
//! full-class `[[...when]]` override emission, per-class
//! `sysctl/99-<svc>.<class>.conf` companions, and `< 3` confirm shard coverage
//! gap reporting (`docs/design.md` §4.1, §7.1, §7.2, §7.3, §9.2).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cargo_tokio_tune::harness_config::{
    DERIVED_SYSCTL_KEYS, HarnessConfig, KnobValue, SEARCHED_SYSCTL_KEYS,
};
use cargo_tokio_tune::pipeline::{
    ALLOWED_SEARCHED_SYSCTLS, CandidateSpec, ClassVerdict, ConfirmOptions, EmitOptions,
    ExploreOptions, FitOptions, FitResult, PipelineError, PipelineMode, PlanOptions,
    ReportSummaryOptions, SuccessiveHalvingConfig, TrialExecutor, TrialRequest, build_plan,
    render_report_summary_md, run_confirm, run_emit, run_explore_with_pruning, run_fit,
};
use cargo_tokio_tune::stats::{
    LatencyPercentiles, Regime, TrialQdiscProof, TrialRecord, TrialStatus,
};
use cargo_tokio_tune::sysctl::HostKernelCaps;
use semver::Version;
use tokio_tune::{ByteSize, CongestionControl, HostFingerprint, Profile};
use tokio_tune_probe::TransportCountersDelta;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("tt-p42-{label}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn fp_intel_4() -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("GenuineIntel".to_owned()),
        cpu_model: Some("Intel Xeon 8370C".to_owned()),
        arch: "x86_64".to_owned(),
        cpus: 4,
        l3_cache: Some(ByteSize::from_bytes(48 * 1024 * 1024)),
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
        numa_nodes: Some(1),
    }
}

fn fp_intel_other_model() -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("GenuineIntel".to_owned()),
        cpu_model: Some("Intel Xeon 8488C".to_owned()),
        arch: "x86_64".to_owned(),
        cpus: 4,
        l3_cache: Some(ByteSize::from_bytes(48 * 1024 * 1024)),
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
        numa_nodes: Some(1),
    }
}

fn fp_amd_4() -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("AuthenticAMD".to_owned()),
        cpu_model: Some("AMD EPYC 7763".to_owned()),
        arch: "x86_64".to_owned(),
        cpus: 4,
        l3_cache: Some(ByteSize::from_bytes(32 * 1024 * 1024)),
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
        numa_nodes: Some(1),
    }
}

fn fp_amd_8() -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("AuthenticAMD".to_owned()),
        cpu_model: Some("AMD EPYC 7763".to_owned()),
        arch: "x86_64".to_owned(),
        cpus: 8,
        l3_cache: Some(ByteSize::from_bytes(32 * 1024 * 1024)),
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
        numa_nodes: Some(1),
    }
}

fn fp_arm_4() -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("ARM".to_owned()),
        cpu_model: Some("Neoverse-N2".to_owned()),
        arch: "aarch64".to_owned(),
        cpus: 4,
        l3_cache: Some(ByteSize::from_bytes(32 * 1024 * 1024)),
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
        numa_nodes: Some(1),
    }
}

fn caps_with_bbr() -> HostKernelCaps {
    HostKernelCaps {
        kernel: Some(Version::new(6, 8, 0)),
        available_congestion_controls: Some(vec!["cubic".to_owned(), "bbr".to_owned()]),
        live_rmem_max: None,
        live_wmem_max: None,
        live_default_qdisc: Some("fq_codel".to_owned()),
        page_size_bytes: Some(4096),
        enforce_live_buffer_limits: false,
    }
}

fn clean_netns() -> Option<TransportCountersDelta> {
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
    Some(TransportCountersDelta {
        before_netns_inode: Some("net:[1]".to_owned()),
        after_netns_inode: Some("net:[1]".to_owned()),
        netns_verified: true,
        netns_mismatch: false,
        deltas,
        missing_counters: Vec::new(),
        regressed_counters: Vec::new(),
        parse_errors: Vec::new(),
        complete: true,
    })
}

/// Configurable qdisc proof behavior for testing §7.2 counter gating.
#[derive(Clone)]
enum QdiscProofMode {
    Verified(u64),
    ZeroPackets { claimed_active: bool },
    Inactive,
    WrongKind(String),
    MissingServerProof,
    MissingClientProof,
    BadClientProof,
}

struct SysctlSimExecutor<F> {
    fp: HostFingerprint,
    qdisc_mode: QdiscProofMode,
    /// Returns `(idle_cpu_mult, peak_p99_ns)` for a candidate request.
    eval: F,
    seen_qdiscs: Vec<String>,
    seen_sysctls: Vec<BTreeMap<String, String>>,
}

impl<F> TrialExecutor for SysctlSimExecutor<F>
where
    F: Fn(&TrialRequest) -> (f64, u64),
{
    fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
        Ok(self.fp.clone())
    }

    fn execute_trial(
        &mut self,
        _harness: &HarnessConfig,
        req: &TrialRequest,
    ) -> Result<TrialRecord, PipelineError> {
        if !req.is_baseline {
            self.seen_qdiscs.push(req.qdisc.clone());
            self.seen_sysctls.push(req.sysctls.clone());
        }
        let (cpu_mult, peak_p99) = if req.is_baseline {
            (1.0, 10_000_000)
        } else {
            (self.eval)(req)
        };
        let p99_ns = match req.regime {
            Regime::Idle => 2_000_000,
            Regime::Moderate => 2_500_000,
            Regime::Peak => peak_p99,
            Regime::Overload | Regime::Knee => peak_p99 + 1_000_000,
        };
        let completed = 10_000u64;
        let cpu_secs = (completed as f64) * 0.0001 * cpu_mult;

        let (server_qdisc, client_qdisc) = if req.is_baseline {
            (
                Some(TrialQdiscProof {
                    qdisc: req.qdisc.clone(),
                    verified_active: true,
                    observed_packets: 256,
                }),
                Some(TrialQdiscProof {
                    qdisc: req.qdisc.clone(),
                    verified_active: true,
                    observed_packets: 256,
                }),
            )
        } else {
            match &self.qdisc_mode {
                QdiscProofMode::Verified(pkts) => (
                    Some(TrialQdiscProof {
                        qdisc: req.qdisc.clone(),
                        verified_active: true,
                        observed_packets: *pkts,
                    }),
                    Some(TrialQdiscProof {
                        qdisc: req.qdisc.clone(),
                        verified_active: true,
                        observed_packets: *pkts,
                    }),
                ),
                QdiscProofMode::ZeroPackets { claimed_active } => (
                    Some(TrialQdiscProof {
                        qdisc: req.qdisc.clone(),
                        verified_active: *claimed_active,
                        observed_packets: 0,
                    }),
                    Some(TrialQdiscProof {
                        qdisc: req.qdisc.clone(),
                        verified_active: true,
                        observed_packets: 128,
                    }),
                ),
                QdiscProofMode::Inactive => (
                    Some(TrialQdiscProof {
                        qdisc: req.qdisc.clone(),
                        verified_active: false,
                        observed_packets: 128,
                    }),
                    Some(TrialQdiscProof {
                        qdisc: req.qdisc.clone(),
                        verified_active: true,
                        observed_packets: 128,
                    }),
                ),
                QdiscProofMode::WrongKind(actual) => (
                    Some(TrialQdiscProof {
                        qdisc: actual.clone(),
                        verified_active: true,
                        observed_packets: 256,
                    }),
                    Some(TrialQdiscProof {
                        qdisc: req.qdisc.clone(),
                        verified_active: true,
                        observed_packets: 256,
                    }),
                ),
                QdiscProofMode::MissingServerProof => (None, None),
                QdiscProofMode::MissingClientProof => (
                    Some(TrialQdiscProof {
                        qdisc: req.qdisc.clone(),
                        verified_active: true,
                        observed_packets: 256,
                    }),
                    None,
                ),
                QdiscProofMode::BadClientProof => (
                    Some(TrialQdiscProof {
                        qdisc: req.qdisc.clone(),
                        verified_active: true,
                        observed_packets: 256,
                    }),
                    Some(TrialQdiscProof {
                        qdisc: req.qdisc.clone(),
                        verified_active: false,
                        observed_packets: 0,
                    }),
                ),
            }
        };

        Ok(TrialRecord {
            schema_version: 1,
            run_id: req.run_id.clone(),
            shard_id: req.shard_id.clone(),
            candidate_id: req.candidate_id.clone(),
            is_baseline: req.is_baseline,
            host_class: self.fp.class_id(),
            host_fingerprint: self.fp.clone(),
            host_page_size_bytes: Some(4096),
            scenario: req.scenario_name.clone(),
            regime: req.regime,
            pair_index: req.pair_index,
            ab_order: req.ab_order,
            offered_rps: req.offered_rps,
            goodput_rps: req.offered_rps,
            error_rate: 0.0,
            latency: LatencyPercentiles {
                p50_ns: p99_ns / 2,
                p90_ns: (p99_ns * 8) / 10,
                p95_ns: (p99_ns * 9) / 10,
                p99_ns,
                p999_ns: p99_ns + 200_000,
                max_ns: p99_ns + 500_000,
            },
            server_cpu_secs: Some(cpu_secs),
            host_steal_pct: Some(0.0),
            completed_requests: completed,
            server_netns: clean_netns(),
            client_netns: clean_netns(),
            server_qdisc,
            client_qdisc,
            ebpf_cid_evidence: None,
            knobs: req.knobs.clone(),
            status: TrialStatus::Valid,
            timestamp_unix_ms: 1_700_000_000_000,
        })
    }
}

fn write_base_profile(path: &Path) {
    fs::write(
        path,
        r#"
schema_version = 2

[network]
target_rtt = "80ms"
target_bandwidth = "1Gbit"

[runtime.main]
flavor = "multi_thread"
worker_threads = "cgroup"

[socket.quic_public]
recv_buffer = "bdp"
send_buffer = "bdp"

[quinn.public]
socket = "quic_public"
"#,
    )
    .unwrap();
}

#[test]
fn all_nine_searched_sysctls_explore_confirm_emit_and_reject_invalid_values() {
    // Verify canonical allowlist parity and completeness across all 9 §7.1 searched sysctls.
    assert_eq!(SEARCHED_SYSCTL_KEYS, ALLOWED_SEARCHED_SYSCTLS);
    assert_eq!(SEARCHED_SYSCTL_KEYS.len(), 9);
    for key in [
        "net.core.default_qdisc",
        "net.ipv4.tcp_congestion_control",
        "net.ipv4.tcp_notsent_lowat",
        "net.ipv4.tcp_slow_start_after_idle",
        "net.ipv4.tcp_autocorking",
        "net.core.busy_poll",
        "net.core.busy_read",
        "net.core.netdev_max_backlog",
        "net.core.netdev_budget",
    ] {
        assert!(SEARCHED_SYSCTL_KEYS.contains(&key));
        assert!(!DERIVED_SYSCTL_KEYS.contains(&key));
    }

    let dir = temp_dir("all-9-sysctls");
    let base_profile = dir.join("base-profile.toml");
    write_base_profile(&base_profile);

    // Reject zero netdev_max_backlog / netdev_budget fast during `plan`.
    for zero_key in ["net.core.netdev_max_backlog", "net.core.netdev_budget"] {
        let bad_toml = format!(
            r#"
[target]
run = "./bin/ref-server"
ready = {{ tcp = "127.0.0.1:8080" }}

[[workload]]
name = "http"
driver = "http1"
weight = 1.0
path = "/ping"

[[scenario]]
name = "lan"
netem = {{}}

[slo]
p99 = "100ms"

[space.sysctl]
"{zero_key}" = [0, 16384]
"#
        );
        let bad_harness = HarnessConfig::from_toml_str(&bad_toml).unwrap();
        let err = build_plan(
            &bad_harness,
            &PlanOptions {
                mode: PipelineMode::Tune,
                service: Some("api".to_owned()),
                run_id: "bad-zero".to_owned(),
                shards: 1,
                runners: vec!["ubuntu-24.04".to_owned()],
                points: Some(4),
                profile_path: Some(base_profile.clone()),
                ..PlanOptions::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, PipelineError::InvalidInput { ref field, .. } if field == &format!("sysctl.{zero_key}")),
            "zero `{zero_key}` must fail fast at plan time, got {err:?}"
        );
    }

    // Full 9-sysctl search space (including busy_poll/busy_read CPU trap!).
    let all9_toml = r#"
[target]
run = "./bin/ref-server"
ready = { tcp = "127.0.0.1:8080" }

[[workload]]
name = "http"
driver = "http1"
weight = 1.0
path = "/ping"

[[scenario]]
name = "lan"
netem = {}

[[scenario]]
name = "cross_region"
netem = { delay = "40ms", jitter = "2ms", loss = "0.02%", rate = "250Mbit" }

[slo]
p99 = "180ms"

[objective]
equivalence_margin = { rel = "5%", abs = "500us" }
cpu_guard_idle = 1.05
aggregate = "minimax_regret"
alpha = 0.05
min_pairs = 4

[space.sysctl]
"net.core.default_qdisc" = ["fq", "fq_codel"]
"net.ipv4.tcp_congestion_control" = ["cubic", "bbr"]
"net.ipv4.tcp_notsent_lowat" = [131072, 262144]
"net.ipv4.tcp_slow_start_after_idle" = [0, 1]
"net.ipv4.tcp_autocorking" = [0, 1]
"net.core.busy_poll" = [0, 50]
"net.core.busy_read" = [0, 50]
"net.core.netdev_max_backlog" = [16384, 32768]
"net.core.netdev_budget" = [300, 600]
"#;
    let harness = HarnessConfig::from_toml_str(all9_toml).unwrap();
    let plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            service: Some("api-all9".to_owned()),
            run_id: "all9-run".to_owned(),
            shards: 1,
            confirm_shards: Some(3),
            runners: vec!["ubuntu-24.04".to_owned()],
            runner_arch: None,
            points: Some(12),
            seed: 7,
            profile_path: Some(base_profile.clone()),
            expected_connections: 1_000,
            min_shards_per_class: 3,
            top_k: 2,
            confirm_replicates: 2,
        },
    )
    .unwrap();

    let fixed_knees = BTreeMap::from([
        ("lan".to_owned(), 1000.0),
        ("cross_region".to_owned(), 500.0),
    ]);
    let eval_fn = |req: &TrialRequest| -> (f64, u64) {
        let bp = match req.knobs.get("sysctl.net.core.busy_poll") {
            Some(KnobValue::Int(v)) => *v,
            _ => 0,
        };
        let br = match req.knobs.get("sysctl.net.core.busy_read") {
            Some(KnobValue::Int(v)) => *v,
            _ => 0,
        };
        // busy_poll > 0 or busy_read > 0 burns +38% idle CPU while looking fast at Peak!
        let cpu_mult = if bp > 0 || br > 0 { 1.38 } else { 1.00 };
        let bbr_bonus = if matches!(
            req.knobs.get("sysctl.net.ipv4.tcp_congestion_control"),
            Some(KnobValue::String(s)) if s == "bbr"
        ) {
            2_500_000
        } else {
            1_000_000
        };
        let fq_bonus = if req.qdisc == "fq" { 500_000 } else { 0 };
        let peak_p99 = 10_000_000u64.saturating_sub(bbr_bonus + fq_bonus);
        (cpu_mult, peak_p99)
    };

    let explore_path = dir.join("trials-0-X64.jsonl");
    let mut exp_exec = SysctlSimExecutor {
        fp: fp_intel_4(),
        qdisc_mode: QdiscProofMode::Verified(512),
        eval: eval_fn,
        seen_qdiscs: Vec::new(),
        seen_sysctls: Vec::new(),
    };
    let exp_out = run_explore_with_pruning(
        &harness,
        &plan,
        &ExploreOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            duration: Duration::from_secs(5),
            warmup: Duration::from_secs(1),
            fixed_knee_rps: fixed_knees.clone(),
            out_path: Some(explore_path.clone()),
            ..ExploreOptions::default()
        },
        &SuccessiveHalvingConfig::guards_only(),
        &mut exp_exec,
    )
    .unwrap();
    // `net.core.default_qdisc` must NEVER be passed directly in `req.sysctls`;
    // it must be routed exclusively via `req.qdisc` (`tc qdisc replace`, §8).
    assert!(
        exp_exec
            .seen_sysctls
            .iter()
            .all(|m| !m.contains_key("net.core.default_qdisc")),
        "default_qdisc must be split out of trial sysctls"
    );
    assert!(
        exp_exec
            .seen_qdiscs
            .iter()
            .any(|q| q == "fq" || q == "fq_codel")
    );
    // Candidates with busy_poll=50 or busy_read=50 must have been pruned after Idle!
    assert!(
        !exp_out.pruned.is_empty(),
        "busy_poll/busy_read CPU traps must trigger early pruning"
    );

    let fit_path = dir.join("fit.json");
    let fit = run_fit(
        &harness,
        &plan,
        &FitOptions {
            trials_files: vec![explore_path],
            out_path: Some(fit_path.clone()),
            ..FitOptions::default()
        },
    )
    .unwrap();
    let intel_class = fp_intel_4().class_id();
    let cls_fit = &fit.per_class[&intel_class];
    assert!(
        !cls_fit.top_k.is_empty(),
        "at least one busy_poll=0/busy_read=0 candidate must survive into top_k"
    );
    for top in &cls_fit.top_k {
        assert_eq!(
            top.candidate.knobs.get("sysctl.net.core.busy_poll"),
            Some(&KnobValue::Int(0))
        );
        assert_eq!(
            top.candidate.knobs.get("sysctl.net.core.busy_read"),
            Some(&KnobValue::Int(0))
        );
    }

    // Confirm across 3 independent shards (>= min_shards_per_class = 3).
    let mut confirm_files = Vec::new();
    for shard in 0..3 {
        let cf = dir.join(format!("confirm-{shard}-X64.jsonl"));
        let mut conf_exec = SysctlSimExecutor {
            fp: fp_intel_4(),
            qdisc_mode: QdiscProofMode::Verified(512),
            eval: eval_fn,
            seen_qdiscs: Vec::new(),
            seen_sysctls: Vec::new(),
        };
        run_confirm(
            &harness,
            &plan,
            Some(&fit),
            &ConfirmOptions {
                shard,
                runner_arch: "X64".to_owned(),
                duration: Duration::from_secs(5),
                warmup: Duration::from_secs(1),
                replicates: 2,
                fixed_knee_rps: fixed_knees.clone(),
                out_path: Some(cf.clone()),
                ..ConfirmOptions::default()
            },
            &mut conf_exec,
        )
        .unwrap();
        confirm_files.push(cf);
    }

    let out_dir = dir.join("bundle");
    let mut emit_opts = EmitOptions::new(PipelineMode::Tune, "api-all9");
    emit_opts.confirm_files = confirm_files;
    emit_opts.fit_path = Some(fit_path);
    emit_opts.profile_path = Some(base_profile);
    emit_opts.out_dir = Some(out_dir.clone());
    emit_opts.host_caps = caps_with_bbr();
    let emitted = run_emit(&harness, &plan, &emit_opts).unwrap();

    assert!(emitted.report.overall_passed);
    assert!(emitted.report.coverage_gaps.is_empty());
    assert_eq!(
        emitted.report.per_class[&intel_class].verdict,
        ClassVerdict::Adopt
    );

    let conf = fs::read_to_string(out_dir.join("sysctl/99-api-all9.conf")).unwrap();
    for expected_key in [
        "net.core.default_qdisc =",
        "net.ipv4.tcp_congestion_control =",
        "net.ipv4.tcp_notsent_lowat =",
        "net.ipv4.tcp_slow_start_after_idle =",
        "net.ipv4.tcp_autocorking =",
        "net.core.netdev_max_backlog =",
        "net.core.netdev_budget =",
    ] {
        assert!(
            conf.contains(expected_key),
            "expected `{expected_key}` in 99-api-all9.conf:\n{conf}"
        );
    }
    assert!(!conf.contains("net.core.busy_poll = 50"));
    assert!(!conf.contains("net.core.busy_read = 50"));
    assert!(
        conf.contains("# busy_poll rejected:"),
        "99-api-all9.conf must annotate rejected busy_poll/busy_read CPU guard failure:\n{conf}"
    );
    assert!(
        conf.contains("peak p99"),
        "99-api-all9.conf must include §7.3 searched evidence comment:\n{conf}"
    );

    // Host-only searched sysctls must stay out of safe `k8s-sysctls.yaml` and land in `k8s-node-sysctls.yaml`.
    let safe_k8s = fs::read_to_string(out_dir.join("k8s-sysctls.yaml")).unwrap();
    assert!(!safe_k8s.contains("name: net.core.default_qdisc"));
    assert!(!safe_k8s.contains("name: net.core.netdev_max_backlog"));
    assert!(!safe_k8s.contains("name: net.core.netdev_budget"));
    let node_k8s = fs::read_to_string(out_dir.join("k8s-node-sysctls.yaml")).unwrap();
    assert!(node_k8s.contains("net.core.default_qdisc"));
    assert!(node_k8s.contains("net.core.netdev_max_backlog"));
    assert!(node_k8s.contains("net.core.netdev_budget"));

    let host_notes = fs::read_to_string(out_dir.join("host-notes.md")).unwrap();
    assert!(host_notes.contains("tc qdisc replace dev <nic> root"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn default_qdisc_counter_gating_fails_closed_in_tune_and_verify_modes() {
    let dir = temp_dir("qdisc-counter-gating");
    let base_profile = dir.join("base-profile.toml");
    write_base_profile(&base_profile);

    let toml = r#"
[target]
run = "./bin/ref-server"
ready = { tcp = "127.0.0.1:8080" }

[[workload]]
name = "http"
driver = "http1"
weight = 1.0
path = "/ping"

[[scenario]]
name = "lan"
netem = {}

[slo]
p99 = "100ms"

[objective]
equivalence_margin = { rel = "5%", abs = "500us" }
cpu_guard_idle = 1.05
aggregate = "minimax_regret"
alpha = 0.05
min_pairs = 4

[space.sysctl]
"net.core.default_qdisc" = ["fq"]
"net.ipv4.tcp_congestion_control" = ["bbr"]
"#;
    let harness = HarnessConfig::from_toml_str(toml).unwrap();
    let plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            service: Some("api-qdisc".to_owned()),
            run_id: "qdisc-gate-1".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            runner_arch: None,
            points: Some(1),
            seed: 1,
            profile_path: Some(base_profile.clone()),
            expected_connections: 1_000,
            min_shards_per_class: 1,
            top_k: 1,
            confirm_replicates: 4,
        },
    )
    .unwrap();
    let fixed_knees = BTreeMap::from([("lan".to_owned(), 1000.0)]);

    let explore_path = dir.join("trials-0-X64.jsonl");
    let mut exp_exec = SysctlSimExecutor {
        fp: fp_intel_4(),
        qdisc_mode: QdiscProofMode::Verified(256),
        eval: |_: &TrialRequest| (1.0, 6_500_000),
        seen_qdiscs: Vec::new(),
        seen_sysctls: Vec::new(),
    };
    run_explore_with_pruning(
        &harness,
        &plan,
        &ExploreOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            duration: Duration::from_secs(5),
            warmup: Duration::from_secs(1),
            fixed_knee_rps: fixed_knees.clone(),
            out_path: Some(explore_path.clone()),
            ..ExploreOptions::default()
        },
        &SuccessiveHalvingConfig::disabled(),
        &mut exp_exec,
    )
    .unwrap();
    let fit_path = dir.join("fit.json");
    let fit = run_fit(
        &harness,
        &plan,
        &FitOptions {
            trials_files: vec![explore_path],
            out_path: Some(fit_path.clone()),
            ..FitOptions::default()
        },
    )
    .unwrap();

    // Every unverified proof mode MUST fail closed in Tune mode without writing files!
    let bad_modes = [
        (
            "zero-pkts",
            QdiscProofMode::ZeroPackets {
                claimed_active: true,
            },
        ),
        ("inactive", QdiscProofMode::Inactive),
        (
            "wrong-kind",
            QdiscProofMode::WrongKind("noqueue".to_owned()),
        ),
        ("missing-proof", QdiscProofMode::MissingServerProof),
        ("missing-client-proof", QdiscProofMode::MissingClientProof),
        ("bad-client", QdiscProofMode::BadClientProof),
    ];
    for (label, mode) in bad_modes {
        let sub = dir.join(label);
        fs::create_dir_all(&sub).unwrap();
        let cf = sub.join("confirm-0-X64.jsonl");
        let mut conf_exec = SysctlSimExecutor {
            fp: fp_intel_4(),
            qdisc_mode: mode,
            eval: |_: &TrialRequest| (1.0, 6_500_000),
            seen_qdiscs: Vec::new(),
            seen_sysctls: Vec::new(),
        };
        run_confirm(
            &harness,
            &plan,
            Some(&fit),
            &ConfirmOptions {
                shard: 0,
                runner_arch: "X64".to_owned(),
                duration: Duration::from_secs(5),
                warmup: Duration::from_secs(1),
                replicates: 4,
                fixed_knee_rps: fixed_knees.clone(),
                out_path: Some(cf.clone()),
                ..ConfirmOptions::default()
            },
            &mut conf_exec,
        )
        .unwrap();

        let out_dir = sub.join("bundle");
        let mut emit_opts = EmitOptions::new(PipelineMode::Tune, "api-qdisc");
        emit_opts.confirm_files = vec![cf];
        emit_opts.fit_path = Some(fit_path.clone());
        emit_opts.profile_path = Some(base_profile.clone());
        emit_opts.out_dir = Some(out_dir.clone());
        emit_opts.host_caps = caps_with_bbr();
        let err = run_emit(&harness, &plan, &emit_opts).unwrap_err();
        assert!(
            matches!(err, PipelineError::InvalidInput { ref field, ref reason }
                if field == "coherence" && reason.contains("net.core.default_qdisc")),
            "case `{label}` must fail closed on unverified default_qdisc, got {err:?}"
        );
        assert!(
            !out_dir.join("sysctl/99-api-qdisc.conf").exists(),
            "case `{label}` must not write sysctl bundle on coherence failure"
        );
    }

    // Verified proof SUCCEEDS in Tune mode and writes a verifiable bundle.
    let ok_cf = dir.join("ok/confirm-0-X64.jsonl");
    fs::create_dir_all(ok_cf.parent().unwrap()).unwrap();
    let mut ok_exec = SysctlSimExecutor {
        fp: fp_intel_4(),
        qdisc_mode: QdiscProofMode::Verified(1_024),
        eval: |_: &TrialRequest| (1.0, 6_500_000),
        seen_qdiscs: Vec::new(),
        seen_sysctls: Vec::new(),
    };
    run_confirm(
        &harness,
        &plan,
        Some(&fit),
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            duration: Duration::from_secs(5),
            warmup: Duration::from_secs(1),
            replicates: 4,
            fixed_knee_rps: fixed_knees.clone(),
            out_path: Some(ok_cf.clone()),
            ..ConfirmOptions::default()
        },
        &mut ok_exec,
    )
    .unwrap();
    let ok_bundle = dir.join("ok/bundle");
    let mut ok_emit_opts = EmitOptions::new(PipelineMode::Tune, "api-qdisc");
    ok_emit_opts.confirm_files = vec![ok_cf];
    ok_emit_opts.fit_path = Some(fit_path);
    ok_emit_opts.profile_path = Some(base_profile);
    ok_emit_opts.out_dir = Some(ok_bundle.clone());
    ok_emit_opts.host_caps = caps_with_bbr();
    let ok_res = run_emit(&harness, &plan, &ok_emit_opts).unwrap();
    assert!(ok_res.report.overall_passed);
    let ok_conf = fs::read_to_string(ok_bundle.join("sysctl/99-api-qdisc.conf")).unwrap();
    assert!(ok_conf.contains("net.core.default_qdisc = fq"));

    // Now run VERIFY mode against the committed bundle:
    //   - With 0-packet OR server-only (`client_qdisc: None`) proof -> `CoherenceFailed`!
    //   - With verified server+client qdisc proof -> `Verified` and `overall_passed == true`!
    let verify_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            service: Some("api-qdisc".to_owned()),
            run_id: "qdisc-verify-1".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(ok_bundle.join("profile.toml")),
            expected_connections: 1_000,
            min_shards_per_class: 1,
            confirm_replicates: 4,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let intel_class = fp_intel_4().class_id();

    for (label, bad_mode) in [
        (
            "verify-bad-zero",
            QdiscProofMode::ZeroPackets {
                claimed_active: false,
            },
        ),
        ("verify-bad-server-only", QdiscProofMode::MissingClientProof),
    ] {
        let v_bad_cf = dir.join(format!("{label}/confirm-0-X64.jsonl"));
        fs::create_dir_all(v_bad_cf.parent().unwrap()).unwrap();
        let mut v_bad_exec = SysctlSimExecutor {
            fp: fp_intel_4(),
            qdisc_mode: bad_mode,
            eval: |_: &TrialRequest| (1.0, 7_000_000),
            seen_qdiscs: Vec::new(),
            seen_sysctls: Vec::new(),
        };
        run_confirm(
            &harness,
            &verify_plan,
            None,
            &ConfirmOptions {
                shard: 0,
                runner_arch: "X64".to_owned(),
                duration: Duration::from_secs(5),
                warmup: Duration::from_secs(1),
                replicates: 4,
                fixed_knee_rps: fixed_knees.clone(),
                profile_path: Some(ok_bundle.join("profile.toml")),
                out_path: Some(v_bad_cf.clone()),
                ..ConfirmOptions::default()
            },
            &mut v_bad_exec,
        )
        .unwrap();
        let mut v_bad_emit = EmitOptions::new(PipelineMode::Verify, "api-qdisc");
        v_bad_emit.confirm_files = vec![v_bad_cf];
        v_bad_emit.profile_path = Some(ok_bundle.join("profile.toml"));
        v_bad_emit.host_caps = caps_with_bbr();
        let v_bad_res = run_emit(&harness, &verify_plan, &v_bad_emit).unwrap();
        assert!(
            !v_bad_res.report.overall_passed,
            "verify case `{label}` must fail closed"
        );
        assert_eq!(
            v_bad_res.report.per_class[&intel_class].verdict,
            ClassVerdict::CoherenceFailed
        );
        assert!(
            v_bad_res.report.per_class[&intel_class]
                .coherence_errors
                .iter()
                .any(|e| e.contains("net.core.default_qdisc"))
        );
    }

    let v_ok_cf = dir.join("verify-ok/confirm-0-X64.jsonl");
    fs::create_dir_all(v_ok_cf.parent().unwrap()).unwrap();
    let mut v_ok_exec = SysctlSimExecutor {
        fp: fp_intel_4(),
        qdisc_mode: QdiscProofMode::Verified(512),
        eval: |_: &TrialRequest| (1.0, 7_000_000),
        seen_qdiscs: Vec::new(),
        seen_sysctls: Vec::new(),
    };
    run_confirm(
        &harness,
        &verify_plan,
        None,
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            duration: Duration::from_secs(5),
            warmup: Duration::from_secs(1),
            replicates: 4,
            fixed_knee_rps: fixed_knees,
            profile_path: Some(ok_bundle.join("profile.toml")),
            out_path: Some(v_ok_cf.clone()),
            ..ConfirmOptions::default()
        },
        &mut v_ok_exec,
    )
    .unwrap();
    let mut v_ok_emit = EmitOptions::new(PipelineMode::Verify, "api-qdisc");
    v_ok_emit.confirm_files = vec![v_ok_cf];
    v_ok_emit.profile_path = Some(ok_bundle.join("profile.toml"));
    v_ok_emit.host_caps = caps_with_bbr();
    let v_ok_res = run_emit(&harness, &verify_plan, &v_ok_emit).unwrap();
    assert!(v_ok_res.report.overall_passed);
    assert_eq!(
        v_ok_res.report.per_class[&intel_class].verdict,
        ClassVerdict::Verified
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn busy_poll_and_busy_read_gated_by_idle_cpu_guard_in_confirm_and_emit() {
    let dir = temp_dir("busy-poll-read-guard");
    let base_profile = dir.join("base-profile.toml");
    write_base_profile(&base_profile);

    let toml = r#"
[target]
run = "./bin/ref-server"
ready = { tcp = "127.0.0.1:8080" }

[[workload]]
name = "http"
driver = "http1"
weight = 1.0
path = "/ping"

[[scenario]]
name = "lan"
netem = {}

[slo]
p99 = "100ms"

[objective]
equivalence_margin = { rel = "5%", abs = "500us" }
cpu_guard_idle = 1.05
aggregate = "minimax_regret"
alpha = 0.05
min_pairs = 4

[space.sysctl]
"net.core.busy_poll" = [0, 50]
"net.core.busy_read" = [0, 50]
"#;
    let harness = HarnessConfig::from_toml_str(toml).unwrap();
    let fixed_knees = BTreeMap::from([("lan".to_owned(), 1000.0)]);
    let intel = fp_intel_4();
    let intel_class = intel.class_id();

    // Case A: busy_read=50 wins Peak p99 (-30%) but burns +36% idle CPU -> rejected!
    // busy_poll=0, busy_read=0 wins cleanly (-20% Peak p99, 1.00x idle CPU) and
    // companion 99-<svc>.conf records `# busy_poll rejected: ...`.
    let plan_a = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            service: Some("api-bp-a".to_owned()),
            run_id: "bp-case-a".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            runner_arch: None,
            points: Some(4),
            seed: 3,
            profile_path: Some(base_profile.clone()),
            expected_connections: 1_000,
            min_shards_per_class: 1,
            top_k: 4,
            confirm_replicates: 4,
        },
    )
    .unwrap();
    // Force both busy_read=50 and busy_poll=0/busy_read=0 through confirm so the
    // confirm-stage idle CPU guard itself is exercised directly.
    let exp_a = dir.join("a/trials-0-X64.jsonl");
    fs::create_dir_all(exp_a.parent().unwrap()).unwrap();
    let mut exp_exec_a = SysctlSimExecutor {
        fp: intel.clone(),
        qdisc_mode: QdiscProofMode::Verified(128),
        eval: |_: &TrialRequest| (1.0, 8_000_000),
        seen_qdiscs: Vec::new(),
        seen_sysctls: Vec::new(),
    };
    run_explore_with_pruning(
        &harness,
        &plan_a,
        &ExploreOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            duration: Duration::from_secs(5),
            warmup: Duration::from_secs(1),
            fixed_knee_rps: fixed_knees.clone(),
            out_path: Some(exp_a.clone()),
            ..ExploreOptions::default()
        },
        &SuccessiveHalvingConfig::disabled(),
        &mut exp_exec_a,
    )
    .unwrap();
    let fit_a_path = dir.join("a/fit.json");
    let fit_a = run_fit(
        &harness,
        &plan_a,
        &FitOptions {
            trials_files: vec![exp_a],
            out_path: Some(fit_a_path.clone()),
            ..FitOptions::default()
        },
    )
    .unwrap();

    let cf_a = dir.join("a/confirm-0-X64.jsonl");
    let mut conf_exec_a = SysctlSimExecutor {
        fp: intel.clone(),
        qdisc_mode: QdiscProofMode::Verified(256),
        eval: |req: &TrialRequest| {
            let bp = matches!(req.knobs.get("sysctl.net.core.busy_poll"), Some(KnobValue::Int(v)) if *v > 0);
            let br = matches!(req.knobs.get("sysctl.net.core.busy_read"), Some(KnobValue::Int(v)) if *v > 0);
            if bp || br {
                (1.36, 7_000_000)
            } else {
                (1.00, 8_000_000)
            }
        },
        seen_qdiscs: Vec::new(),
        seen_sysctls: Vec::new(),
    };
    run_confirm(
        &harness,
        &plan_a,
        Some(&fit_a),
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            duration: Duration::from_secs(5),
            warmup: Duration::from_secs(1),
            replicates: 4,
            fixed_knee_rps: fixed_knees.clone(),
            out_path: Some(cf_a.clone()),
            ..ConfirmOptions::default()
        },
        &mut conf_exec_a,
    )
    .unwrap();
    let bundle_a = dir.join("a/bundle");
    let mut emit_a = EmitOptions::new(PipelineMode::Tune, "api-bp-a");
    emit_a.confirm_files = vec![cf_a];
    emit_a.fit_path = Some(fit_a_path);
    emit_a.profile_path = Some(base_profile.clone());
    emit_a.out_dir = Some(bundle_a.clone());
    emit_a.host_caps = caps_with_bbr();
    let res_a = run_emit(&harness, &plan_a, &emit_a).unwrap();
    let cls_a = &res_a.report.per_class[&intel_class];
    assert_eq!(cls_a.verdict, ClassVerdict::Adopt);
    assert_eq!(
        cls_a.selected_knobs.get("sysctl.net.core.busy_poll"),
        Some(&KnobValue::Int(0))
    );
    assert_eq!(
        cls_a.selected_knobs.get("sysctl.net.core.busy_read"),
        Some(&KnobValue::Int(0))
    );
    assert!(
        cls_a.rejected.iter().any(|r| r
            .reasons
            .iter()
            .any(|m| m.to_ascii_lowercase().contains("cpu"))),
        "busy_poll/busy_read CPU guard rejection must be recorded in rejected: {:?}",
        cls_a.rejected
    );
    let conf_a = fs::read_to_string(bundle_a.join("sysctl/99-api-bp-a.conf")).unwrap();
    assert!(conf_a.contains("# busy_poll rejected:"));
    assert!(!conf_a.contains("net.core.busy_poll = 50"));
    assert!(!conf_a.contains("net.core.busy_read = 50"));

    // Case B: When busy_poll=50 & busy_read=50 genuinely PASS the idle CPU guard (1.01x <= 1.05x),
    // emit succeeds and places them into `99-<svc>.conf` and `k8s-node-sysctls.yaml` (host-only).
    let cf_b = dir.join("b/confirm-0-X64.jsonl");
    fs::create_dir_all(cf_b.parent().unwrap()).unwrap();
    let mut conf_exec_b = SysctlSimExecutor {
        fp: intel,
        qdisc_mode: QdiscProofMode::Verified(256),
        eval: |req: &TrialRequest| {
            let bp = matches!(
                req.knobs.get("sysctl.net.core.busy_poll"),
                Some(KnobValue::Int(50))
            );
            let br = matches!(
                req.knobs.get("sysctl.net.core.busy_read"),
                Some(KnobValue::Int(50))
            );
            if bp && br {
                (1.01, 6_500_000)
            } else {
                (1.00, 9_800_000)
            }
        },
        seen_qdiscs: Vec::new(),
        seen_sysctls: Vec::new(),
    };
    run_confirm(
        &harness,
        &plan_a,
        Some(&fit_a),
        &ConfirmOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            duration: Duration::from_secs(5),
            warmup: Duration::from_secs(1),
            replicates: 4,
            fixed_knee_rps: fixed_knees,
            out_path: Some(cf_b.clone()),
            ..ConfirmOptions::default()
        },
        &mut conf_exec_b,
    )
    .unwrap();
    let bundle_b = dir.join("b/bundle");
    let mut emit_b = EmitOptions::new(PipelineMode::Tune, "api-bp-a");
    emit_b.confirm_files = vec![cf_b];
    emit_b.fit_path = Some(dir.join("a/fit.json"));
    emit_b.profile_path = Some(base_profile);
    emit_b.out_dir = Some(bundle_b.clone());
    emit_b.host_caps = caps_with_bbr();
    let res_b = run_emit(&harness, &plan_a, &emit_b).unwrap();
    assert_eq!(
        res_b.report.per_class[&intel_class].verdict,
        ClassVerdict::Adopt
    );
    let conf_b = fs::read_to_string(bundle_b.join("sysctl/99-api-bp-a.conf")).unwrap();
    assert!(conf_b.contains("net.core.busy_poll = 50"));
    assert!(conf_b.contains("net.core.busy_read = 50"));
    let safe_k8s_b = fs::read_to_string(bundle_b.join("k8s-sysctls.yaml")).unwrap();
    assert!(!safe_k8s_b.contains("name: net.core.busy_poll"));
    assert!(!safe_k8s_b.contains("name: net.core.busy_read"));
    let node_k8s_b = fs::read_to_string(bundle_b.join("k8s-node-sysctls.yaml")).unwrap();
    assert!(node_k8s_b.contains("net.core.busy_poll"));
    assert!(node_k8s_b.contains("net.core.busy_read"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multi_class_strict_full_class_when_overrides_per_class_sysctls_and_coverage_gap_warnings() {
    let dir = temp_dir("multi-class-when-gaps");
    let base_profile = dir.join("base-profile.toml");
    write_base_profile(&base_profile);

    let toml = r#"
[target]
run = "./bin/ref-server"
ready = { tcp = "127.0.0.1:8080" }

[[workload]]
name = "quic"
driver = "quinn"
target = "10.200.2.2:4433"
weight = 1.0

[[scenario]]
name = "cross_region"
netem = { delay = "40ms", jitter = "2ms", loss = "0.02%", rate = "250Mbit" }

[slo]
p99 = "180ms"

[objective]
equivalence_margin = { rel = "5%", abs = "500us" }
cpu_guard_idle = 1.05
aggregate = "minimax_regret"
alpha = 0.05
min_pairs = 4

[space.tokio.main]
event_interval = [31, 61]

[space.quinn.public]
congestion = ["cubic", "bbr"]
receive_window = ["bdp * 2", "bdp * 4"]

[space.sysctl]
"net.core.default_qdisc" = ["fq", "fq_codel"]
"net.ipv4.tcp_notsent_lowat" = [65536, 131072]
"net.ipv4.tcp_slow_start_after_idle" = [0]
"#;
    let harness = HarnessConfig::from_toml_str(toml).unwrap();
    let fixed_knees = BTreeMap::from([("cross_region".to_owned(), 500.0)]);

    let intel = fp_intel_4();
    let amd = fp_amd_4();
    let gap_fp = HostFingerprint {
        cpu_vendor: Some("AuthenticAMD".to_owned()),
        cpu_model: Some("AMD EPYC 9V74".to_owned()),
        arch: "x86_64".to_owned(),
        cpus: 4,
        l3_cache: Some(ByteSize::from_bytes(32 * 1024 * 1024)),
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
        numa_nodes: Some(1),
    };
    let arm = fp_arm_4();
    let intel_class = intel.class_id();
    let amd_class = amd.class_id();
    let gap_class = gap_fp.class_id();

    let intel_win_knobs = BTreeMap::from([
        ("tokio.main.event_interval".to_owned(), KnobValue::Int(61)),
        (
            "quinn.public.congestion".to_owned(),
            KnobValue::String("bbr".to_owned()),
        ),
        (
            "quinn.public.receive_window".to_owned(),
            KnobValue::String("bdp * 4".to_owned()),
        ),
        (
            "sysctl.net.core.default_qdisc".to_owned(),
            KnobValue::String("fq".to_owned()),
        ),
        (
            "sysctl.net.ipv4.tcp_notsent_lowat".to_owned(),
            KnobValue::Int(65536),
        ),
        (
            "sysctl.net.ipv4.tcp_slow_start_after_idle".to_owned(),
            KnobValue::Int(0),
        ),
    ]);
    let amd_win_knobs = BTreeMap::from([
        ("tokio.main.event_interval".to_owned(), KnobValue::Int(31)),
        (
            "quinn.public.congestion".to_owned(),
            KnobValue::String("cubic".to_owned()),
        ),
        (
            "quinn.public.receive_window".to_owned(),
            KnobValue::String("bdp * 4".to_owned()),
        ),
        (
            "sysctl.net.core.default_qdisc".to_owned(),
            KnobValue::String("fq_codel".to_owned()),
        ),
        (
            "sysctl.net.ipv4.tcp_notsent_lowat".to_owned(),
            KnobValue::Int(131072),
        ),
        (
            "sysctl.net.ipv4.tcp_slow_start_after_idle".to_owned(),
            KnobValue::Int(0),
        ),
    ]);

    // -------------------------------------------------------------------------
    // Part A: 3 classes where Intel (3 shards) and AMD (3 shards) meet
    // `min_shards_per_class = 3`, while ARM64 only gets 2 shards (< 3 required)!
    // Zero missing shards so we isolate the `< 3` class coverage gap purely.
    // -------------------------------------------------------------------------
    let mut plan_gap = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            service: Some("api-mc-gap".to_owned()),
            run_id: "mc-gap-1".to_owned(),
            shards: 1,
            confirm_shards: Some(8),
            runners: vec!["ubuntu-24.04".to_owned()],
            runner_arch: None,
            points: Some(2),
            seed: 1,
            profile_path: Some(base_profile.clone()),
            expected_connections: 1_000,
            min_shards_per_class: 3,
            top_k: 2,
            confirm_replicates: 2,
        },
    )
    .unwrap();
    let planned_cands = vec![
        CandidateSpec {
            candidate_id: "cand-intel".to_owned(),
            knobs: intel_win_knobs.clone(),
        },
        CandidateSpec {
            candidate_id: "cand-amd".to_owned(),
            knobs: amd_win_knobs.clone(),
        },
    ];
    plan_gap.explore_shards[0].candidates = planned_cands.clone();

    let fit_gap = FitResult {
        schema_version: cargo_tokio_tune::pipeline::PIPELINE_SCHEMA_VERSION,
        run_id: plan_gap.run_id.clone(),
        mode: PipelineMode::Tune,
        ingested_files: vec!["trials-0-X64.jsonl".to_owned()],
        missing_shards: Vec::new(),
        coverage_gaps: Vec::new(),
        total_valid_trials: 24,
        total_discarded_trials: 0,
        per_class: BTreeMap::new(),
        global_top_k: planned_cands.clone(),
        surrogate_model: cargo_tokio_tune::pipeline::SurrogateKind::Hybrid,
        knob_importance: Vec::new(),
        surrogate_global_proposals: Vec::new(),
    };
    let fit_gap_path = dir.join("gap/fit.json");
    fs::create_dir_all(fit_gap_path.parent().unwrap()).unwrap();
    fit_gap.write_to_file(&fit_gap_path).unwrap();

    let mut gap_confirm_files = Vec::new();
    for shard in 0..8 {
        let (fp, prefer_id) = if shard < 3 {
            (intel.clone(), "cand-intel")
        } else if shard < 6 {
            (amd.clone(), "cand-amd")
        } else {
            (gap_fp.clone(), "cand-intel")
        };
        let cf = dir.join(format!("gap/confirm-{shard}-X64.jsonl"));
        let mut exec = SysctlSimExecutor {
            fp,
            qdisc_mode: QdiscProofMode::Verified(512),
            eval: move |req: &TrialRequest| {
                if req.candidate_id == prefer_id {
                    (1.0, 6_500_000)
                } else {
                    (1.0, 10_000_000)
                }
            },
            seen_qdiscs: Vec::new(),
            seen_sysctls: Vec::new(),
        };
        run_confirm(
            &harness,
            &plan_gap,
            Some(&fit_gap),
            &ConfirmOptions {
                shard,
                runner_arch: "X64".to_owned(),
                duration: Duration::from_secs(5),
                warmup: Duration::from_secs(1),
                replicates: 2,
                fixed_knee_rps: fixed_knees.clone(),
                out_path: Some(cf.clone()),
                ..ConfirmOptions::default()
            },
            &mut exec,
        )
        .unwrap();
        gap_confirm_files.push(cf);
    }

    let gap_bundle = dir.join("gap/bundle");
    let mut emit_gap = EmitOptions::new(PipelineMode::Tune, "api-mc-gap");
    emit_gap.confirm_files = gap_confirm_files;
    emit_gap.fit_path = Some(fit_gap_path);
    emit_gap.profile_path = Some(base_profile.clone());
    emit_gap.out_dir = Some(gap_bundle.clone());
    emit_gap.host_caps = caps_with_bbr();
    let res_gap = run_emit(&harness, &plan_gap, &emit_gap).unwrap();

    assert!(res_gap.report.missing_shards.is_empty());
    assert_eq!(
        res_gap.report.per_class[&intel_class].verdict,
        ClassVerdict::Adopt
    );
    assert_eq!(
        res_gap.report.per_class[&amd_class].verdict,
        ClassVerdict::Adopt
    );
    assert_eq!(
        res_gap.report.per_class[&gap_class].verdict,
        ClassVerdict::InsufficientCoverage
    );
    assert!(
        res_gap
            .report
            .coverage_gaps
            .iter()
            .any(|g| g.host_class == gap_class && g.observed == 2 && g.required == 3),
        "must report < 3 confirm runs coverage gap: {:?}",
        res_gap.report.coverage_gaps
    );

    // Both `report.md` and `summary --report` must prominently surface the coverage gap.
    let summary_md = render_report_summary_md(&res_gap.report, &ReportSummaryOptions::default());
    assert!(res_gap.report_markdown.contains(&gap_class));
    assert!(res_gap.report_markdown.contains("2"));
    assert!(summary_md.contains(&gap_class));
    assert!(summary_md.contains("Coverage gaps") || summary_md.contains("coverage"));

    // Strict full-class `[[...when]]` verification on emitted `profile.toml`:
    let emitted_gap = Profile::from_file(gap_bundle.join("profile.toml")).unwrap();
    let rt_when = &emitted_gap.runtime["main"].when;
    assert_eq!(
        rt_when.len(),
        2,
        "expected exact 2 adopting classes in runtime.main.when"
    );
    for ov in rt_when {
        assert!(
            ov.host_match.cpu_vendor.is_some(),
            "when must pin cpu_vendor"
        );
        assert!(ov.host_match.cpu_model.is_some(), "when must pin cpu_model");
        assert!(ov.host_match.arch.is_some(), "when must pin arch");
        assert!(ov.host_match.cpus.is_some(), "when must pin cpus");
    }
    for ov in &emitted_gap.quinn["public"].when {
        assert!(ov.host_match.cpu_vendor.is_some());
        assert!(ov.host_match.cpu_model.is_some());
        assert!(ov.host_match.arch.is_some());
        assert!(ov.host_match.cpus.is_some());
    }

    // Exact full-class resolution checks:
    let r_intel = emitted_gap.resolve(&intel).unwrap();
    assert_eq!(r_intel.runtime["main"].event_interval, Some(61));
    assert_eq!(
        r_intel.quinn["public"].congestion,
        Some(CongestionControl::Bbr)
    );

    let r_amd = emitted_gap.resolve(&amd).unwrap();
    assert_eq!(r_amd.runtime["main"].event_interval, Some(31));
    assert_eq!(
        r_amd.quinn["public"].congestion,
        Some(CongestionControl::Cubic)
    );

    // Coverage-gap class (`AMD EPYC 9V74`), unseen ARM64 arch, unseen Intel model,
    // and unseen AMD 8-vCPU count MUST all stay at defaults!
    for unseen in [&gap_fp, &arm, &fp_intel_other_model(), &fp_amd_8()] {
        let r = emitted_gap.resolve(unseen).unwrap();
        assert_eq!(
            r.runtime["main"].event_interval,
            None,
            "unconfirmed/unseen host `{}` must not match broader `when` override",
            unseen.class_id()
        );
        assert_eq!(r.quinn["public"].congestion, None);
    }

    // Per-class `sysctl/99-<svc>.<class>.conf` emitted for Intel & AMD, NOT for gap_class,
    // while base `99-<svc>.conf` preserves untouched OS defaults due to coverage gap!
    let base_gap_conf = fs::read_to_string(gap_bundle.join("sysctl/99-api-mc-gap.conf")).unwrap();
    assert!(!base_gap_conf.contains("net.core.default_qdisc ="));
    assert!(!base_gap_conf.contains("net.ipv4.tcp_notsent_lowat ="));

    let intel_conf =
        fs::read_to_string(gap_bundle.join(format!("sysctl/99-api-mc-gap.{intel_class}.conf")))
            .unwrap();
    assert!(intel_conf.contains("net.core.default_qdisc = fq"));
    assert!(intel_conf.contains("net.ipv4.tcp_notsent_lowat = 65536"));
    assert!(intel_conf.contains("net.ipv4.tcp_slow_start_after_idle = 0"));

    let amd_conf =
        fs::read_to_string(gap_bundle.join(format!("sysctl/99-api-mc-gap.{amd_class}.conf")))
            .unwrap();
    assert!(amd_conf.contains("net.core.default_qdisc = fq_codel"));
    assert!(amd_conf.contains("net.ipv4.tcp_notsent_lowat = 131072"));
    assert!(amd_conf.contains("net.ipv4.tcp_slow_start_after_idle = 0"));

    assert!(
        !gap_bundle
            .join(format!("sysctl/99-api-mc-gap.{gap_class}.conf"))
            .exists(),
        "coverage-gap class must not receive a companion sysctl file"
    );

    // -------------------------------------------------------------------------
    // Part B: Complete multi-class confirmation (Intel 3 shards + AMD 3 shards,
    // 0 coverage gaps): shared knobs (`receive_window = "bdp * 4"`,
    // `tcp_slow_start_after_idle = 0`) promote into base `profile.toml` and
    // base `99-<svc>.conf`, while divergent knobs stay in strict full-class
    // `[[...when]]` overrides and `99-<svc>.<class>.conf`!
    // -------------------------------------------------------------------------
    let mut plan_full = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            service: Some("api-mc-full".to_owned()),
            run_id: "mc-full-1".to_owned(),
            shards: 1,
            confirm_shards: Some(6),
            runners: vec!["ubuntu-24.04".to_owned()],
            runner_arch: None,
            points: Some(2),
            seed: 1,
            profile_path: Some(base_profile.clone()),
            expected_connections: 1_000,
            min_shards_per_class: 3,
            top_k: 2,
            confirm_replicates: 2,
        },
    )
    .unwrap();
    plan_full.explore_shards[0].candidates = planned_cands;
    let mut fit_full = fit_gap;
    fit_full.run_id = plan_full.run_id.clone();
    let fit_full_path = dir.join("full/fit.json");
    fs::create_dir_all(fit_full_path.parent().unwrap()).unwrap();
    fit_full.write_to_file(&fit_full_path).unwrap();

    let mut full_confirm_files = Vec::new();
    for shard in 0..6 {
        let (fp, prefer_id) = if shard < 3 {
            (intel.clone(), "cand-intel")
        } else {
            (amd.clone(), "cand-amd")
        };
        let cf = dir.join(format!("full/confirm-{shard}-X64.jsonl"));
        let mut exec = SysctlSimExecutor {
            fp,
            qdisc_mode: QdiscProofMode::Verified(512),
            eval: move |req: &TrialRequest| {
                if req.candidate_id == prefer_id {
                    (1.0, 6_500_000)
                } else {
                    (1.0, 10_000_000)
                }
            },
            seen_qdiscs: Vec::new(),
            seen_sysctls: Vec::new(),
        };
        run_confirm(
            &harness,
            &plan_full,
            Some(&fit_full),
            &ConfirmOptions {
                shard,
                runner_arch: "X64".to_owned(),
                duration: Duration::from_secs(5),
                warmup: Duration::from_secs(1),
                replicates: 2,
                fixed_knee_rps: fixed_knees.clone(),
                out_path: Some(cf.clone()),
                ..ConfirmOptions::default()
            },
            &mut exec,
        )
        .unwrap();
        full_confirm_files.push(cf);
    }

    let full_bundle = dir.join("full/bundle");
    let mut emit_full = EmitOptions::new(PipelineMode::Tune, "api-mc-full");
    emit_full.confirm_files = full_confirm_files;
    emit_full.fit_path = Some(fit_full_path);
    emit_full.profile_path = Some(base_profile);
    emit_full.out_dir = Some(full_bundle.clone());
    emit_full.host_caps = caps_with_bbr();
    let res_full = run_emit(&harness, &plan_full, &emit_full).unwrap();

    assert!(res_full.report.overall_passed);
    assert!(res_full.report.coverage_gaps.is_empty());

    let emitted_full = Profile::from_file(full_bundle.join("profile.toml")).unwrap();
    // Shared `receive_window = "bdp * 4"` promoted into base section:
    assert!(emitted_full.quinn["public"].receive_window.is_some());
    // Divergent `event_interval` (61 vs 31) stays strictly in full-class `[[runtime.main.when]]`:
    assert_eq!(emitted_full.runtime["main"].event_interval, None);
    assert_eq!(emitted_full.runtime["main"].when.len(), 2);
    for ov in &emitted_full.runtime["main"].when {
        assert!(ov.host_match.cpu_vendor.is_some());
        assert!(ov.host_match.cpu_model.is_some());
        assert!(ov.host_match.arch.is_some());
        assert!(ov.host_match.cpus.is_some());
    }

    // Shared `tcp_slow_start_after_idle = 0` promoted into base `99-<svc>.conf`,
    // while divergent `default_qdisc` & `tcp_notsent_lowat` live in per-class companions!
    let base_full_conf =
        fs::read_to_string(full_bundle.join("sysctl/99-api-mc-full.conf")).unwrap();
    assert!(base_full_conf.contains("net.ipv4.tcp_slow_start_after_idle = 0"));
    assert!(!base_full_conf.contains("net.core.default_qdisc ="));
    assert!(!base_full_conf.contains("net.ipv4.tcp_notsent_lowat ="));

    let intel_full_conf =
        fs::read_to_string(full_bundle.join(format!("sysctl/99-api-mc-full.{intel_class}.conf")))
            .unwrap();
    assert!(intel_full_conf.contains("net.core.default_qdisc = fq"));
    assert!(intel_full_conf.contains("net.ipv4.tcp_notsent_lowat = 65536"));

    let amd_full_conf =
        fs::read_to_string(full_bundle.join(format!("sysctl/99-api-mc-full.{amd_class}.conf")))
            .unwrap();
    assert!(amd_full_conf.contains("net.core.default_qdisc = fq_codel"));
    assert!(amd_full_conf.contains("net.ipv4.tcp_notsent_lowat = 131072"));

    let _ = fs::remove_dir_all(&dir);
}
