use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cargo_tokio_tune::cli::run_with_args;
use cargo_tokio_tune::harness_config::{HarnessConfig, KnobValue};
use cargo_tokio_tune::pipeline::{
    CandidateFitScore, CandidateSpec, ClassEmitReport, ClassFitSummary, ClassVerdict, EmitOptions,
    EmitReport, ExploreOptions, FitOptions, FitResult, KnobImportance, PIPELINE_SCHEMA_VERSION,
    PipelineError, PipelineMode, PlanOptions, ReportSummaryOptions, ScenarioEmitSummary,
    SuccessiveHalvingConfig, SurrogateConfig, SurrogateKind, SurrogateObservation,
    SurrogateProposal, TrialExecutor, TrialRequest, build_plan, build_plan_with_surrogate,
    canonical_knobs_key, compute_knob_effects, compute_knob_importance, render_report_summary_md,
    run_emit, run_explore_with_pruning, run_fit, run_fit_with_surrogate, run_surrogate_search_loop,
    sample_sobol_design, validate_knobs_in_space,
};
use cargo_tokio_tune::stats::{LatencyPercentiles, Regime, TrialRecord, TrialStatus};
use tokio_tune::{ByteSize, HostFingerprint, Profile};
use tokio_tune_probe::TransportCountersDelta;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("tt-p41-{label}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn mixed_harness() -> HarnessConfig {
    let raw = r#"
[target]
run = "./bin/ref-server"
ready = { tcp = "127.0.0.1:8080" }
server_cpus = "half"

[[workload]]
name = "quic"
driver = "quinn"
target = "10.200.2.2:4433"
weight = 0.5

[[workload]]
name = "grpc"
driver = "grpc"
target = "http://10.200.2.2:50051"
method = "api.V1/Get"
weight = 0.5

[[scenario]]
name = "lan"
netem = {}

[[scenario]]
name = "cross_region"
netem = { delay = "40ms", jitter = "2ms", loss = "0.02%", rate = "250Mbit" }

[slo]
p99 = "180ms"
max_error_rate = "1%"

[objective]
equivalence_margin = { rel = "5%", abs = "500us" }
cpu_guard_idle = 1.08
aggregate = "minimax_regret"
alpha = 0.05
min_pairs = 4

[space.tokio.main]
event_interval = { range = [7, 255], log = true }
max_io_events_per_tick = { range = [128, 4096], log = true }
disable_lifo_slot = [false, true]

[space.quinn.public]
congestion = ["cubic", "bbr", "new_reno"]
receive_window = ["bdp", "bdp * 2", "bdp * 4"]

[space.sysctl]
"net.ipv4.tcp_notsent_lowat" = { range = [4096, 262144], step = 4096 }
"net.core.busy_poll" = [0, 50]
"#;
    HarnessConfig::from_toml_str(raw).unwrap()
}

fn fp_amd() -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("AuthenticAMD".to_owned()),
        cpu_model: Some("AMD EPYC 7763".to_owned()),
        arch: "x86_64".to_owned(),
        cpus: 4,
        l3_cache: Some(ByteSize::from_bytes(32 * 1024 * 1024)),
        kernel: Some(semver::Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-azure".to_owned()),
        numa_nodes: Some(1),
    }
}

fn fp_intel() -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("GenuineIntel".to_owned()),
        cpu_model: Some("Intel Xeon 8370C".to_owned()),
        arch: "x86_64".to_owned(),
        cpus: 4,
        l3_cache: Some(ByteSize::from_bytes(48 * 1024 * 1024)),
        kernel: Some(semver::Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-azure".to_owned()),
        numa_nodes: Some(1),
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

/// Synthetic mixed-space benchmark objective with a sharp optimum in log-space,
/// strong categorical interactions, and a `busy_poll=50` idle CPU guard trap.
fn synthetic_mixed_objective(knobs: &BTreeMap<String, KnobValue>) -> (f64, bool) {
    let busy_poll = match knobs.get("sysctl.net.core.busy_poll") {
        Some(KnobValue::Int(v)) => *v,
        _ => 0,
    };
    let guards_passed = busy_poll == 0;

    let ev = match knobs.get("tokio.main.event_interval") {
        Some(KnobValue::Int(v)) => *v as f64,
        Some(KnobValue::Float(v)) => *v,
        _ => 61.0,
    };
    let io_ev = match knobs.get("tokio.main.max_io_events_per_tick") {
        Some(KnobValue::Int(v)) => *v as f64,
        Some(KnobValue::Float(v)) => *v,
        _ => 1024.0,
    };
    let lowat = match knobs.get("sysctl.net.ipv4.tcp_notsent_lowat") {
        Some(KnobValue::Int(v)) => *v as f64,
        Some(KnobValue::Float(v)) => *v,
        _ => 131_072.0,
    };
    let lifo = match knobs.get("tokio.main.disable_lifo_slot") {
        Some(KnobValue::Bool(b)) => *b,
        _ => false,
    };
    let cc = match knobs.get("quinn.public.congestion") {
        Some(KnobValue::String(s)) => s.as_str(),
        _ => "cubic",
    };
    let rwin = match knobs.get("quinn.public.receive_window") {
        Some(KnobValue::String(s)) => s.as_str(),
        _ => "bdp",
    };

    // Sharp optimum near:
    //   event_interval ~= 24 (log space)
    //   max_io_events_per_tick ~= 2048 (log space)
    //   tcp_notsent_lowat ~= 32768 (linear space)
    //   congestion = "bbr", receive_window = "bdp * 4", disable_lifo_slot = true
    let ev_term = ((ev.ln() - 24.0_f64.ln()) / 0.85).powi(2) * 0.45;
    let io_term = ((io_ev.ln() - 2048.0_f64.ln()) / 0.90).powi(2) * 0.30;
    let lowat_term = ((lowat - 32_768.0) / 120_000.0).powi(2) * 0.25;
    let cc_term = match cc {
        "bbr" => 0.0,
        "cubic" => 0.22,
        _ => 0.45,
    };
    let rwin_term = match rwin {
        "bdp * 4" => 0.0,
        "bdp * 2" => 0.18,
        _ => 0.50,
    };
    let lifo_term = if lifo { 0.0 } else { 0.06 };
    let loss = 0.55 + ev_term + io_term + lowat_term + cc_term + rwin_term + lifo_term;
    (loss, guards_passed)
}

#[test]
fn surrogate_hybrid_tpe_and_gp_beat_pure_sobol_on_mixed_log_continuous_and_categorical_objective() {
    let harness = mixed_harness();
    let seeds = [11u64, 29, 47, 73, 101];
    let budget = 36usize;
    let init_sobol = 10usize;

    let mut sobol_bests = Vec::new();
    let mut hybrid_bests = Vec::new();
    let mut gp_bests = Vec::new();
    let mut tpe_bests = Vec::new();

    for &seed in &seeds {
        // Pure Sobol baseline with identical evaluation budget.
        let sobol_pts = sample_sobol_design(&harness.space, budget, seed).unwrap();
        let sobol_best = sobol_pts
            .iter()
            .filter_map(|knobs| {
                let (loss, ok) = synthetic_mixed_objective(knobs);
                ok.then_some(loss)
            })
            .fold(f64::INFINITY, f64::min);
        sobol_bests.push(sobol_best);

        for (kind, acc) in [
            (SurrogateKind::Hybrid, &mut hybrid_bests),
            (SurrogateKind::GaussianProcess, &mut gp_bests),
            (SurrogateKind::Tpe, &mut tpe_bests),
        ] {
            let cfg = SurrogateConfig {
                kind,
                seed,
                ..SurrogateConfig::default()
            };
            let summary = run_surrogate_search_loop(
                &harness.space,
                budget,
                init_sobol,
                2,
                &cfg,
                synthetic_mixed_objective,
            )
            .unwrap();
            assert!(
                summary.best_guards_passed,
                "{kind} must converge to a guard-passing configuration"
            );
            assert_eq!(summary.observations.len(), budget);
            // Every proposed point must stay strictly inside `[space.*]`.
            for obs in &summary.observations {
                validate_knobs_in_space(&harness.space, &obs.knobs).unwrap();
            }
            // In the final 10 surrogate evaluations, the surrogate must steer
            // predominantly away from the guard-violating `busy_poll=50` trap.
            let late_feasible = summary.observations[budget - 10..]
                .iter()
                .filter(|o| o.guards_passed)
                .count();
            assert!(
                late_feasible >= 6,
                "{kind} seed={seed}: expected surrogate to avoid busy_poll=50 trap in late rounds, got only {late_feasible}/10 feasible"
            );
            acc.push(summary.best_loss);
        }
    }

    let mean = |xs: &[f64]| xs.iter().sum::<f64>() / (xs.len() as f64);
    let m_sobol = mean(&sobol_bests);
    let m_hybrid = mean(&hybrid_bests);
    let m_gp = mean(&gp_bests);
    let m_tpe = mean(&tpe_bests);

    assert!(
        m_hybrid < m_sobol - 0.08,
        "Hybrid surrogate mean best loss ({m_hybrid:.4}) should meaningfully beat pure Sobol ({m_sobol:.4})"
    );
    assert!(
        m_gp < m_sobol - 0.08,
        "GP surrogate mean best loss ({m_gp:.4}) should meaningfully beat pure Sobol ({m_sobol:.4})"
    );
    assert!(
        m_tpe < m_sobol - 0.05,
        "TPE surrogate mean best loss ({m_tpe:.4}) should meaningfully beat pure Sobol ({m_sobol:.4})"
    );
}

#[test]
fn variance_based_knob_importance_ranks_separable_response_surface_accurately() {
    // 4-knob separable response surface with unambiguous variance hierarchy:
    //   1. `quinn.public.receive_window` (dominant: amplitude 0.80)
    //   2. `tokio.main.event_interval` (medium, log-scaled: amplitude 0.30)
    //   3. `quinn.public.congestion` (small: amplitude 0.10)
    //   4. `tokio.main.disable_lifo_slot` (near-zero noise: amplitude 0.005)
    let raw = r#"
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
netem = { delay = "40ms", rate = "250Mbit" }

[slo]
p99 = "180ms"

[space.tokio.main]
event_interval = { range = [8, 256], log = true }
disable_lifo_slot = [false, true]

[space.quinn.public]
receive_window = ["bdp", "bdp * 2", "bdp * 4"]
congestion = ["cubic", "bbr", "new_reno"]
"#;
    let harness = HarnessConfig::from_toml_str(raw).unwrap();
    let pts = sample_sobol_design(&harness.space, 40, 7).unwrap();

    let observations: Vec<SurrogateObservation> = pts
        .into_iter()
        .map(|knobs| {
            let rwin = match knobs.get("quinn.public.receive_window") {
                Some(KnobValue::String(s)) if s == "bdp * 4" => 0.0,
                Some(KnobValue::String(s)) if s == "bdp * 2" => 0.40,
                _ => 0.80,
            };
            let ev = match knobs.get("tokio.main.event_interval") {
                Some(KnobValue::Int(v)) => *v as f64,
                _ => 64.0,
            };
            // Normalized linear in log2 space: log2(8)=3 .. log2(256)=8 -> [0, 1].
            let ev_u = ((ev.log2() - 3.0) / 5.0).clamp(0.0, 1.0);
            let ev_term = 0.30 * ev_u;

            let cc = match knobs.get("quinn.public.congestion") {
                Some(KnobValue::String(s)) if s == "bbr" => 0.0,
                Some(KnobValue::String(s)) if s == "cubic" => 0.05,
                _ => 0.10,
            };
            let lifo = match knobs.get("tokio.main.disable_lifo_slot") {
                Some(KnobValue::Bool(true)) => 0.0,
                _ => 0.005,
            };
            SurrogateObservation {
                knobs,
                loss: 0.50 + rwin + ev_term + cc + lifo,
                guards_passed: true,
            }
        })
        .collect();

    for kind in [
        SurrogateKind::Hybrid,
        SurrogateKind::GaussianProcess,
        SurrogateKind::Tpe,
    ] {
        let cfg = SurrogateConfig {
            kind,
            ..SurrogateConfig::default()
        };
        let imp = compute_knob_importance(&harness.space, &observations, &cfg);
        assert_eq!(imp.len(), 4, "{kind}: expected all 4 knobs ranked");

        let order: Vec<&str> = imp.iter().map(|i| i.knob.as_str()).collect();
        assert_eq!(
            order,
            vec![
                "quinn.public.receive_window",
                "tokio.main.event_interval",
                "quinn.public.congestion",
                "tokio.main.disable_lifo_slot",
            ],
            "{kind}: unexpected variance importance ranking: {imp:#?}"
        );

        let sum_frac: f64 = imp.iter().map(|i| i.variance_fraction).sum();
        assert!(
            (sum_frac - 1.0).abs() < 1e-6,
            "{kind}: variance fractions must sum to 1.0, got {sum_frac}"
        );
        assert!(
            imp[0].variance_fraction > 0.65,
            "{kind}: dominant knob should explain > 65% of variance, got {:.3}",
            imp[0].variance_fraction
        );
        assert!(
            imp[3].variance_fraction < 0.05,
            "{kind}: near-zero noise knob should explain < 5% of variance, got {:.3}",
            imp[3].variance_fraction
        );
        assert_eq!(
            imp[0].best_value,
            Some(KnobValue::String("bdp * 4".to_owned())),
            "{kind}: dominant knob best_value should identify `bdp * 4`"
        );
    }
}

struct PruningSimExecutor {
    fp: HostFingerprint,
    executed: Vec<(String, String, Regime, Duration)>,
    /// Map candidate_id -> (idle_cpu_mult, idle_p99_ns, mod_p99_ns, peak_p99_ns)
    profiles: BTreeMap<String, (f64, u64, u64, u64)>,
}

impl TrialExecutor for PruningSimExecutor {
    fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
        Ok(self.fp.clone())
    }

    fn execute_trial(
        &mut self,
        _harness: &HarnessConfig,
        req: &TrialRequest,
    ) -> Result<TrialRecord, PipelineError> {
        self.executed.push((
            req.candidate_id.clone(),
            req.scenario_name.clone(),
            req.regime,
            req.duration,
        ));
        let (cpu_mult, idle_p99, mod_p99, peak_p99) = if req.is_baseline {
            (1.0, 2_000_000, 2_500_000, 10_000_000)
        } else {
            self.profiles
                .get(&req.candidate_id)
                .copied()
                .unwrap_or((1.0, 2_000_000, 2_500_000, 9_500_000))
        };

        let p99_ns = match req.regime {
            Regime::Idle => idle_p99,
            Regime::Moderate => mod_p99,
            Regime::Peak => peak_p99,
            Regime::Overload | Regime::Knee => peak_p99 + 1_000_000,
        };
        let p50_ns = p99_ns / 2;
        let completed = (req.offered_rps * req.duration.as_secs_f64())
            .round()
            .max(1.0) as u64;
        let base_cpu_per_req = 0.0001;
        let cpu_secs = (completed as f64) * base_cpu_per_req * cpu_mult;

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
            offered_rps: req.offered_rps,
            pair_index: req.pair_index,
            ab_order: req.ab_order,
            knobs: req.knobs.clone(),
            latency: LatencyPercentiles {
                p50_ns,
                p90_ns: (p99_ns * 8) / 10,
                p95_ns: (p99_ns * 9) / 10,
                p99_ns,
                p999_ns: p99_ns + 200_000,
                max_ns: p99_ns + 500_000,
            },
            goodput_rps: req.offered_rps,
            completed_requests: completed,
            error_rate: 0.0,
            server_cpu_secs: Some(cpu_secs),
            server_netns: clean_netns(),
            client_netns: clean_netns(),
            server_qdisc: Some(cargo_tokio_tune::stats::TrialQdiscProof {
                qdisc: req.qdisc.clone(),
                verified_active: true,
                observed_packets: completed,
            }),
            client_qdisc: Some(cargo_tokio_tune::stats::TrialQdiscProof {
                qdisc: req.qdisc.clone(),
                verified_active: true,
                observed_packets: completed,
            }),
            ebpf_cid_evidence: None,
            host_steal_pct: Some(0.0),
            status: TrialStatus::Valid,
            timestamp_unix_ms: 1_700_000_000_000,
        })
    }
}

#[test]
fn explore_early_pruning_and_successive_halving_prune_doomed_candidates_and_preserve_fit_reasons() {
    let harness = mixed_harness();
    let dir = temp_dir("early-prune-halving");
    let plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            service: Some("ref-server".to_owned()),
            run_id: "prune-test-1".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            runner_arch: None,
            points: Some(5),
            seed: 42,
            profile_path: None,
            expected_connections: 1_000,
            min_shards_per_class: 1,
            top_k: 2,
            confirm_replicates: 4,
        },
    )
    .unwrap();
    let cands: Vec<String> = plan.explore_shards[0]
        .candidates
        .iter()
        .map(|c| c.candidate_id.clone())
        .collect();
    assert_eq!(cands.len(), 5);

    // Case A: Guard-based early pruning (`guards_only`):
    //   - cand-000: violates Idle CPU guard (1.38x > 1.08x) -> pruned after Idle (skips Mod/Peak/Overload).
    //   - cand-001: passes Idle, violates Moderate p99 (5.0ms vs 2.5ms) -> pruned after Moderate (skips Peak/Overload).
    //   - cand-002..004: healthy with distinct Peak p99s (7.0ms, 8.2ms, 11.5ms).
    let mut profiles = BTreeMap::new();
    profiles.insert(cands[0].clone(), (1.38, 2_000_000, 2_500_000, 6_000_000));
    profiles.insert(cands[1].clone(), (1.00, 2_000_000, 5_000_000, 6_500_000));
    profiles.insert(cands[2].clone(), (1.01, 2_000_000, 2_450_000, 7_000_000));
    profiles.insert(cands[3].clone(), (1.00, 2_000_000, 2_500_000, 8_200_000));
    profiles.insert(cands[4].clone(), (1.02, 2_000_000, 2_550_000, 11_500_000));

    let trials_a = dir.join("trials-0-X64.jsonl");
    let mut exec_a = PruningSimExecutor {
        fp: fp_amd(),
        executed: Vec::new(),
        profiles: profiles.clone(),
    };
    let fixed_knees = BTreeMap::from([
        ("lan".to_owned(), 1000.0),
        ("cross_region".to_owned(), 500.0),
    ]);
    let exp_opts_a = ExploreOptions {
        shard: 0,
        runner_arch: "X64".to_owned(),
        duration: Duration::from_secs(8),
        warmup: Duration::from_secs(2),
        fixed_knee_rps: fixed_knees.clone(),
        out_path: Some(trials_a.clone()),
        ..ExploreOptions::default()
    };
    let out_a = run_explore_with_pruning(
        &harness,
        &plan,
        &exp_opts_a,
        &SuccessiveHalvingConfig::guards_only(),
        &mut exec_a,
    )
    .unwrap();

    // cand-000 must NEVER execute Moderate/Peak/Overload; cand-001 must NEVER execute Peak/Overload.
    assert!(
        exec_a
            .executed
            .iter()
            .filter(|(id, _, _, _)| id == &cands[0])
            .all(|(_, _, reg, _)| *reg == Regime::Idle),
        "idle-CPU-failing candidate must be pruned immediately after Idle"
    );
    assert!(
        exec_a
            .executed
            .iter()
            .filter(|(id, _, _, _)| id == &cands[1])
            .all(|(_, _, reg, _)| matches!(reg, Regime::Idle | Regime::Moderate)),
        "moderate-latency-failing candidate must be pruned immediately after Moderate"
    );
    // 3 skipped for cand-000 + 2 skipped for cand-001 across 2 scenarios = 10 trials saved.
    assert_eq!(out_a.trials_saved_by_pruning, 10);
    assert_eq!(out_a.pruned.len(), 4);

    // `fit` must record authentic CPU & Moderate latency guard failures in `rejected`,
    // rank cand-002 #1 in `top_k`, and emit validated surrogate proposals + knob importance.
    let fit_a = run_fit(
        &harness,
        &plan,
        &FitOptions {
            trials_files: vec![trials_a],
            ..FitOptions::default()
        },
    )
    .unwrap();
    let cls_fit = fit_a.per_class.get(&fp_amd().class_id()).unwrap();
    assert_eq!(cls_fit.top_k[0].candidate.candidate_id, cands[2]);
    let rej_cpu = cls_fit
        .rejected
        .iter()
        .find(|r| r.candidate_id == cands[0])
        .expect("cand-000 must appear in rejected");
    assert!(
        rej_cpu
            .reasons
            .iter()
            .any(|r| r.contains("CPU/req") || r.contains("cpu")),
        "expected idle CPU guard reason for cand-000, got {:?}",
        rej_cpu.reasons
    );
    let rej_mod = cls_fit
        .rejected
        .iter()
        .find(|r| r.candidate_id == cands[1])
        .expect("cand-001 must appear in rejected");
    assert!(
        rej_mod
            .reasons
            .iter()
            .any(|r| r.contains("Moderate") && r.contains("p99")),
        "expected Moderate p99 regression reason for cand-001, got {:?}",
        rej_mod.reasons
    );
    assert!(
        !cls_fit.surrogate_proposals.is_empty(),
        "fit must generate surrogate proposals"
    );
    for prop in &cls_fit.surrogate_proposals {
        validate_knobs_in_space(&harness.space, &prop.candidate.knobs).unwrap();
    }

    // Case B: 2-rung successive halving (`eta = 2`):
    // Rung 0 runs at 4s (half of 8s), skips Overload, prunes cand-000 (Idle CPU) and
    // cand-001 (Moderate p99), then keeps top ceil(3/2)=2 (cand-002 & cand-003) and
    // prunes cand-004 (11.5ms) before full-duration 8s rung 1!
    let trials_b = dir.join("halving/trials-0-X64.jsonl");
    fs::create_dir_all(trials_b.parent().unwrap()).unwrap();
    let mut exec_b = PruningSimExecutor {
        fp: fp_amd(),
        executed: Vec::new(),
        profiles,
    };
    let exp_opts_b = ExploreOptions {
        shard: 0,
        runner_arch: "X64".to_owned(),
        duration: Duration::from_secs(8),
        warmup: Duration::from_secs(2),
        fixed_knee_rps: fixed_knees,
        out_path: Some(trials_b.clone()),
        ..ExploreOptions::default()
    };
    let out_b = run_explore_with_pruning(
        &harness,
        &plan,
        &exp_opts_b,
        &SuccessiveHalvingConfig::with_rungs(2, 2),
        &mut exec_b,
    )
    .unwrap();

    // Rung 0 trials ran at 4s; cand-004 never ran at full 8s duration or Overload!
    assert!(
        exec_b
            .executed
            .iter()
            .any(|(id, _, _, dur)| id == &cands[2] && *dur == Duration::from_secs(4)),
        "rung 0 must execute at halved duration (4s)"
    );
    assert!(
        exec_b
            .executed
            .iter()
            .any(|(id, _, reg, dur)| id == &cands[2]
                && *reg == Regime::Overload
                && *dur == Duration::from_secs(8)),
        "promoted winner cand-002 must complete full-duration 8s rung 1 including Overload"
    );
    assert!(
        exec_b
            .executed
            .iter()
            .filter(|(id, _, _, _)| id == &cands[4])
            .all(|(_, _, reg, dur)| *reg != Regime::Overload && *dur == Duration::from_secs(4)),
        "lower-ranked cand-004 must be pruned after rung 0 before full 8s rung 1"
    );
    assert!(
        out_b.trials_saved_by_pruning >= 14,
        "expected >= 14 trials saved across guard + halving pruning, got {}",
        out_b.trials_saved_by_pruning
    );

    let fit_b = run_fit_with_surrogate(
        &harness,
        &plan,
        &FitOptions {
            trials_files: vec![trials_b],
            ..FitOptions::default()
        },
        &SurrogateConfig {
            kind: SurrogateKind::GaussianProcess,
            num_proposals: 3,
            ..SurrogateConfig::default()
        },
    )
    .unwrap();
    assert_eq!(fit_b.surrogate_model, SurrogateKind::GaussianProcess);
    let cls_b = fit_b.per_class.get(&fp_amd().class_id()).unwrap();
    assert_eq!(cls_b.top_k.len(), 2);
    assert_eq!(cls_b.top_k[0].candidate.candidate_id, cands[2]);
    assert_eq!(cls_b.top_k[1].candidate.candidate_id, cands[3]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multi_round_plan_from_fit_security_bounds_and_summary_sensitivity_table() {
    let harness = mixed_harness();
    let dir = temp_dir("plan-from-fit-summary");
    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(
        &cfg_path,
        r#"
[target]
run = "./bin/ref-server"
ready = { tcp = "127.0.0.1:8080" }

[[workload]]
name = "quic"
driver = "quinn"
target = "10.200.2.2:4433"
weight = 1.0

[[scenario]]
name = "lan"
netem = {}

[slo]
p99 = "180ms"

[space.tokio.main]
event_interval = { range = [7, 255], log = true }
disable_lifo_slot = [false, true]

[space.quinn.public]
congestion = ["cubic", "bbr", "new_reno"]
receive_window = ["bdp", "bdp * 2", "bdp * 4"]
"#,
    )
    .unwrap();
    let small_harness = HarnessConfig::from_file(&cfg_path).unwrap();

    // Build a synthetic FitResult with variance-based knob importance showing
    // `quinn.public.receive_window` dominant on both classes and
    // `tokio.main.event_interval` impactful on AMD only.
    let intel = fp_intel();
    let amd = fp_amd();
    let intel_id = intel.class_id();
    let amd_id = amd.class_id();

    let valid_proposal = SurrogateProposal {
        candidate: CandidateSpec {
            candidate_id: "surr-00".to_owned(),
            knobs: BTreeMap::from([
                ("tokio.main.event_interval".to_owned(), KnobValue::Int(31)),
                (
                    "tokio.main.disable_lifo_slot".to_owned(),
                    KnobValue::Bool(true),
                ),
                (
                    "quinn.public.congestion".to_owned(),
                    KnobValue::String("bbr".to_owned()),
                ),
                (
                    "quinn.public.receive_window".to_owned(),
                    KnobValue::String("bdp * 4".to_owned()),
                ),
            ]),
        },
        predicted_loss: Some(0.62),
        predicted_std: Some(0.04),
        acquisition_score: 0.91,
        model: SurrogateKind::Hybrid,
    };

    let mut per_class = BTreeMap::new();
    per_class.insert(
        intel_id.clone(),
        ClassFitSummary {
            host_class: intel_id.clone(),
            host_fingerprint: intel.clone(),
            shards_observed: vec!["shard-0-X64".to_owned()],
            valid_trials: 24,
            discarded_trials: 0,
            top_k: vec![CandidateFitScore {
                candidate: valid_proposal.candidate.clone(),
                max_regret: 0.0,
                mean_loss: 0.70,
                scenario_loss: BTreeMap::from([("lan".to_owned(), 0.70)]),
                valid_trials: 8,
            }],
            rejected: Vec::new(),
            knob_importance: vec![
                KnobImportance {
                    knob: "quinn.public.receive_window".to_owned(),
                    variance_fraction: 0.85,
                    effect_span: 0.42,
                    best_value: Some(KnobValue::String("bdp * 4".to_owned())),
                    sample_count: 16,
                },
                KnobImportance {
                    knob: "quinn.public.congestion".to_owned(),
                    variance_fraction: 0.145,
                    effect_span: 0.12,
                    best_value: Some(KnobValue::String("bbr".to_owned())),
                    sample_count: 16,
                },
                KnobImportance {
                    knob: "tokio.main.disable_lifo_slot".to_owned(),
                    variance_fraction: 0.005,
                    effect_span: 0.01,
                    best_value: Some(KnobValue::Bool(true)),
                    sample_count: 16,
                },
            ],
            surrogate_proposals: vec![valid_proposal.clone()],
        },
    );
    per_class.insert(
        amd_id.clone(),
        ClassFitSummary {
            host_class: amd_id.clone(),
            host_fingerprint: amd.clone(),
            shards_observed: vec!["shard-1-X64".to_owned()],
            valid_trials: 24,
            discarded_trials: 0,
            top_k: vec![CandidateFitScore {
                candidate: valid_proposal.candidate.clone(),
                max_regret: 0.0,
                mean_loss: 0.71,
                scenario_loss: BTreeMap::from([("lan".to_owned(), 0.71)]),
                valid_trials: 8,
            }],
            rejected: Vec::new(),
            knob_importance: vec![
                KnobImportance {
                    knob: "quinn.public.receive_window".to_owned(),
                    variance_fraction: 0.60,
                    effect_span: 0.35,
                    best_value: Some(KnobValue::String("bdp * 4".to_owned())),
                    sample_count: 16,
                },
                KnobImportance {
                    knob: "tokio.main.event_interval".to_owned(),
                    variance_fraction: 0.30,
                    effect_span: 0.20,
                    best_value: Some(KnobValue::Int(31)),
                    sample_count: 16,
                },
                KnobImportance {
                    knob: "quinn.public.congestion".to_owned(),
                    variance_fraction: 0.10,
                    effect_span: 0.08,
                    best_value: Some(KnobValue::String("bbr".to_owned())),
                    sample_count: 16,
                },
            ],
            surrogate_proposals: Vec::new(),
        },
    );

    let fit = FitResult {
        schema_version: PIPELINE_SCHEMA_VERSION,
        run_id: "r1".to_owned(),
        mode: PipelineMode::Tune,
        ingested_files: vec!["trials-0-X64.jsonl".to_owned()],
        missing_shards: Vec::new(),
        coverage_gaps: Vec::new(),
        total_valid_trials: 48,
        total_discarded_trials: 0,
        per_class,
        global_top_k: vec![valid_proposal.candidate.clone()],
        surrogate_model: SurrogateKind::Hybrid,
        knob_importance: vec![KnobImportance {
            knob: "quinn.public.receive_window".to_owned(),
            variance_fraction: 0.72,
            effect_span: 0.38,
            best_value: Some(KnobValue::String("bdp * 4".to_owned())),
            sample_count: 32,
        }],
        surrogate_global_proposals: vec![valid_proposal.clone()],
    };

    // 1. `compute_knob_effects` and `render_report_summary_md` reflect variance
    //    importance ordering, single-class `(AMD only)` scope note, and the
    //    collapsible Knob sensitivity table.
    let report = EmitReport {
        schema_version: PIPELINE_SCHEMA_VERSION,
        run_id: "r1".to_owned(),
        mode: PipelineMode::Tune,
        service: "ref-server".to_owned(),
        git_rev: Some("abc1234".to_owned()),
        workflow_run: None,
        overall_passed: true,
        missing_shards: Vec::new(),
        coverage_gaps: Vec::new(),
        per_class: BTreeMap::from([
            (
                intel_id.clone(),
                ClassEmitReport {
                    host_class: intel_id.clone(),
                    host_fingerprint: intel,
                    shards_observed: vec!["shard-0-X64".to_owned()],
                    shards_with_complete_pairs: vec!["shard-0-X64".to_owned()],
                    valid_pairs: 4,
                    discarded_trials: 0,
                    verdict: ClassVerdict::Adopt,
                    selected_candidate_id: "cand-000".to_owned(),
                    selected_knobs: valid_proposal.candidate.knobs.clone(),
                    scenarios: vec![ScenarioEmitSummary {
                        scenario: "lan".to_owned(),
                        guards_passed: true,
                        baseline_peak_p99_ns: Some(10_000_000.0),
                        candidate_peak_p99_ns: Some(7_000_000.0),
                        peak_p99_rel_change: Some(-0.30),
                        peak_p99_significantly_better: true,
                        peak_p99_significantly_worse: false,
                        baseline_knee_rps: None,
                        candidate_knee_rps: None,
                        knee_rel_change: None,
                        knee_significantly_better: false,
                        knee_significantly_worse: false,
                        low_load_equivalent: true,
                        regimes: Vec::new(),
                        failure_reasons: Vec::new(),
                    }],
                    rejected: Vec::new(),
                    coherence_warnings: Vec::new(),
                    coherence_errors: Vec::new(),
                },
            ),
            (
                amd_id.clone(),
                ClassEmitReport {
                    host_class: amd_id.clone(),
                    host_fingerprint: amd,
                    shards_observed: vec!["shard-1-X64".to_owned()],
                    shards_with_complete_pairs: vec!["shard-1-X64".to_owned()],
                    valid_pairs: 4,
                    discarded_trials: 0,
                    verdict: ClassVerdict::Adopt,
                    selected_candidate_id: "cand-000".to_owned(),
                    selected_knobs: valid_proposal.candidate.knobs.clone(),
                    scenarios: Vec::new(),
                    rejected: Vec::new(),
                    coherence_warnings: Vec::new(),
                    coherence_errors: Vec::new(),
                },
            ),
        ]),
        written_files: Vec::new(),
        ingested_files: Vec::new(),
        tune_bundle: None,
        realpath_validation: None,
        notes: Vec::new(),
    };

    let effects = compute_knob_effects(&report, Some(&fit));
    assert_eq!(effects[0].knob, "quinn.public.receive_window");
    assert_eq!(effects[0].bars, 5);
    let ev_eff = effects
        .iter()
        .find(|e| e.knob == "tokio.main.event_interval")
        .expect("event_interval must appear in top knob effects");
    assert_eq!(ev_eff.scope_note.as_deref(), Some("AMD only"));
    // Noise knob (`variance_fraction = 0.005 < 0.01`) must not be artificially
    // inflated by `selected_knobs` fallback when variance importance is present.
    assert!(
        !effects
            .iter()
            .any(|e| e.knob == "tokio.main.disable_lifo_slot"),
        "negligible noise knob must not appear when variance importance is present"
    );

    let md = render_report_summary_md(
        &report,
        &ReportSummaryOptions {
            fit: Some(&fit),
            ..ReportSummaryOptions::default()
        },
    );
    assert!(md.contains("**Top knob effects:**"));
    assert!(md.contains("`tokio.main.event_interval`"));
    assert!(md.contains("(AMD only)"));
    assert!(
        md.contains("<details><summary>Knob sensitivity (variance importance · hybrid)</summary>")
    );
    assert!(md.contains("85.0%"));
    assert!(md.contains("`bdp * 4`"));

    // 2. Round 2 `build_plan_with_surrogate` seeds the validated surrogate
    //    proposal first and pads remaining points with Sobol.
    let plan2 = build_plan_with_surrogate(
        &small_harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            service: Some("ref-server".to_owned()),
            run_id: "r2".to_owned(),
            shards: 2,
            confirm_shards: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            runner_arch: None,
            points: Some(6),
            seed: 9,
            profile_path: None,
            expected_connections: 1_000,
            min_shards_per_class: 1,
            top_k: 2,
            confirm_replicates: 4,
        },
        &fit,
    )
    .unwrap();
    let planned_keys: BTreeSet<String> = plan2
        .explore_shards
        .iter()
        .flat_map(|s| s.candidates.iter())
        .map(|c| canonical_knobs_key(&c.knobs))
        .collect();
    assert_eq!(planned_keys.len(), 6);
    assert!(
        planned_keys.contains(&canonical_knobs_key(&valid_proposal.candidate.knobs)),
        "plan --from-fit must include the prior fit's surrogate proposal"
    );

    // 3. Security invariant: tampered out-of-range or undeclared surrogate
    //    proposals in fit.json MUST fail closed!
    let mut bad_fit_range = fit.clone();
    bad_fit_range.surrogate_global_proposals[0]
        .candidate
        .knobs
        .insert("tokio.main.event_interval".to_owned(), KnobValue::Int(9999));
    let err_range = build_plan_with_surrogate(
        &small_harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r2-bad".to_owned(),
            shards: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            points: Some(4),
            ..PlanOptions::default()
        },
        &bad_fit_range,
    )
    .unwrap_err();
    assert!(
        matches!(err_range, PipelineError::Integrity { .. }),
        "out-of-range surrogate proposal must fail closed with Integrity, got {err_range:?}"
    );

    let mut bad_fit_unknown = fit.clone();
    bad_fit_unknown.surrogate_global_proposals[0]
        .candidate
        .knobs
        .insert(
            "sysctl.net.core.rmem_max".to_owned(),
            KnobValue::Int(16_777_216),
        );
    let err_unknown = build_plan_with_surrogate(
        &small_harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r2-bad2".to_owned(),
            shards: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            points: Some(4),
            ..PlanOptions::default()
        },
        &bad_fit_unknown,
    )
    .unwrap_err();
    assert!(
        matches!(err_unknown, PipelineError::Integrity { .. }),
        "undeclared/derived sysctl in surrogate proposal must fail closed, got {err_unknown:?}"
    );

    let mut bad_fit_partial = fit.clone();
    bad_fit_partial.surrogate_global_proposals[0]
        .candidate
        .knobs
        .remove("tokio.main.event_interval");
    let err_partial = build_plan_with_surrogate(
        &small_harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "r2-bad3".to_owned(),
            shards: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            points: Some(4),
            ..PlanOptions::default()
        },
        &bad_fit_partial,
    )
    .unwrap_err();
    assert!(
        matches!(err_partial, PipelineError::Integrity { .. }),
        "incomplete/partial surrogate proposal must fail closed, got {err_partial:?}"
    );

    // 4. CLI flags (`plan --from-fit`, `explore --early-prune --halving-rungs 2`,
    //    invalid halving args rejected).
    let fit_path = dir.join("fit.json");
    fit.write_to_file(&fit_path).unwrap();
    let plan2_path = dir.join("plan2.json");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "plan",
            "--config",
            cfg_path.to_str().unwrap(),
            "--mode",
            "tune",
            "--run-id",
            "cli-r2",
            "--shards",
            "1",
            "--points",
            "4",
            "--runner",
            "ubuntu-24.04",
            "--from-fit",
            fit_path.to_str().unwrap(),
            "--out",
            plan2_path.to_str().unwrap(),
        ],
        &mut stdout,
        &mut stderr,
    )
    .unwrap();
    assert!(plan2_path.exists());

    stdout.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "explore",
            "--config",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan2_path.to_str().unwrap(),
            "--shard",
            "0",
            "--runner-arch",
            "X64",
            "--early-prune",
            "--halving-rungs",
            "2",
            "--halving-eta",
            "2",
            "--dry-run",
        ],
        &mut stdout,
        &mut stderr,
    )
    .unwrap();
    let dry_json: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(dry_json["early_prune"], true);
    assert_eq!(dry_json["halving_rungs"], 2);
    assert_eq!(dry_json["halving_eta"], 2);

    // Invalid `--halving-eta 1` with `--halving-rungs 2` must fail fast.
    let bad_halving = run_with_args(
        [
            "cargo-tokio-tune",
            "explore",
            "--config",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan2_path.to_str().unwrap(),
            "--shard",
            "0",
            "--runner-arch",
            "X64",
            "--halving-rungs",
            "2",
            "--halving-eta",
            "1",
            "--dry-run",
        ],
        &mut Vec::new(),
        &mut Vec::new(),
    );
    assert!(bad_halving.is_err());

    // `run_emit` in verify mode still ignores fit / verifies cleanly (sanity check).
    let profile_path = dir.join("profile.toml");
    fs::write(&profile_path, "schema_version = 2\n").unwrap();
    let _ = Profile::from_file(&profile_path).unwrap();
    let verify_plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "v1".to_owned(),
            shards: 1,
            runners: vec!["ubuntu-24.04".to_owned()],
            profile_path: Some(profile_path.clone()),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert!(
        run_emit(
            &harness,
            &verify_plan,
            &EmitOptions {
                fit_path: Some(fit_path),
                ..EmitOptions::new(PipelineMode::Verify, "ref-server")
            }
        )
        .is_err()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn successive_halving_runner_up_keeps_observed_loss_in_surrogate_without_relaxing_top_k() {
    let dir = temp_dir("halving-runnerup-surrogate");
    let harness_toml = r#"
[target]
run = "./ref-server"
ready = { tcp = "127.0.0.1:8080" }

[[workload]]
name = "h2"
driver = "grpc"
target = "10.200.2.2:50051"
method = "echo.Echo/Say"
weight = 1.0

[[scenario]]
name = "lan"
netem = {}

[slo]
p99 = "250ms"

[objective]
cpu_guard_idle = 1.08

[space.tokio.main]
event_interval = [15, 31, 61, 127, 255]
max_io_events_per_tick = [256, 512, 1024, 2048]
"#;
    let harness = HarnessConfig::from_toml_str(harness_toml).unwrap();
    let plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            service: Some("ref-server".to_owned()),
            run_id: "halving-runnerup-1".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            runner_arch: None,
            points: Some(6),
            seed: 42,
            profile_path: None,
            expected_connections: 1_000,
            min_shards_per_class: 1,
            top_k: 3,
            confirm_replicates: 4,
        },
    )
    .unwrap();
    let cands = &plan.explore_shards[0].candidates;
    assert_eq!(cands.len(), 6);

    // 1 winner (promoted to Overload, 6.0ms), 4 guard-passing runner-ups (NOT promoted
    // to Overload due to halving budget: 6.4ms, 7.2ms, 9.5ms, 10.8ms), and 1 actual
    // guard-failing candidate (idle CPU 1.40x > 1.08x).
    let mut profiles = BTreeMap::new();
    let specs = [
        (1.00, 2_000_000, 2_500_000, 6_000_000), // c0: winner (promoted)
        (1.00, 2_000_000, 2_500_000, 6_400_000), // c1: strong guard-passing runner-up (unpromoted)
        (1.00, 2_000_000, 2_500_000, 7_200_000), // c2: guard-passing runner-up (unpromoted)
        (1.00, 2_000_000, 2_500_000, 9_500_000), // c3: guard-passing runner-up (unpromoted)
        (1.00, 2_000_000, 2_500_000, 10_800_000), // c4: guard-passing runner-up (unpromoted)
        (1.40, 2_000_000, 2_500_000, 12_000_000), // c5: ACTUAL idle CPU guard failure
    ];
    for (cand, spec) in cands.iter().zip(specs) {
        profiles.insert(cand.candidate_id.clone(), spec);
    }

    let trials_path = dir.join("trials-0-X64.jsonl");
    let mut exec = PruningSimExecutor {
        fp: fp_amd(),
        executed: Vec::new(),
        profiles,
    };
    let halving = SuccessiveHalvingConfig {
        early_prune_guards: true,
        halving_rungs: 2,
        halving_eta: 6,
        min_survivors: 1,
        ..SuccessiveHalvingConfig::default()
    };
    run_explore_with_pruning(
        &harness,
        &plan,
        &ExploreOptions {
            shard: 0,
            runner_arch: "X64".to_owned(),
            duration: Duration::from_secs(8),
            warmup: Duration::from_secs(2),
            fixed_knee_rps: BTreeMap::from([("lan".to_owned(), 1000.0)]),
            out_path: Some(trials_path.clone()),
            ..ExploreOptions::default()
        },
        &halving,
        &mut exec,
    )
    .unwrap();

    // Only c0 executed Overload; c1..c4 passed Idle/Moderate/Peak without Overload.
    let overload_cands: BTreeSet<String> = exec
        .executed
        .iter()
        .filter(|(id, _, reg, _)| id != "baseline" && *reg == Regime::Overload)
        .map(|(id, _, _, _)| id.clone())
        .collect();
    assert_eq!(overload_cands.len(), 1);
    assert!(overload_cands.contains(&cands[0].candidate_id));

    let fit = run_fit_with_surrogate(
        &harness,
        &plan,
        &FitOptions {
            trials_files: vec![trials_path],
            ..FitOptions::default()
        },
        &SurrogateConfig {
            kind: SurrogateKind::GaussianProcess,
            num_proposals: 3,
            seed: 7,
            ..SurrogateConfig::default()
        },
    )
    .unwrap();
    let cls = &fit.per_class[&fp_amd().class_id()];

    // Full-regime requirement for top-K is strictly preserved: ONLY c0 enters top_k!
    assert_eq!(cls.top_k.len(), 1);
    assert_eq!(cls.top_k[0].candidate.candidate_id, cands[0].candidate_id);
    assert!(
        cls.rejected
            .iter()
            .any(|r| r.candidate_id == cands[1].candidate_id
                && r.reasons.iter().any(|m| m.contains("Overload"))),
        "runner-up c1 must remain ineligible for top_k due to missing Overload"
    );

    // Surrogate sensitivity MUST use all 5 observed-guard-passing candidates (c0 + c1..c4)
    // and strictly exclude the 1 actual guard-failing candidate (c5): sample_count == 5!
    // (If c1..c4 had been marked `guards_passed: false`, only 1 feasible point would exist
    // and knob_importance would fall back to all 6 penalized observations!)
    assert!(!cls.knob_importance.is_empty());
    assert_eq!(
        cls.knob_importance[0].sample_count, 5,
        "expected exactly 5 feasible observations (winner + 4 guard-passing unpromoted runner-ups, excluding 1 actual guard failure), got {:?}",
        cls.knob_importance
    );

    // Top GP proposal must predict a low loss (< 1.0) reflecting the unpenalized runner-ups
    // rather than an infeasibility penalty floor (>= 1.25).
    assert!(!cls.surrogate_proposals.is_empty());
    let top_pred = cls.surrogate_proposals[0]
        .predicted_loss
        .expect("GP proposal must include predicted_loss");
    assert!(
        top_pred < 1.0,
        "expected unpenalized GP predicted_loss < 1.0, got {top_pred}"
    );

    let _ = fs::remove_dir_all(&dir);
}
