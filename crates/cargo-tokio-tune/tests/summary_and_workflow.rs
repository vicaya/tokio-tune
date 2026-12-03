//! Snapshot, sanitization, CLI, workflow-security, and reference-bundle tests
//! for P3.2 (`cargo tokio-tune summary`, `.github/workflows/tokio-tune.yml`,
//! `scripts/ci/check-tune-workflow.sh`, and `tuning/ref-server/`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio_tune::{ByteSize, HostFingerprint, Profile};

use cargo_tokio_tune::cli::{CliError, run_with_args};
use cargo_tokio_tune::harness_config::{HarnessConfig, KnobValue};
use cargo_tokio_tune::pipeline::{
    CandidateFitScore, CandidateSpec, ClassEmitReport, ClassFitSummary, ClassVerdict, CoverageGap,
    EmitReport, FitResult, MissingShard, PIPELINE_SCHEMA_VERSION, PipelineError, PipelineMode,
    PlanManifest, RegimeEmitSummary, RejectedCandidateSummary, ReportSummaryOptions,
    ScenarioEmitSummary, ShardSummaryOptions, TuneBundleInventory, compute_knob_effects,
    escape_html_text, format_pr_ref, render_missing_shard_summary_md, render_report_summary_md,
    render_shard_summary_md, sanitize_https_url, sanitize_md_cell, sanitize_md_inline,
};
use cargo_tokio_tune::stats::{
    AbOrder, LatencyPercentiles, Regime, TRIAL_SCHEMA_VERSION, TrialRecord, TrialStatus,
    append_trial_jsonl,
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("tokio-tune-p32-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn fp_intel() -> HostFingerprint {
    HostFingerprint {
        arch: "x86_64".to_owned(),
        cpus: 4,
        cpu_vendor: Some("GenuineIntel".to_owned()),
        cpu_model: Some("Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz".to_owned()),
        l3_cache: Some(ByteSize::from_bytes(48 * 1024 * 1024)),
        numa_nodes: Some(1),
        kernel: Some(semver::Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
    }
}

fn fp_amd() -> HostFingerprint {
    HostFingerprint {
        arch: "x86_64".to_owned(),
        cpus: 4,
        cpu_vendor: Some("AuthenticAMD".to_owned()),
        cpu_model: Some("AMD EPYC 7763 64-Core Processor".to_owned()),
        l3_cache: Some(ByteSize::from_bytes(32 * 1024 * 1024)),
        numa_nodes: Some(1),
        kernel: Some(semver::Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
    }
}

fn fp_arm() -> HostFingerprint {
    HostFingerprint {
        arch: "aarch64".to_owned(),
        cpus: 4,
        cpu_vendor: Some("ARM".to_owned()),
        cpu_model: Some("Neoverse-N2".to_owned()),
        l3_cache: Some(ByteSize::from_bytes(16 * 1024 * 1024)),
        numa_nodes: Some(1),
        kernel: Some(semver::Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_trial(
    shard_id: &str,
    candidate_id: &str,
    is_baseline: bool,
    fp: &HostFingerprint,
    scenario: &str,
    regime: Regime,
    pair_index: Option<usize>,
    p99_ns: u64,
    offered_rps: f64,
    steal_pct: Option<f64>,
    status: TrialStatus,
) -> TrialRecord {
    TrialRecord {
        schema_version: TRIAL_SCHEMA_VERSION,
        run_id: "run-482".to_owned(),
        shard_id: shard_id.to_owned(),
        candidate_id: candidate_id.to_owned(),
        is_baseline,
        host_class: fp.class_id(),
        host_fingerprint: fp.clone(),
        host_page_size_bytes: Some(4096),
        scenario: scenario.to_owned(),
        regime,
        pair_index,
        ab_order: pair_index.map(|i| if i % 2 == 0 { AbOrder::Ab } else { AbOrder::Ba }),
        offered_rps,
        goodput_rps: offered_rps * 0.995,
        error_rate: 0.001,
        latency: LatencyPercentiles {
            p50_ns: p99_ns / 2,
            p90_ns: (p99_ns * 8) / 10,
            p95_ns: (p99_ns * 9) / 10,
            p99_ns,
            p999_ns: p99_ns + 500_000,
            max_ns: p99_ns + 1_000_000,
        },
        server_cpu_secs: Some(2.0),
        host_steal_pct: steal_pct,
        completed_requests: 50_000,
        server_netns: None,
        client_netns: None,
        server_qdisc: None,
        client_qdisc: None,
        ebpf_cid_evidence: None,
        knobs: BTreeMap::new(),
        status,
        timestamp_unix_ms: 1_764_000_000_000,
    }
}

fn sample_tune_report_and_fit() -> (EmitReport, FitResult) {
    let intel = fp_intel();
    let amd = fp_amd();
    let arm = fp_arm();
    let intel_id = intel.class_id();
    let amd_id = amd.class_id();
    let arm_id = arm.class_id();

    let intel_knobs = BTreeMap::from([
        (
            "quinn.public.receive_window".to_owned(),
            KnobValue::String("bdp * 2".to_owned()),
        ),
        (
            "sysctl.net.ipv4.tcp_notsent_lowat".to_owned(),
            KnobValue::Int(131_072),
        ),
    ]);
    let amd_knobs = BTreeMap::from([
        (
            "quinn.public.receive_window".to_owned(),
            KnobValue::String("bdp * 2".to_owned()),
        ),
        ("tokio.main.event_interval".to_owned(), KnobValue::Int(31)),
    ]);

    let make_regimes = |udp_base: u64, udp_cand: u64| {
        vec![
            RegimeEmitSummary {
                regime: Regime::Idle,
                n_pairs: 4,
                baseline_p50_ns: 80_400_000.0,
                candidate_p50_ns: 80_400_000.0,
                baseline_p99_ns: 81_900_000.0,
                candidate_p99_ns: 81_800_000.0,
                cpu_per_req_ratio: Some(1.00),
                baseline_udp_buf_errors: 0,
                candidate_udp_buf_errors: 0,
                tost_p_value: Some(0.001),
                guard_passed: true,
                failure_reason: None,
            },
            RegimeEmitSummary {
                regime: Regime::Peak,
                n_pairs: 4,
                baseline_p50_ns: 22_000_000.0,
                candidate_p50_ns: 16_000_000.0,
                baseline_p99_ns: 41_000_000.0,
                candidate_p99_ns: 28_300_000.0,
                cpu_per_req_ratio: Some(0.94),
                baseline_udp_buf_errors: udp_base,
                candidate_udp_buf_errors: udp_cand,
                tost_p_value: None,
                guard_passed: true,
                failure_reason: None,
            },
        ]
    };

    let mut per_class = BTreeMap::new();
    per_class.insert(
        intel_id.clone(),
        ClassEmitReport {
            host_class: intel_id.clone(),
            host_fingerprint: intel.clone(),
            shards_observed: (0..4).map(|i| format!("shard-{i}-X64")).collect(),
            shards_with_complete_pairs: (0..4).map(|i| format!("shard-{i}-X64")).collect(),
            valid_pairs: 16,
            discarded_trials: 1,
            verdict: ClassVerdict::Adopt,
            selected_candidate_id: "cand-001".to_owned(),
            selected_knobs: intel_knobs.clone(),
            scenarios: vec![ScenarioEmitSummary {
                scenario: "cross_region".to_owned(),
                guards_passed: true,
                baseline_peak_p99_ns: Some(41_000_000.0),
                candidate_peak_p99_ns: Some(28_300_000.0),
                peak_p99_rel_change: Some(-0.3098),
                peak_p99_significantly_better: true,
                peak_p99_significantly_worse: false,
                baseline_knee_rps: Some(18_200.0),
                candidate_knee_rps: Some(19_900.0),
                knee_rel_change: Some(0.0934),
                knee_significantly_better: true,
                knee_significantly_worse: false,
                low_load_equivalent: true,
                regimes: make_regimes(1_204, 0),
                failure_reasons: Vec::new(),
            }],
            coherence_errors: Vec::new(),
            coherence_warnings: vec!["h2.grpc window < bdp on wan".to_owned()],
            rejected: vec![RejectedCandidateSummary {
                candidate_id: "cand-009".to_owned(),
                knobs: BTreeMap::from([(
                    "sysctl.net.core.busy_poll".to_owned(),
                    KnobValue::Int(50),
                )]),
                reasons: vec!["idle CPU/req +38%".to_owned()],
            }],
        },
    );
    per_class.insert(
        amd_id.clone(),
        ClassEmitReport {
            host_class: amd_id.clone(),
            host_fingerprint: amd.clone(),
            shards_observed: (0..3).map(|i| format!("shard-{i}-X64")).collect(),
            shards_with_complete_pairs: (0..3).map(|i| format!("shard-{i}-X64")).collect(),
            valid_pairs: 12,
            discarded_trials: 0,
            verdict: ClassVerdict::Adopt,
            selected_candidate_id: "cand-002".to_owned(),
            selected_knobs: amd_knobs.clone(),
            scenarios: vec![ScenarioEmitSummary {
                scenario: "cross_region".to_owned(),
                guards_passed: true,
                baseline_peak_p99_ns: Some(38_500_000.0),
                candidate_peak_p99_ns: Some(27_900_000.0),
                peak_p99_rel_change: Some(-0.2753),
                peak_p99_significantly_better: true,
                peak_p99_significantly_worse: false,
                baseline_knee_rps: Some(21_000.0),
                candidate_knee_rps: Some(22_600.0),
                knee_rel_change: Some(0.0762),
                knee_significantly_better: true,
                knee_significantly_worse: false,
                low_load_equivalent: true,
                regimes: make_regimes(0, 0),
                failure_reasons: Vec::new(),
            }],
            coherence_errors: Vec::new(),
            coherence_warnings: Vec::new(),
            rejected: Vec::new(),
        },
    );
    per_class.insert(
        arm_id.clone(),
        ClassEmitReport {
            host_class: arm_id.clone(),
            host_fingerprint: arm.clone(),
            shards_observed: vec!["shard-0-ARM64".to_owned(), "shard-1-ARM64".to_owned()],
            shards_with_complete_pairs: vec!["shard-0-ARM64".to_owned()],
            valid_pairs: 4,
            discarded_trials: 0,
            verdict: ClassVerdict::KeepDefaults,
            selected_candidate_id: "baseline".to_owned(),
            selected_knobs: BTreeMap::new(),
            scenarios: vec![ScenarioEmitSummary {
                scenario: "cross_region".to_owned(),
                guards_passed: true,
                baseline_peak_p99_ns: Some(35_000_000.0),
                candidate_peak_p99_ns: Some(34_650_000.0),
                peak_p99_rel_change: Some(-0.01),
                peak_p99_significantly_better: false,
                peak_p99_significantly_worse: false,
                baseline_knee_rps: Some(15_000.0),
                candidate_knee_rps: Some(15_150.0),
                knee_rel_change: Some(0.01),
                knee_significantly_better: false,
                knee_significantly_worse: false,
                low_load_equivalent: true,
                regimes: make_regimes(0, 0),
                failure_reasons: Vec::new(),
            }],
            coherence_errors: Vec::new(),
            coherence_warnings: Vec::new(),
            rejected: Vec::new(),
        },
    );

    let report = EmitReport {
        schema_version: PIPELINE_SCHEMA_VERSION,
        service: "api-server".to_owned(),
        run_id: "run-482".to_owned(),
        mode: PipelineMode::Tune,
        git_rev: Some("abc1234".to_owned()),
        workflow_run: Some("https://github.com/vicaya/tokio-tune/actions/runs/999".to_owned()),
        overall_passed: true,
        ingested_files: vec!["confirm-0-X64.jsonl".to_owned()],
        missing_shards: vec![MissingShard {
            shard: 2,
            runner: "ubuntu-24.04-arm".to_owned(),
            arch: "ARM64".to_owned(),
            shard_id: "shard-2-ARM64".to_owned(),
            expected_file: "confirm-2-ARM64.jsonl".to_owned(),
        }],
        coverage_gaps: vec![CoverageGap {
            host_class: arm_id.clone(),
            observed: 1,
            required: 3,
            message: format!("{arm_id}: only 1 complete shard (< 3 required)"),
        }],
        per_class,
        written_files: vec![
            PathBuf::from("tuning/api-server/profile.toml"),
            PathBuf::from("tuning/api-server/sysctl/99-api-server.conf"),
        ],
        tune_bundle: Some(TuneBundleInventory {
            service: "api-server".to_owned(),
            files: vec![
                PathBuf::from("profile.toml"),
                PathBuf::from("sysctl/99-api-server.conf"),
                PathBuf::from("report.md"),
            ],
        }),
        realpath_validation: None,
        notes: vec!["emitted class-specific sysctl companion for Intel and AMD".to_owned()],
    };

    let mut fit_classes = BTreeMap::new();
    fit_classes.insert(
        intel_id.clone(),
        ClassFitSummary {
            host_class: intel_id,
            host_fingerprint: intel,
            shards_observed: vec!["shard-0-X64".to_owned()],
            valid_trials: 40,
            discarded_trials: 1,
            top_k: vec![
                CandidateFitScore {
                    candidate: CandidateSpec {
                        candidate_id: "cand-001".to_owned(),
                        knobs: intel_knobs,
                    },
                    max_regret: 0.0,
                    mean_loss: 0.69,
                    scenario_loss: BTreeMap::from([("cross_region".to_owned(), 0.69)]),
                    valid_trials: 16,
                },
                CandidateFitScore {
                    candidate: CandidateSpec {
                        candidate_id: "cand-003".to_owned(),
                        knobs: BTreeMap::from([
                            (
                                "quinn.public.receive_window".to_owned(),
                                KnobValue::String("bdp".to_owned()),
                            ),
                            (
                                "sysctl.net.ipv4.tcp_notsent_lowat".to_owned(),
                                KnobValue::Int(4_294_967_295),
                            ),
                        ]),
                    },
                    max_regret: 0.25,
                    mean_loss: 0.99,
                    scenario_loss: BTreeMap::from([("cross_region".to_owned(), 0.99)]),
                    valid_trials: 16,
                },
            ],
            rejected: vec![RejectedCandidateSummary {
                candidate_id: "cand-010".to_owned(),
                knobs: BTreeMap::from([("quinn.public.endpoints".to_owned(), KnobValue::Int(2))]),
                reasons: vec!["migration risk, +2% n.s.".to_owned()],
            }],
            knob_importance: Vec::new(),
            surrogate_proposals: Vec::new(),
        },
    );
    fit_classes.insert(
        amd_id.clone(),
        ClassFitSummary {
            host_class: amd_id,
            host_fingerprint: amd,
            shards_observed: vec!["shard-1-X64".to_owned()],
            valid_trials: 32,
            discarded_trials: 0,
            top_k: vec![
                CandidateFitScore {
                    candidate: CandidateSpec {
                        candidate_id: "cand-002".to_owned(),
                        knobs: amd_knobs,
                    },
                    max_regret: 0.0,
                    mean_loss: 0.72,
                    scenario_loss: BTreeMap::from([("cross_region".to_owned(), 0.72)]),
                    valid_trials: 12,
                },
                CandidateFitScore {
                    candidate: CandidateSpec {
                        candidate_id: "cand-004".to_owned(),
                        knobs: BTreeMap::from([
                            (
                                "quinn.public.receive_window".to_owned(),
                                KnobValue::String("bdp * 2".to_owned()),
                            ),
                            ("tokio.main.event_interval".to_owned(), KnobValue::Int(127)),
                        ]),
                    },
                    max_regret: 0.08,
                    mean_loss: 0.80,
                    scenario_loss: BTreeMap::from([("cross_region".to_owned(), 0.80)]),
                    valid_trials: 12,
                },
            ],
            rejected: Vec::new(),
            knob_importance: Vec::new(),
            surrogate_proposals: Vec::new(),
        },
    );

    let fit = FitResult {
        schema_version: PIPELINE_SCHEMA_VERSION,
        run_id: "run-482".to_owned(),
        mode: PipelineMode::Tune,
        ingested_files: vec!["trials-0-X64.jsonl".to_owned()],
        missing_shards: Vec::new(),
        coverage_gaps: Vec::new(),
        total_valid_trials: 72,
        total_discarded_trials: 1,
        per_class: fit_classes,
        global_top_k: Vec::new(),
        surrogate_model: cargo_tokio_tune::pipeline::SurrogateKind::default(),
        knob_importance: Vec::new(),
        surrogate_global_proposals: Vec::new(),
    };

    (report, fit)
}

#[test]
fn shard_summary_explore_confirm_steal_discards_and_empty_snapshots() {
    let intel = fp_intel();

    // 1. Explore shard with steal telemetry, discarded trial, peak + knee improvements.
    let explore_records = vec![
        make_trial(
            "shard-0-X64",
            "baseline",
            true,
            &intel,
            "cross_region",
            Regime::Peak,
            None,
            40_000_000,
            10_000.0,
            Some(0.40),
            TrialStatus::Valid,
        ),
        make_trial(
            "shard-0-X64",
            "baseline",
            true,
            &intel,
            "cross_region",
            Regime::Knee,
            None,
            35_000_000,
            18_000.0,
            Some(0.50),
            TrialStatus::Valid,
        ),
        make_trial(
            "shard-0-X64",
            "cand-001",
            false,
            &intel,
            "cross_region",
            Regime::Peak,
            None,
            28_000_000,
            10_000.0,
            Some(0.60),
            TrialStatus::Valid,
        ),
        make_trial(
            "shard-0-X64",
            "cand-001",
            false,
            &intel,
            "cross_region",
            Regime::Knee,
            None,
            30_000_000,
            20_000.0,
            Some(0.50),
            TrialStatus::Valid,
        ),
        make_trial(
            "shard-0-X64",
            "cand-002",
            false,
            &intel,
            "cross_region",
            Regime::Peak,
            None,
            38_000_000,
            10_000.0,
            Some(4.50),
            TrialStatus::Discarded {
                reason: "host CPU steal 4.50% exceeded threshold 2.00%".to_owned(),
            },
        ),
    ];
    let md = render_shard_summary_md(
        &explore_records,
        &ShardSummaryOptions {
            source_label: Some("trials-0-X64.jsonl".to_owned()),
        },
    );
    assert!(md.contains("### 🎛️ tokio-tune shard · `shard-0-X64` · `explore`"));
    assert!(md.contains("- **Run ID:** `run-482`"));
    assert!(md.contains("4 vCPU · x86_64"));
    assert!(md.contains("mean 1.30% · max 4.50% (1 trial(s) discarded for steal)"));
    assert!(md.contains("4 valid · 1 discarded (5 total across 2 candidate(s), 1 scenario(s))"));
    assert!(md.contains(
        "| `cross_region` | `cand-001` | 40.0 → 28.0 ms (-30.0%) | 18.0k → 20.0k (+11.1%) |"
    ));
    assert!(md.contains("<details><summary>Discarded trials (1)</summary>"));

    // 2. Confirm shard without steal_pct telemetry (legacy records) + baseline only.
    let confirm_records = vec![make_trial(
        "shard-1-X64",
        "baseline",
        true,
        &intel,
        "lan",
        Regime::Peak,
        Some(0),
        1_500_000,
        20_000.0,
        None,
        TrialStatus::Valid,
    )];
    let confirm_md = render_shard_summary_md(&confirm_records, &ShardSummaryOptions::default());
    assert!(confirm_md.contains("### 🎛️ tokio-tune shard · `shard-1-X64` · `confirm`"));
    assert!(confirm_md.contains("- **Host CPU steal:** n/a"));
    assert!(confirm_md.contains("no valid peak candidate measurements yet"));

    // 3. Empty shard & missing shard diagnostics.
    let empty_md = render_shard_summary_md(
        &[],
        &ShardSummaryOptions {
            source_label: Some("trials-0-X64.jsonl".to_owned()),
        },
    );
    assert!(empty_md.contains("0 valid · 0 discarded"));

    let missing_md = render_missing_shard_summary_md(Path::new("trials-2-ARM64.jsonl"));
    assert!(missing_md.contains("missing artifact"));
    assert!(missing_md.contains("`trials-2-ARM64.jsonl` (not found)"));
}

#[test]
fn report_summary_tune_multi_class_fit_effects_rejected_and_verify_failure_snapshots() {
    let (report, fit) = sample_tune_report_and_fit();

    let effects = compute_knob_effects(&report, Some(&fit));
    assert!(!effects.is_empty());
    assert_eq!(effects[0].bars, 5);
    assert!(
        effects.iter().any(|e| e.knob == "tokio.main.event_interval"
            && e.scope_note.as_deref() == Some("AMD only")),
        "AMD-only knob should receive an AMD-only scope tag: {effects:?}"
    );

    let md = render_report_summary_md(
        &report,
        &ReportSummaryOptions {
            fit: Some(&fit),
            pr_ref: Some("https://github.com/vicaya/tokio-tune/pull/482"),
            artifacts: &[
                "profile.toml".to_owned(),
                "sysctl/".to_owned(),
                "report.md".to_owned(),
            ],
        },
    );

    assert!(md.contains("## 🎛️ tokio-tune · api-server · `tune` @ `abc1234`"));
    assert!(md.contains("- **Overall status:** ✅ PASS"));
    assert!(md.contains("[Actions run](https://github.com/vicaya/tokio-tune/actions/runs/999)"));
    assert!(md.contains(
        "| Host class | Runs | Pairs | Verdict | Peak p99 | Knee rps | Low-load latency |"
    ));
    assert!(md.contains("✅ adopt (`cand-001`)"));
    assert!(md.contains("41.0 → 28.3 ms (-31.0%)"));
    assert!(md.contains("18.2k → 19.9k (+9.3%)"));
    assert!(md.contains("| 1/2 | 4 | ➖ keep defaults |"));
    assert!(md.contains("(-1.0% n.s.)"));
    assert!(md.contains("<details><summary>Per-regime detail ("));
    assert!(md.contains("| idle 5% | 4 | 80.4 → 80.4 | 81.9 → 81.8 | 1.00× | 0 → 0 | ✅ pass |"));
    assert!(
        md.contains("| peak 90% | 4 | 22.0 → 16.0 | 41.0 → 28.3 | 0.94× | 1,204 → 0 | ✅ pass |")
    );
    assert!(md.contains("**Top knob effects:**"));
    assert!(md.contains("▇▇▇▇▇"));
    assert!(md.contains("(AMD only)"));
    assert!(md.contains(
        "**Rejected:** `busy_poll=50` (idle CPU/req +38%), `endpoints=2` (migration risk, +2% n.s.)"
    ));
    assert!(md.contains("### Missing shards"));
    assert!(md.contains("`shard-2-ARM64`"));
    assert!(md.contains("### Coverage gaps"));
    assert!(md.contains("### Coherence warnings"));
    assert!(md.contains("### Notes"));
    assert!(md.contains("### Transferability caveats (`docs/design.md` §9.5)"));
    assert!(md.contains(
        "| Kernel/network knobs, buffer coherence, CC choice, WAN scenarios | ✅ mostly |"
    ));
    assert!(md.contains("📦 Artifacts: `profile.toml` · `sysctl/` · `report.md` · 🔀 [PR #482](https://github.com/vicaya/tokio-tune/pull/482)"));

    // Verify without `--fit` falls back to adopted knobs and tune_bundle artifact inventory.
    let no_fit_md = render_report_summary_md(&report, &ReportSummaryOptions::default());
    assert!(no_fit_md.contains("**Top knob effects:**"));
    assert!(
        no_fit_md
            .contains("📦 Artifacts: `profile.toml` · `sysctl/99-api-server.conf` · `report.md`")
    );

    // Verify-mode failure report with CoherenceFailed + Regressed + InsufficientCoverage.
    let mut verify_report = report;
    verify_report.mode = PipelineMode::Verify;
    verify_report.overall_passed = false;
    let keys: Vec<String> = verify_report.per_class.keys().cloned().collect();
    verify_report.per_class.get_mut(&keys[0]).unwrap().verdict = ClassVerdict::CoherenceFailed;
    verify_report
        .per_class
        .get_mut(&keys[0])
        .unwrap()
        .coherence_errors
        .push("socket.quic_public.recv_buffer exceeds live rmem_max".to_owned());
    verify_report.per_class.get_mut(&keys[1]).unwrap().verdict = ClassVerdict::Regressed;
    verify_report.per_class.get_mut(&keys[1]).unwrap().scenarios[0].regimes[0].guard_passed = false;
    verify_report.per_class.get_mut(&keys[1]).unwrap().scenarios[0].regimes[0].failure_reason =
        Some("idle TOST failed".to_owned());
    verify_report.per_class.get_mut(&keys[2]).unwrap().verdict = ClassVerdict::InsufficientCoverage;
    let v_md = render_report_summary_md(&verify_report, &ReportSummaryOptions::default());
    assert!(v_md.contains("- **Overall status:** ❌ FAIL"));
    assert!(v_md.contains("❌ coherence failed"));
    assert!(v_md.contains("❌ REGRESSED"));
    assert!(v_md.contains("⚠️ insufficient coverage"));
    assert!(v_md.contains("### Coherence errors"));
    assert!(v_md.contains("❌ fail (idle TOST failed)"));
}

#[test]
fn summary_sanitizes_markdown_html_and_url_injection_attempts() {
    assert_eq!(sanitize_md_inline("a\nb<script>"), "a b&lt;script&gt;");
    assert_eq!(sanitize_md_cell("foo|bar\nbaz"), "foo\\|bar baz");
    assert_eq!(
        escape_html_text("</summary><img src=x onerror=\"alert('1')\">"),
        "&lt;/summary&gt;&lt;img src=x onerror=&quot;alert(&#39;1&#39;)&quot;&gt;"
    );

    assert_eq!(
        sanitize_https_url("https://github.com/vicaya/tokio-tune/actions/runs/42"),
        Some("https://github.com/vicaya/tokio-tune/actions/runs/42".to_owned())
    );
    assert_eq!(sanitize_https_url("javascript:alert(1)"), None);
    assert_eq!(
        sanitize_https_url("http://github.com/vicaya/tokio-tune"),
        None
    );
    assert_eq!(
        sanitize_https_url("https://github.com/vicaya/tokio-tune/runs/1)[evil](https://x.test)"),
        None
    );

    assert_eq!(format_pr_ref("482"), Some("PR #482".to_owned()));
    assert_eq!(format_pr_ref("#482"), Some("PR #482".to_owned()));
    assert_eq!(
        format_pr_ref("https://github.com/vicaya/tokio-tune/pull/482"),
        Some("[PR #482](https://github.com/vicaya/tokio-tune/pull/482)".to_owned())
    );
    assert_eq!(format_pr_ref("0"), None);
    assert_eq!(format_pr_ref("#0"), None);
    assert_eq!(format_pr_ref("javascript:alert(1)"), None);
    assert_eq!(format_pr_ref("https://evil.example/not-a-pr"), None);
    assert_eq!(
        format_pr_ref("https://github.com/vicaya/tokio-tune/issues/42"),
        None
    );

    let (mut report, _) = sample_tune_report_and_fit();
    report.service = "svc|evil\n<script>".to_owned();
    report.workflow_run = Some("javascript:alert(1)".to_owned());
    let first_key = report.per_class.keys().next().unwrap().clone();
    let cls = report.per_class.get_mut(&first_key).unwrap();
    cls.host_class = "cls|pipe`tick</summary>".to_owned();
    cls.scenarios[0].scenario = "scen<img src=x>".to_owned();
    cls.scenarios[0].regimes[0].guard_passed = false;
    cls.scenarios[0].regimes[0].failure_reason = Some("bad|pipe\n<script>x</script>".to_owned());

    let md = render_report_summary_md(&report, &ReportSummaryOptions::default());
    assert!(!md.contains("<script>"));
    assert!(!md.contains("<img"));
    assert!(!md.contains("](javascript:"));
    assert!(md.contains("`javascript:alert(1)`"));
    assert!(md.contains("&lt;/summary&gt;"));
    assert!(md.contains("bad\\|pipe &lt;script&gt;x&lt;/script&gt;"));
}

#[test]
fn cli_summary_subcommand_shard_report_allow_missing_out_and_errors() {
    let dir = temp_dir("cli-summary");
    let intel = fp_intel();

    let shard_path = dir.join("trials-0-X64.jsonl");
    let rec = make_trial(
        "shard-0-X64",
        "cand-001",
        false,
        &intel,
        "lan",
        Regime::Peak,
        None,
        5_000_000,
        10_000.0,
        Some(0.25),
        TrialStatus::Valid,
    );
    append_trial_jsonl(&shard_path, &rec).unwrap();

    // 1. `summary --shard <jsonl>` prints shard summary to stdout.
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "summary",
            "--shard",
            shard_path.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let shard_md = String::from_utf8(out).unwrap();
    assert!(shard_md.contains("`shard-0-X64`"));
    assert!(shard_md.contains("mean 0.25%"));

    // 2. Missing shard fails without `--allow-missing`, succeeds with `--allow-missing`.
    let missing_shard = dir.join("trials-9-ARM64.jsonl");
    let mut o2 = Vec::new();
    let mut e2 = Vec::new();
    assert!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "summary",
                "--shard",
                missing_shard.to_str().unwrap(),
            ],
            &mut o2,
            &mut e2,
        )
        .is_err()
    );
    run_with_args(
        [
            "cargo-tokio-tune",
            "summary",
            "--shard",
            missing_shard.to_str().unwrap(),
            "--allow-missing",
        ],
        &mut o2,
        &mut e2,
    )
    .unwrap();
    assert!(String::from_utf8(o2).unwrap().contains("missing artifact"));

    // 3. `summary --report <emit-report.json> --fit <fit.json> --pr "#482" --artifact emit-bundle --out <md>`.
    let (report, fit) = sample_tune_report_and_fit();
    let report_path = dir.join("emit-report.json");
    let fit_path = dir.join("fit.json");
    let out_md_path = dir.join("step-summary.md");
    report.write_to_file(&report_path).unwrap();
    fit.write_to_file(&fit_path).unwrap();

    let mut o3 = Vec::new();
    let mut e3 = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "summary",
            "--report",
            report_path.to_str().unwrap(),
            "--fit",
            fit_path.to_str().unwrap(),
            "--pr",
            "#482",
            "--artifact",
            "emit-bundle",
            "--out",
            out_md_path.to_str().unwrap(),
        ],
        &mut o3,
        &mut e3,
    )
    .unwrap();
    assert!(
        o3.is_empty(),
        "writing to --out should not duplicate to stdout"
    );
    let written_md = fs::read_to_string(&out_md_path).unwrap();
    assert!(written_md.contains("api-server"));
    assert!(written_md.contains("📦 Artifacts: `emit-bundle` · 🔀 PR #482"));

    // 4. Missing report with `--allow-missing` succeeds gracefully.
    let missing_report = dir.join("missing-emit-report.json");
    let mut o4 = Vec::new();
    let mut e4 = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "summary",
            "--report",
            missing_report.to_str().unwrap(),
            "--allow-missing",
        ],
        &mut o4,
        &mut e4,
    )
    .unwrap();
    assert!(
        String::from_utf8(o4)
            .unwrap()
            .contains("missing emit report")
    );

    // 5. Validation error paths: neither, both, `--shard` + `--pr`, invalid `--pr`.
    let mut sink_o = Vec::new();
    let mut sink_e = Vec::new();
    assert!(matches!(
        run_with_args(["cargo-tokio-tune", "summary"], &mut sink_o, &mut sink_e),
        Err(CliError::Pipeline(PipelineError::InvalidInput { ref field, .. })) if field == "summary"
    ));
    assert!(matches!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "summary",
                "--shard",
                shard_path.to_str().unwrap(),
                "--report",
                report_path.to_str().unwrap(),
            ],
            &mut sink_o,
            &mut sink_e,
        ),
        Err(CliError::Pipeline(PipelineError::InvalidInput { ref field, .. })) if field == "summary"
    ));
    assert!(matches!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "summary",
                "--shard",
                shard_path.to_str().unwrap(),
                "--pr",
                "42",
            ],
            &mut sink_o,
            &mut sink_e,
        ),
        Err(CliError::Pipeline(PipelineError::InvalidInput { ref field, .. })) if field == "summary"
    ));
    assert!(matches!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "summary",
                "--report",
                report_path.to_str().unwrap(),
                "--pr",
                "javascript:alert(1)",
            ],
            &mut sink_o,
            &mut sink_e,
        ),
        Err(CliError::Pipeline(PipelineError::InvalidInput { ref field, .. })) if field == "pr"
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn workflow_static_security_checker_passes_real_workflow_and_rejects_violations() {
    let root = repo_root();
    let script = root.join("scripts/ci/check-tune-workflow.sh");
    let workflow = root.join(".github/workflows/tokio-tune.yml");
    assert!(script.is_file(), "missing {}", script.display());
    assert!(workflow.is_file(), "missing {}", workflow.display());

    // 1. Real workflow MUST pass all §9.4/§9.5 security and isolation checks.
    let ok_out = Command::new("sh")
        .arg(&script)
        .arg(&workflow)
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "check-tune-workflow.sh failed on real workflow:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );

    // 1b. Exercise the Ruby YAML fallback explicitly by shadowing PyYAML via PYTHONPATH.
    let dir = temp_dir("workflow-negative");
    if Command::new("ruby")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let shadow_py = dir.join("no-pyyaml");
        fs::create_dir_all(&shadow_py).unwrap();
        fs::write(
            shadow_py.join("yaml.py"),
            "raise ImportError('forced Ruby YAML fallback in test')\n",
        )
        .unwrap();
        let ruby_out = Command::new("sh")
            .arg(&script)
            .arg(&workflow)
            .env("PYTHONPATH", &shadow_py)
            .output()
            .expect("run check-tune-workflow.sh via Ruby fallback");
        assert!(
            ruby_out.status.success(),
            "check-tune-workflow.sh failed via Ruby YAML fallback:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&ruby_out.stdout),
            String::from_utf8_lossy(&ruby_out.stderr)
        );
    }

    // 2. Negative mutation tests: EVERY security/isolation violation MUST fail closed.
    let base_yaml = fs::read_to_string(&workflow).unwrap();

    let mutations: [(&str, String, &str); 11] = [
        (
            "top-level-write-perms",
            base_yaml.replacen("permissions:\n  contents: read", "permissions:\n  contents: write", 1),
            "top-level permissions",
        ),
        (
            "pull-request-target",
            base_yaml.replacen("  pull_request:", "  pull_request_target:", 1),
            "pull_request_target",
        ),
        (
            "self-hosted-runner",
            base_yaml.replacen(
                "runner: [ubuntu-24.04, ubuntu-24.04-arm]",
                "runner: [ubuntu-24.04, self-hosted]",
                1,
            ),
            "disallowed runner",
        ),
        (
            "dynamic-runner-matrix",
            base_yaml.replacen(
                "      matrix:\n        # Hard-coded ephemeral hosted runners only: never allow planner output\n        # or PR-built binaries to influence `runs-on` (§9.5).\n        runner: [ubuntu-24.04, ubuntu-24.04-arm]\n        service_batch: ${{ fromJSON(needs.plan.outputs.confirm_service_batches) }}\n        shard: ${{ fromJSON(needs.plan.outputs.confirm_shards) }}",
                "      matrix: ${{ fromJSON(needs.plan.outputs.confirm_shards) }}",
                1,
            ),
            "hard-code an allowlisted `matrix.runner`",
        ),
        (
            "binary-stdout-to-github-output",
            base_yaml.replacen(
                "./bin/cargo-tokio-tune plan \"$@\" > /dev/null",
                "./bin/cargo-tokio-tune plan \"$@\" >> \"$GITHUB_OUTPUT\"",
                1,
            ),
            "GITHUB_OUTPUT",
        ),
        (
            "run-expression-injection",
            base_yaml.replacen(
                "mkdir -p trials",
                "mkdir -p trials\n          echo \"${{ inputs.service }}\"",
                1,
            ),
            "interpolates",
        ),
        (
            "run-block-comment-expression-injection",
            base_yaml.replacen(
                "mkdir -p trials",
                "mkdir -p trials\n          # ${{ github.event.pull_request.title }}",
                1,
            ),
            "interpolates",
        ),
        (
            "target-cpu-native",
            base_yaml.replacen(
                "export RUSTFLAGS=\"--cfg tokio_unstable\"",
                "export RUSTFLAGS=\"-C target-cpu=native\"",
                1,
            ),
            "target-cpu=native",
        ),
        (
            "missing-persist-credentials-false",
            base_yaml.replacen(
                "      - uses: actions/checkout@v7\n        with:\n          persist-credentials: false",
                "      - uses: actions/checkout@v7",
                1,
            ),
            "persist-credentials: false",
        ),
        (
            "write-job-runs-project-binary",
            base_yaml.replacen(
                "          git checkout -b \"$BRANCH\"",
                "          ./bin/cargo-tokio-tune explain\n          git checkout -b \"$BRANCH\"",
                1,
            ),
            "write-privileged job",
        ),
        (
            "write-job-missing-default-branch-gate",
            base_yaml.replacen(
                "github.ref == format('refs/heads/{0}', github.event.repository.default_branch) &&",
                "",
                1,
            ),
            "default_branch",
        ),
    ];

    for (name, mutated_yaml, expected_substr) in mutations {
        assert_ne!(
            mutated_yaml, base_yaml,
            "mutation `{name}` did not modify the workflow text"
        );
        let path = dir.join(format!("{name}.yml"));
        fs::write(&path, &mutated_yaml).unwrap();
        let res = Command::new("sh").arg(&script).arg(&path).output().unwrap();
        assert!(
            !res.status.success(),
            "mutation `{name}` unexpectedly passed check-tune-workflow.sh"
        );
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains(expected_substr),
            "mutation `{name}` stderr should mention `{expected_substr}`, got:\n{stderr}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reference_ref_server_tuning_bundle_passes_check_and_plan_modes() {
    let root = repo_root();
    let cfg_path = root.join("tuning/ref-server/tokio-tune.toml");
    let profile_path = root.join("tuning/ref-server/profile.toml");
    let sysctl_path = root.join("tuning/ref-server/sysctl/99-ref-server.conf");

    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    assert_eq!(harness.workloads.len(), 3);
    assert_eq!(harness.scenarios.len(), 2);

    let profile = Profile::from_file(&profile_path).unwrap();
    profile.validate().unwrap();
    assert!(sysctl_path.is_file());

    // 1. `cargo tokio-tune check` passes with zero coherence errors.
    let mut check_out = Vec::new();
    let mut check_err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "check",
            "--profile",
            profile_path.to_str().unwrap(),
            "--target-kernel",
            "6.8",
        ],
        &mut check_out,
        &mut check_err,
    )
    .unwrap();

    // 2. `plan --mode verify --gha-output` pins both profile.toml and 99-ref-server.conf.
    let dir = temp_dir("ref-server-plan");
    let verify_plan_path = dir.join("verify-plan.json");
    let mut vp_out = Vec::new();
    let mut vp_err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "plan",
            "-c",
            cfg_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--service",
            "ref-server",
            "--run-id",
            "smoke-verify",
            "--shards",
            "2",
            "--profile",
            profile_path.to_str().unwrap(),
            "--out",
            verify_plan_path.to_str().unwrap(),
            "--gha-output",
        ],
        &mut vp_out,
        &mut vp_err,
    )
    .unwrap();
    let vp_manifest = PlanManifest::from_file(&verify_plan_path).unwrap();
    assert_eq!(vp_manifest.mode, PipelineMode::Verify);
    assert!(vp_manifest.committed_profile_sha256.is_some());
    assert!(
        vp_manifest
            .committed_sysctl_sha256
            .contains_key("99-ref-server.conf")
    );
    let vp_gha = String::from_utf8(vp_out).unwrap();
    assert!(vp_gha.contains("mode=verify"));
    assert!(vp_gha.contains("confirm_matrix={\"shard\":[0,1]"));

    // 3. `plan --mode tune --shards 3 --confirm-shards 2 --gha-output` emits distinct matrices.
    let tune_plan_path = dir.join("tune-plan.json");
    let mut tp_out = Vec::new();
    let mut tp_err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "plan",
            "-c",
            cfg_path.to_str().unwrap(),
            "--mode",
            "tune",
            "--service",
            "ref-server",
            "--run-id",
            "smoke-tune",
            "--shards",
            "3",
            "--confirm-shards",
            "2",
            "--points",
            "6",
            "--profile",
            profile_path.to_str().unwrap(),
            "--out",
            tune_plan_path.to_str().unwrap(),
            "--gha-output",
        ],
        &mut tp_out,
        &mut tp_err,
    )
    .unwrap();
    let tp_gha = String::from_utf8(tp_out).unwrap();
    let kv: BTreeMap<&str, &str> = tp_gha.lines().filter_map(|l| l.split_once('=')).collect();
    let explore_m: serde_json::Value = serde_json::from_str(kv["matrix"]).unwrap();
    let confirm_m: serde_json::Value = serde_json::from_str(kv["confirm_matrix"]).unwrap();
    assert_eq!(explore_m["shard"], serde_json::json!([0, 1, 2]));
    assert_eq!(confirm_m["shard"], serde_json::json!([0, 1]));
    assert_eq!(kv.get("mode").copied(), Some("tune"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn relativize_path_for_workload_uid_handles_cwd_and_external_paths() {
    use cargo_tokio_tune::netns_runner::relativize_path_for_workload_uid;

    // Already relative paths are returned unchanged.
    assert_eq!(
        relativize_path_for_workload_uid(Path::new("./bin/cargo-tokio-tune")),
        PathBuf::from("./bin/cargo-tokio-tune")
    );

    // An absolute path inside CWD becomes `./<rel>` so dropped UID 65534
    // avoids traversing restrictive `0750` ancestor home directories.
    let cwd = std::env::current_dir().unwrap();
    let inside = cwd.join("bin/cargo-tokio-tune");
    assert_eq!(
        relativize_path_for_workload_uid(&inside),
        PathBuf::from("./bin/cargo-tokio-tune")
    );

    // An absolute path outside CWD (e.g. `/usr/local/bin/...`) stays absolute.
    let outside = Path::new("/usr/local/bin/cargo-tokio-tune");
    assert_eq!(
        relativize_path_for_workload_uid(outside),
        PathBuf::from("/usr/local/bin/cargo-tokio-tune")
    );
}

#[test]
fn verify_accepts_proven_low_load_latency_improvement_with_neutral_cpu() {
    use cargo_tokio_tune::pipeline::{
        COMMITTED_CANDIDATE_ID, EmitOptions, PlanOptions, build_plan, run_emit,
    };
    use tokio_tune_probe::TransportCountersDelta;

    let root = repo_root();
    let cfg_path = root.join("tuning/ref-server/tokio-tune.toml");
    let profile_path = root.join("tuning/ref-server/profile.toml");
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let dir = temp_dir("low-load-improvement");

    let plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            service: Some("ref-server".to_owned()),
            run_id: "lowload-win-1".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            runner_arch: None,
            points: None,
            seed: 0,
            profile_path: Some(profile_path.clone()),
            expected_connections: 1_000,
            min_shards_per_class: 1,
            top_k: 4,
            confirm_replicates: 4,
        },
    )
    .unwrap();

    let clean_netns = || {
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
    };

    let fp = fp_intel();
    let confirm_file = dir.join("confirm-0-X64.jsonl");
    for scen in ["lan", "cross_region"] {
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            for pair_idx in 0..4usize {
                // Replicate real live-GHA observation: baseline idle p99 = 4.6ms,
                // tuned idle p99 = 2.1ms (-54% faster, neutral CPU), moderate neutral,
                // peak faster, overload non-collapsing.
                let (base_p99, cand_p99) = match regime {
                    Regime::Idle => (
                        4_600_000 + (pair_idx as u64) * 10_000,
                        2_100_000 + (pair_idx as u64) * 5_000,
                    ),
                    Regime::Moderate => (2_100_000, 2_090_000),
                    Regime::Peak => (25_000_000, 18_000_000),
                    Regime::Overload => (60_000_000, 45_000_000),
                    Regime::Knee => unreachable!(),
                };
                let mut base = make_trial(
                    "shard-0-X64",
                    "baseline",
                    true,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    base_p99,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                base.run_id = "lowload-win-1".to_owned();
                base.server_netns = clean_netns();
                base.client_netns = clean_netns();

                let mut cand = make_trial(
                    "shard-0-X64",
                    COMMITTED_CANDIDATE_ID,
                    false,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    cand_p99,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                cand.run_id = "lowload-win-1".to_owned();
                cand.server_netns = clean_netns();
                cand.client_netns = clean_netns();

                append_trial_jsonl(&confirm_file, &base).unwrap();
                append_trial_jsonl(&confirm_file, &cand).unwrap();
            }
        }
    }

    let mut opts = EmitOptions::new(PipelineMode::Verify, "ref-server");
    opts.confirm_files = vec![confirm_file];
    opts.profile_path = Some(profile_path);
    let outcome = run_emit(&harness, &plan, &opts).unwrap();
    assert!(
        outcome.report.overall_passed,
        "proven low-load latency improvement with neutral CPU must pass verify:\n{}",
        outcome.report_markdown
    );
    let cls = outcome.report.per_class.values().next().unwrap();
    assert_eq!(cls.verdict, ClassVerdict::Verified);
    assert!(cls.scenarios.iter().all(|s| s.low_load_equivalent));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn netem_quiesce_delay_covers_unimpaired_delay_loss_and_upper_cap() {
    use std::time::Duration;

    use cargo_tokio_tune::harness_config::NetemConfig;
    use cargo_tokio_tune::netns_runner::netem_quiesce_delay;
    use tokio_tune::{DurationSpec, Percent};

    // Unimpaired LAN: 0ms before measurement, small veth FIN drain after exit.
    let lan = NetemConfig::default();
    assert_eq!(netem_quiesce_delay(&lan, false), Duration::ZERO);
    assert_eq!(netem_quiesce_delay(&lan, true), Duration::from_millis(25));

    // Delay + jitter without loss: 2 * RTT + 4 * jitter + 100ms.
    let delayed = NetemConfig {
        delay: Some(DurationSpec::new(Duration::from_millis(40))),
        jitter: Some(DurationSpec::new(Duration::from_millis(2))),
        loss: None,
        rate: None,
        limit: None,
    };
    assert_eq!(
        netem_quiesce_delay(&delayed, false),
        Duration::from_millis(268)
    );
    assert_eq!(
        netem_quiesce_delay(&delayed, true),
        Duration::from_millis(268)
    );

    // Cross-region with packet loss: covers 3 * RTT + 4 * jitter + 250ms RTO drain.
    let lossy = NetemConfig {
        loss: Some(Percent::new(0.05).unwrap()),
        ..delayed
    };
    assert_eq!(
        netem_quiesce_delay(&lossy, true),
        Duration::from_millis(498)
    );

    // Extreme synthetic RTT is capped at 1500ms.
    let extreme = NetemConfig {
        delay: Some(DurationSpec::new(Duration::from_secs(5))),
        jitter: None,
        loss: Some(Percent::new(1.0).unwrap()),
        rate: None,
        limit: None,
    };
    assert_eq!(
        netem_quiesce_delay(&extreme, true),
        Duration::from_millis(1_500)
    );
}

#[test]
fn network_health_guard_formats_nstat_counter_mismatch_details() {
    use cargo_tokio_tune::stats::{
        CrossCheckPolicy, GuardVerdict, NetworkHealthInput, evaluate_network_health_guard,
    };
    use tokio_tune_probe::{CounterMismatch, NstatCrossCheckReport, TransportCountersDelta};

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
    let complete_delta = TransportCountersDelta {
        before_netns_inode: Some("net:[1]".to_owned()),
        after_netns_inode: Some("net:[1]".to_owned()),
        netns_verified: true,
        netns_mismatch: false,
        deltas,
        missing_counters: Vec::new(),
        regressed_counters: Vec::new(),
        parse_errors: Vec::new(),
        complete: true,
    };
    let ok_xc = NstatCrossCheckReport {
        probe_complete: true,
        missing_in_probe: Vec::new(),
        missing_in_nstat: Vec::new(),
        nstat_regressed: Vec::new(),
        mismatches: Vec::new(),
    };
    let bad_xc = NstatCrossCheckReport {
        probe_complete: true,
        missing_in_probe: Vec::new(),
        missing_in_nstat: Vec::new(),
        nstat_regressed: Vec::new(),
        mismatches: vec![
            CounterMismatch {
                counter: "TcpInSegs".to_owned(),
                probe_delta: 1200,
                nstat_delta: 1268,
                max_allowed_diff: 64,
            },
            CounterMismatch {
                counter: "TcpRetransSegs".to_owned(),
                probe_delta: 0,
                nstat_delta: 1,
                max_allowed_diff: 0,
            },
        ],
    };

    let rep = evaluate_network_health_guard(&NetworkHealthInput {
        scenario: "cross_region",
        is_lan: false,
        cross_check_policy: CrossCheckPolicy::RequireBoth,
        candidate_server: Some(&complete_delta),
        candidate_client: Some(&complete_delta),
        baseline_server: None,
        baseline_client: None,
        server_cross_check: Some(&bad_xc),
        client_cross_check: Some(&ok_xc),
    });
    match rep.verdict {
        GuardVerdict::Discard { reason } => {
            assert!(reason.contains("mismatches=2:"), "reason={reason}");
            assert!(
                reason.contains("TcpInSegs:probe=1200,nstat=1268(tol=64)"),
                "reason={reason}"
            );
            assert!(
                reason.contains("TcpRetransSegs:probe=0,nstat=1(tol=0)"),
                "reason={reason}"
            );
        }
        other => panic!("expected Discard verdict, got {other:?}"),
    }
}

#[test]
fn verify_lan_retransmit_guard_distinguishes_noise_from_real_increase() {
    use cargo_tokio_tune::pipeline::{
        COMMITTED_CANDIDATE_ID, EmitOptions, PlanOptions, build_plan, run_emit,
    };
    use tokio_tune_probe::TransportCountersDelta;

    let root = repo_root();
    let cfg_path = root.join("tuning/ref-server/tokio-tune.toml");
    let profile_path = root.join("tuning/ref-server/profile.toml");
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let dir = temp_dir("lan-retrans-paired");

    let plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            service: Some("ref-server".to_owned()),
            run_id: "lan-retrans-1".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            runner_arch: None,
            points: None,
            seed: 0,
            profile_path: Some(profile_path.clone()),
            expected_connections: 1_000,
            min_shards_per_class: 1,
            top_k: 4,
            confirm_replicates: 4,
        },
    )
    .unwrap();

    let netns_with_retrans = |retrans: u64| {
        let mut deltas = BTreeMap::new();
        for key in [
            "UdpRcvbufErrors",
            "UdpSndbufErrors",
            "UdpInErrors",
            "TcpInSegs",
            "TcpOutSegs",
        ] {
            deltas.insert(key.to_owned(), 0);
        }
        deltas.insert("TcpRetransSegs".to_owned(), retrans);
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
    };

    let fp = fp_intel();

    // Case 1: Zero-mean veth RACK-TLP noise (`cand_sum = 7 > base_sum = 6`, diffs = [+1,-1,+2,-1]).
    let noise_dir = dir.join("noise");
    fs::create_dir_all(&noise_dir).unwrap();
    let noise_file = noise_dir.join("confirm-0-X64.jsonl");
    let noise_retrans: [(u64, u64); 4] = [(1, 2), (2, 1), (1, 3), (2, 1)];
    for scen in ["lan", "cross_region"] {
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            for (pair_idx, &(b_ret, c_ret)) in noise_retrans.iter().enumerate() {
                let mut base = make_trial(
                    "shard-0-X64",
                    "baseline",
                    true,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    4_000_000,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                base.run_id = "lan-retrans-1".to_owned();
                base.server_netns = netns_with_retrans(b_ret);
                base.client_netns = netns_with_retrans(b_ret);

                let mut cand = make_trial(
                    "shard-0-X64",
                    COMMITTED_CANDIDATE_ID,
                    false,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    3_980_000,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                cand.run_id = "lan-retrans-1".to_owned();
                cand.server_netns = netns_with_retrans(c_ret);
                cand.client_netns = netns_with_retrans(c_ret);

                append_trial_jsonl(&noise_file, &base).unwrap();
                append_trial_jsonl(&noise_file, &cand).unwrap();
            }
        }
    }
    let mut opts = EmitOptions::new(PipelineMode::Verify, "ref-server");
    opts.confirm_files = vec![noise_file];
    opts.profile_path = Some(profile_path.clone());
    let noise_outcome = run_emit(&harness, &plan, &opts).unwrap();
    assert!(
        noise_outcome.report.overall_passed,
        "non-significant LAN RACK-TLP noise must pass:\n{}",
        noise_outcome.report_markdown
    );

    // Case 2: Consistent real LAN retransmit increase (`diffs = [+10, +11, +11, +12]`, p << 0.05) must fail.
    let reg_dir = dir.join("reg");
    fs::create_dir_all(&reg_dir).unwrap();
    let reg_file = reg_dir.join("confirm-0-X64.jsonl");
    let reg_retrans: [(u64, u64); 4] = [(0, 10), (1, 12), (0, 11), (1, 13)];
    for scen in ["lan", "cross_region"] {
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            for (pair_idx, &(b_ret, c_ret)) in reg_retrans.iter().enumerate() {
                let mut base = make_trial(
                    "shard-0-X64",
                    "baseline",
                    true,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    4_000_000,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                base.run_id = "lan-retrans-1".to_owned();
                base.server_netns = netns_with_retrans(b_ret);
                base.client_netns = netns_with_retrans(0);

                let mut cand = make_trial(
                    "shard-0-X64",
                    COMMITTED_CANDIDATE_ID,
                    false,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    3_980_000,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                cand.run_id = "lan-retrans-1".to_owned();
                cand.server_netns = netns_with_retrans(c_ret);
                cand.client_netns = netns_with_retrans(0);

                append_trial_jsonl(&reg_file, &base).unwrap();
                append_trial_jsonl(&reg_file, &cand).unwrap();
            }
        }
    }
    let mut reg_opts = EmitOptions::new(PipelineMode::Verify, "ref-server");
    reg_opts.confirm_files = vec![reg_file];
    reg_opts.profile_path = Some(profile_path);
    let reg_outcome = run_emit(&harness, &plan, &reg_opts).unwrap();
    assert!(
        !reg_outcome.report.overall_passed,
        "statistically significant LAN retransmit increase must fail verify"
    );
    assert!(
        reg_outcome
            .report_markdown
            .contains("server.TcpRetransSegs increased in LAN scenario `lan`"),
        "expected LAN retransmit failure detail:\n{}",
        reg_outcome.report_markdown
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reference_ref_server_sysctl_and_k8s_companions_stay_in_sync_with_profile() {
    let root = repo_root();
    let profile_path = root.join("tuning/ref-server/profile.toml");
    let bundle_dir = root.join("tuning/ref-server");
    let regen_dir = temp_dir("ref-server-sysctl-sync");

    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "sysctl",
            "--profile",
            profile_path.to_str().unwrap(),
            "--service",
            "ref-server",
            "--expected-conns",
            "1000",
            "--target-kernel",
            "6.8",
            "--page-size",
            "4096",
            "--k8s-version",
            "1.32",
            "--out-dir",
            regen_dir.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    )
    .unwrap();

    for rel in [
        "sysctl/99-ref-server.conf",
        "k8s-sysctls.yaml",
        "k8s-unsafe-sysctls.yaml",
        "k8s-node-sysctls.yaml",
        "host-notes.md",
    ] {
        let committed = fs::read_to_string(bundle_dir.join(rel)).unwrap();
        let expected = fs::read_to_string(regen_dir.join(rel)).unwrap();
        assert_eq!(
            committed, expected,
            "committed `tuning/ref-server/{rel}` drifted from `cargo tokio-tune sysctl` output"
        );
    }

    let _ = fs::remove_dir_all(&regen_dir);
}

#[test]
fn verify_sign_test_tolerates_single_heavy_tailed_outlier_amid_consistent_low_load_wins_and_sub_noise_lan_retrans()
 {
    use cargo_tokio_tune::pipeline::{
        COMMITTED_CANDIDATE_ID, EmitOptions, PlanOptions, build_plan, run_emit,
    };
    use tokio_tune_probe::TransportCountersDelta;

    let root = repo_root();
    let cfg_path = root.join("tuning/ref-server/tokio-tune.toml");
    let profile_path = root.join("tuning/ref-server/profile.toml");
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let dir = temp_dir("sign-test-outlier");

    let plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            service: Some("ref-server".to_owned()),
            run_id: "sign-test-1".to_owned(),
            shards: 3,
            confirm_shards: Some(3),
            runners: vec!["ubuntu-24.04-arm".to_owned()],
            runner_arch: None,
            points: None,
            seed: 0,
            profile_path: Some(profile_path.clone()),
            expected_connections: 1_000,
            min_shards_per_class: 1,
            top_k: 4,
            confirm_replicates: 4,
        },
    )
    .unwrap();

    let netns_with = |retrans: u64, out_segs: u64| {
        let mut deltas = BTreeMap::new();
        for key in [
            "UdpRcvbufErrors",
            "UdpSndbufErrors",
            "UdpInErrors",
            "TcpInSegs",
        ] {
            deltas.insert(key.to_owned(), 0);
        }
        deltas.insert("TcpOutSegs".to_owned(), out_segs);
        deltas.insert("TcpRetransSegs".to_owned(), retrans);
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
    };

    let fp = fp_arm();
    let mut confirm_files = Vec::new();
    for shard_idx in 0..3usize {
        let sid = format!("shard-{shard_idx}-ARM64");
        let file = dir.join(format!("confirm-{shard_idx}-ARM64.jsonl"));
        for scen in ["lan", "cross_region"] {
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                for pair_idx in 0..4usize {
                    let (base_p99, cand_p99) = match (scen, regime) {
                        // 11 of 12 pairs strictly improve (-20ms), while 1 pair hits a 2.5s RTO outlier.
                        ("cross_region", Regime::Moderate) if shard_idx == 2 && pair_idx == 3 => {
                            (185_000_000, 2_500_000_000)
                        }
                        ("cross_region", Regime::Moderate) => (185_000_000, 165_000_000),
                        ("cross_region", _) => (180_000_000, 110_000_000),
                        _ => (2_200_000, 2_180_000),
                    };
                    // 3 single-packet RACK-TLP probes out of 12 * 15,000 = 180,000 TCP segments (0.0017%).
                    let cand_retrans =
                        u64::from(scen == "lan" && regime == Regime::Idle && pair_idx == 0);
                    let mut base = make_trial(
                        &sid,
                        "baseline",
                        true,
                        &fp,
                        scen,
                        regime,
                        Some(pair_idx),
                        base_p99,
                        1_000.0,
                        Some(0.0),
                        TrialStatus::Valid,
                    );
                    base.run_id = "sign-test-1".to_owned();
                    base.server_netns = netns_with(0, 15_000);
                    base.client_netns = netns_with(0, 15_000);

                    let mut cand = make_trial(
                        &sid,
                        COMMITTED_CANDIDATE_ID,
                        false,
                        &fp,
                        scen,
                        regime,
                        Some(pair_idx),
                        cand_p99,
                        1_000.0,
                        Some(0.0),
                        TrialStatus::Valid,
                    );
                    cand.run_id = "sign-test-1".to_owned();
                    cand.server_netns = netns_with(cand_retrans, 15_000);
                    cand.client_netns = netns_with(0, 15_000);

                    append_trial_jsonl(&file, &base).unwrap();
                    append_trial_jsonl(&file, &cand).unwrap();
                }
            }
        }
        confirm_files.push(file);
    }

    let mut opts = EmitOptions::new(PipelineMode::Verify, "ref-server");
    opts.confirm_files = confirm_files;
    opts.profile_path = Some(profile_path);
    let outcome = run_emit(&harness, &plan, &opts).unwrap();
    assert!(
        outcome.report.overall_passed,
        "7/8 consistent low-load wins with 1 outlier and sub-0.01% LAN RACK-TLP must pass:\n{}",
        outcome.report_markdown
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_low_load_non_inferiority_accepts_moderate_improvement_and_rejects_noise() {
    use cargo_tokio_tune::pipeline::{
        COMMITTED_CANDIDATE_ID, EmitOptions, PlanOptions, build_plan, run_emit,
    };
    use tokio_tune_probe::TransportCountersDelta;

    let root = repo_root();
    let cfg_path = root.join("tuning/ref-server/tokio-tune.toml");
    let profile_path = root.join("tuning/ref-server/profile.toml");
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let dir = temp_dir("low-load-non-inferior");

    let plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            service: Some("ref-server".to_owned()),
            run_id: "noninf-1".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            runner_arch: None,
            points: None,
            seed: 0,
            profile_path: Some(profile_path.clone()),
            expected_connections: 1_000,
            min_shards_per_class: 1,
            top_k: 4,
            confirm_replicates: 4,
        },
    )
    .unwrap();

    let clean_netns = || {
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
    };

    let fp = fp_amd();

    // Case 1: Moderate cross_region p99 improvement right across -5% margin
    // (185ms -> ~175ms, SE ~3ms): p_lower >= alpha (too fast for [-5%, +5%]),
    // two-sided ci_high slightly > 0, yet p_upper << alpha (proven non-inferior).
    let win_dir = dir.join("win");
    fs::create_dir_all(&win_dir).unwrap();
    let win_file = win_dir.join("confirm-0-X64.jsonl");
    let win_pairs: [(u64, u64); 4] = [
        (185_000_000, 173_000_000),
        (185_000_000, 179_000_000),
        (185_000_000, 171_000_000),
        (185_000_000, 181_000_000),
    ];
    for scen in ["lan", "cross_region"] {
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            for (pair_idx, &(wb, wc)) in win_pairs.iter().enumerate() {
                let (base_p99, cand_p99) = match (scen, regime) {
                    ("cross_region", Regime::Moderate) => (wb, wc),
                    ("cross_region", _) => (180_000_000, 105_000_000),
                    _ => (2_200_000, 2_180_000),
                };
                let mut base = make_trial(
                    "shard-0-X64",
                    "baseline",
                    true,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    base_p99,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                base.run_id = "noninf-1".to_owned();
                base.server_netns = clean_netns();
                base.client_netns = clean_netns();

                let mut cand = make_trial(
                    "shard-0-X64",
                    COMMITTED_CANDIDATE_ID,
                    false,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    cand_p99,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                cand.run_id = "noninf-1".to_owned();
                cand.server_netns = clean_netns();
                cand.client_netns = clean_netns();

                append_trial_jsonl(&win_file, &base).unwrap();
                append_trial_jsonl(&win_file, &cand).unwrap();
            }
        }
    }
    let mut win_opts = EmitOptions::new(PipelineMode::Verify, "ref-server");
    win_opts.confirm_files = vec![win_file];
    win_opts.profile_path = Some(profile_path.clone());
    let win_out = run_emit(&harness, &plan, &win_opts).unwrap();
    assert!(
        win_out.report.overall_passed,
        "proven non-inferior improvement (p_upper < alpha, mean_diff < 0) must pass:\n{}",
        win_out.report_markdown
    );

    // Case 2: Noisy swings (mean_diff < 0 slightly, huge SE => p_upper >= alpha) must still fail closed.
    let noisy_dir = dir.join("noisy");
    fs::create_dir_all(&noisy_dir).unwrap();
    let noisy_file = noisy_dir.join("confirm-0-X64.jsonl");
    let noisy_pairs: [(u64, u64); 4] = [
        (185_000_000, 150_000_000),
        (185_000_000, 225_000_000),
        (185_000_000, 145_000_000),
        (185_000_000, 215_000_000),
    ];
    for scen in ["lan", "cross_region"] {
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            for (pair_idx, &(nb, nc)) in noisy_pairs.iter().enumerate() {
                let (base_p99, cand_p99) = match (scen, regime) {
                    ("cross_region", Regime::Moderate) => (nb, nc),
                    ("cross_region", _) => (180_000_000, 105_000_000),
                    _ => (2_200_000, 2_180_000),
                };
                let mut base = make_trial(
                    "shard-0-X64",
                    "baseline",
                    true,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    base_p99,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                base.run_id = "noninf-1".to_owned();
                base.server_netns = clean_netns();
                base.client_netns = clean_netns();

                let mut cand = make_trial(
                    "shard-0-X64",
                    COMMITTED_CANDIDATE_ID,
                    false,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    cand_p99,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                cand.run_id = "noninf-1".to_owned();
                cand.server_netns = clean_netns();
                cand.client_netns = clean_netns();

                append_trial_jsonl(&noisy_file, &base).unwrap();
                append_trial_jsonl(&noisy_file, &cand).unwrap();
            }
        }
    }
    let mut noisy_opts = EmitOptions::new(PipelineMode::Verify, "ref-server");
    noisy_opts.confirm_files = vec![noisy_file];
    noisy_opts.profile_path = Some(profile_path);
    let noisy_out = run_emit(&harness, &plan, &noisy_opts).unwrap();
    assert!(
        !noisy_out.report.overall_passed,
        "noisy low-load swings with p_upper >= alpha must still fail closed"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_peak_p99_respects_equivalence_margin_for_sub_margin_jitter() {
    use cargo_tokio_tune::pipeline::{
        COMMITTED_CANDIDATE_ID, EmitOptions, PlanOptions, build_plan, run_emit,
    };
    use tokio_tune_probe::TransportCountersDelta;

    let root = repo_root();
    let cfg_path = root.join("tuning/ref-server/tokio-tune.toml");
    let profile_path = root.join("tuning/ref-server/profile.toml");
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let dir = temp_dir("peak-margin");

    let plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            service: Some("ref-server".to_owned()),
            run_id: "peak-margin-1".to_owned(),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["ubuntu-24.04".to_owned()],
            runner_arch: None,
            points: None,
            seed: 0,
            profile_path: Some(profile_path.clone()),
            expected_connections: 1_000,
            min_shards_per_class: 1,
            top_k: 4,
            confirm_replicates: 4,
        },
    )
    .unwrap();

    let clean_netns = || {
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
    };

    let fp = fp_intel();

    // Case 1: +30us (+1.4%) on 2.15ms LAN peak is strictly inside 350us margin -> passes.
    let sub_dir = dir.join("sub");
    fs::create_dir_all(&sub_dir).unwrap();
    let sub_file = sub_dir.join("confirm-0-X64.jsonl");
    for scen in ["lan", "cross_region"] {
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            for pair_idx in 0..4usize {
                let (base_p99, cand_p99) = match (scen, regime) {
                    ("lan", Regime::Peak) => (2_150_000, 2_180_000),
                    ("cross_region", _) => (180_000_000, 120_000_000),
                    _ => (2_150_000, 2_150_000),
                };
                let mut base = make_trial(
                    "shard-0-X64",
                    "baseline",
                    true,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    base_p99,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                base.run_id = "peak-margin-1".to_owned();
                base.server_netns = clean_netns();
                base.client_netns = clean_netns();

                let mut cand = make_trial(
                    "shard-0-X64",
                    COMMITTED_CANDIDATE_ID,
                    false,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    cand_p99,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                cand.run_id = "peak-margin-1".to_owned();
                cand.server_netns = clean_netns();
                cand.client_netns = clean_netns();

                append_trial_jsonl(&sub_file, &base).unwrap();
                append_trial_jsonl(&sub_file, &cand).unwrap();
            }
        }
    }
    let mut sub_opts = EmitOptions::new(PipelineMode::Verify, "ref-server");
    sub_opts.confirm_files = vec![sub_file];
    sub_opts.profile_path = Some(profile_path.clone());
    let sub_out = run_emit(&harness, &plan, &sub_opts).unwrap();
    assert!(
        sub_out.report.overall_passed,
        "sub-margin +30us peak jitter must not fail verify:\n{}",
        sub_out.report_markdown
    );

    // Case 2: +750us (+35%) on 2.15ms LAN peak exceeds 500us margin -> fails closed.
    let reg_dir = dir.join("reg");
    fs::create_dir_all(&reg_dir).unwrap();
    let reg_file = reg_dir.join("confirm-0-X64.jsonl");
    for scen in ["lan", "cross_region"] {
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            for pair_idx in 0..4usize {
                let (base_p99, cand_p99) = match (scen, regime) {
                    ("lan", Regime::Peak) => (2_150_000, 2_900_000),
                    ("cross_region", _) => (180_000_000, 120_000_000),
                    _ => (2_150_000, 2_150_000),
                };
                let mut base = make_trial(
                    "shard-0-X64",
                    "baseline",
                    true,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    base_p99,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                base.run_id = "peak-margin-1".to_owned();
                base.server_netns = clean_netns();
                base.client_netns = clean_netns();

                let mut cand = make_trial(
                    "shard-0-X64",
                    COMMITTED_CANDIDATE_ID,
                    false,
                    &fp,
                    scen,
                    regime,
                    Some(pair_idx),
                    cand_p99,
                    1_000.0,
                    Some(0.0),
                    TrialStatus::Valid,
                );
                cand.run_id = "peak-margin-1".to_owned();
                cand.server_netns = clean_netns();
                cand.client_netns = clean_netns();

                append_trial_jsonl(&reg_file, &base).unwrap();
                append_trial_jsonl(&reg_file, &cand).unwrap();
            }
        }
    }
    let mut reg_opts = EmitOptions::new(PipelineMode::Verify, "ref-server");
    reg_opts.confirm_files = vec![reg_file];
    reg_opts.profile_path = Some(profile_path);
    let reg_out = run_emit(&harness, &plan, &reg_opts).unwrap();
    assert!(
        !reg_out.report.overall_passed,
        "above-margin peak p99 regression must fail verify"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_two_shard_median_consensus_and_lan_retrans_rate_floor() {
    use cargo_tokio_tune::pipeline::{
        COMMITTED_CANDIDATE_ID, EmitOptions, PlanOptions, build_plan, run_emit,
    };
    use tokio_tune_probe::TransportCountersDelta;

    let root = repo_root();
    let cfg_path = root.join("tuning/ref-server/tokio-tune.toml");
    let profile_path = root.join("tuning/ref-server/profile.toml");
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let dir = temp_dir("median-consensus-retrans-rate");

    let plan = build_plan(
        &harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            service: Some("ref-server".to_owned()),
            run_id: "median-rate-1".to_owned(),
            shards: 2,
            confirm_shards: Some(2),
            runners: vec!["ubuntu-24.04".to_owned()],
            runner_arch: None,
            points: None,
            seed: 0,
            profile_path: Some(profile_path.clone()),
            expected_connections: 1_000,
            min_shards_per_class: 1,
            top_k: 4,
            confirm_replicates: 4,
        },
    )
    .unwrap();

    let netns_with = |retrans: u64, out_segs: u64| {
        let mut deltas = BTreeMap::new();
        for key in [
            "UdpRcvbufErrors",
            "UdpSndbufErrors",
            "UdpInErrors",
            "TcpInSegs",
        ] {
            deltas.insert(key.to_owned(), 0);
        }
        deltas.insert("TcpOutSegs".to_owned(), out_segs);
        deltas.insert("TcpRetransSegs".to_owned(), retrans);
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
    };

    let fp = fp_intel();

    // Case 1: 2-shard class where 7/8 cross_region moderate pairs win by -10ms
    // and 1 pair hits a +75ms WAN retransmit outlier, plus sub-0.1% (0.02%)
    // LAN RACK-TLP excess retransmits -> passes verify.
    let pass_dir = dir.join("pass");
    fs::create_dir_all(&pass_dir).unwrap();
    let mut pass_files = Vec::new();
    for shard_idx in 0..2usize {
        let sid = format!("shard-{shard_idx}-X64");
        let file = pass_dir.join(format!("confirm-{shard_idx}-X64.jsonl"));
        for scen in ["lan", "cross_region"] {
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                for pair_idx in 0..4usize {
                    let (base_p99, cand_p99) = match (scen, regime) {
                        ("cross_region", Regime::Moderate) if shard_idx == 1 && pair_idx == 3 => {
                            (164_000_000, 239_000_000)
                        }
                        ("cross_region", Regime::Moderate) => (164_000_000, 152_000_000),
                        ("cross_region", _) => (180_000_000, 110_000_000),
                        _ => (2_200_000, 2_190_000),
                    };
                    // 0.02% LAN excess retransmits (6 excess / 30,000 segs per trial).
                    let (b_ret, c_ret) = if scen == "lan" && regime == Regime::Peak {
                        (5, 11)
                    } else {
                        (0, 0)
                    };
                    let mut base = make_trial(
                        &sid,
                        "baseline",
                        true,
                        &fp,
                        scen,
                        regime,
                        Some(pair_idx),
                        base_p99,
                        1_000.0,
                        Some(0.0),
                        TrialStatus::Valid,
                    );
                    base.run_id = "median-rate-1".to_owned();
                    base.server_netns = netns_with(0, 30_000);
                    base.client_netns = netns_with(b_ret, 30_000);

                    let mut cand = make_trial(
                        &sid,
                        COMMITTED_CANDIDATE_ID,
                        false,
                        &fp,
                        scen,
                        regime,
                        Some(pair_idx),
                        cand_p99,
                        1_000.0,
                        Some(0.0),
                        TrialStatus::Valid,
                    );
                    cand.run_id = "median-rate-1".to_owned();
                    cand.server_netns = netns_with(0, 30_000);
                    cand.client_netns = netns_with(c_ret, 30_000);

                    append_trial_jsonl(&file, &base).unwrap();
                    append_trial_jsonl(&file, &cand).unwrap();
                }
            }
        }
        pass_files.push(file);
    }
    let mut pass_opts = EmitOptions::new(PipelineMode::Verify, "ref-server");
    pass_opts.confirm_files = pass_files;
    pass_opts.profile_path = Some(profile_path.clone());
    let pass_out = run_emit(&harness, &plan, &pass_opts).unwrap();
    assert!(
        pass_out.report.overall_passed,
        "7/8 WAN wins with 1 outlier and 0.02% LAN RACK-TLP jitter must pass verify:\n{}",
        pass_out.report_markdown
    );

    // Case 2: >=0.1% (0.2%) LAN excess retransmits (60 excess / 30,000 segs) fails verify.
    let fail_dir = dir.join("fail");
    fs::create_dir_all(&fail_dir).unwrap();
    let mut fail_files = Vec::new();
    for shard_idx in 0..2usize {
        let sid = format!("shard-{shard_idx}-X64");
        let file = fail_dir.join(format!("confirm-{shard_idx}-X64.jsonl"));
        for scen in ["lan", "cross_region"] {
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                for pair_idx in 0..4usize {
                    let (b_ret, c_ret) = if scen == "lan" && regime == Regime::Peak {
                        (5, 65)
                    } else {
                        (0, 0)
                    };
                    let mut base = make_trial(
                        &sid,
                        "baseline",
                        true,
                        &fp,
                        scen,
                        regime,
                        Some(pair_idx),
                        if scen == "lan" {
                            2_200_000
                        } else {
                            180_000_000
                        },
                        1_000.0,
                        Some(0.0),
                        TrialStatus::Valid,
                    );
                    base.run_id = "median-rate-1".to_owned();
                    base.server_netns = netns_with(0, 30_000);
                    base.client_netns = netns_with(b_ret, 30_000);

                    let mut cand = make_trial(
                        &sid,
                        COMMITTED_CANDIDATE_ID,
                        false,
                        &fp,
                        scen,
                        regime,
                        Some(pair_idx),
                        if scen == "lan" {
                            2_200_000
                        } else {
                            110_000_000
                        },
                        1_000.0,
                        Some(0.0),
                        TrialStatus::Valid,
                    );
                    cand.run_id = "median-rate-1".to_owned();
                    cand.server_netns = netns_with(0, 30_000);
                    cand.client_netns = netns_with(c_ret, 30_000);

                    append_trial_jsonl(&file, &base).unwrap();
                    append_trial_jsonl(&file, &cand).unwrap();
                }
            }
        }
        fail_files.push(file);
    }
    let mut fail_opts = EmitOptions::new(PipelineMode::Verify, "ref-server");
    fail_opts.confirm_files = fail_files;
    fail_opts.profile_path = Some(profile_path);
    let fail_out = run_emit(&harness, &plan, &fail_opts).unwrap();
    assert!(
        !fail_out.report.overall_passed,
        "0.2% LAN retransmit regression must fail verify"
    );
    assert!(
        fail_out
            .report_markdown
            .contains("client.TcpRetransSegs increased in LAN scenario `lan`"),
        "expected LAN retransmit regression reason:\n{}",
        fail_out.report_markdown
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn open_pr_workflow_step_retires_only_previous_inventory_preserving_operator_manifests() {
    use std::os::unix::fs::PermissionsExt;

    let root = repo_root();
    let wf_text = fs::read_to_string(root.join(".github/workflows/tokio-tune.yml")).unwrap();
    let wf: serde_yaml_ng::Value = serde_yaml_ng::from_str(&wf_text).unwrap();
    let steps = wf["jobs"]["open-pr"]["steps"].as_sequence().unwrap();
    let open_pr_script = steps
        .iter()
        .find(|s| s["name"].as_str() == Some("Validate bundle allowlist and open pull request"))
        .and_then(|s| s["run"].as_str())
        .expect("open-pr validation step script must exist");

    let dir = temp_dir("open-pr-inventory");
    let bare = dir.join("remote.git");
    let work = dir.join("work");
    let stub_bin = dir.join("stub-bin");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&stub_bin).unwrap();

    // Stub `gh` so `gh pr create` succeeds offline.
    let gh_stub = stub_bin.join("gh");
    fs::write(
        &gh_stub,
        "#!/usr/bin/env sh\necho 'https://github.com/example/repo/pull/999'\n",
    )
    .unwrap();
    fs::set_permissions(&gh_stub, fs::Permissions::from_mode(0o755)).unwrap();

    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed:\nstdout={}\nstderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&bare, &["init", "--bare", "-b", "main"]);
    run_git(&work, &["init", "-b", "main"]);
    run_git(&work, &["config", "user.name", "Test"]);
    run_git(&work, &["config", "user.email", "test@example.com"]);
    run_git(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);

    // Seed `tuning/ref-server/` with:
    // - operator-owned `tokio-tune.toml`
    // - operator-owned `k8s-sysctls.production.yaml` (matches `is_allowed_rel`!)
    // - obsolete generated `k8s-sysctls.old-epyc.yaml` and `sysctl/99-ref-server.old-epyc.conf`
    // - previous `emit-report.json` listing ONLY generated files in `tune_bundle.files`
    let svc_dir = work.join("tuning/ref-server");
    fs::create_dir_all(svc_dir.join("sysctl")).unwrap();
    fs::write(svc_dir.join("tokio-tune.toml"), "# operator config\n").unwrap();
    fs::write(
        svc_dir.join("k8s-sysctls.production.yaml"),
        "# operator-maintained production manifest\n",
    )
    .unwrap();
    fs::write(svc_dir.join("k8s-sysctls.yaml"), "# old base k8s\n").unwrap();
    fs::write(
        svc_dir.join("k8s-sysctls.old-epyc.yaml"),
        "# obsolete class k8s\n",
    )
    .unwrap();
    fs::write(
        svc_dir.join("sysctl/99-ref-server.conf"),
        "# old base sysctl\n",
    )
    .unwrap();
    fs::write(
        svc_dir.join("sysctl/99-ref-server.old-epyc.conf"),
        "# obsolete class sysctl\n",
    )
    .unwrap();
    fs::write(svc_dir.join("profile.toml"), "schema_version = 2\n").unwrap();
    fs::write(
        svc_dir.join("emit-report.json"),
        serde_json::json!({
            "tune_bundle": {
                "service": "ref-server",
                "files": [
                    "profile.toml",
                    "report.md",
                    "emit-report.json",
                    "k8s-sysctls.yaml",
                    "k8s-sysctls.old-epyc.yaml",
                    "sysctl/99-ref-server.conf",
                    "sysctl/99-ref-server.old-epyc.conf"
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "seed"]);
    run_git(&work, &["push", "-u", "origin", "main"]);

    // Stage a new bundle omitting the obsolete `old-epyc` manifests.
    let staging = work.join("_staging_bundle");
    fs::create_dir_all(staging.join("sysctl")).unwrap();
    fs::write(
        staging.join("profile.toml"),
        "schema_version = 2\n# updated\n",
    )
    .unwrap();
    fs::write(staging.join("report.md"), "# updated report\n").unwrap();
    fs::write(staging.join("k8s-sysctls.yaml"), "# updated base k8s\n").unwrap();
    fs::write(
        staging.join("sysctl/99-ref-server.conf"),
        "# updated base sysctl\n",
    )
    .unwrap();
    fs::write(
        staging.join("emit-report.json"),
        serde_json::json!({
            "tune_bundle": {
                "service": "ref-server",
                "files": [
                    "profile.toml",
                    "report.md",
                    "emit-report.json",
                    "k8s-sysctls.yaml",
                    "sysctl/99-ref-server.conf"
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    let summary_file = dir.join("summary.md");
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{orig_path}", stub_bin.display());

    let out = Command::new("bash")
        .arg("-c")
        .arg(open_pr_script)
        .current_dir(&work)
        .env("PATH", new_path)
        .env("GH_TOKEN", "dummy")
        .env("SERVICE", "ref-server")
        .env("RUN_ID", "4242")
        .env("RUN_ATTEMPT", "1")
        .env("DEFAULT_BRANCH", "main")
        .env("GITHUB_STEP_SUMMARY", &summary_file)
        .env("GIT_AUTHOR_NAME", "github-actions[bot]")
        .env("GIT_AUTHOR_EMAIL", "bot@example.com")
        .env("GIT_COMMITTER_NAME", "github-actions[bot]")
        .env("GIT_COMMITTER_EMAIL", "bot@example.com")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "open-pr script failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Obsolete generated files listed in the previous inventory MUST be deleted.
    assert!(
        !svc_dir.join("k8s-sysctls.old-epyc.yaml").exists(),
        "obsolete generated k8s manifest must be removed"
    );
    assert!(
        !svc_dir.join("sysctl/99-ref-server.old-epyc.conf").exists(),
        "obsolete generated sysctl companion must be removed"
    );
    // Operator-owned files (including allowlist-matching `k8s-sysctls.production.yaml`) MUST survive!
    assert_eq!(
        fs::read_to_string(svc_dir.join("k8s-sysctls.production.yaml")).unwrap(),
        "# operator-maintained production manifest\n"
    );
    assert_eq!(
        fs::read_to_string(svc_dir.join("tokio-tune.toml")).unwrap(),
        "# operator config\n"
    );
    // New generated files MUST be installed.
    assert!(
        fs::read_to_string(svc_dir.join("profile.toml"))
            .unwrap()
            .contains("# updated")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn plan_workflow_step_derives_affected_services_from_pr_diff() {
    use std::os::unix::fs::PermissionsExt;

    let root = repo_root();
    let wf_text = fs::read_to_string(root.join(".github/workflows/tokio-tune.yml")).unwrap();
    let wf: serde_yaml_ng::Value = serde_yaml_ng::from_str(&wf_text).unwrap();
    let steps = wf["jobs"]["plan"]["steps"].as_sequence().unwrap();
    let plan_script = steps
        .iter()
        .find(|s| s["name"].as_str() == Some("Generate plan.json and matrix outputs"))
        .and_then(|s| s["run"].as_str())
        .expect("plan step script must exist");

    let dir = temp_dir("plan-pr-services");
    let work = dir.join("work");
    fs::create_dir_all(work.join("bin")).unwrap();

    // Stub `./bin/cargo-tokio-tune` that writes a marker plan.json at `--out <path>`.
    let stub_cli = work.join("bin/cargo-tokio-tune");
    fs::write(
        &stub_cli,
        r#"#!/usr/bin/env sh
set -eu
OUT=""
SVC=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --service) SVC="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf '{"service":"%s"}\n' "$SVC" > "$OUT"
"#,
    )
    .unwrap();
    fs::set_permissions(&stub_cli, fs::Permissions::from_mode(0o755)).unwrap();

    let run_git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .current_dir(&work)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed:\nstdout={}\nstderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.name", "Test"]);
    run_git(&["config", "user.email", "test@example.com"]);

    for svc in ["ref-server", "payments"] {
        let sdir = work.join("tuning").join(svc);
        fs::create_dir_all(&sdir).unwrap();
        fs::write(sdir.join("tokio-tune.toml"), "# cfg\n").unwrap();
        fs::write(sdir.join("profile.toml"), "schema_version = 2\n").unwrap();
    }
    fs::write(work.join("Cargo.lock"), "# lock v1\n").unwrap();
    run_git(&["add", "tuning", "Cargo.lock"]);
    run_git(&["commit", "-m", "base"]);
    let base_sha = run_git(&["rev-parse", "HEAD"]);

    let run_plan_case = |event: &str, base: &str| -> BTreeMap<String, String> {
        let _ = fs::remove_dir_all(work.join("plans"));
        let gh_out = dir.join("github_output");
        fs::write(&gh_out, "").unwrap();
        let out = Command::new("sh")
            .arg("-c")
            .arg(plan_script)
            .current_dir(&work)
            .env("EVENT_NAME", event)
            .env("PR_BASE_SHA", base)
            .env("RUN_ID", "777")
            .env("GITHUB_OUTPUT", &gh_out)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "plan script ({event}) failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let text = fs::read_to_string(&gh_out).unwrap();
        text.lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    };

    // Case 1: PR changes ONLY `tuning/payments/profile.toml` -> must verify ONLY `payments`.
    fs::write(
        work.join("tuning/payments/profile.toml"),
        "schema_version = 2\n# tuned\n",
    )
    .unwrap();
    run_git(&["add", "tuning/payments/profile.toml"]);
    run_git(&["commit", "-m", "update payments profile"]);

    let out1 = run_plan_case("pull_request", &base_sha);
    assert_eq!(
        out1.get("services").map(String::as_str),
        Some("[\"payments\"]")
    );
    assert_eq!(out1.get("mode").map(String::as_str), Some("verify"));
    assert!(work.join("plans/payments/plan.json").is_file());
    assert!(!work.join("plans/ref-server/plan.json").exists());

    // Case 2: PR also changes `Cargo.lock` -> must verify ALL configured services.
    fs::write(work.join("Cargo.lock"), "# lock v2\n").unwrap();
    run_git(&["add", "Cargo.lock"]);
    run_git(&["commit", "-m", "bump Cargo.lock"]);

    let out2 = run_plan_case("pull_request", &base_sha);
    assert_eq!(
        out2.get("services").map(String::as_str),
        Some("[\"payments\",\"ref-server\"]")
    );
    assert!(work.join("plans/payments/plan.json").is_file());
    assert!(work.join("plans/ref-server/plan.json").is_file());

    // Case 3: Scheduled verify -> verifies ALL configured services.
    let out3 = run_plan_case("schedule", "");
    assert_eq!(
        out3.get("services").map(String::as_str),
        Some("[\"payments\",\"ref-server\"]")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn plan_workflow_step_batches_11_service_scheduled_matrix_within_gha_256_limit() {
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;

    let root = repo_root();
    let wf_text = fs::read_to_string(root.join(".github/workflows/tokio-tune.yml")).unwrap();
    let wf: serde_yaml_ng::Value = serde_yaml_ng::from_str(&wf_text).unwrap();
    let plan_script = wf["jobs"]["plan"]["steps"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|s| s["name"].as_str() == Some("Generate plan.json and matrix outputs"))
        .and_then(|s| s["run"].as_str())
        .expect("plan step script must exist");
    let confirm_script = wf["jobs"]["confirm"]["steps"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|s| s["name"].as_str() == Some("Run paired A/B/B/A confirm shard"))
        .and_then(|s| s["run"].as_str())
        .expect("confirm step script must exist");
    let confirm_runners = wf["jobs"]["confirm"]["strategy"]["matrix"]["runner"]
        .as_sequence()
        .expect("confirm matrix.runner must be static list")
        .len();
    assert_eq!(confirm_runners, 2);

    let dir = temp_dir("plan-11-services-schedule");
    let work = dir.join("work");
    fs::create_dir_all(work.join("bin")).unwrap();

    // Stub `./bin/cargo-tokio-tune` handling both `plan` and `confirm`.
    let stub_cli = work.join("bin/cargo-tokio-tune");
    fs::write(
        &stub_cli,
        r#"#!/usr/bin/env sh
set -eu
SUB="$1"
shift
OUT=""
SVC=""
CFG=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --service) SVC="$2"; shift 2 ;;
    -c) CFG="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf '{"subcommand":"%s","service":"%s","config":"%s"}\n' "$SUB" "$SVC" "$CFG" > "$OUT"
"#,
    )
    .unwrap();
    fs::set_permissions(&stub_cli, fs::Permissions::from_mode(0o755)).unwrap();

    let mut expected_services: Vec<String> = Vec::new();
    for i in 1..=11 {
        let svc = format!("svc-{i:02}");
        let sdir = work.join("tuning").join(&svc);
        fs::create_dir_all(&sdir).unwrap();
        fs::write(sdir.join("tokio-tune.toml"), "# cfg\n").unwrap();
        fs::write(sdir.join("profile.toml"), "schema_version = 2\n").unwrap();
        expected_services.push(svc);
    }

    let gh_out = dir.join("github_output_11");
    fs::write(&gh_out, "").unwrap();
    let out = Command::new("sh")
        .arg("-c")
        .arg(plan_script)
        .current_dir(&work)
        .env("EVENT_NAME", "schedule")
        .env("RUN_ID", "1100")
        .env("GITHUB_OUTPUT", &gh_out)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "plan script (11-service schedule) failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let outputs: BTreeMap<String, String> = fs::read_to_string(&gh_out)
        .unwrap()
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();

    let services: Vec<String> = serde_json::from_str(&outputs["services"]).unwrap();
    assert_eq!(services, expected_services);

    let confirm_shards: Vec<u64> = serde_json::from_str(&outputs["confirm_shards"]).unwrap();
    assert_eq!(confirm_shards.len(), 12, "schedule uses 12 confirm shards");

    let confirm_batches: Vec<serde_json::Value> =
        serde_json::from_str(&outputs["confirm_service_batches"]).unwrap();
    let total_confirm_jobs = confirm_batches.len() * confirm_shards.len() * confirm_runners;
    assert!(
        total_confirm_jobs <= 256,
        "11-service scheduled confirm matrix expanded to {total_confirm_jobs} jobs (> 256)"
    );
    assert_eq!(
        confirm_batches.len(),
        10,
        "11 services with 12 shards × 2 runners should pack into 10 batches (240 jobs <= 256)"
    );

    let mut seen_services = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut multi_service_batch: Option<String> = None;
    for batch in &confirm_batches {
        let id = batch["id"].as_u64().expect("batch id must be u64");
        assert!(seen_ids.insert(id), "duplicate batch id {id}");
        let svcs_csv = batch["services"]
            .as_str()
            .expect("batch services must be string");
        let members: Vec<&str> = svcs_csv.split(',').collect();
        if members.len() > 1 {
            multi_service_batch = Some(svcs_csv.to_owned());
        }
        for svc in members {
            assert!(
                seen_services.insert(svc.to_owned()),
                "service {svc} duplicated across confirm batches"
            );
            assert!(
                work.join("plans").join(svc).join("plan.json").is_file(),
                "plan.json missing for {svc}"
            );
        }
    }
    let expected_set: BTreeSet<String> = expected_services.iter().cloned().collect();
    assert_eq!(
        seen_services, expected_set,
        "every configured service must appear in exactly one confirm batch"
    );

    let emit_batches: Vec<serde_json::Value> =
        serde_json::from_str(&outputs["emit_service_batches"]).unwrap();
    assert!(emit_batches.len() <= 256);
    assert_eq!(emit_batches.len(), 11);

    // Execute the actual `confirm` step script against the multi-service batch to verify
    // it runs every service in the batch into isolated `confirm-out/<svc>/` paths.
    let batch_csv =
        multi_service_batch.expect("11 services must produce at least one multi-service batch");
    fs::rename(work.join("plans"), work.join("plan")).unwrap();
    let confirm_out = Command::new("sh")
        .arg("-c")
        .arg(confirm_script)
        .current_dir(&work)
        .env("MODE", "verify")
        .env("SHARD", "0")
        .env("RUNNER_ARCH_TOKEN", "X64")
        .env("SERVICE_BATCH", &batch_csv)
        .env("DURATION", "10s")
        .output()
        .unwrap();
    assert!(
        confirm_out.status.success(),
        "confirm batch script failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&confirm_out.stdout),
        String::from_utf8_lossy(&confirm_out.stderr)
    );
    for svc in batch_csv.split(',') {
        let out_file = work
            .join("confirm-out")
            .join(svc)
            .join("confirm-0-X64.jsonl");
        assert!(
            out_file.is_file(),
            "batched confirm step must write isolated artifact for {svc}"
        );
        let body = fs::read_to_string(&out_file).unwrap();
        assert!(
            body.contains(&format!("tuning/{svc}/tokio-tune.toml")),
            "expected config for {svc} in {body}"
        );
    }

    // Also verify larger fleet (25 services on schedule) still stays <= 256 jobs.
    for i in 12..=25 {
        let svc = format!("svc-{i:02}");
        let sdir = work.join("tuning").join(&svc);
        fs::create_dir_all(&sdir).unwrap();
        fs::write(sdir.join("tokio-tune.toml"), "# cfg\n").unwrap();
        fs::write(sdir.join("profile.toml"), "schema_version = 2\n").unwrap();
    }
    let gh_out_25 = dir.join("github_output_25");
    fs::write(&gh_out_25, "").unwrap();
    let out25 = Command::new("sh")
        .arg("-c")
        .arg(plan_script)
        .current_dir(&work)
        .env("EVENT_NAME", "schedule")
        .env("RUN_ID", "2500")
        .env("GITHUB_OUTPUT", &gh_out_25)
        .output()
        .unwrap();
    assert!(out25.status.success());
    let outputs25: BTreeMap<String, String> = fs::read_to_string(&gh_out_25)
        .unwrap()
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    let batches25: Vec<serde_json::Value> =
        serde_json::from_str(&outputs25["confirm_service_batches"]).unwrap();
    assert!(batches25.len() * 12 * confirm_runners <= 256);
    let covered25: BTreeSet<String> = batches25
        .iter()
        .flat_map(|b| b["services"].as_str().unwrap().split(','))
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(covered25.len(), 25);

    let _ = fs::remove_dir_all(&dir);
}
