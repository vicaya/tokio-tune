//! Implementations of the five GitHub Actions fan-out pipeline stages:
//! [`build_plan`], [`run_explore`], [`run_fit`], [`run_confirm`], and
//! [`run_emit`] (`docs/design.md` §6, §7, §9).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use semver::Version;
use serde::{Deserialize, Serialize};
use tokio_tune::{
    Bandwidth, DurationSpec, H2Config, HostFingerprint, HostMatch, Http1Config, Meta,
    NetworkEnvelope, Profile, QuinnConfig, QuinnOverride, RuntimeConfig, RuntimeOverride,
    SUPPORTED_SCHEMA_VERSION, SocketConfig,
};
use tokio_tune_probe::TransportCountersDelta;

use crate::harness_config::{HarnessConfig, KnobValue, ScenarioConfig};
use crate::netns_runner::{DEFAULT_ENDPOINT_QDISC, validate_qdisc_name};
use crate::pipeline::sobol::{
    ALLOWED_SEARCHED_SYSCTLS, apply_knobs_to_profile, effective_host_match_for_confirmed_profile,
    extract_profile_knobs_for_host, sample_sobol_design, sha256_hex,
    synthesize_emitted_profile_with_matches,
};
use crate::pipeline::surrogate::{
    FittedSurrogate, KnobImportance, SurrogateConfig, SurrogateObservation, SurrogateProposal,
    canonical_knobs_key, validate_knobs_in_space,
};
use crate::pipeline::{
    BASELINE_CANDIDATE_ID, COMMITTED_CANDIDATE_ID, CandidateFitScore, CandidateSpec,
    ClassEmitReport, ClassFitSummary, ClassVerdict, CoverageGap, DEFAULT_CONFIRM_REPLICATES,
    DEFAULT_GHA_RUNNERS, DEFAULT_MIN_SHARDS_PER_CLASS, DEFAULT_TOP_K, EmitReport, ExpectedShard,
    FitResult, GhaMatrix, MissingShard, PIPELINE_SCHEMA_VERSION, PipelineError, PipelineMode,
    PlanManifest, RegimeEmitSummary, RejectedCandidateSummary, ScenarioEmitSummary,
    ShardAssignment, TrialExecutor, TrialRequest, TuneBundleInventory, canonical_shard_id,
    infer_runner_arch, normalize_runner_arch, validate_safe_identifier,
    write_regular_file_nofollow,
};
use crate::stats::{
    AbOrder, CandidateEvaluation, CandidateScenarioScore, CpuRequestSample, CrossCheckPolicy,
    GuardVerdict, KneeCalibrationConfig, KneeProbeResult, LatencyEquivalenceReport,
    NetworkHealthInput, PairedSample, PairedSummary, Regime, RegimeSchedule, TostResult,
    TostVerdict, TrialRecord, TrialStatus, append_trial_jsonl_to_writer, calibrate_knee,
    evaluate_idle_cpu_guard, evaluate_latency_equivalence, evaluate_network_health_guard,
    evaluate_overload_guard, open_regular_file_nofollow, rank_candidates, read_trials_jsonl,
    student_t_cdf,
};
use crate::sysctl::{
    BaselineSysctls, DEFAULT_EXPECTED_CONNECTIONS, DEFAULT_PAGE_SIZE_BYTES, DerivedOverrides,
    EmittedSysctlBundle, HostKernelCaps, K8sVersion, SearchedSysctls, SysctlEmitOptions,
    SysctlPlan, SysctlTier, VerifiedQdisc, emit_bundle, plan_sysctls, validate_service_name,
};

// ============================================================================
// Stage 1: `plan`
// ============================================================================

/// Options for [`build_plan`].
#[derive(Debug, Clone)]
pub struct PlanOptions {
    /// Pipeline operating mode (`tune` or `verify`).
    pub mode: PipelineMode,
    /// Optional pinned service identity (Kubernetes DNS-1123 label, e.g.
    /// `"api-server"`).
    ///
    /// In `verify` mode, required when `<bundle>/sysctl/` contains companion
    /// files for multiple services, and automatically pinned when a single
    /// unique service is present so `confirm` and `emit` evaluate the same
    /// service bundle.
    pub service: Option<String>,
    /// Unique run identifier stamped on `plan.json` and all trial records.
    pub run_id: String,
    /// Number of fan-out shards (`explore` shards in `tune` mode, `confirm`
    /// shards in `verify` mode).
    pub shards: usize,
    /// Optional explicit confirm shard count in `tune` mode (defaults to `shards`).
    pub confirm_shards: Option<usize>,
    /// Ephemeral GitHub-hosted runner labels (defaults to `ubuntu-24.04`,
    /// `ubuntu-24.04-arm`).
    pub runners: Vec<String>,
    /// Optional explicit canonical runner architecture token (e.g. `"X64"` or
    /// `"ARM64"` from GitHub Actions `runner.arch`). Valid only when `runners`
    /// contains a single runner label; preserves the custom label as metadata
    /// without guessing architecture from the label text.
    pub runner_arch: Option<String>,
    /// Number of Sobol design points to generate in `tune` mode (default
    /// `max(shards * 4, 16)`).
    pub points: Option<usize>,
    /// Deterministic Sobol XOR digital-shift seed (default `0`).
    pub seed: u64,
    /// Base profile (`tune` mode, optional) or committed `profile.toml`
    /// (`verify` mode, required).
    pub profile_path: Option<PathBuf>,
    /// Expected concurrent connections used consistently across `explore`,
    /// `confirm`, and `emit` for `net.ipv4.udp_mem` derivation and HTTP/2
    /// userspace memory checks (§7.1, §7.2).
    pub expected_connections: u64,
    /// Minimum distinct shards per host class before reporting a coverage gap.
    pub min_shards_per_class: usize,
    /// Top-K candidates per host class promoted by `fit` to `confirm`.
    pub top_k: usize,
    /// Planned maximum paired A/B/B/A replicates per `(candidate, scenario, regime)`
    /// executed by each confirm shard (default `4`).
    pub confirm_replicates: usize,
}

impl Default for PlanOptions {
    fn default() -> Self {
        Self {
            mode: PipelineMode::Verify,
            service: None,
            run_id: "local-run".to_owned(),
            shards: 6,
            confirm_shards: None,
            runners: DEFAULT_GHA_RUNNERS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            runner_arch: None,
            points: None,
            seed: 0,
            profile_path: None,
            expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
            min_shards_per_class: DEFAULT_MIN_SHARDS_PER_CLASS,
            top_k: DEFAULT_TOP_K,
            confirm_replicates: DEFAULT_CONFIRM_REPLICATES,
        }
    }
}

/// Build a deterministic [`PlanManifest`] for either `tune` mode (Sobol
/// quasi-random design partitioned across shards so every shard carries work
/// for all host classes) or `verify` mode (confirm-only plan targeting the
/// committed `profile.toml` vs baseline defaults).
pub fn build_plan(
    harness: &HarnessConfig,
    opts: &PlanOptions,
) -> Result<PlanManifest, PipelineError> {
    build_plan_inner(harness, opts, None)
}

/// Build a follow-up `tune`-mode [`PlanManifest`] seeded with surrogate-proposed
/// refinements from a prior [`FitResult`] (`cargo tokio-tune plan --from-fit`),
/// validating every proposed knob strictly against `[space.*]` and supplementing
/// remaining explore budget with fresh scrambled Sobol points.
pub fn build_plan_with_surrogate(
    harness: &HarnessConfig,
    opts: &PlanOptions,
    prior_fit: &FitResult,
) -> Result<PlanManifest, PipelineError> {
    if opts.mode != PipelineMode::Tune {
        return Err(PipelineError::ModeViolation {
            reason: "`plan --from-fit` is only allowed in `tune` mode".to_owned(),
        });
    }
    if prior_fit.mode != PipelineMode::Tune {
        return Err(PipelineError::ModeViolation {
            reason: "prior fit.json must be from `tune` mode".to_owned(),
        });
    }
    build_plan_inner(harness, opts, Some(prior_fit))
}

fn build_plan_inner(
    harness: &HarnessConfig,
    opts: &PlanOptions,
    prior_fit: Option<&FitResult>,
) -> Result<PlanManifest, PipelineError> {
    harness.validate()?;
    validate_safe_identifier("run_id", &opts.run_id)?;
    if let Some(ref svc) = opts.service {
        validate_service_name(svc)?;
    }
    if opts.shards == 0 {
        return Err(PipelineError::InvalidInput {
            field: "shards".to_owned(),
            reason: "shards must be >= 1".to_owned(),
        });
    }
    if opts.expected_connections == 0 {
        return Err(PipelineError::InvalidInput {
            field: "expected_connections".to_owned(),
            reason: "expected_connections must be >= 1".to_owned(),
        });
    }
    if opts.min_shards_per_class == 0 {
        return Err(PipelineError::InvalidInput {
            field: "min_shards_per_class".to_owned(),
            reason: "min_shards_per_class must be >= 1".to_owned(),
        });
    }
    if opts.top_k == 0 {
        return Err(PipelineError::InvalidInput {
            field: "top_k".to_owned(),
            reason: "top_k must be >= 1".to_owned(),
        });
    }
    if opts.confirm_replicates == 0 {
        return Err(PipelineError::InvalidInput {
            field: "confirm_replicates".to_owned(),
            reason: "confirm_replicates must be >= 1".to_owned(),
        });
    }
    let runners: Vec<String> = if opts.runners.is_empty() {
        DEFAULT_GHA_RUNNERS
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    } else {
        opts.runners.clone()
    };
    let explicit_arch = if let Some(ref raw_arch) = opts.runner_arch {
        if runners.len() != 1 {
            return Err(PipelineError::InvalidInput {
                field: "runner_arch".to_owned(),
                reason: format!(
                    "`--runner-arch` requires exactly one `--runner` label (got {} runners); omit `--runner-arch` when planning multi-architecture matrices",
                    runners.len()
                ),
            });
        }
        let norm = normalize_runner_arch(raw_arch);
        validate_safe_identifier("runner_arch", &norm)?;
        Some(norm)
    } else {
        None
    };

    let mut seen_runners = BTreeSet::new();
    let mut seen_arches: BTreeMap<String, &str> = BTreeMap::new();
    let mut runner_arches: Vec<(String, String)> = Vec::with_capacity(runners.len());
    for runner in &runners {
        validate_safe_identifier("runners", runner)?;
        if !seen_runners.insert(runner.as_str()) {
            return Err(PipelineError::InvalidInput {
                field: "runners".to_owned(),
                reason: format!("duplicate runner label `{runner}`"),
            });
        }
        let arch = explicit_arch
            .clone()
            .unwrap_or_else(|| infer_runner_arch(runner));
        if let Some(prev) = seen_arches.insert(arch.clone(), runner.as_str()) {
            return Err(PipelineError::InvalidInput {
                field: "runners".to_owned(),
                reason: format!(
                    "runner labels `{prev}` and `{runner}` both map to architecture `{arch}`, which would collide on `shard-<N>-{arch}` and `<stage>-<N>-{arch}.jsonl`; supply at most one runner label per architecture"
                ),
            });
        }
        runner_arches.push((runner.clone(), arch));
    }

    let scenarios = harness.scenario_names();
    let (loaded_profile, committed_profile_sha256) = if let Some(ref p) = opts.profile_path {
        let bytes = fs::read(p).map_err(|source| PipelineError::Io {
            path: p.clone(),
            source,
        })?;
        let text = String::from_utf8(bytes.clone()).map_err(|e| PipelineError::InvalidInput {
            field: "profile".to_owned(),
            reason: format!("profile {} is not valid UTF-8: {e}", p.display()),
        })?;
        let parsed = Profile::from_toml_str(&text)?;
        (Some(parsed), Some(sha256_hex(&bytes)))
    } else {
        (None, None)
    };

    match opts.mode {
        PipelineMode::Verify => {
            let Some(ref committed_path) = opts.profile_path else {
                return Err(PipelineError::InvalidInput {
                    field: "profile".to_owned(),
                    reason: "`plan --mode verify` requires `--profile <committed profile.toml>`"
                        .to_owned(),
                });
            };
            let (pinned_service, committed_sysctl_sha256) =
                collect_committed_sysctl_hashes(committed_path, opts.service.as_deref())?;
            let confirm_shard_count = opts.confirm_shards.unwrap_or(opts.shards);
            if confirm_shard_count == 0 {
                return Err(PipelineError::InvalidInput {
                    field: "confirm_shards".to_owned(),
                    reason: "confirm_shards must be >= 1".to_owned(),
                });
            }
            let expected_confirm_shards =
                build_expected_shards(confirm_shard_count, &runner_arches, "confirm");
            let matrix = GhaMatrix {
                shard: (0..confirm_shard_count).collect(),
                runner: runners.clone(),
            };
            let manifest = PlanManifest {
                schema_version: PIPELINE_SCHEMA_VERSION,
                run_id: opts.run_id.clone(),
                mode: PipelineMode::Verify,
                service: pinned_service,
                seed: 0,
                scenarios,
                runners,
                matrix,
                explore_shard_count: 0,
                confirm_shard_count,
                explore_shards: Vec::new(),
                expected_explore_shards: Vec::new(),
                expected_confirm_shards,
                committed_profile_path: opts.profile_path.clone(),
                committed_profile_sha256,
                generated_base_profile_sha256: None,
                committed_sysctl_sha256,
                expected_connections: opts.expected_connections,
                min_shards_per_class: opts.min_shards_per_class,
                top_k: opts.top_k,
                confirm_replicates: opts.confirm_replicates,
            };
            manifest.validate()?;
            Ok(manifest)
        }
        PipelineMode::Tune => {
            let num_points = opts.points.unwrap_or_else(|| (opts.shards * 4).max(16));
            let design_points: Vec<BTreeMap<String, KnobValue>> = if let Some(fit) = prior_fit {
                let mut pts = Vec::with_capacity(num_points);
                let mut seen_keys = BTreeSet::new();
                let mut proposals: Vec<&SurrogateProposal> =
                    fit.surrogate_global_proposals.iter().collect();
                for cls in fit.per_class.values() {
                    proposals.extend(cls.surrogate_proposals.iter());
                }
                for prop in proposals {
                    validate_knobs_in_space(&harness.space, &prop.candidate.knobs)?;
                    if pts.len() >= num_points {
                        continue;
                    }
                    let key = canonical_knobs_key(&prop.candidate.knobs);
                    if seen_keys.insert(key) {
                        pts.push(prop.candidate.knobs.clone());
                    }
                }
                if pts.len() < num_points {
                    let draw_seed = opts.seed.wrapping_add(0x50B0_1EED_0001);
                    let sobol_budget = num_points.saturating_add(pts.len()).saturating_mul(2);
                    let sobol_points =
                        sample_sobol_design(&harness.space, sobol_budget, draw_seed)?;
                    for knobs in sobol_points {
                        if pts.len() >= num_points {
                            break;
                        }
                        let key = canonical_knobs_key(&knobs);
                        if seen_keys.insert(key) {
                            pts.push(knobs);
                        }
                    }
                }
                pts
            } else {
                sample_sobol_design(&harness.space, num_points, opts.seed)?
            };

            // Validate every generated Sobol candidate against the base profile
            // upfront so bad `[space.*]` values fail fast during `plan`.
            let (base_profile, generated_base_profile_sha256) = match loaded_profile {
                Some(prof) => (prof, None),
                None => {
                    let generated = default_base_profile_for_harness(harness);
                    let digest = canonical_profile_sha256(&generated)?;
                    (generated, Some(digest))
                }
            };
            let mut candidates = Vec::with_capacity(design_points.len());
            for (idx, knobs) in design_points.into_iter().enumerate() {
                let _ = apply_knobs_to_profile(&base_profile, &knobs)?;
                candidates.push(CandidateSpec {
                    candidate_id: format!("cand-{idx:03}"),
                    knobs,
                });
            }

            let mut explore_shards: Vec<ShardAssignment> = (0..opts.shards)
                .map(|shard| ShardAssignment {
                    shard,
                    candidates: Vec::new(),
                })
                .collect();
            for (idx, cand) in candidates.into_iter().enumerate() {
                explore_shards[idx % opts.shards].candidates.push(cand);
            }

            let confirm_shard_count = opts.confirm_shards.unwrap_or(opts.shards);
            if confirm_shard_count == 0 {
                return Err(PipelineError::InvalidInput {
                    field: "confirm_shards".to_owned(),
                    reason: "confirm_shards must be >= 1".to_owned(),
                });
            }
            let expected_explore_shards =
                build_expected_shards(opts.shards, &runner_arches, "trials");
            let expected_confirm_shards =
                build_expected_shards(confirm_shard_count, &runner_arches, "confirm");
            let matrix = GhaMatrix {
                shard: (0..opts.shards).collect(),
                runner: runners.clone(),
            };
            let manifest = PlanManifest {
                schema_version: PIPELINE_SCHEMA_VERSION,
                run_id: opts.run_id.clone(),
                mode: PipelineMode::Tune,
                service: opts.service.clone(),
                seed: opts.seed,
                scenarios,
                runners,
                matrix,
                explore_shard_count: opts.shards,
                confirm_shard_count,
                explore_shards,
                expected_explore_shards,
                expected_confirm_shards,
                committed_profile_path: opts.profile_path.clone(),
                committed_profile_sha256,
                generated_base_profile_sha256,
                committed_sysctl_sha256: BTreeMap::new(),
                expected_connections: opts.expected_connections,
                min_shards_per_class: opts.min_shards_per_class,
                top_k: opts.top_k,
                confirm_replicates: opts.confirm_replicates,
            };
            manifest.validate()?;
            Ok(manifest)
        }
    }
}

fn build_expected_shards(
    shards: usize,
    runner_arches: &[(String, String)],
    file_prefix: &str,
) -> Vec<ExpectedShard> {
    let mut out = Vec::with_capacity(shards * runner_arches.len());
    for shard in 0..shards {
        for (runner, arch) in runner_arches {
            let shard_id = canonical_shard_id(shard, arch);
            let expected_file = format!("{file_prefix}-{shard}-{arch}.jsonl");
            out.push(ExpectedShard {
                shard,
                runner: runner.clone(),
                arch: arch.clone(),
                shard_id,
                expected_file,
            });
        }
    }
    out
}

/// Construct a valid minimal Schema v2 base [`Profile`] with a `[network]`
/// envelope derived from the widest configured WAN scenario (so `bdp`
/// expressions in `[space.*]` always resolve cleanly even when no base
/// `profile.toml` was supplied) and an untuned `[runtime.main]` section so
/// services using `#[tokio_tune::main]` can always boot even when no runtime
/// knobs are searched.
#[must_use]
pub fn default_base_profile_for_harness(harness: &HarnessConfig) -> Profile {
    let mut max_rtt = Duration::from_millis(80);
    let mut target_bw_bps: u64 = 1_000_000_000; // 1 Gbit/s default
    for scen in &harness.scenarios {
        let rtt = scen.nominal_rtt();
        if rtt > Duration::ZERO && rtt >= max_rtt {
            max_rtt = rtt;
            if let Some(rate) = scen.netem.rate
                && rate.bits_per_sec() > 0
            {
                target_bw_bps = rate.bits_per_sec();
            }
        }
    }
    let mut runtime = BTreeMap::new();
    runtime.insert("main".to_owned(), RuntimeConfig::default());

    Profile {
        schema_version: SUPPORTED_SCHEMA_VERSION,
        meta: None,
        network: Some(NetworkEnvelope {
            target_rtt: DurationSpec::new(max_rtt),
            target_bandwidth: Bandwidth::from_bits_per_sec(target_bw_bps),
        }),
        runtime,
        socket: BTreeMap::new(),
        quinn: BTreeMap::new(),
        h2: BTreeMap::new(),
        http1: BTreeMap::new(),
    }
}

/// Materialize an explicit untuned defaults Schema v2 [`Profile`] for baseline
/// calibration, measurement trials, and non-adopting `emit` fallbacks.
///
/// Services using `#[tokio_tune::main]` (with or without `embed = "..."`) or
/// `Profile::discover(...)` unconditionally require a valid profile via
/// `TOKIO_TUNE_PROFILE`: leaving `TOKIO_TUNE_PROFILE` unset causes binaries
/// without an embedded profile to panic, and causes binaries with an embedded
/// profile to measure their embedded tuning settings instead of untuned
/// defaults. This helper emits every section expected by `template` and
/// `harness.space` (falling back to `[runtime.main]` if no runtime sections are
/// declared), preserving only non-tunable structural wiring (`runtime.<n>.flavor`
/// and `quinn.<n>.socket`, including any host-conditional `when` rules that
/// select `flavor` or `socket`) while clearing every tuning knob and stripping
/// all non-structural `[[...when]]` overrides.
#[must_use]
pub fn baseline_defaults_profile(template: &Profile, harness: &HarnessConfig) -> Profile {
    let mut runtime = BTreeMap::new();
    for (name, rt) in &template.runtime {
        let structural_when = rt
            .when
            .iter()
            .filter(|ov| ov.flavor.is_some())
            .map(|ov| RuntimeOverride {
                host_match: ov.host_match.clone(),
                flavor: ov.flavor,
                worker_threads: None,
                max_blocking_threads: None,
                event_interval: None,
                global_queue_interval: None,
                max_io_events_per_tick: None,
                disable_lifo_slot: None,
            })
            .collect();
        runtime.insert(
            name.clone(),
            RuntimeConfig {
                flavor: rt.flavor,
                when: structural_when,
                ..RuntimeConfig::default()
            },
        );
    }
    for name in harness.space.tokio.keys() {
        runtime.entry(name.clone()).or_default();
    }
    if runtime.is_empty() {
        runtime.insert("main".to_owned(), RuntimeConfig::default());
    }

    let mut socket = BTreeMap::new();
    for name in template.socket.keys() {
        socket.insert(name.clone(), SocketConfig::default());
    }
    for name in harness.space.socket.keys() {
        socket.entry(name.clone()).or_default();
    }

    let mut quinn = BTreeMap::new();
    for (name, q) in &template.quinn {
        if let Some(ref sock_name) = q.socket {
            socket.entry(sock_name.clone()).or_default();
        }
        let structural_when = q
            .when
            .iter()
            .filter(|ov| ov.socket.is_some())
            .map(|ov| {
                if let Some(ref sock_name) = ov.socket {
                    socket.entry(sock_name.clone()).or_default();
                }
                QuinnOverride {
                    host_match: ov.host_match.clone(),
                    socket: ov.socket.clone(),
                    endpoints: None,
                    congestion: None,
                    initial_rtt: None,
                    receive_window: None,
                    stream_receive_window: None,
                    send_window: None,
                    max_concurrent_bidi_streams: None,
                    initial_mtu: None,
                    mtu_discovery: None,
                    keep_alive_interval: None,
                    max_idle_timeout: None,
                    ack_frequency: None,
                }
            })
            .collect();
        quinn.insert(
            name.clone(),
            QuinnConfig {
                socket: q.socket.clone(),
                when: structural_when,
                ..QuinnConfig::default()
            },
        );
    }
    for name in harness.space.quinn.keys() {
        quinn.entry(name.clone()).or_default();
    }

    let mut h2 = BTreeMap::new();
    for name in template.h2.keys() {
        h2.insert(name.clone(), H2Config::default());
    }
    for name in harness.space.h2.keys() {
        h2.entry(name.clone()).or_default();
    }

    let mut http1 = BTreeMap::new();
    for name in template.http1.keys() {
        http1.insert(name.clone(), Http1Config::default());
    }
    for name in harness.space.http1.keys() {
        http1.entry(name.clone()).or_default();
    }

    Profile {
        schema_version: SUPPORTED_SCHEMA_VERSION,
        meta: None,
        network: template.network,
        runtime,
        socket,
        quinn,
        h2,
        http1,
    }
}

/// Materialize an explicit untuned defaults Schema v2 [`Profile`] for baseline
/// calibration and measurement trials on a specific measured `host_fp`.
///
/// Resolves host-conditional structural settings (`runtime.<n>.flavor` and
/// `quinn.<n>.socket`) against `host_fp` in declaration order before clearing
/// all tuning knobs and flattening `when` rules, so baseline and candidate
/// trials always run with the exact same runtime flavor and socket wiring on
/// that host.
pub fn baseline_defaults_profile_for_host(
    template: &Profile,
    harness: &HarnessConfig,
    host_fp: &HostFingerprint,
) -> Result<Profile, PipelineError> {
    let mut profile = baseline_defaults_profile(template, harness);
    for rt in profile.runtime.values_mut() {
        let mut effective_flavor = rt.flavor;
        for ov in &rt.when {
            if ov.host_match.matches(host_fp)?
                && let Some(fl) = ov.flavor
            {
                effective_flavor = Some(fl);
            }
        }
        rt.flavor = effective_flavor;
        rt.when.clear();
    }
    for q in profile.quinn.values_mut() {
        let mut effective_socket = q.socket.clone();
        for ov in &q.when {
            if ov.host_match.matches(host_fp)?
                && let Some(ref sock) = ov.socket
            {
                effective_socket = Some(sock.clone());
            }
        }
        if let Some(ref sock_name) = effective_socket {
            profile.socket.entry(sock_name.clone()).or_default();
        }
        q.socket = effective_socket;
        q.when.clear();
    }
    profile.validate()?;
    Ok(profile)
}

// ============================================================================
// Stage 2: `explore` (`tune` mode only)
// ============================================================================

/// Options for [`run_explore`].
#[derive(Debug, Clone)]
pub struct ExploreOptions {
    /// 0-indexed shard assigned to this runner job.
    pub shard: usize,
    /// Runner architecture token (e.g. `"X64"` or `"ARM64"`).
    pub runner_arch: String,
    /// Optional explicit base `profile.toml` overriding `plan.committed_profile_path`.
    pub base_profile: Option<PathBuf>,
    /// Measurement duration per trial.
    pub duration: Duration,
    /// Warmup duration per trial.
    pub warmup: Duration,
    /// Initial probe rate for baseline knee calibration (req/s).
    pub initial_rate_rps: f64,
    /// Upper rate bound for baseline knee calibration (req/s).
    pub max_rate_rps: f64,
    /// Optional pre-calibrated baseline knee per scenario (skips live calibration
    /// when supplied for every scenario).
    pub fixed_knee_rps: BTreeMap<String, f64>,
    /// Optional output JSONL path (`trials-<shard>-<arch>.jsonl`), pinned
    /// without following symlinks and truncated for a fresh attempt before
    /// executing any trials.
    pub out_path: Option<PathBuf>,
}

impl Default for ExploreOptions {
    fn default() -> Self {
        Self {
            shard: 0,
            runner_arch: normalize_runner_arch(std::env::consts::ARCH),
            base_profile: None,
            duration: Duration::from_secs(10),
            warmup: Duration::from_secs(2),
            initial_rate_rps: 1_000.0,
            max_rate_rps: 50_000.0,
            fixed_knee_rps: BTreeMap::new(),
            out_path: None,
        }
    }
}

/// Configuration for guard-based early pruning and multi-rung successive
/// halving during `explore` (`docs/task-plan.md` P4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuccessiveHalvingConfig {
    /// When `true`, prune a candidate immediately within a scenario if its
    /// `Idle` trial violates the idle CPU/req guard or if `Idle`/`Moderate`
    /// violates the low-load equivalence margin against the same-shard
    /// baseline, skipping remaining regimes (`Peak`/`Overload`).
    pub early_prune_guards: bool,
    /// Number of successive-halving fidelity rungs (`1` = single full-duration
    /// pass; `>= 2` = scale intermediate rung durations by `1 / eta^(R-1-r)`
    /// and promote the top `1 / eta` survivors by provisional `Peak` p99).
    pub halving_rungs: usize,
    /// Reduction factor `eta` between successive-halving rungs (`>= 2`).
    pub halving_eta: usize,
    /// Minimum number of survivors retained at each intermediate rung (`>= 1`).
    pub min_survivors: usize,
    /// Lower bound on scaled rung measurement duration (clamped to `opts.duration`).
    pub min_rung_duration: Duration,
}

impl SuccessiveHalvingConfig {
    /// Disabled configuration (runs all 4 regimes for every candidate in a
    /// single full-duration pass).
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            early_prune_guards: false,
            halving_rungs: 1,
            halving_eta: 2,
            min_survivors: 1,
            min_rung_duration: Duration::from_secs(1),
        }
    }

    /// Guard-based early pruning only (single full-duration rung; immediately
    /// skips `Moderate`/`Peak`/`Overload` on `Idle` CPU or low-load failures).
    #[must_use]
    pub const fn guards_only() -> Self {
        Self {
            early_prune_guards: true,
            halving_rungs: 1,
            halving_eta: 2,
            min_survivors: 1,
            min_rung_duration: Duration::from_secs(1),
        }
    }

    /// Multi-rung successive halving with guard-based early pruning enabled.
    #[must_use]
    pub const fn with_rungs(halving_rungs: usize, halving_eta: usize) -> Self {
        Self {
            early_prune_guards: true,
            halving_rungs,
            halving_eta,
            min_survivors: 1,
            min_rung_duration: Duration::from_secs(1),
        }
    }

    /// Validate successive-halving parameters.
    pub fn validate(&self) -> Result<(), PipelineError> {
        if self.halving_rungs == 0 {
            return Err(PipelineError::InvalidInput {
                field: "halving_rungs".to_owned(),
                reason: "halving_rungs must be >= 1".to_owned(),
            });
        }
        if self.halving_rungs >= 2 && self.halving_eta < 2 {
            return Err(PipelineError::InvalidInput {
                field: "halving_eta".to_owned(),
                reason: "halving_eta must be >= 2 when halving_rungs >= 2".to_owned(),
            });
        }
        if self.min_survivors == 0 {
            return Err(PipelineError::InvalidInput {
                field: "min_survivors".to_owned(),
                reason: "min_survivors must be >= 1".to_owned(),
            });
        }
        if self.min_rung_duration.is_zero() {
            return Err(PipelineError::InvalidInput {
                field: "min_rung_duration".to_owned(),
                reason: "min_rung_duration must be > 0".to_owned(),
            });
        }
        Ok(())
    }
}

impl Default for SuccessiveHalvingConfig {
    fn default() -> Self {
        Self::guards_only()
    }
}

/// Record of a candidate pruned early during `explore` by low-load / idle CPU
/// guards or intermediate successive-halving ranking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrunedCandidate {
    /// Candidate identifier pruned.
    pub candidate_id: String,
    /// Scenario in which pruning occurred.
    pub scenario: String,
    /// 0-indexed successive-halving rung where pruning occurred.
    pub rung: usize,
    /// Regime whose outcome triggered pruning (`None` for rung-end halving).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pruned_after_regime: Option<Regime>,
    /// Human-readable pruning reason.
    pub reason: String,
    /// Regimes skipped as a result of early pruning.
    pub skipped_regimes: Vec<Regime>,
}

/// Output of [`run_explore`] and [`run_explore_with_pruning`].
#[derive(Debug, Clone)]
pub struct ExploreOutcome {
    /// Canonical fingerprinted host class `{vendor, model, vCPU, arch}`.
    pub host_class: String,
    /// Full fingerprinted host metadata.
    pub host_fingerprint: HostFingerprint,
    /// Canonical shard identifier (`"shard-<shard>-<ARCH>"`).
    pub shard_id: String,
    /// Calibrated baseline knee rate (req/s) per scenario.
    pub calibrated_knees: BTreeMap<String, f64>,
    /// All recorded trials (baseline + candidates across scenarios × regimes).
    pub records: Vec<TrialRecord>,
    /// Candidates pruned early by guard checks or successive halving.
    pub pruned: Vec<PrunedCandidate>,
    /// Number of full-regime trial executions avoided via early pruning.
    pub trials_saved_by_pruning: usize,
}

fn validate_stage_timing(
    duration: Duration,
    initial_rate_rps: f64,
    max_rate_rps: f64,
) -> Result<(), PipelineError> {
    if duration.is_zero() {
        return Err(PipelineError::InvalidInput {
            field: "duration".to_owned(),
            reason: "measurement duration must be > 0".to_owned(),
        });
    }
    if !initial_rate_rps.is_finite() || initial_rate_rps <= 0.0 {
        return Err(PipelineError::InvalidInput {
            field: "initial_rate_rps".to_owned(),
            reason: "initial_rate_rps must be finite and > 0".to_owned(),
        });
    }
    if !max_rate_rps.is_finite() || max_rate_rps < initial_rate_rps {
        return Err(PipelineError::InvalidInput {
            field: "max_rate_rps".to_owned(),
            reason: "max_rate_rps must be finite and >= initial_rate_rps".to_owned(),
        });
    }
    Ok(())
}

/// Execute the `explore` stage (`tune` mode only) without early pruning:
/// fingerprint host, calibrate baseline knee per scenario, execute baseline +
/// assigned shard candidates across all fixed regimes (`idle`, `moderate`,
/// `peak`, `overload`), and stream records to `trials-<shard>-<arch>.jsonl`.
pub fn run_explore<E: TrialExecutor>(
    harness: &HarnessConfig,
    plan: &PlanManifest,
    opts: &ExploreOptions,
    executor: &mut E,
) -> Result<ExploreOutcome, PipelineError> {
    run_explore_with_pruning(
        harness,
        plan,
        opts,
        &SuccessiveHalvingConfig::disabled(),
        executor,
    )
}

/// Execute the `explore` stage (`tune` mode only) with configurable guard-based
/// early pruning and multi-rung successive halving (`docs/task-plan.md` P4.1).
pub fn run_explore_with_pruning<E: TrialExecutor>(
    harness: &HarnessConfig,
    plan: &PlanManifest,
    opts: &ExploreOptions,
    pruning: &SuccessiveHalvingConfig,
    executor: &mut E,
) -> Result<ExploreOutcome, PipelineError> {
    harness.validate()?;
    plan.validate()?;
    pruning.validate()?;
    validate_stage_timing(opts.duration, opts.initial_rate_rps, opts.max_rate_rps)?;
    if plan.mode != PipelineMode::Tune {
        return Err(PipelineError::ModeViolation {
            reason: "`explore` is only allowed in `tune` mode (verify mode skips explore and fit)"
                .to_owned(),
        });
    }
    let assignment =
        plan.explore_shards
            .get(opts.shard)
            .ok_or_else(|| PipelineError::InvalidInput {
                field: "shard".to_owned(),
                reason: format!(
                    "shard {} out of range (plan has {} explore shards)",
                    opts.shard,
                    plan.explore_shards.len()
                ),
            })?;

    let shard_id = validate_shard_output_path(
        "explore",
        opts.shard,
        &opts.runner_arch,
        &plan.expected_explore_shards,
        opts.out_path.as_deref(),
    )?;
    let host_fp = executor.fingerprint()?;
    let host_class = host_fp.class_id();
    let host_page_size = executor.page_size_bytes();

    let base_profile = load_base_profile_optional(opts.base_profile.as_deref(), plan, harness)?;
    let baseline_profile = baseline_defaults_profile_for_host(&base_profile, harness, &host_fp)?;

    // Pin and truncate `out_path` cleanly before starting trials so retrying
    // an interrupted shard never duplicates records into `fit`.
    let mut pinned_out = match opts.out_path.as_ref() {
        Some(p) => Some((p.clone(), open_regular_file_nofollow(p, false)?)),
        None => None,
    };

    let mut calibrated_knees = BTreeMap::new();
    let mut records = Vec::new();
    let mut pruned = Vec::new();
    let mut trials_saved_by_pruning = 0usize;
    const FIXED_REGIMES: [Regime; 4] = [
        Regime::Idle,
        Regime::Moderate,
        Regime::Peak,
        Regime::Overload,
    ];

    // Pre-materialize every assigned candidate once so multi-rung halving does
    // not recompute profile/sysctl plans repeatedly.
    struct MaterializedExploreCandidate<'a> {
        spec: &'a CandidateSpec,
        profile: Profile,
        sysctls: BTreeMap<String, String>,
        qdisc: String,
    }
    let mut prepared_candidates = Vec::with_capacity(assignment.candidates.len());
    for cand in &assignment.candidates {
        let mat = apply_knobs_to_profile(&base_profile, &cand.knobs)?;
        let effective_sysctls = derive_trial_sysctls_for_profile(
            &mat.profile,
            &host_fp,
            host_page_size,
            plan.expected_connections,
            &mat.sysctls,
        )?;
        let qdisc = mat
            .qdisc
            .unwrap_or_else(|| DEFAULT_ENDPOINT_QDISC.to_owned());
        prepared_candidates.push(MaterializedExploreCandidate {
            spec: cand,
            profile: mat.profile,
            sysctls: effective_sysctls,
            qdisc,
        });
    }

    for scen in &harness.scenarios {
        let knee_rps = calibrate_or_use_fixed_knee(
            harness,
            plan,
            scen,
            &shard_id,
            &baseline_profile,
            opts.duration,
            opts.warmup,
            opts.initial_rate_rps,
            opts.max_rate_rps,
            opts.fixed_knee_rps.get(&scen.name).copied(),
            executor,
        )?;
        calibrated_knees.insert(scen.name.clone(), knee_rps);
        let schedule = RegimeSchedule::from_baseline_knee(knee_rps)?;

        // Baseline pass across all 4 fixed regimes; cache valid baseline records
        // for early-pruning guard checks.
        let mut baseline_by_regime: BTreeMap<Regime, TrialRecord> = BTreeMap::new();
        for regime in FIXED_REGIMES {
            let offered_rps = schedule.rate_for(regime).expect("fixed regime");
            let req = TrialRequest {
                run_id: plan.run_id.clone(),
                shard_id: shard_id.clone(),
                candidate_id: BASELINE_CANDIDATE_ID.to_owned(),
                is_baseline: true,
                scenario_name: scen.name.clone(),
                regime,
                offered_rps,
                duration: opts.duration,
                warmup: opts.warmup,
                pair_index: None,
                ab_order: None,
                profile: Some(baseline_profile.clone()),
                sysctls: BTreeMap::new(),
                qdisc: DEFAULT_ENDPOINT_QDISC.to_owned(),
                expected_connections: plan.expected_connections,
                sysctls_materialized: true,
                knobs: BTreeMap::new(),
            };
            let rec = executor.execute_trial(harness, &req)?;
            if matches!(rec.status, TrialStatus::Valid) {
                baseline_by_regime.insert(regime, rec.clone());
            }
            emit_record(&mut pinned_out, &mut records, rec, host_page_size)?;
        }

        let mut active_indices: Vec<usize> = (0..prepared_candidates.len()).collect();
        let total_rungs = pruning.halving_rungs;

        for rung in 0..total_rungs {
            let is_final_rung = rung + 1 == total_rungs;
            let remaining_rungs = total_rungs - 1 - rung;
            let divisor = (pruning.halving_eta as u32)
                .checked_pow(remaining_rungs as u32)
                .unwrap_or(u32::MAX)
                .max(1);
            let rung_floor = pruning.min_rung_duration.min(opts.duration);
            let rung_duration = if is_final_rung {
                opts.duration
            } else {
                (opts.duration / divisor).max(rung_floor)
            };
            let rung_warmup = if is_final_rung {
                opts.warmup
            } else {
                opts.warmup.min(rung_duration / 2)
            };
            let rung_regimes: &[Regime] = if is_final_rung {
                &FIXED_REGIMES
            } else {
                &[Regime::Idle, Regime::Moderate, Regime::Peak]
            };

            let mut rung_survivors: Vec<(usize, f64, Vec<TrialRecord>)> = Vec::new();

            for &cand_idx in &active_indices {
                let prep = &prepared_candidates[cand_idx];
                let mut cand_rung_records = Vec::with_capacity(rung_regimes.len());
                let mut guard_pruned = false;
                let mut peak_p99_ratio = f64::INFINITY;

                for (reg_pos, &regime) in rung_regimes.iter().enumerate() {
                    let offered_rps = schedule.rate_for(regime).expect("fixed regime");
                    let req = TrialRequest {
                        run_id: plan.run_id.clone(),
                        shard_id: shard_id.clone(),
                        candidate_id: prep.spec.candidate_id.clone(),
                        is_baseline: false,
                        scenario_name: scen.name.clone(),
                        regime,
                        offered_rps,
                        duration: rung_duration,
                        warmup: rung_warmup,
                        pair_index: None,
                        ab_order: None,
                        profile: Some(prep.profile.clone()),
                        sysctls: prep.sysctls.clone(),
                        qdisc: prep.qdisc.clone(),
                        expected_connections: plan.expected_connections,
                        sysctls_materialized: true,
                        knobs: prep.spec.knobs.clone(),
                    };
                    let rec = executor.execute_trial(harness, &req)?;

                    if regime == Regime::Peak
                        && matches!(rec.status, TrialStatus::Valid)
                        && let Some(base_peak) = baseline_by_regime.get(&Regime::Peak)
                        && base_peak.latency.p99_ns > 0
                    {
                        peak_p99_ratio =
                            (rec.latency.p99_ns as f64) / (base_peak.latency.p99_ns as f64);
                    }

                    let prune_reason = if pruning.early_prune_guards {
                        check_explore_early_prune_guard(
                            harness,
                            regime,
                            baseline_by_regime.get(&regime),
                            &rec,
                        )?
                    } else {
                        None
                    };

                    if is_final_rung {
                        emit_record(&mut pinned_out, &mut records, rec, host_page_size)?;
                    } else {
                        cand_rung_records.push(rec);
                    }

                    if let Some(reason) = prune_reason {
                        // Emit intermediate-rung guard-failed records so `fit`
                        // captures the authentic guard rejection and trains the
                        // surrogate away from this infeasible region.
                        if !is_final_rung {
                            for r in cand_rung_records.drain(..) {
                                emit_record(&mut pinned_out, &mut records, r, host_page_size)?;
                            }
                        }
                        let skipped_regimes: Vec<Regime> =
                            FIXED_REGIMES.iter().copied().skip(reg_pos + 1).collect();
                        trials_saved_by_pruning =
                            trials_saved_by_pruning.saturating_add(skipped_regimes.len());
                        pruned.push(PrunedCandidate {
                            candidate_id: prep.spec.candidate_id.clone(),
                            scenario: scen.name.clone(),
                            rung,
                            pruned_after_regime: Some(regime),
                            reason,
                            skipped_regimes,
                        });
                        guard_pruned = true;
                        break;
                    }
                }

                if !guard_pruned && !is_final_rung {
                    rung_survivors.push((cand_idx, peak_p99_ratio, cand_rung_records));
                }
            }

            if !is_final_rung {
                // Sort survivors by provisional Peak p99 ratio (lower is better)
                // and keep the top `ceil(survivors / eta).max(min_survivors)`.
                rung_survivors.sort_by(|a, b| {
                    a.1.total_cmp(&b.1).then_with(|| {
                        prepared_candidates[a.0]
                            .spec
                            .candidate_id
                            .cmp(&prepared_candidates[b.0].spec.candidate_id)
                    })
                });
                let keep_count = rung_survivors
                    .len()
                    .div_ceil(pruning.halving_eta)
                    .max(pruning.min_survivors)
                    .min(rung_survivors.len());
                let mut next_active = Vec::with_capacity(keep_count);
                for (rank_pos, (cand_idx, ratio, prov_records)) in
                    rung_survivors.into_iter().enumerate()
                {
                    if rank_pos < keep_count {
                        next_active.push(cand_idx);
                    } else {
                        // Emit provisional records (Idle/Moderate/Peak without
                        // Overload) so `fit` learns from their measured Peak
                        // latency in the surrogate while excluding them from top-K.
                        for r in prov_records {
                            emit_record(&mut pinned_out, &mut records, r, host_page_size)?;
                        }
                        trials_saved_by_pruning =
                            trials_saved_by_pruning.saturating_add(FIXED_REGIMES.len());
                        pruned.push(PrunedCandidate {
                            candidate_id: prepared_candidates[cand_idx].spec.candidate_id.clone(),
                            scenario: scen.name.clone(),
                            rung,
                            pruned_after_regime: None,
                            reason: format!(
                                "pruned by successive halving after rung {rung} (provisional peak p99 ratio {ratio:.3}x, rank {}/{keep_count})",
                                rank_pos + 1
                            ),
                            skipped_regimes: FIXED_REGIMES.to_vec(),
                        });
                    }
                }
                active_indices = next_active;
                if active_indices.is_empty() {
                    break;
                }
            }
        }
    }

    Ok(ExploreOutcome {
        host_class,
        host_fingerprint: host_fp,
        shard_id,
        calibrated_knees,
        records,
        pruned,
        trials_saved_by_pruning,
    })
}

fn check_explore_early_prune_guard(
    harness: &HarnessConfig,
    regime: Regime,
    baseline: Option<&TrialRecord>,
    candidate: &TrialRecord,
) -> Result<Option<String>, PipelineError> {
    if !matches!(candidate.status, TrialStatus::Valid) {
        return Ok(None);
    }
    let Some(base) = baseline else {
        return Ok(None);
    };
    if !matches!(base.status, TrialStatus::Valid) {
        return Ok(None);
    }

    match regime {
        Regime::Idle => {
            // 1. Idle CPU/request guard (§6.2).
            let cpu_rep = evaluate_idle_cpu_guard(
                &[CpuRequestSample {
                    cpu_secs: base.server_cpu_secs,
                    completed_requests: base.completed_requests,
                }],
                &[CpuRequestSample {
                    cpu_secs: candidate.server_cpu_secs,
                    completed_requests: candidate.completed_requests,
                }],
                harness.objective.cpu_guard_idle,
            )?;
            if let GuardVerdict::Fail { reason } = cpu_rep.verdict {
                return Ok(Some(format!("pruned after Idle: {reason}")));
            }
            // 2. Idle low-load latency guard (§6.2 equivalence margin screen).
            if let Some(lat_reason) =
                check_low_load_latency_screen(harness, regime, base, candidate)
            {
                return Ok(Some(format!("pruned after Idle: {lat_reason}")));
            }
            Ok(None)
        }
        Regime::Moderate => {
            if let Some(lat_reason) =
                check_low_load_latency_screen(harness, regime, base, candidate)
            {
                return Ok(Some(format!("pruned after Moderate: {lat_reason}")));
            }
            Ok(None)
        }
        Regime::Peak | Regime::Overload | Regime::Knee => Ok(None),
    }
}

fn check_low_load_latency_screen(
    harness: &HarnessConfig,
    regime: Regime,
    base: &TrialRecord,
    cand: &TrialRecord,
) -> Option<String> {
    let base_p50 = base.latency.p50_ns as f64;
    let cand_p50 = cand.latency.p50_ns as f64;
    let diff_p50 = cand_p50 - base_p50;
    let margin_p50 = harness.objective.equivalence_margin.margin_ns(base_p50);
    if diff_p50 > margin_p50 {
        return Some(format!(
            "{regime:?} p50 regressed (+{:.1}us > margin {:.1}us)",
            diff_p50 / 1000.0,
            margin_p50 / 1000.0
        ));
    }
    let base_p99 = base.latency.p99_ns as f64;
    let cand_p99 = cand.latency.p99_ns as f64;
    let diff_p99 = cand_p99 - base_p99;
    let margin_p99 = harness.objective.equivalence_margin.margin_ns(base_p99);
    if diff_p99 > margin_p99 {
        return Some(format!(
            "{regime:?} p99 regressed (+{:.1}us > margin {:.1}us)",
            diff_p99 / 1000.0,
            margin_p99 / 1000.0
        ));
    }
    None
}

fn emit_record(
    pinned_out: &mut Option<(PathBuf, fs::File)>,
    records: &mut Vec<TrialRecord>,
    mut rec: TrialRecord,
    worker_page_size: Option<u64>,
) -> Result<(), PipelineError> {
    if rec.host_page_size_bytes.is_none() {
        rec.host_page_size_bytes = worker_page_size;
    }
    if let Some((path, file)) = pinned_out.as_mut() {
        append_trial_jsonl_to_writer(file, path, &rec)?;
    }
    records.push(rec);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn calibrate_or_use_fixed_knee<E: TrialExecutor>(
    harness: &HarnessConfig,
    plan: &PlanManifest,
    scen: &ScenarioConfig,
    shard_id: &str,
    baseline_profile: &Profile,
    duration: Duration,
    warmup: Duration,
    initial_rate_rps: f64,
    max_rate_rps: f64,
    fixed: Option<f64>,
    executor: &mut E,
) -> Result<f64, PipelineError> {
    if let Some(rate) = fixed {
        if !rate.is_finite() || rate <= 0.0 {
            return Err(PipelineError::InvalidInput {
                field: "fixed_knee_rps".to_owned(),
                reason: format!("fixed knee rate must be finite and > 0, got {rate}"),
            });
        }
        return Ok(rate);
    }
    let effective_p99_ns =
        u64::try_from(harness.slo.effective_p99_for(scen).as_nanos()).unwrap_or(u64::MAX);
    let cfg = KneeCalibrationConfig::new(
        initial_rate_rps,
        max_rate_rps,
        effective_p99_ns,
        harness.slo.max_error_rate.as_f64() / 100.0,
    );
    let mut last_discard_reason: Option<String> = None;
    let cal = calibrate_knee(&cfg, |offered_rps| {
        let req = TrialRequest {
            run_id: plan.run_id.clone(),
            shard_id: shard_id.to_owned(),
            candidate_id: BASELINE_CANDIDATE_ID.to_owned(),
            is_baseline: true,
            scenario_name: scen.name.clone(),
            regime: Regime::Knee,
            offered_rps,
            duration,
            warmup,
            pair_index: None,
            ab_order: None,
            profile: Some(baseline_profile.clone()),
            sysctls: BTreeMap::new(),
            qdisc: DEFAULT_ENDPOINT_QDISC.to_owned(),
            expected_connections: plan.expected_connections,
            sysctls_materialized: true,
            knobs: BTreeMap::new(),
        };
        let rec = executor.execute_trial(harness, &req).map_err(|e| {
            crate::stats::StatsError::CalibrationFailed {
                reason: e.to_string(),
            }
        })?;
        if let TrialStatus::Discarded { ref reason } = rec.status {
            last_discard_reason = Some(reason.clone());
        }
        Ok(KneeProbeResult {
            offered_rps,
            p99_ns: rec.latency.p99_ns,
            error_rate: rec.error_rate,
            valid: matches!(rec.status, TrialStatus::Valid),
        })
    })
    .map_err(|err| match (err, last_discard_reason) {
        (crate::stats::StatsError::CalibrationFailed { reason }, Some(discard)) => {
            PipelineError::Stats(crate::stats::StatsError::CalibrationFailed {
                reason: format!("{reason} (last discard: {discard})"),
            })
        }
        (other, _) => PipelineError::Stats(other),
    })?;
    Ok(cal.knee_rps)
}

fn load_base_profile_optional(
    explicit_path: Option<&Path>,
    plan: &PlanManifest,
    harness: &HarnessConfig,
) -> Result<Profile, PipelineError> {
    if let Some(ref expected_sha) = plan.committed_profile_sha256 {
        let path = explicit_path
            .or(plan.committed_profile_path.as_deref())
            .ok_or_else(|| PipelineError::Integrity {
                reason:
                    "plan.json pins a base profile SHA-256; supply `--profile` matching plan.json"
                        .to_owned(),
            })?;
        let bytes = fs::read(path).map_err(|source| PipelineError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let actual_sha = sha256_hex(&bytes);
        if &actual_sha != expected_sha {
            return Err(PipelineError::Integrity {
                reason: format!(
                    "base profile {} SHA-256 mismatch against plan.json (expected {expected_sha}, got {actual_sha})",
                    path.display()
                ),
            });
        }
        let text = String::from_utf8(bytes).map_err(|e| PipelineError::InvalidInput {
            field: "profile".to_owned(),
            reason: format!("base profile {} is not valid UTF-8: {e}", path.display()),
        })?;
        Ok(Profile::from_toml_str(&text)?)
    } else if let Some(p) = explicit_path {
        Err(PipelineError::Integrity {
            reason: format!(
                "plan.json was generated without a base profile; refusing to apply unplanned base profile {}",
                p.display()
            ),
        })
    } else {
        let expected_sha = plan
            .generated_base_profile_sha256
            .as_deref()
            .ok_or_else(|| PipelineError::Integrity {
                reason: "plan.json pins neither committed_profile_sha256 nor generated_base_profile_sha256"
                    .to_owned(),
            })?;
        let generated = default_base_profile_for_harness(harness);
        let actual_sha = canonical_profile_sha256(&generated)?;
        if actual_sha != expected_sha {
            return Err(PipelineError::Integrity {
                reason: format!(
                    "generated base profile from harness configuration drifted from plan.json (expected {expected_sha}, got {actual_sha}); re-run `plan` or supply matching tokio-tune.toml"
                ),
            });
        }
        Ok(generated)
    }
}

fn canonical_profile_sha256(profile: &Profile) -> Result<String, PipelineError> {
    let toml = toml::to_string(profile).map_err(|e| PipelineError::InvalidInput {
        field: "profile".to_owned(),
        reason: format!("failed to serialize generated base profile for pinning: {e}"),
    })?;
    Ok(sha256_hex(toml.as_bytes()))
}

fn load_and_verify_committed_profile(
    explicit_path: Option<&Path>,
    plan: &PlanManifest,
) -> Result<(PathBuf, Profile), PipelineError> {
    let path = explicit_path
        .or(plan.committed_profile_path.as_deref())
        .ok_or_else(|| PipelineError::InvalidInput {
            field: "profile".to_owned(),
            reason: "verify mode requires committed profile.toml path".to_owned(),
        })?;
    let bytes = fs::read(path).map_err(|source| PipelineError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if let Some(ref expected_sha) = plan.committed_profile_sha256 {
        let actual_sha = sha256_hex(&bytes);
        if &actual_sha != expected_sha {
            return Err(PipelineError::Integrity {
                reason: format!(
                    "committed profile {} SHA-256 mismatch (expected {expected_sha}, got {actual_sha})",
                    path.display()
                ),
            });
        }
    }
    let text = String::from_utf8(bytes).map_err(|e| PipelineError::InvalidInput {
        field: "profile".to_owned(),
        reason: format!(
            "committed profile {} is not valid UTF-8: {e}",
            path.display()
        ),
    })?;
    Ok((path.to_path_buf(), Profile::from_toml_str(&text)?))
}

/// Committed sysctls (Tier-1 derived overrides, Tier-2 searched sysctls + qdisc,
/// and Tier-3 baseline sysctls) loaded from a bundle's
/// `sysctl/99-<svc>[.<host_class>].conf` companion file during `verify` mode
/// (§7.1, §9.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedSearchedSysctls {
    /// Selected companion filename (`99-<svc>.<host_class>.conf` or `99-<svc>.conf`).
    pub source_file: Option<String>,
    /// Committed Tier-1 derived overrides present in the companion `.conf`.
    pub derived_overrides: DerivedOverrides,
    /// Committed Tier-3 baseline sysctls present in the companion `.conf`
    /// (defaults to [`BaselineSysctls::none()`] when no companion `.conf` exists).
    pub baseline: BaselineSysctls,
    /// All committed non-qdisc sysctls (`derived` + `baseline` + `searched`)
    /// parsed from the companion `.conf` (excluding `net.core.default_qdisc`).
    pub trial_sysctls: BTreeMap<String, String>,
    /// Optional explicit endpoint qdisc extracted from `net.core.default_qdisc`.
    pub qdisc: Option<String>,
    /// Structured searched sysctls for §7.2 coherence verification (`cpu_guard_passed`
    /// is populated from the observed paired idle CPU guard in `run_emit`).
    pub searched: SearchedSysctls,
    /// `true` when no committed companion `.conf` exists or when the selected
    /// companion explicitly contained zero sysctl assignments (preserving
    /// untouched OS kernel defaults instead of synthesizing un-committed
    /// Tier-1/2/3 sysctls during verification).
    pub keep_kernel_defaults: bool,
}

impl Default for CommittedSearchedSysctls {
    fn default() -> Self {
        Self {
            source_file: None,
            derived_overrides: DerivedOverrides::default(),
            baseline: BaselineSysctls::none(),
            trial_sysctls: BTreeMap::new(),
            qdisc: None,
            searched: SearchedSysctls::default(),
            keep_kernel_defaults: true,
        }
    }
}

fn bundle_dir_for_profile(profile_path: &Path) -> &Path {
    match profile_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn read_regular_file_nofollow(path: &Path) -> Result<Vec<u8>, PipelineError> {
    const MAX_SYSCTL_CONF_BYTES: u64 = 1024 * 1024;
    let meta = fs::symlink_metadata(path).map_err(|source| PipelineError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PipelineError::Integrity {
            reason: format!(
                "refusing to read symlinked or non-regular sysctl companion `{}`",
                path.display()
            ),
        });
    }
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let mut file = open_opts.open(path).map_err(|source| PipelineError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let opened_meta = file.metadata().map_err(|source| PipelineError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !opened_meta.file_type().is_file() {
        return Err(PipelineError::Integrity {
            reason: format!(
                "refusing to read non-regular sysctl companion `{}`",
                path.display()
            ),
        });
    }
    if opened_meta.len() > MAX_SYSCTL_CONF_BYTES {
        return Err(PipelineError::InvalidInput {
            field: "sysctl".to_owned(),
            reason: format!(
                "committed sysctl companion `{}` exceeds {MAX_SYSCTL_CONF_BYTES}-byte safety limit",
                path.display()
            ),
        });
    }
    let mut buf = Vec::with_capacity(usize::try_from(opened_meta.len()).unwrap_or(0));
    file.read_to_end(&mut buf)
        .map_err(|source| PipelineError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(buf)
}

fn list_committed_sysctl_companion_paths(
    profile_path: &Path,
) -> Result<BTreeMap<String, PathBuf>, PipelineError> {
    let sysctl_dir = bundle_dir_for_profile(profile_path).join("sysctl");
    match fs::symlink_metadata(&sysctl_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "committed sysctl directory `{}` must be a real directory (symlinks are refused)",
                        sysctl_dir.display()
                    ),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(source) => {
            return Err(PipelineError::Io {
                path: sysctl_dir,
                source,
            });
        }
    }

    let entries = fs::read_dir(&sysctl_dir).map_err(|source| PipelineError::Io {
        path: sysctl_dir.clone(),
        source,
    })?;
    let mut paths = BTreeMap::new();
    for entry in entries {
        let entry = entry.map_err(|source| PipelineError::Io {
            path: sysctl_dir.clone(),
            source,
        })?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("99-") || !name.ends_with(".conf") {
            continue;
        }
        paths.insert(name.to_owned(), path);
    }
    Ok(paths)
}

fn companion_belongs_to_service(name: &str, pinned_service: Option<&str>) -> bool {
    match (pinned_service, parse_sysctl_companion_filename(name)) {
        (Some(pinned), Some((svc, _))) => svc == pinned,
        (Some(_), None) => false,
        (None, _) => true,
    }
}

fn read_committed_sysctl_companions(
    profile_path: &Path,
    pinned_service: Option<&str>,
) -> Result<BTreeMap<String, Vec<u8>>, PipelineError> {
    let paths = list_committed_sysctl_companion_paths(profile_path)?;
    let mut files = BTreeMap::new();
    for (name, path) in paths {
        if !companion_belongs_to_service(&name, pinned_service) {
            continue;
        }
        let bytes = read_regular_file_nofollow(&path)?;
        files.insert(name, bytes);
    }
    Ok(files)
}

fn parse_sysctl_companion_filename(name: &str) -> Option<(&str, Option<&str>)> {
    let stem = name.strip_prefix("99-")?.strip_suffix(".conf")?;
    // Service names are Kubernetes DNS-1123 labels (`[a-z0-9-]`, never containing `.`),
    // so splitting the `99-<stem>.conf` stem on the first `.` cleanly separates
    // base `99-<svc>.conf` from class-specific `99-<svc>.<host_class>.conf`.
    let (svc, cls) = match stem.split_once('.') {
        Some((svc, cls)) if !svc.is_empty() && !cls.is_empty() => (svc, Some(cls)),
        Some(_) => return None,
        None if !stem.is_empty() => (stem, None),
        None => return None,
    };
    validate_service_name(svc).ok()?;
    Some((svc, cls))
}

fn collect_committed_sysctl_hashes(
    profile_path: &Path,
    explicit_service: Option<&str>,
) -> Result<(Option<String>, BTreeMap<String, String>), PipelineError> {
    let all_paths = list_committed_sysctl_companion_paths(profile_path)?;
    let mut all_services: BTreeSet<&str> = BTreeSet::new();
    for name in all_paths.keys() {
        if let Some((svc, _)) = parse_sysctl_companion_filename(name) {
            all_services.insert(svc);
        }
    }

    let pinned_service: Option<String> = if let Some(svc) = explicit_service {
        validate_service_name(svc)?;
        Some(svc.to_owned())
    } else {
        match all_services.len() {
            0 => None,
            1 => {
                let only = *all_services.iter().next().expect("single service");
                Some(only.to_owned())
            }
            _ => {
                let svcs: Vec<&str> = all_services.into_iter().collect();
                let names: Vec<&str> = all_paths.keys().map(String::as_str).collect();
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "ambiguous committed sysctl companion files for multiple services ({}) next to `{}` ({}); pass `--service <name>` to `plan` to pin one service identity",
                        svcs.join(", "),
                        profile_path.display(),
                        names.join(", "),
                    ),
                });
            }
        }
    };

    let mut hashes = BTreeMap::new();
    for (name, path) in all_paths {
        if !companion_belongs_to_service(&name, pinned_service.as_deref()) {
            continue;
        }
        let bytes = read_regular_file_nofollow(&path)?;
        let text = String::from_utf8(bytes.clone()).map_err(|e| PipelineError::InvalidInput {
            field: "sysctl".to_owned(),
            reason: format!("committed sysctl companion `{name}` is not valid UTF-8: {e}"),
        })?;
        // Validate every pinned-service companion upfront so malformed
        // derived/searched/baseline sysctls fail fast during `plan`.
        let _ = parse_searched_sysctl_conf_str(&name, &text)?;
        hashes.insert(name, sha256_hex(&bytes));
    }
    Ok((pinned_service, hashes))
}

fn verify_and_read_committed_sysctl_files(
    profile_path: &Path,
    pinned_service: Option<&str>,
    expected_hashes: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, Vec<u8>>, PipelineError> {
    let files = read_committed_sysctl_companions(profile_path, pinned_service)?;
    let mut actual_hashes = BTreeMap::new();
    for (name, bytes) in &files {
        actual_hashes.insert(name.clone(), sha256_hex(bytes));
    }

    // Enforce exact match between on-disk `sysctl/99-<svc>[.<class>].conf` files
    // belonging to the pinned service and `plan.json` (filtering expected hashes
    // by `pinned_service` as well so existing schema-v1 plans that hashed
    // multiple services remain compatible while preserving strict checks on the
    // pinned service's own companions).
    for (expected_name, expected_sha) in expected_hashes {
        if !companion_belongs_to_service(expected_name, pinned_service) {
            continue;
        }
        match actual_hashes.get(expected_name) {
            Some(actual_sha) if actual_sha == expected_sha => {}
            Some(actual_sha) => {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "committed sysctl companion `sysctl/{expected_name}` SHA-256 mismatch against plan.json (expected {expected_sha}, got {actual_sha})"
                    ),
                });
            }
            None => {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "committed sysctl companion `sysctl/{expected_name}` pinned in plan.json is missing next to `{}`",
                        profile_path.display()
                    ),
                });
            }
        }
    }
    for actual_name in actual_hashes.keys() {
        if !expected_hashes.contains_key(actual_name) {
            return Err(PipelineError::Integrity {
                reason: format!(
                    "unplanned sysctl companion `sysctl/{actual_name}` appeared next to `{}` after plan.json was generated",
                    profile_path.display()
                ),
            });
        }
    }
    Ok(files)
}

fn select_committed_searched_sysctls(
    profile_path: &Path,
    files: &BTreeMap<String, Vec<u8>>,
    host_class: &str,
    preferred_service: Option<&str>,
) -> Result<CommittedSearchedSysctls, PipelineError> {
    if files.is_empty() {
        return Ok(CommittedSearchedSysctls::default());
    }

    // Step 1: Select the service identity FIRST so another service's
    // class-specific companion can never shadow the target service's base file.
    let mut all_services: BTreeSet<&str> = BTreeSet::new();
    let mut parsed_files: Vec<(&str, Option<&str>, &str, &[u8])> = Vec::new();
    for (name, bytes) in files {
        let Some((svc, cls)) = parse_sysctl_companion_filename(name) else {
            continue;
        };
        all_services.insert(svc);
        parsed_files.push((svc, cls, name.as_str(), bytes.as_slice()));
    }

    let target_service: &str = if let Some(pref) = preferred_service {
        pref
    } else {
        match all_services.len() {
            0 => return Ok(CommittedSearchedSysctls::default()),
            1 => all_services.iter().next().expect("single service"),
            _ => {
                let svcs: Vec<&str> = all_services.into_iter().collect();
                let names: Vec<&str> = parsed_files.iter().map(|(_, _, n, _)| *n).collect();
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "ambiguous committed sysctl companion files for multiple services ({}) next to `{}` ({}); pin a single `--service` during `plan`",
                        svcs.join(", "),
                        profile_path.display(),
                        names.join(", "),
                    ),
                });
            }
        }
    };

    // Step 2: Within `target_service` ONLY, look for its class-specific
    // companion `99-<svc>.<host_class>.conf`, then its base companion
    // `99-<svc>.conf`. Never select another service's companion files.
    let selected = parsed_files
        .iter()
        .find(|(svc, cls, _, _)| *svc == target_service && *cls == Some(host_class))
        .or_else(|| {
            parsed_files
                .iter()
                .find(|(svc, cls, _, _)| *svc == target_service && cls.is_none())
        })
        .map(|(_, _, name, bytes)| (*name, *bytes));

    let Some((name, bytes)) = selected else {
        return Ok(CommittedSearchedSysctls::default());
    };
    let text = String::from_utf8(bytes.to_vec()).map_err(|e| PipelineError::InvalidInput {
        field: "sysctl".to_owned(),
        reason: format!("committed sysctl companion `{name}` is not valid UTF-8: {e}"),
    })?;
    parse_searched_sysctl_conf_str(name, &text)
}

/// Load and integrity-verify the committed companion sysctls and qdisc for
/// `host_class` from `<bundle_dir>/sysctl/99-<svc>[.<host_class>].conf`.
///
/// Resolves the target service first (using `preferred_service` when pinned,
/// otherwise requiring a unique service in `sysctl/`), then prefers an exact
/// class-specific companion `99-<svc>.<host_class>.conf` before falling back
/// to the base companion `99-<svc>.conf`. Verifies every `99-*.conf` file
/// belonging to the selected service against `expected_hashes` pinned in
/// `plan.json` (failing closed on missing, modified, added, or symlinked
/// companions for that service).
pub fn load_committed_searched_sysctls(
    profile_path: &Path,
    host_class: &str,
    preferred_service: Option<&str>,
    expected_hashes: &BTreeMap<String, String>,
) -> Result<CommittedSearchedSysctls, PipelineError> {
    let files =
        verify_and_read_committed_sysctl_files(profile_path, preferred_service, expected_hashes)?;
    select_committed_searched_sysctls(profile_path, &files, host_class, preferred_service)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SysctlConfSection {
    Unspecified,
    Derived,
    Searched,
    Baseline,
    Other,
}

fn parse_conf_positive_u64(
    key: &str,
    val: &str,
    source_name: &str,
    line_no: usize,
) -> Result<u64, PipelineError> {
    let parsed: u64 = val.parse().map_err(|_| PipelineError::InvalidInput {
        field: format!("sysctl.{key}"),
        reason: format!(
            "expected positive u64 integer for `{key}` in `{source_name}:{line_no}`, got `{val}`"
        ),
    })?;
    if parsed == 0 {
        return Err(PipelineError::InvalidInput {
            field: format!("sysctl.{key}"),
            reason: format!("`{key}` in `{source_name}:{line_no}` must be >= 1"),
        });
    }
    Ok(parsed)
}

fn parse_conf_positive_u32(
    key: &str,
    val: &str,
    source_name: &str,
    line_no: usize,
) -> Result<u32, PipelineError> {
    let parsed: u32 = val.parse().map_err(|_| PipelineError::InvalidInput {
        field: format!("sysctl.{key}"),
        reason: format!(
            "expected positive u32 integer for `{key}` in `{source_name}:{line_no}`, got `{val}`"
        ),
    })?;
    if parsed == 0 {
        return Err(PipelineError::InvalidInput {
            field: format!("sysctl.{key}"),
            reason: format!("`{key}` in `{source_name}:{line_no}` must be >= 1"),
        });
    }
    Ok(parsed)
}

fn parse_conf_u64_triple(
    key: &str,
    val: &str,
    source_name: &str,
    line_no: usize,
) -> Result<[u64; 3], PipelineError> {
    let Some([a, b, c]) = parse_u64_triple(val) else {
        return Err(PipelineError::InvalidInput {
            field: format!("sysctl.{key}"),
            reason: format!(
                "expected 3 space-separated u64 values for `{key}` in `{source_name}:{line_no}`, got `{val}`"
            ),
        });
    };
    if a == 0 || !(a <= b && b <= c) {
        return Err(PipelineError::InvalidInput {
            field: format!("sysctl.{key}"),
            reason: format!(
                "`{key}` in `{source_name}:{line_no}` requires 0 < min <= default/pressure <= max, got `{val}`"
            ),
        });
    }
    Ok([a, b, c])
}

fn parse_conf_port_range(
    key: &str,
    val: &str,
    source_name: &str,
    line_no: usize,
) -> Result<(u16, u16), PipelineError> {
    let mut parts = val.split_whitespace();
    let low = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| PipelineError::InvalidInput {
            field: format!("sysctl.{key}"),
            reason: format!(
                "expected `<low> <high>` u16 port range for `{key}` in `{source_name}:{line_no}`, got `{val}`"
            ),
        })?;
    let high = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| PipelineError::InvalidInput {
            field: format!("sysctl.{key}"),
            reason: format!(
                "expected `<low> <high>` u16 port range for `{key}` in `{source_name}:{line_no}`, got `{val}`"
            ),
        })?;
    if parts.next().is_some() || low < 1024 || low >= high {
        return Err(PipelineError::InvalidInput {
            field: format!("sysctl.{key}"),
            reason: format!(
                "`{key}` in `{source_name}:{line_no}` requires 1024 <= low < high, got `{val}`"
            ),
        });
    }
    Ok((low, high))
}

fn parse_searched_sysctl_conf_str(
    source_name: &str,
    text: &str,
) -> Result<CommittedSearchedSysctls, PipelineError> {
    let mut section = SysctlConfSection::Unspecified;
    let mut seen_keys = BTreeSet::new();
    let mut out = CommittedSearchedSysctls {
        source_file: Some(source_name.to_owned()),
        derived_overrides: DerivedOverrides::default(),
        baseline: BaselineSysctls::none(),
        trial_sysctls: BTreeMap::new(),
        qdisc: None,
        searched: SearchedSysctls::default(),
        keep_kernel_defaults: false,
    };

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line_no = line_idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("# --- derived") && trimmed.ends_with(" ---") {
            section = SysctlConfSection::Derived;
            continue;
        }
        if trimmed == "# --- searched ---" {
            section = SysctlConfSection::Searched;
            continue;
        }
        if trimmed == "# --- baseline ---" {
            section = SysctlConfSection::Baseline;
            continue;
        }
        if trimmed.starts_with("# --- ") && trimmed.ends_with(" ---") {
            section = SysctlConfSection::Other;
            continue;
        }
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            return Err(PipelineError::InvalidInput {
                field: format!("sysctl.{source_name}"),
                reason: format!(
                    "malformed sysctl entry at `{source_name}:{line_no}` (expected `key = value`)"
                ),
            });
        };
        let key = raw_key.trim();
        let val = raw_val.trim();

        if section == SysctlConfSection::Other {
            return Err(PipelineError::InvalidInput {
                field: format!("sysctl.{key}"),
                reason: format!(
                    "unexpected sysctl entry `{key}` outside derived/searched/baseline sections in `{source_name}:{line_no}`"
                ),
            });
        }

        if !seen_keys.insert(key.to_owned()) {
            return Err(PipelineError::InvalidInput {
                field: format!("sysctl.{key}"),
                reason: format!("duplicate sysctl `{key}` in `{source_name}:{line_no}`"),
            });
        }

        let ensure_section = |allowed: &[SysctlConfSection]| -> Result<(), PipelineError> {
            if allowed.contains(&section) {
                Ok(())
            } else {
                Err(PipelineError::InvalidInput {
                    field: format!("sysctl.{key}"),
                    reason: format!(
                        "sysctl `{key}` in `{source_name}:{line_no}` does not belong in section `{section:?}`"
                    ),
                })
            }
        };

        match key {
            // ---------------- Tier 1: Derived ----------------
            "net.core.rmem_max" => {
                ensure_section(&[SysctlConfSection::Derived, SysctlConfSection::Unspecified])?;
                let parsed = parse_conf_positive_u64(key, val, source_name, line_no)?;
                out.derived_overrides.rmem_max = Some(parsed);
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }
            "net.core.wmem_max" => {
                ensure_section(&[SysctlConfSection::Derived, SysctlConfSection::Unspecified])?;
                let parsed = parse_conf_positive_u64(key, val, source_name, line_no)?;
                out.derived_overrides.wmem_max = Some(parsed);
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }
            "net.core.optmem_max" => {
                ensure_section(&[SysctlConfSection::Derived, SysctlConfSection::Unspecified])?;
                let parsed = parse_conf_positive_u64(key, val, source_name, line_no)?;
                out.derived_overrides.optmem_max = Some(parsed);
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }
            "net.ipv4.tcp_rmem" => {
                ensure_section(&[SysctlConfSection::Derived, SysctlConfSection::Unspecified])?;
                let triple = parse_conf_u64_triple(key, val, source_name, line_no)?;
                out.derived_overrides.tcp_rmem = Some(triple);
                out.trial_sysctls.insert(
                    key.to_owned(),
                    format!("{} {} {}", triple[0], triple[1], triple[2]),
                );
            }
            "net.ipv4.tcp_wmem" => {
                ensure_section(&[SysctlConfSection::Derived, SysctlConfSection::Unspecified])?;
                let triple = parse_conf_u64_triple(key, val, source_name, line_no)?;
                out.derived_overrides.tcp_wmem = Some(triple);
                out.trial_sysctls.insert(
                    key.to_owned(),
                    format!("{} {} {}", triple[0], triple[1], triple[2]),
                );
            }
            "net.ipv4.udp_mem" => {
                ensure_section(&[SysctlConfSection::Derived, SysctlConfSection::Unspecified])?;
                let triple = parse_conf_u64_triple(key, val, source_name, line_no)?;
                out.derived_overrides.udp_mem = Some(triple);
                out.trial_sysctls.insert(
                    key.to_owned(),
                    format!("{} {} {}", triple[0], triple[1], triple[2]),
                );
            }

            // ---------------- Tier 2: Searched ----------------
            "net.core.default_qdisc" => {
                ensure_section(&[SysctlConfSection::Searched, SysctlConfSection::Unspecified])?;
                validate_qdisc_name(val)?;
                out.qdisc = Some(val.to_owned());
                out.searched.default_qdisc = Some(VerifiedQdisc {
                    qdisc: val.to_owned(),
                    verified_active: false,
                    observed_packets: None,
                });
            }
            "net.ipv4.tcp_congestion_control" => {
                ensure_section(&[SysctlConfSection::Searched, SysctlConfSection::Unspecified])?;
                if val.is_empty()
                    || val.len() > 32
                    || !val
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                {
                    return Err(PipelineError::InvalidInput {
                        field: format!("sysctl.{key}"),
                        reason: format!(
                            "invalid TCP congestion control `{val}` in `{source_name}:{line_no}`"
                        ),
                    });
                }
                out.searched.tcp_congestion_control = Some(val.to_owned());
                out.trial_sysctls.insert(key.to_owned(), val.to_owned());
            }
            "net.ipv4.tcp_notsent_lowat" => {
                ensure_section(&[SysctlConfSection::Searched, SysctlConfSection::Unspecified])?;
                let parsed: u32 = val.parse().map_err(|_| PipelineError::InvalidInput {
                    field: format!("sysctl.{key}"),
                    reason: format!(
                        "expected u32 integer for `{key}` in `{source_name}:{line_no}`, got `{val}`"
                    ),
                })?;
                out.searched.tcp_notsent_lowat = Some(parsed);
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }
            "net.ipv4.tcp_slow_start_after_idle" => {
                ensure_section(&[SysctlConfSection::Searched, SysctlConfSection::Unspecified])?;
                let parsed = parse_conf_u8_flag(key, val, source_name, line_no)?;
                out.searched.tcp_slow_start_after_idle = Some(parsed);
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }
            "net.ipv4.tcp_autocorking" => {
                ensure_section(&[SysctlConfSection::Searched, SysctlConfSection::Unspecified])?;
                let parsed = parse_conf_u8_flag(key, val, source_name, line_no)?;
                out.searched.tcp_autocorking = Some(parsed);
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }
            "net.core.busy_poll" => {
                ensure_section(&[SysctlConfSection::Searched, SysctlConfSection::Unspecified])?;
                let parsed: u32 = val.parse().map_err(|_| PipelineError::InvalidInput {
                    field: format!("sysctl.{key}"),
                    reason: format!(
                        "expected u32 integer for `{key}` in `{source_name}:{line_no}`, got `{val}`"
                    ),
                })?;
                out.searched.busy_poll = Some(parsed);
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }
            "net.core.busy_read" => {
                ensure_section(&[SysctlConfSection::Searched, SysctlConfSection::Unspecified])?;
                let parsed: u32 = val.parse().map_err(|_| PipelineError::InvalidInput {
                    field: format!("sysctl.{key}"),
                    reason: format!(
                        "expected u32 integer for `{key}` in `{source_name}:{line_no}`, got `{val}`"
                    ),
                })?;
                out.searched.busy_read = Some(parsed);
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }
            "net.core.netdev_max_backlog" => {
                ensure_section(&[
                    SysctlConfSection::Searched,
                    SysctlConfSection::Baseline,
                    SysctlConfSection::Unspecified,
                ])?;
                let parsed = parse_conf_positive_u32(key, val, source_name, line_no)?;
                if section == SysctlConfSection::Baseline {
                    out.baseline.netdev_max_backlog = Some(parsed);
                } else {
                    out.searched.netdev_max_backlog = Some(parsed);
                }
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }
            "net.core.netdev_budget" => {
                ensure_section(&[SysctlConfSection::Searched, SysctlConfSection::Unspecified])?;
                let parsed = parse_conf_positive_u32(key, val, source_name, line_no)?;
                out.searched.netdev_budget = Some(parsed);
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }

            // ---------------- Tier 3: Baseline ----------------
            "net.core.somaxconn" => {
                ensure_section(&[SysctlConfSection::Baseline, SysctlConfSection::Unspecified])?;
                let parsed = parse_conf_positive_u32(key, val, source_name, line_no)?;
                out.baseline.somaxconn = Some(parsed);
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }
            "net.ipv4.tcp_max_syn_backlog" => {
                ensure_section(&[SysctlConfSection::Baseline, SysctlConfSection::Unspecified])?;
                let parsed = parse_conf_positive_u32(key, val, source_name, line_no)?;
                out.baseline.tcp_max_syn_backlog = Some(parsed);
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }
            "net.ipv4.ip_local_port_range" => {
                ensure_section(&[SysctlConfSection::Baseline, SysctlConfSection::Unspecified])?;
                let (low, high) = parse_conf_port_range(key, val, source_name, line_no)?;
                out.baseline.ip_local_port_range = Some((low, high));
                out.trial_sysctls
                    .insert(key.to_owned(), format!("{low} {high}"));
            }
            "net.ipv4.tcp_fastopen" => {
                ensure_section(&[SysctlConfSection::Baseline, SysctlConfSection::Unspecified])?;
                let parsed: u32 = val.parse().map_err(|_| PipelineError::InvalidInput {
                    field: format!("sysctl.{key}"),
                    reason: format!(
                        "expected u32 integer for `{key}` in `{source_name}:{line_no}`, got `{val}`"
                    ),
                })?;
                out.baseline.tcp_fastopen = Some(parsed);
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }
            "net.ipv4.tcp_mtu_probing" => {
                ensure_section(&[SysctlConfSection::Baseline, SysctlConfSection::Unspecified])?;
                let parsed: u8 = val.parse().map_err(|_| PipelineError::InvalidInput {
                    field: format!("sysctl.{key}"),
                    reason: format!(
                        "expected 0, 1, or 2 for `{key}` in `{source_name}:{line_no}`, got `{val}`"
                    ),
                })?;
                if parsed > 2 {
                    return Err(PipelineError::InvalidInput {
                        field: format!("sysctl.{key}"),
                        reason: format!(
                            "expected 0, 1, or 2 for `{key}` in `{source_name}:{line_no}`, got `{val}`"
                        ),
                    });
                }
                out.baseline.tcp_mtu_probing = Some(parsed);
                out.trial_sysctls.insert(key.to_owned(), parsed.to_string());
            }
            other => {
                return Err(PipelineError::InvalidInput {
                    field: format!("sysctl.{other}"),
                    reason: format!(
                        "sysctl `{other}` in `{source_name}:{line_no}` is not in the supported tokio-tune networking sysctl allowlist (searched: {})",
                        ALLOWED_SEARCHED_SYSCTLS.join(", ")
                    ),
                });
            }
        }
    }

    out.keep_kernel_defaults = seen_keys.is_empty();
    Ok(out)
}

fn parse_conf_u8_flag(
    key: &str,
    val: &str,
    source_name: &str,
    line_no: usize,
) -> Result<u8, PipelineError> {
    match val {
        "0" => Ok(0),
        "1" => Ok(1),
        _ => Err(PipelineError::InvalidInput {
            field: format!("sysctl.{key}"),
            reason: format!(
                "expected 0 or 1 for `{key}` in `{source_name}:{line_no}`, got `{val}`"
            ),
        }),
    }
}

// ============================================================================
// Stage 3: `fit` (`tune` mode only)
// ============================================================================

/// Options for [`run_fit`].
#[derive(Debug, Clone, Default)]
pub struct FitOptions {
    /// Optional directory containing `trials-*.jsonl` artifacts after
    /// `actions/download-artifact` (`merge-multiple: true`).
    pub trials_dir: Option<PathBuf>,
    /// Optional explicit list of `trials-*.jsonl` files to ingest.
    pub trials_files: Vec<PathBuf>,
    /// Override number of top-K candidates retained per host class (defaults to `plan.top_k`).
    pub top_k: Option<usize>,
    /// Fail with [`PipelineError::MissingShards`] when any planned explore shard
    /// is missing (by default, missing shards are reported explicitly in
    /// [`FitResult::missing_shards`]).
    pub strict_shards: bool,
    /// Optional output path for `fit.json`.
    pub out_path: Option<PathBuf>,
}

/// Execute the `fit` stage (`tune` mode only) with the default
/// [`crate::pipeline::SurrogateKind::Hybrid`] mixed-space surrogate: ingest `trials-*.jsonl`,
/// cross-check every planned shard against `plan.json` (never silently dropping
/// missing shards), bucket by full host class `{vendor, model, vCPU, arch}`,
/// rank candidates with §6.2 guards + minimax regret, compute variance-based
/// knob importance (`fANOVA` / Sobol), propose surrogate refinements, and emit
/// top-K candidates per class + global.
pub fn run_fit(
    harness: &HarnessConfig,
    plan: &PlanManifest,
    opts: &FitOptions,
) -> Result<FitResult, PipelineError> {
    run_fit_with_surrogate(harness, plan, opts, &SurrogateConfig::default())
}

/// Execute the `fit` stage (`tune` mode only) with an explicit
/// [`SurrogateConfig`] (selecting TPE, Gaussian Process, or Hybrid surrogate,
/// proposal count, and deterministic seed).
pub fn run_fit_with_surrogate(
    harness: &HarnessConfig,
    plan: &PlanManifest,
    opts: &FitOptions,
    surrogate_cfg: &SurrogateConfig,
) -> Result<FitResult, PipelineError> {
    harness.validate()?;
    plan.validate()?;
    if plan.mode != PipelineMode::Tune {
        return Err(PipelineError::ModeViolation {
            reason: "`fit` is only allowed in `tune` mode (verify mode skips explore and fit)"
                .to_owned(),
        });
    }

    let files = collect_jsonl_inputs(opts.trials_dir.as_deref(), &opts.trials_files, "trials-")?;
    let (records, observed_shard_ids) = ingest_and_verify_records(
        &files,
        &plan.run_id,
        &plan.expected_explore_shards,
        &plan.scenarios,
    )?;

    let missing_shards =
        cross_check_expected_shards(&plan.expected_explore_shards, &observed_shard_ids);
    if opts.strict_shards && !missing_shards.is_empty() {
        return Err(PipelineError::MissingShards {
            missing: missing_shards,
        });
    }

    // Build authoritative planned candidate knob catalog per shard and globally
    // from `plan.explore_shards`. Never accept unplanned candidates or record-supplied knobs.
    let mut planned_by_shard: BTreeMap<usize, BTreeMap<String, BTreeMap<String, KnobValue>>> =
        BTreeMap::new();
    let mut planned_knobs: BTreeMap<String, BTreeMap<String, KnobValue>> = BTreeMap::new();
    for shard in &plan.explore_shards {
        let shard_map = planned_by_shard.entry(shard.shard).or_default();
        for cand in &shard.candidates {
            shard_map.insert(cand.candidate_id.clone(), cand.knobs.clone());
            planned_knobs.insert(cand.candidate_id.clone(), cand.knobs.clone());
        }
    }

    // Bucket records strictly by full `{vendor, model, vCPU, arch}` host class
    // while verifying every non-baseline candidate is assigned to its shard in `plan.json`.
    let mut by_class: BTreeMap<String, Vec<&TrialRecord>> = BTreeMap::new();
    let mut total_valid_trials = 0usize;
    let mut total_discarded_trials = 0usize;
    for (shard_idx, rec) in &records {
        if !rec.is_baseline && rec.candidate_id != BASELINE_CANDIDATE_ID {
            let Some(expected_knobs) = planned_by_shard
                .get(shard_idx)
                .and_then(|m| m.get(&rec.candidate_id))
            else {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "explore record in shard `{}` references unplanned candidate `{}` not assigned to shard {shard_idx} in plan.json",
                        rec.shard_id, rec.candidate_id
                    ),
                });
            };
            if !rec.knobs.is_empty() && rec.knobs != *expected_knobs {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "explore record for candidate `{}` in shard `{}` has knobs that differ from plan.json",
                        rec.candidate_id, rec.shard_id
                    ),
                });
            }
        }
        match rec.status {
            TrialStatus::Valid => total_valid_trials += 1,
            TrialStatus::Discarded { .. } => total_discarded_trials += 1,
        }
        by_class
            .entry(rec.host_class.clone())
            .or_default()
            .push(rec);
    }

    let top_k = opts.top_k.unwrap_or(plan.top_k).max(1);
    let scenario_lan_map: BTreeMap<&str, bool> = harness
        .scenarios
        .iter()
        .map(|s| (s.name.as_str(), s.is_lan()))
        .collect();

    let mut per_class = BTreeMap::new();
    let mut coverage_gaps = Vec::new();
    // Collect cross-class scenario scores for global minimax ranking and
    // cross-class surrogate observations.
    let mut global_cand_scores: BTreeMap<String, Vec<CandidateScenarioScore>> = BTreeMap::new();
    let mut global_required_keys: Vec<String> = Vec::new();
    struct GlobalObsAcc {
        knobs: BTreeMap<String, KnobValue>,
        losses: Vec<f64>,
        guards_passed: bool,
    }
    let mut global_obs_acc: BTreeMap<String, GlobalObsAcc> = BTreeMap::new();
    let mut all_existing_keys: BTreeSet<String> = BTreeSet::new();

    for (host_class, class_records) in &by_class {
        let mut shards_observed = BTreeSet::new();
        let mut valid_trials = 0usize;
        let mut discarded_trials = 0usize;
        let representative_fp = class_records[0].host_fingerprint.clone();

        // Separate baseline vs candidates among Valid records, indexing baselines
        // strictly by `(scenario, regime, shard_id)` so each candidate is compared
        // ONLY against the baseline calibrated on its own shard/runner.
        let mut baseline_by_srs: BTreeMap<(&str, Regime, &str), Vec<&TrialRecord>> =
            BTreeMap::new();
        let mut cand_by_id: BTreeMap<String, Vec<&TrialRecord>> = BTreeMap::new();

        for &rec in class_records {
            shards_observed.insert(rec.shard_id.clone());
            if !matches!(rec.status, TrialStatus::Valid) {
                discarded_trials += 1;
                continue;
            }
            valid_trials += 1;
            if rec.is_baseline || rec.candidate_id == BASELINE_CANDIDATE_ID {
                baseline_by_srs
                    .entry((rec.scenario.as_str(), rec.regime, rec.shard_id.as_str()))
                    .or_default()
                    .push(rec);
            } else {
                cand_by_id
                    .entry(rec.candidate_id.clone())
                    .or_default()
                    .push(rec);
            }
        }

        if shards_observed.len() < plan.min_shards_per_class {
            coverage_gaps.push(CoverageGap {
                host_class: host_class.clone(),
                observed: shards_observed.len(),
                required: plan.min_shards_per_class,
                message: format!(
                    "{host_class}: only {} explore shard(s) (< {} required)",
                    shards_observed.len(),
                    plan.min_shards_per_class
                ),
            });
        }

        let mut cand_knobs_map: BTreeMap<String, BTreeMap<String, KnobValue>> = BTreeMap::new();
        let mut cand_valid_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut cand_provisional_loss: BTreeMap<String, f64> = BTreeMap::new();
        let mut cand_observed_guards_passed: BTreeMap<String, bool> = BTreeMap::new();
        let mut evaluations = Vec::new();

        for (cand_id, cand_recs) in &cand_by_id {
            let knobs =
                planned_knobs
                    .get(cand_id)
                    .cloned()
                    .ok_or_else(|| PipelineError::Integrity {
                        reason: format!("explore candidate `{cand_id}` not found in plan.json"),
                    })?;
            cand_knobs_map.insert(cand_id.clone(), knobs);
            cand_valid_counts.insert(cand_id.clone(), cand_recs.len());

            let mut by_srs: BTreeMap<(&str, Regime, &str), Vec<&TrialRecord>> = BTreeMap::new();
            let mut cand_shards: BTreeSet<&str> = BTreeSet::new();
            for &rec in cand_recs {
                cand_shards.insert(rec.shard_id.as_str());
                by_srs
                    .entry((rec.scenario.as_str(), rec.regime, rec.shard_id.as_str()))
                    .or_default()
                    .push(rec);
            }

            let mut scen_scores = Vec::new();
            let mut prov_ratios = Vec::new();
            let mut all_observed_guards_ok = true;
            let mut any_scenario_evaluated = false;
            for scen in &plan.scenarios {
                let is_lan = scenario_lan_map
                    .get(scen.as_str())
                    .copied()
                    .unwrap_or(false);
                if let Some(eval) = evaluate_explore_candidate_scenario(
                    harness,
                    scen,
                    is_lan,
                    &cand_shards,
                    &baseline_by_srs,
                    &by_srs,
                )? {
                    any_scenario_evaluated = true;
                    if !eval.observed_guards_passed {
                        all_observed_guards_ok = false;
                    }
                    if eval.has_real_peak && eval.score.baseline_peak_p99_ns > 0.0 {
                        prov_ratios.push(eval.score.peak_p99_ns / eval.score.baseline_peak_p99_ns);
                    }
                    global_cand_scores.entry(cand_id.clone()).or_default().push(
                        CandidateScenarioScore {
                            scenario: format!("{host_class}::{scen}"),
                            ..eval.score.clone()
                        },
                    );
                    scen_scores.push(eval.score);
                }
            }
            let has_provisional = !prov_ratios.is_empty();
            if has_provisional {
                cand_provisional_loss.insert(cand_id.clone(), mean_f64(prov_ratios.into_iter()));
            }
            cand_observed_guards_passed.insert(
                cand_id.clone(),
                any_scenario_evaluated && all_observed_guards_ok && has_provisional,
            );
            evaluations.push(CandidateEvaluation {
                candidate_id: cand_id.clone(),
                scenarios: scen_scores,
            });
        }

        for scen in &plan.scenarios {
            global_required_keys.push(format!("{host_class}::{scen}"));
        }

        let ranking = rank_candidates(
            &plan.scenarios,
            &evaluations,
            0.0,
            harness.objective.aggregate,
        )?;

        // Build per-class surrogate observations:
        // - Full-regime eligible candidates use their exact mean loss with `guards_passed = true`.
        // - Candidates ineligible for top-K solely because a final rung (e.g. `Overload`) was
        //   unmeasured (such as guard-passing successive-halving runner-ups) keep their observed
        //   loss with `guards_passed = true` so the surrogate does not inflate them to the
        //   infeasibility penalty floor.
        // - Candidates with an actual observed guard failure (or no finite Peak measurement)
        //   receive `guards_passed = false` so the surrogate steers away from infeasible regions.
        let mut class_observations: Vec<SurrogateObservation> = Vec::new();
        let mut class_existing_keys: BTreeSet<String> = BTreeSet::new();

        for r in &ranking.ranked {
            if let Some(knobs) = cand_knobs_map.get(&r.candidate_id) {
                let key = canonical_knobs_key(knobs);
                class_existing_keys.insert(key.clone());
                all_existing_keys.insert(key);
                class_observations.push(SurrogateObservation {
                    knobs: knobs.clone(),
                    loss: r.mean_loss,
                    guards_passed: true,
                });
                let entry = global_obs_acc
                    .entry(r.candidate_id.clone())
                    .or_insert_with(|| GlobalObsAcc {
                        knobs: knobs.clone(),
                        losses: Vec::new(),
                        guards_passed: true,
                    });
                entry.losses.push(r.mean_loss);
            }
        }
        for inel in &ranking.ineligible {
            if let Some(knobs) = cand_knobs_map.get(&inel.candidate_id) {
                let key = canonical_knobs_key(knobs);
                class_existing_keys.insert(key.clone());
                all_existing_keys.insert(key);
                let prov_loss = cand_provisional_loss
                    .get(&inel.candidate_id)
                    .copied()
                    .unwrap_or(f64::INFINITY);
                let obs_guards_passed = cand_observed_guards_passed
                    .get(&inel.candidate_id)
                    .copied()
                    .unwrap_or(false)
                    && prov_loss.is_finite();
                class_observations.push(SurrogateObservation {
                    knobs: knobs.clone(),
                    loss: prov_loss,
                    guards_passed: obs_guards_passed,
                });
                let entry = global_obs_acc
                    .entry(inel.candidate_id.clone())
                    .or_insert_with(|| GlobalObsAcc {
                        knobs: knobs.clone(),
                        losses: Vec::new(),
                        guards_passed: obs_guards_passed,
                    });
                if !obs_guards_passed {
                    entry.guards_passed = false;
                }
                if prov_loss.is_finite() {
                    entry.losses.push(prov_loss);
                }
            }
        }

        let class_surrogate =
            FittedSurrogate::fit(&harness.space, &class_observations, surrogate_cfg);
        let class_knob_importance = class_surrogate.knob_importance(&class_observations);
        let class_seed = surrogate_cfg.seed ^ stable_fnv1a64(host_class.as_bytes());
        let class_proposals = class_surrogate.propose_candidates(
            surrogate_cfg.num_proposals,
            class_seed,
            &class_existing_keys,
            "surr",
        );

        let class_top_k: Vec<CandidateFitScore> = ranking
            .ranked
            .into_iter()
            .take(top_k)
            .map(|r| {
                let knobs = cand_knobs_map
                    .get(&r.candidate_id)
                    .cloned()
                    .unwrap_or_default();
                let count = cand_valid_counts.get(&r.candidate_id).copied().unwrap_or(0);
                CandidateFitScore {
                    candidate: CandidateSpec {
                        candidate_id: r.candidate_id,
                        knobs,
                    },
                    max_regret: r.max_regret,
                    mean_loss: r.mean_loss,
                    scenario_loss: r.scenario_loss,
                    valid_trials: count,
                }
            })
            .collect();

        let rejected: Vec<RejectedCandidateSummary> = ranking
            .ineligible
            .into_iter()
            .map(|inel| {
                let knobs = cand_knobs_map
                    .get(&inel.candidate_id)
                    .cloned()
                    .unwrap_or_default();
                RejectedCandidateSummary {
                    candidate_id: inel.candidate_id,
                    knobs,
                    reasons: inel.reasons,
                }
            })
            .collect();

        per_class.insert(
            host_class.clone(),
            ClassFitSummary {
                host_class: host_class.clone(),
                host_fingerprint: representative_fp,
                shards_observed: shards_observed.into_iter().collect(),
                valid_trials,
                discarded_trials,
                top_k: class_top_k,
                rejected,
                knob_importance: class_knob_importance,
                surrogate_proposals: class_proposals,
            },
        );
    }

    // Global top-K across all observed classes: first rank candidates observed
    // across every class × scenario; if shards partitioned candidates disjointly
    // across classes, supplement cleanly with deduplicated per-class winners
    // sorted by mean_loss.
    let mut global_top_k: Vec<CandidateSpec> = Vec::new();
    let mut seen_global = BTreeSet::new();
    if !global_required_keys.is_empty() && !global_cand_scores.is_empty() {
        let global_evals: Vec<CandidateEvaluation> = global_cand_scores
            .into_iter()
            .map(|(candidate_id, scenarios)| CandidateEvaluation {
                candidate_id,
                scenarios,
            })
            .collect();
        let global_rank = rank_candidates(
            &global_required_keys,
            &global_evals,
            0.0,
            harness.objective.aggregate,
        )?;
        for ranked in global_rank.ranked.into_iter().take(top_k) {
            if seen_global.insert(ranked.candidate_id.clone()) {
                let knobs = planned_knobs
                    .get(&ranked.candidate_id)
                    .cloned()
                    .unwrap_or_default();
                global_top_k.push(CandidateSpec {
                    candidate_id: ranked.candidate_id,
                    knobs,
                });
            }
        }
    }
    if global_top_k.len() < top_k {
        let mut fallback_pool: Vec<&CandidateFitScore> = per_class
            .values()
            .flat_map(|cls| cls.top_k.iter())
            .collect();
        fallback_pool.sort_by(|a, b| {
            a.mean_loss
                .total_cmp(&b.mean_loss)
                .then_with(|| a.max_regret.total_cmp(&b.max_regret))
                .then_with(|| a.candidate.candidate_id.cmp(&b.candidate.candidate_id))
        });
        for item in fallback_pool {
            if global_top_k.len() >= top_k {
                break;
            }
            if seen_global.insert(item.candidate.candidate_id.clone()) {
                global_top_k.push(item.candidate.clone());
            }
        }
    }

    // Fit global cross-class surrogate for global sensitivity attribution and
    // cross-class proposal generation.
    let global_observations: Vec<SurrogateObservation> = global_obs_acc
        .into_values()
        .map(|acc| {
            let loss = if acc.losses.is_empty() {
                f64::INFINITY
            } else {
                mean_f64(acc.losses.into_iter())
            };
            SurrogateObservation {
                knobs: acc.knobs,
                loss,
                guards_passed: acc.guards_passed,
            }
        })
        .collect();
    let global_surrogate =
        FittedSurrogate::fit(&harness.space, &global_observations, surrogate_cfg);
    let global_knob_importance: Vec<KnobImportance> =
        global_surrogate.knob_importance(&global_observations);
    let surrogate_global_proposals = global_surrogate.propose_candidates(
        surrogate_cfg.num_proposals,
        surrogate_cfg.seed,
        &all_existing_keys,
        "surr-global",
    );

    let result = FitResult {
        schema_version: PIPELINE_SCHEMA_VERSION,
        run_id: plan.run_id.clone(),
        mode: PipelineMode::Tune,
        ingested_files: files.iter().map(|p| p.display().to_string()).collect(),
        missing_shards,
        coverage_gaps,
        total_valid_trials,
        total_discarded_trials,
        per_class,
        global_top_k,
        surrogate_model: surrogate_cfg.kind,
        knob_importance: global_knob_importance,
        surrogate_global_proposals,
    };
    if let Some(ref out) = opts.out_path {
        result.write_to_file(out)?;
    }
    Ok(result)
}

fn stable_fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

struct ExploreScenarioEval {
    score: CandidateScenarioScore,
    has_real_peak: bool,
    observed_guards_passed: bool,
}

fn evaluate_explore_candidate_scenario(
    harness: &HarnessConfig,
    scenario: &str,
    is_lan: bool,
    cand_shards: &BTreeSet<&str>,
    baseline_by_srs: &BTreeMap<(&str, Regime, &str), Vec<&TrialRecord>>,
    cand_by_srs: &BTreeMap<(&str, Regime, &str), Vec<&TrialRecord>>,
) -> Result<Option<ExploreScenarioEval>, PipelineError> {
    // Compare peak p99 strictly against baselines from the candidate's own shard(s).
    let mut peak_matched: Vec<(f64, f64)> = Vec::new();
    for &shard in cand_shards {
        if let (Some(base_peak), Some(cand_peak)) = (
            baseline_by_srs.get(&(scenario, Regime::Peak, shard)),
            cand_by_srs.get(&(scenario, Regime::Peak, shard)),
        ) {
            let b = mean_f64(base_peak.iter().map(|r| r.latency.p99_ns as f64));
            let c = mean_f64(cand_peak.iter().map(|r| r.latency.p99_ns as f64));
            if b > 0.0 {
                peak_matched.push((b, c));
            }
        }
    }
    let has_any_low_load = cand_shards.iter().any(|&shard| {
        cand_by_srs.contains_key(&(scenario, Regime::Idle, shard))
            || cand_by_srs.contains_key(&(scenario, Regime::Moderate, shard))
    });
    if peak_matched.is_empty() && !has_any_low_load {
        return Ok(None);
    }
    let has_real_peak = !peak_matched.is_empty();
    let (baseline_peak_p99_ns, peak_p99_ns) = if !has_real_peak {
        (1.0, 1.0)
    } else if peak_matched.len() == 1 {
        peak_matched[0]
    } else {
        let base_ref = mean_f64(peak_matched.iter().map(|(b, _)| *b));
        let mean_ratio = mean_f64(peak_matched.iter().map(|(b, c)| c / b));
        (base_ref, base_ref * mean_ratio)
    };

    let mut failures = Vec::new();
    let mut observed_guard_failed = false;

    // 0. Require at least one shard with matched (baseline, candidate) observations
    //    across ALL 4 fixed regimes so an interrupted/peak-only explore run can
    //    never bypass low-load, idle CPU, or overload guards.
    let mut complete_explore_shards: Option<BTreeSet<&str>> = None;
    for regime in [
        Regime::Idle,
        Regime::Moderate,
        Regime::Peak,
        Regime::Overload,
    ] {
        let matched: BTreeSet<&str> = cand_shards
            .iter()
            .copied()
            .filter(|&shard| {
                baseline_by_srs.contains_key(&(scenario, regime, shard))
                    && cand_by_srs.contains_key(&(scenario, regime, shard))
            })
            .collect();
        if matched.is_empty() {
            failures.push(format!(
                "missing same-shard baseline/candidate explore observations for ({scenario}, {regime:?})"
            ));
        }
        complete_explore_shards = Some(match complete_explore_shards.take() {
            None => matched,
            Some(existing) => existing.intersection(&matched).copied().collect(),
        });
    }
    if failures.is_empty() && complete_explore_shards.is_none_or(|s| s.is_empty()) {
        failures.push(format!(
            "no single explore shard completed matched baseline/candidate observations across all 4 fixed regimes in `{scenario}`"
        ));
    }

    // 1. Low-load (`idle` + `moderate`) regression screen against same-shard baselines.
    for regime in [Regime::Idle, Regime::Moderate] {
        let mut p50_diffs = Vec::new();
        let mut p50_margins = Vec::new();
        let mut p99_diffs = Vec::new();
        let mut p99_margins = Vec::new();
        for &shard in cand_shards {
            if let (Some(base_r), Some(cand_r)) = (
                baseline_by_srs.get(&(scenario, regime, shard)),
                cand_by_srs.get(&(scenario, regime, shard)),
            ) {
                let base_p50 = mean_f64(base_r.iter().map(|r| r.latency.p50_ns as f64));
                let cand_p50 = mean_f64(cand_r.iter().map(|r| r.latency.p50_ns as f64));
                p50_diffs.push(cand_p50 - base_p50);
                p50_margins.push(harness.objective.equivalence_margin.margin_ns(base_p50));

                let base_p99 = mean_f64(base_r.iter().map(|r| r.latency.p99_ns as f64));
                let cand_p99 = mean_f64(cand_r.iter().map(|r| r.latency.p99_ns as f64));
                p99_diffs.push(cand_p99 - base_p99);
                p99_margins.push(harness.objective.equivalence_margin.margin_ns(base_p99));
            }
        }
        if !p50_diffs.is_empty() {
            let diff_p50 = mean_f64(p50_diffs.into_iter());
            let margin_p50 = mean_f64(p50_margins.into_iter());
            if diff_p50 > margin_p50 {
                observed_guard_failed = true;
                failures.push(format!(
                    "{regime:?} p50 regressed (+{:.1}us > margin {:.1}us)",
                    diff_p50 / 1000.0,
                    margin_p50 / 1000.0
                ));
            }
            let diff_p99 = mean_f64(p99_diffs.into_iter());
            let margin_p99 = mean_f64(p99_margins.into_iter());
            if diff_p99 > margin_p99 {
                observed_guard_failed = true;
                failures.push(format!(
                    "{regime:?} p99 regressed (+{:.1}us > margin {:.1}us)",
                    diff_p99 / 1000.0,
                    margin_p99 / 1000.0
                ));
            }
        }
    }

    // 2. Idle CPU/request guard (§6.2), matched strictly per shard.
    for &shard in cand_shards {
        if let (Some(base_idle), Some(cand_idle)) = (
            baseline_by_srs.get(&(scenario, Regime::Idle, shard)),
            cand_by_srs.get(&(scenario, Regime::Idle, shard)),
        ) {
            let base_samples: Vec<CpuRequestSample> = base_idle
                .iter()
                .map(|r| CpuRequestSample {
                    cpu_secs: r.server_cpu_secs,
                    completed_requests: r.completed_requests,
                })
                .collect();
            let cand_samples: Vec<CpuRequestSample> = cand_idle
                .iter()
                .map(|r| CpuRequestSample {
                    cpu_secs: r.server_cpu_secs,
                    completed_requests: r.completed_requests,
                })
                .collect();
            let cpu_rep = evaluate_idle_cpu_guard(
                &base_samples,
                &cand_samples,
                harness.objective.cpu_guard_idle,
            )?;
            match cpu_rep.verdict {
                GuardVerdict::Pass => {}
                GuardVerdict::Fail { reason } | GuardVerdict::Discard { reason } => {
                    observed_guard_failed = true;
                    failures.push(reason);
                }
            }
        }
    }

    // 3. Network health guard across all observed regimes in this scenario (§6.2), per shard.
    for regime in [
        Regime::Idle,
        Regime::Moderate,
        Regime::Peak,
        Regime::Overload,
    ] {
        for &shard in cand_shards {
            if let Some(cand_r) = cand_by_srs.get(&(scenario, regime, shard)) {
                let base_r = baseline_by_srs.get(&(scenario, regime, shard));
                let cand_srv =
                    aggregate_transport_deltas(cand_r.iter().map(|r| r.server_netns.as_ref()));
                let cand_cli =
                    aggregate_transport_deltas(cand_r.iter().map(|r| r.client_netns.as_ref()));
                let base_srv = base_r.and_then(|b| {
                    aggregate_transport_deltas(b.iter().map(|r| r.server_netns.as_ref()))
                });
                let base_cli = base_r.and_then(|b| {
                    aggregate_transport_deltas(b.iter().map(|r| r.client_netns.as_ref()))
                });
                let nh = evaluate_network_health_guard(&NetworkHealthInput {
                    scenario,
                    is_lan,
                    cross_check_policy: CrossCheckPolicy::ProbeOnly,
                    candidate_server: cand_srv.as_ref(),
                    candidate_client: cand_cli.as_ref(),
                    baseline_server: base_srv.as_ref(),
                    baseline_client: base_cli.as_ref(),
                    server_cross_check: None,
                    client_cross_check: None,
                });
                match nh.verdict {
                    GuardVerdict::Pass => {}
                    GuardVerdict::Fail { reason } | GuardVerdict::Discard { reason } => {
                        observed_guard_failed = true;
                        failures.push(format!("{regime:?} net health: {reason}"));
                    }
                }
            }
        }
    }

    // 4. Overload no-collapse guard (§6.2), matched strictly per shard.
    for &shard in cand_shards {
        if let (Some(base_ov), Some(cand_ov)) = (
            baseline_by_srs.get(&(scenario, Regime::Overload, shard)),
            cand_by_srs.get(&(scenario, Regime::Overload, shard)),
        ) {
            let base_gp = mean_f64(base_ov.iter().map(|r| r.goodput_rps));
            let cand_gp = mean_f64(cand_ov.iter().map(|r| r.goodput_rps));
            let cand_err = mean_f64(cand_ov.iter().map(|r| r.error_rate));
            let ov = evaluate_overload_guard(
                base_gp,
                cand_gp,
                cand_err,
                harness.slo.max_error_rate.as_f64() / 100.0,
            )?;
            match ov.verdict {
                GuardVerdict::Pass => {}
                GuardVerdict::Fail { reason } | GuardVerdict::Discard { reason } => {
                    observed_guard_failed = true;
                    failures.push(reason);
                }
            }
        }
    }

    if !has_real_peak && failures.is_empty() {
        failures.push(format!(
            "missing valid Peak trial in scenario `{scenario}` (pruned or discarded)"
        ));
    }

    Ok(Some(ExploreScenarioEval {
        score: CandidateScenarioScore {
            scenario: scenario.to_owned(),
            guards_passed: has_real_peak && failures.is_empty(),
            failure_reasons: failures,
            peak_p99_ns,
            baseline_peak_p99_ns,
            knee_rps: None,
            baseline_knee_rps: None,
        },
        has_real_peak,
        observed_guards_passed: !observed_guard_failed,
    }))
}

// ============================================================================
// Stage 4: `confirm` (`tune` and `verify` modes)
// ============================================================================

/// Options for [`run_confirm`].
#[derive(Debug, Clone)]
pub struct ConfirmOptions {
    /// 0-indexed confirm shard assigned to this runner job.
    pub shard: usize,
    /// Runner architecture token (e.g. `"X64"` or `"ARM64"`).
    pub runner_arch: String,
    /// Number of paired A/B/B/A replicates per candidate executed by this shard.
    pub replicates: usize,
    /// Optional explicit base (`tune`) or committed (`verify`) `profile.toml`.
    pub profile_path: Option<PathBuf>,
    /// Measurement duration per trial.
    pub duration: Duration,
    /// Warmup duration per trial.
    pub warmup: Duration,
    /// Initial probe rate for baseline knee calibration (req/s).
    pub initial_rate_rps: f64,
    /// Upper rate bound for baseline knee calibration (req/s).
    pub max_rate_rps: f64,
    /// Optional pre-calibrated baseline knee per scenario.
    pub fixed_knee_rps: BTreeMap<String, f64>,
    /// Also run paired candidate-vs-baseline knee calibration (`Regime::Knee`)
    /// per replicate when `true`.
    pub measure_knee: bool,
    /// Optional output JSONL path (`confirm-<shard>-<arch>.jsonl`), pinned
    /// without following symlinks and truncated for a fresh attempt before
    /// executing any trials.
    pub out_path: Option<PathBuf>,
}

impl Default for ConfirmOptions {
    fn default() -> Self {
        Self {
            shard: 0,
            runner_arch: normalize_runner_arch(std::env::consts::ARCH),
            replicates: 4,
            profile_path: None,
            duration: Duration::from_secs(10),
            warmup: Duration::from_secs(2),
            initial_rate_rps: 1_000.0,
            max_rate_rps: 50_000.0,
            fixed_knee_rps: BTreeMap::new(),
            measure_knee: false,
            out_path: None,
        }
    }
}

/// Output of [`run_confirm`].
#[derive(Debug, Clone)]
pub struct ConfirmOutcome {
    /// Canonical fingerprinted host class `{vendor, model, vCPU, arch}`.
    pub host_class: String,
    /// Full host fingerprint.
    pub host_fingerprint: HostFingerprint,
    /// Canonical shard identifier (`"shard-<shard>-<ARCH>"`).
    pub shard_id: String,
    /// Candidate IDs evaluated in this shard (`["committed"]` in `verify` mode).
    pub evaluated_candidates: Vec<String>,
    /// `true` if `tune` mode fell back to `fit.global_top_k` because this host
    /// class was not observed during `explore`.
    pub used_global_fallback: bool,
    /// Calibrated baseline knee per scenario.
    pub calibrated_knees: BTreeMap<String, f64>,
    /// All paired confirmation trial records.
    pub records: Vec<TrialRecord>,
}

struct PreparedConfirmCandidate {
    candidate_id: String,
    profile: Profile,
    sysctls: BTreeMap<String, String>,
    qdisc: String,
    knobs: BTreeMap<String, KnobValue>,
}

/// Execute the `confirm` stage: paired A/B/A/B trials across all configured
/// scenarios × regimes.
///
/// - In `tune` mode: confirms the matching host class's top-K candidates from
///   `fit.json` (falling back to `fit.global_top_k`) against baseline defaults.
/// - In `verify` mode: confirms **only** the committed `profile.toml`
///   (`candidate_id = "committed"`) against baseline defaults (rejecting any
///   `fit.json` input and verifying the committed file's SHA-256 against
///   `plan.json`).
pub fn run_confirm<E: TrialExecutor>(
    harness: &HarnessConfig,
    plan: &PlanManifest,
    fit: Option<&FitResult>,
    opts: &ConfirmOptions,
    executor: &mut E,
) -> Result<ConfirmOutcome, PipelineError> {
    harness.validate()?;
    plan.validate()?;
    validate_stage_timing(opts.duration, opts.initial_rate_rps, opts.max_rate_rps)?;
    if opts.shard >= plan.confirm_shard_count {
        return Err(PipelineError::InvalidInput {
            field: "shard".to_owned(),
            reason: format!(
                "confirm shard {} out of range (plan has {} confirm shards)",
                opts.shard, plan.confirm_shard_count
            ),
        });
    }
    if opts.replicates == 0 || opts.replicates > plan.confirm_replicates {
        return Err(PipelineError::InvalidInput {
            field: "replicates".to_owned(),
            reason: format!(
                "replicates must be in 1..={} (matching plan.confirm_replicates), got {}",
                plan.confirm_replicates, opts.replicates
            ),
        });
    }

    let shard_id = validate_shard_output_path(
        "confirm",
        opts.shard,
        &opts.runner_arch,
        &plan.expected_confirm_shards,
        opts.out_path.as_deref(),
    )?;
    let host_fp = executor.fingerprint()?;
    let host_class = host_fp.class_id();
    let host_page_size = executor.page_size_bytes();

    let (prepared, baseline_profile, used_global_fallback) = match plan.mode {
        PipelineMode::Verify => {
            if fit.is_some() {
                return Err(PipelineError::ModeViolation {
                    reason: "`confirm` in verify mode must not accept fit.json; it evaluates only the committed profile.toml".to_owned(),
                });
            }
            let (committed_path, committed) =
                load_and_verify_committed_profile(opts.profile_path.as_deref(), plan)?;
            let baseline_profile =
                baseline_defaults_profile_for_host(&committed, harness, &host_fp)?;
            let committed_searched = load_committed_searched_sysctls(
                &committed_path,
                &host_class,
                plan.service.as_deref(),
                &plan.committed_sysctl_sha256,
            )?;
            let committed_sysctls = committed_trial_sysctls_for_verify(
                &committed,
                &host_fp,
                host_page_size,
                plan.expected_connections,
                &committed_searched,
            )?;
            let committed_qdisc = committed_searched
                .qdisc
                .unwrap_or_else(|| DEFAULT_ENDPOINT_QDISC.to_owned());
            (
                vec![PreparedConfirmCandidate {
                    candidate_id: COMMITTED_CANDIDATE_ID.to_owned(),
                    profile: committed,
                    sysctls: committed_sysctls,
                    qdisc: committed_qdisc,
                    knobs: BTreeMap::new(),
                }],
                baseline_profile,
                false,
            )
        }
        PipelineMode::Tune => {
            let fit_res = fit.ok_or_else(|| PipelineError::InvalidInput {
                field: "fit".to_owned(),
                reason: "`confirm` in tune mode requires `--fit <fit.json>`".to_owned(),
            })?;
            if fit_res.run_id != plan.run_id {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "fit.json run_id `{}` does not match plan.json run_id `{}`",
                        fit_res.run_id, plan.run_id
                    ),
                });
            }
            if fit_res.mode != PipelineMode::Tune {
                return Err(PipelineError::ModeViolation {
                    reason: format!(
                        "fit.json mode `{}` is invalid for tune confirmation",
                        fit_res.mode
                    ),
                });
            }
            verify_fit_candidates_against_plan(fit_res, plan)?;
            let base_profile =
                load_base_profile_optional(opts.profile_path.as_deref(), plan, harness)?;
            let baseline_profile =
                baseline_defaults_profile_for_host(&base_profile, harness, &host_fp)?;
            let (specs, fallback): (Vec<CandidateSpec>, bool) =
                match fit_res.per_class.get(&host_class) {
                    Some(cls) if !cls.top_k.is_empty() => (
                        cls.top_k.iter().map(|s| s.candidate.clone()).collect(),
                        false,
                    ),
                    _ => (fit_res.global_top_k.clone(), true),
                };
            if specs.is_empty() {
                return Err(PipelineError::InvalidInput {
                    field: "fit".to_owned(),
                    reason: format!(
                        "no eligible confirm candidates available in fit.json for host class `{host_class}` or global_top_k"
                    ),
                });
            }
            let mut list = Vec::with_capacity(specs.len());
            for spec in specs {
                let mat = apply_knobs_to_profile(&base_profile, &spec.knobs)?;
                let effective_sysctls = derive_trial_sysctls_for_profile(
                    &mat.profile,
                    &host_fp,
                    host_page_size,
                    plan.expected_connections,
                    &mat.sysctls,
                )?;
                list.push(PreparedConfirmCandidate {
                    candidate_id: spec.candidate_id,
                    profile: mat.profile,
                    sysctls: effective_sysctls,
                    qdisc: mat
                        .qdisc
                        .unwrap_or_else(|| DEFAULT_ENDPOINT_QDISC.to_owned()),
                    knobs: spec.knobs,
                });
            }
            (list, baseline_profile, fallback)
        }
    };

    // Pin and truncate `out_path` cleanly before starting trials so retrying
    // an interrupted confirm shard never produces duplicate `(shard_id, pair_index)` records.
    let mut pinned_out = match opts.out_path.as_ref() {
        Some(p) => Some((p.clone(), open_regular_file_nofollow(p, false)?)),
        None => None,
    };

    let mut calibrated_knees = BTreeMap::new();
    let mut records = Vec::new();
    const FIXED_REGIMES: [Regime; 4] = [
        Regime::Idle,
        Regime::Moderate,
        Regime::Peak,
        Regime::Overload,
    ];

    for scen in &harness.scenarios {
        let knee_rps = calibrate_or_use_fixed_knee(
            harness,
            plan,
            scen,
            &shard_id,
            &baseline_profile,
            opts.duration,
            opts.warmup,
            opts.initial_rate_rps,
            opts.max_rate_rps,
            opts.fixed_knee_rps.get(&scen.name).copied(),
            executor,
        )?;
        calibrated_knees.insert(scen.name.clone(), knee_rps);
        let schedule = RegimeSchedule::from_baseline_knee(knee_rps)?;

        for (cand_idx, cand) in prepared.iter().enumerate() {
            for rep in 0..opts.replicates {
                // Shard-local pair index in `0 .. prepared.len() * plan.confirm_replicates`
                // so every candidate replicate pairs strictly with its exact adjacent
                // baseline block within `(scenario, regime, shard_id)` and `emit` can
                // enforce tight per-shard index and replicate-count caps from `plan.json`.
                let pair_index = cand_idx
                    .checked_mul(plan.confirm_replicates)
                    .and_then(|base| base.checked_add(rep))
                    .ok_or_else(|| PipelineError::InvalidInput {
                        field: "replicates".to_owned(),
                        reason: "confirm pair_index arithmetic overflow".to_owned(),
                    })?;
                let ab_order = if rep % 2 == 0 {
                    AbOrder::Ab
                } else {
                    AbOrder::Ba
                };

                for regime in FIXED_REGIMES {
                    let offered_rps = schedule.rate_for(regime).expect("fixed regime");
                    let base_req = TrialRequest {
                        run_id: plan.run_id.clone(),
                        shard_id: shard_id.clone(),
                        candidate_id: BASELINE_CANDIDATE_ID.to_owned(),
                        is_baseline: true,
                        scenario_name: scen.name.clone(),
                        regime,
                        offered_rps,
                        duration: opts.duration,
                        warmup: opts.warmup,
                        pair_index: Some(pair_index),
                        ab_order: Some(ab_order),
                        profile: Some(baseline_profile.clone()),
                        sysctls: BTreeMap::new(),
                        qdisc: DEFAULT_ENDPOINT_QDISC.to_owned(),
                        expected_connections: plan.expected_connections,
                        sysctls_materialized: true,
                        knobs: BTreeMap::new(),
                    };
                    let cand_req = TrialRequest {
                        run_id: plan.run_id.clone(),
                        shard_id: shard_id.clone(),
                        candidate_id: cand.candidate_id.clone(),
                        is_baseline: false,
                        scenario_name: scen.name.clone(),
                        regime,
                        offered_rps,
                        duration: opts.duration,
                        warmup: opts.warmup,
                        pair_index: Some(pair_index),
                        ab_order: Some(ab_order),
                        profile: Some(cand.profile.clone()),
                        sysctls: cand.sysctls.clone(),
                        qdisc: cand.qdisc.clone(),
                        expected_connections: plan.expected_connections,
                        sysctls_materialized: true,
                        knobs: cand.knobs.clone(),
                    };
                    match ab_order {
                        AbOrder::Ab => {
                            let r_base = executor.execute_trial(harness, &base_req)?;
                            emit_record(&mut pinned_out, &mut records, r_base, host_page_size)?;
                            let r_cand = executor.execute_trial(harness, &cand_req)?;
                            emit_record(&mut pinned_out, &mut records, r_cand, host_page_size)?;
                        }
                        AbOrder::Ba => {
                            let r_cand = executor.execute_trial(harness, &cand_req)?;
                            emit_record(&mut pinned_out, &mut records, r_cand, host_page_size)?;
                            let r_base = executor.execute_trial(harness, &base_req)?;
                            emit_record(&mut pinned_out, &mut records, r_base, host_page_size)?;
                        }
                    }
                }

                if opts.measure_knee {
                    let effective_p99_ns =
                        u64::try_from(harness.slo.effective_p99_for(scen).as_nanos())
                            .unwrap_or(u64::MAX);
                    let knee_cfg = KneeCalibrationConfig::new(
                        opts.initial_rate_rps,
                        opts.max_rate_rps,
                        effective_p99_ns,
                        harness.slo.max_error_rate.as_f64() / 100.0,
                    );
                    let run_paired_knee =
                        |executor: &mut E, is_base: bool| -> Result<TrialRecord, PipelineError> {
                            // Track the highest-rate SLO-passing probe so binary
                            // refinement probes that exceed the knee (and fail SLO)
                            // never overwrite the selected passing record's authentic
                            // measured goodput, latency, error_rate, and counters.
                            let mut best_passing: Option<(f64, TrialRecord)> = None;
                            let cal = calibrate_knee(&knee_cfg, |offered_rps| {
                                let req = TrialRequest {
                                    run_id: plan.run_id.clone(),
                                    shard_id: shard_id.clone(),
                                    candidate_id: if is_base {
                                        BASELINE_CANDIDATE_ID.to_owned()
                                    } else {
                                        cand.candidate_id.clone()
                                    },
                                    is_baseline: is_base,
                                    scenario_name: scen.name.clone(),
                                    regime: Regime::Knee,
                                    offered_rps,
                                    duration: opts.duration,
                                    warmup: opts.warmup,
                                    pair_index: Some(pair_index),
                                    ab_order: Some(ab_order),
                                    profile: Some(if is_base {
                                        baseline_profile.clone()
                                    } else {
                                        cand.profile.clone()
                                    }),
                                    sysctls: if is_base {
                                        BTreeMap::new()
                                    } else {
                                        cand.sysctls.clone()
                                    },
                                    qdisc: if is_base {
                                        DEFAULT_ENDPOINT_QDISC.to_owned()
                                    } else {
                                        cand.qdisc.clone()
                                    },
                                    expected_connections: plan.expected_connections,
                                    sysctls_materialized: true,
                                    knobs: if is_base {
                                        BTreeMap::new()
                                    } else {
                                        cand.knobs.clone()
                                    },
                                };
                                let rec = executor.execute_trial(harness, &req).map_err(|e| {
                                    crate::stats::StatsError::CalibrationFailed {
                                        reason: e.to_string(),
                                    }
                                })?;
                                let probe = KneeProbeResult {
                                    offered_rps,
                                    p99_ns: rec.latency.p99_ns,
                                    error_rate: rec.error_rate,
                                    valid: matches!(rec.status, TrialStatus::Valid),
                                };
                                if probe.within_slo(&knee_cfg)
                                    && best_passing
                                        .as_ref()
                                        .is_none_or(|(best_rps, _)| offered_rps >= *best_rps)
                                {
                                    best_passing = Some((offered_rps, rec));
                                }
                                Ok(probe)
                            })?;
                            let (selected_rps, mut rec) =
                                best_passing.ok_or_else(|| PipelineError::InvalidInput {
                                    field: "knee".to_owned(),
                                    reason: "knee calibration produced no passing trial record"
                                        .to_owned(),
                                })?;
                            debug_assert!(
                                (selected_rps - cal.knee_rps).abs() <= 1e-6 * cal.knee_rps.max(1.0),
                                "selected passing probe rate {selected_rps} must match calibrated knee {}",
                                cal.knee_rps
                            );
                            rec.pair_index = Some(pair_index);
                            rec.ab_order = Some(ab_order);
                            Ok(rec)
                        };

                    match ab_order {
                        AbOrder::Ab => {
                            let r_base = run_paired_knee(executor, true)?;
                            emit_record(&mut pinned_out, &mut records, r_base, host_page_size)?;
                            let r_cand = run_paired_knee(executor, false)?;
                            emit_record(&mut pinned_out, &mut records, r_cand, host_page_size)?;
                        }
                        AbOrder::Ba => {
                            let r_cand = run_paired_knee(executor, false)?;
                            emit_record(&mut pinned_out, &mut records, r_cand, host_page_size)?;
                            let r_base = run_paired_knee(executor, true)?;
                            emit_record(&mut pinned_out, &mut records, r_base, host_page_size)?;
                        }
                    }
                }
            }
        }
    }

    Ok(ConfirmOutcome {
        host_class,
        host_fingerprint: host_fp,
        shard_id,
        evaluated_candidates: prepared.into_iter().map(|c| c.candidate_id).collect(),
        used_global_fallback,
        calibrated_knees,
        records,
    })
}

// ============================================================================
// Stage 5: `emit` (`tune` and `verify` modes)
// ============================================================================

/// Options for [`run_emit`].
#[derive(Debug, Clone)]
pub struct EmitOptions {
    /// Pipeline operating mode (`tune` or `verify`); must match `plan.mode`.
    pub mode: PipelineMode,
    /// Service name (used for `tuning/<svc>/`, `99-<svc>.conf`, and Kubernetes metadata).
    pub service: String,
    /// Optional directory containing `confirm-*.jsonl` files after `merge-multiple`.
    pub confirm_dir: Option<PathBuf>,
    /// Optional explicit list of `confirm-*.jsonl` files.
    pub confirm_files: Vec<PathBuf>,
    /// Optional `fit.json` (used in `tune` mode for candidate knob provenance and
    /// explore-stage rejections; disallowed in `verify` mode).
    pub fit_path: Option<PathBuf>,
    /// Base (`tune`) or committed (`verify`) `profile.toml`.
    pub profile_path: Option<PathBuf>,
    /// Output bundle directory (`tuning/<svc>/` in `tune` mode; report-only in
    /// `verify` mode — `verify` NEVER writes `profile.toml` or `sysctl/`).
    pub out_dir: Option<PathBuf>,
    /// Target Kubernetes version for 3-bucket sysctl split.
    pub k8s_version: K8sVersion,
    /// Optional explicit target Linux kernel version for off-host sysctl planning.
    pub target_kernel: Option<Version>,
    /// Optional explicit expected concurrent connections for `udp_mem` and h2
    /// memory calculations. When `None`, inherits `plan.expected_connections`;
    /// when `Some(n)`, must match `plan.expected_connections` so emitted limits
    /// match what confirmation measured.
    pub expected_connections: Option<u64>,
    /// Optional host kernel capabilities for §7.2 checks.
    pub host_caps: HostKernelCaps,
    /// Optional git revision recorded in `[meta]` and report headers.
    pub git_rev: Option<String>,
    /// Optional CI workflow run URL recorded in `[meta]` and report headers.
    pub workflow_run: Option<String>,
    /// Hard-fail if any expected confirm shard in `plan.json` is missing.
    pub strict_shards: bool,
    /// Optional directory containing `realpath-*.json` artifacts from Lightsail
    /// real-path confirmation (§10.6–§10.8).
    pub realpath_dir: Option<PathBuf>,
    /// Optional explicit list of `realpath-*.json` artifacts.
    pub realpath_files: Vec<PathBuf>,
    /// Optional precomputed `calibration.json` produced by `cargo tokio-tune calibrate`.
    /// When omitted and real-path artifacts contain path probes, calibration is
    /// derived automatically from those probes.
    pub calibration_path: Option<PathBuf>,
}

impl EmitOptions {
    /// Build default [`EmitOptions`] for `mode` and `service`.
    #[must_use]
    pub fn new(mode: PipelineMode, service: impl Into<String>) -> Self {
        Self {
            mode,
            service: service.into(),
            confirm_dir: None,
            confirm_files: Vec::new(),
            fit_path: None,
            profile_path: None,
            out_dir: None,
            k8s_version: K8sVersion::DEFAULT,
            target_kernel: None,
            expected_connections: None,
            host_caps: HostKernelCaps::default(),
            git_rev: None,
            workflow_run: None,
            strict_shards: false,
            realpath_dir: None,
            realpath_files: Vec::new(),
            calibration_path: None,
        }
    }
}

/// Complete output of [`run_emit`].
#[derive(Debug, Clone)]
pub struct EmitOutcome {
    /// Structured verification/emission report (`emit-report.json`).
    pub report: EmitReport,
    /// Rendered Markdown report (`report.md`).
    pub report_markdown: String,
    /// Emitted Schema v2 [`Profile`] (`Some` ONLY in `tune` mode; ALWAYS `None` in `verify` mode).
    pub emitted_profile: Option<Profile>,
}

struct PairedCandidateEvaluation {
    candidate_id: String,
    knobs: BTreeMap<String, KnobValue>,
    min_valid_pairs: usize,
    complete_shards: BTreeSet<String>,
    all_guards_passed: bool,
    idle_cpu_guard_passed: bool,
    any_significant_regression: bool,
    any_significant_improvement: bool,
    scenarios: Vec<ScenarioEmitSummary>,
    ranking_scores: Vec<CandidateScenarioScore>,
    failure_reasons: Vec<String>,
    notes: Vec<String>,
}

/// Execute the `emit` stage:
/// - Applies all §6.2 guards (idle/moderate TOST on p50 + p99, idle CPU/req,
///   server & client netns network health, overload no-collapse) and §7.2
///   sysctl coherence checks.
/// - In `tune` mode: synthesizes `profile.toml` (with per-class `[[...when]]`
///   overrides), companion `sysctl/99-<svc>.conf`, 3-bucket Kubernetes YAML,
///   `host-notes.md`, `report.md`, and `emit-report.json`.
/// - In `verify` mode: evaluates **only** the committed `profile.toml` against
///   baseline defaults without selecting or emitting any replacement profile,
///   setting `report.overall_passed = false` on any class regression, coverage
///   failure, or §7.2 coherence error.
pub fn run_emit(
    harness: &HarnessConfig,
    plan: &PlanManifest,
    opts: &EmitOptions,
) -> Result<EmitOutcome, PipelineError> {
    harness.validate()?;
    plan.validate()?;
    validate_safe_identifier("service", &opts.service)?;
    if let Some(ref pinned_service) = plan.service
        && opts.service != *pinned_service
    {
        return Err(PipelineError::InvalidInput {
            field: "service".to_owned(),
            reason: format!(
                "emit service `{}` does not match plan.json pinned service `{pinned_service}`; confirm and emit must evaluate the same service bundle",
                opts.service
            ),
        });
    }
    if opts.mode != plan.mode {
        return Err(PipelineError::ModeViolation {
            reason: format!(
                "`emit --mode {}` does not match plan.json mode `{}`",
                opts.mode, plan.mode
            ),
        });
    }
    let expected_connections = match opts.expected_connections {
        Some(explicit) if explicit != plan.expected_connections => {
            return Err(PipelineError::InvalidInput {
                field: "expected_connections".to_owned(),
                reason: format!(
                    "emit expected_connections ({explicit}) does not match plan.json expected_connections ({}); pass `--expected-conns {explicit}` to `plan` so explore/confirm trials exercise the same `net.ipv4.udp_mem` limits that emit publishes",
                    plan.expected_connections
                ),
            });
        }
        Some(explicit) => explicit,
        None => plan.expected_connections,
    };
    let fit_opt = match opts.mode {
        PipelineMode::Verify => {
            if opts.fit_path.is_some() {
                return Err(PipelineError::ModeViolation {
                    reason: "`emit --mode verify` must not accept `--fit`; verify evaluates only the committed profile.toml".to_owned(),
                });
            }
            None
        }
        PipelineMode::Tune => {
            let p = opts.fit_path.as_deref().ok_or_else(|| PipelineError::InvalidInput {
                field: "fit".to_owned(),
                reason: "`emit --mode tune` requires `--fit <fit.json>` to verify candidate provenance against fit top-K".to_owned(),
            })?;
            let f = FitResult::from_file(p)?;
            if f.run_id != plan.run_id {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "fit.json run_id `{}` does not match plan.json run_id `{}`",
                        f.run_id, plan.run_id
                    ),
                });
            }
            if f.mode != PipelineMode::Tune {
                return Err(PipelineError::ModeViolation {
                    reason: format!("fit.json mode `{}` is invalid for tune emission", f.mode),
                });
            }
            verify_fit_candidates_against_plan(&f, plan)?;
            Some(f)
        }
    };

    let files = collect_jsonl_inputs(opts.confirm_dir.as_deref(), &opts.confirm_files, "confirm-")?;
    let (records, observed_shard_ids) = ingest_and_verify_records(
        &files,
        &plan.run_id,
        &plan.expected_confirm_shards,
        &plan.scenarios,
    )?;

    let missing_shards =
        cross_check_expected_shards(&plan.expected_confirm_shards, &observed_shard_ids);
    if opts.strict_shards && !missing_shards.is_empty() {
        return Err(PipelineError::MissingShards {
            missing: missing_shards,
        });
    }

    let (committed_or_base, verified_committed_sysctls) = match opts.mode {
        PipelineMode::Verify => {
            let (committed_path, profile) =
                load_and_verify_committed_profile(opts.profile_path.as_deref(), plan)?;
            let sysctl_files = verify_and_read_committed_sysctl_files(
                &committed_path,
                plan.service.as_deref(),
                &plan.committed_sysctl_sha256,
            )?;
            (profile, Some((committed_path, sysctl_files)))
        }
        PipelineMode::Tune => (
            load_base_profile_optional(opts.profile_path.as_deref(), plan, harness)?,
            None,
        ),
    };

    let scenario_lan_map: BTreeMap<&str, bool> = harness
        .scenarios
        .iter()
        .map(|s| (s.name.as_str(), s.is_lan()))
        .collect();

    // Optional §10.6–§10.8 real-path validation artifacts & netem calibration.
    let mut rp_paths: BTreeSet<PathBuf> = opts.realpath_files.iter().cloned().collect();
    if let Some(ref rp_dir) = opts.realpath_dir {
        let discovered = crate::realpath::discover_realpath_files(rp_dir).map_err(|e| {
            PipelineError::InvalidInput {
                field: "realpath_dir".to_owned(),
                reason: e.to_string(),
            }
        })?;
        rp_paths.extend(discovered);
    }
    let realpath_bundle: Option<crate::realpath::RealpathEvaluationBundle> = if rp_paths.is_empty()
    {
        None
    } else {
        let mut rp_artifacts = Vec::with_capacity(rp_paths.len());
        for p in &rp_paths {
            let art = crate::realpath::RealpathRunArtifact::from_file(p).map_err(|e| {
                PipelineError::InvalidInput {
                    field: "realpath".to_owned(),
                    reason: e.to_string(),
                }
            })?;
            if art.run_id != plan.run_id {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "realpath artifact `{}` run_id `{}` does not match plan.json run_id `{}`",
                        p.display(),
                        art.run_id,
                        plan.run_id
                    ),
                });
            }
            rp_artifacts.push(art);
        }
        let bundle =
            crate::realpath::evaluate_realpath_artifacts(harness, &rp_artifacts).map_err(|e| {
                PipelineError::InvalidInput {
                    field: "realpath".to_owned(),
                    reason: e.to_string(),
                }
            })?;
        Some(bundle)
    };

    let calibration_opt: Option<crate::realpath::CalibrationReport> =
        if let Some(ref cal_path) = opts.calibration_path {
            let cal = crate::realpath::CalibrationReport::from_file(cal_path).map_err(|e| {
                PipelineError::InvalidInput {
                    field: "calibration".to_owned(),
                    reason: e.to_string(),
                }
            })?;
            Some(cal)
        } else if let Some(ref bundle) = realpath_bundle {
            let all_probes: Vec<_> = bundle
                .artifacts
                .iter()
                .flat_map(|a| a.probes.iter().cloned())
                .collect();
            if all_probes.is_empty() {
                None
            } else {
                let cal = crate::realpath::calibrate_scenarios_from_probes(harness, &all_probes)
                    .map_err(|e| PipelineError::InvalidInput {
                        field: "calibration".to_owned(),
                        reason: e.to_string(),
                    })?;
                Some(cal)
            }
        } else {
            None
        };

    let mut vetoed_candidates: Vec<crate::realpath::VetoedCandidateNotice> = Vec::new();
    let mut free_tier_losses_accum: BTreeMap<String, Vec<f64>> = BTreeMap::new();

    let mut by_class: BTreeMap<String, Vec<&TrialRecord>> = BTreeMap::new();
    for (_, rec) in &records {
        by_class
            .entry(rec.host_class.clone())
            .or_default()
            .push(rec);
    }

    let mut notes = Vec::new();
    if !missing_shards.is_empty() {
        notes.push(format!(
            "missing {} planned confirm shard(s): {}",
            missing_shards.len(),
            missing_shards
                .iter()
                .map(|m| m.expected_file.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    let mut per_class_reports: BTreeMap<String, ClassEmitReport> = BTreeMap::new();
    let mut coverage_gaps = Vec::new();
    let mut adopted_by_class: BTreeMap<String, (HostFingerprint, BTreeMap<String, KnobValue>)> =
        BTreeMap::new();
    let mut class_qdisc_proofs: BTreeMap<String, VerifiedQdisc> = BTreeMap::new();
    let mut class_ebpf_samples: BTreeMap<String, Vec<Option<crate::topology::EbpfCidProbeResult>>> =
        BTreeMap::new();
    let mut class_cpu_guard_passed: BTreeMap<String, bool> = BTreeMap::new();
    let mut class_page_sizes: BTreeMap<String, Option<u64>> = BTreeMap::new();
    let mut observed_fps_by_class: BTreeMap<String, Vec<HostFingerprint>> = BTreeMap::new();

    for (host_class, class_records) in &by_class {
        let representative_fp = class_records[0].host_fingerprint.clone();
        let mut observed_page_sizes = BTreeSet::new();
        let mut observed_fps: Vec<HostFingerprint> = Vec::new();
        let mut shards_observed = BTreeSet::new();
        let mut discarded_trials = 0usize;
        let mut valid_recs = Vec::new();
        for &rec in class_records {
            if let Some(ps) = rec.host_page_size_bytes {
                observed_page_sizes.insert(ps);
            }
            if !observed_fps.contains(&rec.host_fingerprint) {
                observed_fps.push(rec.host_fingerprint.clone());
            }
            shards_observed.insert(rec.shard_id.clone());
            if matches!(rec.status, TrialStatus::Valid) {
                valid_recs.push(rec);
            } else {
                discarded_trials += 1;
            }
        }
        observed_fps_by_class.insert(host_class.clone(), observed_fps);
        if observed_page_sizes.len() > 1 {
            let list: Vec<String> = observed_page_sizes
                .iter()
                .map(ToString::to_string)
                .collect();
            return Err(PipelineError::Integrity {
                reason: format!(
                    "host class `{host_class}` mixes multiple worker kernel page sizes ({} bytes); page-valued sysctls such as `net.ipv4.udp_mem` require a single consistent page size per class",
                    list.join(", ")
                ),
            });
        }
        let class_page_size = observed_page_sizes.into_iter().next();
        class_page_sizes.insert(host_class.clone(), class_page_size);

        // Index baseline records strictly by `(scenario, regime, shard_id, pair_index)`,
        // rejecting duplicate `(shard_id, pair_index)` within the same shard.
        let mut baseline_index: BTreeMap<(&str, Regime, &str, usize), &TrialRecord> =
            BTreeMap::new();
        let mut cand_records_by_id: BTreeMap<String, Vec<&TrialRecord>> = BTreeMap::new();

        for &rec in &valid_recs {
            let Some(pair_idx) = rec.pair_index else {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "confirm record in shard `{}` for candidate `{}` is missing pair_index",
                        rec.shard_id, rec.candidate_id
                    ),
                });
            };
            if rec.is_baseline || rec.candidate_id == BASELINE_CANDIDATE_ID {
                let key = (
                    rec.scenario.as_str(),
                    rec.regime,
                    rec.shard_id.as_str(),
                    pair_idx,
                );
                if baseline_index.insert(key, rec).is_some() {
                    return Err(PipelineError::Integrity {
                        reason: format!(
                            "duplicate baseline pair ({}, {:?}, {}, pair_index={pair_idx})",
                            rec.scenario, rec.regime, rec.shard_id
                        ),
                    });
                }
            } else {
                cand_records_by_id
                    .entry(rec.candidate_id.clone())
                    .or_default()
                    .push(rec);
            }
        }

        match opts.mode {
            PipelineMode::Verify => {
                // STRICT §9.6 / P3.1 invariant: verify mode evaluates ONLY the
                // committed `profile.toml` (`candidate_id = "committed"`).
                // Stray alternative candidates are NEVER considered or adopted.
                let stray: Vec<String> = cand_records_by_id
                    .keys()
                    .filter(|id| id.as_str() != COMMITTED_CANDIDATE_ID)
                    .cloned()
                    .collect();
                if !stray.is_empty() {
                    notes.push(format!(
                        "verify mode ignored non-committed candidate(s) in `{host_class}`: {}",
                        stray.join(", ")
                    ));
                }

                // Cap every shard's committed records (valid + discarded) to
                // `plan.confirm_replicates` and shard-local `pair_index < plan.confirm_replicates`
                // so a compromised shard cannot inject extra pairs to outweigh honest shards.
                let max_replicates = plan.confirm_replicates;
                let max_pair_index = max_replicates;
                let mut seen_committed_all = BTreeSet::new();
                let mut committed_per_shard: BTreeMap<(&str, Regime, &str), usize> =
                    BTreeMap::new();
                let mut seen_baseline_in_range = BTreeSet::new();
                for &rec in class_records {
                    if rec.is_baseline || rec.candidate_id == BASELINE_CANDIDATE_ID {
                        if let Some(pair_idx) = rec.pair_index
                            && pair_idx < max_pair_index
                        {
                            let key = (
                                rec.scenario.as_str(),
                                rec.regime,
                                rec.shard_id.as_str(),
                                pair_idx,
                            );
                            if !seen_baseline_in_range.insert(key) {
                                return Err(PipelineError::Integrity {
                                    reason: format!(
                                        "duplicate baseline pair ({}, {:?}, {}, pair_index={pair_idx})",
                                        rec.scenario, rec.regime, rec.shard_id
                                    ),
                                });
                            }
                        }
                        continue;
                    }
                    if rec.candidate_id != COMMITTED_CANDIDATE_ID {
                        continue;
                    }
                    let Some(pair_idx) = rec.pair_index else {
                        return Err(PipelineError::Integrity {
                            reason: format!(
                                "confirm record for candidate `{COMMITTED_CANDIDATE_ID}` in shard `{}` is missing pair_index",
                                rec.shard_id
                            ),
                        });
                    };
                    if pair_idx >= max_pair_index {
                        return Err(PipelineError::Integrity {
                            reason: format!(
                                "confirm record for candidate `{COMMITTED_CANDIDATE_ID}` in shard `{}` has out-of-range pair_index {pair_idx} (expected < {max_pair_index} from plan.confirm_replicates={max_replicates})",
                                rec.shard_id
                            ),
                        });
                    }
                    let key = (
                        rec.scenario.as_str(),
                        rec.regime,
                        rec.shard_id.as_str(),
                        pair_idx,
                    );
                    if !seen_committed_all.insert(key) {
                        return Err(PipelineError::Integrity {
                            reason: format!(
                                "duplicate confirm pair for candidate `{COMMITTED_CANDIDATE_ID}` ({}, {:?}, {}, pair_index={pair_idx})",
                                rec.scenario, rec.regime, rec.shard_id
                            ),
                        });
                    }
                    let count = committed_per_shard
                        .entry((rec.scenario.as_str(), rec.regime, rec.shard_id.as_str()))
                        .or_insert(0);
                    *count += 1;
                    if *count > max_replicates {
                        return Err(PipelineError::Integrity {
                            reason: format!(
                                "shard `{}` supplied {count} confirm records for candidate `{COMMITTED_CANDIDATE_ID}` ({}, {:?}), exceeding planned confirm_replicates cap ({max_replicates})",
                                rec.shard_id, rec.scenario, rec.regime
                            ),
                        });
                    }
                }

                let committed_recs = cand_records_by_id
                    .get(COMMITTED_CANDIDATE_ID)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let eval = evaluate_paired_candidate(
                    harness,
                    &plan.scenarios,
                    &scenario_lan_map,
                    COMMITTED_CANDIDATE_ID,
                    BTreeMap::new(),
                    &baseline_index,
                    committed_recs,
                    max_replicates,
                    max_pair_index,
                )?;

                for note in &eval.notes {
                    notes.push(format!("{host_class}: {note}"));
                }

                // Load committed class-specific (or base) companion sysctls (derived,
                // searched, baseline) and run §7.2 coherence checks for this class.
                let (committed_path, sysctl_files) = verified_committed_sysctls
                    .as_ref()
                    .expect("verify mode loads committed sysctl companions");
                let mut committed_searched = select_committed_searched_sysctls(
                    committed_path,
                    sysctl_files,
                    host_class,
                    plan.service.as_deref(),
                )?;
                committed_searched.searched.cpu_guard_passed = Some(eval.idle_cpu_guard_passed);
                if let Some(ref mut vq) = committed_searched.searched.default_qdisc {
                    *vq = summarize_verified_qdisc_for_trials(&vq.qdisc, committed_recs);
                }
                let (mut coh_errors, mut coh_warnings, _) = check_profile_coherence(
                    &committed_or_base,
                    &representative_fp,
                    opts,
                    expected_connections,
                    class_page_size,
                    committed_searched.derived_overrides,
                    committed_searched.baseline,
                    committed_searched.searched,
                    committed_searched.keep_kernel_defaults,
                )?;
                let verify_quinn_endpoints: BTreeMap<String, usize> = committed_or_base
                    .resolve(&representative_fp)
                    .ok()
                    .map(|res| {
                        res.quinn
                            .into_iter()
                            .map(|(sec, q)| (sec, q.endpoints.unwrap_or(1)))
                            .collect()
                    })
                    .unwrap_or_default();
                let verify_max_endpoints =
                    verify_quinn_endpoints.values().copied().max().unwrap_or(1);
                let verify_required_listeners = crate::topology::resolve_required_quic_listeners(
                    &harness.workloads,
                    "0.0.0.0",
                    &verify_quinn_endpoints,
                    false,
                );
                let verify_ebpf_samples: Vec<Option<&crate::topology::EbpfCidProbeResult>> =
                    committed_recs
                        .iter()
                        .filter(|r| matches!(r.status, TrialStatus::Valid))
                        .map(|r| r.ebpf_cid_evidence.as_ref())
                        .collect();
                let verify_ebpf_probe = crate::topology::summarize_ebpf_cid_evidence_for_listeners(
                    &verify_ebpf_samples,
                    harness.topology.ebpf_cid_program.as_deref(),
                    &verify_required_listeners,
                    verify_max_endpoints,
                );
                let topo_guard =
                    crate::topology::evaluate_profile_topology_safety_with_required_sockets(
                        &committed_or_base,
                        &harness.topology,
                        &[representative_fp.cpus],
                        verify_ebpf_probe.as_ref(),
                        Some(verify_max_endpoints),
                    );
                coh_errors.extend(topo_guard.errors);
                coh_warnings.extend(topo_guard.warnings);

                let complete_shards = eval.complete_shards;
                let shard_gap_reason =
                    (complete_shards.len() < plan.min_shards_per_class).then(|| {
                        let msg = format!(
                            "insufficient complete confirm shard coverage ({} complete < {} required; {} shard artifact(s) present)",
                            complete_shards.len(),
                            plan.min_shards_per_class,
                            shards_observed.len(),
                        );
                        coverage_gaps.push(CoverageGap {
                            host_class: host_class.clone(),
                            observed: complete_shards.len(),
                            required: plan.min_shards_per_class,
                            message: format!("{host_class}: {msg}"),
                        });
                        msg
                    });
                let rp_verify_veto = realpath_bundle
                    .as_ref()
                    .and_then(|b| b.candidates.get(COMMITTED_CANDIDATE_ID))
                    .filter(|ev| ev.vetoed);

                let verdict = if !coh_errors.is_empty() {
                    ClassVerdict::CoherenceFailed
                } else if eval.min_valid_pairs < harness.objective.min_pairs
                    || shard_gap_reason.is_some()
                {
                    ClassVerdict::InsufficientCoverage
                } else if !eval.all_guards_passed
                    || eval.any_significant_regression
                    || rp_verify_veto.is_some()
                {
                    ClassVerdict::Regressed
                } else {
                    ClassVerdict::Verified
                };

                let mut rejected = Vec::new();
                if !eval.failure_reasons.is_empty()
                    || !coh_errors.is_empty()
                    || shard_gap_reason.is_some()
                    || rp_verify_veto.is_some()
                {
                    let mut reasons = eval.failure_reasons;
                    reasons.extend(coh_errors.iter().cloned());
                    if let Some(gap_reason) = shard_gap_reason {
                        reasons.push(gap_reason);
                    }
                    if let Some(rp_ev) = rp_verify_veto {
                        for r in &rp_ev.veto_reasons {
                            reasons.push(format!("real-path regression: {r}"));
                        }
                        vetoed_candidates.push(crate::realpath::VetoedCandidateNotice {
                            host_class: host_class.clone(),
                            candidate_id: COMMITTED_CANDIDATE_ID.to_owned(),
                            resolution: "verify gate failed (real-path regression)".to_owned(),
                            reasons: rp_ev.veto_reasons.clone(),
                        });
                    }
                    rejected.push(RejectedCandidateSummary {
                        candidate_id: COMMITTED_CANDIDATE_ID.to_owned(),
                        knobs: BTreeMap::new(),
                        reasons,
                    });
                }

                per_class_reports.insert(
                    host_class.clone(),
                    ClassEmitReport {
                        host_class: host_class.clone(),
                        host_fingerprint: representative_fp,
                        shards_observed: shards_observed.into_iter().collect(),
                        shards_with_complete_pairs: complete_shards.into_iter().collect(),
                        valid_pairs: eval.min_valid_pairs,
                        discarded_trials,
                        verdict,
                        selected_candidate_id: COMMITTED_CANDIDATE_ID.to_owned(),
                        selected_knobs: BTreeMap::new(),
                        scenarios: eval.scenarios,
                        rejected,
                        coherence_warnings: coh_warnings,
                        coherence_errors: coh_errors,
                    },
                );
            }
            PipelineMode::Tune => {
                let fit = fit_opt.as_ref().expect("tune mode requires fit.json");
                let authorized_for_class: BTreeMap<&str, &BTreeMap<String, KnobValue>> = match fit
                    .per_class
                    .get(host_class)
                {
                    Some(cls) if !cls.top_k.is_empty() => cls
                        .top_k
                        .iter()
                        .map(|item| (item.candidate.candidate_id.as_str(), &item.candidate.knobs))
                        .collect(),
                    _ => fit
                        .global_top_k
                        .iter()
                        .map(|spec| (spec.candidate_id.as_str(), &spec.knobs))
                        .collect(),
                };

                // Enforce tight per-shard pair_index bounds and replicate-count caps
                // across ALL confirm records (valid + discarded) using plan.confirm_replicates.
                let max_replicates = plan.confirm_replicates;
                let max_candidates_per_shard = authorized_for_class.len().max(1);
                let max_pair_index = max_candidates_per_shard.saturating_mul(max_replicates);
                let mut seen_baseline_all = BTreeSet::new();
                let mut baseline_per_shard: BTreeMap<(&str, Regime, &str), usize> = BTreeMap::new();
                let mut seen_cand_all = BTreeSet::new();
                let mut cand_per_shard: BTreeMap<(&str, &str, Regime, &str), usize> =
                    BTreeMap::new();
                for &rec in class_records {
                    let Some(pair_idx) = rec.pair_index else {
                        return Err(PipelineError::Integrity {
                            reason: format!(
                                "confirm record in shard `{}` for candidate `{}` is missing pair_index",
                                rec.shard_id, rec.candidate_id
                            ),
                        });
                    };
                    if pair_idx >= max_pair_index {
                        return Err(PipelineError::Integrity {
                            reason: format!(
                                "confirm record in shard `{}` for candidate `{}` has out-of-range pair_index {pair_idx} (expected < {max_pair_index} from {max_candidates_per_shard} authorized candidate(s) × confirm_replicates={max_replicates})",
                                rec.shard_id, rec.candidate_id
                            ),
                        });
                    }
                    if rec.is_baseline || rec.candidate_id == BASELINE_CANDIDATE_ID {
                        let key = (
                            rec.scenario.as_str(),
                            rec.regime,
                            rec.shard_id.as_str(),
                            pair_idx,
                        );
                        if !seen_baseline_all.insert(key) {
                            return Err(PipelineError::Integrity {
                                reason: format!(
                                    "duplicate baseline pair ({}, {:?}, {}, pair_index={pair_idx})",
                                    rec.scenario, rec.regime, rec.shard_id
                                ),
                            });
                        }
                        let count = baseline_per_shard
                            .entry((rec.scenario.as_str(), rec.regime, rec.shard_id.as_str()))
                            .or_insert(0);
                        *count += 1;
                        if *count > max_pair_index {
                            return Err(PipelineError::Integrity {
                                reason: format!(
                                    "shard `{}` supplied {count} baseline confirm records ({}, {:?}), exceeding planned cap ({max_pair_index})",
                                    rec.shard_id, rec.scenario, rec.regime
                                ),
                            });
                        }
                    } else {
                        let Some(&authorized_knobs) =
                            authorized_for_class.get(rec.candidate_id.as_str())
                        else {
                            return Err(PipelineError::Integrity {
                                reason: format!(
                                    "unplanned or unauthorized confirm candidate `{}` for host class `{host_class}` (not in matching fit.json top-K)",
                                    rec.candidate_id
                                ),
                            });
                        };
                        if !rec.knobs.is_empty() && rec.knobs != *authorized_knobs {
                            return Err(PipelineError::Integrity {
                                reason: format!(
                                    "confirm record for candidate `{}` in shard `{}` has knobs that differ from fit.json/plan.json",
                                    rec.candidate_id, rec.shard_id
                                ),
                            });
                        }
                        let key = (
                            rec.candidate_id.as_str(),
                            rec.scenario.as_str(),
                            rec.regime,
                            rec.shard_id.as_str(),
                            pair_idx,
                        );
                        if !seen_cand_all.insert(key) {
                            return Err(PipelineError::Integrity {
                                reason: format!(
                                    "duplicate confirm pair for candidate `{}` ({}, {:?}, {}, pair_index={pair_idx})",
                                    rec.candidate_id, rec.scenario, rec.regime, rec.shard_id
                                ),
                            });
                        }
                        let count = cand_per_shard
                            .entry((
                                rec.candidate_id.as_str(),
                                rec.scenario.as_str(),
                                rec.regime,
                                rec.shard_id.as_str(),
                            ))
                            .or_insert(0);
                        *count += 1;
                        if *count > max_replicates {
                            return Err(PipelineError::Integrity {
                                reason: format!(
                                    "shard `{}` supplied {count} confirm records for candidate `{}` ({}, {:?}), exceeding planned confirm_replicates cap ({max_replicates})",
                                    rec.shard_id, rec.candidate_id, rec.scenario, rec.regime
                                ),
                            });
                        }
                    }
                }

                let mut evaluated: BTreeMap<String, PairedCandidateEvaluation> = BTreeMap::new();
                let mut rank_inputs = Vec::new();
                let mut all_have_knee = !cand_records_by_id.is_empty();

                for (cand_id, cand_recs) in &cand_records_by_id {
                    let Some(&authorized_knobs) = authorized_for_class.get(cand_id.as_str()) else {
                        return Err(PipelineError::Integrity {
                            reason: format!(
                                "unplanned or unauthorized confirm candidate `{cand_id}` for host class `{host_class}` (not in matching fit.json top-K)"
                            ),
                        });
                    };
                    let knobs = authorized_knobs.clone();
                    let eval = evaluate_paired_candidate(
                        harness,
                        &plan.scenarios,
                        &scenario_lan_map,
                        cand_id,
                        knobs,
                        &baseline_index,
                        cand_recs,
                        max_replicates,
                        max_pair_index,
                    )?;
                    for note in &eval.notes {
                        notes.push(format!("{host_class}: {note}"));
                    }
                    let has_knee_all = eval
                        .ranking_scores
                        .iter()
                        .all(|s| s.knee_rps.is_some() && s.baseline_knee_rps.is_some());
                    if !has_knee_all {
                        all_have_knee = false;
                    }
                    rank_inputs.push(CandidateEvaluation {
                        candidate_id: cand_id.clone(),
                        scenarios: eval.ranking_scores.clone(),
                    });
                    evaluated.insert(cand_id.clone(), eval);
                }

                let knee_weight = if all_have_knee { 0.5 } else { 0.0 };
                let ranking = rank_candidates(
                    &plan.scenarios,
                    &rank_inputs,
                    knee_weight,
                    harness.objective.aggregate,
                )?;

                let mut rejected: Vec<RejectedCandidateSummary> = Vec::new();
                // Include explore-stage rejections from `fit.json` if present.
                if let Some(ref fit) = fit_opt
                    && let Some(cls_fit) = fit.per_class.get(host_class)
                {
                    rejected.extend(cls_fit.rejected.clone());
                }
                for inel in &ranking.ineligible {
                    let knobs = evaluated
                        .get(&inel.candidate_id)
                        .map(|e| e.knobs.clone())
                        .unwrap_or_default();
                    rejected.push(RejectedCandidateSummary {
                        candidate_id: inel.candidate_id.clone(),
                        knobs,
                        reasons: inel.reasons.clone(),
                    });
                }

                // Collect free-tier loss scores across all evaluated candidates for
                // §10.8 Kendall τ-b sim-to-real rank correlation.
                for ranked_cand in &ranking.ranked {
                    free_tier_losses_accum
                        .entry(ranked_cand.candidate_id.clone())
                        .or_default()
                        .push(ranked_cand.mean_loss);
                }
                for (cid, ev) in &evaluated {
                    if !free_tier_losses_accum.contains_key(cid) {
                        let ratios: Vec<f64> = ev
                            .ranking_scores
                            .iter()
                            .filter(|s| s.baseline_peak_p99_ns > 0.0)
                            .map(|s| s.peak_p99_ns / s.baseline_peak_p99_ns)
                            .collect();
                        if !ratios.is_empty() {
                            let mean = ratios.iter().sum::<f64>() / (ratios.len() as f64);
                            free_tier_losses_accum
                                .entry(cid.clone())
                                .or_default()
                                .push(mean);
                        }
                    }
                }

                // Choose the top ranked eligible candidate ONLY if it meets the
                // configured paired replicate AND independent shard coverage
                // thresholds (`min_pairs` and `min_shards_per_class`), beats
                // baseline (`mean_loss < 1.0`), improves significantly in at
                // least one required scenario, has zero significant regressions,
                // AND is NOT vetoed by real-path validation (§10.7).
                let mut chosen: Option<&PairedCandidateEvaluation> = None;
                let mut pending_vetoes: Vec<(String, Vec<String>)> = Vec::new();
                for ranked_cand in &ranking.ranked {
                    let eval = &evaluated[&ranked_cand.candidate_id];
                    if eval.min_valid_pairs < harness.objective.min_pairs {
                        rejected.push(RejectedCandidateSummary {
                            candidate_id: eval.candidate_id.clone(),
                            knobs: eval.knobs.clone(),
                            reasons: vec![format!(
                                "insufficient valid paired replicates ({} < {})",
                                eval.min_valid_pairs, harness.objective.min_pairs
                            )],
                        });
                        continue;
                    }
                    if eval.complete_shards.len() < plan.min_shards_per_class {
                        rejected.push(RejectedCandidateSummary {
                            candidate_id: eval.candidate_id.clone(),
                            knobs: eval.knobs.clone(),
                            reasons: vec![format!(
                                "insufficient independent confirm shard coverage ({} complete < {} required shards)",
                                eval.complete_shards.len(),
                                plan.min_shards_per_class
                            )],
                        });
                        continue;
                    }
                    if eval.any_significant_regression {
                        rejected.push(RejectedCandidateSummary {
                            candidate_id: eval.candidate_id.clone(),
                            knobs: eval.knobs.clone(),
                            reasons: vec!["statistically significant peak/knee regression in at least one scenario".to_owned()],
                        });
                        continue;
                    }
                    if ranked_cand.mean_loss < 1.0 && eval.any_significant_improvement {
                        if let Some(rp_ev) = realpath_bundle
                            .as_ref()
                            .and_then(|b| b.candidates.get(&eval.candidate_id))
                            && rp_ev.vetoed
                        {
                            let mut v_reasons = Vec::with_capacity(rp_ev.veto_reasons.len());
                            for r in &rp_ev.veto_reasons {
                                v_reasons.push(format!("vetoed by real-path validation: {r}"));
                            }
                            rejected.push(RejectedCandidateSummary {
                                candidate_id: eval.candidate_id.clone(),
                                knobs: eval.knobs.clone(),
                                reasons: v_reasons,
                            });
                            pending_vetoes
                                .push((eval.candidate_id.clone(), rp_ev.veto_reasons.clone()));
                            continue;
                        }
                        chosen = Some(eval);
                        break;
                    }
                    rejected.push(RejectedCandidateSummary {
                        candidate_id: eval.candidate_id.clone(),
                        knobs: eval.knobs.clone(),
                        reasons: vec![format!(
                            "no statistically significant improvement over baseline (mean_loss={:.4})",
                            ranked_cand.mean_loss
                        )],
                    });
                }

                for (vetoed_cid, veto_reasons) in pending_vetoes {
                    let resolution = match chosen {
                        Some(replacement) => format!("downgraded to {}", replacement.candidate_id),
                        None => "downgraded to keep_defaults".to_owned(),
                    };
                    notes.push(format!(
                        "{host_class}: free-tier winner `{vetoed_cid}` vetoed by real-path validation ({resolution})"
                    ));
                    vetoed_candidates.push(crate::realpath::VetoedCandidateNotice {
                        host_class: host_class.clone(),
                        candidate_id: vetoed_cid,
                        resolution,
                        reasons: veto_reasons,
                    });
                }

                let complete_shards: BTreeSet<String> = if let Some(win) = chosen {
                    win.complete_shards.clone()
                } else {
                    evaluated
                        .values()
                        .max_by_key(|e| e.complete_shards.len())
                        .map(|e| e.complete_shards.clone())
                        .unwrap_or_default()
                };
                if complete_shards.len() < plan.min_shards_per_class {
                    coverage_gaps.push(CoverageGap {
                        host_class: host_class.clone(),
                        observed: complete_shards.len(),
                        required: plan.min_shards_per_class,
                        message: format!(
                            "{host_class}: only {} confirm shard(s) supplied complete paired coverage (< {} required; {} shard artifact(s) present)",
                            complete_shards.len(),
                            plan.min_shards_per_class,
                            shards_observed.len(),
                        ),
                    });
                }

                let (verdict, selected_id, selected_knobs, scenarios_summary, valid_pairs) =
                    if let Some(win) = chosen {
                        adopted_by_class.insert(
                            host_class.clone(),
                            (representative_fp.clone(), win.knobs.clone()),
                        );
                        class_cpu_guard_passed
                            .insert(host_class.clone(), win.idle_cpu_guard_passed);
                        let win_recs = cand_records_by_id
                            .get(&win.candidate_id)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        class_ebpf_samples.insert(
                            host_class.clone(),
                            win_recs
                                .iter()
                                .filter(|r| matches!(r.status, TrialStatus::Valid))
                                .map(|r| r.ebpf_cid_evidence.clone())
                                .collect(),
                        );
                        if let Some(KnobValue::String(q)) =
                            win.knobs.get("sysctl.net.core.default_qdisc")
                        {
                            class_qdisc_proofs.insert(
                                host_class.clone(),
                                summarize_verified_qdisc_for_trials(q, win_recs),
                            );
                        }
                        (
                            ClassVerdict::Adopt,
                            win.candidate_id.clone(),
                            win.knobs.clone(),
                            win.scenarios.clone(),
                            win.min_valid_pairs,
                        )
                    } else {
                        let max_pairs = evaluated
                            .values()
                            .map(|e| e.min_valid_pairs)
                            .max()
                            .unwrap_or(0);
                        let max_complete_shards = complete_shards.len();
                        let fallback_scens = evaluated
                            .values()
                            .next()
                            .map(|e| e.scenarios.clone())
                            .unwrap_or_default();
                        let v = if !evaluated.is_empty()
                            && (max_pairs < harness.objective.min_pairs
                                || max_complete_shards < plan.min_shards_per_class)
                        {
                            ClassVerdict::InsufficientCoverage
                        } else {
                            ClassVerdict::KeepDefaults
                        };
                        (
                            v,
                            BASELINE_CANDIDATE_ID.to_owned(),
                            BTreeMap::new(),
                            fallback_scens,
                            max_pairs,
                        )
                    };

                per_class_reports.insert(
                    host_class.clone(),
                    ClassEmitReport {
                        host_class: host_class.clone(),
                        host_fingerprint: representative_fp,
                        shards_observed: shards_observed.into_iter().collect(),
                        shards_with_complete_pairs: complete_shards.into_iter().collect(),
                        valid_pairs,
                        discarded_trials,
                        verdict,
                        selected_candidate_id: selected_id,
                        selected_knobs,
                        scenarios: scenarios_summary,
                        rejected,
                        coherence_warnings: Vec::new(),
                        coherence_errors: Vec::new(),
                    },
                );
            }
        }
    }

    if per_class_reports.is_empty() {
        notes.push("no confirm trial records were ingested for any host class".to_owned());
    }

    // Mode-specific finalization & file emission.
    match opts.mode {
        PipelineMode::Verify => {
            // Preserve the last `tune` bundle's file inventory across verify
            // emits sharing `out_dir` so a subsequent `tune` run can still
            // retire obsolete generated files without touching untracked files.
            let carried_tune_bundle = match opts.out_dir.as_deref() {
                Some(out_dir) => load_previous_tune_manifest(out_dir, &mut notes)?.map(|prev| {
                    TuneBundleInventory {
                        service: prev.service,
                        files: prev.rel_paths.into_iter().collect(),
                    }
                }),
                None => None,
            };
            let overall_passed = !per_class_reports.is_empty()
                && missing_shards.is_empty()
                && coverage_gaps.is_empty()
                && per_class_reports
                    .values()
                    .all(|cls| cls.verdict.passes_verify());
            let realpath_validation = realpath_bundle.as_ref().map(|b| {
                b.build_summary(
                    COMMITTED_CANDIDATE_ID,
                    &BTreeMap::new(),
                    vetoed_candidates.clone(),
                    calibration_opt.as_ref(),
                )
            });
            let mut report = EmitReport {
                schema_version: PIPELINE_SCHEMA_VERSION,
                service: opts.service.clone(),
                run_id: plan.run_id.clone(),
                mode: PipelineMode::Verify,
                git_rev: opts.git_rev.clone(),
                workflow_run: opts.workflow_run.clone(),
                overall_passed,
                ingested_files: files.iter().map(|p| p.display().to_string()).collect(),
                missing_shards,
                coverage_gaps,
                per_class: per_class_reports,
                written_files: Vec::new(),
                tune_bundle: carried_tune_bundle,
                realpath_validation,
                notes,
            };
            let report_md = render_emit_report_md(&report);
            // In verify mode, NEVER write `profile.toml` or `sysctl/`. Only write
            // `report.md` and `emit-report.json` when `--out-dir` is explicitly given.
            if let Some(ref out_dir) = opts.out_dir {
                let report_md_path = out_dir.join("report.md");
                let report_json_path = out_dir.join("emit-report.json");
                write_regular_file_nofollow(&report_md_path, report_md.as_bytes())?;
                report.written_files.push(report_md_path);
                report.written_files.push(report_json_path.clone());
                report.write_to_file(&report_json_path)?;
            }
            Ok(EmitOutcome {
                report,
                report_markdown: report_md,
                emitted_profile: None,
            })
        }
        PipelineMode::Tune => {
            if per_class_reports.is_empty() {
                return Err(PipelineError::InvalidInput {
                    field: "confirm".to_owned(),
                    reason: "cannot emit tuning bundle: zero confirm trial records were ingested"
                        .to_owned(),
                });
            }

            // Include every host class discovered during `explore` (`fit.per_class`)
            // in coverage accounting: if confirmation shards never landed on an
            // explored class, record its 0-shard coverage gap and mark it
            // `InsufficientCoverage` so another class's winning knobs and
            // searched sysctls are NEVER promoted into the unconditional base
            // profile or base `99-<svc>.conf` without corroboration on that class.
            if let Some(ref fit) = fit_opt {
                for (explored_class, explored_summary) in &fit.per_class {
                    if per_class_reports.contains_key(explored_class) {
                        continue;
                    }
                    coverage_gaps.push(CoverageGap {
                        host_class: explored_class.clone(),
                        observed: 0,
                        required: plan.min_shards_per_class,
                        message: format!(
                            "{explored_class}: discovered during explore ({} shard(s)) but received 0 confirm shards (< {} required)",
                            explored_summary.shards_observed.len(),
                            plan.min_shards_per_class,
                        ),
                    });
                    per_class_reports.insert(
                        explored_class.clone(),
                        ClassEmitReport {
                            host_class: explored_class.clone(),
                            host_fingerprint: explored_summary.host_fingerprint.clone(),
                            shards_observed: Vec::new(),
                            shards_with_complete_pairs: Vec::new(),
                            valid_pairs: 0,
                            discarded_trials: 0,
                            verdict: ClassVerdict::InsufficientCoverage,
                            selected_candidate_id: BASELINE_CANDIDATE_ID.to_owned(),
                            selected_knobs: BTreeMap::new(),
                            scenarios: Vec::new(),
                            rejected: explored_summary.rejected.clone(),
                            coherence_warnings: Vec::new(),
                            coherence_errors: Vec::new(),
                        },
                    );
                }
            }

            // Only promote shared knobs/sysctls into the unconditional base
            // profile and base `99-<svc>.conf` when EVERY known class (across
            // both explore and confirm) adopted with full confirmation coverage
            // (`coverage_gaps.is_empty()`) and NO planned confirm shard is
            // missing. Otherwise keep the base profile/sysctls untouched for
            // non-adopting or unconfirmed classes and scope all adopted settings
            // strictly to exact full-class `[[...when]]` blocks and
            // `sysctl/99-<svc>.<class>.conf` companions.
            let promote_shared_to_base = adopted_by_class.len() == per_class_reports.len()
                && missing_shards.is_empty()
                && coverage_gaps.is_empty();

            let free_tier_losses: BTreeMap<String, f64> = free_tier_losses_accum
                .iter()
                .filter(|(_, vals)| !vals.is_empty())
                .map(|(cid, vals)| (cid.clone(), vals.iter().sum::<f64>() / (vals.len() as f64)))
                .collect();
            let primary_selected_id = per_class_reports
                .values()
                .find(|c| c.verdict == ClassVerdict::Adopt)
                .map(|c| c.selected_candidate_id.as_str())
                .unwrap_or(BASELINE_CANDIDATE_ID);
            let realpath_validation = realpath_bundle.as_ref().map(|b| {
                b.build_summary(
                    primary_selected_id,
                    &free_tier_losses,
                    vetoed_candidates.clone(),
                    calibration_opt.as_ref(),
                )
            });
            let validated_on = realpath_validation
                .as_ref()
                .map(crate::realpath::build_validated_on_entries)
                .unwrap_or_default();

            let confirmed_classes: Vec<String> = per_class_reports
                .values()
                .filter(|c| !c.shards_observed.is_empty())
                .map(|c| c.host_class.clone())
                .collect();
            let meta = Meta {
                generated_by: Some(format!("cargo-tokio-tune {}", env!("CARGO_PKG_VERSION"))),
                git_rev: opts.git_rev.clone(),
                versions: BTreeMap::new(),
                classes: confirmed_classes.clone(),
                scenarios: plan.scenarios.clone(),
                workflow_run: opts.workflow_run.clone(),
                validated_on,
            };
            // Synthesize `profile.toml` starting from the measured untuned
            // defaults profile (`baseline_defaults_profile`) overlaid with each
            // adopting class's complete confirmed configuration (combining any
            // active unsearched base settings with the winning searched knobs).
            // Non-adopting (`KeepDefaults`) and unconfirmed (`InsufficientCoverage`)
            // classes therefore always receive the measured defaults rather than
            // unconfirmed tuning settings from `--profile`, while adopting classes
            // reproduce the exact profile confirmed on their host class.
            let defaults_base = baseline_defaults_profile(&committed_or_base, harness);
            let mut effective_adopted_by_class: BTreeMap<
                String,
                (HostFingerprint, HostMatch, BTreeMap<String, KnobValue>),
            > = BTreeMap::new();
            let mut any_extra_host_predicates = false;
            for (host_class, (fp, win_knobs)) in &adopted_by_class {
                let confirmed_mat = apply_knobs_to_profile(&committed_or_base, win_knobs)?;
                let effective_knobs = extract_profile_knobs_for_host(&confirmed_mat.profile, fp)?;
                let rep_baseline =
                    baseline_defaults_profile_for_host(&committed_or_base, harness, fp)?;
                let observed_fps = observed_fps_by_class
                    .get(host_class)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                for shard_fp in observed_fps {
                    let shard_knobs =
                        extract_profile_knobs_for_host(&confirmed_mat.profile, shard_fp)?;
                    let shard_baseline =
                        baseline_defaults_profile_for_host(&committed_or_base, harness, shard_fp)?;
                    if shard_knobs != effective_knobs || shard_baseline != rep_baseline {
                        return Err(PipelineError::InvalidInput {
                            field: "profile".to_owned(),
                            reason: format!(
                                "confirm shards in host class `{host_class}` resolved different effective base-profile configurations (for example, via kernel-, L3-, or NUMA-conditioned `when` overrides); cannot safely aggregate or collapse them into one CPU-class override"
                            ),
                        });
                    }
                }
                let (host_match, has_extra) = effective_host_match_for_confirmed_profile(
                    &confirmed_mat.profile,
                    observed_fps,
                    fp,
                )?;
                if has_extra {
                    any_extra_host_predicates = true;
                }
                effective_adopted_by_class.insert(
                    host_class.clone(),
                    (fp.clone(), host_match, effective_knobs),
                );
            }
            let promote_shared_profile = promote_shared_to_base && !any_extra_host_predicates;
            let emitted_profile = synthesize_emitted_profile_with_matches(
                &defaults_base,
                &effective_adopted_by_class,
                promote_shared_profile,
                meta,
            )?;
            let observed_vcpus: Vec<usize> = per_class_reports
                .values()
                .map(|r| r.host_fingerprint.cpus)
                .collect();
            let mut emitted_max_endpoints = 1usize;
            for qcfg in emitted_profile.quinn.values() {
                emitted_max_endpoints = emitted_max_endpoints.max(qcfg.endpoints.unwrap_or(1));
                for ov in &qcfg.when {
                    if let Some(ep) = ov.endpoints {
                        emitted_max_endpoints = emitted_max_endpoints.max(ep);
                    }
                }
            }
            let mut tune_ebpf_probe: Option<crate::topology::EbpfCidProbeResult> = None;
            if emitted_max_endpoints > 1 {
                let mut verified_best: Option<crate::topology::EbpfCidProbeResult> = None;
                let mut first_failure: Option<crate::topology::EbpfCidProbeResult> = None;
                let mut any_missing_class = false;
                let mut any_multi_class = false;

                for (cls_name, cls_rep) in &per_class_reports {
                    let cls_quinn_endpoints: BTreeMap<String, usize> = emitted_profile
                        .resolve(&cls_rep.host_fingerprint)
                        .ok()
                        .map(|res| {
                            res.quinn
                                .into_iter()
                                .map(|(sec, q)| (sec, q.endpoints.unwrap_or(1)))
                                .collect()
                        })
                        .unwrap_or_default();
                    let cls_max_endpoints =
                        cls_quinn_endpoints.values().copied().max().unwrap_or(1);
                    if cls_max_endpoints > 1 {
                        any_multi_class = true;
                        let cls_required_listeners =
                            crate::topology::resolve_required_quic_listeners(
                                &harness.workloads,
                                "0.0.0.0",
                                &cls_quinn_endpoints,
                                false,
                            );
                        let cls_samples: Vec<Option<&crate::topology::EbpfCidProbeResult>> =
                            match class_ebpf_samples.get(cls_name) {
                                Some(samples) => samples.iter().map(Option::as_ref).collect(),
                                None => vec![None],
                            };
                        match crate::topology::summarize_ebpf_cid_evidence_for_listeners(
                            &cls_samples,
                            harness.topology.ebpf_cid_program.as_deref(),
                            &cls_required_listeners,
                            cls_max_endpoints,
                        ) {
                            None => any_missing_class = true,
                            Some(summary) => {
                                let ok = summary.has_listener_verified_proof(
                                    harness.topology.ebpf_cid_program.as_deref(),
                                ) && summary.listener_socket_count.unwrap_or(0)
                                    >= cls_max_endpoints;
                                if ok {
                                    let replace = verified_best.as_ref().is_none_or(|b| {
                                        summary.listener_socket_count.unwrap_or(0)
                                            > b.listener_socket_count.unwrap_or(0)
                                    });
                                    if replace {
                                        verified_best = Some(summary);
                                    }
                                } else if first_failure.is_none() {
                                    first_failure = Some(summary);
                                }
                            }
                        }
                    }
                }

                tune_ebpf_probe = if let Some(fail) = first_failure {
                    Some(fail)
                } else if any_missing_class {
                    None
                } else if any_multi_class {
                    verified_best
                } else {
                    let mut fallback_endpoints: BTreeMap<String, usize> = BTreeMap::new();
                    for (sec, qcfg) in &emitted_profile.quinn {
                        let mut ep = qcfg.endpoints.unwrap_or(1);
                        for ov in &qcfg.when {
                            if let Some(w_ep) = ov.endpoints {
                                ep = ep.max(w_ep);
                            }
                        }
                        fallback_endpoints.insert(sec.clone(), ep);
                    }
                    let fallback_listeners = crate::topology::resolve_required_quic_listeners(
                        &harness.workloads,
                        "0.0.0.0",
                        &fallback_endpoints,
                        false,
                    );
                    let fallback_samples: Vec<Option<&crate::topology::EbpfCidProbeResult>> =
                        class_ebpf_samples
                            .values()
                            .flat_map(|s| s.iter().map(Option::as_ref))
                            .collect();
                    crate::topology::summarize_ebpf_cid_evidence_for_listeners(
                        &fallback_samples,
                        harness.topology.ebpf_cid_program.as_deref(),
                        &fallback_listeners,
                        emitted_max_endpoints,
                    )
                };
            }
            let topo_guard = crate::topology::evaluate_profile_topology_safety(
                &emitted_profile,
                &harness.topology,
                &observed_vcpus,
                tune_ebpf_probe.as_ref(),
            );
            if !topo_guard.passed {
                return Err(PipelineError::InvalidInput {
                    field: "topology.reuseport".to_owned(),
                    reason: topo_guard.errors.join("; "),
                });
            }
            notes.extend(topo_guard.warnings.iter().cloned());

            // Choose the base bundle's target page size from observed worker
            // page sizes (preferring 4 KiB when mixed with larger page sizes so
            // 64 KiB-page classes receive dedicated class-specific companions
            // without inflating their `net.ipv4.udp_mem` thresholds 16×, while
            // single-page-size 64 KiB runs emit 64 KiB directly in the base file).
            let base_page_size_opt = {
                let mut observed_ps = BTreeSet::new();
                for ps in class_page_sizes.values().flatten() {
                    observed_ps.insert(*ps);
                }
                if observed_ps.contains(&DEFAULT_PAGE_SIZE_BYTES) {
                    Some(DEFAULT_PAGE_SIZE_BYTES)
                } else {
                    observed_ps
                        .into_iter()
                        .next()
                        .or(opts.host_caps.page_size_bytes)
                }
            };
            let base_effective_page_size = base_page_size_opt.unwrap_or(DEFAULT_PAGE_SIZE_BYTES);

            // Parse per-class and universally shared searched sysctls (failing
            // closed if any adopted `sysctl.*` key cannot be represented) and
            // verify §7.2 coherence across every observed host class BEFORE
            // emitting any files.
            let (shared_searched, per_class_searched) = extract_searched_sysctls_by_class(
                &adopted_by_class,
                &per_class_reports,
                &class_qdisc_proofs,
                &class_cpu_guard_passed,
                promote_shared_to_base,
            )?;
            let mut all_coherence_errors = Vec::new();
            let mut merged_derived = DerivedOverrides::default();
            let mut cls_derived_by_class: BTreeMap<String, BTreeMap<String, String>> =
                BTreeMap::new();
            for cls_report in per_class_reports.values_mut() {
                let cls_adopted = adopted_by_class.contains_key(&cls_report.host_class);
                let cls_searched = if cls_adopted {
                    per_class_searched
                        .get(&cls_report.host_class)
                        .cloned()
                        .unwrap_or_else(|| shared_searched.clone())
                } else {
                    SearchedSysctls::default()
                };
                let cls_page_size = class_page_sizes
                    .get(&cls_report.host_class)
                    .copied()
                    .flatten();
                let effective_cls_ps_opt = cls_page_size.or(base_page_size_opt);
                let effective_cls_ps = effective_cls_ps_opt.unwrap_or(DEFAULT_PAGE_SIZE_BYTES);
                let (errs, warns, cls_plan) = check_profile_coherence(
                    &emitted_profile,
                    &cls_report.host_fingerprint,
                    opts,
                    expected_connections,
                    effective_cls_ps_opt,
                    DerivedOverrides::default(),
                    if cls_adopted {
                        BaselineSysctls::default()
                    } else {
                        BaselineSysctls::none()
                    },
                    cls_searched,
                    !cls_adopted,
                )?;
                if cls_adopted {
                    cls_derived_by_class.insert(
                        cls_report.host_class.clone(),
                        extract_derived_sysctl_map(&cls_plan),
                    );
                    merge_derived_max(
                        &mut merged_derived,
                        &cls_plan,
                        effective_cls_ps == base_effective_page_size,
                    );
                }
                cls_report.coherence_warnings = warns;
                if !errs.is_empty() {
                    for e in &errs {
                        all_coherence_errors.push(format!("{}: {e}", cls_report.host_class));
                    }
                    cls_report.coherence_errors = errs;
                    cls_report.verdict = ClassVerdict::CoherenceFailed;
                }
            }
            if !all_coherence_errors.is_empty() {
                return Err(PipelineError::InvalidInput {
                    field: "coherence".to_owned(),
                    reason: format!(
                        "refusing to emit incoherent tuning bundle (§7.2): {}",
                        all_coherence_errors.join("; ")
                    ),
                });
            }

            // Render the base companion sysctl bundle:
            // - When `promote_shared_to_base` is true (every observed class
            //   adopted and no shards are missing), emit Tier-1 merged derived
            //   ceilings + Tier-3 curated baseline + universally shared Tier-2
            //   searched sysctls.
            // - Otherwise (at least one class received KeepDefaults /
            //   InsufficientCoverage, or a shard is missing), keep untouched OS
            //   kernel defaults (`keep_kernel_defaults = true`, zero overrides)
            //   in the base `99-<svc>.conf` so non-adopting classes reproduce
            //   the exact untuned kernel settings measured during baseline
            //   confirmation, while every adopting class receives its own
            //   dedicated `sysctl/99-<svc>.<host_class>.conf`.
            let rep_fp = per_class_reports
                .values()
                .next()
                .map(|c| c.host_fingerprint.clone())
                .unwrap_or_else(HostFingerprint::detect);
            let resolved_for_bundle = resolve_profile_for_emit(&emitted_profile, &rep_fp, opts)?;
            let mut sysctl_opts = build_sysctl_emit_options(
                opts,
                expected_connections,
                base_page_size_opt,
                if promote_shared_to_base {
                    shared_searched.clone()
                } else {
                    SearchedSysctls::default()
                },
                confirmed_classes,
            );
            if promote_shared_to_base {
                sysctl_opts.derived_overrides = merged_derived;
            } else {
                sysctl_opts.baseline = BaselineSysctls::none();
                sysctl_opts.keep_kernel_defaults = true;
            }
            let bundle = emit_bundle(&resolved_for_bundle, &sysctl_opts)?;
            let base_derived = extract_derived_sysctl_map(&bundle.plan);
            let base_has_udp_mem = base_derived.contains_key("net.ipv4.udp_mem");

            // Build class-specific companion sysctl bundles for any adopting
            // class when the base file preserves untouched OS defaults
            // (`!promote_shared_to_base`), or when the adopting class's
            // searched sysctls, derived memory limits, or confirmed worker
            // kernel page size differ from the merged base bundle.
            let mut class_bundles = Vec::new();
            for (host_class, cls_report) in &per_class_reports {
                if !adopted_by_class.contains_key(host_class) {
                    continue;
                }
                let cls_searched = per_class_searched
                    .get(host_class)
                    .cloned()
                    .unwrap_or_else(|| shared_searched.clone());
                let cls_page_size = class_page_sizes.get(host_class).copied().flatten();
                let effective_cls_ps_opt = cls_page_size.or(base_page_size_opt);
                let effective_cls_ps = effective_cls_ps_opt.unwrap_or(base_effective_page_size);
                let needs_page_size_companion = base_has_udp_mem
                    && cls_page_size.is_some()
                    && effective_cls_ps != base_effective_page_size;
                let derived_differs = cls_derived_by_class
                    .get(host_class)
                    .is_some_and(|cls_derived| cls_derived != &base_derived);
                if promote_shared_to_base
                    && searched_sysctls_values_equal(&cls_searched, &shared_searched)
                    && !derived_differs
                    && !needs_page_size_companion
                {
                    continue;
                }
                validate_safe_identifier("host_class", host_class)?;
                let resolved_cls =
                    resolve_profile_for_emit(&emitted_profile, &cls_report.host_fingerprint, opts)?;
                let cls_sysctl_opts = build_sysctl_emit_options(
                    opts,
                    expected_connections,
                    effective_cls_ps_opt,
                    cls_searched,
                    vec![host_class.clone()],
                );
                let cls_bundle = emit_bundle(&resolved_cls, &cls_sysctl_opts)?;
                notes.push(format!(
                    "emitted class-specific sysctl companion `sysctl/99-{}.{host_class}.conf` for `{host_class}`",
                    opts.service
                ));
                class_bundles.push((host_class.clone(), cls_bundle));
            }

            // Load any prior Tune bundle manifest BEFORE writing new files so
            // stale-file retirement deletes ONLY generated files explicitly
            // tracked by the previous `emit-report.json` (even across
            // intervening `verify` runs in the same directory).
            let prev_manifest = match opts.out_dir.as_deref() {
                Some(out_dir) => load_previous_tune_manifest(out_dir, &mut notes)?,
                None => None,
            };

            let mut report = EmitReport {
                schema_version: PIPELINE_SCHEMA_VERSION,
                service: opts.service.clone(),
                run_id: plan.run_id.clone(),
                mode: PipelineMode::Tune,
                git_rev: opts.git_rev.clone(),
                workflow_run: opts.workflow_run.clone(),
                overall_passed: true,
                ingested_files: files.iter().map(|p| p.display().to_string()).collect(),
                missing_shards,
                coverage_gaps,
                per_class: per_class_reports,
                written_files: Vec::new(),
                tune_bundle: None,
                realpath_validation,
                notes,
            };

            let report_md = if let Some(ref out_dir) = opts.out_dir {
                // Write `profile.toml`
                let profile_toml = toml::to_string_pretty(&emitted_profile).map_err(|e| {
                    PipelineError::InvalidInput {
                        field: "profile".to_owned(),
                        reason: format!("failed to serialize emitted profile.toml: {e}"),
                    }
                })?;
                let profile_path = out_dir.join("profile.toml");
                write_regular_file_nofollow(&profile_path, profile_toml.as_bytes())?;
                report.written_files.push(profile_path);

                // If real-path calibration detected scenario drift, emit the
                // proposed `calibrated-tokio-tune.toml` and `calibration.diff`
                // into the same bundle so the PR updates `[[scenario]]` (§10.7).
                if let Some(ref cal) = calibration_opt
                    && cal.any_drift
                {
                    let updated_harness =
                        crate::realpath::apply_calibration_to_harness(harness, cal);
                    let cal_toml = toml::to_string_pretty(&updated_harness).map_err(|e| {
                        PipelineError::InvalidInput {
                            field: "calibration".to_owned(),
                            reason: format!("failed to serialize calibrated tokio-tune.toml: {e}"),
                        }
                    })?;
                    let cal_toml_path = out_dir.join("calibrated-tokio-tune.toml");
                    write_regular_file_nofollow(&cal_toml_path, cal_toml.as_bytes())?;
                    report.written_files.push(cal_toml_path);

                    let cal_diff_path = out_dir.join("calibration.diff");
                    write_regular_file_nofollow(&cal_diff_path, cal.unified_diff.as_bytes())?;
                    report.written_files.push(cal_diff_path);
                }

                // Write base companion sysctl/99-<svc>.conf, 3-bucket k8s YAML,
                // host-notes.md (including class-specific companion deployment
                // and live qdisc replacement instructions whenever class
                // companions are emitted), and any class-specific companions
                // using symlink-safe `write_regular_file_nofollow`.
                let mut host_notes_md =
                    render_bundle_host_notes_md(&bundle, &opts.service, &class_bundles);
                if !topo_guard.advisory_notes_md.is_empty() {
                    host_notes_md.push_str(&topo_guard.advisory_notes_md);
                }
                let mut sysctl_files: Vec<(PathBuf, &[u8])> = vec![
                    (
                        out_dir.join(format!("sysctl/99-{}.conf", opts.service)),
                        bundle.sysctl_conf.as_bytes(),
                    ),
                    (
                        out_dir.join("k8s-sysctls.yaml"),
                        bundle.k8s_sysctls_yaml.as_bytes(),
                    ),
                    (out_dir.join("host-notes.md"), host_notes_md.as_bytes()),
                ];
                if let Some(ref unsafe_yaml) = bundle.k8s_unsafe_sysctls_yaml {
                    sysctl_files.push((
                        out_dir.join("k8s-unsafe-sysctls.yaml"),
                        unsafe_yaml.as_bytes(),
                    ));
                }
                if let Some(ref node_yaml) = bundle.k8s_node_sysctls_yaml {
                    sysctl_files
                        .push((out_dir.join("k8s-node-sysctls.yaml"), node_yaml.as_bytes()));
                }
                for (host_class, cls_bundle) in &class_bundles {
                    sysctl_files.push((
                        out_dir.join(format!("sysctl/99-{}.{host_class}.conf", opts.service)),
                        cls_bundle.sysctl_conf.as_bytes(),
                    ));
                    if cls_bundle.k8s_sysctls_yaml != bundle.k8s_sysctls_yaml {
                        sysctl_files.push((
                            out_dir.join(format!("k8s-sysctls.{host_class}.yaml")),
                            cls_bundle.k8s_sysctls_yaml.as_bytes(),
                        ));
                    }
                    if cls_bundle.k8s_unsafe_sysctls_yaml.as_deref()
                        != bundle.k8s_unsafe_sysctls_yaml.as_deref()
                        && let Some(ref unsafe_yaml) = cls_bundle.k8s_unsafe_sysctls_yaml
                    {
                        sysctl_files.push((
                            out_dir.join(format!("k8s-unsafe-sysctls.{host_class}.yaml")),
                            unsafe_yaml.as_bytes(),
                        ));
                    }
                    if cls_bundle.k8s_node_sysctls_yaml.as_deref()
                        != bundle.k8s_node_sysctls_yaml.as_deref()
                        && let Some(ref node_yaml) = cls_bundle.k8s_node_sysctls_yaml
                    {
                        sysctl_files.push((
                            out_dir.join(format!("k8s-node-sysctls.{host_class}.yaml")),
                            node_yaml.as_bytes(),
                        ));
                    }
                }
                for (path, content) in sysctl_files {
                    write_regular_file_nofollow(&path, content)?;
                    report.written_files.push(path);
                }

                // Retire stale generated files explicitly owned by the prior
                // bundle manifest without touching repository-owned files or
                // traversing symlinks.
                retire_stale_bundle_files(out_dir, prev_manifest.as_ref(), &report.written_files)?;

                // Populate final written_files and tune_bundle inventory BEFORE
                // rendering `report.md` so `report.md` matches `summary --report`
                // (including the `📦 Artifacts:` footer).
                let report_md_path = out_dir.join("report.md");
                let report_json_path = out_dir.join("emit-report.json");
                report.written_files.push(report_md_path.clone());
                report.written_files.push(report_json_path.clone());
                let rel_inventory: Vec<PathBuf> = report
                    .written_files
                    .iter()
                    .filter_map(|p| p.strip_prefix(out_dir).ok())
                    .filter(|rel| is_safe_bundle_relative_path(rel))
                    .map(Path::to_path_buf)
                    .collect();
                report.tune_bundle = Some(TuneBundleInventory {
                    service: opts.service.clone(),
                    files: rel_inventory,
                });
                let rendered = crate::pipeline::summary::render_report_summary_md(
                    &report,
                    &crate::pipeline::summary::ReportSummaryOptions {
                        fit: fit_opt.as_ref(),
                        ..crate::pipeline::summary::ReportSummaryOptions::default()
                    },
                );
                write_regular_file_nofollow(&report_md_path, rendered.as_bytes())?;
                report.write_to_file(&report_json_path)?;
                rendered
            } else {
                crate::pipeline::summary::render_report_summary_md(
                    &report,
                    &crate::pipeline::summary::ReportSummaryOptions {
                        fit: fit_opt.as_ref(),
                        ..crate::pipeline::summary::ReportSummaryOptions::default()
                    },
                )
            };

            Ok(EmitOutcome {
                report,
                report_markdown: report_md,
                emitted_profile: Some(emitted_profile),
            })
        }
    }
}

struct PreviousBundleManifest {
    service: String,
    rel_paths: BTreeSet<PathBuf>,
}

fn load_previous_tune_manifest(
    out_dir: &Path,
    notes: &mut Vec<String>,
) -> Result<Option<PreviousBundleManifest>, PipelineError> {
    match fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(PipelineError::InvalidInput {
                    field: "out_dir".to_owned(),
                    reason: format!(
                        "output directory `{}` must be a real directory (symlinks are refused)",
                        out_dir.display()
                    ),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(PipelineError::Io {
                path: out_dir.to_path_buf(),
                source,
            });
        }
    }

    let manifest_path = out_dir.join("emit-report.json");
    let meta = match fs::symlink_metadata(&manifest_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(PipelineError::Io {
                path: manifest_path,
                source,
            });
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PipelineError::InvalidInput {
            field: "emit-report.json".to_owned(),
            reason: format!(
                "refusing to read symlinked or non-regular manifest `{}`",
                manifest_path.display()
            ),
        });
    }

    let prev_report = match EmitReport::from_file(&manifest_path) {
        Ok(r) => r,
        Err(err) => {
            notes.push(format!(
                "skipped stale bundle retirement: prior `{}` could not be parsed ({err})",
                manifest_path.display()
            ));
            return Ok(None);
        }
    };

    // Prefer the explicit `tune_bundle` inventory (preserved across intervening
    // `verify` runs in the same directory); fall back to `written_files` for
    // legacy `Tune` reports that predate `tune_bundle`.
    if let Some(inv) = prev_report.tune_bundle {
        let mut rel_paths = BTreeSet::new();
        for rel in inv.files {
            if is_safe_bundle_relative_path(&rel) {
                rel_paths.insert(rel);
            }
        }
        return Ok(Some(PreviousBundleManifest {
            service: inv.service,
            rel_paths,
        }));
    }

    if prev_report.mode != PipelineMode::Tune {
        return Ok(None);
    }

    // Derive the directory prefix recorded in the prior manifest from its own
    // `emit-report.json` entry so re-emitting from a different working
    // directory or checkout path still matches previously emitted files.
    let prev_out_dir = prev_report
        .written_files
        .iter()
        .find(|p| p.file_name() == Some(std::ffi::OsStr::new("emit-report.json")))
        .and_then(|p| p.parent())
        .unwrap_or(out_dir);

    let mut rel_paths = BTreeSet::new();
    for recorded in &prev_report.written_files {
        let rel = recorded
            .strip_prefix(prev_out_dir)
            .or_else(|_| recorded.strip_prefix(out_dir))
            .ok();
        if let Some(rel) = rel
            && is_safe_bundle_relative_path(rel)
        {
            rel_paths.insert(rel.to_path_buf());
        }
    }

    Ok(Some(PreviousBundleManifest {
        service: prev_report.service,
        rel_paths,
    }))
}

fn is_safe_bundle_relative_path(rel: &Path) -> bool {
    let comps: Vec<std::path::Component<'_>> = rel.components().collect();
    match comps.as_slice() {
        [std::path::Component::Normal(_)] => true,
        [
            std::path::Component::Normal(dir),
            std::path::Component::Normal(_),
        ] => *dir == std::ffi::OsStr::new("sysctl"),
        _ => false,
    }
}

fn is_retirable_bundle_rel_path(rel: &Path, prev_service: &str) -> bool {
    let comps: Vec<std::path::Component<'_>> = rel.components().collect();
    match comps.as_slice() {
        [std::path::Component::Normal(name)] => {
            let Some(name) = name.to_str() else {
                return false;
            };
            name == "k8s-unsafe-sysctls.yaml"
                || name == "k8s-node-sysctls.yaml"
                || name == "calibrated-tokio-tune.toml"
                || name == "calibration.diff"
                || (name.ends_with(".yaml")
                    && (name.starts_with("k8s-sysctls.")
                        || name.starts_with("k8s-unsafe-sysctls.")
                        || name.starts_with("k8s-node-sysctls.")))
        }
        [
            std::path::Component::Normal(dir),
            std::path::Component::Normal(name),
        ] if *dir == std::ffi::OsStr::new("sysctl") => {
            let Some(name) = name.to_str() else {
                return false;
            };
            let base_conf = format!("99-{prev_service}.conf");
            let cls_prefix = format!("99-{prev_service}.");
            name == base_conf || (name.starts_with(&cls_prefix) && name.ends_with(".conf"))
        }
        _ => false,
    }
}

fn retire_stale_bundle_files(
    out_dir: &Path,
    prev_manifest: Option<&PreviousBundleManifest>,
    written_files: &[PathBuf],
) -> Result<(), PipelineError> {
    let Some(prev) = prev_manifest else {
        return Ok(());
    };

    let mut keep_rel_paths: BTreeSet<PathBuf> = BTreeSet::new();
    for path in written_files {
        if let Ok(rel) = path.strip_prefix(out_dir) {
            keep_rel_paths.insert(rel.to_path_buf());
        }
    }

    let sysctl_dir = out_dir.join("sysctl");
    let sysctl_dir_safe = match fs::symlink_metadata(&sysctl_dir) {
        Ok(m) => m.file_type().is_dir() && !m.file_type().is_symlink(),
        Err(_) => false,
    };

    for rel in &prev.rel_paths {
        if keep_rel_paths.contains(rel) || !is_retirable_bundle_rel_path(rel, &prev.service) {
            continue;
        }
        if rel.starts_with("sysctl") && !sysctl_dir_safe {
            continue;
        }
        let candidate = out_dir.join(rel);
        let meta = match fs::symlink_metadata(&candidate) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(PipelineError::Io {
                    path: candidate,
                    source,
                });
            }
        };
        if meta.file_type().is_file() && !meta.file_type().is_symlink() {
            fs::remove_file(&candidate).map_err(|source| PipelineError::Io {
                path: candidate,
                source,
            })?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn evaluate_paired_candidate(
    harness: &HarnessConfig,
    required_scenarios: &[String],
    scenario_lan_map: &BTreeMap<&str, bool>,
    candidate_id: &str,
    knobs: BTreeMap<String, KnobValue>,
    baseline_index: &BTreeMap<(&str, Regime, &str, usize), &TrialRecord>,
    cand_records: &[&TrialRecord],
    max_replicates_per_shard: usize,
    max_pair_index: usize,
) -> Result<PairedCandidateEvaluation, PipelineError> {
    // Group candidate records by `(scenario, regime, shard_id, pair_index)`,
    // rejecting missing/out-of-range `pair_index`, duplicates, and any shard
    // exceeding `plan.confirm_replicates` pairs for this candidate.
    let mut cand_by_sr: BTreeMap<(&str, Regime), Vec<(&TrialRecord, &TrialRecord)>> =
        BTreeMap::new();
    let mut seen_cand_pairs = BTreeSet::new();
    let mut pairs_per_shard: BTreeMap<(&str, Regime, &str), usize> = BTreeMap::new();

    for &crec in cand_records {
        let Some(pair_idx) = crec.pair_index else {
            return Err(PipelineError::Integrity {
                reason: format!(
                    "confirm record for candidate `{candidate_id}` in shard `{}` is missing pair_index",
                    crec.shard_id
                ),
            });
        };
        if pair_idx >= max_pair_index {
            return Err(PipelineError::Integrity {
                reason: format!(
                    "confirm record for candidate `{candidate_id}` in shard `{}` has out-of-range pair_index {pair_idx} (expected < {max_pair_index})",
                    crec.shard_id
                ),
            });
        }
        let key = (
            crec.scenario.as_str(),
            crec.regime,
            crec.shard_id.as_str(),
            pair_idx,
        );
        if !seen_cand_pairs.insert(key) {
            return Err(PipelineError::Integrity {
                reason: format!(
                    "duplicate confirm pair for candidate `{candidate_id}` ({}, {:?}, {}, pair_index={pair_idx})",
                    crec.scenario, crec.regime, crec.shard_id
                ),
            });
        }
        let shard_count = pairs_per_shard
            .entry((crec.scenario.as_str(), crec.regime, crec.shard_id.as_str()))
            .or_insert(0);
        *shard_count += 1;
        if *shard_count > max_replicates_per_shard {
            return Err(PipelineError::Integrity {
                reason: format!(
                    "shard `{}` supplied {shard_count} confirm pairs for candidate `{candidate_id}` ({}, {:?}), exceeding planned confirm_replicates cap ({max_replicates_per_shard})",
                    crec.shard_id, crec.scenario, crec.regime
                ),
            });
        }
        if let Some(&brec) = baseline_index.get(&key) {
            cand_by_sr
                .entry((crec.scenario.as_str(), crec.regime))
                .or_default()
                .push((brec, crec));
        }
    }

    let mut scenarios = Vec::with_capacity(required_scenarios.len());
    let mut ranking_scores = Vec::with_capacity(required_scenarios.len());
    let mut all_guards_passed = true;
    let mut idle_cpu_guard_passed = true;
    let mut any_sig_regression = false;
    let mut any_sig_improvement = false;
    let mut min_valid_pairs = usize::MAX;
    let mut complete_shards: Option<BTreeSet<String>> = None;
    let mut overall_failures = Vec::new();
    let mut eval_notes = Vec::new();
    let required_pairs = harness.objective.min_pairs.max(2);

    for scen in required_scenarios {
        let is_lan = scenario_lan_map
            .get(scen.as_str())
            .copied()
            .unwrap_or(false);
        let mut scen_failures = Vec::new();
        let mut regime_summaries = Vec::new();
        let mut low_load_equiv = true;

        // Evaluate all 4 fixed regimes.
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            let pairs = cand_by_sr
                .get(&(scen.as_str(), regime))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let pairs_by_shard = group_pairs_by_shard(pairs);
            let shard_count = pairs_by_shard.len();
            // When 3+ shards contribute to a cell, require `min_pairs` to hold
            // even after dropping any single (potentially compromised) shard so
            // one shard cannot backfill honest shards' discarded pairs.
            let effective_cell_pairs = if shard_count >= 3 {
                let max_shard_pairs = pairs_by_shard.values().map(Vec::len).max().unwrap_or(0);
                pairs.len().saturating_sub(max_shard_pairs)
            } else {
                pairs.len()
            };
            min_valid_pairs = min_valid_pairs.min(effective_cell_pairs);
            let cell_shards: BTreeSet<String> =
                pairs_by_shard.keys().map(|&sid| sid.to_owned()).collect();
            complete_shards = Some(match complete_shards.take() {
                None => cell_shards,
                Some(existing) => existing.intersection(&cell_shards).cloned().collect(),
            });

            if pairs.is_empty() {
                let reason = format!("missing paired confirm samples for ({scen}, {regime:?})");
                scen_failures.push(reason.clone());
                if matches!(regime, Regime::Idle | Regime::Moderate) {
                    low_load_equiv = false;
                }
                if regime == Regime::Idle {
                    idle_cpu_guard_passed = false;
                }
                regime_summaries.push(RegimeEmitSummary {
                    regime,
                    n_pairs: 0,
                    baseline_p50_ns: 0.0,
                    candidate_p50_ns: 0.0,
                    baseline_p99_ns: 0.0,
                    candidate_p99_ns: 0.0,
                    cpu_per_req_ratio: None,
                    baseline_udp_buf_errors: 0,
                    candidate_udp_buf_errors: 0,
                    tost_p_value: None,
                    guard_passed: false,
                    failure_reason: Some(reason),
                });
                continue;
            }

            // Build dense 0..N paired samples (each pair verified from the same shard).
            let p50_samples: Vec<PairedSample> = pairs
                .iter()
                .enumerate()
                .map(|(i, (b, c))| {
                    PairedSample::new(
                        i,
                        c.ab_order.unwrap_or(AbOrder::Ab),
                        b.latency.p50_ns as f64,
                        c.latency.p50_ns as f64,
                    )
                })
                .collect();
            let p99_samples: Vec<PairedSample> = pairs
                .iter()
                .enumerate()
                .map(|(i, (b, c))| {
                    PairedSample::new(
                        i,
                        c.ab_order.unwrap_or(AbOrder::Ab),
                        b.latency.p99_ns as f64,
                        c.latency.p99_ns as f64,
                    )
                })
                .collect();

            let base_p50_mean = mean_f64(pairs.iter().map(|(b, _)| b.latency.p50_ns as f64));
            let cand_p50_mean = mean_f64(pairs.iter().map(|(_, c)| c.latency.p50_ns as f64));
            let base_p99_mean = mean_f64(pairs.iter().map(|(b, _)| b.latency.p99_ns as f64));
            let cand_p99_mean = mean_f64(pairs.iter().map(|(_, c)| c.latency.p99_ns as f64));

            let mut regime_failures = Vec::new();
            let mut tost_p = None;
            let mut cpu_ratio = None;

            // Regime-specific §6.2 guards (pooled + per-shard consensus when >= 2 shards).
            if matches!(regime, Regime::Idle | Regime::Moderate) {
                let eq = evaluate_latency_equivalence(
                    &p50_samples,
                    &p99_samples,
                    &harness.objective.equivalence_margin,
                    harness.objective.alpha,
                    harness.objective.min_pairs,
                )?;
                let passed_low_load =
                    low_load_tost_passed(&eq, &p50_samples, &p99_samples, harness.objective.alpha);
                tost_p = Some(if eq.passed {
                    eq.p50.p_tost.max(eq.p99.p_tost)
                } else {
                    eq.p50.p_upper.max(eq.p99.p_upper)
                });
                if !passed_low_load {
                    low_load_equiv = false;
                    regime_failures.push(format!(
                        "{regime:?} latency TOST failed (p50={:?} p={:.4} p_upper={:.4}, p99={:?} p={:.4} p_upper={:.4})",
                        eq.p50.verdict,
                        eq.p50.p_tost,
                        eq.p50.p_upper,
                        eq.p99.verdict,
                        eq.p99.p_tost,
                        eq.p99.p_upper
                    ));
                } else if shard_count >= 2
                    && let Some(reason) = check_low_load_shard_consensus(
                        &pairs_by_shard,
                        &harness.objective.equivalence_margin,
                        harness.objective.alpha,
                        harness.objective.min_pairs,
                    )?
                {
                    low_load_equiv = false;
                    regime_failures.push(format!("{regime:?} latency shard consensus: {reason}"));
                }
            }

            if regime == Regime::Idle {
                let base_cpu: Vec<CpuRequestSample> = pairs
                    .iter()
                    .map(|(b, _)| CpuRequestSample {
                        cpu_secs: b.server_cpu_secs,
                        completed_requests: b.completed_requests,
                    })
                    .collect();
                let cand_cpu: Vec<CpuRequestSample> = pairs
                    .iter()
                    .map(|(_, c)| CpuRequestSample {
                        cpu_secs: c.server_cpu_secs,
                        completed_requests: c.completed_requests,
                    })
                    .collect();
                let cpu_rep = evaluate_idle_cpu_guard(
                    &base_cpu,
                    &cand_cpu,
                    harness.objective.cpu_guard_idle,
                )?;
                cpu_ratio = cpu_rep.ratio;
                match cpu_rep.verdict {
                    GuardVerdict::Pass => {
                        if shard_count >= 2
                            && let Some(reason) = check_idle_cpu_shard_consensus(
                                &pairs_by_shard,
                                harness.objective.cpu_guard_idle,
                            )?
                        {
                            idle_cpu_guard_passed = false;
                            regime_failures.push(format!("idle CPU shard consensus: {reason}"));
                        }
                    }
                    GuardVerdict::Fail { reason } | GuardVerdict::Discard { reason } => {
                        idle_cpu_guard_passed = false;
                        regime_failures.push(reason);
                    }
                }
            } else {
                // Informational CPU/req ratio for non-idle regimes (`<details>` table).
                let base_cpu_sum: Option<f64> = pairs.iter().map(|(b, _)| b.server_cpu_secs).sum();
                let cand_cpu_sum: Option<f64> = pairs.iter().map(|(_, c)| c.server_cpu_secs).sum();
                let base_reqs: u64 = pairs.iter().map(|(b, _)| b.completed_requests).sum();
                let cand_reqs: u64 = pairs.iter().map(|(_, c)| c.completed_requests).sum();
                if let (Some(bc), Some(cc)) = (base_cpu_sum, cand_cpu_sum)
                    && bc > 0.0
                    && base_reqs > 0
                    && cand_reqs > 0
                {
                    cpu_ratio = Some((cc / cand_reqs as f64) / (bc / base_reqs as f64));
                }
            }

            if regime == Regime::Overload {
                let max_err = harness.slo.max_error_rate.as_f64() / 100.0;
                let base_gp = mean_f64(pairs.iter().map(|(b, _)| b.goodput_rps));
                let cand_gp = mean_f64(pairs.iter().map(|(_, c)| c.goodput_rps));
                let cand_err = mean_f64(pairs.iter().map(|(_, c)| c.error_rate));
                let ov = evaluate_overload_guard(base_gp, cand_gp, cand_err, max_err)?;
                match ov.verdict {
                    GuardVerdict::Pass => {
                        if shard_count >= 2
                            && let Some(reason) =
                                check_overload_shard_consensus(&pairs_by_shard, max_err)?
                        {
                            regime_failures.push(format!("overload shard consensus: {reason}"));
                        }
                    }
                    GuardVerdict::Fail { reason } | GuardVerdict::Discard { reason } => {
                        regime_failures.push(reason);
                    }
                }
            }

            // Network health guard across server + client netns (all regimes, §6.2),
            // enforcing both pooled and per-shard consensus.
            let (base_udp_errs, cand_udp_errs, nh_failure) =
                check_network_health_with_shard_consensus(
                    scen,
                    is_lan,
                    pairs,
                    &pairs_by_shard,
                    harness.objective.alpha,
                );
            if let Some(reason) = nh_failure {
                regime_failures.push(format!("{regime:?} net health: {reason}"));
            }

            let guard_passed = regime_failures.is_empty();
            let failure_reason = if guard_passed {
                None
            } else {
                let joined = regime_failures.join("; ");
                scen_failures.push(joined.clone());
                Some(joined)
            };

            regime_summaries.push(RegimeEmitSummary {
                regime,
                n_pairs: pairs.len(),
                baseline_p50_ns: base_p50_mean,
                candidate_p50_ns: cand_p50_mean,
                baseline_p99_ns: base_p99_mean,
                candidate_p99_ns: cand_p99_mean,
                cpu_per_req_ratio: cpu_ratio,
                baseline_udp_buf_errors: base_udp_errs,
                candidate_udp_buf_errors: cand_udp_errs,
                tost_p_value: tost_p,
                guard_passed,
                failure_reason,
            });
        }

        // Peak p99 paired CI evaluation with per-shard consensus (statistical
        // significance requires `required_pairs`, and multi-shard confirmation
        // requires bounded per-shard agreement so one forged shard cannot mask
        // honest regressions or spoof adoption).
        let peak_pairs = cand_by_sr
            .get(&(scen.as_str(), Regime::Peak))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let peak_metric = evaluate_paired_metric_with_shard_consensus(
            peak_pairs,
            false,
            required_pairs,
            harness.objective.alpha,
            |r| r.latency.p99_ns as f64,
        )?;
        let (
            base_peak,
            cand_peak,
            peak_rel,
            peak_better,
            peak_worse,
            rank_base_peak,
            rank_cand_peak,
        ) = match peak_metric {
            Some(m) => (
                Some(m.mean_baseline),
                Some(m.mean_candidate),
                Some(m.relative_change),
                m.significantly_better,
                m.significantly_worse,
                Some(m.ranking_baseline),
                Some(m.ranking_candidate),
            ),
            None => (None, None, None, false, false, None, None),
        };
        let peak_regressed = peak_worse
            && match (rank_base_peak, rank_cand_peak) {
                (Some(b), Some(c)) => (c - b) > harness.objective.equivalence_margin.margin_ns(b),
                _ => true,
            };
        if peak_regressed {
            scen_failures.push(format!(
                "peak p99 statistically regressed in `{scen}` ({:+.2}%)",
                peak_rel.unwrap_or(0.0) * 100.0
            ));
            any_sig_regression = true;
        }
        if peak_better {
            any_sig_improvement = true;
        }

        // Optional paired knee evaluation (`Regime::Knee`), comparing the
        // selected passing probe's offered rate (`offered_rps`, which equals
        // the calibrated sustainable knee) while keeping its authentic measured
        // `goodput_rps`, latency, error_rate, and counters intact. Requires the
        // full configured `harness.objective.min_pairs`, healthy transport
        // counters (§6.2 network-health guard), and strict shard majority when
        // multiple shards confirmed `Peak` so a single compromised shard cannot
        // fabricate optional `Regime::Knee` evidence to spoof adoption.
        let peak_shard_count = group_pairs_by_shard(peak_pairs).len();
        let knee_pairs = cand_by_sr
            .get(&(scen.as_str(), Regime::Knee))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let knee_by_shard = group_pairs_by_shard(knee_pairs);
        let knee_has_shard_majority =
            peak_shard_count < 2 || knee_by_shard.len() * 2 > peak_shard_count;
        let effective_knee_pairs = if knee_by_shard.len() >= 3 {
            let max_shard_pairs = knee_by_shard.values().map(Vec::len).max().unwrap_or(0);
            knee_pairs.len().saturating_sub(max_shard_pairs)
        } else {
            knee_pairs.len()
        };
        let mut knee_net_health_passed = true;
        if !knee_pairs.is_empty() {
            let (_, _, knee_nh_failure) = check_network_health_with_shard_consensus(
                scen,
                is_lan,
                knee_pairs,
                &knee_by_shard,
                harness.objective.alpha,
            );
            if let Some(reason) = knee_nh_failure {
                knee_net_health_passed = false;
                scen_failures.push(format!("Knee net health: {reason}"));
            }
        }
        let (
            base_knee,
            cand_knee,
            knee_rel,
            knee_better,
            knee_worse,
            rank_base_knee,
            rank_cand_knee,
        ) = if knee_has_shard_majority && effective_knee_pairs >= required_pairs {
            match evaluate_paired_metric_with_shard_consensus(
                knee_pairs,
                true,
                required_pairs,
                harness.objective.alpha,
                |r| r.offered_rps,
            )? {
                Some(m) => (
                    Some(m.mean_baseline),
                    Some(m.mean_candidate),
                    Some(m.relative_change),
                    knee_net_health_passed && m.significantly_better,
                    m.significantly_worse,
                    Some(m.ranking_baseline),
                    Some(m.ranking_candidate),
                ),
                None => (None, None, None, false, false, None, None),
            }
        } else {
            if !knee_pairs.is_empty() {
                if !knee_has_shard_majority {
                    eval_notes.push(format!(
                        "ignored minority-shard knee evidence for `{candidate_id}` in `{scen}` ({}/{peak_shard_count} shards)",
                        knee_by_shard.len()
                    ));
                } else if effective_knee_pairs == knee_pairs.len() {
                    eval_notes.push(format!(
                        "ignored undersampled knee evidence for `{candidate_id}` in `{scen}` ({effective_knee_pairs} < {required_pairs} required pairs)"
                    ));
                } else {
                    eval_notes.push(format!(
                        "ignored undersampled knee evidence for `{candidate_id}` in `{scen}` ({effective_knee_pairs} leave-one-shard-out pairs out of {} total < {required_pairs} required pairs)",
                        knee_pairs.len()
                    ));
                }
            }
            (None, None, None, false, false, None, None)
        };
        if knee_worse {
            scen_failures.push(format!(
                "sustainable knee throughput statistically regressed in `{scen}` ({:+.2}%)",
                knee_rel.unwrap_or(0.0) * 100.0
            ));
            any_sig_regression = true;
        }
        if knee_better {
            any_sig_improvement = true;
        }

        let scen_passed = scen_failures.is_empty();
        if !scen_passed {
            all_guards_passed = false;
            overall_failures.extend(scen_failures.iter().cloned());
        }

        if let (Some(bp), Some(cp)) = (rank_base_peak, rank_cand_peak) {
            ranking_scores.push(CandidateScenarioScore {
                scenario: scen.clone(),
                guards_passed: scen_passed,
                failure_reasons: scen_failures.clone(),
                peak_p99_ns: cp,
                baseline_peak_p99_ns: bp,
                knee_rps: rank_cand_knee,
                baseline_knee_rps: rank_base_knee,
            });
        }

        scenarios.push(ScenarioEmitSummary {
            scenario: scen.clone(),
            guards_passed: scen_passed,
            baseline_peak_p99_ns: base_peak,
            candidate_peak_p99_ns: cand_peak,
            peak_p99_rel_change: peak_rel,
            peak_p99_significantly_better: peak_better,
            peak_p99_significantly_worse: peak_worse,
            baseline_knee_rps: base_knee,
            candidate_knee_rps: cand_knee,
            knee_rel_change: knee_rel,
            knee_significantly_better: knee_better,
            knee_significantly_worse: knee_worse,
            low_load_equivalent: low_load_equiv,
            regimes: regime_summaries,
            failure_reasons: scen_failures,
        });
    }

    if min_valid_pairs == usize::MAX {
        min_valid_pairs = 0;
    }

    Ok(PairedCandidateEvaluation {
        candidate_id: candidate_id.to_owned(),
        knobs,
        min_valid_pairs,
        complete_shards: complete_shards.unwrap_or_default(),
        all_guards_passed,
        idle_cpu_guard_passed,
        any_significant_regression: any_sig_regression,
        any_significant_improvement: any_sig_improvement,
        scenarios,
        ranking_scores,
        failure_reasons: overall_failures,
        notes: eval_notes,
    })
}

type TrialPair<'a> = (&'a TrialRecord, &'a TrialRecord);

struct ShardConsensusMetric {
    mean_baseline: f64,
    mean_candidate: f64,
    relative_change: f64,
    significantly_better: bool,
    significantly_worse: bool,
    ranking_baseline: f64,
    ranking_candidate: f64,
}

fn group_pairs_by_shard<'a>(pairs: &[TrialPair<'a>]) -> BTreeMap<&'a str, Vec<TrialPair<'a>>> {
    let mut by_shard: BTreeMap<&'a str, Vec<TrialPair<'a>>> = BTreeMap::new();
    for &(b, c) in pairs {
        by_shard
            .entry(c.shard_id.as_str())
            .or_default()
            .push((b, c));
    }
    by_shard
}

fn median_f64(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        0.5 * (sorted[mid - 1] + sorted[mid])
    } else {
        sorted[mid]
    }
}

/// Exact one-sided binomial sign test (`H1: P(candidate < baseline) > 0.5`)
/// with `n >= 6` non-zero pairs and strictly negative median paired difference.
///
/// Complements parametric [`tost_non_inferior`] when a heavy-tailed single-trial
/// network outlier (e.g. one TCP RTO backoff amid 23/24 strictly improved pairs)
/// inflates sample variance without masking an overwhelming latency win.
fn paired_sign_test_significantly_lower(samples: &[PairedSample], alpha: f64) -> bool {
    let diffs: Vec<f64> = samples
        .iter()
        .map(|s| s.candidate - s.baseline)
        .filter(|d| d.is_finite())
        .collect();
    let nonzero: Vec<f64> = diffs.iter().copied().filter(|&d| d != 0.0).collect();
    let n = nonzero.len();
    if n < 6 || median_f64(&diffs) >= 0.0 {
        return false;
    }
    let k_lower = nonzero.iter().filter(|&&d| d < 0.0).count();
    if k_lower * 2 <= n {
        return false;
    }
    let mut ln_fact = vec![0.0f64; n + 1];
    for i in 1..=n {
        ln_fact[i] = ln_fact[i - 1] + (i as f64).ln();
    }
    let n_ln2 = (n as f64) * std::f64::consts::LN_2;
    let mut p_val = 0.0f64;
    for j in k_lower..=n {
        let ln_prob = ln_fact[n] - ln_fact[j] - ln_fact[n - j] - n_ln2;
        p_val += ln_prob.exp();
    }
    p_val < alpha
}

/// Returns `true` when a low-load TOST result either establishes two-sided
/// equivalence (`|diff| < margin`) OR establishes one-sided non-inferiority
/// (`p_upper < alpha` with `mean_diff < 0`, i.e. the candidate improved across
/// the `-margin` bound while staying proven below `+margin` at `1 - alpha`
/// confidence), OR passes an exact one-sided paired sign test over `n >= 6`
/// pairs when a single heavy-tailed outlier inflates variance.
///
/// Noisy non-equivalence (`p_upper >= alpha`), insufficient samples, and any
/// latency regression still fail closed. CPU-burning knobs like `busy_poll`
/// remain gated independently by the idle CPU/request guard (§6.2).
fn tost_non_inferior(res: &TostResult, samples: &[PairedSample], alpha: f64) -> bool {
    match res.verdict {
        TostVerdict::Equivalent => true,
        TostVerdict::NotEquivalent => {
            (res.p_upper < alpha && res.summary.as_ref().is_some_and(|s| s.mean_diff < 0.0))
                || paired_sign_test_significantly_lower(samples, alpha)
        }
        TostVerdict::InsufficientSamples => false,
    }
}

fn low_load_tost_passed(
    eq: &LatencyEquivalenceReport,
    p50_samples: &[PairedSample],
    p99_samples: &[PairedSample],
    alpha: f64,
) -> bool {
    tost_non_inferior(&eq.p50, p50_samples, alpha) && tost_non_inferior(&eq.p99, p99_samples, alpha)
}

fn check_low_load_shard_consensus(
    by_shard: &BTreeMap<&str, Vec<TrialPair<'_>>>,
    margin: &crate::harness_config::EquivalenceMarginConfig,
    alpha: f64,
    min_pairs: usize,
) -> Result<Option<String>, PipelineError> {
    let shard_count = by_shard.len();
    if shard_count < 2 {
        return Ok(None);
    }
    let mut in_margin_shards = 0usize;

    for spairs in by_shard.values() {
        let (base_p50, diff_p50, base_p99, diff_p99) = if spairs.len() >= 3 {
            let b50s: Vec<f64> = spairs
                .iter()
                .map(|(b, _)| b.latency.p50_ns as f64)
                .collect();
            let d50s: Vec<f64> = spairs
                .iter()
                .map(|(b, c)| c.latency.p50_ns as f64 - b.latency.p50_ns as f64)
                .collect();
            let b99s: Vec<f64> = spairs
                .iter()
                .map(|(b, _)| b.latency.p99_ns as f64)
                .collect();
            let d99s: Vec<f64> = spairs
                .iter()
                .map(|(b, c)| c.latency.p99_ns as f64 - b.latency.p99_ns as f64)
                .collect();
            (
                median_f64(&b50s),
                median_f64(&d50s),
                median_f64(&b99s),
                median_f64(&d99s),
            )
        } else {
            let b50 = mean_f64(spairs.iter().map(|(b, _)| b.latency.p50_ns as f64));
            let c50 = mean_f64(spairs.iter().map(|(_, c)| c.latency.p50_ns as f64));
            let b99 = mean_f64(spairs.iter().map(|(b, _)| b.latency.p99_ns as f64));
            let c99 = mean_f64(spairs.iter().map(|(_, c)| c.latency.p99_ns as f64));
            (b50, c50 - b50, b99, c99 - b99)
        };

        let m50 = margin.margin_ns(base_p50);
        let m99 = margin.margin_ns(base_p99);
        if diff_p50 <= m50 && diff_p99 <= m99 {
            in_margin_shards += 1;
        }
    }
    if in_margin_shards * 2 <= shard_count {
        return Ok(Some(format!(
            "only {in_margin_shards}/{shard_count} shards stayed within the low-load equivalence margin"
        )));
    }
    if shard_count >= 3 {
        let required_rem = min_pairs.max(2);
        for &drop_sid in by_shard.keys() {
            let rem: Vec<TrialPair<'_>> = by_shard
                .iter()
                .filter(|&(&sid, _)| sid != drop_sid)
                .flat_map(|(_, sp)| sp.iter().copied())
                .collect();
            if rem.len() < required_rem {
                return Ok(Some(format!(
                    "leave-one-shard-out TOST has insufficient remaining pairs after excluding shard `{drop_sid}` ({} < {required_rem})",
                    rem.len()
                )));
            }
            let rem_p50: Vec<PairedSample> = rem
                .iter()
                .enumerate()
                .map(|(i, (b, c))| {
                    PairedSample::new(
                        i,
                        c.ab_order.unwrap_or(AbOrder::Ab),
                        b.latency.p50_ns as f64,
                        c.latency.p50_ns as f64,
                    )
                })
                .collect();
            let rem_p99: Vec<PairedSample> = rem
                .iter()
                .enumerate()
                .map(|(i, (b, c))| {
                    PairedSample::new(
                        i,
                        c.ab_order.unwrap_or(AbOrder::Ab),
                        b.latency.p99_ns as f64,
                        c.latency.p99_ns as f64,
                    )
                })
                .collect();
            let eq = evaluate_latency_equivalence(&rem_p50, &rem_p99, margin, alpha, min_pairs)?;
            if !low_load_tost_passed(&eq, &rem_p50, &rem_p99, alpha) {
                return Ok(Some(format!(
                    "leave-one-shard-out TOST failed after excluding shard `{drop_sid}` (p50={:?}, p99={:?})",
                    eq.p50.verdict, eq.p99.verdict
                )));
            }
        }
    }
    Ok(None)
}

fn check_idle_cpu_shard_consensus(
    by_shard: &BTreeMap<&str, Vec<TrialPair<'_>>>,
    cpu_guard_idle: f64,
) -> Result<Option<String>, PipelineError> {
    let shard_count = by_shard.len();
    if shard_count < 2 {
        return Ok(None);
    }
    let mut passing_shards = 0usize;

    for spairs in by_shard.values() {
        let base_cpu: Vec<CpuRequestSample> = spairs
            .iter()
            .map(|(b, _)| CpuRequestSample {
                cpu_secs: b.server_cpu_secs,
                completed_requests: b.completed_requests,
            })
            .collect();
        let cand_cpu: Vec<CpuRequestSample> = spairs
            .iter()
            .map(|(_, c)| CpuRequestSample {
                cpu_secs: c.server_cpu_secs,
                completed_requests: c.completed_requests,
            })
            .collect();
        let rep = evaluate_idle_cpu_guard(&base_cpu, &cand_cpu, cpu_guard_idle)?;
        if matches!(rep.verdict, GuardVerdict::Pass) {
            passing_shards += 1;
        }
    }
    if passing_shards * 2 <= shard_count {
        return Ok(Some(format!(
            "only {passing_shards}/{shard_count} shards passed idle CPU/req guard (<= {cpu_guard_idle:.2}x)"
        )));
    }
    if shard_count >= 3 {
        for &drop_sid in by_shard.keys() {
            let rem_base: Vec<CpuRequestSample> = by_shard
                .iter()
                .filter(|&(&sid, _)| sid != drop_sid)
                .flat_map(|(_, sp)| sp.iter())
                .map(|(b, _)| CpuRequestSample {
                    cpu_secs: b.server_cpu_secs,
                    completed_requests: b.completed_requests,
                })
                .collect();
            let rem_cand: Vec<CpuRequestSample> = by_shard
                .iter()
                .filter(|&(&sid, _)| sid != drop_sid)
                .flat_map(|(_, sp)| sp.iter())
                .map(|(_, c)| CpuRequestSample {
                    cpu_secs: c.server_cpu_secs,
                    completed_requests: c.completed_requests,
                })
                .collect();
            let rep = evaluate_idle_cpu_guard(&rem_base, &rem_cand, cpu_guard_idle)?;
            match rep.verdict {
                GuardVerdict::Pass => {}
                GuardVerdict::Fail { reason } | GuardVerdict::Discard { reason } => {
                    return Ok(Some(format!(
                        "leave-one-shard-out idle CPU guard failed after excluding shard `{drop_sid}`: {reason}"
                    )));
                }
            }
        }
    }
    Ok(None)
}

fn check_overload_shard_consensus(
    by_shard: &BTreeMap<&str, Vec<TrialPair<'_>>>,
    max_error_rate: f64,
) -> Result<Option<String>, PipelineError> {
    let shard_count = by_shard.len();
    if shard_count < 2 {
        return Ok(None);
    }
    let mut passing_shards = 0usize;

    for spairs in by_shard.values() {
        let base_gp = mean_f64(spairs.iter().map(|(b, _)| b.goodput_rps));
        let cand_gp = mean_f64(spairs.iter().map(|(_, c)| c.goodput_rps));
        let cand_err = mean_f64(spairs.iter().map(|(_, c)| c.error_rate));
        let ov = evaluate_overload_guard(base_gp, cand_gp, cand_err, max_error_rate)?;
        if matches!(ov.verdict, GuardVerdict::Pass) {
            passing_shards += 1;
        }
    }
    if passing_shards * 2 <= shard_count {
        return Ok(Some(format!(
            "only {passing_shards}/{shard_count} shards passed overload guard"
        )));
    }
    if shard_count >= 3 {
        for &drop_sid in by_shard.keys() {
            let rem: Vec<TrialPair<'_>> = by_shard
                .iter()
                .filter(|&(&sid, _)| sid != drop_sid)
                .flat_map(|(_, sp)| sp.iter().copied())
                .collect();
            let base_gp = mean_f64(rem.iter().map(|(b, _)| b.goodput_rps));
            let cand_gp = mean_f64(rem.iter().map(|(_, c)| c.goodput_rps));
            let cand_err = mean_f64(rem.iter().map(|(_, c)| c.error_rate));
            let ov = evaluate_overload_guard(base_gp, cand_gp, cand_err, max_error_rate)?;
            match ov.verdict {
                GuardVerdict::Pass => {}
                GuardVerdict::Fail { reason } | GuardVerdict::Discard { reason } => {
                    return Ok(Some(format!(
                        "leave-one-shard-out overload guard failed after excluding shard `{drop_sid}`: {reason}"
                    )));
                }
            }
        }
    }
    Ok(None)
}

fn check_delta_complete(label: &str, delta: Option<&TransportCountersDelta>) -> Option<String> {
    match delta {
        None => Some(format!("{label}: missing transport counter delta")),
        Some(d)
            if !d.complete
                || !d.netns_verified
                || d.netns_mismatch
                || !d.missing_counters.is_empty()
                || !d.regressed_counters.is_empty()
                || !d.parse_errors.is_empty() =>
        {
            Some(format!(
                "{label}: incomplete transport counter delta (complete={}, netns_verified={}, netns_mismatch={}, missing={:?}, regressed={:?}, parse_errors={:?})",
                d.complete,
                d.netns_verified,
                d.netns_mismatch,
                d.missing_counters,
                d.regressed_counters,
                d.parse_errors
            ))
        }
        Some(_) => None,
    }
}

/// Evaluate the §6.2 network health guard on a slice of paired trials:
/// - Strict counter completeness and zero UDP buffer errors (`UdpRcvbufErrors`,
///   `UdpSndbufErrors`, `Udp6*`) in both `server` and `client` namespaces.
/// - On LAN scenarios (`is_lan == true`), verifies baseline counter
///   completeness and tests each endpoint's paired `TcpRetransSegs` deltas
///   with a one-sided paired t-test (`H1: E[cand - base] > 0` at `alpha`) when
///   `pairs.len() >= 2` (falling back to strict `cand > base` for a single
///   pair), so random zero-mean hypervisor RACK-TLP probes on `veth` do not
///   fail A/A runs while real retransmit regressions and forged-shard attacks
///   are rejected.
fn evaluate_pair_slice_network_health(
    scen: &str,
    is_lan: bool,
    pairs: &[TrialPair<'_>],
    alpha: f64,
) -> Option<String> {
    let cand_srv = aggregate_transport_deltas(pairs.iter().map(|(_, c)| c.server_netns.as_ref()));
    let cand_cli = aggregate_transport_deltas(pairs.iter().map(|(_, c)| c.client_netns.as_ref()));
    let base_srv = aggregate_transport_deltas(pairs.iter().map(|(b, _)| b.server_netns.as_ref()));
    let base_cli = aggregate_transport_deltas(pairs.iter().map(|(b, _)| b.client_netns.as_ref()));

    // 1. Strict candidate completeness and zero UDP buffer errors.
    let nh = evaluate_network_health_guard(&NetworkHealthInput {
        scenario: scen,
        is_lan: false,
        cross_check_policy: CrossCheckPolicy::ProbeOnly,
        candidate_server: cand_srv.as_ref(),
        candidate_client: cand_cli.as_ref(),
        baseline_server: base_srv.as_ref(),
        baseline_client: base_cli.as_ref(),
        server_cross_check: None,
        client_cross_check: None,
    });
    match nh.verdict {
        GuardVerdict::Pass => {}
        GuardVerdict::Fail { reason } | GuardVerdict::Discard { reason } => {
            return Some(reason);
        }
    }

    if !is_lan {
        return None;
    }

    // 2. Baseline completeness on LAN (fail closed).
    let mut discard_reasons = Vec::new();
    if let Some(r) = check_delta_complete("baseline.server", base_srv.as_ref()) {
        discard_reasons.push(r);
    }
    if let Some(r) = check_delta_complete("baseline.client", base_cli.as_ref()) {
        discard_reasons.push(r);
    }

    let mut violations = Vec::new();
    for (ns_label, get_ns) in [
        (
            "server",
            (|r: &TrialRecord| r.server_netns.as_ref())
                as fn(&TrialRecord) -> Option<&TransportCountersDelta>,
        ),
        ("client", |r: &TrialRecord| r.client_netns.as_ref()),
    ] {
        let mut base_sum = 0u64;
        let mut cand_sum = 0u64;
        let mut cand_out_segs = 0u64;
        let mut diffs = Vec::with_capacity(pairs.len());
        let mut missing = false;
        for &(b, c) in pairs {
            let Some(b_val) = get_ns(b).and_then(|d| d.deltas.get("TcpRetransSegs").copied())
            else {
                discard_reasons.push(format!("baseline.{ns_label}: missing TcpRetransSegs"));
                missing = true;
                break;
            };
            let Some(c_delta) = get_ns(c) else {
                discard_reasons.push(format!("candidate.{ns_label}: missing TcpRetransSegs"));
                missing = true;
                break;
            };
            let Some(c_val) = c_delta.deltas.get("TcpRetransSegs").copied() else {
                discard_reasons.push(format!("candidate.{ns_label}: missing TcpRetransSegs"));
                missing = true;
                break;
            };
            base_sum = base_sum.saturating_add(b_val);
            cand_sum = cand_sum.saturating_add(c_val);
            cand_out_segs = cand_out_segs
                .saturating_add(c_delta.deltas.get("TcpOutSegs").copied().unwrap_or(0));
            diffs.push((c_val as f64) - (b_val as f64));
        }
        if missing || cand_sum <= base_sum {
            continue;
        }
        if diffs.len() < 2 {
            violations.push(format!(
                "{ns_label}.TcpRetransSegs increased in LAN scenario `{scen}`: candidate={cand_sum} > baseline={base_sum}"
            ));
            continue;
        }
        let n = diffs.len();
        let mean = diffs.iter().sum::<f64>() / (n as f64);
        let var = diffs.iter().map(|d| (d - mean).powi(2)).sum::<f64>() / ((n - 1) as f64);
        let se = (var / (n as f64)).sqrt();
        let p_increase = if se == 0.0 {
            0.0
        } else {
            student_t_cdf(mean / se, n - 1)
                .map(|cdf| (1.0 - cdf).clamp(0.0, 1.0))
                .unwrap_or(0.0)
        };
        let excess_retrans = cand_sum - base_sum;
        let nontrivial_increase = if cand_out_segs > 0 {
            let excess_rate = (excess_retrans as f64) / (cand_out_segs as f64);
            mean >= 1.0 && excess_rate >= 0.001
        } else {
            mean >= 1.0
        };
        if p_increase < alpha && nontrivial_increase {
            violations.push(format!(
                "{ns_label}.TcpRetransSegs increased in LAN scenario `{scen}`: candidate={cand_sum} > baseline={base_sum} (paired p={p_increase:.4} < {alpha})"
            ));
        }
    }

    if !discard_reasons.is_empty() {
        return Some(discard_reasons.join("; "));
    }
    if !violations.is_empty() {
        return Some(violations.join("; "));
    }
    None
}

fn check_network_health_with_shard_consensus(
    scen: &str,
    is_lan: bool,
    pairs: &[TrialPair<'_>],
    by_shard: &BTreeMap<&str, Vec<TrialPair<'_>>>,
    alpha: f64,
) -> (u64, u64, Option<String>) {
    let cand_srv = aggregate_transport_deltas(pairs.iter().map(|(_, c)| c.server_netns.as_ref()));
    let cand_cli = aggregate_transport_deltas(pairs.iter().map(|(_, c)| c.client_netns.as_ref()));
    let base_srv = aggregate_transport_deltas(pairs.iter().map(|(b, _)| b.server_netns.as_ref()));
    let base_cli = aggregate_transport_deltas(pairs.iter().map(|(b, _)| b.client_netns.as_ref()));
    let base_udp_errs =
        count_udp_buf_errors(base_srv.as_ref()) + count_udp_buf_errors(base_cli.as_ref());
    let cand_udp_errs =
        count_udp_buf_errors(cand_srv.as_ref()) + count_udp_buf_errors(cand_cli.as_ref());

    if let Some(reason) = evaluate_pair_slice_network_health(scen, is_lan, pairs, alpha) {
        return (base_udp_errs, cand_udp_errs, Some(reason));
    }

    // Per-shard and leave-one-shard-out network health consensus prevents a
    // forged shard from inflating baseline TCP retransmits on LAN to mask
    // honest shards' retransmit regressions.
    let shard_count = by_shard.len();
    if shard_count >= 2 {
        let mut passing_shards = 0usize;
        let mut first_failure: Option<String> = None;
        for spairs in by_shard.values() {
            match evaluate_pair_slice_network_health(scen, is_lan, spairs, alpha) {
                None => passing_shards += 1,
                Some(reason) => {
                    if first_failure.is_none() {
                        first_failure = Some(reason);
                    }
                }
            }
        }
        if passing_shards * 2 <= shard_count {
            let detail = first_failure.unwrap_or_else(|| "network health guard failed".to_owned());
            return (
                base_udp_errs,
                cand_udp_errs,
                Some(format!(
                    "shard consensus failed ({passing_shards}/{shard_count} shards passed): {detail}"
                )),
            );
        }
    }
    if shard_count >= 3 {
        for &drop_sid in by_shard.keys() {
            let rem: Vec<TrialPair<'_>> = by_shard
                .iter()
                .filter(|&(&sid, _)| sid != drop_sid)
                .flat_map(|(_, sp)| sp.iter().copied())
                .collect();
            if let Some(reason) = evaluate_pair_slice_network_health(scen, is_lan, &rem, alpha) {
                return (
                    base_udp_errs,
                    cand_udp_errs,
                    Some(format!(
                        "leave-one-shard-out network health guard failed after excluding shard `{drop_sid}`: {reason}"
                    )),
                );
            }
        }
    }

    (base_udp_errs, cand_udp_errs, None)
}

fn evaluate_paired_metric_with_shard_consensus<F>(
    pairs: &[TrialPair<'_>],
    higher_is_better: bool,
    required_pairs: usize,
    alpha: f64,
    extract: F,
) -> Result<Option<ShardConsensusMetric>, PipelineError>
where
    F: Fn(&TrialRecord) -> f64,
{
    if pairs.len() < 2 {
        return Ok(None);
    }
    let samples: Vec<PairedSample> = pairs
        .iter()
        .enumerate()
        .map(|(i, (b, c))| {
            PairedSample::new(i, c.ab_order.unwrap_or(AbOrder::Ab), extract(b), extract(c))
        })
        .collect();
    let pooled = PairedSummary::from_samples(&samples, alpha)?;
    let enough_pairs = pairs.len() >= required_pairs;

    let by_shard = group_pairs_by_shard(pairs);
    let shard_count = by_shard.len();
    if shard_count <= 1 {
        let better = enough_pairs
            && if higher_is_better {
                pooled.significantly_higher()
            } else {
                pooled.significantly_lower()
            };
        let worse = enough_pairs
            && if higher_is_better {
                pooled.significantly_lower()
            } else {
                pooled.significantly_higher()
            };
        return Ok(Some(ShardConsensusMetric {
            mean_baseline: pooled.mean_baseline,
            mean_candidate: pooled.mean_candidate,
            relative_change: pooled.relative_change,
            significantly_better: better,
            significantly_worse: worse,
            ranking_baseline: pooled.mean_baseline,
            ranking_candidate: pooled.mean_candidate,
        }));
    }

    let mut shard_rels = Vec::with_capacity(shard_count);
    let mut shard_bases = Vec::with_capacity(shard_count);
    let mut improved_shards = 0usize;
    let mut worsened_shards = 0usize;
    let mut sig_worsened_shards = 0usize;

    for spairs in by_shard.values() {
        let base_s = mean_f64(spairs.iter().map(|(b, _)| extract(b)));
        let cand_s = mean_f64(spairs.iter().map(|(_, c)| extract(c)));
        let rel_s = if base_s > 0.0 {
            (cand_s - base_s) / base_s
        } else {
            0.0
        };
        shard_rels.push(rel_s);
        shard_bases.push(base_s);

        let is_better = if higher_is_better {
            cand_s > base_s
        } else {
            cand_s < base_s
        };
        let is_worse = if higher_is_better {
            cand_s < base_s
        } else {
            cand_s > base_s
        };
        if is_better {
            improved_shards += 1;
        }
        if is_worse {
            worsened_shards += 1;
        }

        if spairs.len() >= 2 {
            let s_samples: Vec<PairedSample> = spairs
                .iter()
                .enumerate()
                .map(|(i, (b, c))| {
                    PairedSample::new(i, c.ab_order.unwrap_or(AbOrder::Ab), extract(b), extract(c))
                })
                .collect();
            let s_summary = PairedSummary::from_samples(&s_samples, alpha)?;
            let s_worse = if higher_is_better {
                s_summary.significantly_lower()
            } else {
                s_summary.significantly_higher()
            };
            if s_worse {
                sig_worsened_shards += 1;
            }
        }
    }

    let median_rel = median_f64(&shard_rels);
    let median_base = median_f64(&shard_bases);
    let robust_cand = (median_base * (1.0 + median_rel)).max(0.0);

    let pooled_better = enough_pairs
        && if higher_is_better {
            pooled.significantly_higher()
        } else {
            pooled.significantly_lower()
        };
    let pooled_worse = enough_pairs
        && if higher_is_better {
            pooled.significantly_lower()
        } else {
            pooled.significantly_higher()
        };

    // Regression gate: triggers on pooled regression, strict-majority per-shard
    // significant regression, OR (when >= 3 shards and a strict majority moved
    // in the regressing direction) any leave-one-shard-out significant
    // regression (defeating single-shard mean-, scale-, and variance-poisoning).
    let mut sig_worse = pooled_worse;
    if enough_pairs && sig_worsened_shards * 2 > shard_count {
        sig_worse = true;
    }
    if enough_pairs && !sig_worse && shard_count >= 3 && worsened_shards * 2 > shard_count {
        for &drop_sid in by_shard.keys() {
            let rem_samples: Vec<PairedSample> = by_shard
                .iter()
                .filter(|&(&sid, _)| sid != drop_sid)
                .flat_map(|(_, sp)| sp.iter())
                .enumerate()
                .map(|(i, (b, c))| {
                    PairedSample::new(i, c.ab_order.unwrap_or(AbOrder::Ab), extract(b), extract(c))
                })
                .collect();
            if rem_samples.len() >= 2 {
                let rem_summary = PairedSummary::from_samples(&rem_samples, alpha)?;
                let rem_worse = if higher_is_better {
                    rem_summary.significantly_lower()
                } else {
                    rem_summary.significantly_higher()
                };
                if rem_worse {
                    sig_worse = true;
                    break;
                }
            }
        }
    }

    // Improvement gate: requires pooled significance, zero consensus regression,
    // strict-majority shard improvement with improving median effect, AND
    // (when >= 3 shards) leave-EVERY-shard-out significance with at least
    // `required_pairs.max(2)` remaining pairs so no single compromised shard
    // can supply either the statistical significance or the minimum pair count.
    let median_improving = if higher_is_better {
        median_rel > 0.0
    } else {
        median_rel < 0.0
    };
    let mut sig_better =
        pooled_better && !sig_worse && improved_shards * 2 > shard_count && median_improving;
    if sig_better && shard_count >= 3 {
        let min_rem_pairs = required_pairs.max(2);
        for &drop_sid in by_shard.keys() {
            let rem_samples: Vec<PairedSample> = by_shard
                .iter()
                .filter(|&(&sid, _)| sid != drop_sid)
                .flat_map(|(_, sp)| sp.iter())
                .enumerate()
                .map(|(i, (b, c))| {
                    PairedSample::new(i, c.ab_order.unwrap_or(AbOrder::Ab), extract(b), extract(c))
                })
                .collect();
            if rem_samples.len() < min_rem_pairs {
                sig_better = false;
                break;
            }
            let rem_summary = PairedSummary::from_samples(&rem_samples, alpha)?;
            let rem_better = if higher_is_better {
                rem_summary.significantly_higher()
            } else {
                rem_summary.significantly_lower()
            };
            if !rem_better {
                sig_better = false;
                break;
            }
        }
    }

    let (reported_base, reported_cand, reported_rel) = if shard_count >= 3 {
        (median_base, robust_cand, median_rel)
    } else {
        (
            pooled.mean_baseline,
            pooled.mean_candidate,
            pooled.relative_change,
        )
    };

    Ok(Some(ShardConsensusMetric {
        mean_baseline: reported_base,
        mean_candidate: reported_cand,
        relative_change: reported_rel,
        significantly_better: sig_better,
        significantly_worse: sig_worse,
        ranking_baseline: median_base,
        ranking_candidate: robust_cand,
    }))
}

fn resolve_profile_for_emit(
    profile: &Profile,
    fp: &HostFingerprint,
    opts: &EmitOptions,
) -> Result<tokio_tune::ResolvedProfile, PipelineError> {
    let mut effective_fp = fp.clone();
    if let Some(ref k) = opts.target_kernel {
        effective_fp.kernel = Some(k.clone());
        effective_fp.kernel_release = Some(k.to_string());
    }
    Ok(profile.resolve(&effective_fp)?)
}

fn build_sysctl_emit_options(
    opts: &EmitOptions,
    expected_connections: u64,
    worker_page_size: Option<u64>,
    searched: SearchedSysctls,
    classes: Vec<String>,
) -> SysctlEmitOptions {
    let mut s = SysctlEmitOptions::for_service(&opts.service);
    s.k8s_version = opts.k8s_version;
    s.target_kernel = opts.target_kernel.clone();
    s.expected_connections = expected_connections;
    s.target_page_size_bytes = worker_page_size.or(opts.host_caps.page_size_bytes);
    s.host_caps = opts.host_caps.clone();
    s.searched = searched;
    s.git_rev = opts.git_rev.clone();
    s.workflow_run = opts.workflow_run.clone();
    s.classes = classes;
    s
}

#[allow(clippy::too_many_arguments)]
fn check_profile_coherence(
    profile: &Profile,
    fp: &HostFingerprint,
    opts: &EmitOptions,
    expected_connections: u64,
    worker_page_size: Option<u64>,
    derived_overrides: DerivedOverrides,
    baseline: BaselineSysctls,
    searched: SearchedSysctls,
    keep_kernel_defaults: bool,
) -> Result<(Vec<String>, Vec<String>, SysctlPlan), PipelineError> {
    let resolved = resolve_profile_for_emit(profile, fp, opts)?;
    let mut s_opts = build_sysctl_emit_options(
        opts,
        expected_connections,
        worker_page_size,
        searched,
        vec![fp.class_id()],
    );
    s_opts.derived_overrides = derived_overrides;
    s_opts.baseline = baseline;
    s_opts.keep_kernel_defaults = keep_kernel_defaults;
    let sysctl_plan = plan_sysctls(&resolved, &s_opts)?;
    let errors: Vec<String> = sysctl_plan
        .coherence
        .errors
        .iter()
        .map(ToString::to_string)
        .collect();
    let warnings: Vec<String> = sysctl_plan
        .coherence
        .warnings
        .iter()
        .map(ToString::to_string)
        .collect();
    Ok((errors, warnings, sysctl_plan))
}

fn parse_u64_triple(raw: &str) -> Option<[u64; 3]> {
    let mut parts = raw.split_whitespace();
    let a = parts.next()?.parse::<u64>().ok()?;
    let b = parts.next()?.parse::<u64>().ok()?;
    let c = parts.next()?.parse::<u64>().ok()?;
    parts.next().is_none().then_some([a, b, c])
}

fn merge_max_u64(slot: &mut Option<u64>, val: u64) {
    *slot = Some(slot.map_or(val, |cur| cur.max(val)));
}

fn merge_max_triple(slot: &mut Option<[u64; 3]>, val: [u64; 3]) {
    *slot = Some(match *slot {
        Some(cur) => [cur[0].max(val[0]), cur[1].max(val[1]), cur[2].max(val[2])],
        None => val,
    });
}

fn extract_derived_sysctl_map(plan: &SysctlPlan) -> BTreeMap<String, String> {
    plan.entries
        .iter()
        .filter(|entry| entry.tier == SysctlTier::Derived)
        .map(|entry| (entry.key.clone(), entry.value.clone()))
        .collect()
}

fn merge_derived_max(acc: &mut DerivedOverrides, plan: &SysctlPlan, include_udp_mem: bool) {
    for entry in &plan.entries {
        match entry.key.as_str() {
            "net.core.rmem_max" => {
                if let Ok(v) = entry.value.trim().parse::<u64>() {
                    merge_max_u64(&mut acc.rmem_max, v);
                }
            }
            "net.core.wmem_max" => {
                if let Ok(v) = entry.value.trim().parse::<u64>() {
                    merge_max_u64(&mut acc.wmem_max, v);
                }
            }
            "net.core.optmem_max" => {
                if let Ok(v) = entry.value.trim().parse::<u64>() {
                    merge_max_u64(&mut acc.optmem_max, v);
                }
            }
            "net.ipv4.tcp_rmem" => {
                if let Some(t) = parse_u64_triple(&entry.value) {
                    merge_max_triple(&mut acc.tcp_rmem, t);
                }
            }
            "net.ipv4.tcp_wmem" => {
                if let Some(t) = parse_u64_triple(&entry.value) {
                    merge_max_triple(&mut acc.tcp_wmem, t);
                }
            }
            "net.ipv4.udp_mem" if include_udp_mem => {
                if let Some(t) = parse_u64_triple(&entry.value) {
                    merge_max_triple(&mut acc.udp_mem, t);
                }
            }
            _ => {}
        }
    }
}

fn parse_searched_u32(key: &str, val: &KnobValue) -> Result<u32, PipelineError> {
    match val {
        KnobValue::Int(i) => u32::try_from(*i).map_err(|_| PipelineError::InvalidInput {
            field: format!("sysctl.{key}"),
            reason: format!("sysctl value {i} out of u32 range"),
        }),
        _ => Err(PipelineError::InvalidInput {
            field: format!("sysctl.{key}"),
            reason: format!("expected non-negative integer for `{key}`, got {val:?}"),
        }),
    }
}

fn parse_searched_u8_flag(key: &str, val: &KnobValue) -> Result<u8, PipelineError> {
    match val {
        KnobValue::Int(i) => u8::try_from(*i).map_err(|_| PipelineError::InvalidInput {
            field: format!("sysctl.{key}"),
            reason: format!("sysctl value {i} out of u8 range"),
        }),
        KnobValue::Bool(b) => Ok(u8::from(*b)),
        _ => Err(PipelineError::InvalidInput {
            field: format!("sysctl.{key}"),
            reason: format!("expected boolean or 0/1 integer for `{key}`, got {val:?}"),
        }),
    }
}

/// Aggregate trial-level `tc -s qdisc show` packet-counter proofs across all
/// valid confirmation trials for a candidate (`docs/design.md` §7.2, §8).
///
/// Fails closed (`verified_active: false`, `observed_packets: Some(0)`) if:
/// - there are zero valid confirmation trials,
/// - ANY valid trial omits `server_qdisc` or `client_qdisc`,
/// - ANY valid trial reports `verified_active == false`, mismatched `qdisc`, or
///   `observed_packets == 0` on either `server_qdisc` or `client_qdisc`.
fn summarize_verified_qdisc_for_trials(
    expected_qdisc: &str,
    candidate_trials: &[&TrialRecord],
) -> VerifiedQdisc {
    let mut valid_count = 0usize;
    let mut all_verified = true;
    let mut total_server_packets = 0u64;
    let mut min_failed_packets = u64::MAX;

    for rec in candidate_trials {
        if !matches!(rec.status, TrialStatus::Valid) {
            continue;
        }
        valid_count += 1;
        match rec.server_qdisc.as_ref() {
            Some(srv)
                if srv.qdisc == expected_qdisc
                    && srv.verified_active
                    && srv.observed_packets > 0 =>
            {
                total_server_packets = total_server_packets.saturating_add(srv.observed_packets);
            }
            Some(srv) => {
                all_verified = false;
                min_failed_packets = min_failed_packets.min(srv.observed_packets);
            }
            None => {
                all_verified = false;
                min_failed_packets = 0;
            }
        }
        match rec.client_qdisc.as_ref() {
            Some(cli)
                if cli.qdisc == expected_qdisc
                    && cli.verified_active
                    && cli.observed_packets > 0 => {}
            Some(cli) => {
                all_verified = false;
                min_failed_packets = min_failed_packets.min(cli.observed_packets);
            }
            None => {
                all_verified = false;
                min_failed_packets = 0;
            }
        }
    }

    if valid_count > 0 && all_verified && total_server_packets > 0 {
        VerifiedQdisc {
            qdisc: expected_qdisc.to_owned(),
            verified_active: true,
            observed_packets: Some(total_server_packets),
        }
    } else {
        let obs = if valid_count == 0 || min_failed_packets == u64::MAX {
            0
        } else {
            min_failed_packets
        };
        VerifiedQdisc {
            qdisc: expected_qdisc.to_owned(),
            verified_active: false,
            observed_packets: Some(obs),
        }
    }
}

/// Compare ONLY the effective kernel sysctl values of two [`SearchedSysctls`]
/// bundles (ignoring packet counter totals and evidence/rejection comments) so
/// adopting classes with identical searched sysctls do not spuriously fork
/// duplicate `sysctl/99-<svc>.<class>.conf` files.
fn searched_sysctls_values_equal(a: &SearchedSysctls, b: &SearchedSysctls) -> bool {
    a.default_qdisc.as_ref().map(|q| q.qdisc.as_str())
        == b.default_qdisc.as_ref().map(|q| q.qdisc.as_str())
        && a.tcp_congestion_control == b.tcp_congestion_control
        && a.tcp_notsent_lowat == b.tcp_notsent_lowat
        && a.tcp_slow_start_after_idle == b.tcp_slow_start_after_idle
        && a.tcp_autocorking == b.tcp_autocorking
        && a.busy_poll == b.busy_poll
        && a.busy_read == b.busy_read
        && a.netdev_max_backlog == b.netdev_max_backlog
        && a.netdev_budget == b.netdev_budget
}

fn extract_busy_poll_rejected_reason(rejected: &[RejectedCandidateSummary]) -> Option<String> {
    for rej in rejected {
        let has_busy_poll = matches!(
            rej.knobs.get("sysctl.net.core.busy_poll"),
            Some(KnobValue::Int(v)) if *v > 0
        );
        let has_busy_read = matches!(
            rej.knobs.get("sysctl.net.core.busy_read"),
            Some(KnobValue::Int(v)) if *v > 0
        );
        if (has_busy_poll || has_busy_read)
            && let Some(reason) = rej
                .reasons
                .iter()
                .find(|r| r.to_ascii_lowercase().contains("cpu"))
        {
            return Some(reason.clone());
        }
    }
    None
}

fn format_searched_evidence_comment(cls: &ClassEmitReport) -> Option<String> {
    let mut parts = Vec::new();
    for scen in &cls.scenarios {
        if let Some(rel) = scen.peak_p99_rel_change
            && rel.is_finite()
        {
            let pct = rel * 100.0;
            let sign = if pct >= 0.0 { "+" } else { "" };
            let eq = if scen.low_load_equivalent {
                "low-load equivalent"
            } else {
                "low-load check failed"
            };
            parts.push(format!("{} peak p99 {sign}{pct:.1}% ({eq})", scen.scenario));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

fn parse_searched_sysctls_map(
    sysctls: &BTreeMap<String, KnobValue>,
    verified_qdisc: Option<&VerifiedQdisc>,
    cpu_guard_passed: Option<bool>,
    busy_poll_rejected_reason: Option<&str>,
    evidence_comment: Option<&str>,
) -> Result<SearchedSysctls, PipelineError> {
    let mut searched = SearchedSysctls {
        busy_poll_rejected_reason: busy_poll_rejected_reason.map(str::to_owned),
        ..SearchedSysctls::default()
    };
    if sysctls.is_empty() {
        return Ok(searched);
    }

    searched.evidence_comment = evidence_comment.map(str::to_owned);
    searched.cpu_guard_passed = cpu_guard_passed;
    for (key, val) in sysctls {
        match key.as_str() {
            "net.core.default_qdisc" => match val {
                KnobValue::String(q) => {
                    let proof = match verified_qdisc {
                        Some(vq) if vq.qdisc == *q => vq.clone(),
                        _ => VerifiedQdisc {
                            qdisc: q.clone(),
                            verified_active: false,
                            observed_packets: Some(0),
                        },
                    };
                    searched.default_qdisc = Some(proof);
                }
                _ => {
                    return Err(PipelineError::InvalidInput {
                        field: format!("sysctl.{key}"),
                        reason: format!("expected qdisc string for `{key}`, got {val:?}"),
                    });
                }
            },
            "net.ipv4.tcp_congestion_control" => match val {
                KnobValue::String(cc) => {
                    searched.tcp_congestion_control = Some(cc.clone());
                }
                _ => {
                    return Err(PipelineError::InvalidInput {
                        field: format!("sysctl.{key}"),
                        reason: format!(
                            "expected congestion-control string for `{key}`, got {val:?}"
                        ),
                    });
                }
            },
            "net.ipv4.tcp_notsent_lowat" => {
                searched.tcp_notsent_lowat = Some(parse_searched_u32(key, val)?);
            }
            "net.ipv4.tcp_slow_start_after_idle" => {
                searched.tcp_slow_start_after_idle = Some(parse_searched_u8_flag(key, val)?);
            }
            "net.ipv4.tcp_autocorking" => {
                searched.tcp_autocorking = Some(parse_searched_u8_flag(key, val)?);
            }
            "net.core.busy_poll" => {
                searched.busy_poll = Some(parse_searched_u32(key, val)?);
            }
            "net.core.busy_read" => {
                searched.busy_read = Some(parse_searched_u32(key, val)?);
            }
            "net.core.netdev_max_backlog" => {
                searched.netdev_max_backlog = Some(parse_searched_u32(key, val)?);
            }
            "net.core.netdev_budget" => {
                searched.netdev_budget = Some(parse_searched_u32(key, val)?);
            }
            other => {
                return Err(PipelineError::InvalidInput {
                    field: format!("sysctl.{other}"),
                    reason: format!(
                        "adopted sysctl `{other}` cannot be represented in companion sysctl bundle; refusing to drop it silently"
                    ),
                });
            }
        }
    }
    Ok(searched)
}

fn extract_searched_sysctls_by_class(
    adopted_by_class: &BTreeMap<String, (HostFingerprint, BTreeMap<String, KnobValue>)>,
    reports: &BTreeMap<String, ClassEmitReport>,
    class_qdisc_proofs: &BTreeMap<String, VerifiedQdisc>,
    class_cpu_guard_passed: &BTreeMap<String, bool>,
    promote_shared_to_base: bool,
) -> Result<(SearchedSysctls, BTreeMap<String, SearchedSysctls>), PipelineError> {
    // Record rejected busy_poll / busy_read reason per class (and globally for
    // the shared base bundle) from both explore/fit and confirm rejections.
    let mut global_busy_poll_rejected_reason = None;
    let mut per_class_busy_poll_rejected: BTreeMap<String, String> = BTreeMap::new();
    for (host_class, cls) in reports {
        if let Some(reason) = extract_busy_poll_rejected_reason(&cls.rejected) {
            if global_busy_poll_rejected_reason.is_none() {
                global_busy_poll_rejected_reason = Some(reason.clone());
            }
            per_class_busy_poll_rejected.insert(host_class.clone(), reason);
        }
    }

    let mut per_class_raw: BTreeMap<String, BTreeMap<String, KnobValue>> = BTreeMap::new();
    let mut per_class_searched = BTreeMap::new();
    let mut all_sys_keys = BTreeSet::new();
    for (host_class, (_, knobs)) in adopted_by_class {
        let mut class_sys = BTreeMap::new();
        for (k, v) in knobs {
            if let Some(sk) = k.strip_prefix("sysctl.") {
                all_sys_keys.insert(sk.to_owned());
                class_sys.insert(sk.to_owned(), v.clone());
            }
        }
        let cls_bp_reason = per_class_busy_poll_rejected
            .get(host_class)
            .map(String::as_str)
            .or(global_busy_poll_rejected_reason.as_deref());
        let cls_evidence = reports
            .get(host_class)
            .and_then(format_searched_evidence_comment);
        let parsed = parse_searched_sysctls_map(
            &class_sys,
            class_qdisc_proofs.get(host_class),
            class_cpu_guard_passed.get(host_class).copied(),
            cls_bp_reason,
            cls_evidence.as_deref(),
        )?;
        per_class_raw.insert(host_class.clone(), class_sys);
        per_class_searched.insert(host_class.clone(), parsed);
    }

    // Only promote identical sysctls into the shared base `99-<svc>.conf` when
    // every observed class adopted with full coverage and no planned shard is
    // missing.
    let mut shared_raw: BTreeMap<String, KnobValue> = BTreeMap::new();
    if promote_shared_to_base && !per_class_raw.is_empty() {
        for sk in &all_sys_keys {
            let mut uniq = BTreeSet::new();
            let mut sample = None;
            let mut all_present = true;
            for sys_map in per_class_raw.values() {
                if let Some(v) = sys_map.get(sk) {
                    uniq.insert(serde_json::to_string(v).unwrap_or_default());
                    sample = Some(v.clone());
                } else {
                    all_present = false;
                }
            }
            if all_present
                && uniq.len() == 1
                && let Some(v) = sample
            {
                shared_raw.insert(sk.clone(), v);
            }
        }
    }

    let shared_qdisc_proof = match shared_raw.get("net.core.default_qdisc") {
        Some(KnobValue::String(q)) => {
            let mut all_ok = !adopted_by_class.is_empty();
            let mut total_packets = 0u64;
            for host_class in adopted_by_class.keys() {
                match class_qdisc_proofs.get(host_class) {
                    Some(vq)
                        if vq.qdisc == *q
                            && vq.verified_active
                            && vq.observed_packets.is_some_and(|p| p > 0) =>
                    {
                        total_packets =
                            total_packets.saturating_add(vq.observed_packets.unwrap_or(0));
                    }
                    _ => {
                        all_ok = false;
                    }
                }
            }
            Some(VerifiedQdisc {
                qdisc: q.clone(),
                verified_active: all_ok && total_packets > 0,
                observed_packets: Some(if all_ok { total_packets } else { 0 }),
            })
        }
        _ => None,
    };

    let shared_cpu_guard = if adopted_by_class.is_empty() {
        None
    } else {
        Some(
            adopted_by_class
                .keys()
                .all(|c| class_cpu_guard_passed.get(c).copied() == Some(true)),
        )
    };
    let shared_evidence = adopted_by_class
        .keys()
        .next()
        .and_then(|c| reports.get(c))
        .and_then(format_searched_evidence_comment);

    let shared_searched = parse_searched_sysctls_map(
        &shared_raw,
        shared_qdisc_proof.as_ref(),
        shared_cpu_guard,
        global_busy_poll_rejected_reason.as_deref(),
        shared_evidence.as_deref(),
    )?;
    Ok((shared_searched, per_class_searched))
}

// ============================================================================
// Shared ingestion, shard cross-checking, and report rendering helpers
// ============================================================================

fn collect_jsonl_inputs(
    dir: Option<&Path>,
    explicit_files: &[PathBuf],
    prefix: &str,
) -> Result<Vec<PathBuf>, PipelineError> {
    let mut set = BTreeSet::new();
    if let Some(d) = dir {
        let entries = fs::read_dir(d).map_err(|source| PipelineError::Io {
            path: d.to_path_buf(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| PipelineError::Io {
                path: d.to_path_buf(),
                source,
            })?;
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.starts_with(prefix)
                && name.ends_with(".jsonl")
            {
                set.insert(path);
            }
        }
    }
    for f in explicit_files {
        set.insert(f.clone());
    }
    Ok(set.into_iter().collect())
}

/// Derive the Tier-1 kernel buffer sysctl ceilings (`net.core.rmem_max`,
/// `net.core.wmem_max`, `net.ipv4.tcp_rmem`, `net.ipv4.tcp_wmem`,
/// `net.ipv4.udp_mem`, `net.core.optmem_max`) and Tier-3 curated baseline
/// sysctls (`net.core.somaxconn`, `net.ipv4.tcp_max_syn_backlog`,
/// `net.ipv4.ip_local_port_range`, `net.ipv4.tcp_fastopen`,
/// `net.ipv4.tcp_mtu_probing`, `net.core.netdev_max_backlog`) emitted for
/// `profile` on `host_fp` via [`plan_sysctls`], overlaid with any candidate
/// `searched_sysctls`.
///
/// Applying these derived and baseline settings transactionally alongside
/// searched sysctls ensures `explore`, `confirm`, and `verify` measure the
/// exact kernel configuration that `emit` publishes in `sysctl/99-<svc>.conf`
/// (§7.1, §8).
pub fn derive_trial_sysctls_for_profile(
    profile: &Profile,
    host_fp: &HostFingerprint,
    page_size_bytes: Option<u64>,
    expected_connections: u64,
    searched_sysctls: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, PipelineError> {
    if expected_connections == 0 {
        return Err(PipelineError::InvalidInput {
            field: "expected_connections".to_owned(),
            reason: "expected_connections must be >= 1".to_owned(),
        });
    }
    let resolved = profile.resolve(host_fp)?;
    let mut sysctl_opts = SysctlEmitOptions::for_service("trial");
    sysctl_opts.expected_connections = expected_connections;
    if let Some(ps) = page_size_bytes {
        sysctl_opts.target_page_size_bytes = Some(ps);
    }
    let sysctl_plan = plan_sysctls(&resolved, &sysctl_opts)?;
    if !sysctl_plan.coherence.errors.is_empty() {
        let reasons: Vec<String> = sysctl_plan
            .coherence
            .errors
            .iter()
            .map(ToString::to_string)
            .collect();
        return Err(PipelineError::InvalidInput {
            field: "sysctl.derived".to_owned(),
            reason: format!(
                "failed to derive coherent kernel sysctls for trial: {}",
                reasons.join("; ")
            ),
        });
    }
    let mut merged = BTreeMap::new();
    for entry in sysctl_plan.entries {
        if matches!(entry.tier, SysctlTier::Derived | SysctlTier::Baseline) {
            merged.insert(entry.key, entry.value);
        }
    }
    for (k, v) in searched_sysctls {
        merged.insert(k.clone(), v.clone());
    }
    Ok(merged)
}

/// Validate §7.2 coherence for a committed bundle in `verify` mode and return
/// ONLY the sysctls explicitly parsed from the committed companion `.conf`
/// verbatim, so partial or absent companions never silently inject uncommitted
/// Tier-1 derived or Tier-3 baseline kernel changes during verification.
fn committed_trial_sysctls_for_verify(
    profile: &Profile,
    host_fp: &HostFingerprint,
    page_size_bytes: Option<u64>,
    expected_connections: u64,
    committed: &CommittedSearchedSysctls,
) -> Result<BTreeMap<String, String>, PipelineError> {
    if expected_connections == 0 {
        return Err(PipelineError::InvalidInput {
            field: "expected_connections".to_owned(),
            reason: "expected_connections must be >= 1".to_owned(),
        });
    }
    let resolved = profile.resolve(host_fp)?;
    if committed.keep_kernel_defaults {
        return Ok(BTreeMap::new());
    }
    let mut sysctl_opts = SysctlEmitOptions::for_service("trial");
    sysctl_opts.expected_connections = expected_connections;
    sysctl_opts.derived_overrides = committed.derived_overrides.clone();
    sysctl_opts.baseline = committed.baseline.clone();
    if let Some(ps) = page_size_bytes {
        sysctl_opts.target_page_size_bytes = Some(ps);
    }
    let sysctl_plan = plan_sysctls(&resolved, &sysctl_opts)?;
    if !sysctl_plan.coherence.errors.is_empty() {
        let reasons: Vec<String> = sysctl_plan
            .coherence
            .errors
            .iter()
            .map(ToString::to_string)
            .collect();
        return Err(PipelineError::InvalidInput {
            field: "sysctl.derived".to_owned(),
            reason: format!(
                "committed sysctl companion failed coherence checks for trial: {}",
                reasons.join("; ")
            ),
        });
    }
    Ok(committed.trial_sysctls.clone())
}

/// Validate that `(shard, runner_arch)` corresponds to a planned shard in
/// `expected_shards` and, when `out_path` is provided, that its filename
/// matches the canonical `expected_file` required by `fit` / `emit` BEFORE
/// provisioning or executing expensive trials.
pub fn validate_shard_output_path(
    stage: &str,
    shard: usize,
    runner_arch: &str,
    expected_shards: &[ExpectedShard],
    out_path: Option<&Path>,
) -> Result<String, PipelineError> {
    let norm_arch = normalize_runner_arch(runner_arch);
    let shard_id = canonical_shard_id(shard, &norm_arch);
    let expected_file = expected_shards
        .iter()
        .find(|e| e.shard == shard && e.arch == norm_arch)
        .map(|e| e.expected_file.as_str());

    if let Some(path) = out_path {
        let Some(expected_name) = expected_file else {
            let planned: Vec<&str> = expected_shards
                .iter()
                .map(|e| e.expected_file.as_str())
                .collect();
            return Err(PipelineError::InvalidInput {
                field: "out".to_owned(),
                reason: format!(
                    "`{stage}` shard `{shard_id}` is not in plan.json expected shards (planned files: {})",
                    planned.join(", ")
                ),
            });
        };
        let actual_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if actual_name != expected_name {
            return Err(PipelineError::InvalidInput {
                field: "out".to_owned(),
                reason: format!(
                    "`{stage} --out` filename `{actual_name}` must match the canonical planned filename `{expected_name}` for shard `{shard_id}` (for example, `{}`)",
                    path.with_file_name(expected_name).display()
                ),
            });
        }
    }
    Ok(shard_id)
}

fn verify_fit_candidates_against_plan(
    fit: &FitResult,
    plan: &PlanManifest,
) -> Result<(), PipelineError> {
    let mut planned: BTreeMap<&str, &BTreeMap<String, KnobValue>> = BTreeMap::new();
    for shard in &plan.explore_shards {
        for cand in &shard.candidates {
            planned.insert(cand.candidate_id.as_str(), &cand.knobs);
        }
    }
    let check_spec = |spec: &CandidateSpec, context: &str| -> Result<(), PipelineError> {
        let Some(&expected_knobs) = planned.get(spec.candidate_id.as_str()) else {
            return Err(PipelineError::Integrity {
                reason: format!(
                    "fit.json {context} references unplanned candidate `{}` absent from plan.json",
                    spec.candidate_id
                ),
            });
        };
        if spec.knobs != *expected_knobs {
            return Err(PipelineError::Integrity {
                reason: format!(
                    "fit.json {context} candidate `{}` has knobs that differ from plan.json",
                    spec.candidate_id
                ),
            });
        }
        Ok(())
    };
    for (host_class, cls) in &fit.per_class {
        for item in &cls.top_k {
            check_spec(&item.candidate, &format!("per_class[{host_class}].top_k"))?;
        }
    }
    for spec in &fit.global_top_k {
        check_spec(spec, "global_top_k")?;
    }
    Ok(())
}

type IngestedShardRecords = (Vec<(usize, TrialRecord)>, BTreeSet<String>);

fn ingest_and_verify_records(
    files: &[PathBuf],
    expected_run_id: &str,
    expected_shards: &[ExpectedShard],
    expected_scenarios: &[String],
) -> Result<IngestedShardRecords, PipelineError> {
    let expected_by_file: BTreeMap<&str, &ExpectedShard> = expected_shards
        .iter()
        .map(|exp| (exp.expected_file.as_str(), exp))
        .collect();
    let allowed_scenarios: BTreeSet<&str> = expected_scenarios.iter().map(String::as_str).collect();
    let mut seen_files: BTreeSet<&str> = BTreeSet::new();
    let mut records = Vec::new();
    let mut observed_shard_ids = BTreeSet::new();

    for path in files {
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            return Err(PipelineError::Integrity {
                reason: format!(
                    "shard artifact path `{}` has no valid UTF-8 filename",
                    path.display()
                ),
            });
        };
        let Some(&exp) = expected_by_file.get(file_name) else {
            return Err(PipelineError::Integrity {
                reason: format!(
                    "unexpected shard artifact `{file_name}` is not in plan.json expected shards"
                ),
            });
        };
        if !seen_files.insert(file_name) {
            return Err(PipelineError::Integrity {
                reason: format!("duplicate shard artifact `{file_name}` supplied"),
            });
        }

        let file_recs = read_trials_jsonl(path)?;
        let mut shard_fp: Option<HostFingerprint> = None;
        let mut shard_page_size: Option<u64> = None;
        for rec in file_recs {
            if rec.run_id != expected_run_id {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "record in {} has run_id `{}` != expected plan run_id `{expected_run_id}`",
                        path.display(),
                        rec.run_id
                    ),
                });
            }
            if rec.shard_id != exp.shard_id {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "record in {} has shard_id `{}` != expected shard_id `{}` for `{file_name}`",
                        path.display(),
                        rec.shard_id,
                        exp.shard_id
                    ),
                });
            }
            let rec_arch = normalize_runner_arch(&rec.host_fingerprint.arch);
            if rec_arch != exp.arch {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "record in {} has host_fingerprint.arch `{}` ({rec_arch}) != expected shard arch `{}`",
                        path.display(),
                        rec.host_fingerprint.arch,
                        exp.arch
                    ),
                });
            }
            let derived_class = rec.host_fingerprint.class_id();
            if rec.host_class != derived_class {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "record in {} has host_class `{}` != fingerprint class_id `{derived_class}`",
                        path.display(),
                        rec.host_class
                    ),
                });
            }
            if let Some(ref first_fp) = shard_fp {
                if rec.host_fingerprint != *first_fp {
                    return Err(PipelineError::Integrity {
                        reason: format!(
                            "shard artifact {} mixes multiple host fingerprints (`{}` vs `{}`)",
                            path.display(),
                            first_fp.class_id(),
                            derived_class
                        ),
                    });
                }
            } else {
                shard_fp = Some(rec.host_fingerprint.clone());
            }
            if let Some(ps) = rec.host_page_size_bytes {
                if let Some(first_ps) = shard_page_size {
                    if ps != first_ps {
                        return Err(PipelineError::Integrity {
                            reason: format!(
                                "shard artifact {} mixes multiple worker kernel page sizes ({first_ps} vs {ps} bytes)",
                                path.display(),
                            ),
                        });
                    }
                } else {
                    shard_page_size = Some(ps);
                }
            }
            if !allowed_scenarios.contains(rec.scenario.as_str()) {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "record in {} references unplanned scenario `{}`",
                        path.display(),
                        rec.scenario
                    ),
                });
            }
            observed_shard_ids.insert(exp.shard_id.clone());
            records.push((exp.shard, rec));
        }
    }
    Ok((records, observed_shard_ids))
}

fn cross_check_expected_shards(
    expected: &[ExpectedShard],
    observed_shard_ids: &BTreeSet<String>,
) -> Vec<MissingShard> {
    let mut missing = Vec::new();
    for exp in expected {
        if !observed_shard_ids.contains(&exp.shard_id) {
            missing.push(MissingShard {
                shard: exp.shard,
                runner: exp.runner.clone(),
                arch: exp.arch.clone(),
                shard_id: exp.shard_id.clone(),
                expected_file: exp.expected_file.clone(),
            });
        }
    }
    missing
}

fn aggregate_transport_deltas<'a, I>(deltas: I) -> Option<TransportCountersDelta>
where
    I: Iterator<Item = Option<&'a TransportCountersDelta>>,
{
    let mut combined: Option<TransportCountersDelta> = None;
    for item in deltas {
        let delta = item?;
        match combined.as_mut() {
            None => combined = Some(delta.clone()),
            Some(acc) => {
                acc.complete &= delta.complete;
                acc.netns_verified &= delta.netns_verified;
                acc.netns_mismatch |= delta.netns_mismatch;
                for m in &delta.missing_counters {
                    if !acc.missing_counters.contains(m) {
                        acc.missing_counters.push(m.clone());
                    }
                }
                for r in &delta.regressed_counters {
                    if !acc.regressed_counters.contains(r) {
                        acc.regressed_counters.push(r.clone());
                    }
                }
                for e in &delta.parse_errors {
                    if !acc.parse_errors.contains(e) {
                        acc.parse_errors.push(e.clone());
                    }
                }
                for (k, &v) in &delta.deltas {
                    acc.deltas
                        .entry(k.clone())
                        .and_modify(|cur| *cur = cur.saturating_add(v))
                        .or_insert(v);
                }
            }
        }
    }
    combined
}

fn count_udp_buf_errors(delta: Option<&TransportCountersDelta>) -> u64 {
    let Some(d) = delta else {
        return 0;
    };
    [
        "UdpRcvbufErrors",
        "UdpSndbufErrors",
        "Udp6RcvbufErrors",
        "Udp6SndbufErrors",
    ]
    .iter()
    .filter_map(|k| d.deltas.get(*k))
    .copied()
    .fold(0u64, u64::saturating_add)
}

fn mean_f64<I: Iterator<Item = f64>>(iter: I) -> f64 {
    let mut sum = 0.0f64;
    let mut n = 0usize;
    for v in iter {
        sum += v;
        n += 1;
    }
    if n == 0 { 0.0 } else { sum / (n as f64) }
}

/// Render a human-readable Markdown `report.md` summarizing an [`EmitReport`]
/// (per-class verdicts with Peak p99 and Knee rps deltas, per-regime `<details>`
/// tables, top knob effects, missing shards, coverage gaps, rejected candidates,
/// and §9.5 transferability caveats).
#[must_use]
pub fn render_emit_report_md(report: &EmitReport) -> String {
    crate::pipeline::summary::render_report_summary_md(
        report,
        &crate::pipeline::summary::ReportSummaryOptions::default(),
    )
}

fn render_bundle_host_notes_md(
    base_bundle: &EmittedSysctlBundle,
    service: &str,
    class_bundles: &[(String, EmittedSysctlBundle)],
) -> String {
    use std::fmt::Write as _;

    if class_bundles.is_empty() {
        return base_bundle.host_notes_md.clone();
    }

    let note_banner = if base_bundle.plan.entries.is_empty() {
        format!(
            "> **Class-specific companions required:** The base `sysctl/99-{service}.conf` preserves untouched OS kernel defaults for non-adopting or unmeasured host classes. For any adopting host class listed in **Host-class companion deployment** below, follow that class's install and live-qdisc commands **instead of** the base commands.\n\n"
        )
    } else {
        format!(
            "> **Class-specific companions present:** On hosts matching any class listed in **Host-class companion deployment** below, follow that class's install and live-qdisc commands **instead of** the base `sysctl/99-{service}.conf` commands.\n\n"
        )
    };

    let heading = "## 1. Applying `sysctl/99-<svc>.conf` and live qdisc\n\n";
    let mut out = if let Some(idx) = base_bundle.host_notes_md.find(heading) {
        let insert_at = idx + heading.len();
        let mut s =
            String::with_capacity(base_bundle.host_notes_md.len() + note_banner.len() + 512);
        s.push_str(&base_bundle.host_notes_md[..insert_at]);
        s.push_str(&note_banner);
        s.push_str(&base_bundle.host_notes_md[insert_at..]);
        s
    } else {
        let mut s = base_bundle.host_notes_md.clone();
        s.push('\n');
        s.push_str(&note_banner);
        s
    };

    out.push_str("\n## Host-class companion deployment\n\n");
    out.push_str(
        "Identify the target host's class with `cargo tokio-tune explain` (or match the class ID below), then install and load the matching class companion instead of the base file:\n\n",
    );
    for (host_class, cls_bundle) in class_bundles {
        let _ = writeln!(out, "### Host class `{host_class}`\n");
        out.push_str("```bash\n");
        let _ = writeln!(
            out,
            "sudo install -m 0644 sysctl/99-{service}.{host_class}.conf /etc/sysctl.d/99-{service}.conf"
        );
        let _ = writeln!(out, "sudo sysctl --load=/etc/sysctl.d/99-{service}.conf");
        if let Some(qdisc_entry) = cls_bundle
            .plan
            .entries
            .iter()
            .find(|e| e.key == "net.core.default_qdisc")
        {
            out.push_str(
                "# `default_qdisc` only takes effect on newly initialized interfaces; replace on live NICs:\n",
            );
            let _ = writeln!(
                out,
                "sudo tc qdisc replace dev <nic> root {}",
                qdisc_entry.value
            );
            out.push_str("tc -s qdisc show dev <nic>\n");
        }
        out.push_str("```\n\n");

        let mut k8s_overrides = Vec::new();
        if cls_bundle.k8s_sysctls_yaml != base_bundle.k8s_sysctls_yaml {
            k8s_overrides.push(format!("`k8s-sysctls.{host_class}.yaml`"));
        }
        if cls_bundle.k8s_unsafe_sysctls_yaml.as_deref()
            != base_bundle.k8s_unsafe_sysctls_yaml.as_deref()
            && cls_bundle.k8s_unsafe_sysctls_yaml.is_some()
        {
            k8s_overrides.push(format!("`k8s-unsafe-sysctls.{host_class}.yaml`"));
        }
        if cls_bundle.k8s_node_sysctls_yaml.as_deref()
            != base_bundle.k8s_node_sysctls_yaml.as_deref()
            && cls_bundle.k8s_node_sysctls_yaml.is_some()
        {
            k8s_overrides.push(format!("`k8s-node-sysctls.{host_class}.yaml`"));
        }
        if !k8s_overrides.is_empty() {
            let _ = writeln!(
                out,
                "- **Kubernetes manifests for `{host_class}`:** {}\n",
                k8s_overrides.join(", ")
            );
        }
    }

    out
}
