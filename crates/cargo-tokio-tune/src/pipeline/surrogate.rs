//! Mixed-space surrogate modeling (TPE + Gaussian Process), batch proposal
//! generation, and variance-based (fANOVA / Sobol main-effect) knob importance
//! attribution (`docs/design.md` §6.1, §9.6; Phase 4 P4.1).
//!
//! Pure Rust with `#![forbid(unsafe_code)]`, deterministic seeding, and zero
//! external linear-algebra dependencies. Supports mixed log-continuous,
//! linear-continuous, and categorical `[space.*]` search dimensions.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::harness_config::{KnobDomain, KnobValue, RangeDomain, SearchSpaceConfig};
use crate::pipeline::sobol::{
    SearchDimension, SobolGenerator, flatten_search_space, map_unit_to_knob,
};
use crate::pipeline::{CandidateSpec, PipelineError};

/// Surrogate modeling strategy used by `fit` and iterative search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurrogateKind {
    /// Tree-structured Parzen Estimator (1D truncated Gaussian KDEs for
    /// continuous/log knobs + Dirichlet-smoothed categorical pmfs).
    Tpe,
    /// Exact mixed-kernel Gaussian Process (ARD Matérn-5/2 continuous +
    /// Hamming exponential categorical) with Expected Improvement acquisition.
    GaussianProcess,
    /// Hybrid default: combines exact GP Expected Improvement (when
    /// `4 <= N <= 128`) with TPE density-ratio scoring and TPE local candidate
    /// pool generation, scaling seamlessly to pure TPE for larger `N`.
    #[default]
    Hybrid,
}

impl std::fmt::Display for SurrogateKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tpe => f.write_str("tpe"),
            Self::GaussianProcess => f.write_str("gaussian_process"),
            Self::Hybrid => f.write_str("hybrid"),
        }
    }
}

impl std::str::FromStr for SurrogateKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tpe" => Ok(Self::Tpe),
            "gp" | "gaussian_process" | "gaussian-process" => Ok(Self::GaussianProcess),
            "hybrid" | "auto" => Ok(Self::Hybrid),
            other => Err(format!(
                "invalid surrogate model `{other}` (expected `hybrid`, `tpe`, or `gp`)"
            )),
        }
    }
}

/// Configuration for surrogate fitting, proposal generation, and sensitivity
/// analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurrogateConfig {
    /// Surrogate model family (default [`SurrogateKind::Hybrid`]).
    #[serde(default)]
    pub kind: SurrogateKind,
    /// Number of novel surrogate proposals to emit per host class / globally.
    #[serde(default = "default_num_proposals")]
    pub num_proposals: usize,
    /// Deterministic PRNG/Sobol seed used for proposal pools and fANOVA grids.
    #[serde(default = "default_surrogate_seed")]
    pub seed: u64,
    /// Top quantile fraction `gamma` for TPE good/bad split (default `0.25`).
    #[serde(default = "default_tpe_gamma")]
    pub tpe_gamma: f64,
    /// Exploration bonus `xi` (in standard-deviation units) for GP EI.
    #[serde(default = "default_gp_xi")]
    pub gp_xi: f64,
}

const fn default_num_proposals() -> usize {
    4
}

const fn default_surrogate_seed() -> u64 {
    0x51A7_9EED_0000_0001
}

const fn default_tpe_gamma() -> f64 {
    0.25
}

const fn default_gp_xi() -> f64 {
    0.01
}

impl Default for SurrogateConfig {
    fn default() -> Self {
        Self {
            kind: SurrogateKind::Hybrid,
            num_proposals: default_num_proposals(),
            seed: default_surrogate_seed(),
            tpe_gamma: default_tpe_gamma(),
            gp_xi: default_gp_xi(),
        }
    }
}

/// One observed candidate evaluation fed into the surrogate and sensitivity
/// analyzer.
#[derive(Debug, Clone, PartialEq)]
pub struct SurrogateObservation {
    /// Candidate knob assignment.
    pub knobs: BTreeMap<String, KnobValue>,
    /// Scalar objective loss (lower is better; e.g. normalized peak p99 ratio
    /// or minimax regret). May be non-finite if a candidate was pruned before
    /// reaching `Peak`.
    pub loss: f64,
    /// `true` if all §6.2 guards passed during exploration. Guard-failing
    /// candidates are retained with a finite penalty so the surrogate learns to
    /// steer away from infeasible regions (such as `busy_poll=50`).
    pub guards_passed: bool,
}

/// Surrogate-proposed candidate refinement emitted by `fit` and consumable by
/// follow-up `plan --from-fit` rounds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurrogateProposal {
    /// Proposed candidate specification (validated strictly against `[space.*]`).
    pub candidate: CandidateSpec,
    /// Surrogate-predicted objective loss (lower is better), when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicted_loss: Option<f64>,
    /// Surrogate posterior uncertainty (std dev), when available from GP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicted_std: Option<f64>,
    /// Acquisition function score used to rank proposals (higher is better).
    pub acquisition_score: f64,
    /// Surrogate model that ranked this proposal.
    pub model: SurrogateKind,
}

/// Variance-based (fANOVA / Sobol first-order) sensitivity attribution for one
/// searchable knob (`docs/design.md` §9.6 "Top knob effects").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnobImportance {
    /// Canonical flat knob key (e.g. `"quinn.public.receive_window"`).
    pub knob: String,
    /// Normalized first-order variance share in `[0.0, 1.0]` across searchable
    /// knobs (`Var(E[Y | X_k]) / sum_j Var(E[Y | X_j])`).
    pub variance_fraction: f64,
    /// Marginal response span `max_level E[Y | X_k] - min_level E[Y | X_k]` in
    /// objective loss units.
    pub effect_span: f64,
    /// Best marginal knob setting observed or predicted by the surrogate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_value: Option<KnobValue>,
    /// Number of observations contributing to this knob's estimate.
    pub sample_count: usize,
}

/// Closed-loop optimization result returned by [`run_surrogate_search_loop`].
#[derive(Debug, Clone)]
pub struct SurrogateSearchSummary {
    /// Best feasible (or lowest-loss) knob configuration discovered.
    pub best_knobs: BTreeMap<String, KnobValue>,
    /// Objective loss of `best_knobs`.
    pub best_loss: f64,
    /// `true` if `best_knobs` satisfied all guards.
    pub best_guards_passed: bool,
    /// Running best feasible loss after each evaluation.
    pub best_loss_history: Vec<f64>,
    /// All evaluated observations in chronological order.
    pub observations: Vec<SurrogateObservation>,
    /// Final variance-based knob importance ranking.
    pub knob_importance: Vec<KnobImportance>,
}

/// Encoded coordinate value for a single mixed-space dimension.
#[derive(Debug, Clone, Copy, PartialEq)]
enum EncodedCoord {
    /// Normalized continuous coordinate `u in [0.0, 1.0]` (in log-space when
    /// `RangeDomain::log == true`).
    Continuous(f64),
    /// Exact choice index `idx in 0..choices.len()`.
    Categorical(usize),
}

/// Mixed-space codec constructed from `[space.*]`.
#[derive(Debug, Clone)]
pub struct SpaceCodec {
    dims: Vec<SearchDimension>,
}

impl SpaceCodec {
    /// Build a mixed-space codec for `space`.
    #[must_use]
    pub fn from_space(space: &SearchSpaceConfig) -> Self {
        Self {
            dims: flatten_search_space(space),
        }
    }

    /// Number of searchable dimensions.
    #[must_use]
    pub fn dim_count(&self) -> usize {
        self.dims.len()
    }

    /// Borrow flattened search dimensions.
    #[must_use]
    pub fn dims(&self) -> &[SearchDimension] {
        &self.dims
    }

    /// Strictly validate that `knobs` provides an in-domain value for every
    /// dimension in `[space.*]` and contains no undeclared keys.
    pub fn validate_knobs(&self, knobs: &BTreeMap<String, KnobValue>) -> Result<(), PipelineError> {
        let by_key: BTreeMap<&str, &SearchDimension> =
            self.dims.iter().map(|d| (d.key.as_str(), d)).collect();
        for (key, value) in knobs {
            let Some(dim) = by_key.get(key.as_str()) else {
                return Err(PipelineError::Integrity {
                    reason: format!("knob `{key}` is not declared in `[space.*]`"),
                });
            };
            validate_knob_value_in_domain(dim, value)?;
        }
        for dim in &self.dims {
            if !knobs.contains_key(&dim.key) {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "surrogate proposal is missing required `[space.*]` knob `{}`",
                        dim.key
                    ),
                });
            }
        }
        Ok(())
    }

    /// Encode a complete knob map into mixed coordinates. Returns `None` if any
    /// dimension is missing or outside its domain.
    fn encode(&self, knobs: &BTreeMap<String, KnobValue>) -> Option<Vec<EncodedCoord>> {
        let mut coords = Vec::with_capacity(self.dims.len());
        for dim in &self.dims {
            let val = knobs.get(&dim.key)?;
            coords.push(encode_dim_value(dim, val)?);
        }
        Some(coords)
    }

    /// Decode mixed coordinates into a concrete validated knob map.
    fn decode(&self, coords: &[EncodedCoord]) -> BTreeMap<String, KnobValue> {
        let mut out = BTreeMap::new();
        for (dim, &coord) in self.dims.iter().zip(coords.iter()) {
            let val = match (&dim.domain, coord) {
                (KnobDomain::Categorical(choices), EncodedCoord::Categorical(idx)) => {
                    choices[idx.min(choices.len() - 1)].clone()
                }
                (KnobDomain::Range(_), EncodedCoord::Continuous(u)) => map_unit_to_knob(dim, u),
                (KnobDomain::Categorical(_), EncodedCoord::Continuous(u)) => {
                    map_unit_to_knob(dim, u)
                }
                (KnobDomain::Range(_), EncodedCoord::Categorical(idx)) => {
                    map_unit_to_knob(dim, idx as f64)
                }
            };
            out.insert(dim.key.clone(), val);
        }
        out
    }

    /// Convert a unit hypercube point `u in [0, 1]^D` into mixed coordinates.
    fn encode_unit(&self, unit: &[f64]) -> Vec<EncodedCoord> {
        self.dims
            .iter()
            .zip(unit.iter())
            .map(|(dim, &u)| {
                let u = u.clamp(0.0, 1.0 - f64::EPSILON);
                match &dim.domain {
                    KnobDomain::Categorical(choices) => {
                        let idx =
                            ((u * (choices.len() as f64)).floor() as usize).min(choices.len() - 1);
                        EncodedCoord::Categorical(idx)
                    }
                    KnobDomain::Range(_) => EncodedCoord::Continuous(u),
                }
            })
            .collect()
    }
}

/// Strictly validate that every knob in `knobs` belongs to `space` and lies
/// within its configured [`KnobDomain`].
pub fn validate_knobs_in_space(
    space: &SearchSpaceConfig,
    knobs: &BTreeMap<String, KnobValue>,
) -> Result<(), PipelineError> {
    SpaceCodec::from_space(space).validate_knobs(knobs)
}

fn validate_knob_value_in_domain(
    dim: &SearchDimension,
    value: &KnobValue,
) -> Result<(), PipelineError> {
    match &dim.domain {
        KnobDomain::Categorical(choices) => {
            if choices.iter().any(|c| knob_values_equal(c, value)) {
                Ok(())
            } else {
                Err(PipelineError::Integrity {
                    reason: format!(
                        "knob `{}` value {:?} is not in configured categorical choices",
                        dim.key, value
                    ),
                })
            }
        }
        KnobDomain::Range(range) => {
            let num = knob_value_as_f64(value).ok_or_else(|| PipelineError::Integrity {
                reason: format!(
                    "knob `{}` range domain expects numeric value, got {:?}",
                    dim.key, value
                ),
            })?;
            let [lo, hi] = range.range;
            let tol = ((hi - lo).abs() * 1e-9).max(1e-9);
            if !num.is_finite() || num < lo - tol || num > hi + tol {
                return Err(PipelineError::Integrity {
                    reason: format!(
                        "knob `{}` value {num} is outside configured range [{lo}, {hi}]",
                        dim.key
                    ),
                });
            }
            if let Some(step) = range.step {
                let steps = ((num - lo) / step).round();
                let snapped = (lo + steps * step).clamp(lo, hi);
                if (num - snapped).abs() > (step * 1e-5).max(1e-6) {
                    return Err(PipelineError::Integrity {
                        reason: format!(
                            "knob `{}` value {num} is not aligned with configured step {step}",
                            dim.key
                        ),
                    });
                }
            }
            Ok(())
        }
    }
}

fn encode_dim_value(dim: &SearchDimension, value: &KnobValue) -> Option<EncodedCoord> {
    match &dim.domain {
        KnobDomain::Categorical(choices) => {
            let idx = choices.iter().position(|c| knob_values_equal(c, value))?;
            Some(EncodedCoord::Categorical(idx))
        }
        KnobDomain::Range(range) => {
            let num = knob_value_as_f64(value)?;
            Some(EncodedCoord::Continuous(normalize_range_value(range, num)?))
        }
    }
}

fn normalize_range_value(range: &RangeDomain, val: f64) -> Option<f64> {
    if !val.is_finite() {
        return None;
    }
    let [lo, hi] = range.range;
    let span = hi - lo;
    if span <= 0.0 {
        return Some(0.0);
    }
    let u = if range.log {
        if val <= 0.0 || lo <= 0.0 || hi <= 0.0 {
            return None;
        }
        (val.ln() - lo.ln()) / (hi.ln() - lo.ln())
    } else {
        (val - lo) / span
    };
    Some(u.clamp(0.0, 1.0))
}

fn knob_value_as_f64(val: &KnobValue) -> Option<f64> {
    match val {
        KnobValue::Int(i) => Some(*i as f64),
        KnobValue::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

fn knob_values_equal(a: &KnobValue, b: &KnobValue) -> bool {
    match (a, b) {
        (KnobValue::Bool(x), KnobValue::Bool(y)) => x == y,
        (KnobValue::Int(x), KnobValue::Int(y)) => x == y,
        (KnobValue::Float(x), KnobValue::Float(y)) => (x - y).abs() <= 1e-9 * x.abs().max(1.0),
        (KnobValue::Int(x), KnobValue::Float(y)) | (KnobValue::Float(y), KnobValue::Int(x)) => {
            ((*x as f64) - y).abs() <= 1e-9 * y.abs().max(1.0)
        }
        (KnobValue::String(x), KnobValue::String(y)) => x == y,
        (KnobValue::Table(x), KnobValue::Table(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .all(|((kx, vx), (ky, vy))| kx == ky && knob_values_equal(vx, vy))
        }
        _ => false,
    }
}

/// Canonical deduplication key for a knob assignment map.
#[must_use]
pub fn canonical_knobs_key(knobs: &BTreeMap<String, KnobValue>) -> String {
    let mut out = String::new();
    for (i, (k, v)) in knobs.iter().enumerate() {
        if i > 0 {
            out.push(';');
        }
        out.push_str(k);
        out.push('=');
        append_canonical_value(&mut out, v);
    }
    out
}

fn append_canonical_value(out: &mut String, val: &KnobValue) {
    match val {
        KnobValue::Bool(b) => out.push_str(if *b { "b:1" } else { "b:0" }),
        KnobValue::Int(i) => out.push_str(&format!("i:{i}")),
        KnobValue::Float(f) => {
            let norm = if *f == 0.0 { 0.0 } else { *f };
            out.push_str(&format!("f:{norm:.6}"));
        }
        KnobValue::String(s) => out.push_str(&format!("s:{}:{}", s.len(), s)),
        KnobValue::Table(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(k);
                out.push('=');
                append_canonical_value(out, v);
            }
            out.push('}');
        }
    }
}

/// Fitted mixed-space surrogate holding TPE and/or GP models.
#[derive(Debug, Clone)]
pub struct FittedSurrogate {
    codec: SpaceCodec,
    config: SurrogateConfig,
    tpe: Option<TpeModel>,
    gp: Option<GpModel>,
    observed_count: usize,
    feasible_count: usize,
}

impl FittedSurrogate {
    /// Fit a mixed-space surrogate over `observations` within `space`.
    #[must_use]
    pub fn fit(
        space: &SearchSpaceConfig,
        observations: &[SurrogateObservation],
        config: &SurrogateConfig,
    ) -> Self {
        let codec = SpaceCodec::from_space(space);
        let (encoded, raw_losses, guards) = encode_observations(&codec, observations);
        let observed_count = encoded.len();
        let feasible_count = guards.iter().filter(|&&g| g).count();

        if codec.dim_count() == 0 || observed_count < 2 {
            return Self {
                codec,
                config: config.clone(),
                tpe: None,
                gp: None,
                observed_count,
                feasible_count,
            };
        }

        let penalized = compute_penalized_losses(&raw_losses, &guards);
        let tpe = TpeModel::fit(&codec, &encoded, &penalized, &guards, config.tpe_gamma);

        // Exact O(N^3) GP Cholesky is fast up to N=128; above that, Hybrid
        // smoothly hands off to TPE while explicit GaussianProcess caps to the
        // best/most-informative 128 points.
        let use_gp = match config.kind {
            SurrogateKind::Tpe => false,
            SurrogateKind::GaussianProcess => observed_count >= 4,
            SurrogateKind::Hybrid => (4..=128).contains(&observed_count),
        };
        let gp = if use_gp {
            GpModel::fit(&codec, &encoded, &penalized, &guards, config.gp_xi)
        } else {
            None
        };

        Self {
            codec,
            config: config.clone(),
            tpe: Some(tpe),
            gp,
            observed_count,
            feasible_count,
        }
    }

    /// Number of in-domain observations used to fit this surrogate.
    #[must_use]
    pub const fn observed_count(&self) -> usize {
        self.observed_count
    }

    /// Number of guard-passing observations used to fit this surrogate.
    #[must_use]
    pub const fn feasible_count(&self) -> usize {
        self.feasible_count
    }

    /// Predict posterior `(mean_loss, std_dev)` for a candidate knob map when a
    /// Gaussian Process model is fitted.
    #[must_use]
    pub fn predict_gp(&self, knobs: &BTreeMap<String, KnobValue>) -> Option<(f64, f64)> {
        let gp = self.gp.as_ref()?;
        let coords = self.codec.encode(knobs)?;
        Some(gp.predict(&coords))
    }

    /// Propose up to `count` novel diverse candidate configurations strictly
    /// inside `[space.*]`, avoiding `existing_keys` (produced by
    /// [`canonical_knobs_key`]).
    #[must_use]
    pub fn propose_candidates(
        &self,
        count: usize,
        seed: u64,
        existing_keys: &BTreeSet<String>,
        id_prefix: &str,
    ) -> Vec<SurrogateProposal> {
        if count == 0 || self.codec.dim_count() == 0 {
            return Vec::new();
        }

        let pool_target = (count.saturating_mul(64)).clamp(256, 2048);
        let sobol_draws = pool_target / 2;
        let tpe_draws = pool_target - sobol_draws;

        let mut pool: Vec<(Vec<EncodedCoord>, BTreeMap<String, KnobValue>, String)> =
            Vec::with_capacity(pool_target);
        let mut seen = existing_keys.clone();

        // 1. Global Sobol candidates for space-filling exploration.
        if let Ok(mut sobol) = SobolGenerator::new(self.codec.dim_count(), seed.wrapping_add(1)) {
            let max_attempts = sobol_draws.saturating_mul(6).max(64);
            let mut added = 0usize;
            for _ in 0..max_attempts {
                if added >= sobol_draws {
                    break;
                }
                let unit = sobol.next_point();
                let coords = self.codec.encode_unit(&unit);
                let knobs = self.codec.decode(&coords);
                let key = canonical_knobs_key(&knobs);
                if seen.insert(key.clone()) {
                    // Re-encode decoded knobs so GP/TPE evaluates the exact quantized point.
                    let snapped = self.codec.encode(&knobs).unwrap_or(coords);
                    pool.push((snapped, knobs, key));
                    added += 1;
                }
            }
        }

        // 2. Local TPE `l(x)` draws concentrating around promising basins.
        if let Some(ref tpe) = self.tpe {
            let mut rng = SplitMix64::new(seed ^ 0x9E37_79B9_7F4A_7C15);
            let max_attempts = tpe_draws.saturating_mul(8).max(64);
            let mut added = 0usize;
            for _ in 0..max_attempts {
                if added >= tpe_draws {
                    break;
                }
                let coords = tpe.sample_good(&mut rng);
                let knobs = self.codec.decode(&coords);
                let key = canonical_knobs_key(&knobs);
                if seen.insert(key.clone()) {
                    let snapped = self.codec.encode(&knobs).unwrap_or(coords);
                    pool.push((snapped, knobs, key));
                    added += 1;
                }
            }
        }

        if pool.is_empty() {
            return Vec::new();
        }

        // 3. Score every unique pool candidate with the configured acquisition.
        struct ScoredPoolItem {
            coords: Vec<EncodedCoord>,
            knobs: BTreeMap<String, KnobValue>,
            pred_loss: Option<f64>,
            pred_std: Option<f64>,
            base_score: f64,
            model: SurrogateKind,
        }

        let mut scored: Vec<ScoredPoolItem> = Vec::with_capacity(pool.len());
        let mut gp_eis = Vec::with_capacity(pool.len());
        let mut tpe_ratios = Vec::with_capacity(pool.len());

        for (coords, _, _) in &pool {
            let gp_eval = self.gp.as_ref().map(|gp| {
                let (mu, sd) = gp.predict(coords);
                let ei = gp.expected_improvement(mu, sd);
                (mu, sd, ei)
            });
            let tpe_ratio = self.tpe.as_ref().map(|t| t.log_ratio(coords));
            gp_eis.push(gp_eval);
            tpe_ratios.push(tpe_ratio);
        }

        let max_ei = gp_eis
            .iter()
            .filter_map(|x| x.map(|(_, _, ei)| ei))
            .fold(0.0_f64, f64::max);

        for (idx, (coords, knobs, _)) in pool.into_iter().enumerate() {
            let (pred_loss, pred_std, base_score, model) = match self.config.kind {
                SurrogateKind::Tpe => {
                    let ratio = tpe_ratios[idx].unwrap_or(0.0);
                    (None, None, sigmoid(ratio), SurrogateKind::Tpe)
                }
                SurrogateKind::GaussianProcess => {
                    if let Some((mu, sd, ei)) = gp_eis[idx] {
                        let norm_ei = if max_ei > 1e-12 {
                            ei / max_ei
                        } else {
                            // If EI is flat everywhere, fall back smoothly to lower predicted mean.
                            sigmoid(-mu)
                        };
                        (Some(mu), Some(sd), norm_ei, SurrogateKind::GaussianProcess)
                    } else {
                        let ratio = tpe_ratios[idx].unwrap_or(0.0);
                        (None, None, sigmoid(ratio), SurrogateKind::Tpe)
                    }
                }
                SurrogateKind::Hybrid => {
                    if let Some((mu, sd, ei)) = gp_eis[idx] {
                        let norm_ei = if max_ei > 1e-12 {
                            ei / max_ei
                        } else {
                            sigmoid(-mu)
                        };
                        let tpe_bonus = tpe_ratios[idx].map(sigmoid).unwrap_or(0.5);
                        let combined = 0.75 * norm_ei + 0.25 * tpe_bonus;
                        (Some(mu), Some(sd), combined, SurrogateKind::Hybrid)
                    } else {
                        let ratio = tpe_ratios[idx].unwrap_or(0.0);
                        (None, None, sigmoid(ratio), SurrogateKind::Tpe)
                    }
                }
            };
            scored.push(ScoredPoolItem {
                coords,
                knobs,
                pred_loss,
                pred_std,
                base_score: if base_score.is_finite() {
                    base_score.max(0.0)
                } else {
                    0.0
                },
                model,
            });
        }

        // 4. Greedy local-penalization batch selection for multi-candidate diversity.
        let mut chosen_coords: Vec<Vec<EncodedCoord>> = Vec::with_capacity(count);
        let mut chosen_indices: Vec<bool> = vec![false; scored.len()];
        let mut proposals = Vec::with_capacity(count);
        let default_ls = vec![0.35; self.codec.dim_count()];
        let length_scales = self
            .gp
            .as_ref()
            .map(|gp| gp.length_scales.as_slice())
            .unwrap_or(&default_ls);

        for slot in 0..count {
            let mut best_idx: Option<usize> = None;
            let mut best_val = f64::NEG_INFINITY;

            for (i, item) in scored.iter().enumerate() {
                if chosen_indices[i] {
                    continue;
                }
                let diversity = if chosen_coords.is_empty() {
                    1.0
                } else {
                    chosen_coords
                        .iter()
                        .map(|prev| {
                            let sim = mixed_kernel(&item.coords, prev, length_scales);
                            (1.0 - 0.85 * sim).max(0.05)
                        })
                        .fold(1.0_f64, f64::min)
                };
                let adj_score = item.base_score * diversity;
                if adj_score > best_val {
                    best_val = adj_score;
                    best_idx = Some(i);
                }
            }

            let Some(pick) = best_idx else {
                break;
            };
            chosen_indices[pick] = true;
            chosen_coords.push(scored[pick].coords.clone());

            proposals.push(SurrogateProposal {
                candidate: CandidateSpec {
                    candidate_id: format!("{id_prefix}-{slot:02}"),
                    knobs: scored[pick].knobs.clone(),
                },
                predicted_loss: scored[pick].pred_loss,
                predicted_std: scored[pick].pred_std,
                acquisition_score: best_val,
                model: scored[pick].model,
            });
        }

        proposals
    }

    /// Compute variance-based knob importance (`fANOVA` / Sobol first-order
    /// main-effect variance share) across all searchable dimensions.
    ///
    /// When at least 4 guard-passing observations exist, sensitivity is
    /// evaluated strictly over feasible objective losses so guard-violation
    /// penalty magnitudes do not distort "Top knob effects" (rejected knobs are
    /// reported separately under `**Rejected:**` per `docs/design.md` §9.6).
    /// Uses QMC Sobol integration over a fitted GP surrogate when available
    /// (eliminating confounding across correlated TPE/non-uniform samples), and
    /// falls back to empirical stratified variance ratios `Var(E[Y | X_k])`
    /// when fewer than 4 observations or pure TPE are used.
    #[must_use]
    pub fn knob_importance(&self, observations: &[SurrogateObservation]) -> Vec<KnobImportance> {
        if self.codec.dim_count() == 0 || observations.len() < 2 {
            return Vec::new();
        }
        let (encoded, raw_losses, guards) = encode_observations(&self.codec, observations);
        if encoded.len() < 2 {
            return Vec::new();
        }

        // Prefer feasible-only observations when enough valid points exist so
        // guard-penalty constants never dominate objective variance attribution.
        let feasible_indices: Vec<usize> = (0..encoded.len())
            .filter(|&i| guards[i] && raw_losses[i].is_finite())
            .collect();
        if feasible_indices.len() >= 4 {
            let feas_x: Vec<Vec<EncodedCoord>> = feasible_indices
                .iter()
                .map(|&i| encoded[i].clone())
                .collect();
            let feas_y: Vec<f64> = feasible_indices.iter().map(|&i| raw_losses[i]).collect();
            let feas_guards = vec![true; feasible_indices.len()];
            if self.config.kind != SurrogateKind::Tpe
                && let Some(feas_gp) = GpModel::fit(
                    &self.codec,
                    &feas_x,
                    &feas_y,
                    &feas_guards,
                    self.config.gp_xi,
                )
            {
                let gp_imp = compute_gp_sobol_importance(&self.codec, &feas_gp, feas_x.len());
                if !gp_imp.is_empty() {
                    return gp_imp;
                }
            }
            let emp = compute_empirical_importance(&self.codec, &feas_x, &feas_y);
            if !emp.is_empty() {
                return emp;
            }
        }

        let penalized = compute_penalized_losses(&raw_losses, &guards);
        if let Some(ref gp) = self.gp {
            let gp_imp = compute_gp_sobol_importance(&self.codec, gp, encoded.len());
            if !gp_imp.is_empty() {
                return gp_imp;
            }
        }
        compute_empirical_importance(&self.codec, &encoded, &penalized)
    }
}

/// Standalone convenience helper to compute variance-based knob importance
/// directly from a search space and observed `(knobs, loss, guards_passed)`
/// records.
#[must_use]
pub fn compute_knob_importance(
    space: &SearchSpaceConfig,
    observations: &[SurrogateObservation],
    config: &SurrogateConfig,
) -> Vec<KnobImportance> {
    let fitted = FittedSurrogate::fit(space, observations, config);
    fitted.knob_importance(observations)
}

/// Run a deterministic closed-loop Bayesian optimization search over `space`:
/// evaluates `initial_sobol` Sobol space-filling points, then executes
/// iterative surrogate-guided batches of size `batch_size` up to `total_budget`
/// total evaluations.
///
/// Useful both for offline multi-round search simulations and for deterministic
/// sample-efficiency verification against pure Sobol.
pub fn run_surrogate_search_loop<F>(
    space: &SearchSpaceConfig,
    total_budget: usize,
    initial_sobol: usize,
    batch_size: usize,
    config: &SurrogateConfig,
    mut evaluate: F,
) -> Result<SurrogateSearchSummary, PipelineError>
where
    F: FnMut(&BTreeMap<String, KnobValue>) -> (f64, bool),
{
    if total_budget == 0 {
        return Err(PipelineError::InvalidInput {
            field: "total_budget".to_owned(),
            reason: "total_budget must be >= 1".to_owned(),
        });
    }
    let dims = flatten_search_space(space);
    if dims.is_empty() {
        return Err(PipelineError::InvalidInput {
            field: "space".to_owned(),
            reason: "search space must contain at least one knob".to_owned(),
        });
    }

    let init_n = initial_sobol.clamp(1, total_budget);
    let step = batch_size.max(1);
    let mut observations: Vec<SurrogateObservation> = Vec::with_capacity(total_budget);
    let mut seen_keys = BTreeSet::new();
    let mut best_loss_history = Vec::with_capacity(total_budget);
    let mut best_idx: Option<usize> = None;

    let mut record = |knobs: BTreeMap<String, KnobValue>,
                      observations: &mut Vec<SurrogateObservation>,
                      best_idx: &mut Option<usize>,
                      best_loss_history: &mut Vec<f64>| {
        let (loss, guards_passed) = evaluate(&knobs);
        let idx = observations.len();
        observations.push(SurrogateObservation {
            knobs,
            loss,
            guards_passed,
        });
        let better = match *best_idx {
            None => true,
            Some(prev) => {
                let p = &observations[prev];
                match (guards_passed, p.guards_passed) {
                    (true, false) => true,
                    (false, true) => false,
                    _ => loss.is_finite() && (!p.loss.is_finite() || loss < p.loss),
                }
            }
        };
        if better {
            *best_idx = Some(idx);
        }
        let cur_best = best_idx
            .map(|bi| observations[bi].loss)
            .unwrap_or(f64::INFINITY);
        best_loss_history.push(cur_best);
    };

    // Initial space-filling Sobol design.
    let init_points = crate::pipeline::sobol::sample_sobol_design(space, init_n, config.seed)?;
    for knobs in init_points {
        seen_keys.insert(canonical_knobs_key(&knobs));
        record(
            knobs,
            &mut observations,
            &mut best_idx,
            &mut best_loss_history,
        );
    }

    // Surrogate-guided rounds until `total_budget` is exhausted (or finite discrete space completes).
    let mut round = 0u64;
    while observations.len() < total_budget {
        let remaining = total_budget - observations.len();
        let ask = remaining.min(step);
        let fitted = FittedSurrogate::fit(space, &observations, config);
        let round_seed = config
            .seed
            .wrapping_add(round.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let proposals = fitted.propose_candidates(ask, round_seed, &seen_keys, "surr");
        if proposals.is_empty() {
            break;
        }
        for prop in proposals {
            if observations.len() >= total_budget {
                break;
            }
            if seen_keys.insert(canonical_knobs_key(&prop.candidate.knobs)) {
                record(
                    prop.candidate.knobs,
                    &mut observations,
                    &mut best_idx,
                    &mut best_loss_history,
                );
            }
        }
        round += 1;
    }

    let final_fitted = FittedSurrogate::fit(space, &observations, config);
    let knob_importance = final_fitted.knob_importance(&observations);
    let bi = best_idx.unwrap_or(0);
    Ok(SurrogateSearchSummary {
        best_knobs: observations[bi].knobs.clone(),
        best_loss: observations[bi].loss,
        best_guards_passed: observations[bi].guards_passed,
        best_loss_history,
        observations,
        knob_importance,
    })
}

// ---------------------------------------------------------------------------
// Internal TPE model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum TpeDimDist {
    Continuous { centers: Vec<f64>, bandwidth: f64 },
    Categorical { probs: Vec<f64> },
}

impl TpeDimDist {
    fn fit_continuous(values: &[f64]) -> Self {
        let n = values.len();
        let bw = if n >= 2 {
            let mean = values.iter().sum::<f64>() / (n as f64);
            let var = values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / ((n - 1) as f64);
            let sd = var.sqrt();
            (1.06 * sd * (n as f64).powf(-0.2)).clamp(0.06, 0.30)
        } else {
            0.22
        };
        Self::Continuous {
            centers: values.to_vec(),
            bandwidth: bw,
        }
    }

    fn fit_categorical(indices: &[usize], cardinality: usize) -> Self {
        let card = cardinality.max(1);
        let mut counts = vec![0.5f64; card];
        for &idx in indices {
            if idx < card {
                counts[idx] += 1.0;
            }
        }
        let total: f64 = counts.iter().sum();
        let probs = counts.into_iter().map(|c| c / total).collect();
        Self::Categorical { probs }
    }

    fn log_pdf(&self, coord: EncodedCoord) -> f64 {
        match (self, coord) {
            (Self::Continuous { centers, bandwidth }, EncodedCoord::Continuous(u)) => {
                let n = centers.len() as f64;
                // Uniform prior weight `1 / (n + 1)` keeps density strictly positive everywhere.
                let mut sum_density = 1.0;
                for &mu in centers {
                    let z_lo = (0.0 - mu) / *bandwidth;
                    let z_hi = (1.0 - mu) / *bandwidth;
                    let norm_mass = (norm_cdf(z_hi) - norm_cdf(z_lo)).max(1e-6);
                    let z = (u - mu) / *bandwidth;
                    sum_density += norm_pdf(z) / (*bandwidth * norm_mass);
                }
                (sum_density / (n + 1.0)).max(1e-12).ln()
            }
            (Self::Categorical { probs }, EncodedCoord::Categorical(idx)) => {
                probs.get(idx).copied().unwrap_or(1e-6).max(1e-12).ln()
            }
            _ => 0.0,
        }
    }

    fn sample(&self, rng: &mut SplitMix64) -> EncodedCoord {
        match self {
            Self::Continuous { centers, bandwidth } => {
                let n = centers.len();
                let pick = (rng.next_u64() as usize) % (n + 1);
                if pick == n {
                    return EncodedCoord::Continuous(rng.next_f64());
                }
                let mu = centers[pick];
                for _ in 0..8 {
                    let candidate = mu + *bandwidth * rng.next_normal();
                    if (0.0..=1.0).contains(&candidate) {
                        return EncodedCoord::Continuous(candidate);
                    }
                }
                // Reflected fallback into [0, 1].
                let raw = mu + *bandwidth * rng.next_normal();
                EncodedCoord::Continuous(raw.clamp(0.0, 1.0))
            }
            Self::Categorical { probs } => {
                let u = rng.next_f64();
                let mut acc = 0.0;
                for (idx, &p) in probs.iter().enumerate() {
                    acc += p;
                    if u <= acc {
                        return EncodedCoord::Categorical(idx);
                    }
                }
                EncodedCoord::Categorical(probs.len().saturating_sub(1))
            }
        }
    }
}

#[derive(Debug, Clone)]
struct TpeModel {
    good_dists: Vec<TpeDimDist>,
    bad_dists: Vec<TpeDimDist>,
}

impl TpeModel {
    fn fit(
        codec: &SpaceCodec,
        encoded: &[Vec<EncodedCoord>],
        penalized_losses: &[f64],
        guards: &[bool],
        gamma: f64,
    ) -> Self {
        let n = encoded.len();
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&a, &b| {
            guards[b]
                .cmp(&guards[a])
                .then_with(|| penalized_losses[a].total_cmp(&penalized_losses[b]))
                .then_with(|| a.cmp(&b))
        });

        let g_frac = gamma.clamp(0.10, 0.50);
        let n_good = ((n as f64 * g_frac).ceil() as usize).clamp(1, n.saturating_sub(1).max(1));
        let good_idx = &order[..n_good];
        let bad_idx = if n_good < n {
            &order[n_good..]
        } else {
            &order[..]
        };

        let mut good_dists = Vec::with_capacity(codec.dim_count());
        let mut bad_dists = Vec::with_capacity(codec.dim_count());

        for (d, dim) in codec.dims().iter().enumerate() {
            match &dim.domain {
                KnobDomain::Range(_) => {
                    let g_vals: Vec<f64> = good_idx
                        .iter()
                        .filter_map(|&i| match encoded[i][d] {
                            EncodedCoord::Continuous(u) => Some(u),
                            EncodedCoord::Categorical(_) => None,
                        })
                        .collect();
                    let b_vals: Vec<f64> = bad_idx
                        .iter()
                        .filter_map(|&i| match encoded[i][d] {
                            EncodedCoord::Continuous(u) => Some(u),
                            EncodedCoord::Categorical(_) => None,
                        })
                        .collect();
                    good_dists.push(TpeDimDist::fit_continuous(&g_vals));
                    bad_dists.push(TpeDimDist::fit_continuous(&b_vals));
                }
                KnobDomain::Categorical(choices) => {
                    let g_vals: Vec<usize> = good_idx
                        .iter()
                        .filter_map(|&i| match encoded[i][d] {
                            EncodedCoord::Categorical(c) => Some(c),
                            EncodedCoord::Continuous(_) => None,
                        })
                        .collect();
                    let b_vals: Vec<usize> = bad_idx
                        .iter()
                        .filter_map(|&i| match encoded[i][d] {
                            EncodedCoord::Categorical(c) => Some(c),
                            EncodedCoord::Continuous(_) => None,
                        })
                        .collect();
                    good_dists.push(TpeDimDist::fit_categorical(&g_vals, choices.len()));
                    bad_dists.push(TpeDimDist::fit_categorical(&b_vals, choices.len()));
                }
            }
        }

        Self {
            good_dists,
            bad_dists,
        }
    }

    fn log_ratio(&self, coords: &[EncodedCoord]) -> f64 {
        let mut total = 0.0;
        for (d, &c) in coords.iter().enumerate() {
            total += self.good_dists[d].log_pdf(c) - self.bad_dists[d].log_pdf(c);
        }
        total
    }

    fn sample_good(&self, rng: &mut SplitMix64) -> Vec<EncodedCoord> {
        self.good_dists
            .iter()
            .map(|dist| dist.sample(rng))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Internal mixed-kernel Gaussian Process model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct GpModel {
    train_x: Vec<Vec<EncodedCoord>>,
    length_scales: Vec<f64>,
    chol_l: Vec<Vec<f64>>,
    alpha: Vec<f64>,
    y_mean: f64,
    y_std: f64,
    f_best: f64,
    xi: f64,
}

impl GpModel {
    fn fit(
        codec: &SpaceCodec,
        encoded: &[Vec<EncodedCoord>],
        penalized_losses: &[f64],
        guards: &[bool],
        xi: f64,
    ) -> Option<Self> {
        let n = encoded.len();
        if n < 4 || codec.dim_count() == 0 {
            return None;
        }
        // Cap exact O(N^3) Cholesky matrix size to 128 informative rows.
        let selected: Vec<usize> = if n <= 128 {
            (0..n).collect()
        } else {
            let mut order: Vec<usize> = (0..n).collect();
            order.sort_by(|&a, &b| {
                penalized_losses[a]
                    .total_cmp(&penalized_losses[b])
                    .then_with(|| a.cmp(&b))
            });
            let mut keep = Vec::with_capacity(128);
            // Keep top 64 best + 64 evenly strided across the full loss range.
            keep.extend_from_slice(&order[..64]);
            let rest = &order[64..];
            for k in 0..64 {
                let idx = (k * rest.len()) / 64;
                keep.push(rest[idx]);
            }
            keep
        };

        let train_x: Vec<Vec<EncodedCoord>> =
            selected.iter().map(|&i| encoded[i].clone()).collect();
        let train_y: Vec<f64> = selected.iter().map(|&i| penalized_losses[i]).collect();

        let m = train_y.len();
        let y_mean = train_y.iter().sum::<f64>() / (m as f64);
        let y_var = train_y.iter().map(|y| (y - y_mean).powi(2)).sum::<f64>() / (m as f64);
        let y_std = y_var.sqrt().max(1e-6);
        let y_norm: Vec<f64> = train_y.iter().map(|y| (y - y_mean) / y_std).collect();

        // Empirical ARD length-scale weighting: dimensions with higher 1D
        // variance ratio receive tighter length-scales so the GP focuses
        // resolution on active knobs rather than wasting bandwidth on noise.
        let empirical = compute_empirical_importance(codec, &train_x, &train_y);
        let imp_map: BTreeMap<&str, f64> = empirical
            .iter()
            .map(|e| (e.knob.as_str(), e.variance_fraction))
            .collect();
        let max_imp = empirical
            .iter()
            .map(|e| e.variance_fraction)
            .fold(0.0_f64, f64::max);

        let mut length_scales = Vec::with_capacity(codec.dim_count());
        for dim in codec.dims() {
            let rel_imp = if max_imp > 1e-9 {
                (imp_map.get(dim.key.as_str()).copied().unwrap_or(0.0) / max_imp).clamp(0.0, 1.0)
            } else {
                0.5
            };
            let ls = match &dim.domain {
                KnobDomain::Range(_) => 0.25 + 0.95 * (1.0 - rel_imp),
                KnobDomain::Categorical(_) => 0.35 + 1.15 * (1.0 - rel_imp),
            };
            length_scales.push(ls);
        }

        // Build Gram matrix K + (noise_var + jitter) I.
        let mut base_k = vec![vec![0.0f64; m]; m];
        for i in 0..m {
            base_k[i][i] = 1.0;
            for j in (i + 1)..m {
                let k = mixed_kernel(&train_x[i], &train_x[j], &length_scales);
                base_k[i][j] = k;
                base_k[j][i] = k;
            }
        }

        let noise_var = 0.015;
        let mut chol_l = None;
        for jitter in [1e-6, 1e-5, 1e-4, 1e-3, 1e-2, 1e-1] {
            let mut mat = base_k.clone();
            for (i, row) in mat.iter_mut().enumerate() {
                row[i] += noise_var + jitter;
            }
            if let Some(l) = cholesky_lower(&mat) {
                chol_l = Some(l);
                break;
            }
        }
        let chol_l = chol_l?;

        let z = forward_substitute(&chol_l, &y_norm);
        let alpha = backward_substitute_transpose(&chol_l, &z);

        let f_best = selected
            .iter()
            .filter(|&&i| guards[i])
            .map(|&i| penalized_losses[i])
            .fold(f64::INFINITY, f64::min);
        let f_best = if f_best.is_finite() {
            f_best
        } else {
            train_y.iter().copied().fold(f64::INFINITY, f64::min)
        };

        Some(Self {
            train_x,
            length_scales,
            chol_l,
            alpha,
            y_mean,
            y_std,
            f_best,
            xi: xi.max(0.0),
        })
    }

    fn predict(&self, x: &[EncodedCoord]) -> (f64, f64) {
        let k_star: Vec<f64> = self
            .train_x
            .iter()
            .map(|tx| mixed_kernel(x, tx, &self.length_scales))
            .collect();
        let mu_norm: f64 = k_star
            .iter()
            .zip(self.alpha.iter())
            .map(|(k, a)| k * a)
            .sum();
        let v = forward_substitute(&self.chol_l, &k_star);
        let v_sq: f64 = v.iter().map(|val| val * val).sum();
        let var_norm = (1.0 - v_sq).max(1e-12);
        let mean = self.y_mean + self.y_std * mu_norm;
        let std = self.y_std * var_norm.sqrt();
        (mean, std)
    }

    fn predict_mean(&self, x: &[EncodedCoord]) -> f64 {
        let mut mu_norm = 0.0;
        for (tx, &a) in self.train_x.iter().zip(self.alpha.iter()) {
            mu_norm += mixed_kernel(x, tx, &self.length_scales) * a;
        }
        self.y_mean + self.y_std * mu_norm
    }

    fn expected_improvement(&self, mean: f64, std: f64) -> f64 {
        if std <= 1e-12 || !mean.is_finite() || !std.is_finite() {
            return 0.0;
        }
        let improvement = self.f_best - mean - self.xi * self.y_std;
        let z = improvement / std;
        (improvement * norm_cdf(z) + std * norm_pdf(z)).max(0.0)
    }
}

fn mixed_kernel(a: &[EncodedCoord], b: &[EncodedCoord], length_scales: &[f64]) -> f64 {
    let mut prod = 1.0;
    for ((&ca, &cb), &ls) in a.iter().zip(b.iter()).zip(length_scales.iter()) {
        let ell = ls.max(1e-3);
        let k_d = match (ca, cb) {
            (EncodedCoord::Continuous(ua), EncodedCoord::Continuous(ub)) => {
                let d = (ua - ub).abs() / ell;
                let r = 5.0_f64.sqrt() * d;
                (1.0 + r + (r * r) / 3.0) * (-r).exp()
            }
            (EncodedCoord::Categorical(ia), EncodedCoord::Categorical(ib)) => {
                if ia == ib {
                    1.0
                } else {
                    (-1.0 / ell).exp()
                }
            }
            _ => 0.0,
        };
        prod *= k_d;
    }
    prod
}

fn cholesky_lower(a: &[Vec<f64>]) -> Option<Vec<Vec<f64>>> {
    let n = a.len();
    let mut l = vec![vec![0.0f64; n]; n];
    for i in 0..n {
        for j in 0..=i {
            let mut sum = a[i][j];
            for k in 0..j {
                sum -= l[i][k] * l[j][k];
            }
            if i == j {
                if !sum.is_finite() || sum <= 1e-12 {
                    return None;
                }
                l[i][j] = sum.sqrt();
            } else {
                l[i][j] = sum / l[j][j];
            }
        }
    }
    Some(l)
}

fn forward_substitute(l: &[Vec<f64>], b: &[f64]) -> Vec<f64> {
    let n = b.len();
    let mut x = vec![0.0f64; n];
    for i in 0..n {
        let mut sum = b[i];
        for j in 0..i {
            sum -= l[i][j] * x[j];
        }
        x[i] = sum / l[i][i];
    }
    x
}

fn backward_substitute_transpose(l: &[Vec<f64>], b: &[f64]) -> Vec<f64> {
    let n = b.len();
    let mut x = vec![0.0f64; n];
    for i in (0..n).rev() {
        let mut sum = b[i];
        for j in (i + 1)..n {
            sum -= l[j][i] * x[j];
        }
        x[i] = sum / l[i][i];
    }
    x
}

// ---------------------------------------------------------------------------
// Variance-based sensitivity analysis (GP fANOVA + empirical fallback)
// ---------------------------------------------------------------------------

fn compute_gp_sobol_importance(
    codec: &SpaceCodec,
    gp: &GpModel,
    sample_count: usize,
) -> Vec<KnobImportance> {
    const BG_SAMPLES: usize = 48;
    const CONT_LEVELS: usize = 11;

    let Ok(mut sobol) = SobolGenerator::new(codec.dim_count(), 0xFA0A_5EED_0001) else {
        return Vec::new();
    };
    let bg: Vec<Vec<EncodedCoord>> = (0..BG_SAMPLES)
        .map(|_| {
            let u = sobol.next_point();
            codec.encode_unit(&u)
        })
        .collect();

    struct RawImp {
        knob: String,
        variance: f64,
        span: f64,
        best_value: Option<KnobValue>,
    }

    let mut raw = Vec::with_capacity(codec.dim_count());
    let mut total_var = 0.0;

    for (d, dim) in codec.dims().iter().enumerate() {
        let levels: Vec<(EncodedCoord, KnobValue)> = match &dim.domain {
            KnobDomain::Categorical(choices) => {
                if choices.len() < 2 {
                    continue;
                }
                choices
                    .iter()
                    .enumerate()
                    .map(|(idx, val)| (EncodedCoord::Categorical(idx), val.clone()))
                    .collect()
            }
            KnobDomain::Range(_) => (0..CONT_LEVELS)
                .map(|i| {
                    let u = (i as f64) / ((CONT_LEVELS - 1) as f64);
                    let u_clamped = u.clamp(0.0, 1.0 - f64::EPSILON);
                    (
                        EncodedCoord::Continuous(u_clamped),
                        map_unit_to_knob(dim, u_clamped),
                    )
                })
                .collect(),
        };

        let mut level_means = Vec::with_capacity(levels.len());
        let mut best_mean = f64::INFINITY;
        let mut best_val = None;

        for (coord, val) in levels {
            let mut sum = 0.0;
            for pt in &bg {
                let mut query = pt.clone();
                query[d] = coord;
                sum += gp.predict_mean(&query);
            }
            let avg = sum / (BG_SAMPLES as f64);
            if avg < best_mean {
                best_mean = avg;
                best_val = Some(val);
            }
            level_means.push(avg);
        }

        let mean_of_means = level_means.iter().sum::<f64>() / (level_means.len() as f64);
        let var_d = level_means
            .iter()
            .map(|m| (m - mean_of_means).powi(2))
            .sum::<f64>()
            / (level_means.len() as f64);
        let min_m = level_means.iter().copied().fold(f64::INFINITY, f64::min);
        let max_m = level_means
            .iter()
            .copied()
            .fold(f64::NEG_INFINITY, f64::max);
        let span = (max_m - min_m).max(0.0);

        total_var += var_d;
        raw.push(RawImp {
            knob: dim.key.clone(),
            variance: var_d,
            span,
            best_value: best_val,
        });
    }

    if total_var <= 1e-15 {
        return Vec::new();
    }

    let mut out: Vec<KnobImportance> = raw
        .into_iter()
        .map(|r| KnobImportance {
            knob: r.knob,
            variance_fraction: (r.variance / total_var).clamp(0.0, 1.0),
            effect_span: r.span,
            best_value: r.best_value,
            sample_count,
        })
        .collect();

    out.sort_by(|a, b| {
        b.variance_fraction
            .total_cmp(&a.variance_fraction)
            .then_with(|| b.effect_span.total_cmp(&a.effect_span))
            .then_with(|| a.knob.cmp(&b.knob))
    });
    out
}

fn compute_empirical_importance(
    codec: &SpaceCodec,
    encoded: &[Vec<EncodedCoord>],
    penalized_losses: &[f64],
) -> Vec<KnobImportance> {
    let n = encoded.len();
    if n < 2 {
        return Vec::new();
    }

    struct RawImp {
        knob: String,
        variance: f64,
        span: f64,
        best_value: Option<KnobValue>,
    }

    let mut raw = Vec::with_capacity(codec.dim_count());
    let mut total_var = 0.0;

    for (d, dim) in codec.dims().iter().enumerate() {
        let mut groups: BTreeMap<usize, (Vec<f64>, KnobValue)> = BTreeMap::new();
        match &dim.domain {
            KnobDomain::Categorical(choices) => {
                if choices.len() < 2 {
                    continue;
                }
                for (i, pt) in encoded.iter().enumerate() {
                    if let EncodedCoord::Categorical(idx) = pt[d] {
                        groups
                            .entry(idx)
                            .or_insert_with(|| (Vec::new(), choices[idx].clone()))
                            .0
                            .push(penalized_losses[i]);
                    }
                }
            }
            KnobDomain::Range(_) => {
                const BINS: usize = 5;
                for (i, pt) in encoded.iter().enumerate() {
                    if let EncodedCoord::Continuous(u) = pt[d] {
                        let bin = ((u * (BINS as f64)).floor() as usize).min(BINS - 1);
                        let rep_u = ((bin as f64) + 0.5) / (BINS as f64);
                        groups
                            .entry(bin)
                            .or_insert_with(|| (Vec::new(), map_unit_to_knob(dim, rep_u)))
                            .0
                            .push(penalized_losses[i]);
                    }
                }
            }
        }

        if groups.len() < 2 {
            continue;
        }

        let mut total_count = 0usize;
        let mut weighted_sum = 0.0;
        let mut group_stats = Vec::with_capacity(groups.len());
        let mut best_mean = f64::INFINITY;
        let mut best_val = None;

        for (_, (vals, rep_val)) in groups {
            let cnt = vals.len();
            let mean = vals.iter().sum::<f64>() / (cnt as f64);
            if mean < best_mean {
                best_mean = mean;
                best_val = Some(rep_val);
            }
            total_count += cnt;
            weighted_sum += mean * (cnt as f64);
            group_stats.push((cnt, mean));
        }

        let grand_mean = weighted_sum / (total_count.max(1) as f64);
        let between_var: f64 = group_stats
            .iter()
            .map(|&(cnt, m)| (cnt as f64) * (m - grand_mean).powi(2))
            .sum::<f64>()
            / (total_count.max(1) as f64);
        let min_m = group_stats
            .iter()
            .map(|&(_, m)| m)
            .fold(f64::INFINITY, f64::min);
        let max_m = group_stats
            .iter()
            .map(|&(_, m)| m)
            .fold(f64::NEG_INFINITY, f64::max);
        let span = (max_m - min_m).max(0.0);

        total_var += between_var;
        raw.push(RawImp {
            knob: dim.key.clone(),
            variance: between_var,
            span,
            best_value: best_val,
        });
    }

    if total_var <= 1e-15 {
        return Vec::new();
    }

    let mut out: Vec<KnobImportance> = raw
        .into_iter()
        .map(|r| KnobImportance {
            knob: r.knob,
            variance_fraction: (r.variance / total_var).clamp(0.0, 1.0),
            effect_span: r.span,
            best_value: r.best_value,
            sample_count: n,
        })
        .collect();

    out.sort_by(|a, b| {
        b.variance_fraction
            .total_cmp(&a.variance_fraction)
            .then_with(|| b.effect_span.total_cmp(&a.effect_span))
            .then_with(|| a.knob.cmp(&b.knob))
    });
    out
}

// ---------------------------------------------------------------------------
// Internal math & RNG helpers
// ---------------------------------------------------------------------------

fn encode_observations(
    codec: &SpaceCodec,
    observations: &[SurrogateObservation],
) -> (Vec<Vec<EncodedCoord>>, Vec<f64>, Vec<bool>) {
    let mut encoded = Vec::with_capacity(observations.len());
    let mut losses = Vec::with_capacity(observations.len());
    let mut guards = Vec::with_capacity(observations.len());

    for obs in observations {
        if let Some(coords) = codec.encode(&obs.knobs) {
            encoded.push(coords);
            losses.push(obs.loss);
            guards.push(obs.guards_passed);
        }
    }
    (encoded, losses, guards)
}

fn compute_penalized_losses(raw_losses: &[f64], guards: &[bool]) -> Vec<f64> {
    let mut feas_min = f64::INFINITY;
    let mut feas_max = f64::NEG_INFINITY;
    for (&loss, &ok) in raw_losses.iter().zip(guards.iter()) {
        if ok && loss.is_finite() {
            feas_min = feas_min.min(loss);
            feas_max = feas_max.max(loss);
        }
    }
    let penalty_floor = if feas_min.is_finite() && feas_max.is_finite() {
        let span = (feas_max - feas_min).max(0.25);
        feas_max + 0.5 * span + 0.25
    } else {
        let max_any = raw_losses
            .iter()
            .copied()
            .filter(|v| v.is_finite())
            .fold(1.0_f64, f64::max);
        max_any + 0.5
    };

    raw_losses
        .iter()
        .zip(guards.iter())
        .map(|(&loss, &ok)| {
            if ok && loss.is_finite() {
                loss
            } else if loss.is_finite() {
                loss.max(penalty_floor)
            } else {
                penalty_floor
            }
        })
        .collect()
}

fn norm_pdf(z: f64) -> f64 {
    const INV_SQRT_2PI: f64 = 0.398_942_280_401_432_7;
    INV_SQRT_2PI * (-0.5 * z * z).exp()
}

/// Standard normal CDF via Abramowitz & Stegun 7.1.26 (`|err| <= 1.5e-7`).
fn norm_cdf(z: f64) -> f64 {
    0.5 * (1.0 + erf_approx(z / std::f64::consts::SQRT_2))
}

fn erf_approx(x: f64) -> f64 {
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let ax = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * ax);
    let y = 1.0
        - (((((1.061_405_429 * t - 1.453_152_027) * t) + 1.421_413_741) * t - 0.284_496_736) * t
            + 0.254_829_592)
            * t
            * (-ax * ax).exp();
    sign * y
}

fn sigmoid(x: f64) -> f64 {
    if x >= 0.0 {
        1.0 / (1.0 + (-x).exp())
    } else {
        let ex = x.exp();
        ex / (1.0 + ex)
    }
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self {
            state: seed.wrapping_add(0x9E37_79B9_7F4A_7C15),
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_f64(&mut self) -> f64 {
        // 53-bit uniform float in [0.0, 1.0).
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    fn next_normal(&mut self) -> f64 {
        let u1 = self.next_f64().max(1e-12);
        let u2 = self.next_f64();
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
}
