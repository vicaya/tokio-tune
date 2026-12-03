//! Regime-aware statistical engine, guards, minimax-regret cross-scenario
//! ranking, and `trials-*.jsonl` persistence (`docs/design.md` §6, §8, §9).
//!
//! All distribution functions (Student-t CDF and quantile via regularized
//! incomplete beta + Lanczos `ln_gamma`) are implemented in pure Rust with
//! `#![forbid(unsafe_code)]` and zero external numerical dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio_tune::HostFingerprint;
use tokio_tune_probe::{NstatCrossCheckReport, TransportCountersDelta};

use crate::harness_config::{AggregateMethod, EquivalenceMarginConfig, KnobValue};

/// Schema version stamped onto every `trials-*.jsonl` line.
pub const TRIAL_SCHEMA_VERSION: u32 = 1;

/// Errors returned by statistical evaluation, calibration, or JSONL I/O.
#[derive(Debug, thiserror::Error)]
pub enum StatsError {
    /// Invalid numerical parameter or domain argument.
    #[error("invalid statistical argument `{field}`: {reason}")]
    InvalidInput {
        /// Parameter name.
        field: String,
        /// Explanation.
        reason: String,
    },

    /// Baseline knee calibration could not find a sustainable rate within SLO.
    #[error("baseline knee calibration failed: {reason}")]
    CalibrationFailed {
        /// Detailed explanation.
        reason: String,
    },

    /// Filesystem I/O error reading or writing `trials-*.jsonl`.
    #[error("I/O error at {}: {source}", path.display())]
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Malformed JSONL record or unsupported `schema_version`.
    #[error("failed to parse trial JSONL {} line {line}: {reason}", path.display())]
    JsonlParse {
        /// File path.
        path: PathBuf,
        /// 1-indexed line number.
        line: usize,
        /// Error explanation.
        reason: String,
    },
}

fn invalid_input(field: impl Into<String>, reason: impl Into<String>) -> StatsError {
    StatsError::InvalidInput {
        field: field.into(),
        reason: reason.into(),
    }
}

// ============================================================================
// Pure-Rust exact Student-t CDF and quantile (Lanczos ln_gamma + Lentz I_x)
// ============================================================================

/// Lanczos approximation of `ln(Gamma(z))` for `z > 0` (double-precision
/// accuracy ~15 significant digits).
fn ln_gamma(z: f64) -> f64 {
    const G: f64 = 7.0;
    #[allow(clippy::excessive_precision)]
    const COEFFS: [f64; 9] = [
        0.999_999_999_999_809_93,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_13,
        -176.615_029_162_140_59,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_571_6e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if z < 0.5 {
        // Euler reflection formula: Gamma(z) * Gamma(1 - z) = pi / sin(pi * z)
        return std::f64::consts::PI.ln()
            - (std::f64::consts::PI * z).sin().ln()
            - ln_gamma(1.0 - z);
    }
    let zm1 = z - 1.0;
    let mut x = COEFFS[0];
    for (idx, &c) in COEFFS.iter().enumerate().skip(1) {
        x += c / (zm1 + idx as f64);
    }
    let t = zm1 + G + 0.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (zm1 + 0.5) * t.ln() - t + x.ln()
}

/// Evaluate the continued fraction for the regularized incomplete beta function
/// via Lentz's modified algorithm (`a > 0, b > 0, 0 < x < 1`).
fn betacf(a: f64, b: f64, x: f64) -> f64 {
    const MAX_ITER: usize = 300;
    const EPS: f64 = 1e-14;
    const FPMIN: f64 = 1e-300;

    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;

    for m in 1..=MAX_ITER {
        let mf = m as f64;
        let m2 = 2.0 * mf;
        // Even step
        let aa = mf * (b - mf) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;

        // Odd step
        let aa = -(a + mf) * (qab + mf) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() <= EPS {
            break;
        }
    }
    h
}

/// Regularized incomplete beta function `I_x(a, b)` for `a > 0, b > 0, 0 <= x <= 1`,
/// taking precomputed `one_minus_x = 1 - x` to prevent catastrophic cancellation
/// when `x` is very close to `1`.
fn regularized_incomplete_beta(a: f64, b: f64, x: f64, one_minus_x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 || one_minus_x <= 0.0 {
        return 1.0;
    }
    let ln_bt = ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * one_minus_x.ln();
    let bt = ln_bt.exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        (bt * betacf(a, b, x) / a).clamp(0.0, 1.0)
    } else {
        (1.0 - bt * betacf(b, a, one_minus_x) / b).clamp(0.0, 1.0)
    }
}

/// Probability density function of Student's t-distribution with `df >= 1`.
fn student_t_pdf(t: f64, df: usize) -> f64 {
    let nu = df as f64;
    let ln_coeff =
        ln_gamma(0.5 * (nu + 1.0)) - ln_gamma(0.5 * nu) - 0.5 * (nu * std::f64::consts::PI).ln();
    (ln_coeff - 0.5 * (nu + 1.0) * (1.0 + (t * t) / nu).ln()).exp()
}

/// Cumulative distribution function `P(T <= t)` of Student's t-distribution
/// with `df >= 1` degrees of freedom.
pub fn student_t_cdf(t: f64, df: usize) -> Result<f64, StatsError> {
    if df == 0 {
        return Err(invalid_input("df", "degrees of freedom must be >= 1"));
    }
    if t.is_nan() {
        return Err(invalid_input("t", "t-statistic cannot be NaN"));
    }
    if t.is_infinite() {
        return Ok(if t.is_sign_positive() { 1.0 } else { 0.0 });
    }
    if t == 0.0 {
        return Ok(0.5);
    }
    let nu = df as f64;
    let r = t / nu.sqrt();
    let r2 = r * r;
    if !r2.is_finite() {
        return Ok(if t > 0.0 { 1.0 } else { 0.0 });
    }
    let x = 1.0 / (1.0 + r2);
    let one_minus_x = r2 / (1.0 + r2);
    let ib = regularized_incomplete_beta(0.5 * nu, 0.5, x, one_minus_x);
    let cdf = if t > 0.0 { 1.0 - 0.5 * ib } else { 0.5 * ib };
    Ok(cdf.clamp(0.0, 1.0))
}

/// Quantile (inverse CDF) `t_{p, df}` of Student's t-distribution for
/// `0 < p < 1` and `df >= 1`, solved to `< 1e-12` relative accuracy using
/// safeguarded Newton-Raphson with bisection fallback.
pub fn student_t_quantile(p: f64, df: usize) -> Result<f64, StatsError> {
    if df == 0 {
        return Err(invalid_input("df", "degrees of freedom must be >= 1"));
    }
    if !p.is_finite() || p <= 0.0 || p >= 1.0 {
        return Err(invalid_input(
            "p",
            format!("probability p must be finite and in (0, 1), got {p}"),
        ));
    }
    if (p - 0.5).abs() <= f64::EPSILON {
        return Ok(0.0);
    }
    if p < 0.5 {
        return Ok(-student_t_quantile(1.0 - p, df)?);
    }
    if df == 1 {
        // Exact Cauchy quantile: tan(pi * (p - 0.5))
        return Ok((std::f64::consts::PI * (p - 0.5)).tan());
    }

    // Bracket [lo, hi] such that cdf(lo) < p <= cdf(hi).
    let mut lo = 0.0f64;
    let mut hi = 1.0f64;
    while student_t_cdf(hi, df)? < p {
        lo = hi;
        hi *= 2.0;
        if hi > 1e12 {
            break;
        }
    }

    let mut x = 0.5 * (lo + hi);
    for _ in 0..120 {
        let fx = student_t_cdf(x, df)? - p;
        if fx.abs() <= 1e-13 || (hi - lo) <= 1e-13 * (1.0 + x.abs()) {
            return Ok(x);
        }
        if fx < 0.0 {
            lo = x;
        } else {
            hi = x;
        }
        let pdf = student_t_pdf(x, df);
        let next = if pdf > 1e-30 {
            let cand = x - fx / pdf;
            if cand > lo && cand < hi {
                cand
            } else {
                0.5 * (lo + hi)
            }
        } else {
            0.5 * (lo + hi)
        };
        x = next;
    }
    Ok(0.5 * (lo + hi))
}

// ============================================================================
// Regimes & baseline knee calibration (§6.2)
// ============================================================================

/// Load regime from `docs/design.md` §6.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Regime {
    /// 5% of baseline knee — constraint: latency equivalence + idle CPU guard.
    Idle,
    /// 50% of baseline knee — constraint: latency equivalence.
    Moderate,
    /// 90% of baseline knee — objective: minimize p99.
    Peak,
    /// 110% of baseline knee — constraint: no collapse (goodput >= baseline, errors bounded).
    Overload,
    /// Search for maximum sustainable rate within SLO — objective: maximize knee.
    Knee,
}

/// Statistical role of a [`Regime`] in §6.2 evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegimeRole {
    /// Low/moderate-load TOST equivalence constraint.
    EquivalenceConstraint,
    /// Primary high-load p99 minimization objective.
    MinimizeP99Objective,
    /// Overload no-collapse constraint.
    NoCollapseConstraint,
    /// Maximum sustainable throughput (knee) objective.
    MaximizeKneeObjective,
}

impl Regime {
    /// Canonical ordered list of all five §6.2 regimes.
    pub const ALL: [Self; 5] = [
        Self::Idle,
        Self::Moderate,
        Self::Peak,
        Self::Overload,
        Self::Knee,
    ];

    /// Fixed-rate multiplier relative to the baseline knee (`None` for [`Self::Knee`]).
    #[must_use]
    pub const fn knee_multiplier(self) -> Option<f64> {
        match self {
            Self::Idle => Some(0.05),
            Self::Moderate => Some(0.50),
            Self::Peak => Some(0.90),
            Self::Overload => Some(1.10),
            Self::Knee => None,
        }
    }

    /// Offered absolute rate (req/s) for a given `baseline_knee_rps`.
    #[must_use]
    pub fn rate_for_knee(self, baseline_knee_rps: f64) -> Option<f64> {
        self.knee_multiplier().map(|m| baseline_knee_rps * m)
    }

    /// Role of this regime in candidate acceptance and ranking.
    #[must_use]
    pub const fn role(self) -> RegimeRole {
        match self {
            Self::Idle | Self::Moderate => RegimeRole::EquivalenceConstraint,
            Self::Peak => RegimeRole::MinimizeP99Objective,
            Self::Overload => RegimeRole::NoCollapseConstraint,
            Self::Knee => RegimeRole::MaximizeKneeObjective,
        }
    }
}

/// Concrete fixed-rate schedule derived from a calibrated baseline knee (§6.2).
///
/// All candidates for a `(host_class, scenario)` are evaluated at these exact
/// absolute rates so comparisons are apples-to-apples.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RegimeSchedule {
    /// Baseline sustainable knee rate (req/s).
    pub baseline_knee_rps: f64,
    /// `idle` absolute rate (`0.05 * baseline_knee_rps`).
    pub idle_rps: f64,
    /// `moderate` absolute rate (`0.50 * baseline_knee_rps`).
    pub moderate_rps: f64,
    /// `peak` absolute rate (`0.90 * baseline_knee_rps`).
    pub peak_rps: f64,
    /// `overload` absolute rate (`1.10 * baseline_knee_rps`).
    pub overload_rps: f64,
}

impl RegimeSchedule {
    /// Derive the four fixed-rate regimes from a validated `baseline_knee_rps > 0`.
    pub fn from_baseline_knee(baseline_knee_rps: f64) -> Result<Self, StatsError> {
        if !baseline_knee_rps.is_finite() || baseline_knee_rps <= 0.0 {
            return Err(invalid_input(
                "baseline_knee_rps",
                format!("baseline knee must be finite and > 0, got {baseline_knee_rps}"),
            ));
        }
        Ok(Self {
            baseline_knee_rps,
            idle_rps: baseline_knee_rps * 0.05,
            moderate_rps: baseline_knee_rps * 0.50,
            peak_rps: baseline_knee_rps * 0.90,
            overload_rps: baseline_knee_rps * 1.10,
        })
    }

    /// Return the fixed absolute rate for `regime` (`None` for [`Regime::Knee`]).
    #[must_use]
    pub const fn rate_for(&self, regime: Regime) -> Option<f64> {
        match regime {
            Regime::Idle => Some(self.idle_rps),
            Regime::Moderate => Some(self.moderate_rps),
            Regime::Peak => Some(self.peak_rps),
            Regime::Overload => Some(self.overload_rps),
            Regime::Knee => None,
        }
    }
}

/// Configuration for open-loop baseline knee calibration (§6.2).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct KneeCalibrationConfig {
    /// Initial probe rate in req/s.
    pub initial_rate_rps: f64,
    /// Hard upper bound on probe rate in req/s.
    pub max_rate_rps: f64,
    /// Multiplicative ramp factor during exponential search (default `1.5`).
    pub ramp_factor: f64,
    /// Relative binary-refinement stop tolerance `(hi - lo) / lo` (default `0.02`).
    pub rel_tolerance: f64,
    /// Maximum total valid probe iterations (default `24`).
    pub max_steps: usize,
    /// Maximum consecutive invalid/contaminated probe retries at one rate (default `3`).
    pub max_invalid_retries: usize,
    /// Effective p99 latency SLO in nanoseconds (including scenario RTT when applicable).
    pub effective_p99_slo_ns: u64,
    /// Maximum acceptable error fraction in `[0.0, 1.0]`.
    pub max_error_rate: f64,
}

impl KneeCalibrationConfig {
    /// Create a [`KneeCalibrationConfig`] with sensible §6.2 defaults.
    #[must_use]
    pub fn new(
        initial_rate_rps: f64,
        max_rate_rps: f64,
        effective_p99_slo_ns: u64,
        max_error_rate: f64,
    ) -> Self {
        Self {
            initial_rate_rps,
            max_rate_rps,
            ramp_factor: 1.5,
            rel_tolerance: 0.02,
            max_steps: 24,
            max_invalid_retries: 3,
            effective_p99_slo_ns,
            max_error_rate,
        }
    }

    /// Validate calibration parameters.
    pub fn validate(&self) -> Result<(), StatsError> {
        if !self.initial_rate_rps.is_finite() || self.initial_rate_rps <= 0.0 {
            return Err(invalid_input("initial_rate_rps", "must be finite and > 0"));
        }
        if !self.max_rate_rps.is_finite() || self.max_rate_rps < self.initial_rate_rps {
            return Err(invalid_input(
                "max_rate_rps",
                "must be finite and >= initial_rate_rps",
            ));
        }
        if !self.ramp_factor.is_finite() || self.ramp_factor <= 1.0 {
            return Err(invalid_input("ramp_factor", "must be finite and > 1.0"));
        }
        if !self.rel_tolerance.is_finite() || self.rel_tolerance <= 0.0 {
            return Err(invalid_input("rel_tolerance", "must be finite and > 0.0"));
        }
        if self.max_steps == 0 {
            return Err(invalid_input("max_steps", "must be >= 1"));
        }
        if self.effective_p99_slo_ns == 0 {
            return Err(invalid_input("effective_p99_slo_ns", "must be > 0"));
        }
        if !self.max_error_rate.is_finite()
            || self.max_error_rate < 0.0
            || self.max_error_rate > 1.0
        {
            return Err(invalid_input(
                "max_error_rate",
                "must be finite and in [0.0, 1.0]",
            ));
        }
        Ok(())
    }
}

/// Outcome of a single open-loop probe step during knee calibration.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct KneeProbeResult {
    /// Offered open-loop arrival rate (req/s).
    pub offered_rps: f64,
    /// Observed p99 latency in nanoseconds.
    pub p99_ns: u64,
    /// Observed error fraction in `[0.0, 1.0]`.
    pub error_rate: f64,
    /// `false` if the probe was discarded (e.g. steal time, loadgen CPU saturation,
    /// or missing netns counters).
    pub valid: bool,
}

impl KneeProbeResult {
    /// Return `true` when the probe is valid and satisfies both p99 SLO and
    /// error-rate bounds.
    #[must_use]
    pub fn within_slo(&self, cfg: &KneeCalibrationConfig) -> bool {
        self.valid
            && self.p99_ns <= cfg.effective_p99_slo_ns
            && self.error_rate.is_finite()
            && self.error_rate >= 0.0
            && self.error_rate <= cfg.max_error_rate
    }
}

/// Completed baseline knee calibration report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KneeCalibration {
    /// Highest verified sustainable rate within SLO (req/s).
    pub knee_rps: f64,
    /// Lowest observed rate that violated SLO (`None` if `max_rate_rps` stayed within SLO).
    pub upper_fail_rps: Option<f64>,
    /// `true` if `max_rate_rps` was reached without violating SLO.
    pub hit_upper_bound: bool,
    /// Derived fixed-rate regime schedule.
    pub schedule: RegimeSchedule,
    /// Full chronological log of all executed probes (including discarded retries).
    pub probes: Vec<KneeProbeResult>,
}

/// Run baseline knee calibration (exponential ramp + binary refinement, §6.2)
/// using a caller-supplied open-loop `probe_fn(rate_rps)`.
pub fn calibrate_knee<F>(
    config: &KneeCalibrationConfig,
    mut probe_fn: F,
) -> Result<KneeCalibration, StatsError>
where
    F: FnMut(f64) -> Result<KneeProbeResult, StatsError>,
{
    config.validate()?;
    let mut probes = Vec::new();
    let mut valid_steps = 0usize;

    let mut run_probe =
        |rate: f64, probes: &mut Vec<KneeProbeResult>| -> Result<KneeProbeResult, StatsError> {
            for _attempt in 0..=config.max_invalid_retries {
                let res = probe_fn(rate)?;
                probes.push(res);
                if res.valid {
                    return Ok(res);
                }
            }
            Err(StatsError::CalibrationFailed {
                reason: format!(
                    "exceeded {} invalid/contaminated probe retries at {rate:.2} req/s",
                    config.max_invalid_retries
                ),
            })
        };

    // Phase 1: Establish passing lower bound `low_pass` and failing upper bound `high_fail`.
    let mut rate = config.initial_rate_rps;
    let first = run_probe(rate, &mut probes)?;
    valid_steps += 1;

    let (mut low_pass, mut high_fail) = if first.within_slo(config) {
        let mut lo = rate;
        let mut hi: Option<f64> = None;
        while lo < config.max_rate_rps && valid_steps < config.max_steps {
            let next = (lo * config.ramp_factor).min(config.max_rate_rps);
            if next <= lo {
                break;
            }
            let res = run_probe(next, &mut probes)?;
            valid_steps += 1;
            if res.within_slo(config) {
                lo = next;
            } else {
                hi = Some(next);
                break;
            }
        }
        (lo, hi)
    } else {
        // Initial rate already violated SLO: back off exponentially until finding a passing rate.
        let mut hi = rate;
        let mut found_lo: Option<f64> = None;
        while valid_steps < config.max_steps {
            rate /= config.ramp_factor;
            if rate < 1e-3 {
                break;
            }
            let res = run_probe(rate, &mut probes)?;
            valid_steps += 1;
            if res.within_slo(config) {
                found_lo = Some(rate);
                break;
            }
            hi = rate;
        }
        let lo = found_lo.ok_or_else(|| StatsError::CalibrationFailed {
            reason: format!(
                "no sustainable rate within SLO found down to {rate:.4} req/s (initial {} req/s failed)",
                config.initial_rate_rps
            ),
        })?;
        (lo, Some(hi))
    };

    // Phase 2: Binary refinement on `[low_pass, high_fail]`.
    if let Some(mut hi) = high_fail {
        while valid_steps < config.max_steps && (hi - low_pass) / low_pass > config.rel_tolerance {
            let mid = 0.5 * (low_pass + hi);
            let res = run_probe(mid, &mut probes)?;
            valid_steps += 1;
            if res.within_slo(config) {
                low_pass = mid;
            } else {
                hi = mid;
            }
        }
        high_fail = Some(hi);
    }

    let hit_upper_bound = high_fail.is_none()
        && (low_pass - config.max_rate_rps).abs() <= 1e-9 * config.max_rate_rps.max(1.0);
    let schedule = RegimeSchedule::from_baseline_knee(low_pass)?;
    Ok(KneeCalibration {
        knee_rps: low_pass,
        upper_fail_rps: high_fail,
        hit_upper_bound,
        schedule,
        probes,
    })
}

// ============================================================================
// Paired A/B/A/B evaluation, Student-t CIs, and TOST equivalence (§6.2)
// ============================================================================

/// Execution order within a single paired A/B replicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbOrder {
    /// Baseline (`A`) executed immediately before candidate (`B`).
    Ab,
    /// Candidate (`B`) executed immediately before baseline (`A`).
    Ba,
}

/// One paired baseline-vs-candidate measurement (`diff = candidate - baseline`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PairedSample {
    /// 0-indexed replicate number.
    pub pair_index: usize,
    /// Run order within this pair (`A/B` or `B/A`).
    pub order: AbOrder,
    /// Baseline measurement (e.g. latency in nanoseconds, or knee rate in req/s).
    pub baseline: f64,
    /// Candidate measurement in the same units as `baseline`.
    pub candidate: f64,
}

impl PairedSample {
    /// Construct a new [`PairedSample`].
    #[must_use]
    pub const fn new(pair_index: usize, order: AbOrder, baseline: f64, candidate: f64) -> Self {
        Self {
            pair_index,
            order,
            baseline,
            candidate,
        }
    }

    /// Paired difference `candidate - baseline`.
    #[must_use]
    pub fn diff(self) -> f64 {
        self.candidate - self.baseline
    }
}

/// Summary statistics and two-sided Student-t confidence interval for paired
/// A/B replicates (`diff = candidate - baseline`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PairedSummary {
    /// Number of paired replicates (`n >= 2`).
    pub n_pairs: usize,
    /// Degrees of freedom (`n - 1`).
    pub df: usize,
    /// Arithmetic mean of baseline values.
    pub mean_baseline: f64,
    /// Arithmetic mean of candidate values.
    pub mean_candidate: f64,
    /// Arithmetic mean of paired differences `candidate - baseline`.
    pub mean_diff: f64,
    /// Relative change `mean_diff / mean_baseline`.
    pub relative_change: f64,
    /// Sample standard deviation of paired differences (`n - 1` denominator).
    pub std_dev_diff: f64,
    /// Standard error of the mean paired difference (`std_dev_diff / sqrt(n)`).
    pub std_err_diff: f64,
    /// Two-sided `(1 - alpha)` CI lower bound on `mean_diff`.
    pub ci_lower: f64,
    /// Two-sided `(1 - alpha)` CI upper bound on `mean_diff`.
    pub ci_upper: f64,
    /// Significance level `alpha` used for the CI.
    pub alpha: f64,
    /// Two-sided p-value testing `H0: mean_diff == 0`.
    pub p_value_two_sided: f64,
}

fn validate_unique_pair_indices(samples: &[PairedSample]) -> Result<(), StatsError> {
    let mut seen = BTreeSet::new();
    for s in samples {
        if !seen.insert(s.pair_index) {
            return Err(invalid_input(
                "samples",
                format!(
                    "duplicate pair_index {} in paired samples (replayed or retried replicates must be deduplicated before statistical evaluation)",
                    s.pair_index
                ),
            ));
        }
    }
    Ok(())
}

impl PairedSummary {
    /// Compute exact paired A/B summary statistics and two-sided `(1 - alpha)` CI.
    pub fn from_samples(samples: &[PairedSample], alpha: f64) -> Result<Self, StatsError> {
        validate_unique_pair_indices(samples)?;
        if samples.len() < 2 {
            return Err(invalid_input(
                "samples",
                format!(
                    "at least 2 paired samples are required, got {}",
                    samples.len()
                ),
            ));
        }
        if !alpha.is_finite() || alpha <= 0.0 || alpha >= 0.5 {
            return Err(invalid_input(
                "alpha",
                format!("alpha must be finite and in (0, 0.5), got {alpha}"),
            ));
        }

        let n = samples.len();
        let nf = n as f64;
        let mut sum_base = 0.0;
        let mut sum_cand = 0.0;
        let mut diffs = Vec::with_capacity(n);
        for (idx, s) in samples.iter().enumerate() {
            if !s.baseline.is_finite() || !s.candidate.is_finite() {
                return Err(invalid_input(
                    format!("samples[{idx}]"),
                    "baseline and candidate measurements must be finite",
                ));
            }
            if s.baseline < 0.0 || s.candidate < 0.0 {
                return Err(invalid_input(
                    format!("samples[{idx}]"),
                    "measurements must be non-negative",
                ));
            }
            sum_base += s.baseline;
            sum_cand += s.candidate;
            diffs.push(s.diff());
        }

        let mean_baseline = sum_base / nf;
        if mean_baseline <= 0.0 {
            return Err(invalid_input(
                "samples",
                "mean baseline measurement must be > 0",
            ));
        }
        let mean_candidate = sum_cand / nf;
        let mean_diff = diffs.iter().sum::<f64>() / nf;
        let df = n - 1;
        let ss: f64 = diffs.iter().map(|d| (d - mean_diff).powi(2)).sum();
        let std_dev_diff = (ss / (df as f64)).sqrt();
        let std_err_diff = std_dev_diff / nf.sqrt();
        let t_crit = student_t_quantile(1.0 - 0.5 * alpha, df)?;
        let half_width = t_crit * std_err_diff;

        let p_value_two_sided = if std_err_diff == 0.0 {
            if mean_diff == 0.0 { 1.0 } else { 0.0 }
        } else {
            let t_abs = (mean_diff / std_err_diff).abs();
            (2.0 * (1.0 - student_t_cdf(t_abs, df)?)).clamp(0.0, 1.0)
        };

        Ok(Self {
            n_pairs: n,
            df,
            mean_baseline,
            mean_candidate,
            mean_diff,
            relative_change: mean_diff / mean_baseline,
            std_dev_diff,
            std_err_diff,
            ci_lower: mean_diff - half_width,
            ci_upper: mean_diff + half_width,
            alpha,
            p_value_two_sided,
        })
    }

    /// Return `true` when the entire `(1 - alpha)` CI lies strictly below `0`
    /// (statistically significant reduction, e.g. lower latency).
    #[must_use]
    pub fn significantly_lower(&self) -> bool {
        self.ci_upper < 0.0
    }

    /// Return `true` when the entire `(1 - alpha)` CI lies strictly above `0`
    /// (statistically significant increase, e.g. latency regression or higher knee).
    #[must_use]
    pub fn significantly_higher(&self) -> bool {
        self.ci_lower > 0.0
    }
}

/// Outcome of a Two One-Sided Tests (TOST) equivalence evaluation (§6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TostVerdict {
    /// Equivalence strictly demonstrated (`max(p_lower, p_upper) < alpha`,
    /// equivalently the `(1 - 2*alpha)` CI lies strictly inside `(-margin, +margin)`).
    Equivalent,
    /// Equivalence NOT demonstrated (either true regression/shift outside margin,
    /// or noise makes the confidence interval too wide).
    NotEquivalent,
    /// Fewer than `min_pairs` paired samples were available (fail closed).
    InsufficientSamples,
}

/// Full report of a single TOST equivalence test on paired latency samples.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TostResult {
    /// Final equivalence verdict.
    pub verdict: TostVerdict,
    /// Effective equivalence margin `max(rel * mean_baseline, abs)` in nanoseconds.
    pub margin_ns: f64,
    /// Lower one-sided test p-value (`H0: mu_diff <= -margin`).
    pub p_lower: f64,
    /// Upper one-sided test p-value (`H0: mu_diff >= +margin`).
    pub p_upper: f64,
    /// Overall TOST p-value (`max(p_lower, p_upper)`).
    pub p_tost: f64,
    /// `(1 - 2*alpha)` TOST confidence interval lower bound (`None` when insufficient samples).
    pub tost_ci_lower: Option<f64>,
    /// `(1 - 2*alpha)` TOST confidence interval upper bound (`None` when insufficient samples).
    pub tost_ci_upper: Option<f64>,
    /// Underlying paired summary statistics (`None` if insufficient samples).
    pub summary: Option<PairedSummary>,
}

/// Run a paired Two One-Sided Tests (TOST) equivalence test at significance
/// level `alpha` with equivalence margin `max(rel * mean_baseline, abs)` (§6.2).
///
/// Passes (`TostVerdict::Equivalent`) **only** when equivalence is affirmatively
/// demonstrated (`max(p_lower, p_upper) < alpha`) across distinct paired
/// replicates; duplicate `pair_index` values return [`StatsError::InvalidInput`],
/// and noisy wide confidence intervals or insufficient samples fail closed.
pub fn evaluate_tost(
    samples: &[PairedSample],
    margin_cfg: &EquivalenceMarginConfig,
    alpha: f64,
    min_pairs: usize,
) -> Result<TostResult, StatsError> {
    if !alpha.is_finite() || alpha <= 0.0 || alpha >= 0.5 {
        return Err(invalid_input(
            "alpha",
            format!("alpha must be finite and in (0, 0.5), got {alpha}"),
        ));
    }
    margin_cfg
        .validate()
        .map_err(|e| invalid_input("margin", e.to_string()))?;
    validate_unique_pair_indices(samples)?;
    let required = min_pairs.max(2);
    if samples.len() < required {
        return Ok(TostResult {
            verdict: TostVerdict::InsufficientSamples,
            margin_ns: margin_cfg.abs.as_duration().as_nanos() as f64,
            p_lower: 1.0,
            p_upper: 1.0,
            p_tost: 1.0,
            tost_ci_lower: None,
            tost_ci_upper: None,
            summary: None,
        });
    }

    let summary = PairedSummary::from_samples(samples, alpha)?;
    let margin_ns = margin_cfg.margin_ns(summary.mean_baseline);
    if !margin_ns.is_finite() || margin_ns <= 0.0 {
        return Err(invalid_input(
            "margin",
            "effective equivalence margin must be finite and > 0",
        ));
    }

    let t_crit_one_sided = student_t_quantile(1.0 - alpha, summary.df)?;
    let half_width_tost = t_crit_one_sided * summary.std_err_diff;
    let tost_ci_lower = summary.mean_diff - half_width_tost;
    let tost_ci_upper = summary.mean_diff + half_width_tost;

    let (p_lower, p_upper) = if summary.std_err_diff == 0.0 {
        // Zero-variance paired samples: strictly equivalent iff |mean_diff| < margin.
        let pl = if summary.mean_diff > -margin_ns {
            0.0
        } else {
            1.0
        };
        let pu = if summary.mean_diff < margin_ns {
            0.0
        } else {
            1.0
        };
        (pl, pu)
    } else {
        let t_lower = (summary.mean_diff + margin_ns) / summary.std_err_diff;
        let t_upper = (summary.mean_diff - margin_ns) / summary.std_err_diff;
        let pl = (1.0 - student_t_cdf(t_lower, summary.df)?).clamp(0.0, 1.0);
        let pu = student_t_cdf(t_upper, summary.df)?.clamp(0.0, 1.0);
        (pl, pu)
    };

    let p_tost = p_lower.max(p_upper);
    let verdict = if p_tost < alpha {
        TostVerdict::Equivalent
    } else {
        TostVerdict::NotEquivalent
    };

    Ok(TostResult {
        verdict,
        margin_ns,
        p_lower,
        p_upper,
        p_tost,
        tost_ci_lower: Some(tost_ci_lower),
        tost_ci_upper: Some(tost_ci_upper),
        summary: Some(summary),
    })
}

/// Joint p50 + p99 low/moderate-load latency equivalence check (§6.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencyEquivalenceReport {
    /// `true` iff BOTH p50 AND p99 TOST equivalence tests passed.
    pub passed: bool,
    /// p50 TOST result.
    pub p50: TostResult,
    /// p99 TOST result.
    pub p99: TostResult,
}

/// Evaluate §6.2 latency neutrality on BOTH p50 and p99 using TOST.
pub fn evaluate_latency_equivalence(
    p50_pairs: &[PairedSample],
    p99_pairs: &[PairedSample],
    margin_cfg: &EquivalenceMarginConfig,
    alpha: f64,
    min_pairs: usize,
) -> Result<LatencyEquivalenceReport, StatsError> {
    let p50 = evaluate_tost(p50_pairs, margin_cfg, alpha, min_pairs)?;
    let p99 = evaluate_tost(p99_pairs, margin_cfg, alpha, min_pairs)?;
    let passed = p50.verdict == TostVerdict::Equivalent && p99.verdict == TostVerdict::Equivalent;
    Ok(LatencyEquivalenceReport { passed, p50, p99 })
}

// ============================================================================
// §6.2 Guards: Idle CPU/request, Network Health, Overload No-Collapse
// ============================================================================

/// Three-state guard verdict distinguishing clean pass, real regression fail,
/// and invalid/missing telemetry discard (fail closed, §6.2 / §8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum GuardVerdict {
    /// Guard satisfied cleanly.
    Pass,
    /// Candidate violated the guard threshold.
    Fail {
        /// Specific violation details.
        reason: String,
    },
    /// Required telemetry was missing, incomplete, or inconsistent; trial MUST
    /// be discarded rather than scored as passing (§8).
    Discard {
        /// Explanation of missing or invalid telemetry.
        reason: String,
    },
}

impl GuardVerdict {
    /// Return `true` iff the verdict is [`Self::Pass`].
    #[must_use]
    pub const fn is_pass(&self) -> bool {
        matches!(self, Self::Pass)
    }

    /// Return `true` iff the verdict requires discarding the trial.
    #[must_use]
    pub const fn is_discard(&self) -> bool {
        matches!(self, Self::Discard { .. })
    }
}

/// Per-trial CPU telemetry input for the §6.2 idle CPU/request guard.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CpuRequestSample {
    /// Total process CPU seconds (user + system) consumed during the measurement window.
    /// `None` forces [`GuardVerdict::Discard`].
    pub cpu_secs: Option<f64>,
    /// Total completed requests during the same measurement window.
    pub completed_requests: u64,
}

/// Evaluation report for the §6.2 idle CPU/request guard (`<= 1.05x`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdleCpuGuardReport {
    /// Pass / Fail / Discard verdict.
    pub verdict: GuardVerdict,
    /// Baseline CPU-seconds per request (`None` when discarded).
    pub baseline_cpu_per_req: Option<f64>,
    /// Candidate CPU-seconds per request (`None` when discarded).
    pub candidate_cpu_per_req: Option<f64>,
    /// `candidate_cpu_per_req / baseline_cpu_per_req` ratio (`None` when discarded).
    pub ratio: Option<f64>,
    /// Configured upper ratio threshold (default `1.05`).
    pub max_ratio: f64,
}

/// Evaluate the §6.2 idle CPU/request guard (`candidate <= baseline * max_ratio`).
///
/// Fails closed (`GuardVerdict::Discard`) when CPU telemetry is missing,
/// negative, non-finite, or zero completed requests are recorded.
pub fn evaluate_idle_cpu_guard(
    baseline: &[CpuRequestSample],
    candidate: &[CpuRequestSample],
    max_ratio: f64,
) -> Result<IdleCpuGuardReport, StatsError> {
    if !max_ratio.is_finite() || max_ratio < 1.0 {
        return Err(invalid_input(
            "max_ratio",
            format!("cpu guard max_ratio must be finite and >= 1.0, got {max_ratio}"),
        ));
    }

    let aggregate = |label: &str, samples: &[CpuRequestSample]| -> Result<f64, String> {
        if samples.is_empty() {
            return Err(format!("no {label} idle CPU samples available"));
        }
        let mut total_cpu = 0.0f64;
        let mut total_reqs = 0u128;
        for (idx, s) in samples.iter().enumerate() {
            let Some(cpu) = s.cpu_secs else {
                return Err(format!(
                    "{label}[{idx}] missing process CPU telemetry (`cpu_secs` is None)"
                ));
            };
            if !cpu.is_finite() || cpu < 0.0 {
                return Err(format!(
                    "{label}[{idx}] invalid process CPU telemetry ({cpu})"
                ));
            }
            if s.completed_requests == 0 {
                return Err(format!("{label}[{idx}] recorded 0 completed requests"));
            }
            total_cpu += cpu;
            total_reqs += u128::from(s.completed_requests);
        }
        if total_reqs == 0 || !total_cpu.is_finite() {
            return Err(format!("{label} aggregate CPU telemetry is invalid"));
        }
        Ok(total_cpu / (total_reqs as f64))
    };

    let base_cpr = match aggregate("baseline", baseline) {
        Ok(v) if v > 0.0 => v,
        Ok(_) => {
            return Ok(IdleCpuGuardReport {
                verdict: GuardVerdict::Discard {
                    reason: "baseline idle CPU-seconds per request is 0 (cannot compute ratio)"
                        .to_owned(),
                },
                baseline_cpu_per_req: Some(0.0),
                candidate_cpu_per_req: None,
                ratio: None,
                max_ratio,
            });
        }
        Err(reason) => {
            return Ok(IdleCpuGuardReport {
                verdict: GuardVerdict::Discard { reason },
                baseline_cpu_per_req: None,
                candidate_cpu_per_req: None,
                ratio: None,
                max_ratio,
            });
        }
    };

    let cand_cpr = match aggregate("candidate", candidate) {
        Ok(v) => v,
        Err(reason) => {
            return Ok(IdleCpuGuardReport {
                verdict: GuardVerdict::Discard { reason },
                baseline_cpu_per_req: Some(base_cpr),
                candidate_cpu_per_req: None,
                ratio: None,
                max_ratio,
            });
        }
    };

    let ratio = cand_cpr / base_cpr;
    if !ratio.is_finite() {
        return Ok(IdleCpuGuardReport {
            verdict: GuardVerdict::Discard {
                reason: "non-finite idle CPU/request ratio".to_owned(),
            },
            baseline_cpu_per_req: Some(base_cpr),
            candidate_cpu_per_req: Some(cand_cpr),
            ratio: None,
            max_ratio,
        });
    }
    let verdict = if ratio <= max_ratio {
        GuardVerdict::Pass
    } else {
        GuardVerdict::Fail {
            reason: format!(
                "idle CPU/request ratio {ratio:.4}x exceeds guard limit {max_ratio:.4}x (baseline={base_cpr:.3e}s/req, candidate={cand_cpr:.3e}s/req)"
            ),
        }
    };

    Ok(IdleCpuGuardReport {
        verdict,
        baseline_cpu_per_req: Some(base_cpr),
        candidate_cpu_per_req: Some(cand_cpr),
        ratio: Some(ratio),
        max_ratio,
    })
}

/// Cross-check requirement for the §6.2 / §8 network health guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrossCheckPolicy {
    /// Require both `server` and `client` `nstat -az` cross-check reports to be
    /// present and passing (`docs/design.md` §8 local netns mode). Missing
    /// either report fails closed with [`GuardVerdict::Discard`].
    RequireBoth,
    /// Explicitly opt into probe-only evaluation without external `nstat`
    /// cross-checks (for providers where `nstat` snapshots are not collected).
    /// Any cross-check report that *is* supplied is still verified and fails
    /// closed on mismatch.
    ProbeOnly,
}

/// Inputs for the §6.2 / §8 network health guard across both `server` and
/// `client` network namespaces.
#[derive(Debug, Clone)]
pub struct NetworkHealthInput<'a> {
    /// Scenario name (e.g. `"lan"`, `"cross_region"`).
    pub scenario: &'a str,
    /// `true` when LAN zero-TCP-retransmit-increase guard applies.
    pub is_lan: bool,
    /// Whether `nstat -az` cross-check reports are mandatory for both endpoints
    /// ([`CrossCheckPolicy::RequireBoth`]) or explicitly probe-only
    /// ([`CrossCheckPolicy::ProbeOnly`]).
    pub cross_check_policy: CrossCheckPolicy,
    /// Candidate server-namespace counter deltas.
    pub candidate_server: Option<&'a TransportCountersDelta>,
    /// Candidate client-namespace counter deltas.
    pub candidate_client: Option<&'a TransportCountersDelta>,
    /// Baseline server-namespace counter deltas (required when `is_lan == true`).
    pub baseline_server: Option<&'a TransportCountersDelta>,
    /// Baseline client-namespace counter deltas (required when `is_lan == true`).
    pub baseline_client: Option<&'a TransportCountersDelta>,
    /// `nstat -az` cross-check report for the server namespace (required under
    /// [`CrossCheckPolicy::RequireBoth`]).
    pub server_cross_check: Option<&'a NstatCrossCheckReport>,
    /// `nstat -az` cross-check report for the client namespace (required under
    /// [`CrossCheckPolicy::RequireBoth`]).
    pub client_cross_check: Option<&'a NstatCrossCheckReport>,
}

/// Evaluation report for the §6.2 / §8 network health guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkHealthGuardReport {
    /// Pass / Fail / Discard verdict.
    pub verdict: GuardVerdict,
    /// Detailed counter violations (populated on `Fail`).
    pub violations: Vec<String>,
    /// Detailed missing/incomplete counter or cross-check issues (populated on `Discard`).
    pub discard_reasons: Vec<String>,
}

/// Evaluate the §6.2 / §8 network health guard across server and client
/// network namespaces:
/// - **Discard** (fail closed) if candidate server or client deltas are missing
///   or incomplete (including unverified netns, missing required UDP/TCP keys,
///   regressed counters, or parse errors), if LAN baseline deltas are missing or
///   incomplete, if [`CrossCheckPolicy::RequireBoth`] is selected and either
///   endpoint `nstat -az` cross-check report is missing, or if any supplied
///   `nstat -az` cross-check report failed.
/// - **Fail** if any UDP buffer error (`UdpRcvbufErrors`, `UdpSndbufErrors`,
///   and IPv6 `Udp6RcvbufErrors`/`Udp6SndbufErrors` when present) is non-zero
///   in either namespace, or if `is_lan` and candidate `TcpRetransSegs` exceeds
///   baseline `TcpRetransSegs` in either namespace.
#[must_use]
pub fn evaluate_network_health_guard(input: &NetworkHealthInput<'_>) -> NetworkHealthGuardReport {
    let mut discard_reasons = Vec::new();
    let mut violations = Vec::new();

    let check_complete = |label: &str,
                          delta: Option<&TransportCountersDelta>,
                          reasons: &mut Vec<String>| {
        match delta {
            None => reasons.push(format!("{label}: missing transport counter delta")),
            Some(d)
                if !d.complete
                    || !d.netns_verified
                    || d.netns_mismatch
                    || !d.missing_counters.is_empty()
                    || !d.regressed_counters.is_empty()
                    || !d.parse_errors.is_empty() =>
            {
                reasons.push(format!(
                    "{label}: incomplete transport counter delta (complete={}, netns_verified={}, netns_mismatch={}, missing={:?}, regressed={:?}, parse_errors={:?})",
                    d.complete,
                    d.netns_verified,
                    d.netns_mismatch,
                    d.missing_counters,
                    d.regressed_counters,
                    d.parse_errors
                ));
            }
            Some(_) => {}
        }
    };

    check_complete(
        "candidate.server",
        input.candidate_server,
        &mut discard_reasons,
    );
    check_complete(
        "candidate.client",
        input.candidate_client,
        &mut discard_reasons,
    );
    if input.is_lan {
        check_complete(
            "baseline.server",
            input.baseline_server,
            &mut discard_reasons,
        );
        check_complete(
            "baseline.client",
            input.baseline_client,
            &mut discard_reasons,
        );
    }

    for (ns_label, report) in [
        ("server", input.server_cross_check),
        ("client", input.client_cross_check),
    ] {
        match report {
            None if input.cross_check_policy == CrossCheckPolicy::RequireBoth => {
                discard_reasons.push(format!(
                    "{ns_label} nstat cross-check missing (required by CrossCheckPolicy::RequireBoth)"
                ));
            }
            Some(xc) if !xc.is_ok() => {
                let details: Vec<String> = xc
                    .mismatches
                    .iter()
                    .take(8)
                    .map(|m| {
                        format!(
                            "{}:probe={},nstat={}(tol={})",
                            m.counter, m.probe_delta, m.nstat_delta, m.max_allowed_diff
                        )
                    })
                    .collect();
                let extra = xc.mismatches.len().saturating_sub(details.len());
                let detail_str = if extra > 0 {
                    format!("{}, ...(+{extra} more)", details.join(", "))
                } else {
                    details.join(", ")
                };
                discard_reasons.push(format!(
                    "{ns_label} nstat cross-check failed (probe_complete={}, missing_in_nstat={:?}, missing_in_probe={:?}, nstat_regressed={:?}, mismatches={}: [{}])",
                    xc.probe_complete,
                    xc.missing_in_nstat,
                    xc.missing_in_probe,
                    xc.nstat_regressed,
                    xc.mismatches.len(),
                    detail_str
                ));
            }
            _ => {}
        }
    }

    if !discard_reasons.is_empty() {
        return NetworkHealthGuardReport {
            verdict: GuardVerdict::Discard {
                reason: discard_reasons.join("; "),
            },
            violations,
            discard_reasons,
        };
    }

    let cand_srv = input.candidate_server.expect("checked complete");
    let cand_cli = input.candidate_client.expect("checked complete");

    // Required IPv4 UDP buffer-error counters must explicitly exist in `deltas`
    // (fail closed even if a deserialized struct falsely claimed `complete: true`).
    const REQUIRED_UDP_ERR_KEYS: &[&str] = &["UdpRcvbufErrors", "UdpSndbufErrors"];
    const OPTIONAL_UDP6_ERR_KEYS: &[&str] = &["Udp6RcvbufErrors", "Udp6SndbufErrors"];

    for (ns_label, delta) in [("server", cand_srv), ("client", cand_cli)] {
        for &key in REQUIRED_UDP_ERR_KEYS {
            match delta.deltas.get(key) {
                None => discard_reasons.push(format!("candidate.{ns_label}: missing {key}")),
                Some(&val) if val > 0 => violations.push(format!(
                    "{ns_label}.{key} = {val} (must be 0 in scenario `{}`)",
                    input.scenario
                )),
                Some(_) => {}
            }
        }
        for &key in OPTIONAL_UDP6_ERR_KEYS {
            if let Some(&val) = delta.deltas.get(key)
                && val > 0
            {
                violations.push(format!(
                    "{ns_label}.{key} = {val} (must be 0 in scenario `{}`)",
                    input.scenario
                ));
            }
        }
    }

    if input.is_lan {
        let base_srv = input.baseline_server.expect("checked complete");
        let base_cli = input.baseline_client.expect("checked complete");
        for (ns_label, base_d, cand_d) in [
            ("server", base_srv, cand_srv),
            ("client", base_cli, cand_cli),
        ] {
            let Some(&base_retrans) = base_d.deltas.get("TcpRetransSegs") else {
                discard_reasons.push(format!("baseline.{ns_label}: missing TcpRetransSegs"));
                continue;
            };
            let Some(&cand_retrans) = cand_d.deltas.get("TcpRetransSegs") else {
                discard_reasons.push(format!("candidate.{ns_label}: missing TcpRetransSegs"));
                continue;
            };
            if cand_retrans > base_retrans {
                violations.push(format!(
                    "{ns_label}.TcpRetransSegs increased in LAN scenario `{}`: candidate={cand_retrans} > baseline={base_retrans}",
                    input.scenario
                ));
            }
        }
    }

    if !discard_reasons.is_empty() {
        return NetworkHealthGuardReport {
            verdict: GuardVerdict::Discard {
                reason: discard_reasons.join("; "),
            },
            violations,
            discard_reasons,
        };
    }

    let verdict = if violations.is_empty() {
        GuardVerdict::Pass
    } else {
        GuardVerdict::Fail {
            reason: violations.join("; "),
        }
    };

    NetworkHealthGuardReport {
        verdict,
        violations,
        discard_reasons,
    }
}

/// Evaluation report for the §6.2 110% `overload` no-collapse guard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OverloadGuardReport {
    /// Pass / Fail / Discard verdict.
    pub verdict: GuardVerdict,
    /// Baseline goodput at 110% offered load in req/s (`None` if non-finite).
    pub baseline_goodput_rps: Option<f64>,
    /// Candidate goodput at 110% offered load in req/s (`None` if non-finite).
    pub candidate_goodput_rps: Option<f64>,
    /// Candidate error fraction in `[0.0, 1.0]` (`None` if non-finite).
    pub candidate_error_rate: Option<f64>,
    /// Configured upper error-rate bound.
    pub max_error_rate: f64,
}

/// Evaluate the §6.2 overload no-collapse guard (`goodput >= baseline` and
/// `error_rate <= max_error_rate`).
pub fn evaluate_overload_guard(
    baseline_goodput_rps: f64,
    candidate_goodput_rps: f64,
    candidate_error_rate: f64,
    max_error_rate: f64,
) -> Result<OverloadGuardReport, StatsError> {
    if !max_error_rate.is_finite() || !(0.0..=1.0).contains(&max_error_rate) {
        return Err(invalid_input(
            "max_error_rate",
            "must be finite and in [0.0, 1.0]",
        ));
    }

    let opt_finite = |v: f64| v.is_finite().then_some(v);

    if !baseline_goodput_rps.is_finite()
        || baseline_goodput_rps <= 0.0
        || !candidate_goodput_rps.is_finite()
        || candidate_goodput_rps < 0.0
        || !candidate_error_rate.is_finite()
        || !(0.0..=1.0).contains(&candidate_error_rate)
    {
        return Ok(OverloadGuardReport {
            verdict: GuardVerdict::Discard {
                reason: format!(
                    "invalid overload telemetry (baseline_goodput={baseline_goodput_rps}, candidate_goodput={candidate_goodput_rps}, error_rate={candidate_error_rate})"
                ),
            },
            baseline_goodput_rps: opt_finite(baseline_goodput_rps),
            candidate_goodput_rps: opt_finite(candidate_goodput_rps),
            candidate_error_rate: opt_finite(candidate_error_rate),
            max_error_rate,
        });
    }

    let mut failures = Vec::new();
    if candidate_goodput_rps < baseline_goodput_rps {
        failures.push(format!(
            "overload goodput collapsed below baseline ({candidate_goodput_rps:.2} < {baseline_goodput_rps:.2} req/s)"
        ));
    }
    if candidate_error_rate > max_error_rate {
        failures.push(format!(
            "overload error rate {:.4}% exceeded limit {:.4}%",
            candidate_error_rate * 100.0,
            max_error_rate * 100.0
        ));
    }
    let verdict = if failures.is_empty() {
        GuardVerdict::Pass
    } else {
        GuardVerdict::Fail {
            reason: failures.join("; "),
        }
    };

    Ok(OverloadGuardReport {
        verdict,
        baseline_goodput_rps: Some(baseline_goodput_rps),
        candidate_goodput_rps: Some(candidate_goodput_rps),
        candidate_error_rate: Some(candidate_error_rate),
        max_error_rate,
    })
}

// ============================================================================
// Minimax-regret cross-scenario ranking (§6.2)
// ============================================================================

/// Per-scenario objective summary for one candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateScenarioScore {
    /// Scenario name (e.g. `"lan"`, `"cross_region"`).
    pub scenario: String,
    /// `true` iff ALL §6.2 guards (idle/moderate TOST, idle CPU, network health,
    /// overload no-collapse) passed in this scenario.
    pub guards_passed: bool,
    /// Optional human-readable failure notes when `guards_passed == false`.
    #[serde(default)]
    pub failure_reasons: Vec<String>,
    /// Candidate `peak` p99 latency in nanoseconds (lower is better).
    pub peak_p99_ns: f64,
    /// Baseline `peak` p99 latency in nanoseconds.
    pub baseline_peak_p99_ns: f64,
    /// Optional candidate sustainable `knee` rate in req/s (higher is better).
    #[serde(default)]
    pub knee_rps: Option<f64>,
    /// Optional baseline sustainable `knee` rate in req/s.
    #[serde(default)]
    pub baseline_knee_rps: Option<f64>,
}

impl CandidateScenarioScore {
    /// Compute dimensionless normalized scenario loss (lower is better; `1.0`
    /// represents baseline parity).
    ///
    /// - When `knee_weight == 0.0`, evaluates the common peak-p99-only objective
    ///   (`peak_p99 / baseline_peak_p99`) identically for every candidate.
    /// - When `knee_weight > 0.0`, **requires** both `knee_rps` and
    ///   `baseline_knee_rps` to be present, finite, and `> 0`, blending
    ///   `(1 - knee_weight) * (peak_p99 / baseline_peak_p99) + knee_weight * (baseline_knee / candidate_knee)`
    ///   so a candidate missing knee data can never compete on a different
    ///   objective against knee-measured candidates.
    pub fn normalized_loss(&self, knee_weight: f64) -> Result<f64, StatsError> {
        if !knee_weight.is_finite() || !(0.0..=1.0).contains(&knee_weight) {
            return Err(invalid_input(
                "knee_weight",
                format!("knee_weight must be finite and in [0.0, 1.0], got {knee_weight}"),
            ));
        }
        if !self.peak_p99_ns.is_finite()
            || self.peak_p99_ns <= 0.0
            || !self.baseline_peak_p99_ns.is_finite()
            || self.baseline_peak_p99_ns <= 0.0
        {
            return Err(invalid_input(
                format!("scenario.{}.peak_p99_ns", self.scenario),
                "peak_p99_ns and baseline_peak_p99_ns must be finite and > 0",
            ));
        }
        let p99_loss = self.peak_p99_ns / self.baseline_peak_p99_ns;
        if knee_weight == 0.0 {
            return Ok(p99_loss);
        }
        match (self.knee_rps, self.baseline_knee_rps) {
            (Some(cand_k), Some(base_k)) => {
                if !cand_k.is_finite() || cand_k <= 0.0 || !base_k.is_finite() || base_k <= 0.0 {
                    return Err(invalid_input(
                        format!("scenario.{}.knee_rps", self.scenario),
                        "knee_rps and baseline_knee_rps must be finite and > 0",
                    ));
                }
                let knee_loss = base_k / cand_k;
                Ok((1.0 - knee_weight) * p99_loss + knee_weight * knee_loss)
            }
            _ => Err(invalid_input(
                format!("scenario.{}.knee_rps", self.scenario),
                format!(
                    "knee_rps and baseline_knee_rps are required when knee_weight > 0 (got knee_weight={knee_weight})"
                ),
            )),
        }
    }
}

/// Complete multi-scenario evaluation input for a single candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateEvaluation {
    /// Unique candidate identifier.
    pub candidate_id: String,
    /// Per-scenario evaluation summaries.
    pub scenarios: Vec<CandidateScenarioScore>,
}

/// Ranked eligible candidate produced by [`rank_candidates`] / [`rank_minimax_regret`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedCandidate {
    /// Candidate identifier.
    pub candidate_id: String,
    /// Worst-case regret across all required scenarios (`max_s (loss_s - best_s)`).
    pub max_regret: f64,
    /// Mean normalized loss across all required scenarios (`< 1.0` beats baseline).
    pub mean_loss: f64,
    /// Per-scenario normalized loss.
    pub scenario_loss: BTreeMap<String, f64>,
    /// Per-scenario regret (`scenario_loss[s] - best_loss[s]`).
    pub scenario_regret: BTreeMap<String, f64>,
}

/// Candidate excluded from selection with explicit reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IneligibleCandidate {
    /// Candidate identifier.
    pub candidate_id: String,
    /// Explicit reasons for exclusion (missing scenarios, failed guards, or invalid metrics).
    pub reasons: Vec<String>,
}

/// Output of [`rank_candidates`] / [`rank_minimax_regret`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MinimaxRanking {
    /// Winning candidate ID (`None` if no eligible candidate exists).
    pub winner: Option<String>,
    /// Best achievable normalized loss per scenario across eligible candidates
    /// (anchored at `<= 1.0` baseline parity).
    pub best_loss_by_scenario: BTreeMap<String, f64>,
    /// Eligible candidates ordered from best to worst under the selected aggregation rule.
    pub ranked: Vec<RankedCandidate>,
    /// Candidates disqualified for missing scenarios, failed guards, or invalid metrics.
    pub ineligible: Vec<IneligibleCandidate>,
}

/// Rank candidates across `required_scenarios` using **minimax regret** (§6.2)
/// so a candidate that wins big on WAN cannot quietly regress LAN.
///
/// Convenience wrapper over [`rank_candidates`] using [`AggregateMethod::MinimaxRegret`].
pub fn rank_minimax_regret(
    required_scenarios: &[String],
    candidates: &[CandidateEvaluation],
    knee_weight: f64,
) -> Result<MinimaxRanking, StatsError> {
    rank_candidates(
        required_scenarios,
        candidates,
        knee_weight,
        AggregateMethod::MinimaxRegret,
    )
}

/// Rank candidates across `required_scenarios` using the configured
/// [`AggregateMethod`] (`minimax_regret` or `mean_loss`, §6.2 / §11).
///
/// - Any candidate missing a required scenario or failing any guard in any
///   required scenario is marked ineligible and excluded from winning.
/// - Per-scenario best loss `L*(s)` is anchored at `min(1.0, min_{c in eligible} loss(c, s))`
///   so any scenario regression (`loss > 1.0`) always incurs positive regret.
/// - `knee_weight` controls the blend between normalized peak p99 (`1 - w`) and
///   normalized knee throughput (`w`) when knee rates are present (`0.0..=1.0`;
///   typical `0.5`).
pub fn rank_candidates(
    required_scenarios: &[String],
    candidates: &[CandidateEvaluation],
    knee_weight: f64,
    aggregate: AggregateMethod,
) -> Result<MinimaxRanking, StatsError> {
    if required_scenarios.is_empty() {
        return Err(invalid_input(
            "required_scenarios",
            "at least one required scenario must be specified",
        ));
    }
    if !knee_weight.is_finite() || !(0.0..=1.0).contains(&knee_weight) {
        return Err(invalid_input(
            "knee_weight",
            format!("knee_weight must be finite and in [0.0, 1.0], got {knee_weight}"),
        ));
    }
    let mut req_set = BTreeSet::new();
    for s in required_scenarios {
        if s.trim().is_empty() {
            return Err(invalid_input(
                "required_scenarios",
                "required scenario name must not be empty",
            ));
        }
        if !req_set.insert(s.as_str()) {
            return Err(invalid_input(
                "required_scenarios",
                format!("duplicate required scenario `{s}`"),
            ));
        }
    }

    let mut seen_candidates = BTreeSet::new();
    let mut eligible_losses: Vec<(String, BTreeMap<String, f64>)> = Vec::new();
    let mut ineligible = Vec::new();

    for cand in candidates {
        if cand.candidate_id.trim().is_empty() {
            return Err(invalid_input(
                "candidates",
                "candidate_id must not be empty",
            ));
        }
        if !seen_candidates.insert(cand.candidate_id.as_str()) {
            return Err(invalid_input(
                "candidates",
                format!("duplicate candidate_id `{}`", cand.candidate_id),
            ));
        }
        let mut by_scen: BTreeMap<&str, &CandidateScenarioScore> = BTreeMap::new();
        let mut reasons = Vec::new();
        for sc in &cand.scenarios {
            if by_scen.insert(sc.scenario.as_str(), sc).is_some() {
                reasons.push(format!(
                    "duplicate score entry for scenario `{}`",
                    sc.scenario
                ));
            }
        }

        let mut losses = BTreeMap::new();
        for req in required_scenarios {
            match by_scen.get(req.as_str()) {
                None => reasons.push(format!("missing required scenario `{req}`")),
                Some(sc) => {
                    if !sc.guards_passed {
                        if sc.failure_reasons.is_empty() {
                            reasons.push(format!("guards failed in scenario `{req}`"));
                        } else {
                            reasons.push(format!(
                                "guards failed in scenario `{req}`: {}",
                                sc.failure_reasons.join(", ")
                            ));
                        }
                    } else {
                        match sc.normalized_loss(knee_weight) {
                            Ok(loss) => {
                                losses.insert(req.clone(), loss);
                            }
                            Err(e) => reasons.push(format!("invalid score in `{req}`: {e}")),
                        }
                    }
                }
            }
        }

        if reasons.is_empty() {
            eligible_losses.push((cand.candidate_id.clone(), losses));
        } else {
            ineligible.push(IneligibleCandidate {
                candidate_id: cand.candidate_id.clone(),
                reasons,
            });
        }
    }

    // Anchor per-scenario best loss at <= 1.0 (baseline parity) so regressions above
    // baseline always register strictly positive regret.
    let mut best_loss_by_scenario: BTreeMap<String, f64> = required_scenarios
        .iter()
        .map(|s| (s.clone(), 1.0))
        .collect();
    for (_, losses) in &eligible_losses {
        for (scen, &loss) in losses {
            if let Some(best) = best_loss_by_scenario.get_mut(scen)
                && loss < *best
            {
                *best = loss;
            }
        }
    }

    let mut ranked: Vec<RankedCandidate> = eligible_losses
        .into_iter()
        .map(|(candidate_id, scenario_loss)| {
            let mut scenario_regret = BTreeMap::new();
            let mut max_regret = 0.0f64;
            let mut loss_sum = 0.0f64;
            for (scen, &loss) in &scenario_loss {
                let best = best_loss_by_scenario[scen];
                let regret = (loss - best).max(0.0);
                if regret > max_regret {
                    max_regret = regret;
                }
                loss_sum += loss;
                scenario_regret.insert(scen.clone(), regret);
            }
            let mean_loss = loss_sum / (required_scenarios.len() as f64);
            RankedCandidate {
                candidate_id,
                max_regret,
                mean_loss,
                scenario_loss,
                scenario_regret,
            }
        })
        .collect();

    ranked.sort_by(|a, b| match aggregate {
        AggregateMethod::MinimaxRegret => a
            .max_regret
            .total_cmp(&b.max_regret)
            .then_with(|| a.mean_loss.total_cmp(&b.mean_loss))
            .then_with(|| a.candidate_id.cmp(&b.candidate_id)),
        AggregateMethod::MeanLoss => a
            .mean_loss
            .total_cmp(&b.mean_loss)
            .then_with(|| a.max_regret.total_cmp(&b.max_regret))
            .then_with(|| a.candidate_id.cmp(&b.candidate_id)),
    });

    let winner = ranked.first().map(|r| r.candidate_id.clone());
    Ok(MinimaxRanking {
        winner,
        best_loss_by_scenario,
        ranked,
        ineligible,
    })
}

// ============================================================================
// `trials-*.jsonl` schema & line-oriented JSONL reader/writer (§9)
// ============================================================================

/// Summary latency percentiles recorded per trial (nanoseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyPercentiles {
    /// Median latency (p50) in nanoseconds.
    pub p50_ns: u64,
    /// 90th percentile latency in nanoseconds.
    pub p90_ns: u64,
    /// 95th percentile latency in nanoseconds.
    pub p95_ns: u64,
    /// 99th percentile latency in nanoseconds.
    pub p99_ns: u64,
    /// 99.9th percentile latency in nanoseconds.
    pub p999_ns: u64,
    /// Maximum observed latency in nanoseconds.
    pub max_ns: u64,
}

impl LatencyPercentiles {
    /// Validate monotonic ordering `p50 <= p90 <= p95 <= p99 <= p999 <= max`.
    #[must_use]
    pub const fn is_monotonic(&self) -> bool {
        self.p50_ns <= self.p90_ns
            && self.p90_ns <= self.p95_ns
            && self.p95_ns <= self.p99_ns
            && self.p99_ns <= self.p999_ns
            && self.p999_ns <= self.max_ns
    }
}

/// Validity state of a persisted trial line in `trials-*.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TrialStatus {
    /// Clean, uncontaminated trial with complete telemetry.
    Valid,
    /// Contaminated or incomplete trial (steal time, loadgen saturation, missing
    /// counters, failed `tc -s qdisc` check); preserved for auditability, excluded
    /// from scoring.
    Discarded {
        /// Reason the trial was discarded.
        reason: String,
    },
}

/// Persisted endpoint qdisc verification proof captured via `tc -s qdisc show`
/// across a trial's measurement window (`docs/design.md` §7.2, §8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrialQdiscProof {
    /// Observed root qdisc kind on the endpoint veth (or expected candidate
    /// qdisc when root qdisc inspection failed).
    pub qdisc: String,
    /// `true` iff `tc qdisc replace` attached the expected qdisc before and
    /// after the trial AND observed strictly non-zero packet progress
    /// (`observed_packets > 0`).
    pub verified_active: bool,
    /// Packet counter delta (`after - before`) observed on the qdisc during
    /// the measurement window.
    pub observed_packets: u64,
}

/// Single trial execution record persisted one JSON object per line in
/// `trials-<shard>-<arch>.jsonl` and `confirm-<shard>-<arch>.jsonl` (§9).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrialRecord {
    /// Trial JSONL schema version ([`TRIAL_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Unique tuning run identifier.
    pub run_id: String,
    /// Shard identifier (e.g. `"shard-0-x86_64"`).
    pub shard_id: String,
    /// Candidate identifier (`"baseline"` when `is_baseline == true`).
    pub candidate_id: String,
    /// `true` if this trial ran the un-tuned baseline configuration.
    pub is_baseline: bool,
    /// Canonical host-class bucket `{vendor, model, vCPU, arch}`.
    pub host_class: String,
    /// Full host fingerprint collected on the trial VM.
    pub host_fingerprint: HostFingerprint,
    /// Base kernel page size in bytes detected on the trial worker (e.g. `4096`
    /// on x86_64 or `65536` on 64 KiB-page ARM64 nodes), used by `emit` to
    /// derive exact page-denominated sysctls such as `net.ipv4.udp_mem`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_page_size_bytes: Option<u64>,
    /// Scenario name (e.g. `"lan"`, `"cross_region"`).
    pub scenario: String,
    /// Load regime under test.
    pub regime: Regime,
    /// Optional replicate index during paired confirmation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_index: Option<usize>,
    /// Optional A/B execution order during paired confirmation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ab_order: Option<AbOrder>,
    /// Offered open-loop rate (req/s).
    pub offered_rps: f64,
    /// Achieved successful goodput (req/s).
    pub goodput_rps: f64,
    /// Error fraction in `[0.0, 1.0]`.
    pub error_rate: f64,
    /// End-to-end latency percentiles in nanoseconds.
    pub latency: LatencyPercentiles,
    /// Server process CPU seconds consumed during measurement window (`None` if unavailable).
    #[serde(default)]
    pub server_cpu_secs: Option<f64>,
    /// Measured host hypervisor CPU steal percentage (`0.0..=100.0`) during the
    /// trial window (`None` if unavailable, §8, §9.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_steal_pct: Option<f64>,
    /// Total completed requests during measurement window.
    pub completed_requests: u64,
    /// Server network-namespace transport counter delta (`None` if unavailable).
    #[serde(default)]
    pub server_netns: Option<TransportCountersDelta>,
    /// Client network-namespace transport counter delta (`None` if unavailable).
    #[serde(default)]
    pub client_netns: Option<TransportCountersDelta>,
    /// Server endpoint `tc -s qdisc show` verification proof (§7.2, §8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_qdisc: Option<TrialQdiscProof>,
    /// Client endpoint `tc -s qdisc show` verification proof (§7.2, §8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_qdisc: Option<TrialQdiscProof>,
    /// Listener-specific eBPF `BPF_PROG_TYPE_SK_REUSEPORT` QUIC CID-steering
    /// evidence captured during confirmation (`None` when not probed, §5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ebpf_cid_evidence: Option<crate::topology::EbpfCidProbeResult>,
    /// Flat map of candidate knob settings (`"<section>.<knob>"` or sysctl key → value).
    #[serde(default)]
    pub knobs: BTreeMap<String, KnobValue>,
    /// Validity/discard status of this trial.
    pub status: TrialStatus,
    /// Unix epoch timestamp in milliseconds when the trial finished.
    pub timestamp_unix_ms: u64,
}

fn knob_value_finite(v: &KnobValue) -> bool {
    match v {
        KnobValue::Bool(_) | KnobValue::Int(_) | KnobValue::String(_) => true,
        KnobValue::Float(f) => f.is_finite(),
        KnobValue::Table(map) => map.values().all(knob_value_finite),
    }
}

impl TrialRecord {
    /// Validate basic schema and numeric invariants on a deserialized record.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != TRIAL_SCHEMA_VERSION {
            return Err(format!(
                "unsupported trial schema_version {} (expected {TRIAL_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.run_id.trim().is_empty()
            || self.shard_id.trim().is_empty()
            || self.candidate_id.trim().is_empty()
            || self.host_class.trim().is_empty()
            || self.scenario.trim().is_empty()
        {
            return Err(
                "run_id, shard_id, candidate_id, host_class, and scenario must be non-empty"
                    .to_owned(),
            );
        }
        if let Some(ps) = self.host_page_size_bytes
            && !((crate::sysctl::MIN_PAGE_SIZE_BYTES..=crate::sysctl::MAX_PAGE_SIZE_BYTES)
                .contains(&ps)
                && ps.is_power_of_two())
        {
            return Err(format!(
                "invalid host_page_size_bytes {ps} (expected power of two in {}..={})",
                crate::sysctl::MIN_PAGE_SIZE_BYTES,
                crate::sysctl::MAX_PAGE_SIZE_BYTES
            ));
        }
        if !self.offered_rps.is_finite() || self.offered_rps < 0.0 {
            return Err(format!("invalid offered_rps {}", self.offered_rps));
        }
        if !self.goodput_rps.is_finite() || self.goodput_rps < 0.0 {
            return Err(format!("invalid goodput_rps {}", self.goodput_rps));
        }
        if !self.error_rate.is_finite() || !(0.0..=1.0).contains(&self.error_rate) {
            return Err(format!("invalid error_rate {}", self.error_rate));
        }
        if !self.latency.is_monotonic() {
            return Err(
                "latency percentiles must be monotonic (p50 <= p90 <= p95 <= p99 <= p999 <= max)"
                    .to_owned(),
            );
        }
        if let Some(cpu) = self.server_cpu_secs
            && (!cpu.is_finite() || cpu < 0.0)
        {
            return Err(format!("invalid server_cpu_secs {cpu}"));
        }
        if let Some(ref srv_q) = self.server_qdisc
            && srv_q.qdisc.trim().is_empty()
        {
            return Err("server_qdisc.qdisc must be non-empty".to_owned());
        }
        if let Some(ref cli_q) = self.client_qdisc
            && cli_q.qdisc.trim().is_empty()
        {
            return Err("client_qdisc.qdisc must be non-empty".to_owned());
        }
        if let Some(steal_pct) = self.host_steal_pct
            && (!steal_pct.is_finite() || !(0.0..=100.0).contains(&steal_pct))
        {
            return Err(format!("invalid host_steal_pct {steal_pct}"));
        }
        for (k, v) in &self.knobs {
            if !knob_value_finite(v) {
                return Err(format!("non-finite float in knob `{k}`"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
enum PathStep {
    Normal(OsString),
    Parent,
}

fn split_output_path_components(
    path: &Path,
) -> Result<(bool, Vec<PathStep>, OsString), StatsError> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty()
        || raw.ends_with(b"/")
        || raw.ends_with(b"/.")
        || raw.ends_with(b"/..")
        || raw == b"."
        || raw == b".."
    {
        return Err(invalid_input(
            "out",
            format!(
                "output path `{}` must end with a regular file name",
                path.display()
            ),
        ));
    }

    let mut is_absolute = false;
    let mut steps = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => is_absolute = true,
            Component::CurDir => {}
            Component::ParentDir => steps.push(PathStep::Parent),
            Component::Normal(name) => steps.push(PathStep::Normal(name.to_os_string())),
            Component::Prefix(_) => {
                return Err(invalid_input(
                    "out",
                    format!("unsupported path prefix in `{}`", path.display()),
                ));
            }
        }
    }

    let Some(PathStep::Normal(file_name)) = steps.pop() else {
        return Err(invalid_input(
            "out",
            format!(
                "output path `{}` must end with a regular file name",
                path.display()
            ),
        ));
    };
    Ok((is_absolute, steps, file_name))
}

#[cfg(target_os = "linux")]
fn open_dir_nofollow_linux(
    target: &Path,
    full_path_for_err: &Path,
) -> Result<fs::File, StatsError> {
    use std::os::unix::fs::OpenOptionsExt;

    // `O_PATH` pins the directory dentry without requiring read (list)
    // permission, supporting search-only (`0111`) ancestors and
    // write-and-search-only (`0300`) output directories while still enforcing
    // `O_DIRECTORY | O_NOFOLLOW` atomically in the kernel.
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(target)
        .map_err(|source| StatsError::Io {
            path: full_path_for_err.to_path_buf(),
            source,
        })
}

#[cfg(target_os = "linux")]
fn step_dir_nofollow_linux(
    parent: &fs::File,
    name: &OsStr,
    create_missing: bool,
    full_path_for_err: &Path,
) -> Result<fs::File, StatsError> {
    use std::os::unix::io::AsRawFd;

    let mut proc_child = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()));
    proc_child.push(name);
    match open_dir_nofollow_linux(&proc_child, full_path_for_err) {
        Ok(dir) => Ok(dir),
        Err(StatsError::Io { source, .. })
            if create_missing && source.kind() == std::io::ErrorKind::NotFound =>
        {
            match fs::create_dir(&proc_child) {
                Ok(()) => {}
                Err(mk_err) if mk_err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(mk_err) => {
                    return Err(StatsError::Io {
                        path: full_path_for_err.to_path_buf(),
                        source: mk_err,
                    });
                }
            }
            open_dir_nofollow_linux(&proc_child, full_path_for_err)
        }
        Err(err) => Err(err),
    }
}

/// Open (or create) a regular output file without traversing symlinks in **any**
/// path component (neither ancestor directories nor the final filename), and
/// verify the resulting descriptor refers to a regular file (never a FIFO,
/// socket, directory, or device node).
///
/// On Linux this walks every component through pinned `O_DIRECTORY | O_NOFOLLOW`
/// directory descriptors (`/proc/self/fd/<fd>/<component>`) before opening the
/// final basename with `O_NOFOLLOW | O_NONBLOCK`, making ancestor creation and
/// file opening immune to pre-existing symlinks and concurrent symlink swaps.
pub(crate) fn open_regular_file_nofollow(
    path: &Path,
    append: bool,
) -> Result<fs::File, StatsError> {
    let (is_absolute, parent_steps, file_name) = split_output_path_components(path)?;

    #[cfg(target_os = "linux")]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;

        let anchor = if is_absolute {
            Path::new("/")
        } else {
            Path::new(".")
        };
        let mut dir_file = open_dir_nofollow_linux(anchor, path)?;
        for step in &parent_steps {
            dir_file = match step {
                PathStep::Normal(name) => step_dir_nofollow_linux(&dir_file, name, true, path)?,
                PathStep::Parent => {
                    step_dir_nofollow_linux(&dir_file, OsStr::new(".."), false, path)?
                }
            };
        }

        let mut proc_file = PathBuf::from(format!("/proc/self/fd/{}", dir_file.as_raw_fd()));
        proc_file.push(&file_name);
        let mut opts = OpenOptions::new();
        opts.create(true);
        if append {
            opts.append(true);
        } else {
            opts.write(true);
        }
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        let opened = opts.open(&proc_file).map_err(|source| StatsError::Io {
            path: path.to_path_buf(),
            source,
        });
        drop(dir_file);
        opened?
    };

    #[cfg(not(target_os = "linux"))]
    let file = {
        let mut cur = if is_absolute {
            PathBuf::from("/")
        } else {
            PathBuf::new()
        };
        for step in &parent_steps {
            match step {
                PathStep::Normal(name) => {
                    cur.push(name);
                    match fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                                return Err(StatsError::Io {
                                    path: path.to_path_buf(),
                                    source: std::io::Error::new(
                                        std::io::ErrorKind::InvalidInput,
                                        format!(
                                            "refusing to traverse non-directory or symlink component `{}`",
                                            cur.display()
                                        ),
                                    ),
                                });
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            fs::create_dir(&cur).map_err(|source| StatsError::Io {
                                path: path.to_path_buf(),
                                source,
                            })?;
                        }
                        Err(source) => {
                            return Err(StatsError::Io {
                                path: path.to_path_buf(),
                                source,
                            });
                        }
                    }
                }
                PathStep::Parent => cur.push(".."),
            }
        }
        cur.push(&file_name);
        let mut opts = OpenOptions::new();
        opts.create(true);
        if append {
            opts.append(true);
        } else {
            opts.write(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        opts.open(&cur).map_err(|source| StatsError::Io {
            path: path.to_path_buf(),
            source,
        })?
    };

    let meta = file.metadata().map_err(|source| StatsError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(invalid_input(
            "out",
            format!(
                "refusing to write trial JSONL to non-regular file `{}`",
                path.display()
            ),
        ));
    }
    if !append {
        file.set_len(0).map_err(|source| StatsError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(file)
}

/// Open (or create) a JSONL output file for appending without following a
/// symlink in any path component (ancestor directories or final filename), and
/// verify the resulting descriptor refers to a regular file (never a FIFO,
/// socket, or device node).
///
/// Callers launching untrusted or dropped-privilege workloads should call this
/// **before** spawning any workload process and then write records through
/// [`append_trial_jsonl_to_writer`] using the pinned [`fs::File`] handle so a
/// post-spawn symlink swap anywhere along `path` cannot redirect writes.
pub fn open_trial_jsonl_append_nofollow(path: &Path) -> Result<fs::File, StatsError> {
    open_regular_file_nofollow(path, true)
}

/// Validate and write a single [`TrialRecord`] as one newline-terminated JSON
/// line to an already-open writer (such as a [`fs::File`] pinned by
/// [`open_trial_jsonl_append_nofollow`]).
pub fn append_trial_jsonl_to_writer<W: Write>(
    writer: &mut W,
    path_for_err: &Path,
    record: &TrialRecord,
) -> Result<(), StatsError> {
    if let Err(reason) = record.validate() {
        return Err(invalid_input("record", reason));
    }
    let line = serde_json::to_string(record).map_err(|e| invalid_input("record", e.to_string()))?;
    writeln!(writer, "{line}").map_err(|source| StatsError::Io {
        path: path_for_err.to_path_buf(),
        source,
    })?;
    writer.flush().map_err(|source| StatsError::Io {
        path: path_for_err.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Append a single [`TrialRecord`] as one newline-terminated JSON line to `path`
/// without following a symlink in any path component.
pub fn append_trial_jsonl(path: &Path, record: &TrialRecord) -> Result<(), StatsError> {
    if let Err(reason) = record.validate() {
        return Err(invalid_input("record", reason));
    }
    let mut file = open_trial_jsonl_append_nofollow(path)?;
    append_trial_jsonl_to_writer(&mut file, path, record)
}

/// Overwrite `path` with a slice of [`TrialRecord`]s in JSONL format without
/// following symlinks in any path component.
pub fn write_trials_jsonl(path: &Path, records: &[TrialRecord]) -> Result<(), StatsError> {
    for (idx, rec) in records.iter().enumerate() {
        if let Err(reason) = rec.validate() {
            return Err(invalid_input(format!("records[{idx}]"), reason));
        }
    }
    let mut out = String::new();
    for rec in records {
        let line =
            serde_json::to_string(rec).map_err(|e| invalid_input("records", e.to_string()))?;
        out.push_str(&line);
        out.push('\n');
    }
    let mut file = open_regular_file_nofollow(path, false)?;
    file.write_all(out.as_bytes())
        .map_err(|source| StatsError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.flush().map_err(|source| StatsError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Read and validate all [`TrialRecord`] lines from a JSONL file (skipping blank
/// lines, reporting 1-indexed line numbers on parse or schema errors).
pub fn read_trials_jsonl(path: &Path) -> Result<Vec<TrialRecord>, StatsError> {
    let file = fs::File::open(path).map_err(|source| StatsError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res.map_err(|source| StatsError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: TrialRecord =
            serde_json::from_str(trimmed).map_err(|e| StatsError::JsonlParse {
                path: path.to_path_buf(),
                line: line_no,
                reason: e.to_string(),
            })?;
        if let Err(reason) = rec.validate() {
            return Err(StatsError::JsonlParse {
                path: path.to_path_buf(),
                line: line_no,
                reason,
            });
        }
        records.push(rec);
    }
    Ok(records)
}
