//! Pure-Rust High-Dynamic-Range (HDR) log-linear latency histogram
//! (`#![forbid(unsafe_code)]`).
//!
//! Uses Gil Tene's log-linear sub-bucket layout: values below
//! `sub_bucket_count` are recorded with exact 1-unit resolution, and larger
//! values use power-of-two exponential buckets subdivided into
//! `sub_bucket_half_count` linear sub-buckets. At the default `sig_digits = 3`
//! (`sub_bucket_count = 2048`), the relative quantization error is strictly
//! below `1 / 1024 < 0.1%` across the full range `[0, max_value]`.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::Error;

/// Default significant precision digits (`3` → `< 0.1%` relative error).
pub const DEFAULT_SIG_DIGITS: u8 = 3;

/// Default maximum trackable latency (`600_000_000_000` ns = 10 minutes).
pub const DEFAULT_MAX_LATENCY_NS: u64 = 600_000_000_000;

/// Compact quantile summary extracted from an [`HdrHistogram`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencySummary {
    /// Total recorded samples (including any clamped samples).
    pub count: u64,
    /// Samples that exceeded `max_value` and were clamped to `max_value`.
    pub clamped_count: u64,
    /// Exact minimum recorded value (nanoseconds), or `0` when empty.
    pub min_ns: u64,
    /// Exact maximum recorded value (nanoseconds), or `0` when empty.
    pub max_ns: u64,
    /// Exact arithmetic mean of recorded values (nanoseconds), or `0.0` when empty.
    pub mean_ns: f64,
    /// 50th percentile (median) in nanoseconds.
    pub p50_ns: u64,
    /// 90th percentile in nanoseconds.
    pub p90_ns: u64,
    /// 95th percentile in nanoseconds.
    pub p95_ns: u64,
    /// 99th percentile in nanoseconds.
    pub p99_ns: u64,
    /// 99.9th percentile in nanoseconds.
    pub p999_ns: u64,
}

impl Default for LatencySummary {
    fn default() -> Self {
        Self {
            count: 0,
            clamped_count: 0,
            min_ns: 0,
            max_ns: 0,
            mean_ns: 0.0,
            p50_ns: 0,
            p90_ns: 0,
            p95_ns: 0,
            p99_ns: 0,
            p999_ns: 0,
        }
    }
}

/// Compact sparse serializable representation of an [`HdrHistogram`],
/// storing non-zero `(bucket_low_ns, bucket_high_ns, count)` bins plus exact
/// bounds so separate loadgen processes can merge latency distributions
/// losslessly without distorting combined percentiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparseLatencyHistogram {
    /// Configured significant digits (`1..=4`).
    pub sig_digits: u8,
    /// Configured maximum trackable value in nanoseconds.
    pub max_value_ns: u64,
    /// Total number of recorded samples across all bins.
    pub total_count: u64,
    /// Exact minimum recorded value in nanoseconds (`0` when empty).
    pub min_ns: u64,
    /// Exact maximum recorded value in nanoseconds (`0` when empty).
    pub max_ns: u64,
    /// Non-zero `(bucket_low_ns, bucket_high_ns, count)` HDR bins in ascending order.
    pub bins: Vec<(u64, u64, u64)>,
}

impl SparseLatencyHistogram {
    /// Validate internal consistency of the sparse histogram (bin count sum
    /// equals `total_count`, each bin has `low <= high` and `count > 0`).
    pub fn validate(&self) -> Result<(), Error> {
        let mut sum = 0u64;
        for &(low, high, count) in &self.bins {
            if low > high {
                return Err(Error::Histogram(format!(
                    "invalid sparse bin: low ({low}) > high ({high})"
                )));
            }
            if count == 0 {
                return Err(Error::Histogram(
                    "sparse histogram bin count must be > 0".to_owned(),
                ));
            }
            sum = sum.checked_add(count).ok_or_else(|| {
                Error::Histogram("sparse histogram bin counts overflow u64".to_owned())
            })?;
        }
        if sum != self.total_count {
            return Err(Error::Histogram(format!(
                "sparse histogram total_count ({}) does not match bin sum ({sum})",
                self.total_count
            )));
        }
        if self.total_count > 0 && self.min_ns > self.max_ns {
            return Err(Error::Histogram(format!(
                "sparse histogram min_ns ({}) > max_ns ({})",
                self.min_ns, self.max_ns
            )));
        }
        Ok(())
    }

    /// Compute the exact merged quantile (nanoseconds) across one or more
    /// [`SparseLatencyHistogram`]s using HDR highest-equivalent-value semantics
    /// capped at `[global_min, global_max]`.
    pub fn merged_value_at_quantile(hists: &[&Self], q: f64) -> Result<u64, Error> {
        if !q.is_finite() || !(0.0..=1.0).contains(&q) {
            return Err(Error::Histogram(format!(
                "quantile must be finite and in [0.0, 1.0], got {q}"
            )));
        }
        let mut total_count = 0u64;
        let mut min_ns = u64::MAX;
        let mut max_ns = 0u64;
        let mut merged_bins: Vec<(u64, u64, u64)> = Vec::new();
        for hist in hists {
            hist.validate()?;
            if hist.total_count == 0 {
                continue;
            }
            total_count = total_count.checked_add(hist.total_count).ok_or_else(|| {
                Error::Histogram("merged sparse histogram count overflows u64".to_owned())
            })?;
            min_ns = min_ns.min(hist.min_ns);
            max_ns = max_ns.max(hist.max_ns);
            merged_bins.extend_from_slice(&hist.bins);
        }
        if total_count == 0 {
            return Ok(0);
        }
        if q == 0.0 {
            return Ok(min_ns);
        }
        if q == 1.0 {
            return Ok(max_ns);
        }
        merged_bins.sort_unstable_by_key(|&(low, high, _)| (high, low));
        let target_rank = ((q * total_count as f64).ceil() as u64).clamp(1, total_count);
        let mut cumulative = 0u64;
        for &(_, high, count) in &merged_bins {
            cumulative = cumulative.saturating_add(count);
            if cumulative >= target_rank {
                return Ok(high.min(max_ns).max(min_ns));
            }
        }
        Ok(max_ns)
    }
}

/// High-Dynamic-Range log-linear histogram storing counts of non-negative `u64`
/// samples (typically latencies in nanoseconds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HdrHistogram {
    sig_digits: u8,
    max_value: u64,
    sub_bucket_count_magnitude: u32,
    sub_bucket_half_count_magnitude: u32,
    sub_bucket_count: usize,
    sub_bucket_half_count: usize,
    sub_bucket_mask: u64,
    counts: Vec<u64>,
    total_count: u64,
    clamped_count: u64,
    min_value: u64,
    max_recorded: u64,
    total_sum: u128,
}

impl HdrHistogram {
    /// Construct a new HDR histogram covering `[0, max_value]` with
    /// `sig_digits` significant decimal figures (`1..=4`).
    pub fn new(max_value: u64, sig_digits: u8) -> Result<Self, Error> {
        if !(1..=4).contains(&sig_digits) {
            return Err(Error::Histogram(format!(
                "sig_digits must be in 1..=4, got {sig_digits}"
            )));
        }
        if max_value < 2 {
            return Err(Error::Histogram(format!(
                "max_value must be >= 2, got {max_value}"
            )));
        }
        let largest_single_unit = 2u64 * 10u64.pow(u32::from(sig_digits));
        let sub_bucket_count_magnitude =
            (u64::BITS - (largest_single_unit - 1).leading_zeros()).max(2);
        let sub_bucket_half_count_magnitude = sub_bucket_count_magnitude - 1;
        let sub_bucket_count = 1usize << sub_bucket_count_magnitude;
        let sub_bucket_half_count = sub_bucket_count >> 1;
        let sub_bucket_mask = (sub_bucket_count as u64) - 1;

        let max_bucket_idx =
            bucket_index_for(max_value, sub_bucket_mask, sub_bucket_count_magnitude);
        let counts_len = ((max_bucket_idx + 2) as usize) * sub_bucket_half_count;

        Ok(Self {
            sig_digits,
            max_value,
            sub_bucket_count_magnitude,
            sub_bucket_half_count_magnitude,
            sub_bucket_count,
            sub_bucket_half_count,
            sub_bucket_mask,
            counts: vec![0u64; counts_len],
            total_count: 0,
            clamped_count: 0,
            min_value: u64::MAX,
            max_recorded: 0,
            total_sum: 0,
        })
    }

    /// Construct an HDR histogram with [`DEFAULT_MAX_LATENCY_NS`] and
    /// [`DEFAULT_SIG_DIGITS`].
    #[must_use]
    pub fn new_default() -> Self {
        Self::new(DEFAULT_MAX_LATENCY_NS, DEFAULT_SIG_DIGITS)
            .expect("default HDR histogram parameters are valid")
    }

    /// Configured significant digits.
    #[must_use]
    pub const fn sig_digits(&self) -> u8 {
        self.sig_digits
    }

    /// Configured maximum trackable value.
    #[must_use]
    pub const fn max_trackable(&self) -> u64 {
        self.max_value
    }

    /// Total number of recorded samples.
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.total_count
    }

    /// Number of samples clamped to [`Self::max_trackable`].
    #[must_use]
    pub const fn clamped_count(&self) -> u64 {
        self.clamped_count
    }

    /// Whether no samples have been recorded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.total_count == 0
    }

    /// Exact minimum recorded value, or `0` if empty.
    #[must_use]
    pub const fn min(&self) -> u64 {
        if self.total_count == 0 {
            0
        } else {
            self.min_value
        }
    }

    /// Exact maximum recorded value, or `0` if empty.
    #[must_use]
    pub const fn max(&self) -> u64 {
        if self.total_count == 0 {
            0
        } else {
            self.max_recorded
        }
    }

    /// Exact arithmetic mean of recorded values, or `0.0` if empty.
    #[must_use]
    pub fn mean(&self) -> f64 {
        if self.total_count == 0 {
            0.0
        } else {
            self.total_sum as f64 / self.total_count as f64
        }
    }

    /// Record a single sample. Returns `true` if the value was within
    /// `[0, max_value]` or `false` if it was clamped to `max_value`.
    pub fn record(&mut self, value: u64) -> bool {
        self.record_n(value, 1)
    }

    /// Record a [`Duration`] in nanoseconds (saturating at `u64::MAX` then
    /// clamping to `max_value`).
    pub fn record_duration(&mut self, duration: Duration) -> bool {
        let ns = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        self.record(ns)
    }

    /// Record `n` occurrences of `value`. Returns `true` if within bounds,
    /// `false` if clamped.
    pub fn record_n(&mut self, value: u64, n: u64) -> bool {
        if n == 0 {
            return true;
        }
        let (effective, in_range) = if value <= self.max_value {
            (value, true)
        } else {
            self.clamped_count = self.clamped_count.saturating_add(n);
            (self.max_value, false)
        };
        let idx = self.counts_index(effective);
        self.counts[idx] = self.counts[idx].saturating_add(n);
        self.total_count = self.total_count.saturating_add(n);
        if effective < self.min_value {
            self.min_value = effective;
        }
        if effective > self.max_recorded {
            self.max_recorded = effective;
        }
        self.total_sum = self
            .total_sum
            .saturating_add(u128::from(effective).saturating_mul(u128::from(n)));
        in_range
    }

    /// Merge another compatible [`HdrHistogram`] into `self`.
    pub fn merge(&mut self, other: &Self) -> Result<(), Error> {
        if self.sig_digits != other.sig_digits || self.max_value != other.max_value {
            return Err(Error::Histogram(format!(
                "cannot merge incompatible histograms (sig_digits {}/{}, max_value {}/{})",
                self.sig_digits, other.sig_digits, self.max_value, other.max_value
            )));
        }
        if other.total_count == 0 {
            return Ok(());
        }
        for (dst, &src) in self.counts.iter_mut().zip(other.counts.iter()) {
            *dst = dst.saturating_add(src);
        }
        self.total_count = self.total_count.saturating_add(other.total_count);
        self.clamped_count = self.clamped_count.saturating_add(other.clamped_count);
        if other.min_value < self.min_value {
            self.min_value = other.min_value;
        }
        if other.max_recorded > self.max_recorded {
            self.max_recorded = other.max_recorded;
        }
        self.total_sum = self.total_sum.saturating_add(other.total_sum);
        Ok(())
    }

    /// Return the value at quantile `q` in `[0.0, 1.0]` (e.g. `0.99` for p99).
    ///
    /// Uses the standard HDR highest-equivalent-value convention capped at
    /// [`Self::max`] so reported percentiles never underestimate tail latency
    /// and never exceed the observed maximum.
    pub fn value_at_quantile(&self, q: f64) -> Result<u64, Error> {
        if !q.is_finite() || !(0.0..=1.0).contains(&q) {
            return Err(Error::Histogram(format!(
                "quantile must be finite and in [0.0, 1.0], got {q}"
            )));
        }
        if self.total_count == 0 {
            return Ok(0);
        }
        if q == 0.0 {
            return Ok(self.min_value);
        }
        if q == 1.0 {
            return Ok(self.max_recorded);
        }
        let target_rank = ((q * self.total_count as f64).ceil() as u64).clamp(1, self.total_count);
        let mut cumulative = 0u64;
        for (idx, &c) in self.counts.iter().enumerate() {
            if c == 0 {
                continue;
            }
            cumulative = cumulative.saturating_add(c);
            if cumulative >= target_rank {
                let (_, high) = self.value_range_for_index(idx);
                return Ok(high.min(self.max_recorded).max(self.min_value));
            }
        }
        Ok(self.max_recorded)
    }

    /// Convenience summary containing min, max, mean, p50, p90, p95, p99, p99.9.
    #[must_use]
    pub fn summary(&self) -> LatencySummary {
        if self.total_count == 0 {
            return LatencySummary::default();
        }
        LatencySummary {
            count: self.total_count,
            clamped_count: self.clamped_count,
            min_ns: self.min(),
            max_ns: self.max(),
            mean_ns: self.mean(),
            p50_ns: self.value_at_quantile(0.50).unwrap_or(0),
            p90_ns: self.value_at_quantile(0.90).unwrap_or(0),
            p95_ns: self.value_at_quantile(0.95).unwrap_or(0),
            p99_ns: self.value_at_quantile(0.99).unwrap_or(0),
            p999_ns: self.value_at_quantile(0.999).unwrap_or(0),
        }
    }

    /// Sparse non-zero `(bucket_low, bucket_high, count)` bins for diagnostics
    /// or serialization.
    #[must_use]
    pub fn non_zero_bins(&self) -> Vec<(u64, u64, u64)> {
        self.counts
            .iter()
            .enumerate()
            .filter(|(_, c)| **c > 0)
            .map(|(idx, &c)| {
                let (low, high) = self.value_range_for_index(idx);
                (low, high, c)
            })
            .collect()
    }

    /// Export a lossless [`SparseLatencyHistogram`] snapshot for JSON
    /// serialization and exact cross-process percentile merging.
    #[must_use]
    pub fn to_sparse(&self) -> SparseLatencyHistogram {
        SparseLatencyHistogram {
            sig_digits: self.sig_digits,
            max_value_ns: self.max_value,
            total_count: self.total_count,
            min_ns: self.min(),
            max_ns: self.max(),
            bins: self.non_zero_bins(),
        }
    }

    fn counts_index(&self, value: u64) -> usize {
        let bucket_idx =
            bucket_index_for(value, self.sub_bucket_mask, self.sub_bucket_count_magnitude);
        let sub_bucket_idx = (value >> bucket_idx) as usize;
        if bucket_idx == 0 {
            sub_bucket_idx
        } else {
            ((bucket_idx as usize + 1) << self.sub_bucket_half_count_magnitude)
                + (sub_bucket_idx - self.sub_bucket_half_count)
        }
    }

    fn value_range_for_index(&self, idx: usize) -> (u64, u64) {
        if idx < self.sub_bucket_count {
            let v = idx as u64;
            (v, v)
        } else {
            let bucket_idx = (idx >> self.sub_bucket_half_count_magnitude) - 1;
            let sub_bucket_idx =
                (idx & (self.sub_bucket_half_count - 1)) + self.sub_bucket_half_count;
            let low = (sub_bucket_idx as u64) << bucket_idx;
            let step = 1u64 << bucket_idx;
            let high = low.saturating_add(step - 1);
            (low, high)
        }
    }
}

#[inline]
fn bucket_index_for(value: u64, sub_bucket_mask: u64, sub_bucket_count_magnitude: u32) -> u32 {
    let pow2_ceiling = u64::BITS - (value | sub_bucket_mask).leading_zeros();
    pow2_ceiling.saturating_sub(sub_bucket_count_magnitude)
}
