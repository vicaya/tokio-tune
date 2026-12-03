//! Coordinated-omission-free open-loop scheduler, weighted mixed-traffic
//! execution, `--max-bytes` hard transfer cap (§10.5), and loadgen self-CPU
//! saturation telemetry (§8).

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, watch};
use tokio_tune::HostFingerprint;
use tokio_tune_probe::cpu::{ProcessCpuDelta, read_process_cpu};

use crate::Error;
use crate::histogram::{
    DEFAULT_MAX_LATENCY_NS, DEFAULT_SIG_DIGITS, HdrHistogram, LatencySummary,
    SparseLatencyHistogram,
};
use crate::payload::splitmix64;

/// Arrival inter-request spacing model for open-loop scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArrivalMode {
    /// Fixed spacing `t_i = start + i / rate_rps`.
    #[default]
    Deterministic,
    /// Exponential inter-arrival spacing (homogeneous Poisson process) with
    /// deterministic PRNG seed.
    Poisson,
}

/// Outcome returned by a single [`Workload::execute`] invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestOutcome {
    /// Whether the request succeeded (e.g. HTTP 2xx, gRPC status `OK`, echoed
    /// QUIC payload matched).
    pub ok: bool,
    /// Application/payload bytes transmitted by the client for this request.
    pub bytes_tx: u64,
    /// Application/payload bytes received by the client for this request.
    pub bytes_rx: u64,
    /// Error message when `ok == false`.
    pub error: Option<String>,
}

impl RequestOutcome {
    /// Convenience constructor for a successful request.
    #[must_use]
    pub const fn ok(bytes_tx: u64, bytes_rx: u64) -> Self {
        Self {
            ok: true,
            bytes_tx,
            bytes_rx,
            error: None,
        }
    }

    /// Convenience constructor for a failed request.
    #[must_use]
    pub fn err(bytes_tx: u64, bytes_rx: u64, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            bytes_tx,
            bytes_rx,
            error: Some(message.into()),
        }
    }
}

/// Pluggable workload interface executed by the open-loop scheduler
/// (`docs/design.md` §11, §13).
pub trait Workload: Send + Sync {
    /// Unique workload identifier (e.g. `"quic-rpc"`, `"grpc-unary"`, `"rest-get"`).
    fn name(&self) -> &str;

    /// Enforced per-request upper bound on `bytes_tx + bytes_rx`, used to
    /// reserve transfer budget before dispatch when [`LoadConfig::max_bytes`]
    /// is set (§10.5).
    ///
    /// Return `Some(bound)` only when the driver enforces that a single
    /// [`Self::execute`] call cannot transfer more than `bound` bytes (e.g.
    /// via bounded response readers). Return `None` when the transfer size is
    /// unknown or unbounded; [`run_load`] explicitly rejects workloads with
    /// `None` when [`LoadConfig::max_bytes`] is active.
    fn max_request_bytes(&self) -> Option<u64> {
        None
    }

    /// Execute one request identified by monotonic sequence number `seq`.
    fn execute(&self, seq: u64) -> Pin<Box<dyn Future<Output = RequestOutcome> + Send + '_>>;
}

/// A [`Workload`] paired with its traffic share weight (`[[workload]]`, §11).
#[derive(Clone)]
pub struct WeightedWorkload {
    /// Relative request share (must be finite and `> 0.0`).
    pub weight: f64,
    /// Workload driver implementation.
    pub workload: Arc<dyn Workload>,
}

impl WeightedWorkload {
    /// Construct a weighted workload entry.
    pub fn new(weight: f64, workload: Arc<dyn Workload>) -> Self {
        Self { weight, workload }
    }
}

/// Open-loop load test configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadConfig {
    /// Offered arrival rate in requests per second (must be finite and `> 0`).
    pub rate_rps: f64,
    /// Measurement window duration (must be `> 0`).
    pub duration: Duration,
    /// Optional warmup duration before measurement starts. Warmup traffic is
    /// excluded from latency/goodput statistics but still counts toward
    /// [`Self::max_bytes`].
    pub warmup: Duration,
    /// Inter-arrival spacing distribution.
    pub arrival: ArrivalMode,
    /// Deterministic PRNG seed for Poisson arrivals and weighted workload
    /// selection.
    pub seed: u64,
    /// Maximum concurrent in-flight requests allowed before rejecting excess
    /// arrivals (prevents unbounded memory growth without slowing the arrival
    /// schedule).
    pub max_in_flight: usize,
    /// Per-request timeout.
    pub request_timeout: Duration,
    /// Maximum grace period after `duration` ends to wait for in-flight
    /// requests dispatched during the window so tail latencies are not
    /// truncated.
    pub drain_timeout: Duration,
    /// Optional hard transfer cap (`bytes_tx + bytes_rx`, across warmup +
    /// measurement) enforcing §10.5 `max_egress_gb`.
    pub max_bytes: Option<u64>,
    /// Override available CPU cores for self-saturation calculation; defaults
    /// to [`HostFingerprint::detect`]'s `effective_cpus`.
    pub loadgen_cpus: Option<usize>,
    /// Loadgen CPU saturation ratio (`cpu_cores_used / available_cpus`) above
    /// which the trial is flagged contaminated (default `0.80`).
    pub cpu_saturation_threshold: f64,
    /// Maximum acceptable p99 scheduler dispatch lag before flagging loadgen
    /// saturation (default `10ms`).
    pub max_schedule_lag: Duration,
    /// Maximum trackable HDR histogram latency in nanoseconds.
    pub histogram_max_ns: u64,
    /// HDR histogram significant figures (`1..=4`, default `3`).
    pub histogram_sig_digits: u8,
    /// Optional marker file written once driver init + warmup traffic have
    /// completed and drained, allowing an external harness to align server
    /// probe snapshots with the measurement window start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warmup_done_file: Option<std::path::PathBuf>,
    /// Optional gate file awaited after writing [`Self::warmup_done_file`]
    /// before starting the measurement window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measure_go_file: Option<std::path::PathBuf>,
    /// Optional marker file written once the measurement window and its
    /// post-window drain finish, allowing an external harness to align server
    /// probe snapshots with the measurement window end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measure_done_file: Option<std::path::PathBuf>,
}

impl LoadConfig {
    /// Create a [`LoadConfig`] with sensible defaults for `rate_rps` and
    /// `duration`.
    #[must_use]
    pub fn new(rate_rps: f64, duration: Duration) -> Self {
        Self {
            rate_rps,
            duration,
            warmup: Duration::ZERO,
            arrival: ArrivalMode::Deterministic,
            seed: 0x544F_4B49_4F54_554E,
            max_in_flight: 4096,
            request_timeout: Duration::from_secs(30),
            drain_timeout: Duration::from_secs(5),
            max_bytes: None,
            loadgen_cpus: None,
            cpu_saturation_threshold: 0.80,
            max_schedule_lag: Duration::from_millis(10),
            histogram_max_ns: DEFAULT_MAX_LATENCY_NS,
            histogram_sig_digits: DEFAULT_SIG_DIGITS,
            warmup_done_file: None,
            measure_go_file: None,
            measure_done_file: None,
        }
    }

    /// Validate all configuration parameters.
    pub fn validate(&self) -> Result<(), Error> {
        if !self.rate_rps.is_finite() || self.rate_rps <= 0.0 {
            return Err(Error::InvalidConfig {
                field: "rate_rps".to_owned(),
                reason: format!("must be finite and > 0, got {}", self.rate_rps),
            });
        }
        if self.duration.is_zero() {
            return Err(Error::InvalidConfig {
                field: "duration".to_owned(),
                reason: "must be > 0".to_owned(),
            });
        }
        if self.max_in_flight == 0 {
            return Err(Error::InvalidConfig {
                field: "max_in_flight".to_owned(),
                reason: "must be >= 1".to_owned(),
            });
        }
        if u32::try_from(self.max_in_flight).is_err() {
            return Err(Error::InvalidConfig {
                field: "max_in_flight".to_owned(),
                reason: "must fit in u32".to_owned(),
            });
        }
        if self.request_timeout.is_zero() {
            return Err(Error::InvalidConfig {
                field: "request_timeout".to_owned(),
                reason: "must be > 0".to_owned(),
            });
        }
        if !self.cpu_saturation_threshold.is_finite()
            || self.cpu_saturation_threshold <= 0.0
            || self.cpu_saturation_threshold > 1.0
        {
            return Err(Error::InvalidConfig {
                field: "cpu_saturation_threshold".to_owned(),
                reason: format!(
                    "must be in (0.0, 1.0], got {}",
                    self.cpu_saturation_threshold
                ),
            });
        }
        if let Some(cpus) = self.loadgen_cpus
            && cpus == 0
        {
            return Err(Error::InvalidConfig {
                field: "loadgen_cpus".to_owned(),
                reason: "must be >= 1".to_owned(),
            });
        }
        // Validate histogram parameters eagerly.
        let _ = HdrHistogram::new(self.histogram_max_ns, self.histogram_sig_digits)?;
        Ok(())
    }
}

/// Metrics accumulated for a single workload or across all workloads combined.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkloadMetrics {
    /// Total requests scheduled during the measurement window.
    pub scheduled: u64,
    /// Requests that completed successfully (`ok == true`).
    pub ok: u64,
    /// Requests that failed with an application/transport error (excluding
    /// timeouts and in-flight rejections).
    pub errors: u64,
    /// Requests that timed out (`request_timeout`) or were canceled when
    /// `drain_timeout` expired.
    pub timed_out: u64,
    /// Requests rejected because `max_in_flight` was already saturated.
    pub rejected_in_flight: u64,
    /// Successful requests per second over the active measurement window.
    pub goodput_rps: f64,
    /// Fraction of scheduled requests that did not succeed (`(scheduled - ok) / scheduled`).
    pub error_rate: f64,
    /// Bytes transmitted during the measurement window.
    pub bytes_tx: u64,
    /// Bytes received during the measurement window.
    pub bytes_rx: u64,
    /// End-to-end latency (`completed_at - intended_at`) for successful requests.
    pub latency: LatencySummary,
    /// Sparse HDR histogram for successful end-to-end latencies, enabling
    /// lossless cross-process percentile merging across concurrent workloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_histogram: Option<SparseLatencyHistogram>,
    /// Service latency (`completed_at - dispatched_at`) for successful requests.
    pub service_latency: LatencySummary,
    /// End-to-end latency (`completed_at - intended_at`) for failed/timed-out requests.
    pub error_latency: LatencySummary,
}

/// Loadgen self-health telemetry used by the harness to discard contaminated
/// trials (§8).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadgenTelemetry {
    /// Whether process CPU metrics were readable on this host.
    pub cpu_available: bool,
    /// Loadgen CPU cores consumed during the measurement window (`total_ns / wall_ns`).
    pub cpu_utilization_cores: Option<f64>,
    /// Effective CPU count available to the loadgen process.
    pub available_cpus: usize,
    /// Ratio `cpu_utilization_cores / available_cpus`.
    pub cpu_saturation_ratio: Option<f64>,
    /// Configured saturation threshold.
    pub cpu_saturation_threshold: f64,
    /// Process-wide voluntary context-switch delta during the window (if available).
    pub voluntary_ctxt_switches_delta: Option<u64>,
    /// Process-wide involuntary context-switch delta during the window (if available).
    pub nonvoluntary_ctxt_switches_delta: Option<u64>,
    /// Scheduler dispatch lag (`dispatched_at - intended_at`) across measured arrivals.
    pub schedule_lag: LatencySummary,
    /// Configured maximum acceptable p99 schedule lag (nanoseconds).
    pub max_schedule_lag_ns: u64,
    /// `true` if the loadgen itself appeared saturated (CPU or scheduler lag).
    pub saturated: bool,
    /// Human-readable explanations when `saturated == true`.
    pub saturation_reasons: Vec<String>,
}

/// Layer at which [`LoadReport`] byte counters and `--max-bytes` are enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteAccountingScope {
    /// Application-layer request/response payloads and HTTP/gRPC framing
    /// observed by the loadgen drivers. Excludes TLS/QUIC framing, TCP/IP
    /// headers, retransmissions, and any transport bytes discarded below the
    /// application reader; hard cloud egress enforcement (§10.5) additionally
    /// requires a transport/interface-level accounting or enforcement layer.
    #[default]
    ApplicationLayer,
}

/// Complete report emitted by [`run_load`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadReport {
    /// Configured offered arrival rate (requests/sec).
    pub target_rate_rps: f64,
    /// Configured arrival spacing mode.
    pub arrival_mode: ArrivalMode,
    /// Configured measurement duration in milliseconds.
    pub configured_duration_ms: u64,
    /// Actual active measurement scheduling duration in milliseconds (may be
    /// shorter than `configured_duration_ms` if stopped early by `max_bytes`).
    pub active_measure_duration_ms: u64,
    /// Configured warmup duration in milliseconds.
    pub warmup_duration_ms: u64,
    /// Total requests executed during warmup.
    pub warmup_requests: u64,
    /// Aggregate metrics across all workloads during the measurement window.
    pub aggregate: WorkloadMetrics,
    /// Per-workload metrics keyed by [`Workload::name`].
    pub per_workload: BTreeMap<String, WorkloadMetrics>,
    /// Accounting scope for `total_bytes_tx`, `total_bytes_rx`, and `max_bytes`
    /// (explicitly [`ByteAccountingScope::ApplicationLayer`]).
    pub byte_accounting_scope: ByteAccountingScope,
    /// Total application-layer bytes transmitted across BOTH warmup and measurement.
    pub total_bytes_tx: u64,
    /// Total application-layer bytes received across BOTH warmup and measurement.
    pub total_bytes_rx: u64,
    /// Conservatively charged application-layer bytes for timed-out or canceled
    /// requests whose actual bytes could not be observed (counted toward `max_bytes`).
    pub estimated_timeout_bytes: u64,
    /// Configured application-layer `--max-bytes` cap, if any.
    pub max_bytes: Option<u64>,
    /// `true` if scheduling stopped because `max_bytes` was reached.
    pub stopped_by_byte_cap: bool,
    /// Loadgen self-CPU and scheduler-lag telemetry (§8).
    pub telemetry: LoadgenTelemetry,
}

#[derive(Debug)]
struct ByteBudget {
    limit: Option<u64>,
    actual_tx: u64,
    actual_rx: u64,
    reserved: u64,
    timed_out_estimated: u64,
    exceeded: bool,
}

impl ByteBudget {
    const fn new(limit: Option<u64>) -> Self {
        Self {
            limit,
            actual_tx: 0,
            actual_rx: 0,
            reserved: 0,
            timed_out_estimated: 0,
            exceeded: false,
        }
    }

    fn committed(&self) -> u64 {
        self.actual_tx
            .saturating_add(self.actual_rx)
            .saturating_add(self.reserved)
            .saturating_add(self.timed_out_estimated)
    }

    fn try_reserve(&mut self, estimate: u64) -> bool {
        if let Some(cap) = self.limit {
            let committed = self.committed();
            if committed >= cap || committed.saturating_add(estimate) > cap {
                self.exceeded = true;
                return false;
            }
        }
        self.reserved = self.reserved.saturating_add(estimate);
        true
    }

    fn cancel_reserve(&mut self, estimate: u64) {
        self.reserved = self.reserved.saturating_sub(estimate);
    }

    fn finish(&mut self, estimate: u64, tx: u64, rx: u64, timed_out: bool) {
        self.reserved = self.reserved.saturating_sub(estimate);
        if timed_out {
            // A timed-out or canceled request may still have transferred up to
            // `estimate` application-layer bytes before being dropped; charge
            // conservatively so timeouts cannot bypass `--max-bytes`.
            self.timed_out_estimated = self.timed_out_estimated.saturating_add(estimate);
        } else {
            self.actual_tx = self.actual_tx.saturating_add(tx);
            self.actual_rx = self.actual_rx.saturating_add(rx);
        }
        if let Some(cap) = self.limit
            && self.committed() >= cap
        {
            self.exceeded = true;
        }
    }
}

struct WorkloadAccumulator {
    scheduled: u64,
    ok: u64,
    errors: u64,
    timed_out: u64,
    rejected_in_flight: u64,
    bytes_tx: u64,
    bytes_rx: u64,
    latency: HdrHistogram,
    service_latency: HdrHistogram,
    error_latency: HdrHistogram,
}

impl WorkloadAccumulator {
    fn new(max_ns: u64, sig_digits: u8) -> Result<Self, Error> {
        Ok(Self {
            scheduled: 0,
            ok: 0,
            errors: 0,
            timed_out: 0,
            rejected_in_flight: 0,
            bytes_tx: 0,
            bytes_rx: 0,
            latency: HdrHistogram::new(max_ns, sig_digits)?,
            service_latency: HdrHistogram::new(max_ns, sig_digits)?,
            error_latency: HdrHistogram::new(max_ns, sig_digits)?,
        })
    }

    fn finish(&self, active_secs: f64) -> WorkloadMetrics {
        let goodput_rps = if active_secs > 0.0 {
            self.ok as f64 / active_secs
        } else {
            0.0
        };
        let error_rate = if self.scheduled > 0 {
            self.scheduled.saturating_sub(self.ok) as f64 / self.scheduled as f64
        } else {
            0.0
        };
        WorkloadMetrics {
            scheduled: self.scheduled,
            ok: self.ok,
            errors: self.errors,
            timed_out: self.timed_out,
            rejected_in_flight: self.rejected_in_flight,
            goodput_rps,
            error_rate,
            bytes_tx: self.bytes_tx,
            bytes_rx: self.bytes_rx,
            latency: self.latency.summary(),
            latency_histogram: (!self.latency.is_empty()).then(|| self.latency.to_sparse()),
            service_latency: self.service_latency.summary(),
            error_latency: self.error_latency.summary(),
        }
    }
}

struct MetricsState {
    warmup_requests: u64,
    aggregate: WorkloadAccumulator,
    per_workload: BTreeMap<String, WorkloadAccumulator>,
    schedule_lag: HdrHistogram,
}

impl MetricsState {
    fn new(names: &[String], max_ns: u64, sig_digits: u8) -> Result<Self, Error> {
        let mut per_workload = BTreeMap::new();
        for name in names {
            per_workload.insert(name.clone(), WorkloadAccumulator::new(max_ns, sig_digits)?);
        }
        Ok(Self {
            warmup_requests: 0,
            aggregate: WorkloadAccumulator::new(max_ns, sig_digits)?,
            per_workload,
            schedule_lag: HdrHistogram::new(max_ns, sig_digits)?,
        })
    }

    fn record_scheduled(&mut self, name: &str, lag: Duration) {
        self.aggregate.scheduled = self.aggregate.scheduled.saturating_add(1);
        if let Some(w) = self.per_workload.get_mut(name) {
            w.scheduled = w.scheduled.saturating_add(1);
        }
        let _ = self.schedule_lag.record_duration(lag);
    }

    fn record_rejected(&mut self, name: &str, lag: Duration) {
        self.aggregate.scheduled = self.aggregate.scheduled.saturating_add(1);
        self.aggregate.rejected_in_flight = self.aggregate.rejected_in_flight.saturating_add(1);
        let _ = self.aggregate.error_latency.record_duration(lag);
        if let Some(w) = self.per_workload.get_mut(name) {
            w.scheduled = w.scheduled.saturating_add(1);
            w.rejected_in_flight = w.rejected_in_flight.saturating_add(1);
            let _ = w.error_latency.record_duration(lag);
        }
        let _ = self.schedule_lag.record_duration(lag);
    }

    fn record_outcome(
        &mut self,
        name: &str,
        outcome: &RequestOutcome,
        timed_out: bool,
        e2e_latency: Duration,
        svc_latency: Duration,
    ) {
        for acc in std::iter::once(&mut self.aggregate).chain(self.per_workload.get_mut(name)) {
            acc.bytes_tx = acc.bytes_tx.saturating_add(outcome.bytes_tx);
            acc.bytes_rx = acc.bytes_rx.saturating_add(outcome.bytes_rx);
            if outcome.ok {
                acc.ok = acc.ok.saturating_add(1);
                let _ = acc.latency.record_duration(e2e_latency);
                let _ = acc.service_latency.record_duration(svc_latency);
            } else {
                if timed_out {
                    acc.timed_out = acc.timed_out.saturating_add(1);
                } else {
                    acc.errors = acc.errors.saturating_add(1);
                }
                let _ = acc.error_latency.record_duration(e2e_latency);
            }
        }
    }
}

struct WeightedSelector {
    /// Cumulative normalized thresholds in `(0.0, 1.0]`.
    cumulative: Vec<f64>,
}

impl WeightedSelector {
    fn new(workloads: &[WeightedWorkload]) -> Result<Self, Error> {
        if workloads.is_empty() {
            return Err(Error::InvalidConfig {
                field: "workloads".to_owned(),
                reason: "at least one workload is required".to_owned(),
            });
        }
        let mut seen = HashSet::new();
        let mut total_weight = 0.0f64;
        for (idx, w) in workloads.iter().enumerate() {
            let name = w.workload.name();
            if name.trim().is_empty() {
                return Err(Error::InvalidConfig {
                    field: format!("workloads[{idx}].name"),
                    reason: "workload name cannot be empty".to_owned(),
                });
            }
            if !seen.insert(name.to_owned()) {
                return Err(Error::InvalidConfig {
                    field: format!("workloads[{idx}].name"),
                    reason: format!("duplicate workload name `{name}`"),
                });
            }
            if !w.weight.is_finite() || w.weight <= 0.0 {
                return Err(Error::InvalidConfig {
                    field: format!("workloads[{idx}].weight"),
                    reason: format!("weight must be finite and > 0, got {}", w.weight),
                });
            }
            total_weight += w.weight;
        }
        if !total_weight.is_finite() || total_weight <= 0.0 {
            return Err(Error::InvalidConfig {
                field: "workloads".to_owned(),
                reason: "sum of workload weights must be finite and > 0".to_owned(),
            });
        }
        let mut cumulative = Vec::with_capacity(workloads.len());
        let mut running = 0.0;
        for w in workloads {
            running += w.weight / total_weight;
            cumulative.push(running);
        }
        if let Some(last) = cumulative.last_mut() {
            *last = 1.0;
        }
        Ok(Self { cumulative })
    }

    #[inline]
    fn select(&self, seed: u64, seq: u64) -> usize {
        if self.cumulative.len() == 1 {
            return 0;
        }
        let u = uniform_01(splitmix64(seed ^ seq.wrapping_mul(0xD1B5_4A32_D192_ED03)));
        for (idx, &threshold) in self.cumulative.iter().enumerate() {
            if u < threshold {
                return idx;
            }
        }
        self.cumulative.len() - 1
    }
}

/// Convert a 64-bit integer to a uniform `f64` in `[0.0, 1.0)`.
#[inline]
fn uniform_01(bits: u64) -> f64 {
    ((bits >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
}

fn write_marker_file(path: &std::path::Path, field: &str) -> Result<(), Error> {
    std::fs::write(path, b"ready\n").map_err(|e| Error::InvalidConfig {
        field: field.to_owned(),
        reason: format!("failed to write marker file `{}`: {e}", path.display()),
    })
}

#[allow(clippy::too_many_arguments)]
fn dispatch_one_arrival(
    selector: &WeightedSelector,
    workloads: &[WeightedWorkload],
    names: &[String],
    config: &LoadConfig,
    metrics: &Arc<Mutex<MetricsState>>,
    budget: &Arc<Mutex<ByteBudget>>,
    semaphore: &Arc<Semaphore>,
    cancel_rx: &watch::Receiver<bool>,
    seq: u64,
    intended_at: Instant,
    is_warmup: bool,
) -> bool {
    let picked_idx = selector.select(config.seed, seq);
    let workload = Arc::clone(&workloads[picked_idx].workload);
    let workload_name = names[picked_idx].clone();
    let est_bytes = workload.max_request_bytes().unwrap_or(0);

    let reserved_ok = {
        let mut b = budget.lock().expect("byte budget mutex poisoned");
        if b.exceeded {
            false
        } else {
            b.try_reserve(est_bytes)
        }
    };
    if !reserved_ok {
        return false;
    }

    let dispatched_at = Instant::now();
    let lag = dispatched_at.saturating_duration_since(intended_at);

    let Ok(permit) = Arc::clone(semaphore).try_acquire_owned() else {
        budget
            .lock()
            .expect("byte budget mutex poisoned")
            .cancel_reserve(est_bytes);
        if !is_warmup {
            metrics
                .lock()
                .expect("metrics mutex poisoned")
                .record_rejected(&workload_name, lag);
        }
        return true;
    };

    if is_warmup {
        let mut m = metrics.lock().expect("metrics mutex poisoned");
        m.warmup_requests = m.warmup_requests.saturating_add(1);
    } else {
        metrics
            .lock()
            .expect("metrics mutex poisoned")
            .record_scheduled(&workload_name, lag);
    }

    let metrics_ref = Arc::clone(metrics);
    let budget_ref = Arc::clone(budget);
    let mut task_cancel = cancel_rx.clone();
    let req_timeout = config.request_timeout;

    tokio::spawn(async move {
        let _permit = permit;
        let (outcome, timed_out) = tokio::select! {
            res = tokio::time::timeout(req_timeout, workload.execute(seq)) => {
                match res {
                    Ok(o) => (o, false),
                    Err(_) => (
                        RequestOutcome::err(0, 0, format!("request timed out after {req_timeout:?}")),
                        true,
                    ),
                }
            }
            _ = task_cancel.changed() => {
                (
                    RequestOutcome::err(0, 0, "request canceled after drain_timeout expired"),
                    true,
                )
            }
        };
        let completed_at = Instant::now();
        let e2e_latency = completed_at.saturating_duration_since(intended_at);
        let svc_latency = completed_at.saturating_duration_since(dispatched_at);

        budget_ref
            .lock()
            .expect("byte budget mutex poisoned")
            .finish(est_bytes, outcome.bytes_tx, outcome.bytes_rx, timed_out);

        if !is_warmup {
            metrics_ref
                .lock()
                .expect("metrics mutex poisoned")
                .record_outcome(
                    &workload_name,
                    &outcome,
                    timed_out,
                    e2e_latency,
                    svc_latency,
                );
        }
    });
    true
}

async fn drain_in_flight(
    semaphore: &Arc<Semaphore>,
    max_in_flight: usize,
    drain_timeout: Duration,
    cancel_tx: &watch::Sender<bool>,
) {
    let permits_needed = max_in_flight as u32;
    let drained = tokio::time::timeout(drain_timeout, semaphore.acquire_many(permits_needed)).await;
    if drained.is_err() {
        let _ = cancel_tx.send(true);
        let _ = tokio::time::timeout(
            Duration::from_millis(250),
            semaphore.acquire_many(permits_needed),
        )
        .await;
    }
}

/// Run an open-loop load test against one or more weighted [`Workload`]s.
///
/// Latency is always measured from each request's **intended** arrival
/// timestamp (`intended_at`), eliminating coordinated omission when the target
/// pauses or slows down.
pub async fn run_load(
    config: LoadConfig,
    workloads: Vec<WeightedWorkload>,
) -> Result<LoadReport, Error> {
    config.validate()?;
    let selector = WeightedSelector::new(&workloads)?;
    if config.max_bytes.is_some() {
        for w in &workloads {
            if w.workload.max_request_bytes().is_none() {
                return Err(Error::InvalidConfig {
                    field: "max_bytes".to_owned(),
                    reason: format!(
                        "workload `{}` does not declare an enforced `max_request_bytes()` bound required for `--max-bytes` capped mode",
                        w.workload.name()
                    ),
                });
            }
        }
    }
    let names: Vec<String> = workloads
        .iter()
        .map(|w| w.workload.name().to_owned())
        .collect();

    let metrics = Arc::new(Mutex::new(MetricsState::new(
        &names,
        config.histogram_max_ns,
        config.histogram_sig_digits,
    )?));
    let budget = Arc::new(Mutex::new(ByteBudget::new(config.max_bytes)));
    let semaphore = Arc::new(Semaphore::new(config.max_in_flight));

    let has_barrier = config.warmup_done_file.is_some()
        || config.measure_go_file.is_some()
        || config.measure_done_file.is_some();

    let mut seq = 0u64;
    let mut poisson_rng = fastrand::Rng::with_seed(config.seed);
    let mut stopped_by_byte_cap = false;
    let mut measure_started = false;
    let measure_start;
    let schedule_end;
    let mut cpu_before;
    let mut cpu_before_at;
    let cpu_after;
    let cpu_after_at;

    if has_barrier {
        // Phase 1: Warmup (if > 0) followed by draining in-flight warmup
        // requests so zero warmup work overlaps server/loadgen measurement.
        if !config.warmup.is_zero() {
            let (warmup_cancel_tx, warmup_cancel_rx) = watch::channel(false);
            let warmup_start = Instant::now();
            let warmup_end = warmup_start + config.warmup;
            let mut warmup_seq = 0u64;
            let mut warmup_poisson_secs = 0.0f64;

            loop {
                let intended_offset = match config.arrival {
                    ArrivalMode::Deterministic => {
                        Duration::try_from_secs_f64((warmup_seq as f64) / config.rate_rps)
                    }
                    ArrivalMode::Poisson => {
                        let u = poisson_rng.f64().clamp(1e-12, 1.0 - 1e-12);
                        warmup_poisson_secs += -u.ln() / config.rate_rps;
                        Duration::try_from_secs_f64(warmup_poisson_secs)
                    }
                };
                let Ok(offset) = intended_offset else {
                    break;
                };
                let Some(intended_at) = warmup_start.checked_add(offset) else {
                    break;
                };
                if intended_at >= warmup_end {
                    break;
                }
                let now = Instant::now();
                if intended_at > now {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(intended_at)).await;
                }
                if !dispatch_one_arrival(
                    &selector,
                    &workloads,
                    &names,
                    &config,
                    &metrics,
                    &budget,
                    &semaphore,
                    &warmup_cancel_rx,
                    seq,
                    intended_at,
                    true,
                ) {
                    stopped_by_byte_cap = true;
                    break;
                }
                seq = seq.saturating_add(1);
                warmup_seq = warmup_seq.saturating_add(1);
            }

            if !stopped_by_byte_cap {
                let now = Instant::now();
                if warmup_end > now {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(warmup_end)).await;
                }
            }
            drain_in_flight(
                &semaphore,
                config.max_in_flight,
                config.drain_timeout,
                &warmup_cancel_tx,
            )
            .await;
        }

        // Signal driver init + warmup complete and drained.
        if let Some(ref p) = config.warmup_done_file {
            write_marker_file(p, "warmup_done_file")?;
        }

        if stopped_by_byte_cap {
            measure_start = Instant::now();
            schedule_end = measure_start;
            cpu_before = read_process_cpu();
            cpu_before_at = measure_start;
            cpu_after = cpu_before.clone();
            cpu_after_at = measure_start;
            if let Some(ref p) = config.measure_done_file {
                write_marker_file(p, "measure_done_file")?;
            }
        } else {
            // Wait for harness `measure_go_file` after it takes aligned `before` snapshots.
            if let Some(ref go_path) = config.measure_go_file {
                let go_timeout = Duration::from_secs(60).max(config.request_timeout);
                let deadline = Instant::now() + go_timeout;
                while !go_path.exists() {
                    if Instant::now() >= deadline {
                        return Err(Error::InvalidConfig {
                            field: "measure_go_file".to_owned(),
                            reason: format!(
                                "timed out waiting {}ms for measurement go-barrier `{}`",
                                go_timeout.as_millis(),
                                go_path.display()
                            ),
                        });
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                if let Ok(content) = std::fs::read_to_string(go_path)
                    && content.trim().eq_ignore_ascii_case("abort")
                {
                    return Err(Error::InvalidConfig {
                        field: "measure_go_file".to_owned(),
                        reason: format!(
                            "measurement aborted by harness via `{}`",
                            go_path.display()
                        ),
                    });
                }
            }

            // Phase 2: Aligned measurement window `[measure_start, measure_end]`.
            let (cancel_tx, cancel_rx) = watch::channel(false);
            measure_start = Instant::now();
            let measure_end = measure_start + config.duration;
            measure_started = true;
            cpu_before = read_process_cpu();
            cpu_before_at = measure_start;

            let mut measure_seq = 0u64;
            let mut measure_poisson_secs = 0.0f64;
            loop {
                let intended_offset = match config.arrival {
                    ArrivalMode::Deterministic => {
                        Duration::try_from_secs_f64((measure_seq as f64) / config.rate_rps)
                    }
                    ArrivalMode::Poisson => {
                        let u = poisson_rng.f64().clamp(1e-12, 1.0 - 1e-12);
                        measure_poisson_secs += -u.ln() / config.rate_rps;
                        Duration::try_from_secs_f64(measure_poisson_secs)
                    }
                };
                let Ok(offset) = intended_offset else {
                    break;
                };
                let Some(intended_at) = measure_start.checked_add(offset) else {
                    break;
                };
                if intended_at >= measure_end {
                    break;
                }
                let now = Instant::now();
                if intended_at > now {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(intended_at)).await;
                }
                if !dispatch_one_arrival(
                    &selector,
                    &workloads,
                    &names,
                    &config,
                    &metrics,
                    &budget,
                    &semaphore,
                    &cancel_rx,
                    seq,
                    intended_at,
                    false,
                ) {
                    stopped_by_byte_cap = true;
                    break;
                }
                seq = seq.saturating_add(1);
                measure_seq = measure_seq.saturating_add(1);
            }

            schedule_end = Instant::now();
            if !stopped_by_byte_cap && measure_end > schedule_end {
                tokio::time::sleep_until(tokio::time::Instant::from_std(measure_end)).await;
            }
            cpu_after = read_process_cpu();
            cpu_after_at = Instant::now();

            drain_in_flight(
                &semaphore,
                config.max_in_flight,
                config.drain_timeout,
                &cancel_tx,
            )
            .await;

            // Signal measurement + drain complete so harness takes aligned `after` snapshots.
            if let Some(ref p) = config.measure_done_file {
                write_marker_file(p, "measure_done_file")?;
            }
        }
    } else {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let run_start = Instant::now();
        measure_start = run_start + config.warmup;
        let measure_end = measure_start + config.duration;

        cpu_before = read_process_cpu();
        cpu_before_at = run_start;
        measure_started = config.warmup.is_zero();

        let mut poisson_offset_secs = 0.0f64;

        loop {
            let intended_offset = match config.arrival {
                ArrivalMode::Deterministic => {
                    Duration::try_from_secs_f64((seq as f64) / config.rate_rps)
                }
                ArrivalMode::Poisson => {
                    let u = poisson_rng.f64().clamp(1e-12, 1.0 - 1e-12);
                    poisson_offset_secs += -u.ln() / config.rate_rps;
                    Duration::try_from_secs_f64(poisson_offset_secs)
                }
            };
            let Ok(offset) = intended_offset else {
                break;
            };
            let Some(intended_at) = run_start.checked_add(offset) else {
                break;
            };

            if intended_at >= measure_end {
                break;
            }

            let now = Instant::now();
            if intended_at > now {
                tokio::time::sleep_until(tokio::time::Instant::from_std(intended_at)).await;
            }

            let is_warmup = intended_at < measure_start;
            if !is_warmup && !measure_started {
                measure_started = true;
                cpu_before = read_process_cpu();
                cpu_before_at = Instant::now();
            }

            if !dispatch_one_arrival(
                &selector,
                &workloads,
                &names,
                &config,
                &metrics,
                &budget,
                &semaphore,
                &cancel_rx,
                seq,
                intended_at,
                is_warmup,
            ) {
                stopped_by_byte_cap = true;
                break;
            }

            seq = seq.saturating_add(1);
        }

        schedule_end = Instant::now();
        // On normal completion, keep the measurement window open until `measure_end`
        // before sampling post-measurement CPU and starting the post-window drain
        // grace period (so low-rate requests are not canceled mid-window, while
        // early byte-cap stops still drain immediately).
        if !stopped_by_byte_cap && measure_end > schedule_end {
            tokio::time::sleep_until(tokio::time::Instant::from_std(measure_end)).await;
        }

        // Sample loadgen CPU right at the measurement-window boundary (before
        // draining slow in-flight requests) so idle wait during `drain_timeout`
        // never dilutes CPU saturation detection.
        cpu_after = read_process_cpu();
        cpu_after_at = Instant::now();

        // Wait for all in-flight tasks up to `drain_timeout` so tail latencies are not truncated.
        drain_in_flight(
            &semaphore,
            config.max_in_flight,
            config.drain_timeout,
            &cancel_tx,
        )
        .await;
    }

    let active_measure_duration = if !measure_started {
        Duration::ZERO
    } else if stopped_by_byte_cap {
        schedule_end.saturating_duration_since(measure_start)
    } else {
        config.duration
    };
    let active_secs = active_measure_duration.as_secs_f64();

    let available_cpus = config
        .loadgen_cpus
        .unwrap_or_else(|| HostFingerprint::detect().cpus.max(1));

    let wall_cpu_ns = u64::try_from(
        cpu_after_at
            .saturating_duration_since(cpu_before_at)
            .as_nanos(),
    )
    .unwrap_or(u64::MAX);
    let cpu_delta = ProcessCpuDelta::between(&cpu_before, &cpu_after, wall_cpu_ns).ok();

    let (total_bytes_tx, total_bytes_rx, estimated_timeout_bytes, cap_hit) = {
        let b = budget.lock().expect("byte budget mutex poisoned");
        (
            b.actual_tx,
            b.actual_rx,
            b.timed_out_estimated,
            b.exceeded || stopped_by_byte_cap,
        )
    };

    let (warmup_requests, aggregate, per_workload, schedule_lag) = {
        let m = metrics.lock().expect("metrics mutex poisoned");
        let agg = m.aggregate.finish(active_secs);
        let per: BTreeMap<String, WorkloadMetrics> = m
            .per_workload
            .iter()
            .map(|(k, v)| (k.clone(), v.finish(active_secs)))
            .collect();
        (m.warmup_requests, agg, per, m.schedule_lag.summary())
    };

    let cpu_utilization_cores = cpu_delta.as_ref().and_then(|d| d.cpu_utilization_cores);
    let cpu_saturation_ratio = cpu_utilization_cores.map(|cores| cores / (available_cpus as f64));
    let max_schedule_lag_ns = u64::try_from(config.max_schedule_lag.as_nanos()).unwrap_or(u64::MAX);

    let mut saturation_reasons = Vec::new();
    if let Some(ratio) = cpu_saturation_ratio
        && ratio >= config.cpu_saturation_threshold
    {
        saturation_reasons.push(format!(
            "loadgen CPU saturation {:.1}% >= threshold {:.1}% ({:.2} / {} cores)",
            ratio * 100.0,
            config.cpu_saturation_threshold * 100.0,
            cpu_utilization_cores.unwrap_or(0.0),
            available_cpus
        ));
    }
    if schedule_lag.count > 0 && schedule_lag.p99_ns > max_schedule_lag_ns {
        saturation_reasons.push(format!(
            "scheduler dispatch lag p99 {:.3}ms > threshold {:.3}ms",
            schedule_lag.p99_ns as f64 / 1_000_000.0,
            max_schedule_lag_ns as f64 / 1_000_000.0
        ));
    }

    let telemetry = LoadgenTelemetry {
        cpu_available: cpu_before.available && cpu_after.available,
        cpu_utilization_cores,
        available_cpus,
        cpu_saturation_ratio,
        cpu_saturation_threshold: config.cpu_saturation_threshold,
        voluntary_ctxt_switches_delta: cpu_delta
            .as_ref()
            .and_then(|d| d.voluntary_ctxt_switches_delta),
        nonvoluntary_ctxt_switches_delta: cpu_delta
            .as_ref()
            .and_then(|d| d.nonvoluntary_ctxt_switches_delta),
        schedule_lag,
        max_schedule_lag_ns,
        saturated: !saturation_reasons.is_empty(),
        saturation_reasons,
    };

    Ok(LoadReport {
        target_rate_rps: config.rate_rps,
        arrival_mode: config.arrival,
        configured_duration_ms: u64::try_from(config.duration.as_millis()).unwrap_or(u64::MAX),
        active_measure_duration_ms: u64::try_from(active_measure_duration.as_millis())
            .unwrap_or(u64::MAX),
        warmup_duration_ms: u64::try_from(config.warmup.as_millis()).unwrap_or(u64::MAX),
        warmup_requests,
        aggregate,
        per_workload,
        byte_accounting_scope: ByteAccountingScope::ApplicationLayer,
        total_bytes_tx,
        total_bytes_rx,
        estimated_timeout_bytes,
        max_bytes: config.max_bytes,
        stopped_by_byte_cap: cap_hit,
        telemetry,
    })
}
