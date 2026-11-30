//! Tokio `RuntimeMetrics` snapshot and delta computation.
//!
//! Captures all stable `tokio::runtime::RuntimeMetrics` fields by default and
//! automatically populates extended scheduler and I/O driver counters when
//! compiled with `RUSTFLAGS="--cfg tokio_unstable"`.

use serde::{Deserialize, Serialize};
use tokio::runtime::{Handle, RuntimeMetrics};

use crate::Error;

/// Per-worker metrics snapshot from [`tokio::runtime::RuntimeMetrics`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerMetricsSnapshot {
    /// Zero-based worker index.
    pub index: usize,
    /// Cumulative busy duration in nanoseconds (`#[cfg(target_has_atomic = "64")]`).
    pub total_busy_duration_ns: Option<u64>,
    /// Cumulative worker park count (`#[cfg(target_has_atomic = "64")]`).
    pub park_count: Option<u64>,
    /// Cumulative worker park/unpark count (`#[cfg(target_has_atomic = "64")]`).
    pub park_unpark_count: Option<u64>,
    /// Current local run-queue depth (`#[cfg(tokio_unstable)]`).
    pub local_queue_depth: Option<usize>,
    /// Cumulative noop wakeups (`#[cfg(all(tokio_unstable, target_has_atomic = "64"))]`).
    pub noop_count: Option<u64>,
    /// Cumulative stolen tasks (`#[cfg(all(tokio_unstable, target_has_atomic = "64"))]`).
    pub steal_count: Option<u64>,
    /// Cumulative steal operations (`#[cfg(all(tokio_unstable, target_has_atomic = "64"))]`).
    pub steal_operations: Option<u64>,
    /// Cumulative task polls (`#[cfg(all(tokio_unstable, target_has_atomic = "64"))]`).
    pub poll_count: Option<u64>,
    /// Cumulative locally scheduled tasks (`#[cfg(all(tokio_unstable, target_has_atomic = "64"))]`).
    pub local_schedule_count: Option<u64>,
    /// Cumulative local-queue overflow count (`#[cfg(all(tokio_unstable, target_has_atomic = "64"))]`).
    pub overflow_count: Option<u64>,
    /// Exponentially weighted mean poll time in nanoseconds
    /// (`#[cfg(all(tokio_unstable, target_has_atomic = "64"))]`).
    pub mean_poll_time_ns: Option<u64>,
}

/// Point-in-time snapshot of a Tokio runtime's [`RuntimeMetrics`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeMetricsSnapshot {
    /// Whether this binary was compiled with `--cfg tokio_unstable`.
    pub tokio_unstable_enabled: bool,
    /// Number of runtime worker threads.
    pub num_workers: usize,
    /// Current number of alive tasks on the runtime.
    pub num_alive_tasks: usize,
    /// Current depth of the runtime's global injection queue.
    pub global_queue_depth: usize,
    /// Sum of `worker.total_busy_duration_ns` across all workers, if available.
    pub total_worker_busy_duration_ns: Option<u64>,
    /// Sum of `worker.park_count` across all workers, if available.
    pub total_worker_park_count: Option<u64>,
    /// Sum of `worker.park_unpark_count` across all workers, if available.
    pub total_worker_park_unpark_count: Option<u64>,
    /// Current blocking thread pool size (`#[cfg(tokio_unstable)]`).
    pub num_blocking_threads: Option<usize>,
    /// Current idle blocking thread count (`#[cfg(tokio_unstable)]`).
    pub num_idle_blocking_threads: Option<usize>,
    /// Current blocking task queue depth (`#[cfg(tokio_unstable)]`).
    pub blocking_queue_depth: Option<usize>,
    /// Cumulative spawned task count (`#[cfg(all(tokio_unstable, target_has_atomic = "64"))]`).
    pub spawned_tasks_count: Option<u64>,
    /// Cumulative remote schedule count (`#[cfg(all(tokio_unstable, target_has_atomic = "64"))]`).
    pub remote_schedule_count: Option<u64>,
    /// Cumulative cooperative-budget forced yield count
    /// (`#[cfg(all(tokio_unstable, target_has_atomic = "64"))]`).
    pub budget_forced_yield_count: Option<u64>,
    /// Cumulative I/O driver registered FD count
    /// (`#[cfg(all(tokio_unstable, target_has_atomic = "64"))]`).
    pub io_driver_fd_registered_count: Option<u64>,
    /// Cumulative I/O driver deregistered FD count
    /// (`#[cfg(all(tokio_unstable, target_has_atomic = "64"))]`).
    pub io_driver_fd_deregistered_count: Option<u64>,
    /// Cumulative I/O driver readiness events processed
    /// (`#[cfg(all(tokio_unstable, target_has_atomic = "64"))]`).
    pub io_driver_ready_count: Option<u64>,
    /// Per-worker metrics snapshots.
    pub workers: Vec<WorkerMetricsSnapshot>,
}

/// Aggregated counter deltas and end-of-window gauges computed between two
/// [`RuntimeMetricsSnapshot`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeMetricsDelta {
    /// Whether extended `tokio_unstable` metrics are populated.
    pub tokio_unstable_enabled: bool,
    /// Number of runtime workers.
    pub num_workers: usize,
    /// Alive tasks at the end of the interval.
    pub end_num_alive_tasks: usize,
    /// Global queue depth at the end of the interval.
    pub end_global_queue_depth: usize,
    /// Delta total worker busy duration in nanoseconds.
    pub worker_busy_duration_ns_delta: Option<u64>,
    /// Delta total worker park count.
    pub worker_park_count_delta: Option<u64>,
    /// Delta total worker park/unpark count.
    pub worker_park_unpark_count_delta: Option<u64>,
    /// Delta spawned task count (`tokio_unstable`).
    pub spawned_tasks_delta: Option<u64>,
    /// Delta remote schedule count (`tokio_unstable`).
    pub remote_schedule_delta: Option<u64>,
    /// Delta budget forced yields (`tokio_unstable`).
    pub budget_forced_yield_delta: Option<u64>,
    /// Delta total worker polls across all workers (`tokio_unstable`).
    pub total_worker_poll_delta: Option<u64>,
    /// Delta total worker steals across all workers (`tokio_unstable`).
    pub total_worker_steal_delta: Option<u64>,
    /// Delta total worker overflow events across all workers (`tokio_unstable`).
    pub total_worker_overflow_delta: Option<u64>,
    /// Delta I/O driver ready events (`tokio_unstable`).
    pub io_driver_ready_delta: Option<u64>,
    /// Delta I/O driver registered FDs (`tokio_unstable`).
    pub io_driver_fd_registered_delta: Option<u64>,
    /// Delta I/O driver deregistered FDs (`tokio_unstable`).
    pub io_driver_fd_deregistered_delta: Option<u64>,
}

#[cfg(target_has_atomic = "64")]
fn duration_to_u64_ns(dur: std::time::Duration) -> u64 {
    u64::try_from(dur.as_nanos()).unwrap_or(u64::MAX)
}

/// Capture a [`RuntimeMetricsSnapshot`] from a Tokio runtime [`Handle`].
#[must_use]
pub fn capture_runtime_metrics(handle: &Handle) -> RuntimeMetricsSnapshot {
    let metrics = handle.metrics();
    capture_from_metrics(&metrics)
}

/// Capture a [`RuntimeMetricsSnapshot`] from [`RuntimeMetrics`].
#[must_use]
pub fn capture_from_metrics(metrics: &RuntimeMetrics) -> RuntimeMetricsSnapshot {
    let num_workers = metrics.num_workers();
    let num_alive_tasks = metrics.num_alive_tasks();
    let global_queue_depth = metrics.global_queue_depth();

    let mut workers = Vec::with_capacity(num_workers);
    for idx in 0..num_workers {
        workers.push(capture_worker(metrics, idx));
    }

    let total_worker_busy_duration_ns = sum_opt(workers.iter().map(|w| w.total_busy_duration_ns));
    let total_worker_park_count = sum_opt(workers.iter().map(|w| w.park_count));
    let total_worker_park_unpark_count = sum_opt(workers.iter().map(|w| w.park_unpark_count));

    #[cfg(tokio_unstable)]
    let (num_blocking_threads, num_idle_blocking_threads, blocking_queue_depth) = (
        Some(metrics.num_blocking_threads()),
        Some(metrics.num_idle_blocking_threads()),
        Some(metrics.blocking_queue_depth()),
    );
    #[cfg(not(tokio_unstable))]
    let (num_blocking_threads, num_idle_blocking_threads, blocking_queue_depth) =
        (None, None, None);

    #[cfg(all(tokio_unstable, target_has_atomic = "64"))]
    let (
        spawned_tasks_count,
        remote_schedule_count,
        budget_forced_yield_count,
        io_driver_fd_registered_count,
        io_driver_fd_deregistered_count,
        io_driver_ready_count,
    ) = (
        Some(metrics.spawned_tasks_count()),
        Some(metrics.remote_schedule_count()),
        Some(metrics.budget_forced_yield_count()),
        Some(metrics.io_driver_fd_registered_count()),
        Some(metrics.io_driver_fd_deregistered_count()),
        Some(metrics.io_driver_ready_count()),
    );
    #[cfg(not(all(tokio_unstable, target_has_atomic = "64")))]
    let (
        spawned_tasks_count,
        remote_schedule_count,
        budget_forced_yield_count,
        io_driver_fd_registered_count,
        io_driver_fd_deregistered_count,
        io_driver_ready_count,
    ) = (None, None, None, None, None, None);

    RuntimeMetricsSnapshot {
        tokio_unstable_enabled: cfg!(tokio_unstable),
        num_workers,
        num_alive_tasks,
        global_queue_depth,
        total_worker_busy_duration_ns,
        total_worker_park_count,
        total_worker_park_unpark_count,
        num_blocking_threads,
        num_idle_blocking_threads,
        blocking_queue_depth,
        spawned_tasks_count,
        remote_schedule_count,
        budget_forced_yield_count,
        io_driver_fd_registered_count,
        io_driver_fd_deregistered_count,
        io_driver_ready_count,
        workers,
    }
}

fn capture_worker(metrics: &RuntimeMetrics, index: usize) -> WorkerMetricsSnapshot {
    #[cfg(not(any(target_has_atomic = "64", tokio_unstable)))]
    let _ = metrics;

    #[cfg(target_has_atomic = "64")]
    let (total_busy_duration_ns, park_count, park_unpark_count) = (
        Some(duration_to_u64_ns(
            metrics.worker_total_busy_duration(index),
        )),
        Some(metrics.worker_park_count(index)),
        Some(metrics.worker_park_unpark_count(index)),
    );
    #[cfg(not(target_has_atomic = "64"))]
    let (total_busy_duration_ns, park_count, park_unpark_count) = (None, None, None);

    #[cfg(tokio_unstable)]
    let local_queue_depth = Some(metrics.worker_local_queue_depth(index));
    #[cfg(not(tokio_unstable))]
    let local_queue_depth = None;

    #[cfg(all(tokio_unstable, target_has_atomic = "64"))]
    let (
        noop_count,
        steal_count,
        steal_operations,
        poll_count,
        local_schedule_count,
        overflow_count,
        mean_poll_time_ns,
    ) = (
        Some(metrics.worker_noop_count(index)),
        Some(metrics.worker_steal_count(index)),
        Some(metrics.worker_steal_operations(index)),
        Some(metrics.worker_poll_count(index)),
        Some(metrics.worker_local_schedule_count(index)),
        Some(metrics.worker_overflow_count(index)),
        Some(duration_to_u64_ns(metrics.worker_mean_poll_time(index))),
    );
    #[cfg(not(all(tokio_unstable, target_has_atomic = "64")))]
    let (
        noop_count,
        steal_count,
        steal_operations,
        poll_count,
        local_schedule_count,
        overflow_count,
        mean_poll_time_ns,
    ) = (None, None, None, None, None, None, None);

    WorkerMetricsSnapshot {
        index,
        total_busy_duration_ns,
        park_count,
        park_unpark_count,
        local_queue_depth,
        noop_count,
        steal_count,
        steal_operations,
        poll_count,
        local_schedule_count,
        overflow_count,
        mean_poll_time_ns,
    }
}

fn sum_opt(iter: impl Iterator<Item = Option<u64>>) -> Option<u64> {
    let mut saw_any = false;
    let mut sum = 0u64;
    for item in iter {
        let val = item?;
        saw_any = true;
        sum = sum.saturating_add(val);
    }
    saw_any.then_some(sum)
}

fn checked_opt_delta(
    name: &'static str,
    before: Option<u64>,
    after: Option<u64>,
) -> Result<Option<u64>, Error> {
    match (before, after) {
        (Some(b), Some(a)) => a
            .checked_sub(b)
            .map(Some)
            .ok_or_else(|| Error::CounterRegression {
                counter: name.to_owned(),
                before: b,
                after: a,
            }),
        _ => Ok(None),
    }
}

impl RuntimeMetricsDelta {
    /// Compute monotonic counter deltas between `before` and `after` snapshots.
    pub fn between(
        before: &RuntimeMetricsSnapshot,
        after: &RuntimeMetricsSnapshot,
    ) -> Result<Self, Error> {
        if before.num_workers != after.num_workers {
            return Err(Error::RuntimeTopologyChanged {
                before_workers: before.num_workers,
                after_workers: after.num_workers,
            });
        }

        let before_polls = sum_opt(before.workers.iter().map(|w| w.poll_count));
        let after_polls = sum_opt(after.workers.iter().map(|w| w.poll_count));
        let before_steals = sum_opt(before.workers.iter().map(|w| w.steal_count));
        let after_steals = sum_opt(after.workers.iter().map(|w| w.steal_count));
        let before_overflows = sum_opt(before.workers.iter().map(|w| w.overflow_count));
        let after_overflows = sum_opt(after.workers.iter().map(|w| w.overflow_count));

        Ok(Self {
            tokio_unstable_enabled: before.tokio_unstable_enabled && after.tokio_unstable_enabled,
            num_workers: after.num_workers,
            end_num_alive_tasks: after.num_alive_tasks,
            end_global_queue_depth: after.global_queue_depth,
            worker_busy_duration_ns_delta: checked_opt_delta(
                "runtime.worker_total_busy_duration_ns",
                before.total_worker_busy_duration_ns,
                after.total_worker_busy_duration_ns,
            )?,
            worker_park_count_delta: checked_opt_delta(
                "runtime.worker_park_count",
                before.total_worker_park_count,
                after.total_worker_park_count,
            )?,
            worker_park_unpark_count_delta: checked_opt_delta(
                "runtime.worker_park_unpark_count",
                before.total_worker_park_unpark_count,
                after.total_worker_park_unpark_count,
            )?,
            spawned_tasks_delta: checked_opt_delta(
                "runtime.spawned_tasks_count",
                before.spawned_tasks_count,
                after.spawned_tasks_count,
            )?,
            remote_schedule_delta: checked_opt_delta(
                "runtime.remote_schedule_count",
                before.remote_schedule_count,
                after.remote_schedule_count,
            )?,
            budget_forced_yield_delta: checked_opt_delta(
                "runtime.budget_forced_yield_count",
                before.budget_forced_yield_count,
                after.budget_forced_yield_count,
            )?,
            total_worker_poll_delta: checked_opt_delta(
                "runtime.worker_poll_count",
                before_polls,
                after_polls,
            )?,
            total_worker_steal_delta: checked_opt_delta(
                "runtime.worker_steal_count",
                before_steals,
                after_steals,
            )?,
            total_worker_overflow_delta: checked_opt_delta(
                "runtime.worker_overflow_count",
                before_overflows,
                after_overflows,
            )?,
            io_driver_ready_delta: checked_opt_delta(
                "runtime.io_driver_ready_count",
                before.io_driver_ready_count,
                after.io_driver_ready_count,
            )?,
            io_driver_fd_registered_delta: checked_opt_delta(
                "runtime.io_driver_fd_registered_count",
                before.io_driver_fd_registered_count,
                after.io_driver_fd_registered_count,
            )?,
            io_driver_fd_deregistered_delta: checked_opt_delta(
                "runtime.io_driver_fd_deregistered_count",
                before.io_driver_fd_deregistered_count,
                after.io_driver_fd_deregistered_count,
            )?,
        })
    }
}
