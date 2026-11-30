//! In-process runtime, socket buffer, process CPU, and network-namespace
//! transport metrics probe for `tokio-tune` (`docs/design.md` §3, §6.2, §8).
//!
//! Services instrumented with `tokio-tune-probe` expose point-in-time JSON
//! snapshots over a local Unix domain socket (cross-netns safe in the §8
//! 3-netns harness) or loopback TCP endpoint so the tuning harness can compute
//! before/after trial deltas and cross-check them against
//! `ip netns exec <ns> nstat -az`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod cpu;
pub mod netns;
pub mod runtime;
pub mod server;
pub mod socket;

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::runtime::Handle;
use tokio_tune::SocketVerification;

pub use cpu::{ProcessCpuDelta, ProcessCpuSnapshot, ThreadContextSwitches};
pub use netns::{
    CounterMismatch, CrossCheckTolerance, NstatCrossCheckReport, REQUIRED_GUARD_COUNTERS,
    STRICT_ERROR_COUNTERS, TransportCountersDelta, TransportCountersSnapshot,
    cross_check_with_nstat, parse_nstat_output, parse_proc_net_paired, parse_proc_net_snmp6,
};
pub use runtime::{RuntimeMetricsDelta, RuntimeMetricsSnapshot, WorkerMetricsSnapshot};
pub use server::{ProbeClient, ProbeServer};
pub use socket::{
    SocketBufferSnapshot, SocketKind, inspect_sock_ref, inspect_std_tcp_listener,
    inspect_std_tcp_stream, inspect_std_udp, inspect_tokio_tcp_listener, inspect_tokio_tcp_stream,
    inspect_tokio_udp,
};

static NEXT_PROBE_SEQ: AtomicU64 = AtomicU64::new(1);

fn generate_probe_instance_id() -> String {
    let seq = NEXT_PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    if let Ok(uuid) = std::fs::read_to_string("/proc/sys/kernel/random/uuid") {
        let trimmed = uuid.trim();
        if !trimmed.is_empty() {
            return format!("{trimmed}-{seq}");
        }
    }
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u32(std::process::id());
    h1.write_u64(seq);
    h1.write_u128(now_ns);
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(h1.finish());
    h2.write_u64(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    format!("{:016x}{:016x}-{seq}", h1.finish(), h2.finish())
}

/// Errors returned by `tokio-tune-probe`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Failed to inspect a socket option via `getsockopt`.
    #[error("socket `{section}` failed during {op}: {source}")]
    Socket {
        /// `[socket.<name>]` section name.
        section: String,
        /// Failing operation.
        op: &'static str,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to parse a Linux `/proc` or `nstat` text file.
    #[error("failed to parse `{source_name}`: {reason}")]
    ParseProc {
        /// Logical source name (e.g. `"/proc/net/snmp"`, `"/proc/self/stat"`).
        source_name: String,
        /// Reason.
        reason: String,
    },

    /// A monotonic counter decreased between `before` and `after` snapshots.
    #[error("monotonic counter `{counter}` regressed ({before} -> {after})")]
    CounterRegression {
        /// Counter identifier.
        counter: String,
        /// Earlier value.
        before: u64,
        /// Later value.
        after: u64,
    },

    /// Snapshots passed to [`ProbeDelta::between`] did not originate from the
    /// same process incarnation and [`Probe`] instance (e.g. service restarted
    /// mid-trial, even if a container reused the same PID).
    #[error("probe snapshot identity mismatch: {reason}")]
    ProbeIdentityMismatch {
        /// Detailed explanation of the mismatched identity field.
        reason: String,
    },

    /// Tokio runtime worker count changed between snapshots.
    #[error("runtime worker count changed between snapshots ({before_workers} -> {after_workers})")]
    RuntimeTopologyChanged {
        /// Workers in `before`.
        before_workers: usize,
        /// Workers in `after`.
        after_workers: usize,
    },

    /// Process CPU statistics were unavailable in one or both snapshots.
    #[error("process CPU metrics are unavailable on this host")]
    CpuMetricsUnavailable,

    /// Refused to bind the local probe TCP endpoint to a non-loopback address.
    #[error("invalid probe bind address `{addr}`: {reason}")]
    InvalidBindAddress {
        /// Rejected bind address.
        addr: String,
        /// Explanation.
        reason: String,
    },

    /// I/O error on the local probe server or client.
    #[error("probe IPC error during {op}: {source}")]
    ServerIo {
        /// Failing operation.
        op: &'static str,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Malformed or unexpected HTTP/JSON response from a probe endpoint.
    #[error("probe client protocol error: {0}")]
    ClientProtocol(String),
}

/// Complete point-in-time metrics snapshot returned by [`Probe::snapshot`] and
/// `GET /snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSnapshot {
    /// Snapshot schema version (currently `1`).
    pub schema_version: u32,
    /// Process ID of the probed service.
    pub pid: u32,
    /// Unique identifier for the [`Probe`] instance that produced this
    /// snapshot, distinguishing service restarts even when a container reuses
    /// the same PID.
    pub probe_instance_id: String,
    /// Kernel process start time in clock ticks after boot (`starttime` from
    /// `/proc/self/stat`), if available.
    pub process_start_time_ticks: Option<u64>,
    /// Wall-clock timestamp in nanoseconds since Unix epoch.
    pub timestamp_unix_ns: u64,
    /// Monotonic elapsed nanoseconds since the [`Probe`] instance was created.
    pub monotonic_ns: u64,
    /// Tokio runtime metrics snapshot (stable + optional `tokio_unstable`).
    pub runtime: RuntimeMetricsSnapshot,
    /// Effective socket buffer snapshots recorded for the service's sockets.
    pub sockets: Vec<SocketBufferSnapshot>,
    /// Process CPU usage snapshot from `/proc/self/stat`.
    pub cpu: ProcessCpuSnapshot,
    /// In-namespace transport counters from `/proc/net/snmp`, `/proc/net/netstat`,
    /// and `/proc/net/snmp6`.
    pub transport: TransportCountersSnapshot,
}

/// Aggregated before/after trial delta computed from two [`ProbeSnapshot`]s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeDelta {
    /// Monotonic elapsed duration between `before` and `after` in nanoseconds.
    pub elapsed_ns: u64,
    /// Tokio runtime counter deltas and end-of-window gauges.
    pub runtime: RuntimeMetricsDelta,
    /// Process CPU consumption delta (if available on this OS).
    pub cpu: Option<ProcessCpuDelta>,
    /// In-namespace transport counter deltas and completeness flags.
    pub transport: TransportCountersDelta,
    /// Socket buffer snapshots observed at the end of the trial.
    pub sockets: Vec<SocketBufferSnapshot>,
}

impl ProbeDelta {
    /// Compute the delta between `before` and `after` [`ProbeSnapshot`]s.
    ///
    /// Verifies that both snapshots originated from the exact same process
    /// incarnation (`pid`, `process_start_time_ticks`) and [`Probe`] instance
    /// (`probe_instance_id`) so a mid-trial service restart (even with reused
    /// container PID) can never produce bogus deltas.
    pub fn between(before: &ProbeSnapshot, after: &ProbeSnapshot) -> Result<Self, Error> {
        if before.schema_version != after.schema_version {
            return Err(Error::ProbeIdentityMismatch {
                reason: format!(
                    "schema_version changed ({} -> {})",
                    before.schema_version, after.schema_version
                ),
            });
        }
        if before.pid != after.pid {
            return Err(Error::ProbeIdentityMismatch {
                reason: format!("process PID changed ({} -> {})", before.pid, after.pid),
            });
        }
        if before.probe_instance_id.is_empty()
            || after.probe_instance_id.is_empty()
            || before.probe_instance_id != after.probe_instance_id
        {
            return Err(Error::ProbeIdentityMismatch {
                reason: format!(
                    "probe_instance_id mismatch (`{}` -> `{}`)",
                    before.probe_instance_id, after.probe_instance_id
                ),
            });
        }
        if before.process_start_time_ticks != after.process_start_time_ticks {
            return Err(Error::ProbeIdentityMismatch {
                reason: format!(
                    "process_start_time_ticks changed ({:?} -> {:?})",
                    before.process_start_time_ticks, after.process_start_time_ticks
                ),
            });
        }

        let elapsed_ns = after
            .monotonic_ns
            .checked_sub(before.monotonic_ns)
            .ok_or_else(|| Error::CounterRegression {
                counter: "probe.monotonic_ns".to_owned(),
                before: before.monotonic_ns,
                after: after.monotonic_ns,
            })?;

        let runtime = RuntimeMetricsDelta::between(&before.runtime, &after.runtime)?;
        let cpu = if before.cpu.available && after.cpu.available {
            Some(ProcessCpuDelta::between(
                &before.cpu,
                &after.cpu,
                elapsed_ns,
            )?)
        } else {
            None
        };
        let transport = TransportCountersDelta::between(&before.transport, &after.transport);

        Ok(Self {
            elapsed_ns,
            runtime,
            cpu,
            transport,
            sockets: after.sockets.clone(),
        })
    }
}

struct ProbeInner {
    instance_id: String,
    handle: Handle,
    started_at: Instant,
    sysroot: PathBuf,
    sockets: RwLock<BTreeMap<String, SocketBufferSnapshot>>,
}

/// Thread-safe, clonable in-process metrics probe attached to a Tokio runtime.
#[derive(Clone)]
pub struct Probe {
    inner: Arc<ProbeInner>,
}

impl std::fmt::Debug for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Probe")
            .field("instance_id", &self.inner.instance_id)
            .field("sysroot", &self.inner.sysroot)
            .finish()
    }
}

impl Probe {
    /// Create a probe attached to an explicit Tokio runtime [`Handle`].
    #[must_use]
    pub fn new(handle: Handle) -> Self {
        Self::with_sysroot(handle, PathBuf::from("/"))
    }

    /// Create a probe attached to the current Tokio runtime (`Handle::current()`).
    #[must_use]
    pub fn current() -> Self {
        Self::new(Handle::current())
    }

    /// Create a probe reading `/proc/*` from a custom sysroot (useful for
    /// deterministic mock-sysroot testing).
    #[must_use]
    pub fn with_sysroot(handle: Handle, sysroot: PathBuf) -> Self {
        Self {
            inner: Arc::new(ProbeInner {
                instance_id: generate_probe_instance_id(),
                handle,
                started_at: Instant::now(),
                sysroot,
                sockets: RwLock::new(BTreeMap::new()),
            }),
        }
    }

    /// Unique identifier for this [`Probe`] instance.
    #[must_use]
    pub fn instance_id(&self) -> &str {
        &self.inner.instance_id
    }

    /// Record (or update) a [`SocketBufferSnapshot`] keyed by its section name.
    pub fn record_socket(&self, snapshot: SocketBufferSnapshot) {
        let mut guard = self
            .inner
            .sockets
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(snapshot.section.clone(), snapshot);
    }

    /// Record a [`tokio_tune::SocketVerification`] into the probe registry.
    pub fn record_verification(&self, kind: SocketKind, verification: &SocketVerification) {
        self.record_socket(SocketBufferSnapshot::from_verification(kind, verification));
    }

    /// Inspect a `std::net::UdpSocket` and record its effective buffers.
    pub fn inspect_and_record_std_udp(
        &self,
        section: impl Into<String>,
        socket: &std::net::UdpSocket,
        requested_recv_bytes: Option<usize>,
        requested_send_bytes: Option<usize>,
    ) -> Result<SocketBufferSnapshot, Error> {
        let snap = inspect_std_udp(section, socket, requested_recv_bytes, requested_send_bytes)?;
        self.record_socket(snap.clone());
        Ok(snap)
    }

    /// Inspect a `tokio::net::UdpSocket` and record its effective buffers.
    pub fn inspect_and_record_tokio_udp(
        &self,
        section: impl Into<String>,
        socket: &tokio::net::UdpSocket,
        requested_recv_bytes: Option<usize>,
        requested_send_bytes: Option<usize>,
    ) -> Result<SocketBufferSnapshot, Error> {
        let snap = inspect_tokio_udp(section, socket, requested_recv_bytes, requested_send_bytes)?;
        self.record_socket(snap.clone());
        Ok(snap)
    }

    /// Inspect a `tokio::net::TcpListener` and record its effective buffers.
    pub fn inspect_and_record_tokio_tcp_listener(
        &self,
        section: impl Into<String>,
        listener: &tokio::net::TcpListener,
        requested_recv_bytes: Option<usize>,
        requested_send_bytes: Option<usize>,
    ) -> Result<SocketBufferSnapshot, Error> {
        let snap = inspect_tokio_tcp_listener(
            section,
            listener,
            requested_recv_bytes,
            requested_send_bytes,
        )?;
        self.record_socket(snap.clone());
        Ok(snap)
    }

    /// Capture a full point-in-time [`ProbeSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> ProbeSnapshot {
        let timestamp_unix_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_nanos()).ok())
            .unwrap_or(0);
        let monotonic_ns =
            u64::try_from(self.inner.started_at.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let runtime = runtime::capture_runtime_metrics(&self.inner.handle);
        let cpu = cpu::read_process_cpu_from_sysroot(&self.inner.sysroot);
        let transport = netns::read_transport_counters_from_sysroot(&self.inner.sysroot);
        let sockets = self
            .inner
            .sockets
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect();

        let process_start_time_ticks = cpu.start_time_ticks;
        ProbeSnapshot {
            schema_version: 1,
            pid: std::process::id(),
            probe_instance_id: self.inner.instance_id.clone(),
            process_start_time_ticks,
            timestamp_unix_ns,
            monotonic_ns,
            runtime,
            sockets,
            cpu,
            transport,
        }
    }
}
