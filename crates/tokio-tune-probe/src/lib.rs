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
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::runtime::Handle;
use tokio_tune::SocketVerification;

pub use cpu::{ProcessCpuDelta, ProcessCpuSnapshot};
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
    pub fn between(before: &ProbeSnapshot, after: &ProbeSnapshot) -> Result<Self, Error> {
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
                handle,
                started_at: Instant::now(),
                sysroot,
                sockets: RwLock::new(BTreeMap::new()),
            }),
        }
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

        ProbeSnapshot {
            schema_version: 1,
            pid: std::process::id(),
            timestamp_unix_ns,
            monotonic_ns,
            runtime,
            sockets,
            cpu,
            transport,
        }
    }
}
