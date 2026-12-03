//! Open-loop, coordinated-omission-free QUIC / gRPC / HTTP load generator for
//! `tokio-tune` (`docs/design.md` §6, §8, §10.5, §11).
//!
//! Features:
//! - Constant-arrival-rate (deterministic or Poisson) open-loop scheduler that
//!   measures latency from each request's **intended** arrival timestamp,
//!   avoiding coordinated omission when the target stalls.
//! - High-Dynamic-Range (HDR) log-linear latency histograms with exact min,
//!   max, mean, sub-0.1% relative precision across 1 ns–1 h, and lossless merge.
//! - Application-layer byte-transfer cap (`--max-bytes`) that reserves
//!   bounded request/response application bytes before dispatch and stops
//!   scheduling once reached. TLS/QUIC framing, TCP/IP headers,
//!   retransmissions, and lower-layer transport overhead sit beneath the
//!   application layer; hard cloud egress enforcement (§10.5 `max_egress_gb`)
//!   additionally requires transport/interface-level accounting in the harness
//!   and provider layers.
//! - Loadgen self-CPU saturation telemetry via `tokio-tune-probe` and
//!   schedule-lag monitoring to flag contaminated trials (§8).
//! - Pluggable [`Workload`] trait plus built-in [`drivers::QuinnDriver`],
//!   [`drivers::GrpcDriver`], and [`drivers::Http1Driver`] drivers, weighted
//!   mixed-traffic execution, and external wrapper hooks (`oha`, `ghz`,
//!   `h2load`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod cli;
pub mod drivers;
pub mod external;
pub mod histogram;
pub mod payload;
pub mod scheduler;

pub use drivers::{
    DEFAULT_MAX_GRPC_HEADER_LIST_BYTES, DEFAULT_MAX_RESPONSE_HEADER_BYTES, GrpcDriver,
    GrpcDriverConfig, Http1Driver, Http1DriverConfig, HttpMethod, QuinnDriver, QuinnDriverConfig,
    REF_QUIC_ALPN,
};
pub use external::{
    ExternalCommand, ExternalRunSpec, ExternalSummary, ExternalTool, build_command, parse_ghz_json,
    parse_h2load_output, parse_oha_json, run_external_command,
};
pub use histogram::{
    DEFAULT_MAX_LATENCY_NS, DEFAULT_SIG_DIGITS, HdrHistogram, LatencySummary,
    SparseLatencyHistogram,
};
pub use payload::PayloadRange;
pub use scheduler::{
    ArrivalMode, ByteAccountingScope, LoadConfig, LoadReport, LoadgenTelemetry, RequestOutcome,
    WeightedWorkload, Workload, WorkloadMetrics, run_load,
};

/// Errors returned by `tokio-tune-loadgen`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid configuration or CLI parameter.
    #[error("invalid loadgen configuration `{field}`: {reason}")]
    InvalidConfig {
        /// Parameter or field name.
        field: String,
        /// Explanation.
        reason: String,
    },

    /// Histogram configuration or merge error.
    #[error("histogram error: {0}")]
    Histogram(String),

    /// Profile loading or resolution error.
    #[error(transparent)]
    Tune(#[from] tokio_tune::Error),

    /// Quinn adapter error.
    #[error(transparent)]
    QuinnAdapter(#[from] tokio_tune_quinn::Error),

    /// Tonic adapter error.
    #[error(transparent)]
    TonicAdapter(#[from] tokio_tune_tonic::Error),

    /// Hyper adapter error.
    #[error(transparent)]
    HyperAdapter(#[from] tokio_tune_hyper::Error),

    /// TLS configuration or PEM parsing error.
    #[error("TLS error: {0}")]
    Tls(String),

    /// Driver transport or connection setup error.
    #[error("driver `{driver}` error: {reason}")]
    Driver {
        /// Driver name (e.g. `"quinn"`, `"grpc"`, `"http1"`).
        driver: &'static str,
        /// Detailed explanation.
        reason: String,
    },

    /// External loadgen command execution or output parsing error.
    #[error("external tool `{tool}` error: {reason}")]
    External {
        /// Tool name (e.g. `"oha"`, `"ghz"`, `"h2load"`).
        tool: &'static str,
        /// Detailed explanation.
        reason: String,
    },

    /// I/O error.
    #[error("I/O error during {op}: {source}")]
    Io {
        /// Failing operation description.
        op: &'static str,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
}
