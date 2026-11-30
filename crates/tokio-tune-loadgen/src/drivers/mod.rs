//! Built-in protocol workload drivers (`quinn`, `grpc`, `http1`) configured via
//! `tokio-tune` protocol adapters.

pub mod grpc;
pub mod http1;
pub mod quinn;

pub use grpc::{DEFAULT_MAX_GRPC_HEADER_LIST_BYTES, GrpcDriver, GrpcDriverConfig};
pub use http1::{DEFAULT_MAX_RESPONSE_HEADER_BYTES, Http1Driver, Http1DriverConfig, HttpMethod};
pub use quinn::{QuinnDriver, QuinnDriverConfig, REF_QUIC_ALPN};

/// Hard upper bound on a single response payload (16 MiB) to prevent memory
/// exhaustion from malformed or adversarial peers.
pub const MAX_FRAME_PAYLOAD: usize = 16 * 1024 * 1024;
