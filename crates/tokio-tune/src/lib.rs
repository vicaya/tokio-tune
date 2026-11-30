#![forbid(unsafe_code)]
#![doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/", env!("CARGO_PKG_README")))]

pub mod error;
pub mod explain;
pub mod expr;
pub mod host;
pub mod loader;
pub mod resolve;
pub mod runtime;
pub mod schema;
pub mod socket;
pub mod units;

pub use error::Error;
pub use explain::{NetworkExplain, ProfileExplain};
pub use expr::{AutoOr, Bounds, ByteExpr, CountExpr, EvalContext, EvaluatedValue};
pub use host::HostFingerprint;
pub use loader::{ENV_PROFILE_PATH, ProfileSource};
pub use resolve::{
    MatchedRule, ResolvedExpr, ResolvedH2, ResolvedHttp1, ResolvedProfile, ResolvedQuinn,
    ResolvedRuntime, ResolvedSocket,
};
pub use runtime::RuntimeWarning;
pub use schema::{
    AckFrequencyConfig, AckFrequencySetting, CongestionControl, H2Config, H2Override, HostMatch,
    Http1Config, Http1Override, MAX_H2_MAX_FRAME_SIZE, MAX_QUIC_INITIAL_MTU, MIN_H2_MAX_FRAME_SIZE,
    MIN_HTTP1_MAX_BUF_SIZE, MIN_QUIC_INITIAL_MTU, Meta, NetworkEnvelope, Profile, QuinnConfig,
    QuinnOverride, RuntimeConfig, RuntimeFlavor, RuntimeOverride, SUPPORTED_SCHEMA_VERSION,
    SocketConfig, SocketOverride, ValidatedOn, ValidatedPath,
};
pub use socket::{
    BufferDirection, DEFAULT_TCP_BACKLOG, SocketClampWarning, SocketVerification,
    evaluate_buffer_clamping,
};
#[cfg(feature = "macros")]
pub use tokio_tune_macros::main;
pub use units::{Bandwidth, ByteSize, DurationSpec, MAX_BDP_BYTES, MIN_BDP_BYTES, Percent};

#[cfg(test)]
mod tests {
    #[test]
    fn crate_metadata_is_available() {
        assert_eq!(env!("CARGO_PKG_NAME"), "tokio-tune");
    }
}
