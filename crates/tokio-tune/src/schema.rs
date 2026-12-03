//! Schema v2 profile data model and semantic validation (`docs/design.md` §4.1).

use std::collections::BTreeMap;

use regex::RegexBuilder;
use semver::VersionReq;
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::expr::{AutoOr, ByteExpr, CountExpr};
use crate::units::{Bandwidth, ByteSize, DurationSpec, Percent};

/// Supported `profile.toml` schema version.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 2;

/// Regex compilation size limit (64 KiB) to prevent untrusted profile regex DoS.
const HOST_MODEL_REGEX_SIZE_LIMIT: usize = 64 * 1024;

/// Minimum QUIC initial MTU permitted by RFC 9000 (bytes).
pub const MIN_QUIC_INITIAL_MTU: u16 = 1200;
/// Maximum UDP payload size for IPv4/IPv6 (bytes).
pub const MAX_QUIC_INITIAL_MTU: u16 = 65_527;
/// Minimum HTTP/2 `SETTINGS_MAX_FRAME_SIZE` per RFC 9113 (16 KiB).
pub const MIN_H2_MAX_FRAME_SIZE: u64 = 16 * 1024;
/// Maximum HTTP/2 `SETTINGS_MAX_FRAME_SIZE` per RFC 9113 (16 MiB - 1).
pub const MAX_H2_MAX_FRAME_SIZE: u64 = (16 * 1024 * 1024) - 1;
/// Minimum HTTP/1 buffer size accepted by Hyper (8 KiB).
pub const MIN_HTTP1_MAX_BUF_SIZE: u64 = 8 * 1024;

/// Top-level `profile.toml` document (`schema_version = 2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Must equal [`SUPPORTED_SCHEMA_VERSION`] (`2`).
    pub schema_version: u32,
    /// Optional generation provenance metadata.
    #[serde(default)]
    pub meta: Option<Meta>,
    /// Optional network design envelope used to derive `bdp`.
    #[serde(default)]
    pub network: Option<NetworkEnvelope>,
    /// Named Tokio runtime sections (`[runtime.<name>]`).
    #[serde(default)]
    pub runtime: BTreeMap<String, RuntimeConfig>,
    /// Named socket sections (`[socket.<name>]`).
    #[serde(default)]
    pub socket: BTreeMap<String, SocketConfig>,
    /// Named Quinn QUIC sections (`[quinn.<name>]`).
    #[serde(default)]
    pub quinn: BTreeMap<String, QuinnConfig>,
    /// Named HTTP/2 / gRPC sections (`[h2.<name>]`).
    #[serde(default)]
    pub h2: BTreeMap<String, H2Config>,
    /// Named HTTP/1 sections (`[http1.<name>]`).
    #[serde(default)]
    pub http1: BTreeMap<String, Http1Config>,
}

/// Generation and validation provenance (`[meta]`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    /// Tool and version that emitted this profile.
    #[serde(default)]
    pub generated_by: Option<String>,
    /// Git revision the profile was tuned against.
    #[serde(default)]
    pub git_rev: Option<String>,
    /// Crate versions used during tuning (e.g. `tokio`, `quinn`, `tonic`, `hyper`).
    #[serde(default)]
    pub versions: BTreeMap<String, String>,
    /// Host classes covered during tuning.
    #[serde(default)]
    pub classes: Vec<String>,
    /// Scenarios evaluated during tuning.
    #[serde(default)]
    pub scenarios: Vec<String>,
    /// URL to the CI workflow run that produced this profile.
    #[serde(default)]
    pub workflow_run: Option<String>,
    /// Real-path validation provenance entries (`[[meta.validated_on]]`, §10.8).
    #[serde(default)]
    pub validated_on: Vec<ValidatedOn>,
}

/// Real-path validation provenance entry (`[[meta.validated_on]]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatedOn {
    /// Validation provider name (e.g. `"lightsail"`).
    pub provider: String,
    /// Topology identifier (e.g. `"use1-hub"`).
    pub topology: String,
    /// Per-path measurements and verdicts.
    #[serde(default)]
    pub paths: Vec<ValidatedPath>,
    /// Measured or estimated run cost in USD.
    #[serde(default)]
    pub cost_usd: Option<f64>,
}

/// One measured real-world network path inside [`ValidatedOn`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatedPath {
    /// Destination region or label.
    pub to: String,
    /// Measured median round-trip time.
    pub rtt_p50: DurationSpec,
    /// Measured packet loss rate.
    pub loss: Percent,
    /// Measured path MTU in bytes, if DF-bit path MTU probing succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pmtu: Option<u16>,
    /// Adoption verdict (e.g. `"adopt"`, `"keep_defaults"`, `"reject"`).
    pub verdict: String,
}

/// Design network envelope (`[network]`) used to derive `bdp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkEnvelope {
    /// Target round-trip time (e.g. `"80ms"`).
    pub target_rtt: DurationSpec,
    /// Target link bandwidth (e.g. `"1Gbit"`).
    pub target_bandwidth: Bandwidth,
}

impl NetworkEnvelope {
    /// Unclamped bandwidth-delay product in bytes.
    #[must_use]
    pub fn raw_bdp_bytes(&self) -> u64 {
        self.target_bandwidth
            .raw_bdp_bytes(self.target_rtt.as_duration())
    }

    /// Bandwidth-delay product in bytes clamped to safe bounds
    /// ([`crate::MIN_BDP_BYTES`]..=[`crate::MAX_BDP_BYTES`]).
    #[must_use]
    pub fn bdp_bytes(&self) -> u64 {
        self.target_bandwidth
            .clamped_bdp_bytes(self.target_rtt.as_duration())
    }

    /// Return `true` when clamping altered [`Self::raw_bdp_bytes`].
    #[must_use]
    pub fn is_bdp_clamped(&self) -> bool {
        self.raw_bdp_bytes() != self.bdp_bytes()
    }
}

/// Host selector for `[[...when]]` override blocks (§4.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostMatch {
    /// CPU vendor string (e.g. `"AuthenticAMD"`, `"GenuineIntel"`).
    #[serde(default)]
    pub cpu_vendor: Option<String>,
    /// Regular expression matched against the host CPU model string.
    #[serde(default)]
    pub cpu_model: Option<String>,
    /// Target CPU architecture (e.g. `"x86_64"`, `"aarch64"`).
    #[serde(default)]
    pub arch: Option<String>,
    /// Effective CPU count (respecting affinity/cgroup quota).
    #[serde(default)]
    pub cpus: Option<usize>,
    /// L3 cache size (bytes or suffixed string such as `"32MiB"`).
    #[serde(default)]
    pub l3_cache: Option<ByteSize>,
    /// Semver range matched against the host kernel version (e.g. `">=6.1"`).
    #[serde(default)]
    pub kernel: Option<String>,
    /// Number of NUMA nodes on the host.
    #[serde(default)]
    pub numa_nodes: Option<usize>,
}

impl HostMatch {
    /// Return `true` if no matcher fields are specified.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cpu_vendor.is_none()
            && self.cpu_model.is_none()
            && self.arch.is_none()
            && self.cpus.is_none()
            && self.l3_cache.is_none()
            && self.kernel.is_none()
            && self.numa_nodes.is_none()
    }

    fn validate(&self, context: &str) -> Result<(), Error> {
        if self.is_empty() {
            return Err(Error::Validation {
                field: format!("{context}.match"),
                reason: "host matcher must specify at least one predicate".to_owned(),
            });
        }
        if let Some(pattern) = &self.cpu_model {
            RegexBuilder::new(pattern)
                .size_limit(HOST_MODEL_REGEX_SIZE_LIMIT)
                .build()
                .map_err(|source| Error::InvalidRegex {
                    context: format!("{context}.match.cpu_model"),
                    pattern: pattern.clone(),
                    source,
                })?;
        }
        if let Some(req) = &self.kernel {
            VersionReq::parse(req).map_err(|source| Error::InvalidKernelRange {
                context: format!("{context}.match.kernel"),
                req: req.clone(),
                source,
            })?;
        }
        if matches!(self.cpus, Some(0)) {
            return Err(Error::Validation {
                field: format!("{context}.match.cpus"),
                reason: "cpus must be at least 1".to_owned(),
            });
        }
        if let Some(l3) = self.l3_cache
            && l3.as_bytes() == 0
        {
            return Err(Error::Validation {
                field: format!("{context}.match.l3_cache"),
                reason: "l3_cache must be greater than 0".to_owned(),
            });
        }
        if matches!(self.numa_nodes, Some(0)) {
            return Err(Error::Validation {
                field: format!("{context}.match.numa_nodes"),
                reason: "numa_nodes must be at least 1".to_owned(),
            });
        }
        Ok(())
    }
}

/// Tokio runtime scheduler flavor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeFlavor {
    /// Multi-threaded work-stealing runtime.
    MultiThread,
    /// Single-threaded current-thread runtime.
    CurrentThread,
}

/// Tokio runtime configuration (`[runtime.<name>]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    /// Scheduler flavor (`"multi_thread"` or `"current_thread"`).
    #[serde(default)]
    pub flavor: Option<RuntimeFlavor>,
    /// Worker thread count expression (e.g. `"cgroup"` or `4`).
    #[serde(default)]
    pub worker_threads: Option<CountExpr>,
    /// Maximum blocking thread pool size.
    #[serde(default)]
    pub max_blocking_threads: Option<usize>,
    /// Scheduler ticks between I/O driver polls.
    #[serde(default)]
    pub event_interval: Option<u32>,
    /// Scheduler ticks between global queue polls (`"auto"` leaves Tokio's
    /// adaptive tuning unset).
    #[serde(default)]
    pub global_queue_interval: Option<AutoOr<u32>>,
    /// Maximum readiness events processed per I/O tick.
    #[serde(default)]
    pub max_io_events_per_tick: Option<usize>,
    /// Disable the worker LIFO slot (requires `#[cfg(tokio_unstable)]`).
    #[serde(default)]
    pub disable_lifo_slot: Option<bool>,
    /// Per-host-class overrides (`[[runtime.<name>.when]]`).
    #[serde(default)]
    pub when: Vec<RuntimeOverride>,
}

/// Host-conditional runtime override (`[[runtime.<name>.when]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeOverride {
    /// Host predicate required to apply this override.
    #[serde(rename = "match")]
    pub host_match: HostMatch,
    /// Optional flavor override.
    #[serde(default)]
    pub flavor: Option<RuntimeFlavor>,
    /// Optional worker thread count override.
    #[serde(default)]
    pub worker_threads: Option<CountExpr>,
    /// Optional max blocking threads override.
    #[serde(default)]
    pub max_blocking_threads: Option<usize>,
    /// Optional event interval override.
    #[serde(default)]
    pub event_interval: Option<u32>,
    /// Optional global queue interval override.
    #[serde(default)]
    pub global_queue_interval: Option<AutoOr<u32>>,
    /// Optional max I/O events per tick override.
    #[serde(default)]
    pub max_io_events_per_tick: Option<usize>,
    /// Optional LIFO slot override.
    #[serde(default)]
    pub disable_lifo_slot: Option<bool>,
}

/// Socket options configuration (`[socket.<name>]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketConfig {
    /// Requested `SO_RCVBUF` size expression (e.g. `"bdp"`).
    #[serde(default)]
    pub recv_buffer: Option<ByteExpr>,
    /// Requested `SO_SNDBUF` size expression (e.g. `"bdp"`).
    #[serde(default)]
    pub send_buffer: Option<ByteExpr>,
    /// Whether to set `SO_REUSEPORT`.
    #[serde(default)]
    pub reuse_port: Option<bool>,
    /// Whether to set `TCP_NODELAY` (TCP sockets only).
    #[serde(default)]
    pub tcp_nodelay: Option<bool>,
    /// Per-host-class overrides (`[[socket.<name>.when]]`).
    #[serde(default)]
    pub when: Vec<SocketOverride>,
}

/// Host-conditional socket override (`[[socket.<name>.when]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketOverride {
    /// Host predicate required to apply this override.
    #[serde(rename = "match")]
    pub host_match: HostMatch,
    /// Optional `SO_RCVBUF` override.
    #[serde(default)]
    pub recv_buffer: Option<ByteExpr>,
    /// Optional `SO_SNDBUF` override.
    #[serde(default)]
    pub send_buffer: Option<ByteExpr>,
    /// Optional `SO_REUSEPORT` override.
    #[serde(default)]
    pub reuse_port: Option<bool>,
    /// Optional `TCP_NODELAY` override.
    #[serde(default)]
    pub tcp_nodelay: Option<bool>,
}

/// Congestion controller choice for QUIC endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CongestionControl {
    /// CUBIC (RFC 8312).
    Cubic,
    /// NewReno (RFC 9002).
    NewReno,
    /// BBR.
    Bbr,
}

/// Optional QUIC ACK frequency configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AckFrequencyConfig {
    /// ACK-eliciting packet threshold before sending an immediate ACK.
    pub ack_eliciting_threshold: u32,
    /// Maximum ACK delay sent to peer.
    pub max_ack_delay: DurationSpec,
}

/// QUIC ACK frequency setting allowing an explicit `"off"` override to disable
/// an inherited base configuration in a `[[quinn.<name>.when]]` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckFrequencySetting {
    /// Explicitly disable ACK frequency tuning (`ack_frequency = "off"`).
    Off,
    /// Enable ACK frequency tuning with concrete parameters.
    Enabled(AckFrequencyConfig),
}

impl Serialize for AckFrequencySetting {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Off => serializer.serialize_str("off"),
            Self::Enabled(cfg) => cfg.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for AckFrequencySetting {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AckFrequencyVisitor;

        impl<'de> serde::de::Visitor<'de> for AckFrequencyVisitor {
            type Value = AckFrequencySetting;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(
                    "`\"off\"` or an ACK frequency table `{ ack_eliciting_threshold, max_ack_delay }`",
                )
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.trim().eq_ignore_ascii_case("off") {
                    Ok(AckFrequencySetting::Off)
                } else {
                    Err(E::custom(format!(
                        "expected `\"off\"` or an ACK frequency table, got `{v}`"
                    )))
                }
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Self::Value, A::Error> {
                let cfg = AckFrequencyConfig::deserialize(
                    serde::de::value::MapAccessDeserializer::new(map),
                )?;
                Ok(AckFrequencySetting::Enabled(cfg))
            }
        }

        deserializer.deserialize_any(AckFrequencyVisitor)
    }
}

/// Quinn QUIC configuration (`[quinn.<name>]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuinnConfig {
    /// Name of a `[socket.<name>]` section providing UDP socket options.
    #[serde(default)]
    pub socket: Option<String>,
    /// Number of UDP endpoint shards (`>1` requires `SO_REUSEPORT`, §5).
    #[serde(default)]
    pub endpoints: Option<usize>,
    /// Congestion control algorithm.
    #[serde(default)]
    pub congestion: Option<CongestionControl>,
    /// Initial RTT estimate for new connections.
    #[serde(default)]
    pub initial_rtt: Option<DurationSpec>,
    /// Connection-level receive window expression.
    #[serde(default)]
    pub receive_window: Option<ByteExpr>,
    /// Per-stream receive window expression.
    #[serde(default)]
    pub stream_receive_window: Option<ByteExpr>,
    /// Send window expression.
    #[serde(default)]
    pub send_window: Option<ByteExpr>,
    /// Maximum concurrent bidirectional streams.
    #[serde(default)]
    pub max_concurrent_bidi_streams: Option<u32>,
    /// Initial UDP payload MTU in bytes (≥ 1200).
    #[serde(default)]
    pub initial_mtu: Option<u16>,
    /// Whether to enable path MTU discovery.
    #[serde(default)]
    pub mtu_discovery: Option<bool>,
    /// Keep-alive interval.
    #[serde(default)]
    pub keep_alive_interval: Option<DurationSpec>,
    /// Maximum idle timeout.
    #[serde(default)]
    pub max_idle_timeout: Option<DurationSpec>,
    /// Optional ACK frequency setting (`"off"` or `{ ... }`).
    #[serde(default)]
    pub ack_frequency: Option<AckFrequencySetting>,
    /// Per-host-class overrides (`[[quinn.<name>.when]]`).
    #[serde(default)]
    pub when: Vec<QuinnOverride>,
}

/// Host-conditional QUIC override (`[[quinn.<name>.when]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuinnOverride {
    /// Host predicate required to apply this override.
    #[serde(rename = "match")]
    pub host_match: HostMatch,
    /// Optional socket reference override.
    #[serde(default)]
    pub socket: Option<String>,
    /// Optional endpoint shard count override.
    #[serde(default)]
    pub endpoints: Option<usize>,
    /// Optional congestion controller override.
    #[serde(default)]
    pub congestion: Option<CongestionControl>,
    /// Optional initial RTT override.
    #[serde(default)]
    pub initial_rtt: Option<DurationSpec>,
    /// Optional receive window override.
    #[serde(default)]
    pub receive_window: Option<ByteExpr>,
    /// Optional stream receive window override.
    #[serde(default)]
    pub stream_receive_window: Option<ByteExpr>,
    /// Optional send window override.
    #[serde(default)]
    pub send_window: Option<ByteExpr>,
    /// Optional max concurrent bidirectional streams override.
    #[serde(default)]
    pub max_concurrent_bidi_streams: Option<u32>,
    /// Optional initial MTU override.
    #[serde(default)]
    pub initial_mtu: Option<u16>,
    /// Optional MTU discovery override.
    #[serde(default)]
    pub mtu_discovery: Option<bool>,
    /// Optional keep-alive interval override.
    #[serde(default)]
    pub keep_alive_interval: Option<DurationSpec>,
    /// Optional max idle timeout override.
    #[serde(default)]
    pub max_idle_timeout: Option<DurationSpec>,
    /// Optional ACK frequency override: `None` inherits base, `Some(Off)`
    /// disables an inherited setting, and `Some(Enabled(..))` overrides it.
    #[serde(default)]
    pub ack_frequency: Option<AckFrequencySetting>,
}

/// HTTP/2 / gRPC configuration (`[h2.<name>]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct H2Config {
    /// Whether to set `TCP_NODELAY`.
    #[serde(default)]
    pub tcp_nodelay: Option<bool>,
    /// Whether to enable h2 adaptive flow-control window sizing.
    #[serde(default)]
    pub adaptive_window: Option<bool>,
    /// Initial per-stream flow-control window expression.
    #[serde(default)]
    pub initial_stream_window: Option<ByteExpr>,
    /// Initial connection flow-control window expression.
    #[serde(default)]
    pub initial_connection_window: Option<ByteExpr>,
    /// Maximum concurrent HTTP/2 streams.
    #[serde(default)]
    pub max_concurrent_streams: Option<u32>,
    /// Maximum HTTP/2 frame size (16 KiB..=16 MiB - 1).
    #[serde(default)]
    pub max_frame_size: Option<ByteSize>,
    /// HTTP/2 PING keepalive interval.
    #[serde(default)]
    pub keepalive_interval: Option<DurationSpec>,
    /// Per-host-class overrides (`[[h2.<name>.when]]`).
    #[serde(default)]
    pub when: Vec<H2Override>,
}

/// Host-conditional HTTP/2 override (`[[h2.<name>.when]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct H2Override {
    /// Host predicate required to apply this override.
    #[serde(rename = "match")]
    pub host_match: HostMatch,
    /// Optional `TCP_NODELAY` override.
    #[serde(default)]
    pub tcp_nodelay: Option<bool>,
    /// Optional adaptive window override.
    #[serde(default)]
    pub adaptive_window: Option<bool>,
    /// Optional initial stream window override.
    #[serde(default)]
    pub initial_stream_window: Option<ByteExpr>,
    /// Optional initial connection window override.
    #[serde(default)]
    pub initial_connection_window: Option<ByteExpr>,
    /// Optional max concurrent streams override.
    #[serde(default)]
    pub max_concurrent_streams: Option<u32>,
    /// Optional max frame size override.
    #[serde(default)]
    pub max_frame_size: Option<ByteSize>,
    /// Optional keepalive interval override.
    #[serde(default)]
    pub keepalive_interval: Option<DurationSpec>,
}

/// HTTP/1 configuration (`[http1.<name>]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Http1Config {
    /// Whether to set `TCP_NODELAY` on accepted/connected TCP streams.
    #[serde(default)]
    pub tcp_nodelay: Option<bool>,
    /// Maximum HTTP/1 read buffer size (≥ 8 KiB).
    #[serde(default)]
    pub max_buf_size: Option<ByteSize>,
    /// Per-host-class overrides (`[[http1.<name>.when]]`).
    #[serde(default)]
    pub when: Vec<Http1Override>,
}

/// Host-conditional HTTP/1 override (`[[http1.<name>.when]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Http1Override {
    /// Host predicate required to apply this override.
    #[serde(rename = "match")]
    pub host_match: HostMatch,
    /// Optional `TCP_NODELAY` override.
    #[serde(default)]
    pub tcp_nodelay: Option<bool>,
    /// Optional max buffer size override.
    #[serde(default)]
    pub max_buf_size: Option<ByteSize>,
}

impl Profile {
    /// Validate schema version, numeric/protocol bounds, regex/semver matchers,
    /// `bdp` availability, and cross-section references.
    pub fn validate(&self) -> Result<(), Error> {
        if self.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(Error::UnsupportedSchemaVersion {
                found: self.schema_version,
                supported: SUPPORTED_SCHEMA_VERSION,
            });
        }

        if let Some(meta) = &self.meta {
            validate_meta(meta)?;
        }

        let has_network = if let Some(net) = &self.network {
            if net.target_rtt.is_zero() {
                return Err(Error::Validation {
                    field: "network.target_rtt".to_owned(),
                    reason: "target_rtt must be greater than zero".to_owned(),
                });
            }
            if net.target_bandwidth.bits_per_sec() == 0 {
                return Err(Error::Validation {
                    field: "network.target_bandwidth".to_owned(),
                    reason: "target_bandwidth must be greater than zero".to_owned(),
                });
            }
            true
        } else {
            false
        };

        for (name, rt) in &self.runtime {
            validate_runtime(name, rt)?;
        }
        for (name, sock) in &self.socket {
            validate_socket(name, sock, has_network)?;
        }
        for (name, q) in &self.quinn {
            validate_quinn(name, q, &self.socket, has_network)?;
        }
        for (name, h2) in &self.h2 {
            validate_h2(name, h2, has_network)?;
        }
        for (name, h1) in &self.http1 {
            validate_http1(name, h1)?;
        }

        Ok(())
    }
}

fn validate_meta(meta: &Meta) -> Result<(), Error> {
    for (idx, entry) in meta.validated_on.iter().enumerate() {
        let prefix = format!("meta.validated_on[{idx}]");
        if let Some(cost) = entry.cost_usd
            && (!cost.is_finite() || cost < 0.0)
        {
            return Err(Error::Validation {
                field: format!("{prefix}.cost_usd"),
                reason: "cost_usd must be finite and non-negative".to_owned(),
            });
        }
        for (p_idx, path) in entry.paths.iter().enumerate() {
            let p_prefix = format!("{prefix}.paths[{p_idx}]");
            if path.rtt_p50.is_zero() {
                return Err(Error::Validation {
                    field: format!("{p_prefix}.rtt_p50"),
                    reason: "rtt_p50 must be greater than zero".to_owned(),
                });
            }
            if let Some(pmtu) = path.pmtu
                && pmtu < 576
            {
                return Err(Error::Validation {
                    field: format!("{p_prefix}.pmtu"),
                    reason: "pmtu must be at least 576 bytes".to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn validate_runtime_fields(
    prefix: &str,
    effective_flavor: Option<RuntimeFlavor>,
    worker_threads: Option<&CountExpr>,
    max_blocking_threads: Option<usize>,
    event_interval: Option<u32>,
    global_queue_interval: Option<AutoOr<u32>>,
    max_io_events_per_tick: Option<usize>,
) -> Result<(), Error> {
    if effective_flavor == Some(RuntimeFlavor::CurrentThread) && worker_threads.is_some() {
        return Err(Error::Validation {
            field: format!("{prefix}.worker_threads"),
            reason: "worker_threads cannot be set on a `current_thread` runtime".to_owned(),
        });
    }
    if matches!(max_blocking_threads, Some(0)) {
        return Err(Error::Validation {
            field: format!("{prefix}.max_blocking_threads"),
            reason: "max_blocking_threads must be at least 1".to_owned(),
        });
    }
    if matches!(event_interval, Some(0)) {
        return Err(Error::Validation {
            field: format!("{prefix}.event_interval"),
            reason: "event_interval must be at least 1".to_owned(),
        });
    }
    if matches!(global_queue_interval, Some(AutoOr::Value(0))) {
        return Err(Error::Validation {
            field: format!("{prefix}.global_queue_interval"),
            reason: "global_queue_interval must be \"auto\" or at least 1".to_owned(),
        });
    }
    if matches!(max_io_events_per_tick, Some(0)) {
        return Err(Error::Validation {
            field: format!("{prefix}.max_io_events_per_tick"),
            reason: "max_io_events_per_tick must be at least 1".to_owned(),
        });
    }
    Ok(())
}

fn validate_runtime(name: &str, rt: &RuntimeConfig) -> Result<(), Error> {
    let prefix = format!("runtime.{name}");
    validate_runtime_fields(
        &prefix,
        rt.flavor,
        rt.worker_threads.as_ref(),
        rt.max_blocking_threads,
        rt.event_interval,
        rt.global_queue_interval,
        rt.max_io_events_per_tick,
    )?;
    for (idx, ov) in rt.when.iter().enumerate() {
        let ov_prefix = format!("{prefix}.when[{idx}]");
        ov.host_match.validate(&ov_prefix)?;
        validate_runtime_fields(
            &ov_prefix,
            ov.flavor.or(rt.flavor),
            ov.worker_threads.as_ref().or(rt.worker_threads.as_ref()),
            ov.max_blocking_threads,
            ov.event_interval,
            ov.global_queue_interval,
            ov.max_io_events_per_tick,
        )?;
    }
    Ok(())
}

fn check_byte_expr(field: String, expr: Option<&ByteExpr>, has_network: bool) -> Result<(), Error> {
    if let Some(e) = expr
        && e.uses_bdp()
        && !has_network
    {
        return Err(Error::MissingNetworkForBdp {
            field,
            expr: e.as_str().to_owned(),
        });
    }
    Ok(())
}

fn validate_socket(name: &str, sock: &SocketConfig, has_network: bool) -> Result<(), Error> {
    let prefix = format!("socket.{name}");
    check_byte_expr(
        format!("{prefix}.recv_buffer"),
        sock.recv_buffer.as_ref(),
        has_network,
    )?;
    check_byte_expr(
        format!("{prefix}.send_buffer"),
        sock.send_buffer.as_ref(),
        has_network,
    )?;
    for (idx, ov) in sock.when.iter().enumerate() {
        let ov_prefix = format!("{prefix}.when[{idx}]");
        ov.host_match.validate(&ov_prefix)?;
        check_byte_expr(
            format!("{ov_prefix}.recv_buffer"),
            ov.recv_buffer.as_ref(),
            has_network,
        )?;
        check_byte_expr(
            format!("{ov_prefix}.send_buffer"),
            ov.send_buffer.as_ref(),
            has_network,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_quinn_fields(
    prefix: &str,
    sockets: &BTreeMap<String, SocketConfig>,
    has_network: bool,
    socket: Option<&str>,
    endpoints: Option<usize>,
    initial_rtt: Option<DurationSpec>,
    receive_window: Option<&ByteExpr>,
    stream_receive_window: Option<&ByteExpr>,
    send_window: Option<&ByteExpr>,
    initial_mtu: Option<u16>,
    keep_alive_interval: Option<DurationSpec>,
    max_idle_timeout: Option<DurationSpec>,
    ack_frequency: Option<AckFrequencySetting>,
) -> Result<(), Error> {
    if let Some(sock_name) = socket
        && !sockets.contains_key(sock_name)
    {
        return Err(Error::UnknownSocketRef {
            section: prefix.to_owned(),
            socket: sock_name.to_owned(),
        });
    }
    if matches!(endpoints, Some(0)) {
        return Err(Error::Validation {
            field: format!("{prefix}.endpoints"),
            reason: "endpoints must be at least 1".to_owned(),
        });
    }
    if let Some(d) = initial_rtt
        && d.is_zero()
    {
        return Err(Error::Validation {
            field: format!("{prefix}.initial_rtt"),
            reason: "initial_rtt must be greater than zero".to_owned(),
        });
    }
    check_byte_expr(
        format!("{prefix}.receive_window"),
        receive_window,
        has_network,
    )?;
    check_byte_expr(
        format!("{prefix}.stream_receive_window"),
        stream_receive_window,
        has_network,
    )?;
    check_byte_expr(format!("{prefix}.send_window"), send_window, has_network)?;
    if let Some(mtu) = initial_mtu
        && !(MIN_QUIC_INITIAL_MTU..=MAX_QUIC_INITIAL_MTU).contains(&mtu)
    {
        return Err(Error::Validation {
            field: format!("{prefix}.initial_mtu"),
            reason: format!(
                "initial_mtu must be in {MIN_QUIC_INITIAL_MTU}..={MAX_QUIC_INITIAL_MTU}, got {mtu}"
            ),
        });
    }
    if let Some(d) = keep_alive_interval
        && d.is_zero()
    {
        return Err(Error::Validation {
            field: format!("{prefix}.keep_alive_interval"),
            reason: "keep_alive_interval must be greater than zero".to_owned(),
        });
    }
    if let Some(d) = max_idle_timeout
        && d.is_zero()
    {
        return Err(Error::Validation {
            field: format!("{prefix}.max_idle_timeout"),
            reason: "max_idle_timeout must be greater than zero".to_owned(),
        });
    }
    if let Some(AckFrequencySetting::Enabled(ack)) = ack_frequency {
        if ack.ack_eliciting_threshold == 0 {
            return Err(Error::Validation {
                field: format!("{prefix}.ack_frequency.ack_eliciting_threshold"),
                reason: "ack_eliciting_threshold must be at least 1".to_owned(),
            });
        }
        if ack.max_ack_delay.is_zero() {
            return Err(Error::Validation {
                field: format!("{prefix}.ack_frequency.max_ack_delay"),
                reason: "max_ack_delay must be greater than zero".to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_quinn(
    name: &str,
    q: &QuinnConfig,
    sockets: &BTreeMap<String, SocketConfig>,
    has_network: bool,
) -> Result<(), Error> {
    let prefix = format!("quinn.{name}");
    validate_quinn_fields(
        &prefix,
        sockets,
        has_network,
        q.socket.as_deref(),
        q.endpoints,
        q.initial_rtt,
        q.receive_window.as_ref(),
        q.stream_receive_window.as_ref(),
        q.send_window.as_ref(),
        q.initial_mtu,
        q.keep_alive_interval,
        q.max_idle_timeout,
        q.ack_frequency,
    )?;
    for (idx, ov) in q.when.iter().enumerate() {
        let ov_prefix = format!("{prefix}.when[{idx}]");
        ov.host_match.validate(&ov_prefix)?;
        validate_quinn_fields(
            &ov_prefix,
            sockets,
            has_network,
            ov.socket.as_deref(),
            ov.endpoints,
            ov.initial_rtt,
            ov.receive_window.as_ref(),
            ov.stream_receive_window.as_ref(),
            ov.send_window.as_ref(),
            ov.initial_mtu,
            ov.keep_alive_interval,
            ov.max_idle_timeout,
            ov.ack_frequency,
        )?;
    }
    Ok(())
}

fn validate_h2_fields(
    prefix: &str,
    has_network: bool,
    initial_stream_window: Option<&ByteExpr>,
    initial_connection_window: Option<&ByteExpr>,
    max_concurrent_streams: Option<u32>,
    max_frame_size: Option<ByteSize>,
    keepalive_interval: Option<DurationSpec>,
) -> Result<(), Error> {
    check_byte_expr(
        format!("{prefix}.initial_stream_window"),
        initial_stream_window,
        has_network,
    )?;
    check_byte_expr(
        format!("{prefix}.initial_connection_window"),
        initial_connection_window,
        has_network,
    )?;
    if matches!(max_concurrent_streams, Some(0)) {
        return Err(Error::Validation {
            field: format!("{prefix}.max_concurrent_streams"),
            reason: "max_concurrent_streams must be at least 1".to_owned(),
        });
    }
    if let Some(sz) = max_frame_size {
        let b = sz.as_bytes();
        if !(MIN_H2_MAX_FRAME_SIZE..=MAX_H2_MAX_FRAME_SIZE).contains(&b) {
            return Err(Error::Validation {
                field: format!("{prefix}.max_frame_size"),
                reason: format!(
                    "max_frame_size must be in {MIN_H2_MAX_FRAME_SIZE}..={MAX_H2_MAX_FRAME_SIZE} bytes, got {b}"
                ),
            });
        }
    }
    if let Some(d) = keepalive_interval
        && d.is_zero()
    {
        return Err(Error::Validation {
            field: format!("{prefix}.keepalive_interval"),
            reason: "keepalive_interval must be greater than zero".to_owned(),
        });
    }
    Ok(())
}

fn validate_h2(name: &str, h2: &H2Config, has_network: bool) -> Result<(), Error> {
    let prefix = format!("h2.{name}");
    validate_h2_fields(
        &prefix,
        has_network,
        h2.initial_stream_window.as_ref(),
        h2.initial_connection_window.as_ref(),
        h2.max_concurrent_streams,
        h2.max_frame_size,
        h2.keepalive_interval,
    )?;
    for (idx, ov) in h2.when.iter().enumerate() {
        let ov_prefix = format!("{prefix}.when[{idx}]");
        ov.host_match.validate(&ov_prefix)?;
        validate_h2_fields(
            &ov_prefix,
            has_network,
            ov.initial_stream_window.as_ref(),
            ov.initial_connection_window.as_ref(),
            ov.max_concurrent_streams,
            ov.max_frame_size,
            ov.keepalive_interval,
        )?;
    }
    Ok(())
}

fn validate_http1_fields(prefix: &str, max_buf_size: Option<ByteSize>) -> Result<(), Error> {
    if let Some(sz) = max_buf_size
        && sz.as_bytes() < MIN_HTTP1_MAX_BUF_SIZE
    {
        return Err(Error::Validation {
            field: format!("{prefix}.max_buf_size"),
            reason: format!(
                "max_buf_size must be at least {MIN_HTTP1_MAX_BUF_SIZE} bytes, got {}",
                sz.as_bytes()
            ),
        });
    }
    Ok(())
}

fn validate_http1(name: &str, h1: &Http1Config) -> Result<(), Error> {
    let prefix = format!("http1.{name}");
    validate_http1_fields(&prefix, h1.max_buf_size)?;
    for (idx, ov) in h1.when.iter().enumerate() {
        let ov_prefix = format!("{prefix}.when[{idx}]");
        ov.host_match.validate(&ov_prefix)?;
        validate_http1_fields(&ov_prefix, ov.max_buf_size)?;
    }
    Ok(())
}
