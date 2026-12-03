#![forbid(unsafe_code)]
//! Version-pinned [`quinn`] `0.11` adapter for [`tokio_tune`].
//!
//! Translates `[quinn.<name>]` sections in a [`tokio_tune::Profile`] or
//! [`tokio_tune::ResolvedProfile`] into [`quinn::TransportConfig`],
//! [`quinn::EndpointConfig`], [`quinn::ServerConfig`], and
//! [`quinn::ClientConfig`], matching the library API in `docs/design.md` §4.2.

use std::fmt;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use quinn::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
use quinn::{
    AckFrequencyConfig, ClientConfig, EndpointConfig, IdleTimeout, MtuDiscoveryConfig,
    ServerConfig, TransportConfig, VarInt, crypto,
};
use tokio_tune::{
    CongestionControl, MAX_QUIC_INITIAL_MTU, MIN_QUIC_INITIAL_MTU, Profile, ResolvedProfile,
    ResolvedQuinn, SocketVerification,
};

/// Default `MtuDiscoveryConfig::upper_bound` in `quinn` 0.11 (`quinn-proto`).
const QUINN_DEFAULT_MTU_DISCOVERY_UPPER_BOUND: u16 = 1452;

/// Default local `TransportConfig::max_idle_timeout` in `quinn` 0.11 (30s).
const QUINN_DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Errors returned by `tokio-tune-quinn`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Core `tokio-tune` error (profile resolution, validation, or socket binding).
    #[error(transparent)]
    Tune(#[from] tokio_tune::Error),

    /// Requested `[quinn.<name>]` section does not exist in the profile.
    #[error("unknown quinn section `{name}`")]
    UnknownSection {
        /// Missing section name.
        name: String,
    },

    /// A `[quinn.<name>]` value is out of range for `quinn` 0.11.
    #[error("invalid quinn setting `{field}`: {reason}")]
    InvalidSetting {
        /// Profile field path (e.g. `quinn.public.max_idle_timeout`).
        field: String,
        /// Explanation.
        reason: String,
    },

    /// Multi-endpoint sharding (`endpoints > 1`) requires a referenced
    /// `[socket.<name>]` section with `reuse_port = true`.
    #[error(
        "quinn.{section} configures endpoints = {endpoints}, which requires a referenced [socket.*] section with `reuse_port = true`"
    )]
    ReusePortRequired {
        /// Quinn section name.
        section: String,
        /// Configured endpoint shard count (> 1).
        endpoints: usize,
        /// Referenced socket section name, if any.
        socket: Option<String>,
    },
}

/// Non-fatal operational warnings emitted while building Quinn configs from a
/// profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuinnWarning {
    /// `endpoints > 1` enables `SO_REUSEPORT` sharding, which breaks QUIC
    /// connection migration unless packets are routed by CID (`docs/design.md` §5).
    ReusePortSharding {
        /// Quinn section name.
        section: String,
        /// Configured endpoint shard count (> 1).
        endpoints: usize,
    },

    /// `keep_alive_interval` is greater than or equal to `max_idle_timeout`, so
    /// keep-alive packets will not prevent idle timeout.
    KeepAliveNotBelowIdleTimeout {
        /// Quinn section name.
        section: String,
    },
}

impl fmt::Display for QuinnWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReusePortSharding { section, endpoints } => write!(
                f,
                "quinn.{section}.endpoints = {endpoints} enables SO_REUSEPORT sharding, which breaks QUIC connection migration unless incoming packets are steered by CID (e.g. eBPF)"
            ),
            Self::KeepAliveNotBelowIdleTimeout { section } => write!(
                f,
                "quinn.{section}.keep_alive_interval is >= max_idle_timeout and will not prevent idle connections from timing out"
            ),
        }
    }
}

fn emit_warnings(warnings: &[QuinnWarning]) {
    for warning in warnings {
        eprintln!("tokio-tune-quinn WARNING: {warning}");
    }
}

fn quinn_section<'a>(
    resolved: &'a ResolvedProfile,
    name: &str,
) -> Result<&'a ResolvedQuinn, Error> {
    resolved
        .quinn
        .get(name)
        .ok_or_else(|| Error::UnknownSection {
            name: name.to_owned(),
        })
}

/// Build a [`TransportConfig`] and collect any non-fatal warnings from a
/// resolved `[quinn.<name>]` section.
pub fn transport_config_from_resolved_with_warnings(
    resolved: &ResolvedProfile,
    name: &str,
) -> Result<(TransportConfig, Vec<QuinnWarning>), Error> {
    let q = quinn_section(resolved, name)?;
    build_transport_config(name, q)
}

/// Build a [`TransportConfig`] directly from a [`ResolvedQuinn`] section.
pub fn build_transport_config(
    name: &str,
    q: &ResolvedQuinn,
) -> Result<(TransportConfig, Vec<QuinnWarning>), Error> {
    let mut cfg = TransportConfig::default();
    let mut warnings = Vec::new();

    if let Some(cc) = q.congestion {
        match cc {
            CongestionControl::Cubic => {
                cfg.congestion_controller_factory(Arc::new(CubicConfig::default()));
            }
            CongestionControl::NewReno => {
                cfg.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
            }
            CongestionControl::Bbr => {
                cfg.congestion_controller_factory(Arc::new(BbrConfig::default()));
            }
        }
    }

    if let Some(rtt) = q.initial_rtt {
        cfg.initial_rtt(rtt.as_duration());
    }

    if let Some(ref rw) = q.receive_window {
        let val = VarInt::try_from(rw.value.effective).map_err(|_| Error::InvalidSetting {
            field: format!("quinn.{name}.receive_window"),
            reason: format!("{} exceeds QUIC VarInt::MAX", rw.value.effective),
        })?;
        cfg.receive_window(val);
    }

    if let Some(ref srw) = q.stream_receive_window {
        let val = VarInt::try_from(srw.value.effective).map_err(|_| Error::InvalidSetting {
            field: format!("quinn.{name}.stream_receive_window"),
            reason: format!("{} exceeds QUIC VarInt::MAX", srw.value.effective),
        })?;
        cfg.stream_receive_window(val);
    }

    if let Some(ref sw) = q.send_window {
        cfg.send_window(sw.value.effective);
    }

    if let Some(max_bidi) = q.max_concurrent_bidi_streams {
        cfg.max_concurrent_bidi_streams(VarInt::from_u32(max_bidi));
    }

    if let Some(mtu) = q.initial_mtu {
        if !(MIN_QUIC_INITIAL_MTU..=MAX_QUIC_INITIAL_MTU).contains(&mtu) {
            return Err(Error::InvalidSetting {
                field: format!("quinn.{name}.initial_mtu"),
                reason: format!(
                    "initial_mtu {mtu} must be in {MIN_QUIC_INITIAL_MTU}..={MAX_QUIC_INITIAL_MTU}"
                ),
            });
        }
        cfg.initial_mtu(mtu);
    }

    match q.mtu_discovery {
        Some(true) => {
            let mut mtu_cfg = MtuDiscoveryConfig::default();
            if let Some(mtu) = q.initial_mtu
                && mtu > QUINN_DEFAULT_MTU_DISCOVERY_UPPER_BOUND
            {
                mtu_cfg.upper_bound(mtu);
            }
            cfg.mtu_discovery_config(Some(mtu_cfg));
        }
        Some(false) => {
            cfg.mtu_discovery_config(None);
        }
        None => {
            if let Some(mtu) = q.initial_mtu
                && mtu > QUINN_DEFAULT_MTU_DISCOVERY_UPPER_BOUND
            {
                let mut mtu_cfg = MtuDiscoveryConfig::default();
                mtu_cfg.upper_bound(mtu);
                cfg.mtu_discovery_config(Some(mtu_cfg));
            }
        }
    }

    if let Some(ka) = q.keep_alive_interval {
        let dur = ka.as_duration();
        cfg.keep_alive_interval((!dur.is_zero()).then_some(dur));
    }

    let effective_idle_timeout = if let Some(idle) = q.max_idle_timeout {
        let idle_dur = idle.as_duration();
        if idle_dur < Duration::from_millis(1) {
            return Err(Error::InvalidSetting {
                field: format!("quinn.{name}.max_idle_timeout"),
                reason: format!(
                    "{idle} is below 1ms and would truncate to 0 (disabling idle timeout)"
                ),
            });
        }
        let idle_ms =
            VarInt::try_from(idle_dur.as_millis()).map_err(|_| Error::InvalidSetting {
                field: format!("quinn.{name}.max_idle_timeout"),
                reason: format!("{idle} exceeds QUIC IdleTimeout bounds"),
            })?;
        cfg.max_idle_timeout(Some(IdleTimeout::from(idle_ms)));
        Duration::from_millis(idle_ms.into_inner())
    } else {
        QUINN_DEFAULT_MAX_IDLE_TIMEOUT
    };

    if let Some(ka) = q.keep_alive_interval
        && !ka.as_duration().is_zero()
        && ka.as_duration() >= effective_idle_timeout
    {
        warnings.push(QuinnWarning::KeepAliveNotBelowIdleTimeout {
            section: name.to_owned(),
        });
    }

    if let Some(ack) = q.ack_frequency {
        let mut af = AckFrequencyConfig::default();
        af.ack_eliciting_threshold(VarInt::from_u32(ack.ack_eliciting_threshold));
        af.max_ack_delay(Some(ack.max_ack_delay.as_duration()));
        cfg.ack_frequency_config(Some(af));
    } else {
        cfg.ack_frequency_config(None);
    }

    Ok((cfg, warnings))
}

/// Build a [`TransportConfig`] for `[quinn.<name>]` by resolving `profile` for
/// the current host, logging any warnings to `stderr`.
pub fn transport_config(profile: &Profile, name: &str) -> Result<TransportConfig, Error> {
    let resolved = profile.resolve_for_current_host()?;
    let (cfg, warnings) = transport_config_from_resolved_with_warnings(&resolved, name)?;
    emit_warnings(&warnings);
    Ok(cfg)
}

/// Build an [`EndpointConfig`] and collect any non-fatal warnings (including the
/// `endpoints > 1` `SO_REUSEPORT` connection-migration caveat) from a resolved
/// `[quinn.<name>]` section.
///
/// If `initial_mtu` exceeds Quinn's default `max_udp_payload_size` (`1472`),
/// `max_udp_payload_size` is raised to match `initial_mtu`.
pub fn endpoint_config_from_resolved_with_warnings(
    resolved: &ResolvedProfile,
    name: &str,
) -> Result<(EndpointConfig, Vec<QuinnWarning>), Error> {
    let q = quinn_section(resolved, name)?;
    let mut ep = EndpointConfig::default();
    let mut warnings = Vec::new();

    if let Some(mtu) = q.initial_mtu {
        if !(MIN_QUIC_INITIAL_MTU..=MAX_QUIC_INITIAL_MTU).contains(&mtu) {
            return Err(Error::InvalidSetting {
                field: format!("quinn.{name}.initial_mtu"),
                reason: format!(
                    "initial_mtu {mtu} must be in {MIN_QUIC_INITIAL_MTU}..={MAX_QUIC_INITIAL_MTU}"
                ),
            });
        }
        if u64::from(mtu) > ep.get_max_udp_payload_size() {
            ep.max_udp_payload_size(mtu)
                .map_err(|_| Error::InvalidSetting {
                    field: format!("quinn.{name}.initial_mtu"),
                    reason: format!("initial_mtu {mtu} rejected by EndpointConfig"),
                })?;
        }
    }

    if let Some(endpoints) = q.endpoints
        && endpoints > 1
    {
        warnings.push(QuinnWarning::ReusePortSharding {
            section: name.to_owned(),
            endpoints,
        });
    }

    Ok((ep, warnings))
}

/// Build an [`EndpointConfig`] for `[quinn.<name>]` by resolving `profile` for
/// the current host, emitting any warnings to `stderr` (`docs/design.md` §4.2).
pub fn endpoint_config(profile: &Profile, name: &str) -> Result<EndpointConfig, Error> {
    let resolved = profile.resolve_for_current_host()?;
    let (ep, warnings) = endpoint_config_from_resolved_with_warnings(&resolved, name)?;
    emit_warnings(&warnings);
    Ok(ep)
}

/// Build a [`ServerConfig`] from a resolved `[quinn.<name>]` section and a
/// crypto configuration, returning both the config and any warnings.
pub fn server_config_from_resolved_with_warnings(
    resolved: &ResolvedProfile,
    name: &str,
    crypto: Arc<dyn crypto::ServerConfig>,
) -> Result<(ServerConfig, Vec<QuinnWarning>), Error> {
    let (transport, warnings) = transport_config_from_resolved_with_warnings(resolved, name)?;
    let mut server = ServerConfig::with_crypto(crypto);
    server.transport_config(Arc::new(transport));
    Ok((server, warnings))
}

/// Build a [`ServerConfig`] for `[quinn.<name>]` by resolving `profile` for the
/// current host and attaching the tuned [`TransportConfig`] (`docs/design.md`
/// §4.2).
pub fn server_config(
    profile: &Profile,
    name: &str,
    crypto: Arc<dyn crypto::ServerConfig>,
) -> Result<ServerConfig, Error> {
    let resolved = profile.resolve_for_current_host()?;
    let (server, warnings) = server_config_from_resolved_with_warnings(&resolved, name, crypto)?;
    emit_warnings(&warnings);
    Ok(server)
}

/// Build a [`ClientConfig`] from a resolved `[quinn.<name>]` section and a
/// crypto configuration, returning both the config and any warnings.
pub fn client_config_from_resolved_with_warnings(
    resolved: &ResolvedProfile,
    name: &str,
    crypto: Arc<dyn crypto::ClientConfig>,
) -> Result<(ClientConfig, Vec<QuinnWarning>), Error> {
    let (transport, warnings) = transport_config_from_resolved_with_warnings(resolved, name)?;
    let mut client = ClientConfig::new(crypto);
    client.transport_config(Arc::new(transport));
    Ok((client, warnings))
}

/// Build a [`ClientConfig`] for `[quinn.<name>]` by resolving `profile` for the
/// current host and attaching the tuned [`TransportConfig`].
pub fn client_config(
    profile: &Profile,
    name: &str,
    crypto: Arc<dyn crypto::ClientConfig>,
) -> Result<ClientConfig, Error> {
    let resolved = profile.resolve_for_current_host()?;
    let (client, warnings) = client_config_from_resolved_with_warnings(&resolved, name, crypto)?;
    emit_warnings(&warnings);
    Ok(client)
}

/// Return the configured endpoint shard count for `[quinn.<name>]` (defaulting
/// to `1` when omitted).
pub fn endpoint_count(resolved: &ResolvedProfile, name: &str) -> Result<usize, Error> {
    let q = quinn_section(resolved, name)?;
    let count = q.endpoints.unwrap_or(1);
    if count == 0 {
        return Err(Error::InvalidSetting {
            field: format!("quinn.{name}.endpoints"),
            reason: "endpoints must be >= 1".to_owned(),
        });
    }
    Ok(count)
}

/// A bound UDP socket together with its startup verification diagnostics.
#[derive(Debug)]
pub struct BoundUdpSocket {
    /// Bound UDP socket ready to pass into [`quinn::Endpoint::new`].
    pub socket: UdpSocket,
    /// Effective socket option readback and clamp warnings.
    pub verification: SocketVerification,
}

/// Result of binding all configured UDP endpoint shards for a `[quinn.<name>]`
/// section.
#[derive(Debug)]
pub struct BoundUdpSockets {
    /// One bound UDP socket per endpoint shard (`len() == endpoints`).
    pub sockets: Vec<BoundUdpSocket>,
    /// Non-fatal Quinn warnings (e.g. `SO_REUSEPORT` migration caveat).
    pub warnings: Vec<QuinnWarning>,
}

/// Bind `endpoints` verified UDP sockets for `[quinn.<name>]` using its
/// referenced `[socket.<name>]` section.
///
/// - When `endpoints > 1`, enforces that `[socket.<name>]` sets
///   `reuse_port = true` (returning [`Error::ReusePortRequired`] otherwise) and
///   emits [`QuinnWarning::ReusePortSharding`].
/// - If `addr` uses ephemeral port `0` with `endpoints > 1`, shard 0 binds an
///   ephemeral port and shards `1..endpoints` bind the exact same local address
///   via `SO_REUSEPORT`.
pub fn bind_udp_sockets_verified(
    resolved: &ResolvedProfile,
    name: &str,
    addr: SocketAddr,
) -> Result<BoundUdpSockets, Error> {
    let q = quinn_section(resolved, name)?;
    let count = endpoint_count(resolved, name)?;
    let sock_name = q.socket.as_deref().ok_or_else(|| {
        if count > 1 {
            Error::ReusePortRequired {
                section: name.to_owned(),
                endpoints: count,
                socket: None,
            }
        } else {
            Error::InvalidSetting {
                field: format!("quinn.{name}.socket"),
                reason: "quinn section does not reference a `[socket.<name>]` section".to_owned(),
            }
        }
    })?;

    let mut warnings = Vec::new();
    if count > 1 {
        let sock_cfg =
            resolved
                .socket
                .get(sock_name)
                .ok_or_else(|| tokio_tune::Error::UnknownSection {
                    kind: "socket",
                    name: sock_name.to_owned(),
                })?;
        if sock_cfg.reuse_port != Some(true) {
            return Err(Error::ReusePortRequired {
                section: name.to_owned(),
                endpoints: count,
                socket: Some(sock_name.to_owned()),
            });
        }
        warnings.push(QuinnWarning::ReusePortSharding {
            section: name.to_owned(),
            endpoints: count,
        });
    }

    let mut sockets = Vec::with_capacity(count);
    let (first_sock, first_ver) = resolved.udp_socket_verified(sock_name, addr)?;
    let bind_addr = first_sock
        .local_addr()
        .map_err(|source| tokio_tune::Error::Socket {
            section: sock_name.to_owned(),
            op: "local_addr UDP socket",
            source,
        })?;
    sockets.push(BoundUdpSocket {
        socket: first_sock,
        verification: first_ver,
    });

    for _ in 1..count {
        let (socket, verification) = resolved.udp_socket_verified(sock_name, bind_addr)?;
        sockets.push(BoundUdpSocket {
            socket,
            verification,
        });
    }

    Ok(BoundUdpSockets { sockets, warnings })
}
