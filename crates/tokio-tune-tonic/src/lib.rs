#![forbid(unsafe_code)]
//! Version-pinned [`tonic`] `0.14` adapter for [`tokio_tune`].
//!
//! Translates `[h2.<name>]` sections in a [`tokio_tune::Profile`] or
//! [`tokio_tune::ResolvedProfile`] into [`tonic::transport::Server`],
//! [`tonic::transport::Endpoint`], [`tonic::transport::server::TcpIncoming`],
//! and [`hyper_util::client::legacy::connect::HttpConnector`] builders,
//! matching the library API in `docs/design.md` §4.2.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use hyper_util::client::legacy::connect::HttpConnector;
use tokio::net::TcpListener;
use tokio_tune::{
    MAX_H2_MAX_FRAME_SIZE, MIN_H2_MAX_FRAME_SIZE, Profile, ResolvedH2, ResolvedProfile,
};
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Endpoint, Server};

/// Maximum HTTP/2 flow-control window size allowed by RFC 9113 §6.5.2 and `h2`
/// (`2^31 - 1 = 2,147,483,647` bytes).
pub const MAX_H2_WINDOW_SIZE: u32 = i32::MAX as u32;

/// Errors returned by `tokio-tune-tonic`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Core `tokio-tune` error (profile resolution or validation).
    #[error(transparent)]
    Tune(#[from] tokio_tune::Error),

    /// Requested `[h2.<name>]` section does not exist in the profile.
    #[error("unknown h2 section `{name}`")]
    UnknownSection {
        /// Missing section name.
        name: String,
    },

    /// An `[h2.<name>]` value is out of range for `tonic` 0.14 / HTTP/2.
    #[error("invalid h2 setting `{field}`: {reason}")]
    InvalidSetting {
        /// Profile field path (e.g. `h2.grpc.initial_stream_window`).
        field: String,
        /// Explanation.
        reason: String,
    },

    /// Destination URI could not be parsed into a [`tonic::transport::Endpoint`].
    #[error("invalid tonic endpoint URI: {source}")]
    InvalidEndpoint {
        /// Underlying `tonic` transport error.
        #[source]
        source: tonic::transport::Error,
    },

    /// Destination URI uses a scheme (such as `https`) that requires caller-configured
    /// TLS rather than the plaintext [`endpoint`] convenience constructor.
    #[error("unsupported tonic endpoint scheme `{scheme}`: {reason}")]
    UnsupportedScheme {
        /// URI scheme (e.g. `"https"`).
        scheme: String,
        /// Actionable guidance for configuring TLS explicitly.
        reason: String,
    },

    /// I/O error while binding a TCP listener for [`TcpIncoming`].
    #[error("h2.{section}: {op} failed: {source}")]
    Io {
        /// Section name.
        section: String,
        /// Failing operation.
        op: &'static str,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
}

/// Non-fatal operational warnings emitted while building Tonic configs from a
/// profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TonicWarning {
    /// Both `adaptive_window = true` and explicit static initial window sizes
    /// (`initial_stream_window` and/or `initial_connection_window`) are set.
    ///
    /// Enabling adaptive flow control causes `tonic`/`hyper` to reset static
    /// initial windows to the HTTP/2 spec default (`65,535` bytes) and tune
    /// them dynamically.
    AdaptiveWindowOverridesStaticWindows {
        /// `[h2.<name>]` section name.
        section: String,
    },
}

impl fmt::Display for TonicWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AdaptiveWindowOverridesStaticWindows { section } => write!(
                f,
                "h2.{section}.adaptive_window = true overrides explicit initial_stream_window / initial_connection_window (hyper resets initial windows to 65,535 bytes and adapts dynamically)"
            ),
        }
    }
}

fn emit_warnings(warnings: &[TonicWarning]) {
    for warning in warnings {
        eprintln!("tokio-tune-tonic WARNING: {warning}");
    }
}

fn h2_section<'a>(resolved: &'a ResolvedProfile, name: &str) -> Result<&'a ResolvedH2, Error> {
    resolved.h2.get(name).ok_or_else(|| Error::UnknownSection {
        name: name.to_owned(),
    })
}

#[derive(Debug, Clone, Copy)]
struct ValidatedH2 {
    tcp_nodelay: Option<bool>,
    adaptive_window: Option<bool>,
    initial_stream_window: Option<u32>,
    initial_connection_window: Option<u32>,
    max_concurrent_streams: Option<u32>,
    max_frame_size: Option<u32>,
    keepalive_interval: Option<Duration>,
}

fn validate_window(section: &str, field: &str, raw: u64) -> Result<u32, Error> {
    if raw == 0 || raw > u64::from(MAX_H2_WINDOW_SIZE) {
        return Err(Error::InvalidSetting {
            field: format!("h2.{section}.{field}"),
            reason: format!(
                "{raw} bytes is outside HTTP/2 flow-control bounds (1..={MAX_H2_WINDOW_SIZE})"
            ),
        });
    }
    Ok(raw as u32)
}

fn validate_h2(name: &str, h2: &ResolvedH2) -> Result<(ValidatedH2, Vec<TonicWarning>), Error> {
    let initial_stream_window = match &h2.initial_stream_window {
        Some(expr) => Some(validate_window(
            name,
            "initial_stream_window",
            expr.value.effective,
        )?),
        None => None,
    };

    let initial_connection_window = match &h2.initial_connection_window {
        Some(expr) => Some(validate_window(
            name,
            "initial_connection_window",
            expr.value.effective,
        )?),
        None => None,
    };

    if matches!(h2.max_concurrent_streams, Some(0)) {
        return Err(Error::InvalidSetting {
            field: format!("h2.{name}.max_concurrent_streams"),
            reason: "max_concurrent_streams must be at least 1".to_owned(),
        });
    }

    let max_frame_size = match h2.max_frame_size {
        Some(sz) => {
            let b = sz.as_bytes();
            if !(MIN_H2_MAX_FRAME_SIZE..=MAX_H2_MAX_FRAME_SIZE).contains(&b) {
                return Err(Error::InvalidSetting {
                    field: format!("h2.{name}.max_frame_size"),
                    reason: format!(
                        "max_frame_size must be in {MIN_H2_MAX_FRAME_SIZE}..={MAX_H2_MAX_FRAME_SIZE} bytes, got {b}"
                    ),
                });
            }
            Some(b as u32)
        }
        None => None,
    };

    let keepalive_interval = match h2.keepalive_interval {
        Some(spec) => {
            let dur = spec.as_duration();
            if dur.is_zero() {
                return Err(Error::InvalidSetting {
                    field: format!("h2.{name}.keepalive_interval"),
                    reason: "keepalive_interval must be greater than zero".to_owned(),
                });
            }
            Some(dur)
        }
        None => None,
    };

    let mut warnings = Vec::new();
    if h2.adaptive_window == Some(true)
        && (initial_stream_window.is_some() || initial_connection_window.is_some())
    {
        warnings.push(TonicWarning::AdaptiveWindowOverridesStaticWindows {
            section: name.to_owned(),
        });
    }

    Ok((
        ValidatedH2 {
            tcp_nodelay: h2.tcp_nodelay,
            adaptive_window: h2.adaptive_window,
            initial_stream_window,
            initial_connection_window,
            max_concurrent_streams: h2.max_concurrent_streams,
            max_frame_size,
            keepalive_interval,
        },
        warnings,
    ))
}

/// Apply a [`ResolvedH2`] section onto an existing [`tonic::transport::Server`]
/// builder, returning both the updated builder and any warnings.
///
/// Note: `tonic::transport::Server::tcp_nodelay` applies when serving with
/// `serve` / `serve_with_shutdown`, and is ignored by Tonic when calling
/// `serve_with_incoming` / `serve_with_incoming_shutdown`. When using a custom
/// listener, wrap it with [`tcp_incoming`] or [`tcp_incoming_from_resolved`] so
/// `tcp_nodelay` is applied to every accepted socket.
pub fn apply_server<L>(
    mut server: Server<L>,
    name: &str,
    h2: &ResolvedH2,
) -> Result<(Server<L>, Vec<TonicWarning>), Error> {
    let (v, warnings) = validate_h2(name, h2)?;

    if let Some(nodelay) = v.tcp_nodelay {
        server = server.tcp_nodelay(nodelay);
    }

    let has_static_windows =
        v.initial_stream_window.is_some() || v.initial_connection_window.is_some();

    if v.adaptive_window == Some(true) {
        server = server
            .initial_stream_window_size(None)
            .initial_connection_window_size(None)
            .http2_adaptive_window(Some(true));
    } else if has_static_windows {
        if let Some(sz) = v.initial_stream_window {
            server = server.initial_stream_window_size(Some(sz));
        }
        if let Some(sz) = v.initial_connection_window {
            server = server.initial_connection_window_size(Some(sz));
        }
        // Clear any earlier adaptive-window flag on an existing Server so the
        // profile's static initial windows take effect (matching hyper).
        server = server.http2_adaptive_window(Some(false));
    } else if let Some(adaptive) = v.adaptive_window {
        server = server.http2_adaptive_window(Some(adaptive));
    }

    if let Some(max) = v.max_concurrent_streams {
        server = server.max_concurrent_streams(Some(max));
    }
    if let Some(sz) = v.max_frame_size {
        server = server.max_frame_size(Some(sz));
    }
    if let Some(ka) = v.keepalive_interval {
        server = server.http2_keepalive_interval(Some(ka));
    }

    Ok((server, warnings))
}

/// Build a [`tonic::transport::Server`] directly from a [`ResolvedH2`] section.
pub fn build_server(name: &str, h2: &ResolvedH2) -> Result<(Server, Vec<TonicWarning>), Error> {
    apply_server(Server::builder(), name, h2)
}

/// Build a [`tonic::transport::Server`] and collect any warnings from a
/// resolved `[h2.<name>]` section.
pub fn server_from_resolved_with_warnings(
    resolved: &ResolvedProfile,
    name: &str,
) -> Result<(Server, Vec<TonicWarning>), Error> {
    let h2 = h2_section(resolved, name)?;
    build_server(name, h2)
}

/// Build a [`tonic::transport::Server`] for `[h2.<name>]` by resolving
/// `profile` for the current host and logging any warnings to `stderr`
/// (`docs/design.md` §4.2).
pub fn server(profile: &Profile, name: &str) -> Result<Server, Error> {
    let resolved = profile.resolve_for_current_host()?;
    let (srv, warnings) = server_from_resolved_with_warnings(&resolved, name)?;
    emit_warnings(&warnings);
    Ok(srv)
}

/// Wrap an existing [`tokio::net::TcpListener`] into a Tonic [`TcpIncoming`]
/// stream configured with `[h2.<name>].tcp_nodelay` for use with
/// `Router::serve_with_incoming` / `serve_with_incoming_shutdown`.
///
/// When `tcp_nodelay` is explicitly set (`true` or `false`), it is applied to
/// every accepted [`tokio::net::TcpStream`]. When omitted (`None`), any
/// `TCP_NODELAY` setting already configured on `listener` (for example via
/// `profile.tokio_tcp_listener(...)`) is preserved.
pub fn tcp_incoming_from_resolved(
    resolved: &ResolvedProfile,
    name: &str,
    listener: TcpListener,
) -> Result<TcpIncoming, Error> {
    let h2 = h2_section(resolved, name)?;
    Ok(TcpIncoming::from(listener).with_nodelay(h2.tcp_nodelay))
}

/// Resolve `profile` for the current host and wrap `listener` into a Tonic
/// [`TcpIncoming`] stream with `[h2.<name>].tcp_nodelay` applied.
pub fn tcp_incoming(
    profile: &Profile,
    name: &str,
    listener: TcpListener,
) -> Result<TcpIncoming, Error> {
    let resolved = profile.resolve_for_current_host()?;
    tcp_incoming_from_resolved(&resolved, name, listener)
}

/// Bind a Tonic [`TcpIncoming`] on `addr` using `[h2.<name>].tcp_nodelay`
/// (defaulting to `true`, matching `tonic::transport::Server::serve`, when
/// `tcp_nodelay` is omitted).
pub fn bind_tcp_incoming_from_resolved(
    resolved: &ResolvedProfile,
    name: &str,
    addr: SocketAddr,
) -> Result<TcpIncoming, Error> {
    let h2 = h2_section(resolved, name)?;
    let incoming = TcpIncoming::bind(addr).map_err(|source| Error::Io {
        section: name.to_owned(),
        op: "bind TCP listener",
        source,
    })?;
    Ok(incoming.with_nodelay(Some(h2.tcp_nodelay.unwrap_or(true))))
}

/// Resolve `profile` for the current host and bind a Tonic [`TcpIncoming`] on
/// `addr` with `[h2.<name>].tcp_nodelay` applied.
pub fn bind_tcp_incoming(
    profile: &Profile,
    name: &str,
    addr: SocketAddr,
) -> Result<TcpIncoming, Error> {
    let resolved = profile.resolve_for_current_host()?;
    bind_tcp_incoming_from_resolved(&resolved, name, addr)
}

/// Apply a [`ResolvedH2`] section onto an existing client
/// [`tonic::transport::Endpoint`], returning both the updated endpoint and any
/// warnings.
///
/// This preserves any caller-supplied TLS configuration on `endpoint` (use this
/// or [`configure_endpoint`] for `https://` destinations).
///
/// Note: `tonic::transport::Endpoint` does not expose a client-side
/// `max_concurrent_streams` limit (HTTP/2 servers advertise their own
/// `SETTINGS_MAX_CONCURRENT_STREAMS`), so `max_concurrent_streams` is validated
/// but only applied on [`Server`].
pub fn apply_endpoint(
    mut endpoint: Endpoint,
    name: &str,
    h2: &ResolvedH2,
) -> Result<(Endpoint, Vec<TonicWarning>), Error> {
    let (v, warnings) = validate_h2(name, h2)?;

    if let Some(nodelay) = v.tcp_nodelay {
        endpoint = endpoint.tcp_nodelay(nodelay);
    }

    let has_static_windows =
        v.initial_stream_window.is_some() || v.initial_connection_window.is_some();

    if v.adaptive_window == Some(true) {
        endpoint = endpoint
            .initial_stream_window_size(None)
            .initial_connection_window_size(None)
            .http2_adaptive_window(true);
    } else if has_static_windows {
        if let Some(sz) = v.initial_stream_window {
            endpoint = endpoint.initial_stream_window_size(Some(sz));
        }
        if let Some(sz) = v.initial_connection_window {
            endpoint = endpoint.initial_connection_window_size(Some(sz));
        }
        // Clear any earlier adaptive-window flag on an existing Endpoint so the
        // profile's static initial windows take effect (matching hyper).
        endpoint = endpoint.http2_adaptive_window(false);
    } else if let Some(adaptive) = v.adaptive_window {
        endpoint = endpoint.http2_adaptive_window(adaptive);
    }

    if let Some(sz) = v.max_frame_size {
        endpoint = endpoint.max_frame_size(Some(sz));
    }
    if let Some(ka) = v.keepalive_interval {
        endpoint = endpoint.http2_keep_alive_interval(ka);
    }

    Ok((endpoint, warnings))
}

/// Apply a resolved `[h2.<name>]` section onto an existing caller-constructed
/// [`tonic::transport::Endpoint`] (preserving any caller-supplied TLS setup),
/// returning both the updated endpoint and any warnings.
pub fn configure_endpoint_from_resolved_with_warnings(
    resolved: &ResolvedProfile,
    name: &str,
    endpoint: Endpoint,
) -> Result<(Endpoint, Vec<TonicWarning>), Error> {
    let h2 = h2_section(resolved, name)?;
    apply_endpoint(endpoint, name, h2)
}

/// Resolve `profile` for the current host and apply `[h2.<name>]` onto an
/// existing caller-constructed [`tonic::transport::Endpoint`] (such as an
/// `https://` endpoint already configured with `.tls_config(...)`), logging any
/// warnings to `stderr`.
pub fn configure_endpoint(
    profile: &Profile,
    name: &str,
    endpoint: Endpoint,
) -> Result<Endpoint, Error> {
    let resolved = profile.resolve_for_current_host()?;
    let (ep, warnings) = configure_endpoint_from_resolved_with_warnings(&resolved, name, endpoint)?;
    emit_warnings(&warnings);
    Ok(ep)
}

/// Build a plaintext (`http://` or `unix:`) client [`tonic::transport::Endpoint`]
/// for `dst` and collect any warnings from a resolved `[h2.<name>]` section.
///
/// Only explicit `http://` (with a host authority) and `unix:` destinations are
/// accepted. Any other scheme (such as `https://` or `grpcs://`) or missing
/// scheme (such as `/service`) fails fast with [`Error::UnsupportedScheme`].
/// For TLS or custom transports, construct a [`tonic::transport::Endpoint`]
/// directly (for example with `.tls_config(...)`) and apply the profile via
/// [`configure_endpoint`] or [`apply_endpoint`].
pub fn endpoint_from_resolved_with_warnings(
    resolved: &ResolvedProfile,
    name: &str,
    dst: impl Into<Bytes>,
) -> Result<(Endpoint, Vec<TonicWarning>), Error> {
    let h2 = h2_section(resolved, name)?;
    let ep = Endpoint::from_shared(dst).map_err(|source| Error::InvalidEndpoint { source })?;
    match ep.uri().scheme_str() {
        Some(scheme) if scheme.eq_ignore_ascii_case("http") && ep.uri().authority().is_some() => {}
        Some(scheme) => {
            return Err(Error::UnsupportedScheme {
                scheme: scheme.to_ascii_lowercase(),
                reason: "tokio_tune_tonic::endpoint only constructs plaintext `http://<host>` or `unix:` endpoints; for TLS or custom transports construct a `tonic::transport::Endpoint` (with `.tls_config(...)` for HTTPS) and pass it to `configure_endpoint` or `apply_endpoint`".to_owned(),
            });
        }
        None => {
            return Err(Error::UnsupportedScheme {
                scheme: "<none>".to_owned(),
                reason: "tokio_tune_tonic::endpoint requires an explicit `http://<host>` or `unix:` destination URI".to_owned(),
            });
        }
    }
    apply_endpoint(ep, name, h2)
}

/// Build a plaintext (`http://` or `unix:`) client [`tonic::transport::Endpoint`]
/// for `[h2.<name>]` and `dst` by resolving `profile` for the current host,
/// logging any warnings to `stderr`.
///
/// Rejects missing or non-`http`/`unix` schemes (including `https://` and
/// `grpcs://`) with [`Error::UnsupportedScheme`]; for TLS or custom transports,
/// construct an [`Endpoint`] first and pass it to [`configure_endpoint`] or
/// [`apply_endpoint`].
pub fn endpoint(profile: &Profile, name: &str, dst: impl Into<Bytes>) -> Result<Endpoint, Error> {
    let resolved = profile.resolve_for_current_host()?;
    let (ep, warnings) = endpoint_from_resolved_with_warnings(&resolved, name, dst)?;
    emit_warnings(&warnings);
    Ok(ep)
}

/// Build a [`hyper_util::client::legacy::connect::HttpConnector`] configured
/// with `enforce_http(false)` and `[h2.<name>].tcp_nodelay` (defaulting to
/// `true`, matching [`Endpoint::connect`]) for callers using
/// [`Endpoint::connect_with_connector`].
pub fn http_connector_from_resolved(
    resolved: &ResolvedProfile,
    name: &str,
) -> Result<HttpConnector, Error> {
    let h2 = h2_section(resolved, name)?;
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(h2.tcp_nodelay.unwrap_or(true));
    Ok(http)
}

/// Resolve `profile` for the current host and build an [`HttpConnector`]
/// configured with `[h2.<name>].tcp_nodelay` for use with
/// [`Endpoint::connect_with_connector`].
pub fn http_connector(profile: &Profile, name: &str) -> Result<HttpConnector, Error> {
    let resolved = profile.resolve_for_current_host()?;
    http_connector_from_resolved(&resolved, name)
}
