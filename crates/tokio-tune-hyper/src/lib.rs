#![forbid(unsafe_code)]
//! Version-pinned [`hyper`] `1` adapter for [`tokio_tune`].
//!
//! Translates `[http1.<name>]` and `[h2.<name>]` sections in a
//! [`tokio_tune::Profile`] or [`tokio_tune::ResolvedProfile`] into
//! [`hyper::server::conn::http1::Builder`],
//! [`hyper::client::conn::http1::Builder`],
//! [`hyper::server::conn::http2::Builder`], and
//! [`hyper::client::conn::http2::Builder`].
//!
//! Because Hyper's connection builders accept an already-connected I/O stream
//! and have no `tcp_nodelay` setter, this crate also provides [`TcpAcceptor`]
//! (server accept helper) and [`TcpConnector`] (client connect /
//! [`HttpConnector`] wrapper) to apply `tcp_nodelay` directly on every accepted
//! and connected [`tokio::net::TcpStream`].

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use hyper::client::conn::{http1 as client_http1, http2 as client_http2};
use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio_tune::{
    MAX_H2_MAX_FRAME_SIZE, MIN_H2_MAX_FRAME_SIZE, MIN_HTTP1_MAX_BUF_SIZE, Profile, ResolvedH2,
    ResolvedHttp1, ResolvedProfile,
};

/// Maximum HTTP/2 flow-control window size allowed by RFC 9113 §6.5.2 and `h2`
/// (`2^31 - 1 = 2,147,483,647` bytes).
pub const MAX_H2_WINDOW_SIZE: u32 = i32::MAX as u32;

/// Errors returned by `tokio-tune-hyper`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Core `tokio-tune` error (profile resolution or validation).
    #[error(transparent)]
    Tune(#[from] tokio_tune::Error),

    /// Requested `[http1.<name>]` or `[h2.<name>]` section does not exist.
    #[error("unknown {kind} section `{name}`")]
    UnknownSection {
        /// Section table kind (`"http1"` or `"h2"`).
        kind: &'static str,
        /// Missing section name.
        name: String,
    },

    /// A profile setting is out of range for `hyper` 1 / HTTP/1 / HTTP/2.
    #[error("invalid {field}: {reason}")]
    InvalidSetting {
        /// Profile field path (e.g. `http1.rest.max_buf_size`).
        field: String,
        /// Explanation.
        reason: String,
    },

    /// I/O error while binding a TCP listener.
    #[error("{section}: {op} failed: {source}")]
    Io {
        /// Section path (e.g. `http1.rest` or `h2.grpc`).
        section: String,
        /// Failing operation.
        op: &'static str,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
}

/// Non-fatal operational warnings emitted while building Hyper configs from a
/// profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HyperWarning {
    /// Both `adaptive_window = true` and explicit static initial window sizes
    /// (`initial_stream_window` and/or `initial_connection_window`) are set.
    ///
    /// Enabling adaptive flow control causes `hyper` to reset static initial
    /// windows to the HTTP/2 spec default (`65,535` bytes) and tune them
    /// dynamically.
    AdaptiveWindowOverridesStaticWindows {
        /// `[h2.<name>]` section name.
        section: String,
    },
}

impl fmt::Display for HyperWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AdaptiveWindowOverridesStaticWindows { section } => write!(
                f,
                "h2.{section}.adaptive_window = true overrides explicit initial_stream_window / initial_connection_window (hyper resets initial windows to 65,535 bytes and adapts dynamically)"
            ),
        }
    }
}

fn emit_warnings(warnings: &[HyperWarning]) {
    for warning in warnings {
        eprintln!("tokio-tune-hyper WARNING: {warning}");
    }
}

fn http1_section<'a>(
    resolved: &'a ResolvedProfile,
    name: &str,
) -> Result<&'a ResolvedHttp1, Error> {
    resolved
        .http1
        .get(name)
        .ok_or_else(|| Error::UnknownSection {
            kind: "http1",
            name: name.to_owned(),
        })
}

fn h2_section<'a>(resolved: &'a ResolvedProfile, name: &str) -> Result<&'a ResolvedH2, Error> {
    resolved.h2.get(name).ok_or_else(|| Error::UnknownSection {
        kind: "h2",
        name: name.to_owned(),
    })
}

fn validate_http1_max_buf_size(name: &str, h1: &ResolvedHttp1) -> Result<Option<usize>, Error> {
    match h1.max_buf_size {
        Some(sz) => {
            let bytes = sz.as_bytes();
            if bytes < MIN_HTTP1_MAX_BUF_SIZE {
                return Err(Error::InvalidSetting {
                    field: format!("http1.{name}.max_buf_size"),
                    reason: format!(
                        "max_buf_size must be at least {MIN_HTTP1_MAX_BUF_SIZE} bytes, got {bytes}"
                    ),
                });
            }
            let as_usize = usize::try_from(bytes).map_err(|_| Error::InvalidSetting {
                field: format!("http1.{name}.max_buf_size"),
                reason: format!("max_buf_size {bytes} exceeds platform usize::MAX"),
            })?;
            Ok(Some(as_usize))
        }
        None => Ok(None),
    }
}

#[derive(Debug, Clone, Copy)]
struct ValidatedH2 {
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

fn validate_h2(name: &str, h2: &ResolvedH2) -> Result<(ValidatedH2, Vec<HyperWarning>), Error> {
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
        warnings.push(HyperWarning::AdaptiveWindowOverridesStaticWindows {
            section: name.to_owned(),
        });
    }

    Ok((
        ValidatedH2 {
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

// ---------------- HTTP/1 builders ----------------

/// Build a [`hyper::server::conn::http1::Builder`] directly from a
/// [`ResolvedHttp1`] section, configured with [`TokioTimer`].
///
/// Use [`TcpAcceptor`] alongside this builder to apply `tcp_nodelay` on
/// accepted sockets.
pub fn build_http1_server(name: &str, h1: &ResolvedHttp1) -> Result<server_http1::Builder, Error> {
    let max_buf_size = validate_http1_max_buf_size(name, h1)?;
    let mut builder = server_http1::Builder::new();
    builder.timer(TokioTimer::new());
    if let Some(max) = max_buf_size {
        builder.max_buf_size(max);
    }
    Ok(builder)
}

/// Build a [`hyper::server::conn::http1::Builder`] from a resolved
/// `[http1.<name>]` section.
pub fn http1_server_from_resolved(
    resolved: &ResolvedProfile,
    name: &str,
) -> Result<server_http1::Builder, Error> {
    let h1 = http1_section(resolved, name)?;
    build_http1_server(name, h1)
}

/// Build a [`hyper::server::conn::http1::Builder`] for `[http1.<name>]` by
/// resolving `profile` for the current host (`docs/design.md` §4.2).
pub fn http1(profile: &Profile, name: &str) -> Result<server_http1::Builder, Error> {
    http1_server(profile, name)
}

/// Explicit alias for [`http1`] returning a server-side HTTP/1 builder.
pub fn http1_server(profile: &Profile, name: &str) -> Result<server_http1::Builder, Error> {
    let resolved = profile.resolve_for_current_host()?;
    http1_server_from_resolved(&resolved, name)
}

/// Build a [`hyper::client::conn::http1::Builder`] directly from a
/// [`ResolvedHttp1`] section.
///
/// Use [`TcpConnector`] alongside this builder to apply `tcp_nodelay` on
/// outbound sockets.
pub fn build_http1_client(name: &str, h1: &ResolvedHttp1) -> Result<client_http1::Builder, Error> {
    let max_buf_size = validate_http1_max_buf_size(name, h1)?;
    let mut builder = client_http1::Builder::new();
    if let Some(max) = max_buf_size {
        builder.max_buf_size(max);
    }
    Ok(builder)
}

/// Build a [`hyper::client::conn::http1::Builder`] from a resolved
/// `[http1.<name>]` section.
pub fn http1_client_from_resolved(
    resolved: &ResolvedProfile,
    name: &str,
) -> Result<client_http1::Builder, Error> {
    let h1 = http1_section(resolved, name)?;
    build_http1_client(name, h1)
}

/// Build a [`hyper::client::conn::http1::Builder`] for `[http1.<name>]` by
/// resolving `profile` for the current host.
pub fn http1_client(profile: &Profile, name: &str) -> Result<client_http1::Builder, Error> {
    let resolved = profile.resolve_for_current_host()?;
    http1_client_from_resolved(&resolved, name)
}

// ---------------- HTTP/2 builders ----------------

/// Build a [`hyper::server::conn::http2::Builder`] directly from a
/// [`ResolvedH2`] section using `executor` and [`TokioTimer`].
///
/// Attaches [`TokioTimer`] unconditionally so `adaptive_window = true` and
/// `keepalive_interval` operate without panicking. Use [`TcpAcceptor`]
/// alongside this builder to apply `tcp_nodelay` on accepted sockets.
pub fn build_http2_server<E>(
    executor: E,
    name: &str,
    h2: &ResolvedH2,
) -> Result<(server_http2::Builder<E>, Vec<HyperWarning>), Error> {
    let (v, warnings) = validate_h2(name, h2)?;
    let mut builder = server_http2::Builder::new(executor);
    builder.timer(TokioTimer::new());

    if v.adaptive_window == Some(true) {
        builder.adaptive_window(true);
    } else {
        if let Some(sz) = v.initial_stream_window {
            builder.initial_stream_window_size(Some(sz));
        }
        if let Some(sz) = v.initial_connection_window {
            builder.initial_connection_window_size(Some(sz));
        }
        if let Some(adaptive) = v.adaptive_window {
            builder.adaptive_window(adaptive);
        }
    }

    if let Some(max) = v.max_concurrent_streams {
        builder.max_concurrent_streams(Some(max));
    }
    if let Some(sz) = v.max_frame_size {
        builder.max_frame_size(Some(sz));
    }
    if let Some(ka) = v.keepalive_interval {
        builder.keep_alive_interval(Some(ka));
    }

    Ok((builder, warnings))
}

/// Build a [`hyper::server::conn::http2::Builder`] with [`TokioExecutor`] and
/// collect any warnings from a resolved `[h2.<name>]` section.
pub fn http2_server_from_resolved_with_warnings(
    resolved: &ResolvedProfile,
    name: &str,
) -> Result<(server_http2::Builder<TokioExecutor>, Vec<HyperWarning>), Error> {
    let h2 = h2_section(resolved, name)?;
    build_http2_server(TokioExecutor::new(), name, h2)
}

/// Build a [`hyper::server::conn::http2::Builder`] for `[h2.<name>]` by
/// resolving `profile` for the current host, logging any warnings to `stderr`.
pub fn http2(profile: &Profile, name: &str) -> Result<server_http2::Builder<TokioExecutor>, Error> {
    http2_server(profile, name)
}

/// Explicit alias for [`http2`] returning a server-side HTTP/2 builder.
pub fn http2_server(
    profile: &Profile,
    name: &str,
) -> Result<server_http2::Builder<TokioExecutor>, Error> {
    let resolved = profile.resolve_for_current_host()?;
    let (builder, warnings) = http2_server_from_resolved_with_warnings(&resolved, name)?;
    emit_warnings(&warnings);
    Ok(builder)
}

/// Build a [`hyper::client::conn::http2::Builder`] directly from a
/// [`ResolvedH2`] section using `executor` and [`TokioTimer`].
///
/// Attaches [`TokioTimer`] unconditionally so `adaptive_window = true` and
/// `keepalive_interval` operate without panicking. Use [`TcpConnector`]
/// alongside this builder to apply `tcp_nodelay` on outbound sockets.
pub fn build_http2_client<E: Clone>(
    executor: E,
    name: &str,
    h2: &ResolvedH2,
) -> Result<(client_http2::Builder<E>, Vec<HyperWarning>), Error> {
    let (v, warnings) = validate_h2(name, h2)?;
    let mut builder = client_http2::Builder::new(executor);
    builder.timer(TokioTimer::new());

    if v.adaptive_window == Some(true) {
        builder.adaptive_window(true);
    } else {
        if let Some(sz) = v.initial_stream_window {
            builder.initial_stream_window_size(Some(sz));
        }
        if let Some(sz) = v.initial_connection_window {
            builder.initial_connection_window_size(Some(sz));
        }
        if let Some(adaptive) = v.adaptive_window {
            builder.adaptive_window(adaptive);
        }
    }

    if let Some(max) = v.max_concurrent_streams {
        builder.max_concurrent_streams(Some(max));
    }
    if let Some(sz) = v.max_frame_size {
        builder.max_frame_size(Some(sz));
    }
    if let Some(ka) = v.keepalive_interval {
        builder.keep_alive_interval(Some(ka));
    }

    Ok((builder, warnings))
}

/// Build a [`hyper::client::conn::http2::Builder`] with [`TokioExecutor`] and
/// collect any warnings from a resolved `[h2.<name>]` section.
pub fn http2_client_from_resolved_with_warnings(
    resolved: &ResolvedProfile,
    name: &str,
) -> Result<(client_http2::Builder<TokioExecutor>, Vec<HyperWarning>), Error> {
    let h2 = h2_section(resolved, name)?;
    build_http2_client(TokioExecutor::new(), name, h2)
}

/// Build a [`hyper::client::conn::http2::Builder`] for `[h2.<name>]` by
/// resolving `profile` for the current host, logging any warnings to `stderr`.
pub fn http2_client(
    profile: &Profile,
    name: &str,
) -> Result<client_http2::Builder<TokioExecutor>, Error> {
    let resolved = profile.resolve_for_current_host()?;
    let (builder, warnings) = http2_client_from_resolved_with_warnings(&resolved, name)?;
    emit_warnings(&warnings);
    Ok(builder)
}

// ---------------- TCP accept & connect wrappers for tcp_nodelay ----------------

/// Server-side TCP accept wrapper that applies `tcp_nodelay` from an
/// `[http1.<name>]` or `[h2.<name>]` section onto every accepted
/// [`tokio::net::TcpStream`].
#[derive(Debug)]
pub struct TcpAcceptor {
    listener: TcpListener,
    tcp_nodelay: Option<bool>,
}

impl TcpAcceptor {
    /// Wrap an existing [`TcpListener`] with an explicit `tcp_nodelay` policy.
    #[must_use]
    pub const fn new(listener: TcpListener, tcp_nodelay: Option<bool>) -> Self {
        Self {
            listener,
            tcp_nodelay,
        }
    }

    /// Wrap `listener` with `tcp_nodelay` from a resolved `[http1.<name>]` section.
    pub fn from_http1_resolved(
        resolved: &ResolvedProfile,
        name: &str,
        listener: TcpListener,
    ) -> Result<Self, Error> {
        let h1 = http1_section(resolved, name)?;
        Ok(Self::new(listener, h1.tcp_nodelay))
    }

    /// Resolve `profile` for the current host and wrap `listener` with
    /// `tcp_nodelay` from `[http1.<name>]`.
    pub fn from_http1(profile: &Profile, name: &str, listener: TcpListener) -> Result<Self, Error> {
        let resolved = profile.resolve_for_current_host()?;
        Self::from_http1_resolved(&resolved, name, listener)
    }

    /// Wrap `listener` with `tcp_nodelay` from a resolved `[h2.<name>]` section.
    pub fn from_h2_resolved(
        resolved: &ResolvedProfile,
        name: &str,
        listener: TcpListener,
    ) -> Result<Self, Error> {
        let h2 = h2_section(resolved, name)?;
        Ok(Self::new(listener, h2.tcp_nodelay))
    }

    /// Resolve `profile` for the current host and wrap `listener` with
    /// `tcp_nodelay` from `[h2.<name>]`.
    pub fn from_h2(profile: &Profile, name: &str, listener: TcpListener) -> Result<Self, Error> {
        let resolved = profile.resolve_for_current_host()?;
        Self::from_h2_resolved(&resolved, name, listener)
    }

    /// Bind a new [`TcpListener`] on `addr` and configure it with `tcp_nodelay`
    /// from `[http1.<name>]`.
    pub async fn bind_http1(
        profile: &Profile,
        name: &str,
        addr: SocketAddr,
    ) -> Result<Self, Error> {
        let resolved = profile.resolve_for_current_host()?;
        let h1 = http1_section(&resolved, name)?;
        let listener = TcpListener::bind(addr).await.map_err(|source| Error::Io {
            section: format!("http1.{name}"),
            op: "bind TCP listener",
            source,
        })?;
        Ok(Self::new(listener, h1.tcp_nodelay))
    }

    /// Bind a new [`TcpListener`] on `addr` and configure it with `tcp_nodelay`
    /// from `[h2.<name>]`.
    pub async fn bind_h2(profile: &Profile, name: &str, addr: SocketAddr) -> Result<Self, Error> {
        let resolved = profile.resolve_for_current_host()?;
        let h2 = h2_section(&resolved, name)?;
        let listener = TcpListener::bind(addr).await.map_err(|source| Error::Io {
            section: format!("h2.{name}"),
            op: "bind TCP listener",
            source,
        })?;
        Ok(Self::new(listener, h2.tcp_nodelay))
    }

    /// Accept the next incoming TCP connection and apply `tcp_nodelay` if
    /// configured.
    pub async fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        let (stream, peer) = self.listener.accept().await?;
        if let Some(nodelay) = self.tcp_nodelay {
            stream.set_nodelay(nodelay)?;
        }
        Ok((stream, peer))
    }

    /// Accept the next incoming TCP connection, apply `tcp_nodelay`, and wrap
    /// it in [`TokioIo`] ready for Hyper's `serve_connection`.
    pub async fn accept_io(&self) -> std::io::Result<(TokioIo<TcpStream>, SocketAddr)> {
        let (stream, peer) = self.accept().await?;
        Ok((TokioIo::new(stream), peer))
    }

    /// Return the local socket address the underlying listener is bound to.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Configured `tcp_nodelay` policy (`None` leaves OS / listener default).
    #[must_use]
    pub const fn tcp_nodelay(&self) -> Option<bool> {
        self.tcp_nodelay
    }

    /// Borrow the underlying [`TcpListener`].
    #[must_use]
    pub const fn listener(&self) -> &TcpListener {
        &self.listener
    }

    /// Unwrap and return the underlying [`TcpListener`].
    #[must_use]
    pub fn into_inner(self) -> TcpListener {
        self.listener
    }
}

/// Client-side TCP connector wrapper that applies `tcp_nodelay` from an
/// `[http1.<name>]` or `[h2.<name>]` section onto every created
/// [`tokio::net::TcpStream`], and can also construct a configured
/// [`hyper_util::client::legacy::connect::HttpConnector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpConnector {
    tcp_nodelay: Option<bool>,
}

impl TcpConnector {
    /// Create a connector with an explicit `tcp_nodelay` policy.
    #[must_use]
    pub const fn new(tcp_nodelay: Option<bool>) -> Self {
        Self { tcp_nodelay }
    }

    /// Build a connector using `tcp_nodelay` from a resolved `[http1.<name>]`
    /// section.
    pub fn from_http1_resolved(resolved: &ResolvedProfile, name: &str) -> Result<Self, Error> {
        let h1 = http1_section(resolved, name)?;
        Ok(Self::new(h1.tcp_nodelay))
    }

    /// Resolve `profile` for the current host and build a connector from
    /// `[http1.<name>]`.
    pub fn from_http1(profile: &Profile, name: &str) -> Result<Self, Error> {
        let resolved = profile.resolve_for_current_host()?;
        Self::from_http1_resolved(&resolved, name)
    }

    /// Build a connector using `tcp_nodelay` from a resolved `[h2.<name>]`
    /// section.
    pub fn from_h2_resolved(resolved: &ResolvedProfile, name: &str) -> Result<Self, Error> {
        let h2 = h2_section(resolved, name)?;
        Ok(Self::new(h2.tcp_nodelay))
    }

    /// Resolve `profile` for the current host and build a connector from
    /// `[h2.<name>]`.
    pub fn from_h2(profile: &Profile, name: &str) -> Result<Self, Error> {
        let resolved = profile.resolve_for_current_host()?;
        Self::from_h2_resolved(&resolved, name)
    }

    /// Apply this connector's `tcp_nodelay` policy to an existing [`TcpStream`].
    pub fn apply(&self, stream: &TcpStream) -> std::io::Result<()> {
        if let Some(nodelay) = self.tcp_nodelay {
            stream.set_nodelay(nodelay)?;
        }
        Ok(())
    }

    /// Open a TCP connection to `addr` and apply `tcp_nodelay` if configured.
    pub async fn connect<A: ToSocketAddrs>(&self, addr: A) -> std::io::Result<TcpStream> {
        let stream = TcpStream::connect(addr).await?;
        self.apply(&stream)?;
        Ok(stream)
    }

    /// Open a TCP connection to `addr`, apply `tcp_nodelay`, and wrap it in
    /// [`TokioIo`] ready for Hyper's client `handshake`.
    pub async fn connect_io<A: ToSocketAddrs>(
        &self,
        addr: A,
    ) -> std::io::Result<TokioIo<TcpStream>> {
        let stream = self.connect(addr).await?;
        Ok(TokioIo::new(stream))
    }

    /// Build a [`hyper_util::client::legacy::connect::HttpConnector`] with
    /// `set_nodelay` applied when configured.
    #[must_use]
    pub fn http_connector(&self) -> HttpConnector {
        let mut connector = HttpConnector::new();
        if let Some(nodelay) = self.tcp_nodelay {
            connector.set_nodelay(nodelay);
        }
        connector
    }

    /// Configured `tcp_nodelay` policy (`None` leaves OS default).
    #[must_use]
    pub const fn tcp_nodelay(&self) -> Option<bool> {
        self.tcp_nodelay
    }
}
