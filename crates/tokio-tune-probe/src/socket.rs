//! Effective socket buffer readback (`getsockopt(SO_RCVBUF / SO_SNDBUF)`) and
//! clamping diagnostics for probed service sockets.

use std::net::{TcpListener, TcpStream, UdpSocket};

use serde::{Deserialize, Serialize};
use socket2::SockRef;
use tokio_tune::{BufferDirection, SocketVerification, evaluate_buffer_clamping};

use crate::Error;

/// Kind of socket inspected by the probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketKind {
    /// Listening TCP socket.
    TcpListener,
    /// Connected TCP stream.
    TcpStream,
    /// Bound UDP socket (e.g. Quinn QUIC endpoint).
    Udp,
    /// Generic socket descriptor.
    Other,
}

/// Effective socket buffer and option snapshot for a named `[socket.<name>]`
/// section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketBufferSnapshot {
    /// `[socket.<name>]` section identifier.
    pub section: String,
    /// Kind of socket.
    pub kind: SocketKind,
    /// Requested `SO_RCVBUF` in bytes, if known.
    pub requested_recv_bytes: Option<usize>,
    /// Raw `getsockopt(SO_RCVBUF)` value in bytes, if read.
    pub reported_recv_bytes: Option<usize>,
    /// Effective receive buffer limit in bytes (divides by 2 on Linux/Android
    /// to undo 2× `sk_buff` kernel bookkeeping).
    pub effective_recv_bytes: Option<usize>,
    /// Requested `SO_SNDBUF` in bytes, if known.
    pub requested_send_bytes: Option<usize>,
    /// Raw `getsockopt(SO_SNDBUF)` value in bytes, if read.
    pub reported_send_bytes: Option<usize>,
    /// Effective send buffer limit in bytes (divides by 2 on Linux/Android).
    pub effective_send_bytes: Option<usize>,
    /// `TCP_NODELAY` state, if applicable and readable.
    pub tcp_nodelay: Option<bool>,
    /// `true` if either `effective_recv_bytes < requested_recv_bytes` or
    /// `effective_send_bytes < requested_send_bytes`.
    pub clamped: bool,
    /// Human-readable clamp diagnostic strings, if any.
    pub clamp_warnings: Vec<String>,
}

const fn platform_uses_linux_buffer_doubling() -> bool {
    cfg!(any(target_os = "linux", target_os = "android"))
}

impl SocketBufferSnapshot {
    /// Build a [`SocketBufferSnapshot`] from an existing
    /// [`tokio_tune::SocketVerification`] (useful when a socket is moved into a
    /// transport driver like `quinn::Endpoint` immediately after creation).
    #[must_use]
    pub fn from_verification(kind: SocketKind, verification: &SocketVerification) -> Self {
        let mut requested_recv_bytes = None;
        let mut requested_send_bytes = None;
        let mut clamp_warnings = Vec::with_capacity(verification.warnings.len());
        for w in &verification.warnings {
            match w.direction {
                BufferDirection::Recv => requested_recv_bytes = Some(w.requested_bytes),
                BufferDirection::Send => requested_send_bytes = Some(w.requested_bytes),
            }
            clamp_warnings.push(w.to_string());
        }
        Self {
            section: verification.section.clone(),
            kind,
            requested_recv_bytes,
            reported_recv_bytes: verification.recv_buffer_reported,
            effective_recv_bytes: verification.recv_buffer_effective,
            requested_send_bytes,
            reported_send_bytes: verification.send_buffer_reported,
            effective_send_bytes: verification.send_buffer_effective,
            tcp_nodelay: verification.tcp_nodelay,
            clamped: !verification.warnings.is_empty(),
            clamp_warnings,
        }
    }
}

/// Inspect effective `SO_RCVBUF`, `SO_SNDBUF`, and (for TCP) `TCP_NODELAY` on
/// any borrowed [`socket2::SockRef`].
pub fn inspect_sock_ref(
    section: impl Into<String>,
    kind: SocketKind,
    sock: SockRef<'_>,
    requested_recv_bytes: Option<usize>,
    requested_send_bytes: Option<usize>,
) -> Result<SocketBufferSnapshot, Error> {
    let section = section.into();
    let linux_doubling = platform_uses_linux_buffer_doubling();

    let reported_recv = sock.recv_buffer_size().map_err(|source| Error::Socket {
        section: section.clone(),
        op: "getsockopt(SO_RCVBUF)",
        source,
    })?;
    let reported_send = sock.send_buffer_size().map_err(|source| Error::Socket {
        section: section.clone(),
        op: "getsockopt(SO_SNDBUF)",
        source,
    })?;

    let mut clamp_warnings = Vec::new();

    let effective_recv = if let Some(req) = requested_recv_bytes {
        let (eff, warn) = evaluate_buffer_clamping(
            &section,
            BufferDirection::Recv,
            req,
            reported_recv,
            linux_doubling,
        );
        if let Some(w) = warn {
            clamp_warnings.push(w.to_string());
        }
        eff
    } else if linux_doubling {
        reported_recv / 2
    } else {
        reported_recv
    };

    let effective_send = if let Some(req) = requested_send_bytes {
        let (eff, warn) = evaluate_buffer_clamping(
            &section,
            BufferDirection::Send,
            req,
            reported_send,
            linux_doubling,
        );
        if let Some(w) = warn {
            clamp_warnings.push(w.to_string());
        }
        eff
    } else if linux_doubling {
        reported_send / 2
    } else {
        reported_send
    };

    let tcp_nodelay = match kind {
        SocketKind::TcpListener | SocketKind::TcpStream => sock.tcp_nodelay().ok(),
        SocketKind::Udp | SocketKind::Other => None,
    };

    Ok(SocketBufferSnapshot {
        section,
        kind,
        requested_recv_bytes,
        reported_recv_bytes: Some(reported_recv),
        effective_recv_bytes: Some(effective_recv),
        requested_send_bytes,
        reported_send_bytes: Some(reported_send),
        effective_send_bytes: Some(effective_send),
        tcp_nodelay,
        clamped: !clamp_warnings.is_empty(),
        clamp_warnings,
    })
}

/// Inspect a `std::net::UdpSocket`.
pub fn inspect_std_udp(
    section: impl Into<String>,
    socket: &UdpSocket,
    requested_recv_bytes: Option<usize>,
    requested_send_bytes: Option<usize>,
) -> Result<SocketBufferSnapshot, Error> {
    inspect_sock_ref(
        section,
        SocketKind::Udp,
        SockRef::from(socket),
        requested_recv_bytes,
        requested_send_bytes,
    )
}

/// Inspect a `tokio::net::UdpSocket`.
pub fn inspect_tokio_udp(
    section: impl Into<String>,
    socket: &tokio::net::UdpSocket,
    requested_recv_bytes: Option<usize>,
    requested_send_bytes: Option<usize>,
) -> Result<SocketBufferSnapshot, Error> {
    inspect_sock_ref(
        section,
        SocketKind::Udp,
        SockRef::from(socket),
        requested_recv_bytes,
        requested_send_bytes,
    )
}

/// Inspect a `std::net::TcpListener`.
pub fn inspect_std_tcp_listener(
    section: impl Into<String>,
    listener: &TcpListener,
    requested_recv_bytes: Option<usize>,
    requested_send_bytes: Option<usize>,
) -> Result<SocketBufferSnapshot, Error> {
    inspect_sock_ref(
        section,
        SocketKind::TcpListener,
        SockRef::from(listener),
        requested_recv_bytes,
        requested_send_bytes,
    )
}

/// Inspect a `tokio::net::TcpListener`.
pub fn inspect_tokio_tcp_listener(
    section: impl Into<String>,
    listener: &tokio::net::TcpListener,
    requested_recv_bytes: Option<usize>,
    requested_send_bytes: Option<usize>,
) -> Result<SocketBufferSnapshot, Error> {
    inspect_sock_ref(
        section,
        SocketKind::TcpListener,
        SockRef::from(listener),
        requested_recv_bytes,
        requested_send_bytes,
    )
}

/// Inspect a `std::net::TcpStream`.
pub fn inspect_std_tcp_stream(
    section: impl Into<String>,
    stream: &TcpStream,
    requested_recv_bytes: Option<usize>,
    requested_send_bytes: Option<usize>,
) -> Result<SocketBufferSnapshot, Error> {
    inspect_sock_ref(
        section,
        SocketKind::TcpStream,
        SockRef::from(stream),
        requested_recv_bytes,
        requested_send_bytes,
    )
}

/// Inspect a `tokio::net::TcpStream`.
pub fn inspect_tokio_tcp_stream(
    section: impl Into<String>,
    stream: &tokio::net::TcpStream,
    requested_recv_bytes: Option<usize>,
    requested_send_bytes: Option<usize>,
) -> Result<SocketBufferSnapshot, Error> {
    inspect_sock_ref(
        section,
        SocketKind::TcpStream,
        SockRef::from(stream),
        requested_recv_bytes,
        requested_send_bytes,
    )
}
