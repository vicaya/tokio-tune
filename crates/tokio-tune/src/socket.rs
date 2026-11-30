//! Safe `socket2`-backed socket creation, option application, and startup
//! effective-value verification (`docs/design.md` §4.2).

use std::fmt;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};

use serde::Serialize;
use socket2::{Domain, Protocol, SockRef, Socket, Type};

use crate::{ByteSize, Error, Profile, ResolvedProfile, ResolvedSocket};

/// Default TCP listener backlog matching `tokio::net::TcpListener::bind`.
pub const DEFAULT_TCP_BACKLOG: i32 = 1024;

/// Socket buffer direction for clamp diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BufferDirection {
    /// Receive buffer (`SO_RCVBUF` / `net.core.rmem_max`).
    Recv,
    /// Send buffer (`SO_SNDBUF` / `net.core.wmem_max`).
    Send,
}

impl BufferDirection {
    /// Profile field name (`"recv_buffer"` or `"send_buffer"`).
    #[must_use]
    pub const fn field_name(self) -> &'static str {
        match self {
            Self::Recv => "recv_buffer",
            Self::Send => "send_buffer",
        }
    }

    /// Companion Linux sysctl knob controlling this buffer ceiling.
    #[must_use]
    pub const fn sysctl_hint(self) -> &'static str {
        match self {
            Self::Recv => "net.core.rmem_max",
            Self::Send => "net.core.wmem_max",
        }
    }
}

/// Warning emitted when the OS kernel clamps a requested `SO_RCVBUF` or
/// `SO_SNDBUF` size below what the profile asked for (`docs/design.md` §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SocketClampWarning {
    /// Name of the `[socket.<name>]` section.
    pub section: String,
    /// Receive or send buffer.
    pub direction: BufferDirection,
    /// Buffer size requested via `setsockopt`, in bytes.
    pub requested_bytes: usize,
    /// Raw value returned by `getsockopt`.
    pub reported_bytes: usize,
    /// Effective user-requested limit granted by the kernel (`reported_bytes / 2`
    /// on Linux to account for 2x `sk_buff` bookkeeping; `reported_bytes`
    /// elsewhere).
    pub effective_bytes: usize,
    /// Companion Linux sysctl key to raise.
    pub sysctl_hint: &'static str,
}

impl fmt::Display for SocketClampWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let req = ByteSize::from_bytes(self.requested_bytes as u64);
        let eff = ByteSize::from_bytes(self.effective_bytes as u64);
        if self.reported_bytes != self.effective_bytes {
            let rep = ByteSize::from_bytes(self.reported_bytes as u64);
            write!(
                f,
                "{} {}: requested {} ({} B), effective {} ({} B; getsockopt reported {} / {} B) — raise {} (install companion sysctl/99-<svc>.conf)",
                self.section,
                self.direction.field_name(),
                req,
                self.requested_bytes,
                eff,
                self.effective_bytes,
                rep,
                self.reported_bytes,
                self.sysctl_hint,
            )
        } else {
            write!(
                f,
                "{} {}: requested {} ({} B), got {} ({} B) — raise {} (install companion sysctl/99-<svc>.conf)",
                self.section,
                self.direction.field_name(),
                req,
                self.requested_bytes,
                eff,
                self.effective_bytes,
                self.sysctl_hint,
            )
        }
    }
}

/// Effective socket option readback and clamp diagnostics collected after
/// configuring a socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SocketVerification {
    /// Name of the `[socket.<name>]` section.
    pub section: String,
    /// Raw `getsockopt(SO_RCVBUF)` bytes, if `recv_buffer` was configured.
    pub recv_buffer_reported: Option<usize>,
    /// Effective receive buffer bytes accounting for Linux's 2x bookkeeping.
    pub recv_buffer_effective: Option<usize>,
    /// Raw `getsockopt(SO_SNDBUF)` bytes, if `send_buffer` was configured.
    pub send_buffer_reported: Option<usize>,
    /// Effective send buffer bytes accounting for Linux's 2x bookkeeping.
    pub send_buffer_effective: Option<usize>,
    /// Read-back `SO_REUSEPORT` state, if configured on a bound socket.
    pub reuse_port: Option<bool>,
    /// Read-back `TCP_NODELAY` state, if configured on a TCP socket.
    pub tcp_nodelay: Option<bool>,
    /// Any buffer-clamping warnings detected during readback.
    pub warnings: Vec<SocketClampWarning>,
}

/// Evaluate whether `getsockopt` indicates kernel clamping of a requested
/// buffer size.
///
/// On Linux (including Android), `setsockopt(SO_RCVBUF / SO_SNDBUF, N)` clamps
/// `N` against `net.core.{r,w}mem_max` and stores `2 * clamped_N` in the socket
/// for `sk_buff` bookkeeping; `getsockopt` returns that doubled figure. Passing
/// `linux_doubling = true` computes `effective = reported / 2` so clamping is
/// caught even when `rmem_max < requested < 2 * rmem_max`.
#[must_use]
pub fn evaluate_buffer_clamping(
    section: &str,
    direction: BufferDirection,
    requested_bytes: usize,
    reported_bytes: usize,
    linux_doubling: bool,
) -> (usize, Option<SocketClampWarning>) {
    let effective_bytes = if linux_doubling {
        reported_bytes / 2
    } else {
        reported_bytes
    };
    let warning = (effective_bytes < requested_bytes).then(|| SocketClampWarning {
        section: section.to_owned(),
        direction,
        requested_bytes,
        reported_bytes,
        effective_bytes,
        sysctl_hint: direction.sysctl_hint(),
    });
    (effective_bytes, warning)
}

const fn platform_uses_linux_buffer_doubling() -> bool {
    cfg!(any(target_os = "linux", target_os = "android"))
}

fn domain_for_addr(addr: SocketAddr) -> Domain {
    match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    }
}

fn buffer_bytes_usize(section: &str, field: &str, raw: u64) -> Result<usize, Error> {
    let as_usize = usize::try_from(raw).map_err(|_| Error::Validation {
        field: format!("socket.{section}.{field}"),
        reason: format!("buffer size `{raw}` exceeds platform usize::MAX"),
    })?;
    if i32::try_from(as_usize).is_err() {
        return Err(Error::Validation {
            field: format!("socket.{section}.{field}"),
            reason: format!("buffer size `{raw}` exceeds OS sockopt i32::MAX"),
        });
    }
    Ok(as_usize)
}

fn set_buffers(
    sock: &Socket,
    section: &str,
    cfg: &ResolvedSocket,
) -> Result<(Option<usize>, Option<usize>), Error> {
    let mut recv_req = None;
    let mut send_req = None;

    if let Some(ref recv) = cfg.recv_buffer {
        let requested = buffer_bytes_usize(section, "recv_buffer", recv.value.effective)?;
        sock.set_recv_buffer_size(requested)
            .map_err(|source| Error::Socket {
                section: section.to_owned(),
                op: "set SO_RCVBUF",
                source,
            })?;
        recv_req = Some(requested);
    }

    if let Some(ref send) = cfg.send_buffer {
        let requested = buffer_bytes_usize(section, "send_buffer", send.value.effective)?;
        sock.set_send_buffer_size(requested)
            .map_err(|source| Error::Socket {
                section: section.to_owned(),
                op: "set SO_SNDBUF",
                source,
            })?;
        send_req = Some(requested);
    }

    Ok((recv_req, send_req))
}

fn verify_buffers(
    sock: &Socket,
    section: &str,
    recv_requested: Option<usize>,
    send_requested: Option<usize>,
    verification: &mut SocketVerification,
) -> Result<(), Error> {
    let linux_doubling = platform_uses_linux_buffer_doubling();

    if let Some(requested) = recv_requested {
        let reported = sock.recv_buffer_size().map_err(|source| Error::Socket {
            section: section.to_owned(),
            op: "get SO_RCVBUF",
            source,
        })?;
        let (effective, warning) = evaluate_buffer_clamping(
            section,
            BufferDirection::Recv,
            requested,
            reported,
            linux_doubling,
        );
        verification.recv_buffer_reported = Some(reported);
        verification.recv_buffer_effective = Some(effective);
        if let Some(w) = warning {
            verification.warnings.push(w);
        }
    }

    if let Some(requested) = send_requested {
        let reported = sock.send_buffer_size().map_err(|source| Error::Socket {
            section: section.to_owned(),
            op: "get SO_SNDBUF",
            source,
        })?;
        let (effective, warning) = evaluate_buffer_clamping(
            section,
            BufferDirection::Send,
            requested,
            reported,
            linux_doubling,
        );
        verification.send_buffer_reported = Some(reported);
        verification.send_buffer_effective = Some(effective);
        if let Some(w) = warning {
            verification.warnings.push(w);
        }
    }

    Ok(())
}

#[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
fn set_reuse_port(sock: &Socket, section: &str, reuse_port: bool) -> Result<(), Error> {
    sock.set_reuse_port(reuse_port)
        .map_err(|source| Error::Socket {
            section: section.to_owned(),
            op: "set SO_REUSEPORT",
            source,
        })
}

#[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
fn read_reuse_port(sock: &Socket, section: &str) -> Result<bool, Error> {
    sock.reuse_port().map_err(|source| Error::Socket {
        section: section.to_owned(),
        op: "get SO_REUSEPORT",
        source,
    })
}

#[cfg(not(all(unix, not(any(target_os = "solaris", target_os = "illumos")))))]
fn set_reuse_port(_sock: &Socket, section: &str, reuse_port: bool) -> Result<(), Error> {
    if reuse_port {
        return Err(Error::UnsupportedOption {
            section: section.to_owned(),
            option: "reuse_port",
            reason: "SO_REUSEPORT is not supported on this target OS".to_owned(),
        });
    }
    Ok(())
}

#[cfg(not(all(unix, not(any(target_os = "solaris", target_os = "illumos")))))]
fn read_reuse_port(_sock: &Socket, _section: &str) -> Result<bool, Error> {
    Ok(false)
}

fn set_tcp_nodelay(sock: &Socket, section: &str, nodelay: bool) -> Result<(), Error> {
    sock.set_tcp_nodelay(nodelay)
        .map_err(|source| Error::Socket {
            section: section.to_owned(),
            op: "set TCP_NODELAY",
            source,
        })
}

fn read_tcp_nodelay(sock: &Socket, section: &str) -> Result<bool, Error> {
    sock.tcp_nodelay().map_err(|source| Error::Socket {
        section: section.to_owned(),
        op: "get TCP_NODELAY",
        source,
    })
}

fn emit_clamp_warnings(verification: &SocketVerification) {
    for warning in &verification.warnings {
        eprintln!("tokio-tune WARNING: {warning}");
    }
}

impl ResolvedSocket {
    /// Create, configure, bind, and verify a UDP socket for this section.
    ///
    /// Rejects configurations that set `tcp_nodelay`, since `TCP_NODELAY` is
    /// invalid on UDP sockets.
    pub fn bind_udp_verified(
        &self,
        section: &str,
        addr: SocketAddr,
    ) -> Result<(UdpSocket, SocketVerification), Error> {
        if self.tcp_nodelay.is_some() {
            return Err(Error::Validation {
                field: format!("socket.{section}.tcp_nodelay"),
                reason: "`tcp_nodelay` cannot be applied to a UDP socket".to_owned(),
            });
        }

        let sock = Socket::new(domain_for_addr(addr), Type::DGRAM, Some(Protocol::UDP)).map_err(
            |source| Error::Socket {
                section: section.to_owned(),
                op: "create UDP socket",
                source,
            },
        )?;

        if let Some(rp) = self.reuse_port {
            set_reuse_port(&sock, section, rp)?;
        }
        let (recv_req, send_req) = set_buffers(&sock, section, self)?;

        sock.bind(&addr.into()).map_err(|source| Error::Socket {
            section: section.to_owned(),
            op: "bind UDP socket",
            source,
        })?;

        let mut verification = SocketVerification {
            section: section.to_owned(),
            recv_buffer_reported: None,
            recv_buffer_effective: None,
            send_buffer_reported: None,
            send_buffer_effective: None,
            reuse_port: None,
            tcp_nodelay: None,
            warnings: Vec::new(),
        };
        if self.reuse_port.is_some() {
            verification.reuse_port = Some(read_reuse_port(&sock, section)?);
        }
        verify_buffers(&sock, section, recv_req, send_req, &mut verification)?;

        Ok((UdpSocket::from(sock), verification))
    }

    /// Create, configure, bind, listen, and verify a TCP listener for this
    /// section.
    ///
    /// Applies `SO_REUSEADDR` on Unix (matching `tokio::net::TcpListener::bind`),
    /// optional `SO_REUSEPORT`, `SO_RCVBUF`/`SO_SNDBUF` prior to `listen()` so
    /// accepted connections inherit the window-scale settings, and optional
    /// `TCP_NODELAY`.
    pub fn bind_tcp_listener_verified(
        &self,
        section: &str,
        addr: SocketAddr,
        backlog: i32,
    ) -> Result<(TcpListener, SocketVerification), Error> {
        if backlog <= 0 {
            return Err(Error::Validation {
                field: format!("socket.{section}.backlog"),
                reason: "TCP listen backlog must be >= 1".to_owned(),
            });
        }

        let sock = Socket::new(domain_for_addr(addr), Type::STREAM, Some(Protocol::TCP)).map_err(
            |source| Error::Socket {
                section: section.to_owned(),
                op: "create TCP socket",
                source,
            },
        )?;

        #[cfg(unix)]
        sock.set_reuse_address(true)
            .map_err(|source| Error::Socket {
                section: section.to_owned(),
                op: "set SO_REUSEADDR",
                source,
            })?;

        if let Some(rp) = self.reuse_port {
            set_reuse_port(&sock, section, rp)?;
        }
        let (recv_req, send_req) = set_buffers(&sock, section, self)?;
        if let Some(nodelay) = self.tcp_nodelay {
            set_tcp_nodelay(&sock, section, nodelay)?;
        }

        sock.bind(&addr.into()).map_err(|source| Error::Socket {
            section: section.to_owned(),
            op: "bind TCP listener",
            source,
        })?;
        sock.listen(backlog).map_err(|source| Error::Socket {
            section: section.to_owned(),
            op: "listen TCP listener",
            source,
        })?;

        let mut verification = SocketVerification {
            section: section.to_owned(),
            recv_buffer_reported: None,
            recv_buffer_effective: None,
            send_buffer_reported: None,
            send_buffer_effective: None,
            reuse_port: None,
            tcp_nodelay: None,
            warnings: Vec::new(),
        };
        if self.reuse_port.is_some() {
            verification.reuse_port = Some(read_reuse_port(&sock, section)?);
        }
        verify_buffers(&sock, section, recv_req, send_req, &mut verification)?;
        if self.tcp_nodelay.is_some() {
            verification.tcp_nodelay = Some(read_tcp_nodelay(&sock, section)?);
        }

        Ok((TcpListener::from(sock), verification))
    }

    /// Apply stream-applicable options (`recv_buffer`, `send_buffer`,
    /// `tcp_nodelay`) and verify effective buffer sizes on an existing
    /// `std::net::TcpStream`.
    ///
    /// Note: `reuse_port` is a bind-time listener option and is not applied to
    /// an already-connected stream. For outbound TCP connections requiring large
    /// WAN receive windows, prefer [`Self::new_tokio_tcp_socket_verified`] so
    /// `SO_RCVBUF` is applied before `connect()` negotiates TCP window scaling.
    pub fn apply_std_tcp_stream_verified(
        &self,
        section: &str,
        stream: &TcpStream,
    ) -> Result<SocketVerification, Error> {
        self.apply_sock_ref_verified(section, SockRef::from(stream))
    }

    /// Apply stream-applicable options (`recv_buffer`, `send_buffer`,
    /// `tcp_nodelay`) and verify effective buffer sizes on an existing
    /// [`tokio::net::TcpStream`].
    pub fn apply_tokio_tcp_stream_verified(
        &self,
        section: &str,
        stream: &tokio::net::TcpStream,
    ) -> Result<SocketVerification, Error> {
        self.apply_sock_ref_verified(section, SockRef::from(stream))
    }

    /// Create an unconnected [`tokio::net::TcpSocket`] configured with
    /// `recv_buffer`, `send_buffer`, and `tcp_nodelay` before `connect()` so
    /// TCP window scaling negotiates the configured receive buffer size during
    /// the SYN handshake.
    pub fn new_tokio_tcp_socket_verified(
        &self,
        section: &str,
        ipv6: bool,
    ) -> Result<(tokio::net::TcpSocket, SocketVerification), Error> {
        let sock = if ipv6 {
            tokio::net::TcpSocket::new_v6()
        } else {
            tokio::net::TcpSocket::new_v4()
        }
        .map_err(|source| Error::Socket {
            section: section.to_owned(),
            op: "create tokio TcpSocket",
            source,
        })?;
        let verification = self.apply_sock_ref_verified(section, SockRef::from(&sock))?;
        Ok((sock, verification))
    }

    fn apply_sock_ref_verified(
        &self,
        section: &str,
        sock: SockRef<'_>,
    ) -> Result<SocketVerification, Error> {
        let (recv_req, send_req) = set_buffers(&sock, section, self)?;
        if let Some(nodelay) = self.tcp_nodelay {
            set_tcp_nodelay(&sock, section, nodelay)?;
        }
        let mut verification = SocketVerification {
            section: section.to_owned(),
            recv_buffer_reported: None,
            recv_buffer_effective: None,
            send_buffer_reported: None,
            send_buffer_effective: None,
            reuse_port: None,
            tcp_nodelay: None,
            warnings: Vec::new(),
        };
        verify_buffers(&sock, section, recv_req, send_req, &mut verification)?;
        if self.tcp_nodelay.is_some() {
            verification.tcp_nodelay = Some(read_tcp_nodelay(&sock, section)?);
        }
        Ok(verification)
    }
}

impl ResolvedProfile {
    fn socket_section(&self, name: &str) -> Result<&ResolvedSocket, Error> {
        self.socket.get(name).ok_or_else(|| Error::UnknownSection {
            kind: "socket",
            name: name.to_owned(),
        })
    }

    /// Bind and verify a UDP socket configured from `[socket.<name>]`, returning
    /// both the socket and structured verification diagnostics.
    pub fn udp_socket_verified(
        &self,
        name: &str,
        addr: SocketAddr,
    ) -> Result<(UdpSocket, SocketVerification), Error> {
        self.socket_section(name)?.bind_udp_verified(name, addr)
    }

    /// Bind a UDP socket configured from `[socket.<name>]`, verifying effective
    /// buffer sizes and logging any clamp warnings to `stderr`.
    pub fn udp_socket(&self, name: &str, addr: SocketAddr) -> Result<UdpSocket, Error> {
        let (sock, verification) = self.udp_socket_verified(name, addr)?;
        emit_clamp_warnings(&verification);
        Ok(sock)
    }

    /// Bind and verify a blocking `std::net::TcpListener` configured from
    /// `[socket.<name>]`.
    pub fn tcp_listener_verified(
        &self,
        name: &str,
        addr: SocketAddr,
    ) -> Result<(TcpListener, SocketVerification), Error> {
        self.socket_section(name)?
            .bind_tcp_listener_verified(name, addr, DEFAULT_TCP_BACKLOG)
    }

    /// Bind a blocking `std::net::TcpListener` configured from `[socket.<name>]`,
    /// logging any clamp warnings to `stderr`.
    pub fn tcp_listener(&self, name: &str, addr: SocketAddr) -> Result<TcpListener, Error> {
        let (listener, verification) = self.tcp_listener_verified(name, addr)?;
        emit_clamp_warnings(&verification);
        Ok(listener)
    }

    /// Bind and verify an async [`tokio::net::TcpListener`] configured from
    /// `[socket.<name>]` (must be called inside a Tokio runtime context).
    pub fn tokio_tcp_listener_verified(
        &self,
        name: &str,
        addr: SocketAddr,
    ) -> Result<(tokio::net::TcpListener, SocketVerification), Error> {
        let (std_listener, verification) = self.tcp_listener_verified(name, addr)?;
        std_listener
            .set_nonblocking(true)
            .map_err(|source| Error::Socket {
                section: name.to_owned(),
                op: "set_nonblocking TCP listener",
                source,
            })?;
        let listener =
            tokio::net::TcpListener::from_std(std_listener).map_err(|source| Error::Socket {
                section: name.to_owned(),
                op: "adopt tokio TcpListener",
                source,
            })?;
        Ok((listener, verification))
    }

    /// Bind an async [`tokio::net::TcpListener`] configured from
    /// `[socket.<name>]`, logging any clamp warnings to `stderr`.
    pub fn tokio_tcp_listener(
        &self,
        name: &str,
        addr: SocketAddr,
    ) -> Result<tokio::net::TcpListener, Error> {
        let (listener, verification) = self.tokio_tcp_listener_verified(name, addr)?;
        emit_clamp_warnings(&verification);
        Ok(listener)
    }

    /// Create an unconnected [`tokio::net::TcpSocket`] configured from
    /// `[socket.<name>]` prior to `connect()`, returning both the socket and
    /// verification diagnostics.
    pub fn tokio_tcp_socket_verified(
        &self,
        name: &str,
        ipv6: bool,
    ) -> Result<(tokio::net::TcpSocket, SocketVerification), Error> {
        self.socket_section(name)?
            .new_tokio_tcp_socket_verified(name, ipv6)
    }

    /// Create an unconnected [`tokio::net::TcpSocket`] configured from
    /// `[socket.<name>]` prior to `connect()`, logging any clamp warnings to
    /// `stderr`.
    pub fn tokio_tcp_socket(&self, name: &str, ipv6: bool) -> Result<tokio::net::TcpSocket, Error> {
        let (sock, verification) = self.tokio_tcp_socket_verified(name, ipv6)?;
        emit_clamp_warnings(&verification);
        Ok(sock)
    }

    /// Apply `[socket.<name>]` options to an existing `std::net::TcpStream` and
    /// return structured verification diagnostics.
    pub fn apply_std_tcp_stream_verified(
        &self,
        name: &str,
        stream: &TcpStream,
    ) -> Result<SocketVerification, Error> {
        self.socket_section(name)?
            .apply_std_tcp_stream_verified(name, stream)
    }

    /// Apply `[socket.<name>]` options to an existing `std::net::TcpStream`,
    /// logging any clamp warnings to `stderr`.
    pub fn apply_std_tcp_stream(&self, name: &str, stream: &TcpStream) -> Result<(), Error> {
        let verification = self.apply_std_tcp_stream_verified(name, stream)?;
        emit_clamp_warnings(&verification);
        Ok(())
    }

    /// Apply `[socket.<name>]` options to an existing [`tokio::net::TcpStream`]
    /// and return structured verification diagnostics.
    pub fn apply_tokio_tcp_stream_verified(
        &self,
        name: &str,
        stream: &tokio::net::TcpStream,
    ) -> Result<SocketVerification, Error> {
        self.socket_section(name)?
            .apply_tokio_tcp_stream_verified(name, stream)
    }

    /// Apply `[socket.<name>]` options to an existing [`tokio::net::TcpStream`],
    /// logging any clamp warnings to `stderr`.
    pub fn apply_tokio_tcp_stream(
        &self,
        name: &str,
        stream: &tokio::net::TcpStream,
    ) -> Result<(), Error> {
        let verification = self.apply_tokio_tcp_stream_verified(name, stream)?;
        emit_clamp_warnings(&verification);
        Ok(())
    }
}

impl Profile {
    /// Resolve this profile for the current host, bind a UDP socket configured
    /// from `[socket.<name>]`, verify effective buffer sizes, and emit clamp
    /// warnings to `stderr` (`docs/design.md` §4.2).
    pub fn udp_socket(&self, name: &str, addr: SocketAddr) -> Result<UdpSocket, Error> {
        let resolved = self.resolve_for_current_host()?;
        resolved.udp_socket(name, addr)
    }

    /// Resolve this profile for the current host, bind a UDP socket configured
    /// from `[socket.<name>]`, and return both the socket and verification
    /// diagnostics.
    pub fn udp_socket_verified(
        &self,
        name: &str,
        addr: SocketAddr,
    ) -> Result<(UdpSocket, SocketVerification), Error> {
        let resolved = self.resolve_for_current_host()?;
        resolved.udp_socket_verified(name, addr)
    }

    /// Resolve this profile for the current host and bind a blocking
    /// `std::net::TcpListener` configured from `[socket.<name>]`.
    pub fn tcp_listener(&self, name: &str, addr: SocketAddr) -> Result<TcpListener, Error> {
        let resolved = self.resolve_for_current_host()?;
        resolved.tcp_listener(name, addr)
    }

    /// Resolve this profile for the current host and bind an async
    /// [`tokio::net::TcpListener`] configured from `[socket.<name>]`.
    pub fn tokio_tcp_listener(
        &self,
        name: &str,
        addr: SocketAddr,
    ) -> Result<tokio::net::TcpListener, Error> {
        let resolved = self.resolve_for_current_host()?;
        resolved.tokio_tcp_listener(name, addr)
    }
}
