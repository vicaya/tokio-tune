//! Local snapshot HTTP/IPC endpoint (loopback TCP and Unix domain sockets)
//! and typed [`ProbeClient`] for the tuning harness (`docs/design.md` §8).
//!
//! In the 3-netns single-VM harness (§8), a Unix domain socket on the shared
//! filesystem lets the root-namespace harness query the in-process probe inside
//! `netns: server` without routing traffic across the measured veth/netem path.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::{Error, Probe, ProbeSnapshot};

/// Maximum accepted HTTP request size (8 KiB).
const MAX_REQUEST_BYTES: usize = 8 * 1024;

/// Maximum accepted HTTP response size for [`ProbeClient`] (4 MiB).
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Per-connection I/O timeout for local probe requests.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum concurrent connections handled by a local probe server.
const MAX_CONCURRENT_CONNECTIONS: usize = 16;

/// Running local probe server handle with graceful shutdown.
pub struct ProbeServer {
    local_addr: Option<SocketAddr>,
    #[cfg(unix)]
    unix_path: Option<PathBuf>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for ProbeServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("ProbeServer");
        s.field("local_addr", &self.local_addr);
        #[cfg(unix)]
        s.field("unix_path", &self.unix_path);
        s.finish()
    }
}

impl ProbeServer {
    /// Bind a loopback-only HTTP/1.1 probe server on `127.0.0.1:<port>`
    /// (pass `0` for an ephemeral OS-assigned port).
    pub async fn bind_loopback(port: u16, probe: Probe) -> Result<Self, Error> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        Self::bind_tcp(addr, probe).await
    }

    /// Bind a loopback-only HTTP/1.1 probe server at `addr`.
    ///
    /// Rejects non-loopback addresses so the probe endpoint is never
    /// inadvertently exposed on an external interface.
    pub async fn bind_tcp(addr: SocketAddr, probe: Probe) -> Result<Self, Error> {
        if !addr.ip().is_loopback() {
            return Err(Error::InvalidBindAddress {
                addr: addr.to_string(),
                reason: "probe TCP endpoint must bind to a loopback address (127.0.0.1 or ::1)"
                    .to_owned(),
            });
        }
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| Error::ServerIo {
                op: "bind loopback TCP listener",
                source,
            })?;
        let local_addr = listener.local_addr().map_err(|source| Error::ServerIo {
            op: "read listener local_addr",
            source,
        })?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let _ = stream.set_nodelay(true);
                                let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
                                    break;
                                };
                                let probe_clone = probe.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = handle_connection(stream, &probe_clone).await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr: Some(local_addr),
            #[cfg(unix)]
            unix_path: None,
            shutdown_tx,
            task: Some(task),
        })
    }

    /// Bind a Unix domain socket HTTP/1.1 probe server at `path`.
    ///
    /// Does not remove pre-existing files at `path`; callers should choose a
    /// fresh socket path inside a private directory. The created socket file
    /// is unlinked automatically on shutdown/drop.
    #[cfg(unix)]
    pub fn bind_unix(path: impl AsRef<Path>, probe: Probe) -> Result<Self, Error> {
        let path_buf = path.as_ref().to_path_buf();
        let listener = UnixListener::bind(&path_buf).map_err(|source| Error::ServerIo {
            op: "bind Unix domain socket listener",
            source,
        })?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
                                    break;
                                };
                                let probe_clone = probe.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = handle_connection(stream, &probe_clone).await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr: None,
            unix_path: Some(path_buf),
            shutdown_tx,
            task: Some(task),
        })
    }

    /// Local TCP address if bound via TCP.
    #[must_use]
    pub const fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Unix domain socket path if bound via UDS.
    #[cfg(unix)]
    #[must_use]
    pub fn unix_path(&self) -> Option<&Path> {
        self.unix_path.as_deref()
    }

    /// Stop accepting new connections and await server task shutdown.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
        #[cfg(unix)]
        if let Some(path) = self.unix_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for ProbeServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
        #[cfg(unix)]
        if let Some(path) = self.unix_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

async fn handle_connection<S>(mut stream: S, probe: &Probe) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];

    let read_res = timeout(IO_TIMEOUT, async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > MAX_REQUEST_BYTES {
                return Ok::<bool, std::io::Error>(true);
            }
            buf.extend_from_slice(&chunk[..n]);
            if find_header_end(&buf).is_some() {
                break;
            }
        }
        Ok(false)
    })
    .await;

    let oversized = match read_res {
        Ok(Ok(flag)) => flag,
        Ok(Err(source)) => {
            return Err(Error::ServerIo {
                op: "read probe HTTP request",
                source,
            });
        }
        Err(_) => {
            let _ = write_http_response(
                &mut stream,
                "408 Request Timeout",
                r#"{"error":"request timeout"}"#,
            )
            .await;
            return Ok(());
        }
    };

    if oversized {
        let _ = write_http_response(
            &mut stream,
            "431 Request Header Fields Too Large",
            r#"{"error":"request headers exceed 8 KiB limit"}"#,
        )
        .await;
        return Ok(());
    }

    if buf.is_empty() {
        return Ok(());
    }

    if find_header_end(&buf).is_none() {
        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            r#"{"error":"incomplete HTTP request headers"}"#,
        )
        .await;
        return Ok(());
    }

    let request_text = String::from_utf8_lossy(&buf);
    let first_line = request_text.lines().next().unwrap_or("").trim();
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    let extra = parts.next();

    let (status, body) = if !version.starts_with("HTTP/1.") || extra.is_some() {
        (
            "400 Bad Request",
            r#"{"error":"malformed HTTP/1.x request line"}"#.to_owned(),
        )
    } else if method != "GET" {
        (
            "405 Method Not Allowed",
            r#"{"error":"only GET is supported"}"#.to_owned(),
        )
    } else {
        let path = target.split('?').next().unwrap_or("");
        match path {
            "/healthz" => ("200 OK", r#"{"status":"ok"}"#.to_owned()),
            "/snapshot" => {
                // Capture procfs snapshots directly rather than via `spawn_blocking`
                // so polling `/snapshot` never perturbs the runtime's blocking-pool metrics.
                let snap = probe.snapshot();
                match serde_json::to_string(&snap) {
                    Ok(json) => ("200 OK", json),
                    Err(err) => (
                        "500 Internal Server Error",
                        format!(r#"{{"error":"serialization failed: {err}"}}"#),
                    ),
                }
            }
            _ => ("404 Not Found", r#"{"error":"not found"}"#.to_owned()),
        }
    };

    write_http_response(&mut stream, status, &body).await
}

async fn write_http_response<S>(stream: &mut S, status: &str, body: &str) -> Result<(), Error>
where
    S: AsyncWrite + Unpin,
{
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    timeout(IO_TIMEOUT, async {
        stream.write_all(resp.as_bytes()).await?;
        stream.shutdown().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| Error::ClientProtocol("timed out writing HTTP response".to_owned()))?
    .map_err(|source| Error::ServerIo {
        op: "write probe HTTP response",
        source,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
        .or_else(|| buf.windows(2).position(|w| w == b"\n\n").map(|pos| pos + 2))
}

#[derive(serde::Deserialize)]
struct HealthzResponse {
    status: String,
}

/// Typed client for querying a [`ProbeServer`] over loopback TCP or a Unix
/// domain socket.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProbeClient;

impl ProbeClient {
    /// Query `GET /healthz` on a loopback TCP [`ProbeServer`].
    pub async fn healthz_tcp(addr: SocketAddr) -> Result<(), Error> {
        let stream = timeout(IO_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| Error::ClientProtocol(format!("timed out connecting to {addr}")))?
            .map_err(|source| Error::ServerIo {
                op: "connect probe TCP client",
                source,
            })?;
        let _ = stream.set_nodelay(true);
        let body = request_json(stream, "/healthz").await?;
        validate_healthz(&body)
    }

    /// Fetch a [`ProbeSnapshot`] from `GET /snapshot` on a loopback TCP
    /// [`ProbeServer`].
    pub async fn fetch_tcp(addr: SocketAddr) -> Result<ProbeSnapshot, Error> {
        let stream = timeout(IO_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| Error::ClientProtocol(format!("timed out connecting to {addr}")))?
            .map_err(|source| Error::ServerIo {
                op: "connect probe TCP client",
                source,
            })?;
        let _ = stream.set_nodelay(true);
        let body = request_json(stream, "/snapshot").await?;
        serde_json::from_slice(&body)
            .map_err(|e| Error::ClientProtocol(format!("invalid ProbeSnapshot JSON: {e}")))
    }

    /// Query `GET /healthz` on a Unix domain socket [`ProbeServer`].
    #[cfg(unix)]
    pub async fn healthz_unix(path: impl AsRef<Path>) -> Result<(), Error> {
        let stream = timeout(IO_TIMEOUT, UnixStream::connect(path.as_ref()))
            .await
            .map_err(|_| {
                Error::ClientProtocol(format!(
                    "timed out connecting to {}",
                    path.as_ref().display()
                ))
            })?
            .map_err(|source| Error::ServerIo {
                op: "connect probe Unix client",
                source,
            })?;
        let body = request_json(stream, "/healthz").await?;
        validate_healthz(&body)
    }

    /// Fetch a [`ProbeSnapshot`] from `GET /snapshot` on a Unix domain socket
    /// [`ProbeServer`].
    #[cfg(unix)]
    pub async fn fetch_unix(path: impl AsRef<Path>) -> Result<ProbeSnapshot, Error> {
        let stream = timeout(IO_TIMEOUT, UnixStream::connect(path.as_ref()))
            .await
            .map_err(|_| {
                Error::ClientProtocol(format!(
                    "timed out connecting to {}",
                    path.as_ref().display()
                ))
            })?
            .map_err(|source| Error::ServerIo {
                op: "connect probe Unix client",
                source,
            })?;
        let body = request_json(stream, "/snapshot").await?;
        serde_json::from_slice(&body)
            .map_err(|e| Error::ClientProtocol(format!("invalid ProbeSnapshot JSON: {e}")))
    }
}

fn validate_healthz(body: &[u8]) -> Result<(), Error> {
    let parsed: HealthzResponse = serde_json::from_slice(body)
        .map_err(|e| Error::ClientProtocol(format!("invalid /healthz JSON: {e}")))?;
    if parsed.status != "ok" {
        return Err(Error::ClientProtocol(format!(
            "unexpected /healthz status `{}`",
            parsed.status
        )));
    }
    Ok(())
}

async fn request_json<S>(mut stream: S, path: &str) -> Result<Vec<u8>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let raw = timeout(IO_TIMEOUT, async {
        stream.write_all(req.as_bytes()).await?;
        let mut resp = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if resp.len().saturating_add(n) > MAX_RESPONSE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "probe response exceeded 4 MiB safety limit",
                ));
            }
            resp.extend_from_slice(&chunk[..n]);
        }
        Ok::<Vec<u8>, std::io::Error>(resp)
    })
    .await
    .map_err(|_| Error::ClientProtocol(format!("timed out requesting `{path}`")))?
    .map_err(|source| Error::ServerIo {
        op: "exchange probe HTTP request/response",
        source,
    })?;

    let header_end = find_header_end(&raw).ok_or_else(|| {
        Error::ClientProtocol("malformed HTTP response: missing header end".into())
    })?;
    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| Error::ClientProtocol("non-UTF-8 HTTP response headers".into()))?;
    let mut lines = header_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line.split_whitespace().nth(1).unwrap_or("");
    if status_code != "200" {
        return Err(Error::ClientProtocol(format!(
            "probe returned HTTP status `{status_line}` for `{path}`"
        )));
    }
    let body = &raw[header_end..];
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            let expected: usize = value.trim().parse().map_err(|_| {
                Error::ClientProtocol(format!("invalid Content-Length header `{}`", value.trim()))
            })?;
            if body.len() != expected {
                return Err(Error::ClientProtocol(format!(
                    "truncated or oversized HTTP body: expected {expected} bytes, got {}",
                    body.len()
                )));
            }
        }
    }
    Ok(body.to_vec())
}
