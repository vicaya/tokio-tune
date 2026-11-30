//! Hyper HTTP/1.1 persistent keep-alive workload driver.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::{Builder as Http1ClientBuilder, SendRequest};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_tune::Profile;
use tokio_tune_hyper::TcpConnector;

use crate::Error;
use crate::drivers::MAX_FRAME_PAYLOAD;
use crate::payload::{PayloadRange, splitmix64};
use crate::scheduler::{RequestOutcome, Workload};

/// HTTP method issued by [`Http1Driver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    /// HTTP `GET` (no request body; supports `/items/{rand}` templates, §11).
    #[default]
    Get,
    /// HTTP `POST` with generated request payload echoed by the server.
    Post,
}

/// Default enforced upper bound on HTTP/1.1 response status-line + headers
/// (8 KiB, matching Hyper's minimum `max_buf_size`).
pub const DEFAULT_MAX_RESPONSE_HEADER_BYTES: usize = tokio_tune::MIN_HTTP1_MAX_BUF_SIZE as usize;

/// Hyper's built-in default `max_buf_size` (`8192 + 4096 * 100 = 417_792` bytes),
/// inherited when a [`Profile`] section omits `max_buf_size`.
const HYPER_DEFAULT_MAX_BUF_SIZE: usize = 8192 + 4096 * 100;

/// Enforced maximum number of HTTP/1.1 response header fields (matches Hyper's
/// default of 100), bounding per-header formatting headroom in `max_request_bytes()`.
const MAX_RESPONSE_HEADERS: usize = 100;

/// Configuration for [`Http1Driver`].
#[derive(Debug, Clone)]
pub struct Http1DriverConfig {
    /// Workload identifier (default `"rest-get"`).
    pub name: String,
    /// Remote HTTP/1.1 server socket address.
    pub target: SocketAddr,
    /// Value for HTTP `Host` header (defaults to `target.to_string()`).
    pub host_header: Option<String>,
    /// HTTP verb (`GET` or `POST`).
    pub method: HttpMethod,
    /// Request path template (supports `{rand}` and `{seq}`, default
    /// `"/items/{rand}"`, §11).
    pub path_template: String,
    /// Request payload range (used for `POST`, or default GET response sizing).
    pub payload: PayloadRange,
    /// Explicit enforced upper bound on response body bytes (validated `<= MAX_FRAME_PAYLOAD`).
    ///
    /// When `None`, defaults to `payload.max_bytes` for `POST` and
    /// `max(payload.max_bytes, query ?bytes= hint, 1024)` for `GET`.
    /// Responses exceeding this limit are aborted immediately so `--max-bytes`
    /// reservations strictly bound reported application transfer.
    pub max_response_bytes: Option<usize>,
    /// Explicit enforced upper bound on HTTP/1.1 response status-line + headers,
    /// configured directly on Hyper via `Builder::max_buf_size` (validated in
    /// `8192..=MAX_FRAME_PAYLOAD`).
    ///
    /// When `None`:
    /// - Without a [`Profile`], defaults to [`DEFAULT_MAX_RESPONSE_HEADER_BYTES`]
    ///   (8 KiB) and sets `Builder::max_buf_size(8192)`.
    /// - With a [`Profile`], inherits `[http1.<section>].max_buf_size` (or Hyper's
    ///   417,792-byte default if omitted) without clobbering profile buffer tuning.
    pub max_response_header_bytes: Option<usize>,
    /// Number of persistent keep-alive HTTP/1.1 connections in the pool.
    pub connections: usize,
    /// `TCP_NODELAY` applied on client sockets when no `Profile` overrides it.
    pub tcp_nodelay: bool,
    /// Deterministic PRNG seed for `{rand}` substitution and `POST` payloads.
    pub seed: u64,
    /// Optional `tokio-tune` [`Profile`] and `[http1.<section>]` name used via
    /// `tokio-tune-hyper`.
    pub profile: Option<(Profile, String)>,
}

impl Http1DriverConfig {
    /// Create an [`Http1DriverConfig`] targeting `target` with `GET /items/{rand}`.
    #[must_use]
    pub fn new(target: SocketAddr) -> Self {
        Self {
            name: "rest-get".to_owned(),
            target,
            host_header: None,
            method: HttpMethod::Get,
            path_template: "/items/{rand}".to_owned(),
            payload: PayloadRange::fixed(1024),
            max_response_bytes: None,
            max_response_header_bytes: None,
            connections: 16,
            tcp_nodelay: true,
            seed: 0x4854_5450_315F_4745,
            profile: None,
        }
    }
}

/// Minimum RFC 9112 serialized size of an HTTP/1.1 response status-line + header
/// block (`HTTP/1.1 XXX\r\n` + `\r\n` = 16 bytes, plus `k:v\r\n` = `k + v + 3`
/// per header field). Guaranteed `<=` actual raw bytes received on the wire.
fn http1_head_bytes(headers: &HeaderMap) -> u64 {
    16u64.saturating_add(
        headers
            .iter()
            .map(|(k, v)| (k.as_str().len() + v.as_bytes().len() + 3) as u64)
            .sum::<u64>(),
    )
}

struct Http1IoState {
    abort_on_excess_1xx: AtomicBool,
    head_done: AtomicBool,
    req_raw_tx: AtomicU64,
    req_raw_rx: AtomicU64,
}

impl Http1IoState {
    fn new() -> Self {
        Self {
            abort_on_excess_1xx: AtomicBool::new(false),
            head_done: AtomicBool::new(false),
            req_raw_tx: AtomicU64::new(0),
            req_raw_rx: AtomicU64::new(0),
        }
    }

    fn reset_for_request(&self) {
        self.abort_on_excess_1xx.store(false, Ordering::Release);
        self.head_done.store(false, Ordering::Release);
        self.req_raw_tx.store(0, Ordering::Release);
        self.req_raw_rx.store(0, Ordering::Release);
    }
}

/// Safe `TcpStream` wrapper that:
/// - aborts when cumulative `1xx` informational response heads exceed
///   `max_head_bytes`,
/// - caps per-read chunk size while parsing response headers to `max_head_bytes`,
/// - enforces the per-request reserved raw RX ceiling `max_req_rx_bytes`, and
/// - records the exact raw HTTP/1.1 request TX and response RX bytes on the
///   socket (including status lines, arbitrary reason phrases, `Content-Length`,
///   raw whitespace, `1xx` heads, chunk framing/trailers, and bodies) so
///   accounting matches serialized HTTP/1.1 transfer against `--max-bytes`.
struct BoundedHttp1Io {
    inner: TcpStream,
    max_head_bytes: usize,
    max_req_rx_bytes: u64,
    state: Arc<Http1IoState>,
}

impl AsyncRead for BoundedHttp1Io {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.state.abort_on_excess_1xx.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/1.1 connection aborted: cumulative 1xx informational responses exceeded max_response_header_bytes",
            )));
        }
        let already_read = self.state.req_raw_rx.load(Ordering::Relaxed);
        let remaining_req = self.max_req_rx_bytes.saturating_sub(already_read);
        if remaining_req == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/1.1 connection aborted: raw response exceeded reserved per-request byte bound",
            )));
        }
        let mut cap = usize::try_from(remaining_req).unwrap_or(usize::MAX);
        if !self.state.head_done.load(Ordering::Acquire) {
            cap = cap.min(self.max_head_bytes);
        }
        let poll = if buf.remaining() > cap {
            let slice = buf.initialize_unfilled_to(cap);
            let mut sub = ReadBuf::new(slice);
            let res = Pin::new(&mut self.inner).poll_read(cx, &mut sub);
            let n = sub.filled().len();
            buf.advance(n);
            res.map_ok(|()| n)
        } else {
            let before = buf.filled().len();
            let res = Pin::new(&mut self.inner).poll_read(cx, buf);
            let n = buf.filled().len().saturating_sub(before);
            res.map_ok(|()| n)
        };
        match poll {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    self.state.req_raw_rx.fetch_add(n as u64, Ordering::Relaxed);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for BoundedHttp1Io {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    self.state.req_raw_tx.fetch_add(n as u64, Ordering::Relaxed);
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Http1Conn {
    sender: SendRequest<Full<Bytes>>,
    io_state: Arc<Http1IoState>,
}

type Http1ConnSlot = Arc<Mutex<Option<Http1Conn>>>;

/// Open-loop HTTP/1.1 workload driver using `hyper` / `tokio-tune-hyper`.
pub struct Http1Driver {
    name: String,
    target: SocketAddr,
    host_header: HeaderValue,
    method: HttpMethod,
    path_template: String,
    payload: PayloadRange,
    max_response_bytes: usize,
    max_response_header_bytes: usize,
    seed: u64,
    connector: TcpConnector,
    builder: Http1ClientBuilder,
    pool: Vec<Http1ConnSlot>,
}

impl Http1Driver {
    /// Validate configuration and pre-open `connections` persistent HTTP/1.1
    /// keep-alive connections.
    pub async fn connect(config: Http1DriverConfig) -> Result<Self, Error> {
        if config.name.trim().is_empty() {
            return Err(Error::InvalidConfig {
                field: "http1.name".to_owned(),
                reason: "name cannot be empty".to_owned(),
            });
        }
        if config.connections == 0 {
            return Err(Error::InvalidConfig {
                field: "http1.connections".to_owned(),
                reason: "must be >= 1".to_owned(),
            });
        }
        if !config.path_template.starts_with('/')
            || config
                .path_template
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(Error::InvalidConfig {
                field: "http1.path_template".to_owned(),
                reason: format!("invalid HTTP path template `{}`", config.path_template),
            });
        }
        if config.payload.max_bytes > MAX_FRAME_PAYLOAD {
            return Err(Error::InvalidConfig {
                field: "http1.payload".to_owned(),
                reason: format!(
                    "max payload {} exceeds limit {}",
                    config.payload.max_bytes, MAX_FRAME_PAYLOAD
                ),
            });
        }

        let query_hint = config
            .path_template
            .split_once('?')
            .and_then(|(_, q)| {
                q.split('&').find_map(|p| {
                    p.strip_prefix("bytes=")
                        .and_then(|v| v.parse::<usize>().ok())
                })
            })
            .map(|n| n.min(MAX_FRAME_PAYLOAD))
            .unwrap_or(0);
        let max_response_bytes = match config.max_response_bytes {
            Some(limit) if limit > MAX_FRAME_PAYLOAD => {
                return Err(Error::InvalidConfig {
                    field: "http1.max_response_bytes".to_owned(),
                    reason: format!(
                        "max_response_bytes {limit} exceeds protocol limit {MAX_FRAME_PAYLOAD}"
                    ),
                });
            }
            Some(limit) => limit,
            None => match config.method {
                HttpMethod::Post => config.payload.max_bytes,
                HttpMethod::Get => config.payload.max_bytes.max(query_hint).max(1024),
            },
        };
        if let Some(limit) = config.max_response_header_bytes
            && !(DEFAULT_MAX_RESPONSE_HEADER_BYTES..=MAX_FRAME_PAYLOAD).contains(&limit)
        {
            return Err(Error::InvalidConfig {
                field: "http1.max_response_header_bytes".to_owned(),
                reason: format!(
                    "max_response_header_bytes {limit} must be in {DEFAULT_MAX_RESPONSE_HEADER_BYTES}..={MAX_FRAME_PAYLOAD}"
                ),
            });
        }

        let host_str = config
            .host_header
            .unwrap_or_else(|| config.target.to_string());
        let host_header = HeaderValue::from_str(&host_str).map_err(|e| Error::InvalidConfig {
            field: "http1.host_header".to_owned(),
            reason: format!("invalid Host header `{host_str}`: {e}"),
        })?;

        let (mut builder, connector, max_response_header_bytes) =
            if let Some((ref profile, ref section)) = config.profile {
                let resolved = profile.resolve_for_current_host()?;
                let mut b = tokio_tune_hyper::http1_client_from_resolved(&resolved, section)?;
                let c = TcpConnector::from_http1_resolved(&resolved, section)?;
                let header_limit = if let Some(limit) = config.max_response_header_bytes {
                    b.max_buf_size(limit);
                    limit
                } else if let Some(sz) = resolved.http1.get(section).and_then(|h1| h1.max_buf_size)
                {
                    // `http1_client_from_resolved` already validated `sz` fits in `usize` and `>= 8192`.
                    usize::try_from(sz.as_bytes()).map_err(|_| Error::InvalidConfig {
                        field: "http1.max_response_header_bytes".to_owned(),
                        reason: format!(
                            "profile max_buf_size {} exceeds usize::MAX",
                            sz.as_bytes()
                        ),
                    })?
                } else {
                    b.max_buf_size(HYPER_DEFAULT_MAX_BUF_SIZE);
                    HYPER_DEFAULT_MAX_BUF_SIZE
                };
                (b, c, header_limit)
            } else {
                let header_limit = config
                    .max_response_header_bytes
                    .unwrap_or(DEFAULT_MAX_RESPONSE_HEADER_BYTES);
                let mut b = Http1ClientBuilder::new();
                b.max_buf_size(header_limit);
                (b, TcpConnector::new(Some(config.tcp_nodelay)), header_limit)
            };
        builder.max_headers(MAX_RESPONSE_HEADERS);

        let max_req_rx_bytes = (max_response_header_bytes as u64)
            .saturating_mul(3)
            .saturating_add(max_response_bytes as u64);
        let mut pool = Vec::with_capacity(config.connections);
        for _ in 0..config.connections {
            let conn = open_http1_connection(
                &connector,
                &builder,
                config.target,
                max_response_header_bytes,
                max_req_rx_bytes,
            )
            .await?;
            pool.push(Arc::new(Mutex::new(Some(conn))));
        }

        Ok(Self {
            name: config.name,
            target: config.target,
            host_header,
            method: config.method,
            path_template: config.path_template,
            payload: config.payload,
            max_response_bytes,
            max_response_header_bytes,
            seed: config.seed,
            connector,
            builder,
            pool,
        })
    }

    fn render_path(&self, seq: u64) -> String {
        if !self.path_template.contains('{') {
            return self.path_template.clone();
        }
        let rand_id = splitmix64(self.seed ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)) % 1_000_000;
        self.path_template
            .replace("{rand}", &rand_id.to_string())
            .replace("{seq}", &seq.to_string())
    }
    fn max_rendered_path_bytes(&self) -> u64 {
        // `{rand}` expands to 0..=999_999 (at most 6 bytes, same length as `{rand}`).
        // `{seq}` (5 bytes) expands to at most `u64::MAX` (20 bytes, +15 bytes max).
        let seq_placeholders = self.path_template.matches("{seq}").count() as u64;
        (self.path_template.len() as u64).saturating_add(seq_placeholders.saturating_mul(15))
    }

    fn request_overhead_bytes(&self) -> u64 {
        self.max_rendered_path_bytes()
            .saturating_add(self.host_header.as_bytes().len() as u64)
            .saturating_add(64)
    }

    fn rx_head_max(&self) -> u64 {
        // Cumulative `1xx` informational heads are allowed up to
        // `max_response_header_bytes` (`1x`), after which `BoundedHttp1Io`
        // aborts before any subsequent socket read. The final read that crosses
        // the `1xx` threshold (or delivers the final response head) adds at
        // most `< 2x`, so all `1xx` + final heads combined are strictly bounded
        // by `3 * max_response_header_bytes`.
        (self.max_response_header_bytes as u64).saturating_mul(3)
    }

    fn rx_max(&self) -> u64 {
        self.rx_head_max()
            .saturating_add(self.max_response_bytes as u64)
    }
}

impl Workload for Http1Driver {
    fn name(&self) -> &str {
        &self.name
    }

    fn max_request_bytes(&self) -> Option<u64> {
        let req_body_max = match self.method {
            HttpMethod::Post => self.payload.max_bytes as u64,
            HttpMethod::Get => 0,
        };
        let tx_max = self.request_overhead_bytes().saturating_add(req_body_max);
        Some(tx_max.saturating_add(self.rx_max()))
    }

    fn execute(&self, seq: u64) -> Pin<Box<dyn Future<Output = RequestOutcome> + Send + '_>> {
        Box::pin(async move {
            let path = self.render_path(seq);
            let (http_method, body_bytes) = match self.method {
                HttpMethod::Get => (Method::GET, Bytes::new()),
                HttpMethod::Post => (Method::POST, self.payload.generate(self.seed, seq)),
            };
            let body_len = body_bytes.len() as u64;
            let est_tx_bytes = (path.len() as u64)
                .saturating_add(self.host_header.as_bytes().len() as u64)
                .saturating_add(32)
                .saturating_add(body_len);
            let tx_max = self
                .request_overhead_bytes()
                .saturating_add(match self.method {
                    HttpMethod::Post => self.payload.max_bytes as u64,
                    HttpMethod::Get => 0,
                });

            let mut req = match Request::builder()
                .method(http_method)
                .uri(&path)
                .header(http::header::HOST, self.host_header.clone())
                .body(Full::new(body_bytes))
            {
                Ok(r) => r,
                Err(e) => return RequestOutcome::err(0, 0, format!("build HTTP/1.1 request: {e}")),
            };

            let rx_head_max = self.rx_head_max();
            let rx_max = self.rx_max();

            let slot = &self.pool[(seq as usize) % self.pool.len()];
            let mut guard = slot.lock().await;
            let needs_connect = guard.as_ref().is_none_or(|c| c.sender.is_closed());
            if needs_connect {
                match open_http1_connection(
                    &self.connector,
                    &self.builder,
                    self.target,
                    self.max_response_header_bytes,
                    rx_max,
                )
                .await
                {
                    Ok(c) => *guard = Some(c),
                    Err(e) => return RequestOutcome::err(0, 0, e.to_string()),
                }
            }

            let conn = guard.as_mut().expect("connection slot initialized");
            if let Err(e) = conn.sender.ready().await {
                *guard = None;
                return RequestOutcome::err(0, 0, format!("HTTP/1.1 connection not ready: {e}"));
            }

            let io_state = Arc::clone(&conn.io_state);
            io_state.reset_for_request();
            let info_budget = self.max_response_header_bytes as u64;
            let info_rx_bytes = Arc::new(AtomicU64::new(0));
            let info_rx_cb = Arc::clone(&info_rx_bytes);
            let io_state_cb = Arc::clone(&io_state);
            hyper::ext::on_informational(&mut req, move |res| {
                let bytes = http1_head_bytes(res.headers());
                let total_info = info_rx_cb
                    .fetch_add(bytes, Ordering::Relaxed)
                    .saturating_add(bytes);
                let raw_rx = io_state_cb.req_raw_rx.load(Ordering::Relaxed);
                if total_info > info_budget || raw_rx > info_budget {
                    io_state_cb
                        .abort_on_excess_1xx
                        .store(true, Ordering::Release);
                }
            });

            let resp = match conn.sender.send_request(req).await {
                Ok(r) => {
                    io_state.head_done.store(true, Ordering::Release);
                    r
                }
                Err(e) => {
                    *guard = None;
                    let tx_bytes = io_state
                        .req_raw_tx
                        .load(Ordering::Relaxed)
                        .max(est_tx_bytes)
                        .min(tx_max);
                    let info_bytes = info_rx_bytes.load(Ordering::Relaxed);
                    let raw_rx = io_state.req_raw_rx.load(Ordering::Relaxed);
                    // Conservatively charge observed 1xx/raw bytes (and at least
                    // `max_response_header_bytes`) up to `rx_head_max` so oversized
                    // headers or aborted 1xx floods cannot bypass `--max-bytes`.
                    let charged_rx = info_bytes.max(raw_rx).max(info_budget).min(rx_head_max);
                    return RequestOutcome::err(
                        tx_bytes,
                        charged_rx,
                        format!("HTTP/1.1 send_request failed: {e}"),
                    );
                }
            };

            // Use the exact serialized request bytes written on the socket (capturing
            // both compact GET requests without overestimate and POST `Content-Length`),
            // falling back to `est_tx_bytes` only if no raw bytes were observed.
            let raw_tx = io_state.req_raw_tx.load(Ordering::Relaxed);
            let tx_bytes = if raw_tx > 0 {
                raw_tx.min(tx_max)
            } else {
                est_tx_bytes.min(tx_max)
            };

            let status = resp.status();
            let resp_header_bytes = http1_head_bytes(resp.headers());
            let info_bytes = info_rx_bytes.load(Ordering::Relaxed);
            if io_state.abort_on_excess_1xx.load(Ordering::Acquire) || info_bytes > info_budget {
                // Excessive `1xx` informational responses exceeded the cumulative
                // allowance (`max_response_header_bytes`), even if coalesced in the
                // same read buffer as the final response: close, reject, and charge.
                *guard = None;
                let raw_rx = io_state.req_raw_rx.load(Ordering::Relaxed);
                let charged_rx = info_bytes
                    .saturating_add(resp_header_bytes)
                    .max(raw_rx)
                    .min(rx_head_max);
                return RequestOutcome::err(
                    tx_bytes,
                    charged_rx,
                    format!(
                        "HTTP/1.1 cumulative 1xx informational responses exceeded max_response_header_bytes ({info_budget})"
                    ),
                );
            }
            let total_header_bytes = info_bytes.saturating_add(resp_header_bytes);

            // Enforce `max_response_bytes` directly while reading the body so an oversized
            // application payload aborts promptly. Transport-level TCP/IP/TLS bytes sit below
            // Hyper and require OS/interface-level accounting for hard cloud egress (§10.5).
            let body = match Limited::new(resp.into_body(), self.max_response_bytes)
                .collect()
                .await
            {
                Ok(c) => c.to_bytes(),
                Err(e) => {
                    *guard = None;
                    let tx_bytes = io_state
                        .req_raw_tx
                        .load(Ordering::Relaxed)
                        .max(tx_bytes)
                        .min(tx_max);
                    let raw_rx = io_state.req_raw_rx.load(Ordering::Relaxed);
                    let charged_rx = total_header_bytes
                        .saturating_add(self.max_response_bytes as u64)
                        .max(raw_rx)
                        .min(rx_max);
                    return RequestOutcome::err(
                        tx_bytes,
                        charged_rx,
                        format!(
                            "HTTP/1.1 response body exceeded max_response_bytes ({}) or read failed: {e}",
                            self.max_response_bytes
                        ),
                    );
                }
            };
            // Charge the complete raw HTTP/1.1 request TX and response RX bytes on
            // the socket (exact serialized GET/POST request, arbitrary status-line
            // reason phrases, raw whitespace, 1xx heads, chunk framing/trailers, and body).
            let raw_tx = io_state.req_raw_tx.load(Ordering::Relaxed);
            let tx_bytes = if raw_tx > 0 {
                raw_tx.min(tx_max)
            } else {
                tx_bytes
            };
            let raw_rx = io_state.req_raw_rx.load(Ordering::Relaxed);
            let rx_bytes = total_header_bytes
                .saturating_add(body.len() as u64)
                .max(raw_rx)
                .min(rx_max);
            if !status.is_success() {
                return RequestOutcome::err(
                    tx_bytes,
                    rx_bytes,
                    format!("HTTP/1.1 non-2xx status {status}"),
                );
            }
            RequestOutcome::ok(tx_bytes, rx_bytes)
        })
    }
}

async fn open_http1_connection(
    connector: &TcpConnector,
    builder: &Http1ClientBuilder,
    target: SocketAddr,
    max_head_bytes: usize,
    max_req_rx_bytes: u64,
) -> Result<Http1Conn, Error> {
    let stream = connector.connect(target).await.map_err(|e| Error::Driver {
        driver: "http1",
        reason: format!("TCP connect to {target}: {e}"),
    })?;
    let io_state = Arc::new(Http1IoState::new());
    let io = TokioIo::new(BoundedHttp1Io {
        inner: stream,
        max_head_bytes,
        max_req_rx_bytes,
        state: Arc::clone(&io_state),
    });
    let (sender, conn) =
        builder
            .handshake::<_, Full<Bytes>>(io)
            .await
            .map_err(|e| Error::Driver {
                driver: "http1",
                reason: format!("HTTP/1.1 handshake with {target}: {e}"),
            })?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(Http1Conn { sender, io_state })
}
