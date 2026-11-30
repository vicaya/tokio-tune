//! Hyper HTTP/1.1 persistent keep-alive workload driver.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::{Builder as Http1ClientBuilder, SendRequest};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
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

type Http1ConnSlot = Arc<Mutex<Option<SendRequest<Full<Bytes>>>>>;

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

        let mut pool = Vec::with_capacity(config.connections);
        for _ in 0..config.connections {
            let sender = open_http1_connection(&connector, &builder, config.target).await?;
            pool.push(Arc::new(Mutex::new(Some(sender))));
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
        // Hyper enforces `max_buf_size = max_response_header_bytes` on the raw
        // response status-line + header block and `max_headers = 100`, so
        // `resp_header_bytes` (`16 + sum(k + v + 4)`) is strictly bounded by
        // `max_response_header_bytes + MAX_RESPONSE_HEADERS` (<= +128).
        let rx_max = (self.max_response_header_bytes as u64)
            .saturating_add(128)
            .saturating_add(self.max_response_bytes as u64);
        Some(tx_max.saturating_add(rx_max))
    }

    fn execute(&self, seq: u64) -> Pin<Box<dyn Future<Output = RequestOutcome> + Send + '_>> {
        Box::pin(async move {
            let path = self.render_path(seq);
            let (http_method, body_bytes) = match self.method {
                HttpMethod::Get => (Method::GET, Bytes::new()),
                HttpMethod::Post => (Method::POST, self.payload.generate(self.seed, seq)),
            };
            // Approximate serialized HTTP/1.1 request line + Host header + body.
            let tx_bytes = (path.len() as u64)
                .saturating_add(self.host_header.as_bytes().len() as u64)
                .saturating_add(32)
                .saturating_add(body_bytes.len() as u64);

            let req = match Request::builder()
                .method(http_method)
                .uri(&path)
                .header(http::header::HOST, self.host_header.clone())
                .body(Full::new(body_bytes))
            {
                Ok(r) => r,
                Err(e) => return RequestOutcome::err(0, 0, format!("build HTTP/1.1 request: {e}")),
            };

            let slot = &self.pool[(seq as usize) % self.pool.len()];
            let mut guard = slot.lock().await;
            let needs_connect = guard.as_ref().is_none_or(SendRequest::is_closed);
            if needs_connect {
                match open_http1_connection(&self.connector, &self.builder, self.target).await {
                    Ok(s) => *guard = Some(s),
                    Err(e) => return RequestOutcome::err(0, 0, e.to_string()),
                }
            }

            let sender = guard.as_mut().expect("connection slot initialized");
            if let Err(e) = sender.ready().await {
                *guard = None;
                return RequestOutcome::err(0, 0, format!("HTTP/1.1 connection not ready: {e}"));
            }
            let resp = match sender.send_request(req).await {
                Ok(r) => r,
                Err(e) => {
                    *guard = None;
                    // Conservatively charge up to the enforced header buffer limit because
                    // Hyper may abort on `max_buf_size` after reading oversized headers.
                    return RequestOutcome::err(
                        tx_bytes,
                        self.max_response_header_bytes as u64,
                        format!("HTTP/1.1 send_request failed: {e}"),
                    );
                }
            };
            let status = resp.status();
            // Approximate serialized HTTP/1.1 status line + headers so header-only
            // (e.g. `204 No Content`) responses are not recorded as zero application RX bytes.
            let resp_header_bytes: u64 = 16u64.saturating_add(
                resp.headers()
                    .iter()
                    .map(|(k, v)| (k.as_str().len() + v.as_bytes().len() + 4) as u64)
                    .sum::<u64>(),
            );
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
                    return RequestOutcome::err(
                        tx_bytes,
                        resp_header_bytes.saturating_add(self.max_response_bytes as u64),
                        format!(
                            "HTTP/1.1 response body exceeded max_response_bytes ({}) or read failed: {e}",
                            self.max_response_bytes
                        ),
                    );
                }
            };
            let rx_bytes = resp_header_bytes.saturating_add(body.len() as u64);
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
) -> Result<SendRequest<Full<Bytes>>, Error> {
    let stream = connector.connect(target).await.map_err(|e| Error::Driver {
        driver: "http1",
        reason: format!("TCP connect to {target}: {e}"),
    })?;
    let io = TokioIo::new(stream);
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
    Ok(sender)
}
