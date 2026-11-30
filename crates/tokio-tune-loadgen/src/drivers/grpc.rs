//! Tonic / HTTP/2 unary gRPC workload driver.

use std::future::Future;
use std::pin::Pin;

use bytes::{BufMut, BytesMut};
use http::{HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use tokio_tune::Profile;
use tonic::body::Body;
use tonic::transport::{Channel, Endpoint};
use tower::{Service, ServiceExt};

use crate::Error;
use crate::drivers::MAX_FRAME_PAYLOAD;
use crate::payload::PayloadRange;
use crate::scheduler::{RequestOutcome, Workload};

/// Default enforced RFC 9113 `SETTINGS_MAX_HEADER_LIST_SIZE` upper bound (8 KiB)
/// applied per HTTP/2 header block (initial response headers and trailing metadata).
pub const DEFAULT_MAX_GRPC_HEADER_LIST_BYTES: u32 = 8192;

/// Minimum allowed `max_response_header_bytes` for gRPC HTTP/2 responses (1 KiB).
const MIN_GRPC_HEADER_LIST_BYTES: u32 = 1024;

/// `h2` hard-abort (`GOAWAY`) abuse multiplier over `SETTINGS_MAX_HEADER_LIST_SIZE`
/// (`h2::frame::headers::MAX_HEADER_LIST_ABUSE_MULTIPLIER = 4`).
///
/// `h2` rejects initial response headers immediately above `1x` and aborts
/// the connection with `GOAWAY` above `4x` (including oversized trailing
/// headers, which `h2` 0.4 silently truncates between `1x` and `4x`).
const H2_HEADER_LIST_ABUSE_MULTIPLIER: u64 = 4;

/// RFC 9113 `SETTINGS_MAX_HEADER_LIST_SIZE` size of a `:status: XXX` pseudo-header
/// (`":status".len() + 3 + 32 = 42` octets).
const HTTP2_STATUS_PSEUDO_HEADER_BYTES: u64 = 42;

/// Compute the RFC 9113 uncompressed header-list size (`sum(name + value + 32)`).
fn header_list_bytes(headers: &http::HeaderMap) -> u64 {
    headers
        .iter()
        .map(|(k, v)| (k.as_str().len() + v.as_bytes().len() + 32) as u64)
        .sum()
}

/// Configuration for [`GrpcDriver`].
#[derive(Debug, Clone)]
pub struct GrpcDriverConfig {
    /// Workload identifier (default `"grpc-unary"`).
    pub name: String,
    /// Target gRPC endpoint URI (e.g. `"http://127.0.0.1:50051"`).
    pub target_uri: String,
    /// gRPC method path (e.g. `"api.V1/Get"` or `"/api.V1/Get"`, §11).
    pub method: String,
    /// Request message payload size range.
    pub payload: PayloadRange,
    /// Explicit enforced upper bound on response message payload bytes
    /// (excluding the 5-byte gRPC frame header; validated `<= MAX_FRAME_PAYLOAD`).
    ///
    /// Defaults to `payload.max_bytes`. Responses exceeding this limit are
    /// aborted immediately so application-layer `--max-bytes` reservations
    /// strictly bound reported application transfer (excluding lower-layer
    /// HTTP/2/TCP/IP framing and retransmissions).
    pub max_response_bytes: Option<usize>,
    /// Explicit enforced RFC 9113 `SETTINGS_MAX_HEADER_LIST_SIZE` upper bound
    /// (in bytes) per HTTP/2 header block (initial response metadata and trailing
    /// metadata independently), configured via Tonic's
    /// `Endpoint::http2_max_header_list_size` (validated in `1024..=MAX_FRAME_PAYLOAD`).
    ///
    /// Defaults to [`DEFAULT_MAX_GRPC_HEADER_LIST_BYTES`] (8 KiB). Both header
    /// blocks are reserved up to `h2`'s `4x` hard-abort (`GOAWAY`) ceiling in
    /// `max_request_bytes()`, and observed initial + trailing metadata is
    /// charged to `rx_bytes`.
    pub max_response_header_bytes: Option<u32>,
    /// Number of independent HTTP/2 channels in the client pool.
    pub connections: usize,
    /// Deterministic payload PRNG seed.
    pub seed: u64,
    /// Optional `tokio-tune` [`Profile`] and `[h2.<section>]` name used via
    /// `tokio-tune-tonic`.
    pub profile: Option<(Profile, String)>,
}

impl GrpcDriverConfig {
    /// Create a [`GrpcDriverConfig`] with sensible defaults.
    #[must_use]
    pub fn new(target_uri: impl Into<String>, method: impl Into<String>) -> Self {
        Self {
            name: "grpc-unary".to_owned(),
            target_uri: target_uri.into(),
            method: method.into(),
            payload: PayloadRange::new(256, 4096).expect("valid default range"),
            max_response_bytes: None,
            max_response_header_bytes: None,
            connections: 4,
            seed: 0x4752_5043_5F55_4E41,
            profile: None,
        }
    }
}

/// Open-loop unary gRPC (HTTP/2) workload driver using `tonic` /
/// `tokio-tune-tonic`.
pub struct GrpcDriver {
    name: String,
    method_uri: Uri,
    req_header_bytes: u64,
    payload: PayloadRange,
    max_response_bytes: usize,
    max_response_header_bytes: u32,
    seed: u64,
    channels: Vec<Channel>,
}

impl GrpcDriver {
    /// Validate configuration and pre-connect `connections` HTTP/2 channels.
    pub async fn connect(config: GrpcDriverConfig) -> Result<Self, Error> {
        if config.name.trim().is_empty() {
            return Err(Error::InvalidConfig {
                field: "grpc.name".to_owned(),
                reason: "name cannot be empty".to_owned(),
            });
        }
        if config.connections == 0 {
            return Err(Error::InvalidConfig {
                field: "grpc.connections".to_owned(),
                reason: "must be >= 1".to_owned(),
            });
        }
        if config.payload.max_bytes > MAX_FRAME_PAYLOAD {
            return Err(Error::InvalidConfig {
                field: "grpc.payload".to_owned(),
                reason: format!(
                    "max payload {} exceeds limit {}",
                    config.payload.max_bytes, MAX_FRAME_PAYLOAD
                ),
            });
        }
        let max_response_bytes = match config.max_response_bytes {
            Some(limit) if limit > MAX_FRAME_PAYLOAD => {
                return Err(Error::InvalidConfig {
                    field: "grpc.max_response_bytes".to_owned(),
                    reason: format!("max_response_bytes {limit} exceeds limit {MAX_FRAME_PAYLOAD}"),
                });
            }
            Some(limit) => limit,
            None => config.payload.max_bytes,
        };
        let max_response_header_bytes = match config.max_response_header_bytes {
            Some(limit)
                if limit < MIN_GRPC_HEADER_LIST_BYTES || (limit as usize) > MAX_FRAME_PAYLOAD =>
            {
                return Err(Error::InvalidConfig {
                    field: "grpc.max_response_header_bytes".to_owned(),
                    reason: format!(
                        "max_response_header_bytes {limit} must be in {MIN_GRPC_HEADER_LIST_BYTES}..={MAX_FRAME_PAYLOAD}"
                    ),
                });
            }
            Some(limit) => limit,
            None => DEFAULT_MAX_GRPC_HEADER_LIST_BYTES,
        };

        let normalized_method = normalize_grpc_method(&config.method)?;
        let method_uri: Uri = normalized_method
            .parse()
            .map_err(|e| Error::InvalidConfig {
                field: "grpc.method".to_owned(),
                reason: format!("invalid gRPC method path `{normalized_method}`: {e}"),
            })?;

        let parsed_uri: Uri = config.target_uri.parse().map_err(|e| Error::Driver {
            driver: "grpc",
            reason: format!("invalid target URI `{}`: {e}", config.target_uri),
        })?;
        let authority_len = match (parsed_uri.scheme_str(), parsed_uri.authority()) {
            (Some(scheme), Some(authority)) if scheme.eq_ignore_ascii_case("http") => {
                authority.as_str().len()
            }
            (Some(scheme), _) => {
                return Err(Error::InvalidConfig {
                    field: "grpc.target_uri".to_owned(),
                    reason: format!(
                        "unsupported scheme `{}`: GrpcDriver only supports plaintext `http://<host>` endpoints (TLS transport is not configured on tonic)",
                        scheme.to_ascii_lowercase()
                    ),
                });
            }
            (None, _) => {
                return Err(Error::InvalidConfig {
                    field: "grpc.target_uri".to_owned(),
                    reason: format!(
                        "target URI `{}` must specify an explicit `http://<host>` scheme and authority",
                        config.target_uri
                    ),
                });
            }
        };

        // RFC 9113 header-list size for outgoing unary gRPC request headers:
        // `:method: POST` (43), `:scheme: http` (43), `:authority: <auth>` (42 + auth),
        // `:path: <path>` (37 + path), `content-type: application/grpc` (60),
        // `te: trailers` (42), plus Tonic's channel `UserAgent` middleware header
        // `user-agent: tonic/<ver>` (10 + up to 16 bytes + 32 = 58, conservatively
        // covering `tonic/0.14.9` through multi-digit versions so normal RPCs never
        // underreport request metadata).
        const TONIC_USER_AGENT_HEADER_BYTES: u64 = 10 + 16 + 32;
        let req_header_bytes = 267u64
            .saturating_add(TONIC_USER_AGENT_HEADER_BYTES)
            .saturating_add(authority_len as u64)
            .saturating_add(method_uri.path().len() as u64);

        let base_ep = if let Some((ref profile, ref section)) = config.profile {
            let resolved = profile.resolve_for_current_host()?;
            let (ep, _) = tokio_tune_tonic::endpoint_from_resolved_with_warnings(
                &resolved,
                section,
                config.target_uri.clone(),
            )?;
            ep
        } else {
            Endpoint::from_shared(config.target_uri.clone())
                .map_err(|e| Error::Driver {
                    driver: "grpc",
                    reason: format!("invalid target URI `{}`: {e}", config.target_uri),
                })?
                .tcp_nodelay(true)
        }
        .http2_max_header_list_size(max_response_header_bytes);

        let mut channels = Vec::with_capacity(config.connections);
        for _ in 0..config.connections {
            let ch = base_ep.connect().await.map_err(|e| Error::Driver {
                driver: "grpc",
                reason: format!("connect to `{}`: {e}", config.target_uri),
            })?;
            channels.push(ch);
        }

        Ok(Self {
            name: config.name,
            method_uri,
            req_header_bytes,
            payload: config.payload,
            max_response_bytes,
            max_response_header_bytes,
            seed: config.seed,
            channels,
        })
    }

    fn max_header_block_abuse_bytes(&self) -> u64 {
        u64::from(self.max_response_header_bytes).saturating_mul(H2_HEADER_LIST_ABUSE_MULTIPLIER)
    }
}

/// RFC 9113 header-list size of Hyper's auto-inserted `content-length: <len>`
/// header for an exact-size `Full<Bytes>` request body (`14 + digits(len) + 32`).
fn content_length_header_bytes(body_len: usize) -> u64 {
    let digits = if body_len == 0 {
        1
    } else {
        (body_len.ilog10() as u64) + 1
    };
    46u64.saturating_add(digits)
}

impl Workload for GrpcDriver {
    fn name(&self) -> &str {
        &self.name
    }

    fn max_request_bytes(&self) -> Option<u64> {
        let max_framed = self.payload.max_bytes.saturating_add(5);
        let tx_max = self
            .req_header_bytes
            .saturating_add(content_length_header_bytes(max_framed))
            .saturating_add(max_framed as u64);
        // `Endpoint::http2_max_header_list_size` configures RFC 9113
        // `SETTINGS_MAX_HEADER_LIST_SIZE`, and `h2` hard-aborts (`GOAWAY`) any
        // initial or trailing header block exceeding `4x` that ceiling.
        let rx_meta_max = self.max_header_block_abuse_bytes().saturating_mul(2);
        let rx_max = rx_meta_max
            .saturating_add(5)
            .saturating_add(self.max_response_bytes as u64);
        Some(tx_max.saturating_add(rx_max))
    }

    fn execute(&self, seq: u64) -> Pin<Box<dyn Future<Output = RequestOutcome> + Send + '_>> {
        Box::pin(async move {
            let mut channel = self.channels[(seq as usize) % self.channels.len()].clone();
            let payload = self.payload.generate(self.seed, seq);
            let msg_len = match u32::try_from(payload.len()) {
                Ok(v) => v,
                Err(_) => return RequestOutcome::err(0, 0, "gRPC payload exceeds u32"),
            };

            let mut framed = BytesMut::with_capacity(5 + payload.len());
            framed.put_u8(0); // uncompressed flag
            framed.put_u32(msg_len);
            framed.put_slice(&payload);
            let framed_bytes = framed.freeze();
            let tx_bytes = self
                .req_header_bytes
                .saturating_add(content_length_header_bytes(framed_bytes.len()))
                .saturating_add(framed_bytes.len() as u64);

            let req = match Request::builder()
                .method(Method::POST)
                .uri(self.method_uri.clone())
                .header(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/grpc"),
                )
                .header(http::header::TE, HeaderValue::from_static("trailers"))
                .body(Body::new(Full::new(framed_bytes)))
            {
                Ok(r) => r,
                Err(e) => return RequestOutcome::err(0, 0, format!("build gRPC request: {e}")),
            };

            if let Err(e) = channel.ready().await {
                return RequestOutcome::err(0, 0, format!("gRPC channel not ready: {e}"));
            }
            let resp = match channel.call(req).await {
                Ok(r) => r,
                Err(e) => {
                    // Conservatively charge up to `h2`'s `4x` hard-abort ceiling because
                    // `h2` may abort after decoding an oversized initial HEADERS block.
                    return RequestOutcome::err(
                        tx_bytes,
                        self.max_header_block_abuse_bytes(),
                        format!("gRPC call failed: {e}"),
                    );
                }
            };

            let http_status = resp.status();
            let init_header_bytes =
                HTTP2_STATUS_PSEUDO_HEADER_BYTES.saturating_add(header_list_bytes(resp.headers()));
            let header_grpc_status = resp
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);

            let max_resp_frame = self.max_response_bytes.saturating_add(5);
            let collected = match Limited::new(resp.into_body(), max_resp_frame)
                .collect()
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    // Conservatively charge observed initial headers + worst-case
                    // `4x` trailing header block + body cap, covering both oversized
                    // DATA payloads and oversized trailing HEADERS rejected by `h2`.
                    return RequestOutcome::err(
                        tx_bytes,
                        init_header_bytes
                            .saturating_add(self.max_header_block_abuse_bytes())
                            .saturating_add(max_resp_frame as u64),
                        format!(
                            "gRPC response exceeded max_response_bytes ({}) or header/read failed: {e}",
                            self.max_response_bytes
                        ),
                    );
                }
            };
            let trailer_bytes = collected.trailers().map_or(0, header_list_bytes);
            let trailer_grpc_status = collected
                .trailers()
                .and_then(|t| t.get("grpc-status"))
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);

            let body = collected.to_bytes();
            let rx_bytes = init_header_bytes
                .saturating_add(trailer_bytes)
                .saturating_add(body.len() as u64);

            if http_status != StatusCode::OK {
                return RequestOutcome::err(
                    tx_bytes,
                    rx_bytes,
                    format!("unexpected HTTP status {http_status}"),
                );
            }
            let effective_grpc_status = trailer_grpc_status.or(header_grpc_status);
            match effective_grpc_status.as_deref() {
                Some("0") => {}
                Some(code) => {
                    return RequestOutcome::err(
                        tx_bytes,
                        rx_bytes,
                        format!("non-OK grpc-status={code}"),
                    );
                }
                None => {
                    return RequestOutcome::err(
                        tx_bytes,
                        rx_bytes,
                        "missing grpc-status header/trailer",
                    );
                }
            }
            // A unary gRPC response MUST carry exactly one 5-byte length-prefixed
            // message frame (even for google.protobuf.Empty: `[0, 0, 0, 0, 0]`).
            if body.len() < 5 {
                return RequestOutcome::err(
                    tx_bytes,
                    rx_bytes,
                    format!(
                        "missing or truncated gRPC unary response frame: expected >= 5 bytes, got {}",
                        body.len()
                    ),
                );
            }
            if body[0] > 1 {
                return RequestOutcome::err(
                    tx_bytes,
                    rx_bytes,
                    format!("invalid gRPC frame compression flag {}", body[0]),
                );
            }
            let resp_msg_len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
            if body.len() != 5 + resp_msg_len {
                return RequestOutcome::err(
                    tx_bytes,
                    rx_bytes,
                    format!(
                        "malformed gRPC unary response frame: header declared {resp_msg_len} bytes, got {}",
                        body.len() - 5
                    ),
                );
            }
            RequestOutcome::ok(tx_bytes, rx_bytes)
        })
    }
}

fn normalize_grpc_method(raw: &str) -> Result<String, Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(Error::InvalidConfig {
            field: "grpc.method".to_owned(),
            reason: format!("invalid gRPC method `{raw}`"),
        });
    }
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };
    let parts: Vec<&str> = with_slash.trim_start_matches('/').split('/').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(Error::InvalidConfig {
            field: "grpc.method".to_owned(),
            reason: format!("expected `<Service>/<Method>`, got `{raw}`"),
        });
    }
    Ok(with_slash)
}
