//! QUIC (`quinn`) bidirectional stream RPC workload driver.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::sync::{Mutex, Semaphore};
use tokio_tune::Profile;

use crate::Error;
use crate::drivers::MAX_FRAME_PAYLOAD;
use crate::payload::PayloadRange;
use crate::scheduler::{RequestOutcome, Workload};

/// Default ALPN protocol identifier spoken by [`QuinnDriver`] and
/// `examples/ref-server`.
pub const REF_QUIC_ALPN: &[u8] = b"tokio-tune-ref-v1";

/// Configuration for [`QuinnDriver`].
#[derive(Debug, Clone)]
pub struct QuinnDriverConfig {
    /// Workload identifier (default `"quic-rpc"`).
    pub name: String,
    /// Remote QUIC server UDP socket address.
    pub target: SocketAddr,
    /// TLS SNI / certificate verification server name (e.g. `"localhost"`).
    pub server_name: String,
    /// PEM-encoded CA or self-signed server certificate(s) trusted by the client.
    pub ca_cert_pem: Vec<u8>,
    /// ALPN protocol bytes (default [`REF_QUIC_ALPN`]).
    pub alpn: Vec<u8>,
    /// Request payload size range (`1KiB..64KiB`, §11).
    pub payload: PayloadRange,
    /// Explicit enforced upper bound on response payload bytes (excluding the
    /// 4-byte length header; validated `<= MAX_FRAME_PAYLOAD`).
    ///
    /// Defaults to `payload.max_bytes`. Oversized responses are aborted via
    /// QUIC `STOP_SENDING` before reading the payload so application-layer
    /// `--max-bytes` reservations strictly bound reported application transfer
    /// (excluding QUIC/TLS/UDP packet overhead and retransmissions).
    pub max_response_bytes: Option<usize>,
    /// Number of persistent QUIC connections in the client pool.
    pub connections: usize,
    /// Maximum concurrent bidirectional streams permitted per connection
    /// (`streams_per_conn`, §11).
    pub streams_per_conn: usize,
    /// Deterministic payload PRNG seed.
    pub seed: u64,
    /// Optional `tokio-tune` [`Profile`] and `[quinn.<section>]` name used to
    /// configure client [`quinn::TransportConfig`] and [`quinn::EndpointConfig`].
    pub profile: Option<(Profile, String)>,
}

impl QuinnDriverConfig {
    /// Create a [`QuinnDriverConfig`] with defaults targeting `target`.
    #[must_use]
    pub fn new(target: SocketAddr, server_name: impl Into<String>, ca_cert_pem: Vec<u8>) -> Self {
        Self {
            name: "quic-rpc".to_owned(),
            target,
            server_name: server_name.into(),
            ca_cert_pem,
            alpn: REF_QUIC_ALPN.to_vec(),
            payload: PayloadRange::new(1024, 65_536).expect("valid default range"),
            max_response_bytes: None,
            connections: 4,
            streams_per_conn: 8,
            seed: 0x5155_4943_5F52_5043,
            profile: None,
        }
    }
}

struct QuinnSlot {
    conn: Mutex<quinn::Connection>,
    streams: Arc<Semaphore>,
}

/// Open-loop QUIC bidirectional stream echo/RPC driver.
pub struct QuinnDriver {
    name: String,
    endpoint: quinn::Endpoint,
    target: SocketAddr,
    server_name: String,
    payload: PayloadRange,
    max_response_bytes: usize,
    seed: u64,
    slots: Vec<Arc<QuinnSlot>>,
}

impl QuinnDriver {
    /// Build TLS/QUIC client configuration and pre-establish `connections`
    /// QUIC connections to `config.target`.
    pub async fn connect(config: QuinnDriverConfig) -> Result<Self, Error> {
        if config.name.trim().is_empty() {
            return Err(Error::InvalidConfig {
                field: "quinn.name".to_owned(),
                reason: "name cannot be empty".to_owned(),
            });
        }
        if config.connections == 0 {
            return Err(Error::InvalidConfig {
                field: "quinn.connections".to_owned(),
                reason: "must be >= 1".to_owned(),
            });
        }
        if config.streams_per_conn == 0 {
            return Err(Error::InvalidConfig {
                field: "quinn.streams_per_conn".to_owned(),
                reason: "must be >= 1".to_owned(),
            });
        }
        if config.payload.max_bytes > MAX_FRAME_PAYLOAD {
            return Err(Error::InvalidConfig {
                field: "quinn.payload".to_owned(),
                reason: format!(
                    "max payload {} exceeds protocol limit {}",
                    config.payload.max_bytes, MAX_FRAME_PAYLOAD
                ),
            });
        }
        let max_response_bytes = match config.max_response_bytes {
            Some(limit) if limit > MAX_FRAME_PAYLOAD => {
                return Err(Error::InvalidConfig {
                    field: "quinn.max_response_bytes".to_owned(),
                    reason: format!(
                        "max_response_bytes {limit} exceeds protocol limit {MAX_FRAME_PAYLOAD}"
                    ),
                });
            }
            Some(limit) => limit,
            None => config.payload.max_bytes,
        };
        if config.server_name.trim().is_empty() {
            return Err(Error::InvalidConfig {
                field: "quinn.server_name".to_owned(),
                reason: "server_name cannot be empty".to_owned(),
            });
        }

        let quic_tls = build_client_tls(&config.ca_cert_pem, &config.alpn)?;

        let (client_cfg, endpoint_cfg) = if let Some((ref profile, ref section)) = config.profile {
            let resolved = profile.resolve_for_current_host()?;
            let (cc, _) = tokio_tune_quinn::client_config_from_resolved_with_warnings(
                &resolved, section, quic_tls,
            )?;
            let (ec, _) =
                tokio_tune_quinn::endpoint_config_from_resolved_with_warnings(&resolved, section)?;
            (cc, ec)
        } else {
            (
                quinn::ClientConfig::new(quic_tls),
                quinn::EndpointConfig::default(),
            )
        };

        let bind_addr = if config.target.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let udp = std::net::UdpSocket::bind(bind_addr).map_err(|source| Error::Io {
            op: "bind client UDP socket",
            source,
        })?;
        let runtime = quinn::default_runtime().ok_or_else(|| Error::Driver {
            driver: "quinn",
            reason: "no active Tokio runtime for quinn endpoint".to_owned(),
        })?;
        let mut endpoint =
            quinn::Endpoint::new(endpoint_cfg, None, udp, runtime).map_err(|e| Error::Driver {
                driver: "quinn",
                reason: format!("create client endpoint: {e}"),
            })?;
        endpoint.set_default_client_config(client_cfg);

        let mut slots = Vec::with_capacity(config.connections);
        for _ in 0..config.connections {
            let conn = establish_connection(&endpoint, config.target, &config.server_name).await?;
            slots.push(Arc::new(QuinnSlot {
                conn: Mutex::new(conn),
                streams: Arc::new(Semaphore::new(config.streams_per_conn)),
            }));
        }

        Ok(Self {
            name: config.name,
            endpoint,
            target: config.target,
            server_name: config.server_name,
            payload: config.payload,
            max_response_bytes,
            seed: config.seed,
            slots,
        })
    }

    /// Gracefully close all pooled QUIC connections.
    pub async fn close(&self) {
        for slot in &self.slots {
            let conn = slot.conn.lock().await;
            conn.close(0u32.into(), b"loadgen done");
        }
        self.endpoint.wait_idle().await;
    }

    async fn get_connection(&self, slot: &QuinnSlot) -> Result<quinn::Connection, Error> {
        let mut guard = slot.conn.lock().await;
        if guard.close_reason().is_none() {
            return Ok(guard.clone());
        }
        let fresh = establish_connection(&self.endpoint, self.target, &self.server_name).await?;
        *guard = fresh.clone();
        Ok(fresh)
    }
}

impl Workload for QuinnDriver {
    fn name(&self) -> &str {
        &self.name
    }

    fn max_request_bytes(&self) -> Option<u64> {
        let tx_max = 4u64.saturating_add(self.payload.max_bytes as u64);
        let rx_max = 4u64.saturating_add(self.max_response_bytes as u64);
        Some(tx_max.saturating_add(rx_max).saturating_add(256))
    }

    fn execute(&self, seq: u64) -> Pin<Box<dyn Future<Output = RequestOutcome> + Send + '_>> {
        Box::pin(async move {
            let slot = &self.slots[(seq as usize) % self.slots.len()];
            let Ok(_stream_permit) = slot.streams.acquire().await else {
                return RequestOutcome::err(0, 0, "quinn stream semaphore closed");
            };
            let conn = match self.get_connection(slot).await {
                Ok(c) => c,
                Err(e) => return RequestOutcome::err(0, 0, e.to_string()),
            };

            let payload = self.payload.generate(self.seed, seq);
            let req_len = payload.len();
            let len_hdr = match u32::try_from(req_len) {
                Ok(v) => v.to_be_bytes(),
                Err(_) => return RequestOutcome::err(0, 0, "payload exceeds u32 length"),
            };

            let (mut send, mut recv) = match conn.open_bi().await {
                Ok(pair) => pair,
                Err(e) => return RequestOutcome::err(0, 0, format!("open_bi failed: {e}")),
            };

            let mut tx_bytes = 0u64;
            match write_tracked(&mut send, &len_hdr).await {
                Ok(n) => tx_bytes = tx_bytes.saturating_add(n),
                Err((n, e)) => {
                    tx_bytes = tx_bytes.saturating_add(n);
                    return RequestOutcome::err(
                        tx_bytes,
                        0,
                        format!("write length header failed after {tx_bytes}B: {e}"),
                    );
                }
            }
            match write_tracked(&mut send, &payload).await {
                Ok(n) => tx_bytes = tx_bytes.saturating_add(n),
                Err((n, e)) => {
                    tx_bytes = tx_bytes.saturating_add(n);
                    return RequestOutcome::err(
                        tx_bytes,
                        0,
                        format!("write payload failed after {tx_bytes}B: {e}"),
                    );
                }
            }
            if let Err(e) = send.finish() {
                return RequestOutcome::err(tx_bytes, 0, format!("finish stream failed: {e}"));
            }

            let mut resp_hdr = [0u8; 4];
            if let Err(e) = recv.read_exact(&mut resp_hdr).await {
                return RequestOutcome::err(
                    tx_bytes,
                    4,
                    format!("read response header failed: {e}"),
                );
            }
            let resp_len = u32::from_be_bytes(resp_hdr) as usize;
            if resp_len > self.max_response_bytes {
                let _ = recv.stop(0u32.into());
                return RequestOutcome::err(
                    tx_bytes,
                    4,
                    format!(
                        "response frame {resp_len} exceeds max_response_bytes {}",
                        self.max_response_bytes
                    ),
                );
            }
            let mut resp_buf = vec![0u8; resp_len];
            if let Err(e) = recv.read_exact(&mut resp_buf).await {
                return RequestOutcome::err(
                    tx_bytes,
                    4 + resp_len as u64,
                    format!("read response payload failed: {e}"),
                );
            }
            let rx_bytes = 4 + resp_len as u64;
            if resp_len != req_len || resp_buf.as_slice() != payload.as_ref() {
                return RequestOutcome::err(
                    tx_bytes,
                    rx_bytes,
                    format!("echo payload mismatch: sent {req_len} bytes, got {resp_len} bytes"),
                );
            }
            RequestOutcome::ok(tx_bytes, rx_bytes)
        })
    }
}

async fn write_tracked(
    send: &mut quinn::SendStream,
    mut data: &[u8],
) -> Result<u64, (u64, quinn::WriteError)> {
    let mut written = 0u64;
    while !data.is_empty() {
        match send.write(data).await {
            Ok(0) => return Err((written, quinn::WriteError::ClosedStream)),
            Ok(n) => {
                written = written.saturating_add(n as u64);
                data = &data[n..];
            }
            Err(e) => return Err((written, e)),
        }
    }
    Ok(written)
}

async fn establish_connection(
    endpoint: &quinn::Endpoint,
    target: SocketAddr,
    server_name: &str,
) -> Result<quinn::Connection, Error> {
    let connecting = endpoint
        .connect(target, server_name)
        .map_err(|e| Error::Driver {
            driver: "quinn",
            reason: format!("connect to {target} ({server_name}): {e}"),
        })?;
    connecting.await.map_err(|e| Error::Driver {
        driver: "quinn",
        reason: format!("QUIC handshake with {target} ({server_name}): {e}"),
    })
}

fn build_client_tls(ca_cert_pem: &[u8], alpn: &[u8]) -> Result<Arc<QuicClientConfig>, Error> {
    let mut roots = rustls::RootCertStore::empty();
    let mut added = 0usize;
    for item in CertificateDer::pem_slice_iter(ca_cert_pem) {
        let cert = item.map_err(|e| Error::Tls(format!("invalid CA PEM certificate: {e}")))?;
        roots
            .add(cert)
            .map_err(|e| Error::Tls(format!("rejected CA certificate: {e}")))?;
        added += 1;
    }
    if added == 0 {
        return Err(Error::Tls(
            "ca_cert_pem contained no valid PEM certificates".to_owned(),
        ));
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::Tls(format!("configure TLS 1.3: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    if !alpn.is_empty() {
        tls.alpn_protocols = vec![alpn.to_vec()];
    }
    let quic_tls = QuicClientConfig::try_from(tls)
        .map_err(|e| Error::Tls(format!("convert rustls config to QuicClientConfig: {e}")))?;
    Ok(Arc::new(quic_tls))
}
