//! Minimal multi-protocol reference service (`QUIC`, `gRPC`, `HTTP/1.1`, plus
//! `tokio-tune-probe`) configured through `tokio-tune` profiles for integration
//! testing and CI harness self-validation (`docs/task-plan.md` P2.2).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio_tune::Profile;
use tokio_tune_hyper::{TcpAcceptor, http1_server_from_resolved};
use tokio_tune_probe::{Probe, ProbeServer, SocketKind};
use tokio_tune_quinn::{
    bind_udp_sockets_verified, endpoint_config_from_resolved_with_warnings,
    server_config_from_resolved_with_warnings,
};
use tokio_tune_tonic::{server_from_resolved_with_warnings, tcp_incoming};
use tonic::body::Body;
use tonic::server::NamedService;
use tower::Service;

/// Default ALPN spoken by the reference QUIC service (matches `tokio-tune-loadgen`).
pub const REF_QUIC_ALPN: &[u8] = b"tokio-tune-ref-v1";

/// Maximum request/response payload accepted by the reference server (16 MiB).
pub const MAX_REF_PAYLOAD: usize = 16 * 1024 * 1024;

/// Default embedded `tokio-tune` v2 profile used when neither `--profile` nor
/// `TOKIO_TUNE_PROFILE` is provided.
pub const DEFAULT_REF_PROFILE_TOML: &str = r#"
schema_version = 2

[network]
target_rtt       = "20ms"
target_bandwidth = "100Mbit"

[runtime.main]
flavor                 = "multi_thread"
worker_threads         = "cgroup"
event_interval         = 61
global_queue_interval  = "auto"
max_io_events_per_tick = 1024

[socket.quic_public]
recv_buffer = "256KiB"
send_buffer = "256KiB"
reuse_port  = false

[quinn.public]
socket                      = "quic_public"
endpoints                   = 1
congestion                  = "bbr"
initial_rtt                 = "20ms"
receive_window              = "bdp * 2"
stream_receive_window       = "bdp"
send_window                 = "bdp * 2"
max_concurrent_bidi_streams = 256
initial_mtu                 = 1200
mtu_discovery               = true
keep_alive_interval         = "10s"
max_idle_timeout            = "30s"

[h2.grpc]
tcp_nodelay               = true
adaptive_window           = false
initial_stream_window     = "bdp"
initial_connection_window = "bdp * 4"
max_concurrent_streams    = 512
max_frame_size            = "16KiB"
keepalive_interval        = "20s"

[http1.rest]
tcp_nodelay  = true
max_buf_size = "400KiB"
"#;

/// Errors returned by the reference server.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Core `tokio-tune` error.
    #[error(transparent)]
    Tune(#[from] tokio_tune::Error),

    /// Quinn adapter error.
    #[error(transparent)]
    QuinnAdapter(#[from] tokio_tune_quinn::Error),

    /// Tonic adapter error.
    #[error(transparent)]
    TonicAdapter(#[from] tokio_tune_tonic::Error),

    /// Hyper adapter error.
    #[error(transparent)]
    HyperAdapter(#[from] tokio_tune_hyper::Error),

    /// Probe error.
    #[error(transparent)]
    Probe(#[from] tokio_tune_probe::Error),

    /// Conflicting server configuration against the resolved profile.
    #[error("configuration conflict: {0}")]
    ConfigConflict(String),

    /// TLS certificate generation or parsing error.
    #[error("TLS setup error: {0}")]
    Tls(String),

    /// I/O error.
    #[error("I/O error during {op}: {source}")]
    Io {
        /// Failing operation.
        op: &'static str,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
}

/// Configuration for [`RefServerHandle::start`].
#[derive(Debug, Clone)]
pub struct RefServerConfig {
    /// Bind address for the QUIC UDP endpoint.
    pub quic_addr: SocketAddr,
    /// Bind address for the Tonic gRPC (HTTP/2) TCP listener.
    pub grpc_addr: SocketAddr,
    /// Bind address for the Hyper HTTP/1.1 TCP listener.
    pub http_addr: SocketAddr,
    /// Optional loopback TCP address for the `tokio-tune-probe` endpoint.
    pub probe_tcp: Option<SocketAddr>,
    /// Optional Unix domain socket path for the `tokio-tune-probe` endpoint.
    pub probe_unix: Option<PathBuf>,
    /// `tokio-tune` profile applied to sockets, QUIC, gRPC, and HTTP/1.1.
    pub profile: Profile,
    /// Optional PEM certificate file path (if omitted, generates an ephemeral
    /// self-signed certificate for `tls_sans`).
    pub tls_cert_pem: Option<PathBuf>,
    /// Optional PEM private key file path (required when `tls_cert_pem` is set).
    pub tls_key_pem: Option<PathBuf>,
    /// Optional path where the active server certificate PEM is written so
    /// clients (`tokio-tune-loadgen --ca-cert`) can verify TLS cleanly.
    pub write_ca_cert: Option<PathBuf>,
    /// Subject Alternative Names included when generating a self-signed cert.
    pub tls_sans: Vec<String>,
    /// Optional JSON file written with bound addresses once all listeners are
    /// ready.
    pub ready_file: Option<PathBuf>,
    /// Optional `[quinn.<name>]` section name (default `"public"`).
    pub quinn_section: String,
    /// Optional explicit `[socket.<name>]` section override for QUIC UDP.
    ///
    /// Defaults to `None`, which uses the socket referenced by
    /// `[quinn.<quinn_section>].socket`. If set to `Some(sec)` while
    /// `[quinn.<quinn_section>].socket` names a different section, startup
    /// fails with [`Error::ConfigConflict`].
    pub quic_socket_section: Option<String>,
    /// Optional `[h2.<name>]` section name (default `"grpc"`).
    pub grpc_section: String,
    /// Optional `[http1.<name>]` section name (default `"rest"`).
    pub http1_section: String,
}

impl RefServerConfig {
    /// Build a loopback test configuration binding ephemeral `:0` ports on
    /// `127.0.0.1` with [`DEFAULT_REF_PROFILE_TOML`].
    #[must_use]
    pub fn ephemeral_loopback() -> Self {
        let lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        Self {
            quic_addr: lo,
            grpc_addr: lo,
            http_addr: lo,
            probe_tcp: Some(lo),
            probe_unix: None,
            profile: Profile::from_toml_str(DEFAULT_REF_PROFILE_TOML)
                .expect("built-in default reference profile is valid"),
            tls_cert_pem: None,
            tls_key_pem: None,
            write_ca_cert: None,
            tls_sans: vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
            ready_file: None,
            quinn_section: "public".to_owned(),
            quic_socket_section: None,
            grpc_section: "grpc".to_owned(),
            http1_section: "rest".to_owned(),
        }
    }
}

/// Bound addresses written to `--ready-file` once all listeners are accepting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyInfo {
    /// Bound QUIC UDP address.
    pub quic_addr: SocketAddr,
    /// Number of active QUIC UDP endpoint shards (`[quinn.<name>].endpoints`).
    pub quic_endpoints: usize,
    /// Bound gRPC (HTTP/2) TCP address.
    pub grpc_addr: SocketAddr,
    /// Bound HTTP/1.1 TCP address.
    pub http_addr: SocketAddr,
    /// Bound probe TCP address, if enabled.
    pub probe_tcp_addr: Option<SocketAddr>,
    /// Bound probe Unix socket path, if enabled.
    pub probe_unix_path: Option<PathBuf>,
}

/// Running multi-protocol reference server handle.
pub struct RefServerHandle {
    ready: ReadyInfo,
    ca_cert_pem: Vec<u8>,
    probe: Probe,
    quic_endpoints: Vec<quinn::Endpoint>,
    probe_tcp_server: Option<ProbeServer>,
    probe_unix_server: Option<ProbeServer>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl RefServerHandle {
    /// Start the QUIC, gRPC, HTTP/1.1, and optional probe servers on the
    /// current Tokio runtime.
    pub async fn start(config: RefServerConfig) -> Result<Self, Error> {
        let resolved = config.profile.resolve_for_current_host()?;
        let probe = Probe::current();

        // 1. TLS certificate material (self-signed or loaded from PEM).
        let (quic_tls, ca_cert_pem) = load_or_generate_tls(
            config.tls_cert_pem.as_deref(),
            config.tls_key_pem.as_deref(),
            &config.tls_sans,
        )?;
        if let Some(ref ca_out) = config.write_ca_cert {
            std::fs::write(ca_out, &ca_cert_pem).map_err(|source| Error::Io {
                op: "write CA cert PEM",
                source,
            })?;
        }

        // 2. QUIC endpoint shard(s) configured via tokio-tune + tokio-tune-quinn.
        let resolved_quinn = resolved.quinn.get(&config.quinn_section).ok_or_else(|| {
            tokio_tune_quinn::Error::UnknownSection {
                name: config.quinn_section.clone(),
            }
        })?;
        if let Some(ref requested_sock) = config.quic_socket_section {
            match resolved_quinn.socket.as_deref() {
                Some(profile_sock) if profile_sock != requested_sock => {
                    return Err(Error::ConfigConflict(format!(
                        "quic_socket_section `{requested_sock}` conflicts with quinn.{}.socket = `{profile_sock}`",
                        config.quinn_section
                    )));
                }
                None => {
                    return Err(Error::ConfigConflict(format!(
                        "quic_socket_section `{requested_sock}` was specified, but quinn.{} has no `socket` field",
                        config.quinn_section
                    )));
                }
                Some(_) => {}
            }
        }

        let bound_udp =
            bind_udp_sockets_verified(&resolved, &config.quinn_section, config.quic_addr)?;
        let quic_addr = bound_udp
            .sockets
            .first()
            .ok_or_else(|| Error::ConfigConflict("no QUIC UDP sockets bound".to_owned()))?
            .socket
            .local_addr()
            .map_err(|source| Error::Io {
                op: "read QUIC local_addr",
                source,
            })?;

        let (quic_srv_cfg, _) =
            server_config_from_resolved_with_warnings(&resolved, &config.quinn_section, quic_tls)?;
        let (quic_ep_cfg, _) =
            endpoint_config_from_resolved_with_warnings(&resolved, &config.quinn_section)?;
        let quic_runtime = quinn::default_runtime().ok_or_else(|| Error::Io {
            op: "resolve quinn tokio runtime",
            source: std::io::Error::other("no active Tokio runtime"),
        })?;

        let mut quic_endpoints = Vec::with_capacity(bound_udp.sockets.len());
        for (idx, shard) in bound_udp.sockets.into_iter().enumerate() {
            if idx == 0 {
                probe.record_verification(SocketKind::Udp, &shard.verification);
            } else {
                let mut shard_verif = shard.verification;
                shard_verif.section = format!("{}#{idx}", shard_verif.section);
                probe.record_verification(SocketKind::Udp, &shard_verif);
            }
            let ep = quinn::Endpoint::new(
                quic_ep_cfg.clone(),
                Some(quic_srv_cfg.clone()),
                shard.socket,
                Arc::clone(&quic_runtime),
            )
            .map_err(|source| Error::Io {
                op: "create QUIC server endpoint",
                source,
            })?;
            quic_endpoints.push(ep);
        }

        // 3. Tonic gRPC (HTTP/2) server configured via tokio-tune-tonic.
        let grpc_listener = tokio::net::TcpListener::bind(config.grpc_addr)
            .await
            .map_err(|source| Error::Io {
                op: "bind gRPC TCP listener",
                source,
            })?;
        let grpc_addr = grpc_listener.local_addr().map_err(|source| Error::Io {
            op: "read gRPC local_addr",
            source,
        })?;
        let _ = probe.inspect_and_record_tokio_tcp_listener(
            &config.grpc_section,
            &grpc_listener,
            None,
            None,
        );
        let grpc_incoming = tcp_incoming(&config.profile, &config.grpc_section, grpc_listener)?;
        let (mut grpc_builder, _) =
            server_from_resolved_with_warnings(&resolved, &config.grpc_section)?;

        // 4. Hyper HTTP/1.1 server configured via tokio-tune-hyper.
        let http_acceptor =
            TcpAcceptor::bind_http1(&config.profile, &config.http1_section, config.http_addr)
                .await?;
        let http_addr = http_acceptor.local_addr().map_err(|source| Error::Io {
            op: "read HTTP/1.1 local_addr",
            source,
        })?;
        let _ = probe.inspect_and_record_tokio_tcp_listener(
            &config.http1_section,
            http_acceptor.listener(),
            None,
            None,
        );
        let http1_builder = http1_server_from_resolved(&resolved, &config.http1_section)?;

        // 5. Optional local probe servers (loopback TCP and/or Unix socket).
        let (probe_tcp_server, probe_tcp_addr) = match config.probe_tcp {
            Some(addr) => {
                let srv = ProbeServer::bind_tcp(addr, probe.clone()).await?;
                let bound = srv.local_addr();
                (Some(srv), bound)
            }
            None => (None, None),
        };
        #[cfg(unix)]
        let (probe_unix_server, probe_unix_path) = match config.probe_unix {
            Some(ref path) => {
                let srv = ProbeServer::bind_unix(path, probe.clone())?;
                let bound = srv.unix_path().map(std::path::Path::to_path_buf);
                (Some(srv), bound)
            }
            None => (None, None),
        };
        #[cfg(not(unix))]
        let (probe_unix_server, probe_unix_path): (Option<ProbeServer>, Option<PathBuf>) =
            (None, None);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::with_capacity(quic_endpoints.len() + 2);

        // Spawn one QUIC accept loop per bound endpoint shard.
        for ep in &quic_endpoints {
            let ep = ep.clone();
            let mut rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                let mut conn_tasks = JoinSet::new();
                loop {
                    while conn_tasks.try_join_next().is_some() {}
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut rx) => break,
                        incoming = ep.accept() => {
                            let Some(incoming) = incoming else {
                                break;
                            };
                            conn_tasks.spawn(handle_quic_connection(incoming));
                        }
                    }
                }
                let _ = tokio::time::timeout(Duration::from_millis(500), async {
                    while conn_tasks.join_next().await.is_some() {}
                })
                .await;
                conn_tasks.abort_all();
                while conn_tasks.join_next().await.is_some() {}
            }));
        }

        // Spawn Tonic gRPC server loop (serves both `/api.V1/*` and `/tokio_tune.Ref/*`).
        {
            let mut rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                let router = grpc_builder
                    .add_service(ApiV1EchoService)
                    .add_service(RefEchoService);
                let _ = router
                    .serve_with_incoming_shutdown(grpc_incoming, async move {
                        wait_shutdown(&mut rx).await;
                    })
                    .await;
            }));
        }

        // Spawn Hyper HTTP/1.1 accept loop with tracked connection shutdown.
        {
            let mut rx = shutdown_rx.clone();
            let http1_builder = Arc::new(http1_builder);
            tasks.push(tokio::spawn(async move {
                let mut conn_tasks = JoinSet::new();
                loop {
                    while conn_tasks.try_join_next().is_some() {}
                    tokio::select! {
                        biased;
                        _ = wait_shutdown(&mut rx) => break,
                        accepted = http_acceptor.accept() => {
                            let Ok((stream, _peer)) = accepted else {
                                continue;
                            };
                            let builder = Arc::clone(&http1_builder);
                            let mut conn_rx = rx.clone();
                            conn_tasks.spawn(async move {
                                let io = TokioIo::new(stream);
                                let mut conn = std::pin::pin!(
                                    builder.serve_connection(io, service_fn(handle_http1))
                                );
                                tokio::select! {
                                    biased;
                                    _ = wait_shutdown(&mut conn_rx) => {
                                        conn.as_mut().graceful_shutdown();
                                        let _ = tokio::time::timeout(
                                            Duration::from_millis(500),
                                            conn,
                                        )
                                        .await;
                                    }
                                    _ = &mut conn => {}
                                }
                            });
                        }
                    }
                }
                let _ = tokio::time::timeout(Duration::from_millis(750), async {
                    while conn_tasks.join_next().await.is_some() {}
                })
                .await;
                conn_tasks.abort_all();
                while conn_tasks.join_next().await.is_some() {}
            }));
        }

        let ready = ReadyInfo {
            quic_addr,
            quic_endpoints: quic_endpoints.len(),
            grpc_addr,
            http_addr,
            probe_tcp_addr,
            probe_unix_path,
        };
        if let Some(ref ready_path) = config.ready_file {
            let json = serde_json::to_string_pretty(&ready).map_err(|e| Error::Io {
                op: "serialize ready info",
                source: std::io::Error::other(e),
            })?;
            std::fs::write(ready_path, format!("{json}\n")).map_err(|source| Error::Io {
                op: "write ready file",
                source,
            })?;
        }

        Ok(Self {
            ready,
            ca_cert_pem,
            probe,
            quic_endpoints,
            probe_tcp_server,
            probe_unix_server,
            shutdown_tx,
            tasks,
        })
    }

    /// Bound socket addresses of all active listeners.
    #[must_use]
    pub const fn ready_info(&self) -> &ReadyInfo {
        &self.ready
    }

    /// PEM-encoded certificate that clients can pass as `--ca-cert` for QUIC
    /// TLS verification.
    #[must_use]
    pub fn ca_cert_pem(&self) -> &[u8] {
        &self.ca_cert_pem
    }

    /// Handle to the in-process [`Probe`] for direct snapshot inspection.
    #[must_use]
    pub const fn probe(&self) -> &Probe {
        &self.probe
    }

    /// Gracefully shut down all listeners and background server tasks.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        for ep in &self.quic_endpoints {
            ep.close(0u32.into(), b"server shutdown");
        }
        if let Some(srv) = self.probe_tcp_server.take() {
            srv.shutdown().await;
        }
        if let Some(srv) = self.probe_unix_server.take() {
            srv.shutdown().await;
        }
        for handle in self.tasks.drain(..) {
            let _ = handle.await;
        }
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|&v| v).await;
}

async fn handle_quic_connection(incoming: quinn::Incoming) {
    let Ok(conn) = incoming.await else {
        return;
    };
    loop {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            break;
        };
        tokio::spawn(async move {
            let mut hdr = [0u8; 4];
            if recv.read_exact(&mut hdr).await.is_err() {
                return;
            }
            let len = u32::from_be_bytes(hdr) as usize;
            if len > MAX_REF_PAYLOAD {
                return;
            }
            let mut buf = vec![0u8; len];
            if recv.read_exact(&mut buf).await.is_err() {
                return;
            }
            if send.write_all(&hdr).await.is_err() {
                return;
            }
            if send.write_all(&buf).await.is_err() {
                return;
            }
            let _ = send.finish();
        });
    }
}

/// Echo gRPC service registered under `/api.V1/*` (matches `docs/design.md` §11).
#[derive(Clone, Default)]
struct ApiV1EchoService;

impl NamedService for ApiV1EchoService {
    const NAME: &'static str = "api.V1";
}

impl Service<Request<Body>> for ApiV1EchoService {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        Box::pin(echo_grpc_request(req))
    }
}

/// Echo gRPC service registered under `/tokio_tune.Ref/*`.
#[derive(Clone, Default)]
struct RefEchoService;

impl NamedService for RefEchoService {
    const NAME: &'static str = "tokio_tune.Ref";
}

impl Service<Request<Body>> for RefEchoService {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        Box::pin(echo_grpc_request(req))
    }
}

async fn echo_grpc_request(req: Request<Body>) -> Result<Response<Body>, Infallible> {
    let body_res = Limited::new(req.into_body(), MAX_REF_PAYLOAD + 5)
        .collect()
        .await;
    match body_res {
        Ok(collected) => {
            let bytes = collected.to_bytes();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", HeaderValue::from_static("0"));
            let body = Full::new(bytes)
                .map_err(|never| -> std::io::Error { match never {} })
                .with_trailers(std::future::ready(Some(Ok(trailers))));
            let mut resp = Response::new(Body::new(body));
            resp.headers_mut().insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/grpc"),
            );
            Ok(resp)
        }
        Err(_) => {
            let mut resp = Response::new(Body::empty());
            resp.headers_mut().insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/grpc"),
            );
            // Trailers-only error response (gRPC code 8 = RESOURCE_EXHAUSTED).
            resp.headers_mut()
                .insert("grpc-status", HeaderValue::from_static("8"));
            Ok(resp)
        }
    }
}

async fn handle_http1(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);

    match (method, path.as_str()) {
        (Method::GET, "/healthz") => Ok(Response::new(Full::new(Bytes::from_static(b"ok")))),
        (Method::GET, p) if p.starts_with("/items/") || p == "/" => {
            let resp_len = query
                .as_deref()
                .and_then(parse_bytes_query)
                .unwrap_or(1024)
                .min(MAX_REF_PAYLOAD);
            let mut body = vec![b'x'; resp_len];
            let id_bytes = p.as_bytes();
            let copy_len = id_bytes.len().min(body.len());
            body[..copy_len].copy_from_slice(&id_bytes[..copy_len]);
            Ok(Response::new(Full::new(Bytes::from(body))))
        }
        (Method::POST, _) => {
            let collected = Limited::new(req.into_body(), MAX_REF_PAYLOAD)
                .collect()
                .await;
            match collected {
                Ok(c) => Ok(Response::new(Full::new(c.to_bytes()))),
                Err(_) => {
                    let mut resp =
                        Response::new(Full::new(Bytes::from_static(b"payload exceeds limit")));
                    *resp.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                    Ok(resp)
                }
            }
        }
        _ => {
            let mut resp = Response::new(Full::new(Bytes::from_static(b"not found")));
            *resp.status_mut() = StatusCode::NOT_FOUND;
            Ok(resp)
        }
    }
}

fn parse_bytes_query(query: &str) -> Option<usize> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "bytes"
        {
            return v.parse::<usize>().ok();
        }
    }
    None
}

fn load_or_generate_tls(
    cert_path: Option<&std::path::Path>,
    key_path: Option<&std::path::Path>,
    sans: &[String],
) -> Result<(Arc<QuicServerConfig>, Vec<u8>), Error> {
    let (certs, key, ca_pem) = match (cert_path, key_path) {
        (Some(cp), Some(kp)) => {
            let cert_pem = std::fs::read(cp).map_err(|source| Error::Io {
                op: "read TLS certificate PEM",
                source,
            })?;
            let key_pem = std::fs::read(kp).map_err(|source| Error::Io {
                op: "read TLS private key PEM",
                source,
            })?;
            let mut certs = Vec::new();
            for item in CertificateDer::pem_slice_iter(&cert_pem) {
                certs.push(item.map_err(|e| Error::Tls(format!("invalid cert PEM: {e}")))?);
            }
            if certs.is_empty() {
                return Err(Error::Tls("cert PEM contained no certificates".to_owned()));
            }
            let key = PrivateKeyDer::from_pem_slice(&key_pem)
                .map_err(|e| Error::Tls(format!("invalid private key PEM: {e}")))?;
            (certs, key, cert_pem)
        }
        (None, None) => {
            let san_list = if sans.is_empty() {
                vec!["localhost".to_owned(), "127.0.0.1".to_owned()]
            } else {
                sans.to_vec()
            };
            let certified = rcgen::generate_simple_self_signed(san_list)
                .map_err(|e| Error::Tls(format!("generate self-signed cert: {e}")))?;
            let cert_pem = certified.cert.pem().into_bytes();
            let cert_der: CertificateDer<'static> = certified.cert.der().clone();
            let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                certified.signing_key.serialize_der(),
            ));
            (vec![cert_der], key_der, cert_pem)
        }
        _ => {
            return Err(Error::Tls(
                "both --tls-cert and --tls-key must be provided together".to_owned(),
            ));
        }
    };

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::Tls(format!("configure TLS 1.3: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| Error::Tls(format!("load server cert/key: {e}")))?;
    server_tls.alpn_protocols = vec![REF_QUIC_ALPN.to_vec()];

    let quic_tls = QuicServerConfig::try_from(server_tls)
        .map_err(|e| Error::Tls(format!("convert rustls config to QuicServerConfig: {e}")))?;
    Ok((Arc::new(quic_tls), ca_pem))
}
