use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use http::{HeaderValue, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_stream::Stream;
use tokio_tune::{ByteSize, DurationSpec, EvaluatedValue, Profile, ResolvedExpr, ResolvedH2};
use tokio_tune_tonic::{
    Error, MAX_H2_WINDOW_SIZE, TonicWarning, apply_endpoint, apply_server, bind_tcp_incoming,
    build_server, configure_endpoint, configure_endpoint_from_resolved_with_warnings, endpoint,
    endpoint_from_resolved_with_warnings, http_connector, server,
    server_from_resolved_with_warnings, tcp_incoming,
};
use tonic::body::Body;
use tonic::server::NamedService;
use tower::{Service, ServiceExt};

/// Minimal Tonic gRPC service (no prost/codegen required) that echoes the
/// request body bytes with standard gRPC framing headers.
#[derive(Clone, Default)]
struct EchoGrpcService;

impl NamedService for EchoGrpcService {
    const NAME: &'static str = "tokio_tune.Echo";
}

impl Service<Request<Body>> for EchoGrpcService {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        Box::pin(async move {
            let bytes = req
                .into_body()
                .collect()
                .await
                .map(|collected| collected.to_bytes())
                .unwrap_or_default();
            let mut resp = Response::new(Body::new(Full::new(bytes)));
            resp.headers_mut().insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/grpc"),
            );
            resp.headers_mut()
                .insert("grpc-status", HeaderValue::from_static("0"));
            Ok(resp)
        })
    }
}

/// Wraps a Tonic `TcpIncoming` stream to record `TcpStream::nodelay()` on every
/// accepted socket before handing it to Tonic.
struct InspectingIncoming {
    inner: tonic::transport::server::TcpIncoming,
    observed_nodelay: Arc<Mutex<Vec<bool>>>,
}

impl Stream for InspectingIncoming {
    type Item = std::io::Result<tokio::net::TcpStream>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let next = Pin::new(&mut self.inner).poll_next(cx);
        if let Poll::Ready(Some(Ok(ref stream))) = next {
            let nodelay = stream.nodelay().expect("read accepted TCP_NODELAY");
            self.observed_nodelay.lock().unwrap().push(nodelay);
        }
        next
    }
}

#[test]
fn maps_all_h2_fields_warnings_and_validation_errors() {
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [network]
        target_rtt       = "80ms"
        target_bandwidth = "1Gbit"

        [h2.grpc_static]
        tcp_nodelay               = true
        adaptive_window           = false
        initial_stream_window     = "bdp"
        initial_connection_window = "bdp * 4"
        max_concurrent_streams    = 512
        max_frame_size            = "32KiB"
        keepalive_interval        = "20s"

        [h2.grpc_adaptive_warn]
        tcp_nodelay               = false
        adaptive_window           = true
        initial_stream_window     = "bdp"
        initial_connection_window = "bdp * 2"

        [h2.grpc_defaults]
        "#,
    )
    .expect("valid profile");

    let resolved = profile.resolve_for_current_host().expect("resolve");

    // 1. Static windows + all fields accepted on Server and Endpoint with zero warnings.
    let (_srv, srv_warns) =
        server_from_resolved_with_warnings(&resolved, "grpc_static").expect("server");
    assert!(srv_warns.is_empty());

    let (ep, ep_warns) =
        endpoint_from_resolved_with_warnings(&resolved, "grpc_static", "http://127.0.0.1:50051")
            .expect("endpoint");
    assert!(ep_warns.is_empty());
    assert!(ep.get_tcp_nodelay());

    // 2. adaptive_window = true alongside static windows emits a warning and lets adaptive win.
    let (_adapt_srv, adapt_srv_warns) =
        server_from_resolved_with_warnings(&resolved, "grpc_adaptive_warn").expect("adaptive srv");
    assert_eq!(
        adapt_srv_warns,
        vec![TonicWarning::AdaptiveWindowOverridesStaticWindows {
            section: "grpc_adaptive_warn".to_owned(),
        }]
    );
    assert!(adapt_srv_warns[0].to_string().contains("adaptive_window"));

    let (adapt_ep, adapt_ep_warns) = endpoint_from_resolved_with_warnings(
        &resolved,
        "grpc_adaptive_warn",
        "http://127.0.0.1:50051",
    )
    .expect("adaptive ep");
    assert_eq!(adapt_ep_warns, adapt_srv_warns);
    assert!(!adapt_ep.get_tcp_nodelay());

    // 3. Empty section preserves Tonic defaults (tcp_nodelay = true).
    let (def_ep, def_warns) =
        endpoint_from_resolved_with_warnings(&resolved, "grpc_defaults", "http://127.0.0.1:50051")
            .expect("defaults");
    assert!(def_warns.is_empty());
    assert!(def_ep.get_tcp_nodelay());

    // 4. Convenience functions + error paths.
    assert!(server(&profile, "grpc_static").is_ok());
    assert!(server(&profile, "grpc_adaptive_warn").is_ok());
    assert!(endpoint(&profile, "grpc_static", "http://127.0.0.1:50051").is_ok());
    assert!(http_connector(&profile, "grpc_static").is_ok());
    assert!(matches!(
        server(&profile, "missing"),
        Err(Error::UnknownSection { .. })
    ));
    assert!(matches!(
        endpoint(&profile, "grpc_static", "not a valid uri :::"),
        Err(Error::InvalidEndpoint { .. })
    ));

    // 5. Defensive bounds checks on manually constructed ResolvedH2.
    let zero_expr = ResolvedExpr {
        expr: "0".to_owned(),
        value: EvaluatedValue {
            raw: 0,
            effective: 0,
            clamped: false,
        },
    };
    let huge_expr = ResolvedExpr {
        expr: "huge".to_owned(),
        value: EvaluatedValue {
            raw: u64::from(MAX_H2_WINDOW_SIZE) + 1,
            effective: u64::from(MAX_H2_WINDOW_SIZE) + 1,
            clamped: false,
        },
    };
    let base_h2 = ResolvedH2 {
        tcp_nodelay: None,
        adaptive_window: None,
        initial_stream_window: None,
        initial_connection_window: None,
        max_concurrent_streams: None,
        max_frame_size: None,
        keepalive_interval: None,
        matched_rules: Vec::new(),
    };

    let mut bad = base_h2.clone();
    bad.initial_stream_window = Some(zero_expr.clone());
    assert!(matches!(
        build_server("bad", &bad),
        Err(Error::InvalidSetting { .. })
    ));

    bad.initial_stream_window = Some(huge_expr.clone());
    assert!(matches!(
        build_server("bad", &bad),
        Err(Error::InvalidSetting { .. })
    ));

    bad.initial_stream_window = None;
    bad.initial_connection_window = Some(huge_expr);
    assert!(matches!(
        build_server("bad", &bad),
        Err(Error::InvalidSetting { .. })
    ));

    bad.initial_connection_window = None;
    bad.max_concurrent_streams = Some(0);
    assert!(matches!(
        build_server("bad", &bad),
        Err(Error::InvalidSetting { .. })
    ));

    bad.max_concurrent_streams = None;
    bad.max_frame_size = Some(ByteSize::from_bytes(1024));
    assert!(matches!(
        build_server("bad", &bad),
        Err(Error::InvalidSetting { .. })
    ));

    bad.max_frame_size = None;
    bad.keepalive_interval = Some(DurationSpec::new(Duration::ZERO));
    assert!(matches!(
        build_server("bad", &bad),
        Err(Error::InvalidSetting { .. })
    ));

    // Also verify apply_server and apply_endpoint work on existing builders.
    let (srv2, warns2) =
        apply_server(tonic::transport::Server::builder(), "ok", &base_h2).expect("apply_server");
    assert!(warns2.is_empty());
    let _ = srv2;
    let (ep2, ep_warns2) = apply_endpoint(
        tonic::transport::Endpoint::from_static("http://127.0.0.1:50051"),
        "ok",
        &base_h2,
    )
    .expect("apply_endpoint");
    assert!(ep_warns2.is_empty());
    assert!(ep2.get_tcp_nodelay());
}

async fn run_grpc_roundtrip(profile: &Profile, section: &str, expected_nodelay: bool) {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("local addr");

    let server_nodelay_log = Arc::new(Mutex::new(Vec::new()));
    let incoming = InspectingIncoming {
        inner: tcp_incoming(profile, section, listener).expect("tcp_incoming"),
        observed_nodelay: Arc::clone(&server_nodelay_log),
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let mut srv_builder = server(profile, section).expect("server builder");
    let server_task = tokio::spawn(async move {
        srv_builder
            .add_service(EchoGrpcService)
            .serve_with_incoming_shutdown(incoming, async {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("grpc server run");
    });

    let uri_str = format!("http://{addr}");
    let ep = endpoint(profile, section, uri_str.clone()).expect("endpoint");
    assert_eq!(ep.get_tcp_nodelay(), expected_nodelay);

    let client_nodelay_log = Arc::new(Mutex::new(Vec::new()));
    let connector_log = Arc::clone(&client_nodelay_log);
    let mut base_http = http_connector(profile, section).expect("http_connector");
    let inspecting_connector = tower::service_fn(move |uri: Uri| {
        let fut = base_http.call(uri);
        let log = Arc::clone(&connector_log);
        async move {
            let io = fut.await?;
            let nodelay = io.inner().nodelay()?;
            log.lock().unwrap().push(nodelay);
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(io)
        }
    });

    let channel = ep
        .connect_with_connector(inspecting_connector)
        .await
        .expect("connect grpc channel");

    let payload = b"hello-tonic-tune".to_vec();
    let req = Request::builder()
        .method(http::Method::POST)
        .uri("/tokio_tune.Echo/Ping")
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .body(Body::new(Full::new(payload.clone().into())))
        .expect("build request");

    let resp = channel.oneshot(req).await.expect("grpc call");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), payload.as_slice());

    assert_eq!(
        *server_nodelay_log.lock().unwrap(),
        vec![expected_nodelay],
        "server accepted TcpStream::nodelay() must match profile ({section})"
    );
    assert_eq!(
        *client_nodelay_log.lock().unwrap(),
        vec![expected_nodelay],
        "client connected TcpStream::nodelay() must match profile ({section})"
    );

    let _ = shutdown_tx.send(());
    server_task.await.expect("join server task");
}

#[tokio::test]
async fn loopback_grpc_roundtrip_verifies_tcp_nodelay_true_and_false() {
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [network]
        target_rtt       = "20ms"
        target_bandwidth = "100Mbit"

        [h2.nodelay_on]
        tcp_nodelay               = true
        adaptive_window           = false
        initial_stream_window     = "bdp"
        initial_connection_window = "bdp * 2"
        max_concurrent_streams    = 128
        max_frame_size            = "32KiB"
        keepalive_interval        = "5s"

        [h2.nodelay_off]
        tcp_nodelay               = false
        adaptive_window           = true
        keepalive_interval        = "5s"
        "#,
    )
    .expect("valid profile");

    run_grpc_roundtrip(&profile, "nodelay_on", true).await;
    run_grpc_roundtrip(&profile, "nodelay_off", false).await;

    // Also verify bind_tcp_incoming + default Endpoint::connect() end-to-end.
    let incoming = bind_tcp_incoming(
        &profile,
        "nodelay_on",
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .expect("bind_tcp_incoming");
    let addr = incoming.local_addr().expect("bound addr");
    let server_nodelay = Arc::new(Mutex::new(Vec::new()));
    let wrapped = InspectingIncoming {
        inner: incoming,
        observed_nodelay: Arc::clone(&server_nodelay),
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let mut srv = server(&profile, "nodelay_on").expect("server");
    let task = tokio::spawn(async move {
        srv.add_service(EchoGrpcService)
            .serve_with_incoming_shutdown(wrapped, async {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("serve");
    });

    let channel = endpoint(&profile, "nodelay_on", format!("http://{addr}"))
        .expect("endpoint")
        .connect()
        .await
        .expect("default connect");
    let req = Request::builder()
        .method(http::Method::POST)
        .uri("/tokio_tune.Echo/Ping")
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .body(Body::new(Full::new(bytes::Bytes::from_static(
            b"default-connect",
        ))))
        .unwrap();
    let resp = channel.oneshot(req).await.expect("call");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"default-connect");
    assert_eq!(*server_nodelay.lock().unwrap(), vec![true]);

    let _ = shutdown_tx.send(());
    task.await.unwrap();
}

/// Read one HTTP/2 frame `(frame_type, flags, payload)` from an async stream.
async fn read_h2_frame(stream: &mut tokio::net::TcpStream) -> (u8, u8, Vec<u8>) {
    use tokio::io::AsyncReadExt;

    let mut hdr = [0u8; 9];
    stream.read_exact(&mut hdr).await.expect("read h2 header");
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let frame_type = hdr[3];
    let flags = hdr[4];
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .expect("read h2 payload");
    (frame_type, flags, payload)
}

fn parse_h2_settings(payload: &[u8]) -> std::collections::BTreeMap<u16, u32> {
    let (chunks, rem) = payload.as_chunks::<6>();
    assert!(rem.is_empty(), "SETTINGS payload must be multiple of 6");
    chunks
        .iter()
        .map(|chunk| {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            (id, val)
        })
        .collect()
}

#[tokio::test]
async fn wire_http2_settings_match_profile_on_server_and_client() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [network]
        target_rtt       = "20ms"
        target_bandwidth = "100Mbit"

        [h2.wire_static]
        tcp_nodelay               = true
        adaptive_window           = false
        initial_stream_window     = "bdp"
        initial_connection_window = "bdp * 2"
        max_concurrent_streams    = 321
        max_frame_size            = "32KiB"
        keepalive_interval        = "10s"

        [h2.wire_adaptive]
        adaptive_window           = true
        initial_stream_window     = "bdp"
        initial_connection_window = "bdp * 2"
        "#,
    )
    .expect("valid profile");

    // 1. Verify Tonic Server advertises exact SETTINGS + connection WINDOW_UPDATE on the wire.
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let mut srv = server(&profile, "wire_static").unwrap();
    let incoming = tcp_incoming(&profile, "wire_static", listener).unwrap();
    let srv_task = tokio::spawn(async move {
        let _ = srv
            .add_service(EchoGrpcService)
            .serve_with_incoming_shutdown(incoming, async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let mut raw_cli = tokio::net::TcpStream::connect(addr).await.unwrap();
    // Send client HTTP/2 connection preface + empty SETTINGS frame.
    raw_cli
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .unwrap();

    let (ft1, _flags1, payload1) = read_h2_frame(&mut raw_cli).await;
    assert_eq!(ft1, 0x04, "first server frame must be SETTINGS");
    let srv_settings = parse_h2_settings(&payload1);
    assert_eq!(srv_settings.get(&0x03), Some(&321)); // SETTINGS_MAX_CONCURRENT_STREAMS
    assert_eq!(srv_settings.get(&0x04), Some(&250_000)); // SETTINGS_INITIAL_WINDOW_SIZE (bdp = 250_000)
    assert_eq!(srv_settings.get(&0x05), Some(&32_768)); // SETTINGS_MAX_FRAME_SIZE (32KiB)

    // Skip any SETTINGS ACK (type 0x04, flag 0x01) before the connection WINDOW_UPDATE
    // increasing 65,535 -> 500,000 (bdp * 2).
    let (ft2, payload2) = loop {
        let (ft, flags, payload) = read_h2_frame(&mut raw_cli).await;
        if ft == 0x04 && (flags & 0x01) != 0 {
            continue;
        }
        break (ft, payload);
    };
    assert_eq!(ft2, 0x08, "next non-ACK server frame must be WINDOW_UPDATE");
    let wu = u32::from_be_bytes(payload2[..4].try_into().unwrap()) & 0x7fff_ffff;
    assert_eq!(wu, 500_000 - 65_535);

    drop(raw_cli);
    let _ = shutdown_tx.send(());
    srv_task.await.unwrap();

    // 2. Verify Tonic Client Endpoint advertises exact SETTINGS + connection WINDOW_UPDATE on the wire.
    let raw_srv_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let raw_srv_addr = raw_srv_listener.local_addr().unwrap();

    let raw_srv_task = tokio::spawn(async move {
        let (mut sock, _) = raw_srv_listener.accept().await.unwrap();
        let mut preface = [0u8; 24];
        sock.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let (ft1, _, p1) = read_h2_frame(&mut sock).await;
        assert_eq!(ft1, 0x04, "first client frame must be SETTINGS");
        let settings = parse_h2_settings(&p1);
        let (ft2, _, p2) = read_h2_frame(&mut sock).await;
        assert_eq!(ft2, 0x08, "second client frame must be WINDOW_UPDATE");
        let wu = u32::from_be_bytes(p2[..4].try_into().unwrap()) & 0x7fff_ffff;
        // Send empty server SETTINGS + ACK so client handshake finishes cleanly.
        let _ = sock
            .write_all(b"\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x04\x01\x00\x00\x00\x00")
            .await;
        (settings, wu)
    });

    let _ch = endpoint(&profile, "wire_static", format!("http://{raw_srv_addr}"))
        .unwrap()
        .connect()
        .await
        .expect("client connects to raw h2 peer");
    let (cli_settings, cli_wu) = raw_srv_task.await.unwrap();
    assert_eq!(cli_settings.get(&0x04), Some(&250_000));
    assert_eq!(cli_settings.get(&0x05), Some(&32_768));
    assert_eq!(cli_wu, 500_000 - 65_535);

    // 3. Verify adaptive_window = true resets static windows to spec default (65,535) on server.
    let adapt_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let adapt_addr = adapt_listener.local_addr().unwrap();
    let (adapt_tx, adapt_rx) = oneshot::channel::<()>();
    let mut adapt_srv = server(&profile, "wire_adaptive").unwrap();
    let adapt_inc = tcp_incoming(&profile, "wire_adaptive", adapt_listener).unwrap();
    let adapt_task = tokio::spawn(async move {
        let _ = adapt_srv
            .add_service(EchoGrpcService)
            .serve_with_incoming_shutdown(adapt_inc, async {
                let _ = adapt_rx.await;
            })
            .await;
    });
    let mut raw_cli2 = tokio::net::TcpStream::connect(adapt_addr).await.unwrap();
    raw_cli2
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    let (ft, _, p) = read_h2_frame(&mut raw_cli2).await;
    assert_eq!(ft, 0x04);
    let adapt_settings = parse_h2_settings(&p);
    assert_eq!(adapt_settings.get(&0x04), Some(&65_535));
    drop(raw_cli2);
    let _ = adapt_tx.send(());
    adapt_task.await.unwrap();
}

#[test]
fn endpoint_restricts_destinations_to_plaintext_http_and_unix_while_preserving_caller_endpoints() {
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2
        [h2.grpc]
        tcp_nodelay = false
        "#,
    )
    .expect("valid profile");

    for (uri, expected_scheme) in [
        ("https://example.com:443", "https"),
        ("HTTPS://example.com:443", "https"),
        ("grpcs://localhost:443", "grpcs"),
        ("ftp://localhost:21", "ftp"),
        ("/service", "<none>"),
        ("localhost:50051", "<none>"),
    ] {
        let err = endpoint(&profile, "grpc", uri)
            .expect_err(&format!("destination `{uri}` must be rejected"));
        assert!(
            matches!(err, Error::UnsupportedScheme { ref scheme, .. } if scheme == expected_scheme),
            "unexpected error for {uri}: {err:?}"
        );
    }
    for invalid_uri in ["http:/no-host", "http:///no-host"] {
        assert!(matches!(
            endpoint(&profile, "grpc", invalid_uri),
            Err(Error::InvalidEndpoint { .. })
        ));
    }

    // Unix domain sockets and plaintext HTTP (with host authority) stay accepted.
    assert!(endpoint(&profile, "grpc", "unix:///tmp/tokio-tune-test.sock").is_ok());
    assert!(endpoint(&profile, "grpc", "unix:/tmp/tokio-tune-test.sock").is_ok());
    assert!(endpoint(&profile, "grpc", "http://127.0.0.1:50051").is_ok());
    assert!(endpoint(&profile, "grpc", "HTTP://127.0.0.1:50051").is_ok());

    // Caller-constructed https:// endpoints work via configure_endpoint / apply_endpoint.
    let resolved = profile.resolve_for_current_host().unwrap();
    let https_ep = tonic::transport::Endpoint::from_static("https://example.com:443");
    let configured = configure_endpoint(&profile, "grpc", https_ep.clone()).unwrap();
    assert!(!configured.get_tcp_nodelay());
    assert_eq!(configured.uri().scheme_str(), Some("https"));

    let (configured2, warns) =
        configure_endpoint_from_resolved_with_warnings(&resolved, "grpc", https_ep).unwrap();
    assert!(warns.is_empty());
    assert!(!configured2.get_tcp_nodelay());
}

#[tokio::test]
async fn apply_server_and_endpoint_override_or_preserve_existing_adaptive_window() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [network]
        target_rtt       = "20ms"
        target_bandwidth = "100Mbit"

        # Static windows configured, adaptive_window omitted: must override an existing
        # adaptive Server/Endpoint so static windows actually take effect.
        [h2.static_only]
        initial_stream_window     = "bdp"
        initial_connection_window = "bdp * 2"

        # No flow-control settings configured: must preserve existing adaptive setting.
        [h2.no_flow_control]
        tcp_nodelay = true
        "#,
    )
    .expect("valid profile");

    let resolved = profile.resolve_for_current_host().unwrap();
    let static_h2 = &resolved.h2["static_only"];
    let no_fc_h2 = &resolved.h2["no_flow_control"];

    // 1. apply_server(existing_adaptive, static_only) -> SETTINGS_INITIAL_WINDOW_SIZE == 250_000.
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let existing_adaptive_srv =
        tonic::transport::Server::builder().http2_adaptive_window(Some(true));
    let (mut srv, warns) = apply_server(existing_adaptive_srv, "static_only", static_h2).unwrap();
    assert!(warns.is_empty());
    let inc = tcp_incoming(&profile, "static_only", listener).unwrap();
    let srv_task = tokio::spawn(async move {
        let _ = srv
            .add_service(EchoGrpcService)
            .serve_with_incoming_shutdown(inc, async {
                let _ = rx.await;
            })
            .await;
    });

    let mut raw_cli = tokio::net::TcpStream::connect(addr).await.unwrap();
    raw_cli
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    let (ft, _, payload) = read_h2_frame(&mut raw_cli).await;
    assert_eq!(ft, 0x04);
    let settings = parse_h2_settings(&payload);
    assert_eq!(settings.get(&0x04), Some(&250_000));
    let (ft2, payload2) = loop {
        let (ft, flags, p) = read_h2_frame(&mut raw_cli).await;
        if ft == 0x04 && (flags & 0x01) != 0 {
            continue;
        }
        break (ft, p);
    };
    assert_eq!(ft2, 0x08);
    let wu = u32::from_be_bytes(payload2[..4].try_into().unwrap()) & 0x7fff_ffff;
    assert_eq!(wu, 500_000 - 65_535);
    drop(raw_cli);
    let _ = tx.send(());
    srv_task.await.unwrap();

    // 2. apply_endpoint(existing_adaptive, static_only) -> client SETTINGS == 250_000 + WU.
    let raw_srv_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let raw_srv_addr = raw_srv_listener.local_addr().unwrap();
    let raw_srv_task = tokio::spawn(async move {
        let (mut sock, _) = raw_srv_listener.accept().await.unwrap();
        let mut preface = [0u8; 24];
        sock.read_exact(&mut preface).await.unwrap();
        let (ft1, _, p1) = read_h2_frame(&mut sock).await;
        assert_eq!(ft1, 0x04);
        let settings = parse_h2_settings(&p1);
        let (ft2, _, p2) = read_h2_frame(&mut sock).await;
        assert_eq!(ft2, 0x08);
        let wu = u32::from_be_bytes(p2[..4].try_into().unwrap()) & 0x7fff_ffff;
        let _ = sock
            .write_all(b"\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x04\x01\x00\x00\x00\x00")
            .await;
        (settings, wu)
    });

    let existing_adaptive_ep =
        tonic::transport::Endpoint::from_shared(format!("http://{raw_srv_addr}"))
            .unwrap()
            .http2_adaptive_window(true);
    let (ep, ep_warns) = apply_endpoint(existing_adaptive_ep, "static_only", static_h2).unwrap();
    assert!(ep_warns.is_empty());
    let _ch = ep.connect().await.expect("connect");
    let (cli_settings, cli_wu) = raw_srv_task.await.unwrap();
    assert_eq!(cli_settings.get(&0x04), Some(&250_000));
    assert_eq!(cli_wu, 500_000 - 65_535);

    // 3. apply_server(existing_adaptive, no_flow_control) -> preserves adaptive (65_535).
    let pres_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let pres_addr = pres_listener.local_addr().unwrap();
    let (ptx, prx) = oneshot::channel::<()>();
    let existing_adaptive_srv2 =
        tonic::transport::Server::builder().http2_adaptive_window(Some(true));
    let (mut pres_srv, pwarns) =
        apply_server(existing_adaptive_srv2, "no_flow_control", no_fc_h2).unwrap();
    assert!(pwarns.is_empty());
    let pres_inc = tcp_incoming(&profile, "no_flow_control", pres_listener).unwrap();
    let pres_task = tokio::spawn(async move {
        let _ = pres_srv
            .add_service(EchoGrpcService)
            .serve_with_incoming_shutdown(pres_inc, async {
                let _ = prx.await;
            })
            .await;
    });
    let mut raw_cli2 = tokio::net::TcpStream::connect(pres_addr).await.unwrap();
    raw_cli2
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    let (pft, _, pp) = read_h2_frame(&mut raw_cli2).await;
    assert_eq!(pft, 0x04);
    assert_eq!(parse_h2_settings(&pp).get(&0x04), Some(&65_535));
    drop(raw_cli2);
    let _ = ptx.send(());
    pres_task.await.unwrap();
}
