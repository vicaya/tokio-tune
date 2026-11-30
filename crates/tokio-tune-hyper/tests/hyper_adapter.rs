use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioExecutor;
use tokio::net::TcpListener;
use tokio_tune::{
    ByteSize, DurationSpec, EvaluatedValue, Profile, ResolvedExpr, ResolvedH2, ResolvedHttp1,
};
use tokio_tune_hyper::{
    Error, HyperWarning, MAX_H2_WINDOW_SIZE, TcpAcceptor, TcpConnector, build_http1_client,
    build_http1_server, build_http2_client, build_http2_server, http1, http1_client,
    http1_client_from_resolved, http1_server, http1_server_from_resolved, http2, http2_client,
    http2_client_from_resolved_with_warnings, http2_server,
    http2_server_from_resolved_with_warnings,
};
use tower_service::Service;

async fn echo_service(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let body = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();
    Ok(Response::new(Full::new(body)))
}

#[test]
fn maps_http1_and_h2_fields_warnings_and_validation_errors() {
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [network]
        target_rtt       = "80ms"
        target_bandwidth = "1Gbit"

        [http1.rest]
        tcp_nodelay  = true
        max_buf_size = "400KiB"

        [http1.rest_defaults]

        [h2.api_static]
        tcp_nodelay               = true
        adaptive_window           = false
        initial_stream_window     = "bdp"
        initial_connection_window = "bdp * 4"
        max_concurrent_streams    = 512
        max_frame_size            = "32KiB"
        keepalive_interval        = "20s"

        [h2.api_adaptive_warn]
        tcp_nodelay               = false
        adaptive_window           = true
        initial_stream_window     = "bdp"
        initial_connection_window = "bdp * 2"
        "#,
    )
    .expect("valid profile");

    let resolved = profile.resolve_for_current_host().expect("resolve");

    // 1. HTTP/1 server and client builders.
    let h1_srv = http1_server_from_resolved(&resolved, "rest").expect("http1 server");
    let h1_srv_dbg = format!("{h1_srv:?}");
    assert!(h1_srv_dbg.contains("max_buf_size: Some(409600)"));

    let h1_cli = http1_client_from_resolved(&resolved, "rest").expect("http1 client");
    let h1_cli_dbg = format!("{h1_cli:?}");
    assert!(h1_cli_dbg.contains("max_buf_size: Some(409600)"));

    assert!(http1(&profile, "rest").is_ok());
    assert!(http1_server(&profile, "rest_defaults").is_ok());
    assert!(http1_client(&profile, "rest").is_ok());

    // 2. HTTP/2 static server and client builders.
    let (h2_srv, srv_warns) =
        http2_server_from_resolved_with_warnings(&resolved, "api_static").expect("h2 server");
    assert!(srv_warns.is_empty());
    let h2_srv_dbg = format!("{h2_srv:?}");
    assert!(h2_srv_dbg.contains("adaptive_window: false"));
    assert!(h2_srv_dbg.contains("initial_stream_window_size: 10000000"));
    assert!(h2_srv_dbg.contains("initial_conn_window_size: 40000000"));
    assert!(h2_srv_dbg.contains("max_concurrent_streams: Some(512)"));
    assert!(h2_srv_dbg.contains("max_frame_size: 32768"));
    assert!(h2_srv_dbg.contains("keep_alive_interval: Some(20s)"));

    let (h2_cli, cli_warns) =
        http2_client_from_resolved_with_warnings(&resolved, "api_static").expect("h2 client");
    assert!(cli_warns.is_empty());
    let h2_cli_dbg = format!("{h2_cli:?}");
    assert!(h2_cli_dbg.contains("adaptive_window: false"));
    assert!(h2_cli_dbg.contains("initial_stream_window_size: 10000000"));
    assert!(h2_cli_dbg.contains("initial_conn_window_size: 40000000"));
    assert!(h2_cli_dbg.contains("max_concurrent_streams: Some(512)"));
    assert!(h2_cli_dbg.contains("max_frame_size: Some(32768)"));
    assert!(h2_cli_dbg.contains("keep_alive_interval: Some(20s)"));

    // 3. HTTP/2 adaptive_window = true alongside static windows emits warning and resets to spec window.
    let (adapt_srv, adapt_srv_warns) =
        http2_server_from_resolved_with_warnings(&resolved, "api_adaptive_warn")
            .expect("adapt srv");
    assert_eq!(
        adapt_srv_warns,
        vec![HyperWarning::AdaptiveWindowOverridesStaticWindows {
            section: "api_adaptive_warn".to_owned(),
        }]
    );
    assert!(adapt_srv_warns[0].to_string().contains("adaptive_window"));
    let adapt_srv_dbg = format!("{adapt_srv:?}");
    assert!(adapt_srv_dbg.contains("adaptive_window: true"));
    assert!(adapt_srv_dbg.contains("initial_stream_window_size: 65535"));
    assert!(adapt_srv_dbg.contains("initial_conn_window_size: 65535"));

    let (adapt_cli, adapt_cli_warns) =
        http2_client_from_resolved_with_warnings(&resolved, "api_adaptive_warn")
            .expect("adapt cli");
    assert_eq!(adapt_cli_warns, adapt_srv_warns);
    assert!(format!("{adapt_cli:?}").contains("adaptive_window: true"));

    assert!(http2(&profile, "api_static").is_ok());
    assert!(http2_server(&profile, "api_adaptive_warn").is_ok());
    assert!(http2_client(&profile, "api_static").is_ok());
    assert!(http2_client(&profile, "api_adaptive_warn").is_ok());

    // 4. Unknown sections.
    assert!(matches!(
        http1(&profile, "missing"),
        Err(Error::UnknownSection { kind: "http1", .. })
    ));
    assert!(matches!(
        http2(&profile, "missing"),
        Err(Error::UnknownSection { kind: "h2", .. })
    ));

    // 5. Defensive bounds checks on manually constructed ResolvedHttp1 and ResolvedH2.
    let bad_h1 = ResolvedHttp1 {
        tcp_nodelay: None,
        max_buf_size: Some(ByteSize::from_bytes(4096)),
        matched_rules: Vec::new(),
    };
    assert!(matches!(
        build_http1_server("bad", &bad_h1),
        Err(Error::InvalidSetting { .. })
    ));
    assert!(matches!(
        build_http1_client("bad", &bad_h1),
        Err(Error::InvalidSetting { .. })
    ));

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
    let mut bad_h2 = ResolvedH2 {
        tcp_nodelay: None,
        adaptive_window: None,
        initial_stream_window: Some(zero_expr),
        initial_connection_window: None,
        max_concurrent_streams: None,
        max_frame_size: None,
        keepalive_interval: None,
        matched_rules: Vec::new(),
    };
    assert!(matches!(
        build_http2_server(TokioExecutor::new(), "bad", &bad_h2),
        Err(Error::InvalidSetting { .. })
    ));

    bad_h2.initial_stream_window = Some(huge_expr.clone());
    assert!(matches!(
        build_http2_client(TokioExecutor::new(), "bad", &bad_h2),
        Err(Error::InvalidSetting { .. })
    ));

    bad_h2.initial_stream_window = None;
    bad_h2.initial_connection_window = Some(huge_expr);
    assert!(matches!(
        build_http2_server(TokioExecutor::new(), "bad", &bad_h2),
        Err(Error::InvalidSetting { .. })
    ));

    bad_h2.initial_connection_window = None;
    bad_h2.max_concurrent_streams = Some(0);
    assert!(matches!(
        build_http2_server(TokioExecutor::new(), "bad", &bad_h2),
        Err(Error::InvalidSetting { .. })
    ));

    bad_h2.max_concurrent_streams = None;
    bad_h2.max_frame_size = Some(ByteSize::from_bytes(1024));
    assert!(matches!(
        build_http2_server(TokioExecutor::new(), "bad", &bad_h2),
        Err(Error::InvalidSetting { .. })
    ));

    bad_h2.max_frame_size = None;
    bad_h2.keepalive_interval = Some(DurationSpec::new(Duration::ZERO));
    assert!(matches!(
        build_http2_server(TokioExecutor::new(), "bad", &bad_h2),
        Err(Error::InvalidSetting { .. })
    ));
}

async fn run_http1_roundtrip(profile: &Profile, section: &str, expected_nodelay: bool) {
    let acceptor = TcpAcceptor::bind_http1(
        profile,
        section,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .await
    .expect("bind_http1");
    assert_eq!(acceptor.tcp_nodelay(), Some(expected_nodelay));
    let addr = acceptor.local_addr().expect("local_addr");
    assert_eq!(acceptor.listener().local_addr().unwrap(), addr);

    let srv_builder = http1(profile, section).expect("http1 server builder");
    let server_task = tokio::spawn(async move {
        let (io, _peer) = acceptor.accept_io().await.expect("accept_io");
        let observed_server_nodelay = io.inner().nodelay().expect("read server nodelay");
        srv_builder
            .serve_connection(io, service_fn(echo_service))
            .await
            .expect("serve http1");
        observed_server_nodelay
    });

    let connector = TcpConnector::from_http1(profile, section).expect("TcpConnector::from_http1");
    assert_eq!(connector.tcp_nodelay(), Some(expected_nodelay));
    let client_io = connector.connect_io(addr).await.expect("connect_io");
    let observed_client_nodelay = client_io.inner().nodelay().expect("read client nodelay");

    let (mut sender, conn) = http1_client(profile, section)
        .expect("http1 client builder")
        .handshake::<_, Full<Bytes>>(client_io)
        .await
        .expect("http1 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(http::Method::POST)
        .uri("/echo")
        .header(http::header::HOST, "localhost")
        .body(Full::new(Bytes::from_static(b"hello-http1-tune")))
        .expect("build http1 request");
    let resp = sender.send_request(req).await.expect("send http1 request");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"hello-http1-tune");

    drop(sender);
    conn_task.await.unwrap();
    let observed_server_nodelay = server_task.await.unwrap();

    assert_eq!(
        observed_server_nodelay, expected_nodelay,
        "HTTP/1 server accepted TcpStream::nodelay() must match profile ({section})"
    );
    assert_eq!(
        observed_client_nodelay, expected_nodelay,
        "HTTP/1 client connected TcpStream::nodelay() must match profile ({section})"
    );
}

#[tokio::test]
async fn loopback_http1_roundtrip_verifies_tcp_nodelay_on_server_and_client() {
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [http1.nodelay_on]
        tcp_nodelay  = true
        max_buf_size = "64KiB"

        [http1.nodelay_off]
        tcp_nodelay  = false
        max_buf_size = "32KiB"
        "#,
    )
    .expect("valid profile");

    run_http1_roundtrip(&profile, "nodelay_on", true).await;
    run_http1_roundtrip(&profile, "nodelay_off", false).await;

    // Also verify TcpConnector::http_connector() applies set_nodelay on hyper-util HttpConnector,
    // and TcpAcceptor::from_http1 wraps an existing TcpListener cleanly.
    for (section, expected) in [("nodelay_on", true), ("nodelay_off", false)] {
        let raw_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let acceptor = TcpAcceptor::from_http1(&profile, section, raw_listener).unwrap();
        let addr = acceptor.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let (stream, _) = acceptor.accept().await.unwrap();
            let nodelay = stream.nodelay().unwrap();
            let _inner_listener = acceptor.into_inner();
            nodelay
        });

        let mut http_conn = TcpConnector::from_http1(&profile, section)
            .unwrap()
            .http_connector();
        let uri: Uri = format!("http://{addr}").parse().unwrap();
        let client_io = http_conn.call(uri).await.expect("HttpConnector connect");
        assert_eq!(client_io.inner().nodelay().unwrap(), expected);
        assert_eq!(accept_task.await.unwrap(), expected);
    }
}

async fn run_http2_roundtrip(profile: &Profile, section: &str, expected_nodelay: bool) {
    let acceptor = TcpAcceptor::bind_h2(
        profile,
        section,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .await
    .expect("bind_h2");
    assert_eq!(acceptor.tcp_nodelay(), Some(expected_nodelay));
    let addr = acceptor.local_addr().expect("local_addr");

    let srv_builder = http2(profile, section).expect("http2 server builder");
    let server_task = tokio::spawn(async move {
        let (io, _peer) = acceptor.accept_io().await.expect("accept_io");
        let observed_server_nodelay = io.inner().nodelay().expect("read server nodelay");
        srv_builder
            .serve_connection(io, service_fn(echo_service))
            .await
            .expect("serve http2");
        observed_server_nodelay
    });

    let connector = TcpConnector::from_h2(profile, section).expect("TcpConnector::from_h2");
    assert_eq!(connector.tcp_nodelay(), Some(expected_nodelay));
    let client_io = connector.connect_io(addr).await.expect("connect_io");
    let observed_client_nodelay = client_io.inner().nodelay().expect("read client nodelay");

    let (mut sender, conn) = http2_client(profile, section)
        .expect("http2 client builder")
        .handshake::<_, Full<Bytes>>(client_io)
        .await
        .expect("http2 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://{addr}/echo"))
        .body(Full::new(Bytes::from_static(b"hello-http2-tune")))
        .expect("build http2 request");
    let resp = sender.send_request(req).await.expect("send http2 request");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"hello-http2-tune");

    drop(sender);
    conn_task.await.unwrap();
    let observed_server_nodelay = server_task.await.unwrap();

    assert_eq!(
        observed_server_nodelay, expected_nodelay,
        "HTTP/2 server accepted TcpStream::nodelay() must match profile ({section})"
    );
    assert_eq!(
        observed_client_nodelay, expected_nodelay,
        "HTTP/2 client connected TcpStream::nodelay() must match profile ({section})"
    );
}

#[tokio::test]
async fn loopback_http2_roundtrip_verifies_tcp_nodelay_static_and_adaptive_windows() {
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [network]
        target_rtt       = "20ms"
        target_bandwidth = "100Mbit"

        [h2.static_nodelay_on]
        tcp_nodelay               = true
        adaptive_window           = false
        initial_stream_window     = "bdp"
        initial_connection_window = "bdp * 2"
        max_concurrent_streams    = 128
        max_frame_size            = "32KiB"
        keepalive_interval        = "5s"

        [h2.adaptive_nodelay_off]
        tcp_nodelay               = false
        adaptive_window           = true
        keepalive_interval        = "5s"
        "#,
    )
    .expect("valid profile");

    run_http2_roundtrip(&profile, "static_nodelay_on", true).await;
    run_http2_roundtrip(&profile, "adaptive_nodelay_off", false).await;

    // Also verify TcpAcceptor::from_h2 wraps an existing listener.
    let raw_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let acceptor = TcpAcceptor::from_h2(&profile, "static_nodelay_on", raw_listener).unwrap();
    assert_eq!(acceptor.tcp_nodelay(), Some(true));
}
