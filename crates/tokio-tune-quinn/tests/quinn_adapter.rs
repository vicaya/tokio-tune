use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_tune::{DurationSpec, EvaluatedValue, Profile, ResolvedExpr, ResolvedQuinn};
use tokio_tune_quinn::{
    Error, QuinnWarning, bind_udp_sockets_verified, build_transport_config, client_config,
    client_config_from_resolved_with_warnings, endpoint_config,
    endpoint_config_from_resolved_with_warnings, endpoint_count, server_config,
    server_config_from_resolved_with_warnings, transport_config,
    transport_config_from_resolved_with_warnings,
};

fn make_test_tls() -> (Arc<QuicServerConfig>, Arc<QuicClientConfig>) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("generate cert");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));

    let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server cert");
    server_tls.alpn_protocols = vec![b"tokio-tune-test".to_vec()];
    let quic_server = Arc::new(QuicServerConfig::try_from(server_tls).expect("quic server tls"));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add test root cert");
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"tokio-tune-test".to_vec()];
    let quic_client = Arc::new(QuicClientConfig::try_from(client_tls).expect("quic client tls"));

    (quic_server, quic_client)
}

#[test]
fn maps_all_quinn_fields_warnings_and_validation_errors() {
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [network]
        target_rtt       = "80ms"
        target_bandwidth = "1Gbit"

        [socket.quic_public]
        recv_buffer = "64KiB"
        send_buffer = "64KiB"
        reuse_port  = false

        [socket.quic_sharded]
        recv_buffer = "64KiB"
        send_buffer = "64KiB"
        reuse_port  = true

        [quinn.cubic_full]
        socket                      = "quic_public"
        endpoints                   = 1
        congestion                  = "cubic"
        initial_rtt                 = "100ms"
        receive_window              = "bdp * 2"
        stream_receive_window       = "bdp"
        send_window                 = "bdp * 2"
        max_concurrent_bidi_streams = 256
        initial_mtu                 = 1200
        mtu_discovery               = true
        keep_alive_interval         = "15s"
        max_idle_timeout            = "60s"
        ack_frequency               = { ack_eliciting_threshold = 2, max_ack_delay = "25ms" }

        [quinn.bbr_jumbo]
        socket                      = "quic_sharded"
        endpoints                   = 2
        congestion                  = "bbr"
        initial_mtu                 = 4000
        mtu_discovery               = true
        keep_alive_interval         = "30s"
        max_idle_timeout            = "30s"
        ack_frequency               = "off"

        [quinn.new_reno_no_pmtud]
        congestion    = "new_reno"
        mtu_discovery = false
        "#,
    )
    .expect("valid profile");

    let resolved = profile.resolve_for_current_host().expect("resolve");

    // 1. Full cubic config: zero warnings, all fields mapped into TransportConfig.
    let (cubic_tc, cubic_warns) =
        transport_config_from_resolved_with_warnings(&resolved, "cubic_full")
            .expect("cubic transport");
    assert!(cubic_warns.is_empty());
    let debug_str = format!("{cubic_tc:?}");
    assert!(debug_str.contains("initial_rtt: 100ms"));
    assert!(debug_str.contains("initial_mtu: 1200"));
    assert!(debug_str.contains("max_concurrent_bidi_streams: 256"));
    assert!(debug_str.contains("ack_frequency_config: Some("));
    assert!(debug_str.contains("keep_alive_interval: Some(15s)"));

    let (cubic_ep, cubic_ep_warns) =
        endpoint_config_from_resolved_with_warnings(&resolved, "cubic_full")
            .expect("cubic endpoint");
    assert!(cubic_ep_warns.is_empty());
    assert_eq!(cubic_ep.get_max_udp_payload_size(), 1472);
    assert_eq!(endpoint_count(&resolved, "cubic_full").unwrap(), 1);

    // 2. BBR + jumbo initial_mtu (4000) + endpoints = 2 + keep_alive >= max_idle_timeout.
    let (bbr_tc, bbr_warns) =
        transport_config_from_resolved_with_warnings(&resolved, "bbr_jumbo").expect("bbr config");
    assert_eq!(
        bbr_warns,
        vec![QuinnWarning::KeepAliveNotBelowIdleTimeout {
            section: "bbr_jumbo".to_owned(),
        }]
    );
    assert!(bbr_warns[0].to_string().contains("keep_alive_interval"));
    let bbr_dbg = format!("{bbr_tc:?}");
    assert!(bbr_dbg.contains("initial_mtu: 4000"));
    assert!(bbr_dbg.contains("upper_bound: 4000"));
    assert!(bbr_dbg.contains("ack_frequency_config: None"));

    let (bbr_ep, bbr_ep_warns) =
        endpoint_config_from_resolved_with_warnings(&resolved, "bbr_jumbo").expect("bbr endpoint");
    assert_eq!(bbr_ep.get_max_udp_payload_size(), 4000);
    assert_eq!(
        bbr_ep_warns,
        vec![QuinnWarning::ReusePortSharding {
            section: "bbr_jumbo".to_owned(),
            endpoints: 2,
        }]
    );
    assert!(bbr_ep_warns[0].to_string().contains("SO_REUSEPORT"));
    assert_eq!(endpoint_count(&resolved, "bbr_jumbo").unwrap(), 2);

    // 3. NewReno + mtu_discovery = false.
    let (nr_tc, nr_warns) =
        transport_config_from_resolved_with_warnings(&resolved, "new_reno_no_pmtud")
            .expect("new_reno");
    assert!(nr_warns.is_empty());
    assert!(format!("{nr_tc:?}").contains("mtu_discovery_config: None"));

    // 4. Convenience Profile-based constructors + unknown section error.
    assert!(transport_config(&profile, "cubic_full").is_ok());
    assert!(endpoint_config(&profile, "bbr_jumbo").is_ok());
    assert!(matches!(
        transport_config(&profile, "missing"),
        Err(Error::UnknownSection { .. })
    ));

    // 5. Sharded socket binding enforces reuse_port = true and shards onto one port.
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    {
        let bound = bind_udp_sockets_verified(&resolved, "bbr_jumbo", addr).expect("bind 2 shards");
        assert_eq!(bound.sockets.len(), 2);
        assert_eq!(
            bound.sockets[0].socket.local_addr().unwrap(),
            bound.sockets[1].socket.local_addr().unwrap()
        );
        assert_eq!(bound.warnings.len(), 1);
    }

    // Missing socket reference fails cleanly.
    assert!(matches!(
        bind_udp_sockets_verified(&resolved, "new_reno_no_pmtud", addr),
        Err(Error::InvalidSetting { .. })
    ));

    // endpoints > 1 without reuse_port = true fails with ReusePortRequired.
    let bad_shard_profile = Profile::from_toml_str(
        r#"
        schema_version = 2
        [socket.no_rp]
        reuse_port = false
        [quinn.sharded]
        socket = "no_rp"
        endpoints = 2
        "#,
    )
    .unwrap();
    let bad_resolved = bad_shard_profile.resolve_for_current_host().unwrap();
    assert!(matches!(
        bind_udp_sockets_verified(&bad_resolved, "sharded", addr),
        Err(Error::ReusePortRequired { endpoints: 2, .. })
    ));

    // Defensive bounds checks on manually constructed ResolvedQuinn.
    let overflow_expr = ResolvedExpr {
        expr: "huge".to_owned(),
        value: EvaluatedValue {
            raw: u64::MAX,
            effective: u64::MAX,
            clamped: false,
        },
    };
    let mut bad_q = ResolvedQuinn {
        socket: None,
        endpoints: Some(0),
        congestion: None,
        initial_rtt: None,
        receive_window: Some(overflow_expr.clone()),
        stream_receive_window: None,
        send_window: None,
        max_concurrent_bidi_streams: None,
        initial_mtu: None,
        mtu_discovery: None,
        keep_alive_interval: None,
        max_idle_timeout: None,
        ack_frequency: None,
        matched_rules: Vec::new(),
    };
    assert!(matches!(
        build_transport_config("bad", &bad_q),
        Err(Error::InvalidSetting { .. })
    ));

    bad_q.receive_window = None;
    bad_q.stream_receive_window = Some(overflow_expr);
    assert!(matches!(
        build_transport_config("bad", &bad_q),
        Err(Error::InvalidSetting { .. })
    ));

    bad_q.stream_receive_window = None;
    bad_q.initial_mtu = Some(1000);
    assert!(matches!(
        build_transport_config("bad", &bad_q),
        Err(Error::InvalidSetting { .. })
    ));

    bad_q.initial_mtu = None;
    bad_q.max_idle_timeout = Some(DurationSpec::new(Duration::MAX));
    assert!(matches!(
        build_transport_config("bad", &bad_q),
        Err(Error::InvalidSetting { .. })
    ));

    // Sub-millisecond max_idle_timeout would truncate to 0 in Quinn (disabling idle timeout)
    // and must be rejected.
    let sub_ms_profile = Profile::from_toml_str(
        r#"
        schema_version = 2
        [quinn.sub_ms]
        max_idle_timeout = "500us"
        "#,
    )
    .expect("schema accepts 500us duration");
    assert!(matches!(
        transport_config(&sub_ms_profile, "sub_ms"),
        Err(Error::InvalidSetting { .. })
    ));

    // Inherited MTU discovery (mtu_discovery omitted) with jumbo initial_mtu raises upper_bound,
    // while explicit mtu_discovery = false still disables it.
    let jumbo_profile = Profile::from_toml_str(
        r#"
        schema_version = 2
        [quinn.inherited_jumbo]
        initial_mtu = 4000
        [quinn.disabled_jumbo]
        initial_mtu = 4000
        mtu_discovery = false
        "#,
    )
    .unwrap();
    let jumbo_resolved = jumbo_profile.resolve_for_current_host().unwrap();
    let (inh_tc, inh_warns) =
        transport_config_from_resolved_with_warnings(&jumbo_resolved, "inherited_jumbo").unwrap();
    assert!(inh_warns.is_empty());
    let inh_dbg = format!("{inh_tc:?}");
    assert!(inh_dbg.contains("initial_mtu: 4000"));
    assert!(inh_dbg.contains("upper_bound: 4000"));

    let (dis_tc, _) =
        transport_config_from_resolved_with_warnings(&jumbo_resolved, "disabled_jumbo").unwrap();
    assert!(format!("{dis_tc:?}").contains("mtu_discovery_config: None"));

    // keep_alive_interval >= Quinn's default 30s idle timeout (when max_idle_timeout omitted)
    // AND keep_alive_interval >= converted/truncated idle timeout both emit warnings.
    let ka_profile = Profile::from_toml_str(
        r#"
        schema_version = 2
        [quinn.ka_vs_default]
        keep_alive_interval = "60s"
        [quinn.ka_vs_truncated]
        keep_alive_interval = "10ms"
        max_idle_timeout    = "10500us"
        [quinn.ka_safe_default]
        keep_alive_interval = "15s"
        "#,
    )
    .unwrap();
    let ka_resolved = ka_profile.resolve_for_current_host().unwrap();
    let (_, w_def) =
        transport_config_from_resolved_with_warnings(&ka_resolved, "ka_vs_default").unwrap();
    assert_eq!(
        w_def,
        vec![QuinnWarning::KeepAliveNotBelowIdleTimeout {
            section: "ka_vs_default".to_owned(),
        }]
    );
    let (_, w_trunc) =
        transport_config_from_resolved_with_warnings(&ka_resolved, "ka_vs_truncated").unwrap();
    assert_eq!(
        w_trunc,
        vec![QuinnWarning::KeepAliveNotBelowIdleTimeout {
            section: "ka_vs_truncated".to_owned(),
        }]
    );
    let (_, w_ok) =
        transport_config_from_resolved_with_warnings(&ka_resolved, "ka_safe_default").unwrap();
    assert!(w_ok.is_empty());
}

#[tokio::test]
async fn loopback_quic_handshake_and_bidirectional_echo() {
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [network]
        target_rtt       = "20ms"
        target_bandwidth = "100Mbit"

        [socket.quic_server]
        recv_buffer = "64KiB"
        send_buffer = "64KiB"
        reuse_port  = false

        [socket.quic_client]
        recv_buffer = "64KiB"
        send_buffer = "64KiB"

        [quinn.public]
        socket                      = "quic_server"
        endpoints                   = 1
        congestion                  = "bbr"
        initial_rtt                 = "20ms"
        receive_window              = "bdp * 2"
        stream_receive_window       = "bdp"
        send_window                 = "bdp * 2"
        max_concurrent_bidi_streams = 128
        initial_mtu                 = 1200
        mtu_discovery               = true
        keep_alive_interval         = "5s"
        max_idle_timeout            = "30s"
        ack_frequency               = { ack_eliciting_threshold = 2, max_ack_delay = "25ms" }
        "#,
    )
    .expect("valid profile");

    let (server_tls, client_tls) = make_test_tls();
    let runtime = quinn::default_runtime().expect("tokio runtime");

    // Server uses the exact §4.2 library API shape.
    let server_sock = profile
        .udp_socket(
            "quic_server",
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .expect("bind server UDP socket");
    let server_addr = server_sock.local_addr().expect("server addr");
    let server_cfg = server_config(&profile, "public", server_tls).expect("server_config");
    let server_ep = quinn::Endpoint::new(
        endpoint_config(&profile, "public").expect("endpoint_config"),
        Some(server_cfg),
        server_sock,
        Arc::clone(&runtime),
    )
    .expect("create server endpoint");

    // Client endpoint uses the profile's client_config and verified UDP socket.
    let resolved = profile.resolve_for_current_host().expect("resolve");
    let (client_cfg, client_warns) =
        client_config_from_resolved_with_warnings(&resolved, "public", client_tls.clone())
            .expect("client_config");
    assert!(client_warns.is_empty());
    // Also exercise convenience Profile::client_config and server_config_from_resolved_with_warnings.
    assert!(client_config(&profile, "public", client_tls).is_ok());
    let (extra_server_tls, _) = make_test_tls();
    assert!(
        server_config_from_resolved_with_warnings(&resolved, "public", extra_server_tls).is_ok()
    );

    let client_sock = profile
        .udp_socket(
            "quic_client",
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .expect("bind client UDP socket");
    let mut client_ep = quinn::Endpoint::new(
        endpoint_config(&profile, "public").expect("client endpoint_config"),
        None,
        client_sock,
        runtime,
    )
    .expect("create client endpoint");
    client_ep.set_default_client_config(client_cfg);

    let server_task = tokio::spawn(async move {
        let incoming = server_ep.accept().await.expect("incoming connection");
        let conn = incoming.await.expect("accept handshake");
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept bidi stream");
        let payload = recv.read_to_end(1024).await.expect("read payload");
        send.write_all(&payload).await.expect("echo payload");
        send.finish().expect("finish send");
        let _ = conn.closed().await;
        server_ep.wait_idle().await;
    });

    let conn = client_ep
        .connect(server_addr, "localhost")
        .expect("start connect")
        .await
        .expect("complete QUIC handshake");
    let (mut send, mut recv) = conn.open_bi().await.expect("open bidi stream");
    send.write_all(b"hello-tokio-tune-quinn")
        .await
        .expect("write");
    send.finish().expect("finish");
    let echoed = recv.read_to_end(1024).await.expect("read echo");
    assert_eq!(echoed, b"hello-tokio-tune-quinn");

    conn.close(0u32.into(), b"done");
    client_ep.wait_idle().await;
    server_task.await.expect("server task completed");
}
