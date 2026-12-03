use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use semver::Version;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tune::{
    BufferDirection, ByteSize, Error, HostFingerprint, Profile, ResolvedRuntime, RuntimeFlavor,
    evaluate_buffer_clamping,
};

#[test]
fn builds_and_runs_multi_thread_and_current_thread_tokio_runtimes() {
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [runtime.main]
        flavor                 = "multi_thread"
        worker_threads         = "cgroup"
        max_blocking_threads   = 32
        event_interval         = 31
        global_queue_interval  = "auto"
        max_io_events_per_tick = 512
        disable_lifo_slot      = true

        [runtime.control]
        flavor                 = "current_thread"
        max_blocking_threads   = 8
        event_interval         = 61
        global_queue_interval  = 15
        max_io_events_per_tick = 256
        "#,
    )
    .expect("valid profile");

    let resolved = profile.resolve_for_current_host().expect("resolve");

    // Multi-thread builder: check cfg(tokio_unstable)-dependent warning for disable_lifo_slot.
    let (mut builder, warnings) = resolved
        .runtime_builder_with_warnings("main")
        .expect("main builder");
    #[cfg(tokio_unstable)]
    assert!(
        warnings.is_empty(),
        "no warning expected under tokio_unstable: {warnings:?}"
    );
    #[cfg(not(tokio_unstable))]
    {
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].runtime, "main");
        assert_eq!(warnings[0].option, "disable_lifo_slot");
        assert!(warnings[0].to_string().contains("tokio_unstable"));
    }

    let rt = builder.build().expect("build multi_thread runtime");
    let value = rt.block_on(async {
        tokio::time::sleep(Duration::from_millis(1)).await;
        tokio::spawn(async { 40 + 2 }).await.unwrap()
    });
    assert_eq!(value, 42);

    // Current-thread runtime via ergonomic Profile::build_runtime.
    let ctrl_rt = profile
        .build_runtime("control")
        .expect("build current_thread runtime");
    let ctrl_val = ctrl_rt.block_on(async {
        tokio::time::sleep(Duration::from_millis(1)).await;
        "ok"
    });
    assert_eq!(ctrl_val, "ok");

    // Profile::runtime_builder + unknown runtime error.
    assert!(profile.runtime_builder("main").is_ok());
    assert!(matches!(
        profile.runtime_builder("missing"),
        Err(Error::UnknownSection {
            kind: "runtime",
            ..
        })
    ));
    assert!(matches!(
        resolved.build_runtime("missing"),
        Err(Error::UnknownSection {
            kind: "runtime",
            ..
        })
    ));
    assert!(matches!(
        resolved.runtime_builder("missing"),
        Err(Error::UnknownSection {
            kind: "runtime",
            ..
        })
    ));

    // Defensive validation on manually constructed ResolvedRuntime.
    let bad_rt = ResolvedRuntime {
        flavor: RuntimeFlavor::CurrentThread,
        worker_threads: resolved.runtime["main"].worker_threads.clone(),
        max_blocking_threads: None,
        event_interval: None,
        global_queue_interval: None,
        max_io_events_per_tick: None,
        disable_lifo_slot: None,
        matched_rules: Vec::new(),
    };
    assert!(matches!(
        bad_rt.to_builder("bad"),
        Err(Error::Validation { .. })
    ));

    let zero_event = ResolvedRuntime {
        flavor: RuntimeFlavor::MultiThread,
        worker_threads: None,
        max_blocking_threads: Some(0),
        event_interval: None,
        global_queue_interval: None,
        max_io_events_per_tick: None,
        disable_lifo_slot: None,
        matched_rules: Vec::new(),
    };
    assert!(matches!(
        zero_event.to_builder("zero"),
        Err(Error::Validation { .. })
    ));
}

#[test]
fn evaluates_linux_2x_and_non_linux_socket_buffer_clamping() {
    // Linux 2x: requested 100 KiB, kernel reports 200 KiB -> effective 100 KiB -> NOT clamped.
    let (eff, warn) = evaluate_buffer_clamping(
        "quic_public",
        BufferDirection::Recv,
        100 * 1024,
        200 * 1024,
        true,
    );
    assert_eq!(eff, 100 * 1024);
    assert!(warn.is_none());

    // Linux 2x subtle edge case: rmem_max = 208 KiB (212_992 B), requested = 300 KiB (307_200 B).
    // Kernel clamps to 212_992 and reports 425_984 B (which is > 307_200 B!).
    // Accounting for Linux 2x doubling MUST still detect clamping!
    let (eff, warn) = evaluate_buffer_clamping(
        "quic_public",
        BufferDirection::Recv,
        300 * 1024,
        425_984,
        true,
    );
    assert_eq!(eff, 212_992);
    let warn = warn.expect("must detect Linux 2x clamp when rmem_max < requested < 2 * rmem_max");
    assert_eq!(warn.section, "quic_public");
    assert_eq!(warn.direction, BufferDirection::Recv);
    assert_eq!(warn.requested_bytes, 300 * 1024);
    assert_eq!(warn.reported_bytes, 425_984);
    assert_eq!(warn.effective_bytes, 212_992);
    assert_eq!(warn.sysctl_hint, "net.core.rmem_max");
    let rendered = warn.to_string();
    assert!(rendered.contains("quic_public recv_buffer"));
    assert!(rendered.contains("net.core.rmem_max"));
    assert!(rendered.contains("getsockopt reported"));

    // Non-Linux 1x: reported == effective.
    let (eff, warn) = evaluate_buffer_clamping(
        "quic_public",
        BufferDirection::Send,
        10 * 1024 * 1024,
        416 * 1024,
        false,
    );
    assert_eq!(eff, 416 * 1024);
    let warn = warn.expect("must detect non-Linux clamp");
    assert_eq!(warn.sysctl_hint, "net.core.wmem_max");
    let rendered = warn.to_string();
    assert!(rendered.contains("quic_public send_buffer"));
    assert!(rendered.contains("net.core.wmem_max"));
    assert!(!rendered.contains("getsockopt reported"));
}

#[test]
fn udp_socket_applies_options_and_detects_linux_kernel_clamping() {
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [socket.small_udp]
        recv_buffer = "64KiB"
        send_buffer = "64KiB"
        reuse_port  = true

        [socket.bad_udp]
        tcp_nodelay = true
        "#,
    )
    .expect("valid profile");

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let (sock1, ver1) = profile
        .udp_socket_verified("small_udp", addr)
        .expect("bind small UDP socket");
    assert!(
        ver1.warnings.is_empty(),
        "64KiB should not clamp: {:?}",
        ver1.warnings
    );
    assert!(ver1.recv_buffer_effective.unwrap() >= 64 * 1024);
    assert!(ver1.send_buffer_effective.unwrap() >= 64 * 1024);
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    {
        assert_eq!(ver1.reuse_port, Some(true));
        // Second socket bound to the exact same port succeeds because SO_REUSEPORT is set.
        let bound_addr = sock1.local_addr().unwrap();
        let (_sock2, ver2) = profile
            .udp_socket_verified("small_udp", bound_addr)
            .expect("second SO_REUSEPORT UDP bind");
        assert_eq!(ver2.reuse_port, Some(true));
    }

    // Ergonomic Profile::udp_socket path.
    let sock_plain = profile
        .udp_socket("small_udp", addr)
        .expect("profile.udp_socket");
    assert!(sock_plain.local_addr().is_ok());

    // Reject tcp_nodelay on UDP socket and unknown socket section.
    assert!(matches!(
        profile.udp_socket("bad_udp", addr),
        Err(Error::Validation { .. })
    ));
    assert!(matches!(
        profile.udp_socket("missing", addr),
        Err(Error::UnknownSection { kind: "socket", .. })
    ));

    // Linux live clamp test: read rmem_max/wmem_max and request slightly above it
    // (rmem_max < requested < 2 * rmem_max) to verify real Linux 2x clamp detection.
    #[cfg(target_os = "linux")]
    {
        let rmem_max: usize = std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(212_992);
        let wmem_max: usize = std::fs::read_to_string("/proc/sys/net/core/wmem_max")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(212_992);

        if rmem_max < 128 * 1024 * 1024 && wmem_max < 128 * 1024 * 1024 {
            let req_recv = rmem_max + 65_536;
            let req_send = wmem_max + 65_536;
            let clamp_toml = format!(
                r#"
                schema_version = 2
                [socket.clamped]
                recv_buffer = "{req_recv}B"
                send_buffer = "{req_send}B"
                "#
            );
            let clamp_profile = Profile::from_toml_str(&clamp_toml).expect("valid clamp profile");
            let (_sock, ver) = clamp_profile
                .udp_socket_verified("clamped", addr)
                .expect("bind clamped UDP socket");
            assert_eq!(
                ver.warnings.len(),
                2,
                "expected both recv and send clamp warnings, got {ver:?}"
            );
            assert_eq!(ver.warnings[0].direction, BufferDirection::Recv);
            assert_eq!(ver.warnings[0].sysctl_hint, "net.core.rmem_max");
            assert_eq!(ver.warnings[1].direction, BufferDirection::Send);
            assert_eq!(ver.warnings[1].sysctl_hint, "net.core.wmem_max");
            // Confirm getsockopt reported > requested (Linux 2x!) yet warning still fired.
            assert!(ver.recv_buffer_reported.unwrap() > req_recv);
            assert!(ver.recv_buffer_effective.unwrap() < req_recv);
            // Also exercise the stderr-warning convenience path.
            assert!(clamp_profile.udp_socket("clamped", addr).is_ok());
        }
    }
}

#[test]
fn tcp_listener_and_streams_apply_and_verify_options() {
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [runtime.main]
        flavor = "current_thread"

        [socket.api_tcp]
        recv_buffer = "64KiB"
        send_buffer = "64KiB"
        reuse_port  = true
        tcp_nodelay = true
        "#,
    )
    .expect("valid profile");

    let resolved = profile.resolve_for_current_host().expect("resolve");
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    // Invalid backlog fails cleanly.
    assert!(matches!(
        resolved.socket["api_tcp"].bind_tcp_listener_verified("api_tcp", addr, 0),
        Err(Error::Validation { .. })
    ));

    // Blocking std::net::TcpListener + std::net::TcpStream round-trip.
    let std_listener = profile.tcp_listener("api_tcp", addr).expect("std listener");
    let std_addr = std_listener.local_addr().unwrap();
    let client_std = std::net::TcpStream::connect(std_addr).expect("connect std");
    let (server_std, _) = std_listener.accept().expect("accept std");
    let client_ver = resolved
        .apply_std_tcp_stream_verified("api_tcp", &client_std)
        .expect("apply std stream opts");
    assert_eq!(client_ver.tcp_nodelay, Some(true));
    assert!(client_std.nodelay().unwrap());
    resolved
        .apply_std_tcp_stream("api_tcp", &server_std)
        .expect("apply server std opts");
    assert!(server_std.nodelay().unwrap());
    drop((client_std, server_std, std_listener));

    // Async tokio::net::TcpListener + pre-connect TcpSocket + TcpStream inside tuned runtime.
    let rt = profile.build_runtime("main").expect("build runtime");
    rt.block_on(async {
        let (listener, listener_ver) = resolved
            .tokio_tcp_listener_verified("api_tcp", addr)
            .expect("tokio listener");
        assert_eq!(listener_ver.tcp_nodelay, Some(true));
        #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
        assert_eq!(listener_ver.reuse_port, Some(true));

        let local = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
            stream.nodelay().unwrap()
        });

        // Pre-connect TcpSocket configures SO_RCVBUF/SO_SNDBUF/TCP_NODELAY before SYN.
        let (tcp_sock, sock_ver) = resolved
            .tokio_tcp_socket_verified("api_tcp", false)
            .expect("pre-connect tokio TcpSocket");
        assert_eq!(sock_ver.tcp_nodelay, Some(true));
        assert!(sock_ver.recv_buffer_effective.unwrap() >= 64 * 1024);
        let mut client = tcp_sock.connect(local).await.unwrap();
        let stream_ver = resolved
            .apply_tokio_tcp_stream_verified("api_tcp", &client)
            .expect("apply tokio stream opts");
        assert_eq!(stream_ver.tcp_nodelay, Some(true));
        resolved
            .apply_tokio_tcp_stream("api_tcp", &client)
            .expect("apply tokio stream warning path");
        assert!(client.nodelay().unwrap());

        client.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");

        let server_nodelay = server_task.await.unwrap();
        assert!(server_nodelay);

        // Ergonomic Profile::tokio_tcp_listener + ResolvedProfile::tokio_tcp_socket paths.
        let plain = profile
            .tokio_tcp_listener("api_tcp", addr)
            .expect("profile.tokio_tcp_listener");
        assert!(plain.local_addr().is_ok());
        assert!(resolved.tokio_tcp_socket("api_tcp", false).is_ok());
    });
}

#[test]
fn explain_reports_host_bdp_matched_when_expressions_and_warnings() {
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [network]
        target_rtt       = "1ms"
        target_bandwidth = "1Mbit"

        [runtime.main]
        flavor                 = "multi_thread"
        worker_threads         = "cgroup * 2"
        max_blocking_threads   = 64
        event_interval         = 61
        global_queue_interval  = "auto"
        max_io_events_per_tick = 1024
        disable_lifo_slot      = true

        [[runtime.main.when]]
        match = { cpu_vendor = "AuthenticAMD", cpu_model = "EPYC 7763", arch = "x86_64", cpus = 4, l3_cache = "32MiB", kernel = ">=6.1", numa_nodes = 1 }
        event_interval = 31

        [runtime.control]
        flavor                = "current_thread"
        global_queue_interval = 15

        [socket.quic_public]
        recv_buffer = "bdp * 100000"
        send_buffer = "bdp"
        reuse_port  = true
        tcp_nodelay = false

        [quinn.public]
        socket                      = "quic_public"
        endpoints                   = 2
        congestion                  = "bbr"
        initial_rtt                 = "50ms"
        receive_window              = "bdp * 2"
        stream_receive_window       = "bdp"
        send_window                 = "bdp * 2"
        max_concurrent_bidi_streams = 256
        initial_mtu                 = 1200
        mtu_discovery               = true
        keep_alive_interval         = "15s"
        max_idle_timeout            = "60s"
        ack_frequency               = { ack_eliciting_threshold = 2, max_ack_delay = "25ms" }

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
        "#,
    )
    .expect("valid profile");

    let amd_host = HostFingerprint {
        cpu_vendor: Some("AuthenticAMD".to_owned()),
        cpu_model: Some("AMD EPYC 7763 64-Core Processor".to_owned()),
        arch: "x86_64".to_owned(),
        cpus: 4,
        l3_cache: Some(ByteSize::from_bytes(32 * 1024 * 1024)),
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
        numa_nodes: Some(1),
    };

    let explain = profile
        .explain_for_host(&amd_host)
        .expect("explain for AMD host");
    assert_eq!(explain.class_id, amd_host.class_id());

    // Raw BDP = 1Mbit/8 * 1ms = 125 B -> clamped up to 16 KiB.
    let net = explain.network.expect("network explain");
    assert!(net.clamped);
    assert_eq!(net.raw_bdp_bytes, 125);
    assert_eq!(net.effective_bdp_bytes, 16 * 1024);

    // Warnings include clamped BDP, clamped recv_buffer expression, quinn endpoints > 1,
    // and (when built without tokio_unstable) disable_lifo_slot warning.
    assert!(explain.warnings.iter().any(|w| w.contains("network BDP")));
    assert!(
        explain
            .warnings
            .iter()
            .any(|w| w.contains("socket.quic_public.recv_buffer"))
    );
    assert!(
        explain
            .warnings
            .iter()
            .any(|w| w.contains("quinn.public.endpoints = 2"))
    );
    #[cfg(not(tokio_unstable))]
    assert!(
        explain
            .warnings
            .iter()
            .any(|w| w.contains("disable_lifo_slot"))
    );

    let text = explain.to_string();
    assert!(text.contains("Host:"));
    assert!(text.contains("class_id:"));
    assert!(text.contains("AuthenticAMD"));
    assert!(text.contains("6.8.0-1018-azure"));
    assert!(text.contains("Network:"));
    assert!(text.contains("clamped from 125 B"));
    assert!(text.contains("[runtime.main]"));
    assert!(text.contains("- [0]"));
    assert!(text.contains("worker_threads = 8 (from `cgroup * 2`)"));
    assert!(text.contains("global_queue_interval = auto (Tokio multi-thread adaptive default)"));
    assert!(text.contains("event_interval = 31"));
    assert!(text.contains("[runtime.control]"));
    assert!(text.contains("flavor = current_thread"));
    assert!(text.contains("global_queue_interval = 15"));
    assert!(text.contains("[socket.quic_public]"));
    assert!(text.contains("tcp_nodelay = false"));
    assert!(text.contains("[quinn.public]"));
    assert!(text.contains("ack_frequency = { ack_eliciting_threshold = 2, max_ack_delay = 25ms }"));
    assert!(text.contains("[h2.grpc]"));
    assert!(text.contains("[http1.rest]"));
    assert!(text.contains("Warnings:"));

    // Also cover unclamped BDP, current_thread auto global_queue_interval, and no-kernel-release.
    let unclamped_profile = Profile::from_toml_str(
        r#"
        schema_version = 2
        [network]
        target_rtt = "80ms"
        target_bandwidth = "1Gbit"
        [runtime.main]
        worker_threads = 4
        [runtime.single]
        flavor = "current_thread"
        global_queue_interval = "auto"
        "#,
    )
    .unwrap();
    let minimal_host = HostFingerprint {
        cpu_vendor: None,
        cpu_model: None,
        arch: "aarch64".to_owned(),
        cpus: 4,
        l3_cache: None,
        kernel: Some(Version::new(6, 1, 0)),
        kernel_release: None,
        numa_nodes: None,
    };
    let unclamped_explain = unclamped_profile.explain_for_host(&minimal_host).unwrap();
    assert!(unclamped_explain.warnings.is_empty());
    let unclamped_text = unclamped_explain.to_string();
    assert!(unclamped_text.contains("kernel: 6.1.0"));
    assert!(unclamped_text.contains("worker_threads = 4"));
    assert!(unclamped_text.contains("global_queue_interval = auto (Tokio current-thread default)"));
    assert!(!unclamped_text.contains("Warnings:"));

    // Also confirm current-host Profile::explain works and ProfileExplain serializes cleanly.
    let live_explain = profile.explain().expect("live explain");
    assert!(!live_explain.class_id.is_empty());
    let serialized = toml::to_string(&explain).expect("serialize explain");
    assert!(serialized.contains("class_id"));
}
