use std::ffi::OsString;
use std::time::Duration;

use tokio_tune::{
    AckFrequencySetting, AutoOr, Bandwidth, Bounds, ByteExpr, ByteSize, CongestionControl,
    CountExpr, DurationSpec, ENV_PROFILE_PATH, Error, EvalContext, MAX_BDP_BYTES, MIN_BDP_BYTES,
    Percent, Profile, ProfileSource, RuntimeFlavor, SUPPORTED_SCHEMA_VERSION,
};

/// Verbatim excerpt from `docs/design.md` §4.1 (with §10.8 `validated_on` and
/// optional `ack_frequency` included).
const DESIGN_DOC_EXCERPT: &str = r#"
schema_version = 2

[meta]
generated_by = "cargo-tokio-tune 0.2.0"
git_rev      = "abc1234"
versions     = { tokio = "1.48", quinn = "0.11", tonic = "0.14", hyper = "1.7" }
classes      = ["intel-xeon-8370c", "amd-epyc-7763", "arm64-neoverse-n2"]
scenarios    = ["lan", "cross_region"]
workflow_run = "https://github.com/acme/api/actions/runs/123456"

[[meta.validated_on]]
provider = "lightsail"
topology = "use1-hub"
paths    = [{ to = "eu-west-1", rtt_p50 = "68ms", loss = "0.01%", pmtu = 1500, verdict = "adopt" },
            { to = "ap-northeast-1", rtt_p50 = "147ms", loss = "0.03%", pmtu = 1500, verdict = "adopt" }]
cost_usd = 6.40

[network]
target_rtt       = "80ms"
target_bandwidth = "1Gbit"

[runtime.main]
flavor                 = "multi_thread"
worker_threads         = "cgroup"
max_blocking_threads   = 64
event_interval         = 61
global_queue_interval  = "auto"
max_io_events_per_tick = 1024

[[runtime.main.when]]
match = { cpu_vendor = "AuthenticAMD", cpu_model = "EPYC 7763", arch = "x86_64", cpus = 4, l3_cache = "32MiB", kernel = ">=6.1", numa_nodes = 1 }
event_interval = 31

[socket.quic_public]
recv_buffer = "bdp"
send_buffer = "bdp"
reuse_port  = false

[quinn.public]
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
ack_frequency               = { ack_eliciting_threshold = 1, max_ack_delay = "25ms" }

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

#[test]
fn parses_design_doc_v2_excerpt_and_roundtrips() {
    let profile = Profile::from_toml_str(DESIGN_DOC_EXCERPT).expect("valid v2 profile");
    assert_eq!(profile.schema_version, SUPPORTED_SCHEMA_VERSION);

    let meta = profile.meta.as_ref().expect("meta present");
    assert_eq!(meta.generated_by.as_deref(), Some("cargo-tokio-tune 0.2.0"));
    assert_eq!(meta.versions.get("tokio").map(String::as_str), Some("1.48"));
    assert_eq!(meta.validated_on.len(), 1);
    assert_eq!(meta.validated_on[0].paths.len(), 2);
    assert_eq!(meta.validated_on[0].paths[0].loss.as_f64(), 0.01);
    assert_eq!(meta.validated_on[0].cost_usd, Some(6.40));

    let net = profile.network.expect("network present");
    assert_eq!(net.target_rtt.as_duration(), Duration::from_millis(80));
    assert_eq!(net.target_bandwidth.bits_per_sec(), 1_000_000_000);
    assert_eq!(net.raw_bdp_bytes(), 10_000_000);
    assert_eq!(net.bdp_bytes(), 10_000_000);
    assert!(!net.is_bdp_clamped());

    let rt = &profile.runtime["main"];
    assert_eq!(rt.flavor, Some(RuntimeFlavor::MultiThread));
    assert_eq!(rt.global_queue_interval, Some(AutoOr::Auto));
    assert_eq!(rt.when.len(), 1);
    assert_eq!(rt.when[0].event_interval, Some(31));
    assert_eq!(
        rt.when[0].host_match.l3_cache,
        Some(ByteSize::from_bytes(32 * 1024 * 1024))
    );

    let ctx = EvalContext {
        cgroup: 4,
        bdp: Some(net.bdp_bytes()),
    };
    let workers = rt
        .worker_threads
        .as_ref()
        .unwrap()
        .evaluate(&ctx, Bounds::WORKER_THREADS)
        .unwrap();
    assert_eq!(workers.effective, 4);
    assert!(!workers.clamped);

    let quinn = &profile.quinn["public"];
    assert_eq!(quinn.congestion, Some(CongestionControl::Cubic));
    assert_eq!(
        quinn
            .receive_window
            .as_ref()
            .unwrap()
            .evaluate(&ctx, Bounds::BUFFER_BYTES)
            .unwrap()
            .effective,
        20_000_000
    );

    let h2 = &profile.h2["grpc"];
    assert_eq!(
        h2.initial_connection_window
            .as_ref()
            .unwrap()
            .evaluate(&ctx, Bounds::BUFFER_BYTES)
            .unwrap()
            .effective,
        40_000_000
    );
    assert_eq!(h2.max_frame_size, Some(ByteSize::from_bytes(16 * 1024)));

    let http1 = &profile.http1["rest"];
    assert_eq!(http1.max_buf_size, Some(ByteSize::from_bytes(400 * 1024)));

    let serialized = toml::to_string(&profile).expect("serialize profile");
    let reparsed = Profile::from_toml_str(&serialized).expect("reparse serialized profile");
    assert_eq!(reparsed, profile);
}

#[test]
fn unit_parsing_and_display_roundtrip() {
    let dur_cases = [
        ("0ms", Duration::ZERO, "0ms"),
        ("500ns", Duration::from_nanos(500), "500ns"),
        ("50us", Duration::from_micros(50), "50us"),
        ("50µs", Duration::from_micros(50), "50us"),
        ("80ms", Duration::from_millis(80), "80ms"),
        ("1.5s", Duration::from_millis(1500), "1500ms"),
        ("15s", Duration::from_secs(15), "15s"),
        ("2m", Duration::from_secs(120), "2m"),
        ("1h", Duration::from_secs(3600), "1h"),
    ];
    for (raw, expected, disp) in dur_cases {
        let d: DurationSpec = raw.parse().unwrap();
        assert_eq!(d.as_duration(), expected, "duration {raw}");
        assert_eq!(Duration::from(d), expected);
        assert_eq!(DurationSpec::from(expected), d);
        assert_eq!(d.to_string(), disp);
        assert_eq!(disp.parse::<DurationSpec>().unwrap(), d);
    }
    assert!(DurationSpec::new(Duration::ZERO).is_zero());

    let bw_cases = [
        ("0bit", 0u64, "0bit"),
        ("500bit", 500, "500bit"),
        ("10kbit", 10_000, "10kbit"),
        ("100Mbit", 100_000_000, "100Mbit"),
        ("1Gbit", 1_000_000_000, "1Gbit"),
        ("1.5Gbit", 1_500_000_000, "1500Mbit"),
        ("2Tbit", 2_000_000_000_000, "2Tbit"),
        ("100Gbps", 100_000_000_000, "100Gbit"),
        ("10B/s", 80, "80bit"),
        ("1KB/s", 8_000, "8kbit"),
        ("1MB/s", 8_000_000, "8Mbit"),
        ("1GB/s", 8_000_000_000, "8Gbit"),
        ("1KiB/s", 8_192, "8192bit"),
        ("1MiB/s", 8_388_608, "8388608bit"),
        ("1GiB/s", 8_589_934_592, "8589934592bit"),
    ];
    for (raw, expected, disp) in bw_cases {
        let bw: Bandwidth = raw.parse().unwrap();
        assert_eq!(bw.bits_per_sec(), expected, "bandwidth {raw}");
        assert_eq!(bw.to_string(), disp);
        assert_eq!(disp.parse::<Bandwidth>().unwrap(), bw);
    }

    // BDP clamping at both ends.
    let tiny = Bandwidth::from_bits_per_sec(1_000);
    assert!(tiny.raw_bdp_bytes(Duration::from_millis(1)) < MIN_BDP_BYTES);
    assert_eq!(
        tiny.clamped_bdp_bytes(Duration::from_millis(1)),
        MIN_BDP_BYTES
    );

    let huge = Bandwidth::from_bits_per_sec(100_000_000_000);
    assert!(huge.raw_bdp_bytes(Duration::from_secs(10)) > MAX_BDP_BYTES);
    assert_eq!(
        huge.clamped_bdp_bytes(Duration::from_secs(10)),
        MAX_BDP_BYTES
    );

    let size_cases = [
        ("0B", 0u64, "0B"),
        ("512", 512, "512B"),
        ("16KiB", 16 * 1024, "16KiB"),
        ("1.5KiB", 1536, "1536B"),
        ("2MiB", 2 * 1024 * 1024, "2MiB"),
        ("1GiB", 1024 * 1024 * 1024, "1GiB"),
        ("1TiB", 1024u64.pow(4), "1024GiB"),
        ("10KB", 10_000, "10000B"),
        ("10MB", 10_000_000, "10000000B"),
        ("1GB", 1_000_000_000, "1000000000B"),
        ("1TB", 1_000_000_000_000, "976562500KiB"),
    ];
    for (raw, expected, disp) in size_cases {
        let s: ByteSize = raw.parse().unwrap();
        assert_eq!(s.as_bytes(), expected, "size {raw}");
        assert_eq!(s.to_string(), disp);
        assert_eq!(disp.parse::<ByteSize>().unwrap(), s);
    }

    let pct: Percent = "0.05%".parse().unwrap();
    assert_eq!(pct.as_f64(), 0.05);
    assert_eq!(pct.to_string(), "0.05%");
}

#[test]
fn rejects_invalid_units() {
    for bad in [
        "",
        "80",
        "ms",
        "-5ms",
        ".5ms",
        "5.ms",
        "1.0000000001s",
        "10days",
        "99999999999999999999h",
    ] {
        assert!(
            bad.parse::<DurationSpec>().is_err(),
            "duration `{bad}` should fail"
        );
    }
    for bad in ["", "100", "-1Gbit", "100Zbit", "999999999999999Tbit"] {
        assert!(
            bad.parse::<Bandwidth>().is_err(),
            "bandwidth `{bad}` should fail"
        );
    }
    for bad in ["", "-1KiB", "10XiB", "9999999999999TiB"] {
        assert!(bad.parse::<ByteSize>().is_err(), "size `{bad}` should fail");
    }
    for bad in [
        "", "0.5", "abc%", "-0.1%", "-0.0%", "+5%", "100.1%", "NaN%", "inf%",
    ] {
        assert!(
            bad.parse::<Percent>().is_err(),
            "percent `{bad}` should fail"
        );
    }
    assert!(Percent::new(f64::NAN).is_err());
    assert!(Percent::new(-1.0).is_err());
    assert!(Percent::new(101.0).is_err());
}

#[test]
fn expression_evaluation_clamping_and_errors() {
    let ctx = EvalContext {
        cgroup: 8,
        bdp: Some(10_000_000),
    };

    let c1: CountExpr = "(cgroup + 2) / 2".parse().unwrap();
    assert_eq!(c1.to_string(), "(cgroup + 2) / 2");
    let v1 = c1.evaluate(&ctx, Bounds::WORKER_THREADS).unwrap();
    assert_eq!((v1.raw, v1.effective, v1.clamped), (5, 5, false));

    let c2: CountExpr = "cgroup * 1.5 - 2".parse().unwrap();
    assert_eq!(
        c2.evaluate(&ctx, Bounds::WORKER_THREADS).unwrap().effective,
        10
    );

    // Clamping to min/max bounds.
    let low_ctx = EvalContext {
        cgroup: 1,
        bdp: Some(10_000_000),
    };
    let half: CountExpr = "cgroup / 2".parse().unwrap();
    let v_half = half.evaluate(&low_ctx, Bounds::WORKER_THREADS).unwrap();
    assert_eq!((v_half.raw, v_half.effective, v_half.clamped), (0, 1, true));

    let huge: CountExpr = "cgroup * 500".parse().unwrap();
    let v_huge = huge.evaluate(&ctx, Bounds::WORKER_THREADS).unwrap();
    assert_eq!(
        (v_huge.raw, v_huge.effective, v_huge.clamped),
        (4000, 1024, true)
    );

    // Byte expressions with bdp and byte literals.
    let b1: ByteExpr = "bdp * 2 + 16KiB".parse().unwrap();
    assert!(b1.uses_bdp());
    assert_eq!(b1.to_string(), "bdp * 2 + 16KiB");
    assert_eq!(
        b1.evaluate(&ctx, Bounds::BUFFER_BYTES).unwrap().effective,
        20_000_000 + 16_384
    );

    let b_const = ByteExpr::from_bytes(65_536);
    assert!(!b_const.uses_bdp());
    let custom_bounds = Bounds::try_new(1024, 1_048_576).unwrap();
    assert_eq!(
        (custom_bounds.min(), custom_bounds.max()),
        (1024, 1_048_576)
    );
    assert!(matches!(
        Bounds::try_new(1024, 512),
        Err(Error::Validation { .. })
    ));
    assert_eq!(
        b_const.evaluate(&ctx, custom_bounds).unwrap().effective,
        65_536
    );

    // Fractional byte literals stay exact rationals until final evaluation.
    let frac_mul: ByteExpr = "0.5B * 65536".parse().unwrap();
    let frac_mul_val = frac_mul.evaluate(&ctx, Bounds::BUFFER_BYTES).unwrap();
    assert_eq!(
        (
            frac_mul_val.raw,
            frac_mul_val.effective,
            frac_mul_val.clamped
        ),
        (32_768, 32_768, false)
    );
    let frac_div: ByteExpr = "65536B / 0.5B".parse().unwrap();
    let frac_div_val = frac_div.evaluate(&ctx, Bounds::BUFFER_BYTES).unwrap();
    assert_eq!(
        (
            frac_div_val.raw,
            frac_div_val.effective,
            frac_div_val.clamped
        ),
        (131_072, 131_072, false)
    );

    // Missing bdp in context fails cleanly.
    let no_bdp = EvalContext {
        cgroup: 4,
        bdp: None,
    };
    assert!(matches!(
        b1.evaluate(&no_bdp, Bounds::BUFFER_BYTES),
        Err(Error::InvalidExpr { .. })
    ));

    // Runtime division by zero and negative evaluation fail cleanly.
    let dyn_div0: CountExpr = "cgroup / (cgroup - 8)".parse().unwrap();
    assert!(dyn_div0.evaluate(&ctx, Bounds::WORKER_THREADS).is_err());
    let dyn_neg: CountExpr = "cgroup - 20".parse().unwrap();
    assert!(dyn_neg.evaluate(&ctx, Bounds::WORKER_THREADS).is_err());

    // Static / syntax / kind rejections.
    for bad_count in [
        "",
        "   ",
        "bdp",
        "16KiB",
        "unknown_var",
        "cgroup / 0",
        "cgroup / (2 - 2)",
        "1 - 5",
        "(cgroup + 1",
        "cgroup + 1)",
        "cgroup +",
        "1. * cgroup",
        "cgroup @ 2",
        "1.0000000001",
    ] {
        assert!(
            bad_count.parse::<CountExpr>().is_err(),
            "count expr `{bad_count}` should fail"
        );
    }
    for bad_bytes in ["", "cgroup", "bdp / 0", "10XiB", "bdp * -2"] {
        assert!(
            bad_bytes.parse::<ByteExpr>().is_err(),
            "byte expr `{bad_bytes}` should fail"
        );
    }

    // Length and nesting caps.
    let too_long = "1 + ".repeat(80) + "1";
    assert!(too_long.parse::<CountExpr>().is_err());
    let too_deep = "(".repeat(20) + "cgroup" + &")".repeat(20);
    assert!(too_deep.parse::<CountExpr>().is_err());
}

#[test]
fn validates_schema_errors_and_cross_references() {
    // Unsupported schema version.
    let err = Profile::from_toml_str("schema_version = 1").unwrap_err();
    assert!(matches!(
        err,
        Error::UnsupportedSchemaVersion {
            found: 1,
            supported: 2
        }
    ));

    // Unknown field rejected by deny_unknown_fields.
    assert!(matches!(
        Profile::from_toml_str("schema_version = 2\nextra_field = 1"),
        Err(Error::Toml(_))
    ));

    // Missing [network] when bdp is used.
    let err = Profile::from_toml_str(
        r#"
        schema_version = 2
        [socket.s]
        recv_buffer = "bdp"
        "#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::MissingNetworkForBdp { .. }));

    // Unknown socket reference in [quinn.*].
    let err = Profile::from_toml_str(
        r#"
        schema_version = 2
        [quinn.pub]
        socket = "does_not_exist"
        "#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::UnknownSocketRef { .. }));

    // Unknown socket reference inside [[quinn.*.when]].
    let err = Profile::from_toml_str(
        r#"
        schema_version = 2
        [socket.ok]
        reuse_port = false
        [quinn.pub]
        socket = "ok"
        [[quinn.pub.when]]
        match = { arch = "x86_64" }
        socket = "missing"
        "#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::UnknownSocketRef { .. }));

    // Invalid regex and invalid semver range in HostMatch.
    let err = Profile::from_toml_str(
        r#"
        schema_version = 2
        [runtime.main]
        [[runtime.main.when]]
        match = { cpu_model = "[unclosed" }
        event_interval = 31
        "#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidRegex { .. }));

    let err = Profile::from_toml_str(
        r#"
        schema_version = 2
        [runtime.main]
        [[runtime.main.when]]
        match = { kernel = "not-a-semver" }
        event_interval = 31
        "#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidKernelRange { .. }));

    // Semantic validation failures across sections.
    let invalid_profiles = [
        // Empty match block
        r#"
        schema_version = 2
        [runtime.main]
        [[runtime.main.when]]
        match = {}
        event_interval = 31
        "#,
        // Zero cpus in match
        r#"
        schema_version = 2
        [runtime.main]
        [[runtime.main.when]]
        match = { cpus = 0 }
        "#,
        // Zero l3_cache in match
        r#"
        schema_version = 2
        [runtime.main]
        [[runtime.main.when]]
        match = { l3_cache = 0 }
        "#,
        // Zero numa_nodes in match
        r#"
        schema_version = 2
        [runtime.main]
        [[runtime.main.when]]
        match = { numa_nodes = 0 }
        "#,
        // Zero network RTT
        r#"
        schema_version = 2
        [network]
        target_rtt = "0ms"
        target_bandwidth = "1Gbit"
        "#,
        // Zero network bandwidth
        r#"
        schema_version = 2
        [network]
        target_rtt = "80ms"
        target_bandwidth = "0Gbit"
        "#,
        // current_thread with worker_threads
        r#"
        schema_version = 2
        [runtime.main]
        flavor = "current_thread"
        worker_threads = 2
        "#,
        // when override switches to current_thread while base has worker_threads
        r#"
        schema_version = 2
        [runtime.main]
        worker_threads = "cgroup"
        [[runtime.main.when]]
        match = { cpus = 1 }
        flavor = "current_thread"
        "#,
        // Zero runtime parameters
        r#"
        schema_version = 2
        [runtime.main]
        max_blocking_threads = 0
        "#,
        r#"
        schema_version = 2
        [runtime.main]
        event_interval = 0
        "#,
        r#"
        schema_version = 2
        [runtime.main]
        global_queue_interval = 0
        "#,
        r#"
        schema_version = 2
        [runtime.main]
        max_io_events_per_tick = 0
        "#,
        // Invalid quinn bounds
        r#"
        schema_version = 2
        [quinn.p]
        endpoints = 0
        "#,
        r#"
        schema_version = 2
        [quinn.p]
        initial_rtt = "0ms"
        "#,
        r#"
        schema_version = 2
        [quinn.p]
        initial_mtu = 1000
        "#,
        r#"
        schema_version = 2
        [quinn.p]
        keep_alive_interval = "0s"
        "#,
        r#"
        schema_version = 2
        [quinn.p]
        max_idle_timeout = "0s"
        "#,
        r#"
        schema_version = 2
        [quinn.p]
        ack_frequency = { ack_eliciting_threshold = 0, max_ack_delay = "25ms" }
        "#,
        r#"
        schema_version = 2
        [quinn.p]
        ack_frequency = { ack_eliciting_threshold = 1, max_ack_delay = "0ms" }
        "#,
        // Invalid h2 bounds
        r#"
        schema_version = 2
        [h2.g]
        max_concurrent_streams = 0
        "#,
        r#"
        schema_version = 2
        [h2.g]
        max_frame_size = "8KiB"
        "#,
        r#"
        schema_version = 2
        [h2.g]
        max_frame_size = "16MiB"
        "#,
        r#"
        schema_version = 2
        [h2.g]
        keepalive_interval = "0s"
        "#,
        // Invalid http1 max_buf_size
        r#"
        schema_version = 2
        [http1.r]
        max_buf_size = "4KiB"
        "#,
        // Invalid meta.validated_on
        r#"
        schema_version = 2
        [[meta.validated_on]]
        provider = "lightsail"
        topology = "use1-hub"
        cost_usd = -1.0
        "#,
        r#"
        schema_version = 2
        [[meta.validated_on]]
        provider = "lightsail"
        topology = "use1-hub"
        paths = [{ to = "eu-west-1", rtt_p50 = "0ms", loss = "0%", pmtu = 1500, verdict = "adopt" }]
        "#,
        r#"
        schema_version = 2
        [[meta.validated_on]]
        provider = "lightsail"
        topology = "use1-hub"
        paths = [{ to = "eu-west-1", rtt_p50 = "10ms", loss = "0%", pmtu = 500, verdict = "adopt" }]
        "#,
    ];

    for (i, toml_src) in invalid_profiles.iter().enumerate() {
        let res = Profile::from_toml_str(toml_src);
        assert!(
            matches!(res, Err(Error::Validation { .. })),
            "case {i} expected Error::Validation, got {res:?}"
        );
    }

    // Integer deserialization paths and negative TOML integer rejections.
    let int_profile = Profile::from_toml_str(
        r#"
        schema_version = 2
        [runtime.main]
        worker_threads = 4
        global_queue_interval = 31
        disable_lifo_slot = false
        [socket.s]
        recv_buffer = 65536
        send_buffer = 65536
        tcp_nodelay = true
        [[socket.s.when]]
        match = { arch = "x86_64" }
        recv_buffer = 131072
        [h2.g]
        max_frame_size = 16384
        [[h2.g.when]]
        match = { arch = "aarch64" }
        max_frame_size = 32768
        [http1.r]
        max_buf_size = 16384
        [[http1.r.when]]
        match = { arch = "aarch64" }
        max_buf_size = 32768
        "#,
    )
    .expect("integer forms parse");
    assert_eq!(
        int_profile.runtime["main"].global_queue_interval,
        Some(AutoOr::Value(31))
    );

    for bad_toml in [
        "schema_version = 2\n[runtime.main]\nworker_threads = -1",
        "schema_version = 2\n[runtime.main]\nglobal_queue_interval = -1",
        "schema_version = 2\n[runtime.main]\nglobal_queue_interval = \"fast\"",
        "schema_version = 2\n[socket.s]\nrecv_buffer = -1",
        "schema_version = 2\n[http1.r]\nmax_buf_size = -1",
    ] {
        assert!(
            matches!(Profile::from_toml_str(bad_toml), Err(Error::Toml(_))),
            "bad toml `{bad_toml}` should fail"
        );
    }
}

#[test]
fn ack_frequency_three_state_override_roundtrips() {
    let src = r#"
schema_version = 2

[quinn.public]
ack_frequency = { ack_eliciting_threshold = 2, max_ack_delay = "25ms" }

[[quinn.public.when]]
match = { cpu_vendor = "AuthenticAMD", arch = "x86_64" }
ack_frequency = "off"

[[quinn.public.when]]
match = { cpu_vendor = "GenuineIntel", arch = "x86_64" }
initial_mtu = 1400

[[quinn.public.when]]
match = { arch = "aarch64" }
ack_frequency = { ack_eliciting_threshold = 4, max_ack_delay = "10ms" }
"#;
    let profile = Profile::from_toml_str(src).expect("valid three-state ack_frequency profile");
    let q = &profile.quinn["public"];
    assert!(matches!(
        q.ack_frequency,
        Some(AckFrequencySetting::Enabled(cfg))
            if cfg.ack_eliciting_threshold == 2
                && cfg.max_ack_delay.as_duration() == Duration::from_millis(25)
    ));
    assert_eq!(q.when[0].ack_frequency, Some(AckFrequencySetting::Off));
    assert_eq!(q.when[1].ack_frequency, None);
    assert!(matches!(
        q.when[2].ack_frequency,
        Some(AckFrequencySetting::Enabled(cfg)) if cfg.ack_eliciting_threshold == 4
    ));

    let serialized = toml::to_string(&profile).expect("serialize");
    let reparsed = Profile::from_toml_str(&serialized).expect("reparse");
    assert_eq!(reparsed, profile);

    assert!(matches!(
        Profile::from_toml_str("schema_version = 2\n[quinn.p]\nack_frequency = \"on\""),
        Err(Error::Toml(_))
    ));
}

#[test]
fn profile_discovery_prefers_env_then_embedded_then_errors() {
    let embedded = "schema_version = 2\n[runtime.main]\nevent_interval = 61\n";
    let file_toml = "schema_version = 2\n[runtime.main]\nevent_interval = 31\n";

    let tmp_path =
        std::env::temp_dir().join(format!("tokio-tune-p02-test-{}.toml", std::process::id()));
    std::fs::write(&tmp_path, file_toml).expect("write temp profile");

    // 1. TOKIO_TUNE_PROFILE takes precedence over embedded.
    let (prof, src) = Profile::discover_with_env(
        |k| {
            assert_eq!(k, ENV_PROFILE_PATH);
            Some(tmp_path.as_os_str().to_os_string())
        },
        Some(embedded),
    )
    .expect("discover from env path");
    assert_eq!(src, ProfileSource::EnvPath(tmp_path.clone()));
    assert_eq!(prof.runtime["main"].event_interval, Some(31));

    // 2. Empty env var falls back to embedded.
    let (prof, src) = Profile::discover_with_env(|_| Some(OsString::new()), Some(embedded))
        .expect("empty env falls back");
    assert_eq!(src, ProfileSource::Embedded);
    assert_eq!(prof.runtime["main"].event_interval, Some(61));

    // 3. Leading/trailing spaces in a filename are preserved (not trimmed or treated as empty).
    let spaced_path = std::env::temp_dir().join(format!(
        " tokio-tune-p02-spaced-{}.toml ",
        std::process::id()
    ));
    std::fs::write(&spaced_path, file_toml).expect("write spaced profile");
    let (prof, src) = Profile::discover_with_env(
        |_| Some(spaced_path.as_os_str().to_os_string()),
        Some(embedded),
    )
    .expect("discover spaced path");
    assert_eq!(src, ProfileSource::EnvPath(spaced_path.clone()));
    assert_eq!(prof.runtime["main"].event_interval, Some(31));
    let _ = std::fs::remove_file(&spaced_path);

    // 4. Non-UTF-8 Unix path is loaded verbatim instead of silently falling back to embedded.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let mut raw_name = format!("tokio-tune-p02-nonutf8-{}-", std::process::id()).into_bytes();
        raw_name.push(0xFF);
        raw_name.extend_from_slice(b".toml");
        let non_utf8_path = std::env::temp_dir().join(OsString::from_vec(raw_name));
        std::fs::write(&non_utf8_path, file_toml).expect("write non-utf8 profile");
        let (prof, src) = Profile::discover_with_env(
            |_| Some(non_utf8_path.as_os_str().to_os_string()),
            Some(embedded),
        )
        .expect("discover non-utf8 path");
        assert_eq!(src, ProfileSource::EnvPath(non_utf8_path.clone()));
        assert_eq!(prof.runtime["main"].event_interval, Some(31));
        let _ = std::fs::remove_file(&non_utf8_path);
    }

    // 5. Unset env var falls back to embedded.
    let (prof, src) = Profile::discover_with_env(|_| None, Some(embedded)).unwrap();
    assert_eq!(src, ProfileSource::Embedded);
    assert_eq!(prof.runtime["main"].event_interval, Some(61));

    // 6. Process discover() with embedded when TOKIO_TUNE_PROFILE is unset.
    if std::env::var_os(ENV_PROFILE_PATH).is_none() {
        let (_, src) = Profile::discover(Some(embedded)).unwrap();
        assert_eq!(src, ProfileSource::Embedded);
    }

    // 7. Neither env var nor embedded returns NoProfileConfigured.
    assert!(matches!(
        Profile::discover_with_env(|_| None, None),
        Err(Error::NoProfileConfigured)
    ));

    // 8. Missing file returns Error::Io.
    let missing = tmp_path.with_extension("missing.toml");
    assert!(matches!(
        Profile::from_file(&missing),
        Err(Error::Io { .. })
    ));

    let _ = std::fs::remove_file(&tmp_path);
}

#[test]
fn validated_on_optional_pmtu_preserves_missing_and_accepts_numeric_profiles() {
    let src = r#"
schema_version = 2

[[meta.validated_on]]
provider = "lightsail"
topology = "use1-hub"
paths = [
  { to = "eu-west-1", rtt_p50 = "68ms", loss = "0.01%", pmtu = 1500, verdict = "adopt" },
  { to = "ap-northeast-1", rtt_p50 = "147ms", loss = "0.03%", verdict = "adopt" },
]
"#;
    let prof = Profile::from_toml_str(src).unwrap();
    let paths = &prof.meta.as_ref().unwrap().validated_on[0].paths;
    assert_eq!(paths.len(), 2);
    assert_eq!(paths[0].pmtu, Some(1500));
    assert_eq!(paths[1].pmtu, None);

    // Round-trip serialization must keep `pmtu = 1500` on measured paths and omit `pmtu` when None.
    let rendered = toml::to_string(&prof).unwrap();
    let reparsed = Profile::from_toml_str(&rendered).unwrap();
    let re_paths = &reparsed.meta.as_ref().unwrap().validated_on[0].paths;
    assert_eq!(re_paths[0].pmtu, Some(1500));
    assert_eq!(re_paths[1].pmtu, None);
    assert_eq!(
        rendered.matches("pmtu").count(),
        1,
        "missing PMTU must not be serialized as a fabricated numeric value:\n{rendered}"
    );
}
