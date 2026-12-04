use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tokio_tune::Profile;
use tokio_tune_loadgen::{
    ArrivalMode, Error, ExternalRunSpec, ExternalTool, GrpcDriver, GrpcDriverConfig, HdrHistogram,
    Http1Driver, Http1DriverConfig, HttpMethod, LoadConfig, PayloadRange, QuinnDriver,
    QuinnDriverConfig, RequestOutcome, WeightedWorkload, Workload, build_command, parse_ghz_json,
    parse_h2load_output, parse_oha_json, run_load,
};
use tokio_tune_probe::{ProbeClient, ProbeDelta};
use tokio_tune_ref_server::{
    DEFAULT_REF_PROFILE_TOML, ReadyInfo, RefServerConfig, RefServerHandle,
};

struct MockWorkload {
    name: String,
    est_bytes: u64,
    tx: u64,
    rx: u64,
    delay: Duration,
    ok: bool,
    calls: Arc<AtomicU64>,
}

impl Workload for MockWorkload {
    fn name(&self) -> &str {
        &self.name
    }

    fn max_request_bytes(&self) -> Option<u64> {
        Some(self.est_bytes)
    }

    fn execute(&self, _seq: u64) -> Pin<Box<dyn Future<Output = RequestOutcome> + Send + '_>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            if self.ok {
                RequestOutcome::ok(self.tx, self.rx)
            } else {
                RequestOutcome::err(self.tx, self.rx, "simulated failure")
            }
        })
    }
}

/// Simulates a server that stalls all incoming requests arriving inside a wall
/// window `[stall_start, stall_end]` until `stall_end`, while serving other
/// requests quickly.
struct StallingWorkload {
    start: Instant,
    stall_start: Duration,
    stall_end: Duration,
}

impl Workload for StallingWorkload {
    fn name(&self) -> &str {
        "stalling"
    }

    fn max_request_bytes(&self) -> Option<u64> {
        Some(128)
    }

    fn execute(&self, _seq: u64) -> Pin<Box<dyn Future<Output = RequestOutcome> + Send + '_>> {
        Box::pin(async move {
            let now = Instant::now();
            let elapsed = now.saturating_duration_since(self.start);
            if elapsed >= self.stall_start && elapsed < self.stall_end {
                let release_at = self.start + self.stall_end;
                tokio::time::sleep_until(tokio::time::Instant::from_std(release_at)).await;
            } else {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            RequestOutcome::ok(64, 64)
        })
    }
}

#[test]
fn hdr_histogram_accuracy_bounds_merge_and_clamping() {
    let mut h1 = HdrHistogram::new_default();
    let mut h2 = HdrHistogram::new_default();
    let mut all_samples = Vec::with_capacity(10_000);

    // Multi-modal distribution spanning 1ns .. 5s (7+ orders of magnitude).
    for i in 0u64..10_000 {
        let sample = if i < 2048 {
            i // exact single-unit region
        } else if i < 7000 {
            10_000 + (i - 2048) * 37 // tens of us
        } else if i < 9500 {
            2_000_000 + (i - 7000) * 1_111 // single-digit ms
        } else if i < 9950 {
            250_000_000 + (i - 9500) * 500_000 // hundreds of ms
        } else {
            4_000_000_000 + (i - 9950) * 20_000_000 // multi-second tail
        };
        all_samples.push(sample);
        if i % 2 == 0 {
            assert!(h1.record(sample));
        } else {
            assert!(h2.record(sample));
        }
    }

    h1.merge(&h2).expect("merge compatible histograms");
    all_samples.sort_unstable();

    assert_eq!(h1.count(), 10_000);
    assert_eq!(h1.clamped_count(), 0);
    assert_eq!(h1.min(), *all_samples.first().unwrap());
    assert_eq!(h1.max(), *all_samples.last().unwrap());
    let exact_mean = all_samples.iter().map(|&v| v as f64).sum::<f64>() / all_samples.len() as f64;
    assert!((h1.mean() - exact_mean).abs() < 1e-3);

    // Every quantile must agree within 0.1% relative error (3 sig digits => < 1/1024).
    for q in [0.0, 0.10, 0.50, 0.90, 0.95, 0.99, 0.999, 1.0] {
        let est = h1.value_at_quantile(q).unwrap();
        let rank = if q == 0.0 {
            0
        } else {
            ((q * all_samples.len() as f64).ceil() as usize).clamp(1, all_samples.len()) - 1
        };
        let exact = all_samples[rank];
        if exact <= 2047 {
            assert_eq!(est, exact, "exact single-unit quantile mismatch at q={q}");
        } else {
            let rel_err = est.abs_diff(exact) as f64 / exact as f64;
            assert!(
                rel_err <= 0.001,
                "quantile q={q} error too high: est={est}, exact={exact}, rel_err={rel_err}"
            );
        }
    }

    let summary = h1.summary();
    assert_eq!(summary.count, 10_000);
    assert_eq!(summary.min_ns, h1.min());
    assert_eq!(summary.max_ns, h1.max());
    assert!(summary.p50_ns <= summary.p90_ns);
    assert!(summary.p90_ns <= summary.p95_ns);
    assert!(summary.p95_ns <= summary.p99_ns);
    assert!(summary.p99_ns <= summary.p999_ns);
    assert!(!h1.non_zero_bins().is_empty());

    // Clamping & incompatible merge & validation errors.
    let mut small = HdrHistogram::new(100_000, 2).unwrap();
    assert!(small.is_empty());
    assert_eq!(small.min(), 0);
    assert_eq!(small.max(), 0);
    assert_eq!(small.mean(), 0.0);
    assert_eq!(small.summary().count, 0);
    assert!(small.record(50_000));
    assert!(!small.record(500_000)); // clamped to 100_000
    assert_eq!(small.clamped_count(), 1);
    assert_eq!(small.max(), 100_000);

    assert!(matches!(h1.merge(&small), Err(Error::Histogram(_))));
    assert!(HdrHistogram::new(1000, 0).is_err());
    assert!(HdrHistogram::new(1000, 5).is_err());
    assert!(HdrHistogram::new(1, 3).is_err());
    assert!(h1.value_at_quantile(-0.01).is_err());
    assert!(h1.value_at_quantile(1.01).is_err());
    assert!(h1.value_at_quantile(f64::NAN).is_err());
}

#[test]
fn payload_range_parsing_and_deterministic_generation() {
    let range: PayloadRange = "1KiB..64KiB".parse().unwrap();
    assert_eq!(range.min_bytes, 1024);
    assert_eq!(range.max_bytes, 65_536);
    assert_eq!(range.to_string(), "1024B..65536B");

    let inclusive: PayloadRange = "512B..=2KiB".parse().unwrap();
    assert_eq!(inclusive.min_bytes, 512);
    assert_eq!(inclusive.max_bytes, 2048);

    let fixed: PayloadRange = "4KiB".parse().unwrap();
    assert_eq!(fixed.min_bytes, 4096);
    assert_eq!(fixed.max_bytes, 4096);
    assert_eq!(fixed.to_string(), "4096B");

    let a1 = range.generate(42, 7);
    let a2 = range.generate(42, 7);
    let b = range.generate(42, 8);
    assert_eq!(a1, a2);
    assert_ne!(a1, b);
    assert!((1024..=65_536).contains(&a1.len()));

    assert!("64KiB..1KiB".parse::<PayloadRange>().is_err());
    assert!("".parse::<PayloadRange>().is_err());
    assert!("bogus".parse::<PayloadRange>().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_loop_scheduler_avoids_coordinated_omission_under_stalled_responses() {
    // Offer 100 rps (every 10ms) for 400ms (~40 requests).
    // Server stalls from t=60ms until t=260ms (200ms freeze).
    // An open-loop generator keeps dispatching every 10ms during the freeze,
    // so ~20 requests accumulate queueing delay of 10ms..200ms!
    let workload = Arc::new(StallingWorkload {
        start: Instant::now(),
        stall_start: Duration::from_millis(60),
        stall_end: Duration::from_millis(260),
    });

    let mut cfg = LoadConfig::new(100.0, Duration::from_millis(400));
    cfg.max_in_flight = 512;
    cfg.request_timeout = Duration::from_secs(2);
    cfg.drain_timeout = Duration::from_secs(2);

    let report = run_load(cfg, vec![WeightedWorkload::new(1.0, workload)])
        .await
        .expect("run_load");

    assert!(!report.stopped_by_byte_cap);
    assert!(
        report.aggregate.scheduled >= 35,
        "expected ~40 open-loop arrivals, got {}",
        report.aggregate.scheduled
    );
    assert_eq!(report.aggregate.ok, report.aggregate.scheduled);
    assert_eq!(report.aggregate.errors, 0);
    assert_eq!(report.aggregate.timed_out, 0);
    // Coordinated-omission check: p90 and p99 MUST reflect the 200ms stall queue!
    assert!(
        report.aggregate.latency.p90_ns >= 100_000_000,
        "expected p90 >= 100ms under 200ms stall, got {}ns",
        report.aggregate.latency.p90_ns
    );
    assert!(
        report.aggregate.latency.p99_ns >= 160_000_000,
        "expected p99 >= 160ms under 200ms stall, got {}ns",
        report.aggregate.latency.p99_ns
    );

    // Also verify Poisson arrivals, warmup exclusion, max_in_flight rejection, and error accounting.
    let slow_calls = Arc::new(AtomicU64::new(0));
    let slow = Arc::new(MockWorkload {
        name: "slow".to_owned(),
        est_bytes: 64,
        tx: 32,
        rx: 32,
        delay: Duration::from_millis(80),
        ok: false,
        calls: Arc::clone(&slow_calls),
    });
    let mut cfg2 = LoadConfig::new(200.0, Duration::from_millis(120));
    cfg2.warmup = Duration::from_millis(40);
    cfg2.arrival = ArrivalMode::Poisson;
    cfg2.max_in_flight = 2; // intentionally tiny so arrivals reject instead of stalling clock
    cfg2.request_timeout = Duration::from_millis(200);
    cfg2.drain_timeout = Duration::from_millis(200);
    let report2 = run_load(cfg2, vec![WeightedWorkload::new(1.0, slow)])
        .await
        .expect("poisson run");
    assert!(report2.warmup_requests > 0);
    assert!(
        report2.aggregate.rejected_in_flight > 0,
        "expected in-flight rejections without blocking schedule"
    );
    assert!(report2.aggregate.errors > 0);
    assert!(report2.aggregate.error_rate > 0.99);

    // Config validation errors.
    let dummy = Arc::new(MockWorkload {
        name: "a".to_owned(),
        est_bytes: 10,
        tx: 5,
        rx: 5,
        delay: Duration::ZERO,
        ok: true,
        calls: Arc::new(AtomicU64::new(0)),
    });
    assert!(
        run_load(
            LoadConfig::new(0.0, Duration::from_secs(1)),
            vec![WeightedWorkload::new(1.0, Arc::clone(&dummy) as _)]
        )
        .await
        .is_err()
    );
    assert!(
        run_load(
            LoadConfig::new(10.0, Duration::ZERO),
            vec![WeightedWorkload::new(1.0, Arc::clone(&dummy) as _)]
        )
        .await
        .is_err()
    );
    assert!(
        run_load(
            LoadConfig::new(10.0, Duration::from_secs(1)),
            vec![
                WeightedWorkload::new(1.0, Arc::clone(&dummy) as _),
                WeightedWorkload::new(1.0, Arc::clone(&dummy) as _),
            ]
        )
        .await
        .is_err(),
        "duplicate workload names must be rejected"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_bytes_hard_cap_stops_early_including_warmup_and_timeouts() {
    // 1. Normal completion cap: 2000 bytes/req, cap = 10_000 -> at most 5 requests.
    let calls = Arc::new(AtomicU64::new(0));
    let w = Arc::new(MockWorkload {
        name: "bulk".to_owned(),
        est_bytes: 2000,
        tx: 1000,
        rx: 1000,
        delay: Duration::from_millis(2),
        ok: true,
        calls: Arc::clone(&calls),
    });
    let mut cfg = LoadConfig::new(500.0, Duration::from_secs(5));
    cfg.max_bytes = Some(10_000);
    let started = Instant::now();
    let report = run_load(cfg, vec![WeightedWorkload::new(1.0, w)])
        .await
        .expect("max_bytes run");
    assert!(report.stopped_by_byte_cap);
    assert!(report.total_bytes_tx + report.total_bytes_rx <= 10_000);
    assert_eq!(report.aggregate.ok, 5);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "must stop immediately upon reaching max_bytes rather than running full 5s"
    );

    // 2. Warmup bytes count toward max_bytes.
    let w2 = Arc::new(MockWorkload {
        name: "warm".to_owned(),
        est_bytes: 2000,
        tx: 1000,
        rx: 1000,
        delay: Duration::ZERO,
        ok: true,
        calls: Arc::new(AtomicU64::new(0)),
    });
    let mut cfg_warm = LoadConfig::new(500.0, Duration::from_secs(2));
    cfg_warm.warmup = Duration::from_millis(100);
    cfg_warm.max_bytes = Some(6_000);
    let report_warm = run_load(cfg_warm, vec![WeightedWorkload::new(1.0, w2)])
        .await
        .expect("warmup byte cap");
    assert!(report_warm.stopped_by_byte_cap);
    assert!(report_warm.total_bytes_tx + report_warm.total_bytes_rx <= 6_000);
    assert!(report_warm.warmup_requests <= 3);

    // 3. Timed-out requests MUST still be charged against max_bytes (prevents egress cap bypass).
    let timeout_calls = Arc::new(AtomicU64::new(0));
    let hanging = Arc::new(MockWorkload {
        name: "hanging".to_owned(),
        est_bytes: 4000,
        tx: 2000,
        rx: 2000,
        delay: Duration::from_secs(2),
        ok: true,
        calls: Arc::clone(&timeout_calls),
    });
    let mut cfg_to = LoadConfig::new(500.0, Duration::from_secs(2));
    cfg_to.request_timeout = Duration::from_millis(25);
    cfg_to.drain_timeout = Duration::from_millis(200);
    cfg_to.max_bytes = Some(12_000);
    let report_to = run_load(cfg_to, vec![WeightedWorkload::new(1.0, hanging)])
        .await
        .expect("timeout byte cap");
    assert!(report_to.stopped_by_byte_cap);
    assert_eq!(report_to.aggregate.timed_out, 3);
    assert_eq!(report_to.estimated_timeout_bytes, 12_000);
    assert_eq!(timeout_calls.load(Ordering::Relaxed), 3);

    // 4. Zero byte cap dispatches zero requests cleanly.
    let zero_calls = Arc::new(AtomicU64::new(0));
    let w_zero = Arc::new(MockWorkload {
        name: "zero".to_owned(),
        est_bytes: 100,
        tx: 50,
        rx: 50,
        delay: Duration::ZERO,
        ok: true,
        calls: Arc::clone(&zero_calls),
    });
    let mut cfg_zero = LoadConfig::new(100.0, Duration::from_millis(100));
    cfg_zero.max_bytes = Some(0);
    let report_zero = run_load(cfg_zero, vec![WeightedWorkload::new(1.0, w_zero)])
        .await
        .expect("zero byte cap");
    assert!(report_zero.stopped_by_byte_cap);
    assert_eq!(zero_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn external_tool_builders_and_parsers_oha_ghz_h2load() {
    // 1. oha command + JSON parser.
    let oha_cmd = build_command(&ExternalRunSpec {
        tool: ExternalTool::Oha,
        target: "http://127.0.0.1:8080/items/1".to_owned(),
        rate_rps: 500.0,
        duration: Duration::from_secs(10),
        concurrency: 32,
        proto: None,
        method: None,
        insecure: false,
        extra_args: vec!["--latency-correction".to_owned()],
    })
    .unwrap();
    assert_eq!(oha_cmd.program, "oha");
    assert!(oha_cmd.args.contains(&"json".to_owned()));
    assert!(oha_cmd.args.contains(&"500".to_owned()));

    let oha_json = r#"{
        "summary": {
            "successRate": 0.99,
            "requestsPerSec": 498.5,
            "average": 0.0021,
            "fastest": 0.0003,
            "slowest": 0.025
        },
        "latencyPercentiles": {
            "p50": 0.0018,
            "p90": 0.0042,
            "p95": 0.0061,
            "p99": 0.0125,
            "p99.9": 0.021
        },
        "statusCodeDistribution": { "200": 990 },
        "errorDistribution": { "timeout": 10 }
    }"#;
    let oha_sum = parse_oha_json(oha_json).unwrap();
    assert_eq!(oha_sum.total_requests, 1000);
    assert_eq!(oha_sum.succeeded, 990);
    assert_eq!(oha_sum.failed, 10);
    assert_eq!(oha_sum.p99_ns, Some(12_500_000));
    assert_eq!(oha_sum.p999_ns, Some(21_000_000));

    // 2. ghz command + JSON parser.
    let ghz_cmd = build_command(&ExternalRunSpec {
        tool: ExternalTool::Ghz,
        target: "127.0.0.1:50051".to_owned(),
        rate_rps: 300.0,
        duration: Duration::from_secs(15),
        concurrency: 16,
        proto: Some("proto/api.proto".to_owned()),
        method: Some("api.V1/Get".to_owned()),
        insecure: true,
        extra_args: vec![],
    })
    .unwrap();
    assert_eq!(ghz_cmd.program, "ghz");
    assert!(ghz_cmd.args.contains(&"--insecure".to_owned()));
    assert!(ghz_cmd.args.contains(&"api.V1/Get".to_owned()));

    let ghz_json = r#"{
        "count": 5000,
        "rps": 300.2,
        "average": 1400000,
        "fastest": 200000,
        "slowest": 19000000,
        "statusCodeDistribution": { "OK": 4995, "Unavailable": 5 },
        "latencyDistribution": [
            { "percentage": 50, "latency": 1200000 },
            { "percentage": 90, "latency": 2800000 },
            { "percentage": 95, "latency": 4100000 },
            { "percentage": 99, "latency": 9500000 },
            { "percentage": 99.9, "latency": 17000000 }
        ]
    }"#;
    let ghz_sum = parse_ghz_json(ghz_json).unwrap();
    assert_eq!(ghz_sum.total_requests, 5000);
    assert_eq!(ghz_sum.succeeded, 4995);
    assert_eq!(ghz_sum.failed, 5);
    assert_eq!(ghz_sum.p99_ns, Some(9_500_000));

    // 3. h2load command + text parser (aggregate rate_rps -> per-client --rps!).
    let h2_cmd = build_command(&ExternalRunSpec {
        tool: ExternalTool::H2load,
        target: "http://127.0.0.1:8080/".to_owned(),
        rate_rps: 1000.0,
        duration: Duration::from_secs(10),
        concurrency: 8,
        proto: None,
        method: None,
        insecure: false,
        extra_args: vec!["-m".to_owned(), "16".to_owned()],
    })
    .unwrap();
    assert_eq!(h2_cmd.program, "h2load");
    let rps_pos = h2_cmd.args.iter().position(|a| a == "--rps").unwrap();
    assert_eq!(
        h2_cmd.args[rps_pos + 1],
        "125",
        "1000 aggregate RPS / 8 clients must pass --rps 125 per client"
    );

    // Fractional per-client rate (100 aggregate / 8 clients = 12.5 per client).
    let h2_frac = build_command(&ExternalRunSpec {
        tool: ExternalTool::H2load,
        target: "http://127.0.0.1:8080/".to_owned(),
        rate_rps: 100.0,
        duration: Duration::from_secs(10),
        concurrency: 8,
        proto: None,
        method: None,
        insecure: false,
        extra_args: vec![],
    })
    .unwrap();
    let frac_pos = h2_frac.args.iter().position(|a| a == "--rps").unwrap();
    assert_eq!(h2_frac.args[frac_pos + 1], "12.5");

    // Reject per-client underflow that would turn into `--rps 0` (unlimited in h2load).
    assert!(
        build_command(&ExternalRunSpec {
            tool: ExternalTool::H2load,
            target: "http://127.0.0.1:8080/".to_owned(),
            rate_rps: 1.0,
            duration: Duration::from_secs(10),
            concurrency: 10_000_000,
            proto: None,
            method: None,
            insecure: false,
            extra_args: vec![],
        })
        .is_err()
    );

    let h2_out = "\
finished in 10.00s, 999.40 req/s, 1.25MB/s
requests: 10000 total, 10000 started, 10000 done, 9998 succeeded, 2 failed, 0 errored, 0 timeout
status codes: 9998 2xx, 0 3xx, 0 4xx, 2 5xx
time for request:      120us     18.42ms      1.45ms       890us    91.20%
";
    let h2_sum = parse_h2load_output(h2_out).unwrap();
    assert_eq!(h2_sum.total_requests, 10_000);
    assert_eq!(h2_sum.succeeded, 9998);
    assert_eq!(h2_sum.failed, 2);
    assert_eq!(h2_sum.min_ns, Some(120_000));
    assert_eq!(h2_sum.max_ns, Some(18_420_000));
    assert_eq!(h2_sum.mean_ns, Some(1_450_000));
    assert_eq!(h2_sum.status_codes.get("2xx"), Some(&9998));

    // Validation & parse error paths.
    assert!(
        build_command(&ExternalRunSpec {
            tool: ExternalTool::Ghz,
            target: "127.0.0.1:50051".to_owned(),
            rate_rps: 10.0,
            duration: Duration::from_secs(1),
            concurrency: 1,
            proto: None,
            method: None,
            insecure: true,
            extra_args: vec![],
        })
        .is_err()
    );
    assert!(
        build_command(&ExternalRunSpec {
            tool: ExternalTool::Oha,
            target: "http://127.0.0.1\nmalicious".to_owned(),
            rate_rps: 10.0,
            duration: Duration::from_secs(1),
            concurrency: 1,
            proto: None,
            method: None,
            insecure: false,
            extra_args: vec![],
        })
        .is_err()
    );
    assert!(parse_oha_json("{}").is_err());
    assert!(parse_ghz_json("{}").is_err());
    assert!(parse_h2load_output("no summary here").is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_ref_server_all_protocols_mixed_weights_and_probe() {
    let dir = TempDir::new().unwrap();
    let ca_path = dir.path().join("ca.pem");
    let ready_path = dir.path().join("ready.json");

    let mut srv_cfg = RefServerConfig::ephemeral_loopback();
    srv_cfg.write_ca_cert = Some(ca_path.clone());
    srv_cfg.ready_file = Some(ready_path.clone());
    let server = RefServerHandle::start(srv_cfg)
        .await
        .expect("start ref-server");

    let ready: ReadyInfo =
        serde_json::from_str(&std::fs::read_to_string(&ready_path).unwrap()).unwrap();
    assert_eq!(ready, *server.ready_info());
    let ca_pem = std::fs::read(&ca_path).unwrap();
    assert_eq!(ca_pem, server.ca_cert_pem());

    let probe_addr = ready.probe_tcp_addr.expect("probe tcp bound");
    let probe_before = ProbeClient::fetch_tcp(probe_addr)
        .await
        .expect("fetch probe before");
    assert!(
        probe_before
            .sockets
            .iter()
            .any(|s| s.section == "quic_public")
    );
    assert!(probe_before.sockets.iter().any(|s| s.section == "grpc"));
    assert!(probe_before.sockets.iter().any(|s| s.section == "rest"));

    let profile = Profile::from_toml_str(DEFAULT_REF_PROFILE_TOML).unwrap();

    // 1. Quinn driver (bidirectional QUIC stream RPC configured via tokio-tune-quinn).
    let mut q_cfg = QuinnDriverConfig::new(ready.quic_addr, "localhost", ca_pem.clone());
    q_cfg.payload = PayloadRange::new(512, 4096).unwrap();
    q_cfg.connections = 2;
    q_cfg.streams_per_conn = 4;
    q_cfg.profile = Some((profile.clone(), "public".to_owned()));
    let quinn_driver = Arc::new(QuinnDriver::connect(q_cfg).await.expect("connect quinn"));

    // 2. gRPC driver (Tonic HTTP/2 unary RPC to /api.V1/Get configured via tokio-tune-tonic).
    let mut g_cfg = GrpcDriverConfig::new(format!("http://{}", ready.grpc_addr), "api.V1/Get");
    g_cfg.payload = PayloadRange::new(128, 1024).unwrap();
    g_cfg.connections = 2;
    g_cfg.profile = Some((profile.clone(), "grpc".to_owned()));
    let grpc_driver = Arc::new(GrpcDriver::connect(g_cfg).await.expect("connect grpc"));

    // 3. HTTP/1.1 driver (Hyper keep-alive GET /items/{rand}?bytes=512 via tokio-tune-hyper).
    let mut h_cfg = Http1DriverConfig::new(ready.http_addr);
    h_cfg.path_template = "/items/{rand}?bytes=512".to_owned();
    h_cfg.connections = 4;
    h_cfg.profile = Some((profile.clone(), "rest".to_owned()));
    let http1_driver = Arc::new(Http1Driver::connect(h_cfg).await.expect("connect http1"));

    // Run §11 weighted mixed-traffic workload (50% QUIC, 30% gRPC, 20% HTTP/1.1).
    let mut load_cfg = LoadConfig::new(200.0, Duration::from_millis(500));
    load_cfg.warmup = Duration::from_millis(100);
    load_cfg.drain_timeout = Duration::from_secs(2);
    let report = run_load(
        load_cfg,
        vec![
            WeightedWorkload::new(0.5, Arc::clone(&quinn_driver) as _),
            WeightedWorkload::new(0.3, Arc::clone(&grpc_driver) as _),
            WeightedWorkload::new(0.2, Arc::clone(&http1_driver) as _),
        ],
    )
    .await
    .expect("mixed load run");

    assert!(!report.stopped_by_byte_cap);
    assert!(report.warmup_requests > 0);
    assert!(
        report.aggregate.ok >= 60,
        "expected >= 60 successful mixed requests, got {:?}",
        report.aggregate
    );
    assert_eq!(report.aggregate.errors, 0);
    assert_eq!(report.aggregate.timed_out, 0);
    assert!(report.aggregate.goodput_rps > 50.0);
    assert!(report.total_bytes_tx > 0 && report.total_bytes_rx > 0);

    let q_metrics = report.per_workload.get("quic-rpc").unwrap();
    let g_metrics = report.per_workload.get("grpc-unary").unwrap();
    let h_metrics = report.per_workload.get("rest-get").unwrap();
    assert!(q_metrics.ok > 0 && g_metrics.ok > 0 && h_metrics.ok > 0);
    assert!(
        q_metrics.scheduled > h_metrics.scheduled,
        "50% weight quic-rpc ({}) should exceed 20% weight rest-get ({})",
        q_metrics.scheduled,
        h_metrics.scheduled
    );

    assert!(report.telemetry.available_cpus >= 1);
    if cfg!(target_os = "linux") {
        assert!(report.telemetry.cpu_available);
    }

    // Exercise HTTP/1.1 POST echo and gRPC /tokio_tune.Ref/Echo and 404 error path.
    let mut post_cfg = Http1DriverConfig::new(ready.http_addr);
    post_cfg.name = "rest-post".to_owned();
    post_cfg.method = HttpMethod::Post;
    post_cfg.path_template = "/echo".to_owned();
    post_cfg.payload = PayloadRange::fixed(256);
    post_cfg.connections = 2;
    let post_driver = Arc::new(Http1Driver::connect(post_cfg).await.expect("connect post"));
    let post_out = post_driver.execute(1).await;
    assert!(post_out.ok, "POST echo failed: {post_out:?}");
    assert!(post_out.bytes_rx >= 256);

    let mut ref_grpc_cfg = GrpcDriverConfig::new(
        format!("http://{}", ready.grpc_addr),
        "/tokio_tune.Ref/Echo",
    );
    ref_grpc_cfg.connections = 1;
    let ref_grpc = GrpcDriver::connect(ref_grpc_cfg).await.unwrap();
    let g_out = ref_grpc.execute(1).await;
    assert!(g_out.ok, "gRPC Ref/Echo failed: {g_out:?}");

    let mut not_found_cfg = Http1DriverConfig::new(ready.http_addr);
    not_found_cfg.path_template = "/nonexistent".to_owned();
    not_found_cfg.connections = 1;
    let nf_driver = Http1Driver::connect(not_found_cfg).await.unwrap();
    let nf_out = nf_driver.execute(1).await;
    assert!(!nf_out.ok);

    // Fetch after-load probe snapshot and compute a valid ProbeDelta.
    let probe_after = ProbeClient::fetch_tcp(probe_addr)
        .await
        .expect("fetch probe after");
    let delta = ProbeDelta::between(&probe_before, &probe_after).expect("valid ProbeDelta");
    assert!(delta.elapsed_ns > 0);

    quinn_driver.close().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_runs_all_three_drivers_against_ref_server_and_validates_errors() {
    let dir = TempDir::new().unwrap();
    let ca_path = dir.path().join("ca.pem");
    let profile_path = dir.path().join("profile.toml");
    std::fs::write(&profile_path, DEFAULT_REF_PROFILE_TOML).unwrap();

    let mut srv_cfg = RefServerConfig::ephemeral_loopback();
    srv_cfg.write_ca_cert = Some(ca_path.clone());
    let server = RefServerHandle::start(srv_cfg).await.expect("start ref");
    let ready = server.ready_info().clone();

    // 1. CLI --driver quinn with --profile, --ca-cert, --max-bytes, --out
    let quinn_out = dir.path().join("quinn.json");
    let q_report = tokio_tune_loadgen::cli::run_with_args([
        "tokio-tune-loadgen",
        "--driver",
        "quinn",
        "--target",
        &ready.quic_addr.to_string(),
        "--ca-cert",
        ca_path.to_str().unwrap(),
        "--profile",
        profile_path.to_str().unwrap(),
        "--rate",
        "80",
        "--duration",
        "150ms",
        "--payload",
        "512B..1KiB",
        "--connections",
        "2",
        "--streams-per-conn",
        "4",
        "--max-bytes",
        "1MiB",
        "--out",
        quinn_out.to_str().unwrap(),
    ])
    .await
    .expect("cli quinn");
    assert!(q_report.aggregate.ok > 0);
    assert!(quinn_out.exists());

    // 2. CLI --driver grpc with --profile and --arrival poisson
    let g_report = tokio_tune_loadgen::cli::run_with_args([
        "tokio-tune-loadgen",
        "--driver",
        "grpc",
        "--target",
        &format!("http://{}", ready.grpc_addr),
        "--profile",
        profile_path.to_str().unwrap(),
        "--arrival",
        "poisson",
        "--rate",
        "80",
        "--duration",
        "150ms",
        "--connections",
        "2",
    ])
    .await
    .expect("cli grpc");
    assert!(g_report.aggregate.ok > 0);

    // 3. CLI --driver http1 (POST) with --profile and --out
    let h_out = dir.path().join("http1.json");
    let h_report = tokio_tune_loadgen::cli::run_with_args([
        "tokio-tune-loadgen",
        "--driver",
        "http1",
        "--target",
        &ready.http_addr.to_string(),
        "--http-method",
        "post",
        "--path",
        "/echo",
        "--profile",
        profile_path.to_str().unwrap(),
        "--rate",
        "80",
        "--duration",
        "150ms",
        "--payload",
        "256B",
        "--connections",
        "2",
        "--out",
        h_out.to_str().unwrap(),
    ])
    .await
    .expect("cli http1");
    assert!(h_report.aggregate.ok > 0);
    assert!(h_out.exists());

    // 4. Real compiled binary invocation via CARGO_BIN_EXE_tokio-tune-loadgen
    let bin_out = dir.path().join("bin_http1.json");
    let status = tokio::process::Command::new(env!("CARGO_BIN_EXE_tokio-tune-loadgen"))
        .args([
            "--driver",
            "http1",
            "--target",
            &ready.http_addr.to_string(),
            "--rate",
            "50",
            "--duration",
            "100ms",
            "--connections",
            "2",
            "--out",
            bin_out.to_str().unwrap(),
        ])
        .status()
        .await
        .expect("spawn loadgen binary");
    assert!(status.success());
    assert!(bin_out.exists());

    // 5. CLI validation error paths
    assert!(
        tokio_tune_loadgen::cli::run_with_args([
            "tokio-tune-loadgen",
            "--driver",
            "quinn",
            "--target",
            &ready.quic_addr.to_string(),
            "--duration",
            "100ms",
        ])
        .await
        .is_err(),
        "quinn without --ca-cert must error"
    );
    assert!(
        tokio_tune_loadgen::cli::run_with_args([
            "tokio-tune-loadgen",
            "--driver",
            "http1",
            "--target",
            "not-a-socket-addr",
            "--duration",
            "100ms",
        ])
        .await
        .is_err()
    );
    assert!(
        tokio_tune_loadgen::cli::run_with_args([
            "tokio-tune-loadgen",
            "--driver",
            "http1",
            "--target",
            &ready.http_addr.to_string(),
            "--duration",
            "bogus",
        ])
        .await
        .is_err()
    );

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drivers_and_external_validation_error_paths() {
    let lo: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();

    // Quinn validation errors.
    let mut bad_q = QuinnDriverConfig::new(lo, "localhost", b"not-a-pem".to_vec());
    bad_q.name = " ".to_owned();
    assert!(QuinnDriver::connect(bad_q.clone()).await.is_err());
    bad_q.name = "q".to_owned();
    bad_q.connections = 0;
    assert!(QuinnDriver::connect(bad_q.clone()).await.is_err());
    bad_q.connections = 1;
    bad_q.streams_per_conn = 0;
    assert!(QuinnDriver::connect(bad_q.clone()).await.is_err());
    bad_q.streams_per_conn = 1;
    bad_q.server_name = "".to_owned();
    assert!(QuinnDriver::connect(bad_q.clone()).await.is_err());
    bad_q.server_name = "localhost".to_owned();
    assert!(QuinnDriver::connect(bad_q).await.is_err()); // invalid PEM

    // gRPC validation errors.
    let mut bad_g = GrpcDriverConfig::new("http://127.0.0.1:1", "api.V1/Get");
    bad_g.name = "".to_owned();
    assert!(GrpcDriver::connect(bad_g.clone()).await.is_err());
    bad_g.name = "g".to_owned();
    bad_g.connections = 0;
    assert!(GrpcDriver::connect(bad_g.clone()).await.is_err());
    bad_g.connections = 1;
    bad_g.method = "no-slash".to_owned();
    assert!(GrpcDriver::connect(bad_g.clone()).await.is_err());
    bad_g.method = "api.V1/Get".to_owned();
    bad_g.target_uri = "not a valid uri :::".to_owned();
    assert!(GrpcDriver::connect(bad_g).await.is_err());

    // HTTP/1.1 validation errors.
    let mut bad_h = Http1DriverConfig::new(lo);
    bad_h.name = "".to_owned();
    assert!(Http1Driver::connect(bad_h.clone()).await.is_err());
    bad_h.name = "h".to_owned();
    bad_h.connections = 0;
    assert!(Http1Driver::connect(bad_h.clone()).await.is_err());
    bad_h.connections = 1;
    bad_h.path_template = "relative-no-slash".to_owned();
    assert!(Http1Driver::connect(bad_h.clone()).await.is_err());
    bad_h.path_template = "/ok".to_owned();
    bad_h.host_header = Some("bad\r\nheader".to_owned());
    assert!(Http1Driver::connect(bad_h).await.is_err());

    // External runner error paths (missing binary + failing command).
    let missing = tokio_tune_loadgen::ExternalCommand {
        tool: ExternalTool::Oha,
        program: "tokio-tune-definitely-not-installed-binary-xyz".to_owned(),
        args: vec![],
    };
    assert!(
        tokio_tune_loadgen::run_external_command(&missing)
            .await
            .is_err()
    );

    #[cfg(unix)]
    {
        let failing = tokio_tune_loadgen::ExternalCommand {
            tool: ExternalTool::H2load,
            program: "/bin/false".to_owned(),
            args: vec![],
        };
        assert!(
            tokio_tune_loadgen::run_external_command(&failing)
                .await
                .is_err()
        );
    }

    // LoadConfig edge validation errors.
    let mut bad_cfg = LoadConfig::new(10.0, Duration::from_secs(1));
    bad_cfg.max_in_flight = 0;
    assert!(bad_cfg.validate().is_err());
    bad_cfg.max_in_flight = 1;
    bad_cfg.request_timeout = Duration::ZERO;
    assert!(bad_cfg.validate().is_err());
    bad_cfg.request_timeout = Duration::from_secs(1);
    bad_cfg.cpu_saturation_threshold = 0.0;
    assert!(bad_cfg.validate().is_err());
    bad_cfg.cpu_saturation_threshold = 0.8;
    bad_cfg.loadgen_cpus = Some(0);
    assert!(bad_cfg.validate().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn low_rate_window_does_not_cancel_early_and_cpu_samples_before_drain() {
    // 1. Codex 4738572716: 0.5 rps with 350ms measurement window and 50ms drain_timeout.
    // The sole arrival at t=0 takes 180ms (finishes INSIDE the 350ms window, well after 50ms).
    // Must complete cleanly instead of being canceled at t=50ms!
    let low_rate = Arc::new(MockWorkload {
        name: "low-rate".to_owned(),
        est_bytes: 64,
        tx: 32,
        rx: 32,
        delay: Duration::from_millis(180),
        ok: true,
        calls: Arc::new(AtomicU64::new(0)),
    });
    let mut cfg = LoadConfig::new(0.5, Duration::from_millis(350));
    cfg.request_timeout = Duration::from_secs(2);
    cfg.drain_timeout = Duration::from_millis(50);
    let report = run_load(cfg, vec![WeightedWorkload::new(1.0, low_rate)])
        .await
        .expect("low-rate run");
    assert_eq!(report.aggregate.scheduled, 1);
    assert_eq!(report.aggregate.ok, 1);
    assert_eq!(report.aggregate.timed_out, 0);

    // 2. Codex 4738572726: CPU is sampled at `measure_end` BEFORE waiting on slow post-window
    // stragglers during `drain_timeout`, so idle drain does not dilute CPU saturation.
    struct CpuThenStraggleWorkload;
    impl Workload for CpuThenStraggleWorkload {
        fn name(&self) -> &str {
            "cpu-straggle"
        }
        fn execute(&self, seq: u64) -> Pin<Box<dyn Future<Output = RequestOutcome> + Send + '_>> {
            Box::pin(async move {
                if seq == 0 {
                    // Burn ~70ms of real user CPU inside a 150ms measurement window (~0.45 core).
                    let spin_end = Instant::now() + Duration::from_millis(70);
                    let mut acc = 0u64;
                    while Instant::now() < spin_end {
                        acc = acc.wrapping_add(1);
                    }
                    std::hint::black_box(acc);
                    RequestOutcome::ok(16, 16)
                } else {
                    // Straggler finishes 500ms AFTER the 150ms measurement window (during drain).
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    RequestOutcome::ok(16, 16)
                }
            })
        }
    }

    let mut cfg_cpu = LoadConfig::new(20.0, Duration::from_millis(150));
    cfg_cpu.drain_timeout = Duration::from_secs(2);
    cfg_cpu.request_timeout = Duration::from_secs(2);
    cfg_cpu.loadgen_cpus = Some(1);
    let cpu_report = run_load(
        cfg_cpu,
        vec![WeightedWorkload::new(
            1.0,
            Arc::new(CpuThenStraggleWorkload),
        )],
    )
    .await
    .expect("cpu pre-drain run");
    assert!(cpu_report.aggregate.ok >= 2);
    // Straggler was drained and recorded in tail latency.
    assert!(cpu_report.aggregate.latency.max_ns >= 500_000_000);
    if cfg!(target_os = "linux") {
        let cores = cpu_report
            .telemetry
            .cpu_utilization_cores
            .expect("linux CPU cores");
        // Without sampling before drain, ~70ms / ~750ms would be ~0.09 cores.
        // Sampled at the 150ms boundary, ~70ms / ~150ms >= 0.25 cores!
        assert!(
            cores >= 0.20,
            "expected pre-drain CPU utilization >= 0.20 cores (undiluted by 600ms drain), got {cores}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http1_long_path_byte_reservation_bounds_actual_transfer() {
    let server = RefServerHandle::start(RefServerConfig::ephemeral_loopback())
        .await
        .expect("start ref-server");
    let http_addr = server.ready_info().http_addr;

    // 2 KiB `/items/...` path + default 1 KiB response => > 3 KiB actual transfer!
    let long_path = format!("/items/{}", "a".repeat(2048));
    let mut cfg = Http1DriverConfig::new(http_addr);
    cfg.path_template = long_path;
    cfg.payload = PayloadRange::fixed(1024);
    cfg.connections = 1;
    let driver = Arc::new(Http1Driver::connect(cfg).await.expect("connect http1"));

    let est = driver
        .max_request_bytes()
        .expect("Http1Driver declares enforced max_request_bytes");
    assert!(
        est > 3072,
        "max_request_bytes ({est}) must include 2 KiB path + Host + 1 KiB response"
    );

    // Cap of 2048 bytes MUST NOT admit a request whose transfer exceeds 2048 bytes!
    let mut too_small = LoadConfig::new(50.0, Duration::from_millis(100));
    too_small.max_bytes = Some(2048);
    let rep_small = run_load(
        too_small,
        vec![WeightedWorkload::new(1.0, Arc::clone(&driver) as _)],
    )
    .await
    .expect("run small cap");
    assert!(rep_small.stopped_by_byte_cap);
    assert_eq!(rep_small.aggregate.ok, 0);
    assert_eq!(rep_small.total_bytes_tx + rep_small.total_bytes_rx, 0);

    // Cap equal to `est` admits 1 request and actual bytes stay <= est.
    let mut exact = LoadConfig::new(50.0, Duration::from_millis(100));
    exact.max_bytes = Some(est);
    let rep_exact = run_load(exact, vec![WeightedWorkload::new(1.0, driver)])
        .await
        .expect("run exact cap");
    assert!(rep_exact.stopped_by_byte_cap);
    assert_eq!(rep_exact.aggregate.ok, 1);
    assert!(rep_exact.total_bytes_tx + rep_exact.total_bytes_rx <= est);

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_rejects_non_http_schemes_without_profile_and_rejects_empty_unary_body() {
    // 1. Astra 4738609002: identical plaintext scheme validation with AND without profile.
    let profile = Profile::from_toml_str(DEFAULT_REF_PROFILE_TOML).unwrap();
    for bad_uri in [
        "https://127.0.0.1:50051",
        "grpcs://127.0.0.1:50051",
        "/relative",
    ] {
        let no_profile = GrpcDriverConfig::new(bad_uri, "api.V1/Get");
        assert!(
            GrpcDriver::connect(no_profile).await.is_err(),
            "GrpcDriver without profile must reject `{bad_uri}`"
        );
        let mut with_profile = GrpcDriverConfig::new(bad_uri, "api.V1/Get");
        with_profile.profile = Some((profile.clone(), "grpc".to_owned()));
        assert!(
            GrpcDriver::connect(with_profile).await.is_err(),
            "GrpcDriver with profile must reject `{bad_uri}`"
        );
    }

    // 2. Astra 4738609007: HTTP 200 + grpc-status: 0 with an EMPTY body (0 bytes) MUST fail,
    // while a valid 5-byte google.protobuf.Empty frame (`[0, 0, 0, 0, 0]`) MUST succeed!
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let svc =
            hyper::service::service_fn(|req: http::Request<hyper::body::Incoming>| async move {
                let body_bytes = if req.uri().path() == "/api.V1/EmptyProto" {
                    // Valid 5-byte google.protobuf.Empty frame (uncompressed, length 0).
                    bytes::Bytes::from_static(&[0, 0, 0, 0, 0])
                } else {
                    // Missing unary response message frame (0 bytes)!
                    bytes::Bytes::new()
                };
                let mut resp = http::Response::new(http_body_util::Full::new(body_bytes));
                resp.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/grpc"),
                );
                resp.headers_mut()
                    .insert("grpc-status", http::HeaderValue::from_static("0"));
                Ok::<_, std::convert::Infallible>(resp)
            });
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(io, svc)
            .await;
    });

    let mut missing_cfg = GrpcDriverConfig::new(format!("http://{addr}"), "api.V1/NoBody");
    missing_cfg.connections = 1;
    let missing_driver = GrpcDriver::connect(missing_cfg)
        .await
        .expect("connect mock h2");
    let missing_out = missing_driver.execute(0).await;
    assert!(
        !missing_out.ok,
        "empty unary gRPC body with grpc-status=0 must be rejected: {missing_out:?}"
    );
    assert!(
        missing_out
            .error
            .as_deref()
            .unwrap_or("")
            .contains("expected >= 5 bytes")
    );
    drop(missing_driver);
    let _ = srv_task.await;

    // Now test valid 5-byte google.protobuf.Empty frame on a fresh listener.
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv_task2 = tokio::spawn(async move {
        let (stream, _) = listener2.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let svc =
            hyper::service::service_fn(|_req: http::Request<hyper::body::Incoming>| async move {
                let mut resp =
                    http::Response::new(http_body_util::Full::new(bytes::Bytes::from_static(&[
                        0, 0, 0, 0, 0,
                    ])));
                resp.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/grpc"),
                );
                resp.headers_mut()
                    .insert("grpc-status", http::HeaderValue::from_static("0"));
                Ok::<_, std::convert::Infallible>(resp)
            });
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(io, svc)
            .await;
    });
    let mut empty_proto_cfg = GrpcDriverConfig::new(format!("http://{addr2}"), "api.V1/EmptyProto");
    empty_proto_cfg.connections = 1;
    let empty_proto_driver = GrpcDriver::connect(empty_proto_cfg).await.unwrap();
    let empty_proto_out = empty_proto_driver.execute(0).await;
    assert!(
        empty_proto_out.ok,
        "valid 5-byte Empty frame must succeed: {empty_proto_out:?}"
    );
    drop(empty_proto_driver);
    let _ = srv_task2.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ref_server_honors_quinn_endpoint_sharding_and_rejects_conflicts() {
    // 1. Conflicting quic_socket_section override fails explicitly.
    let mut conflict_cfg = RefServerConfig::ephemeral_loopback();
    conflict_cfg.quic_socket_section = Some("different_socket".to_owned());
    assert!(matches!(
        RefServerHandle::start(conflict_cfg).await,
        Err(tokio_tune_ref_server::Error::ConfigConflict(_))
    ));

    // 2. endpoints = 2 without reuse_port = true fails with ReusePortRequired.
    let bad_shard_toml = DEFAULT_REF_PROFILE_TOML.replace(
        "endpoints                   = 1",
        "endpoints                   = 2",
    );
    let mut bad_shard_cfg = RefServerConfig::ephemeral_loopback();
    bad_shard_cfg.profile = Profile::from_toml_str(&bad_shard_toml).unwrap();
    assert!(matches!(
        RefServerHandle::start(bad_shard_cfg).await,
        Err(tokio_tune_ref_server::Error::QuinnAdapter(
            tokio_tune_quinn::Error::ReusePortRequired { endpoints: 2, .. }
        ))
    ));

    // 3. endpoints = 2 WITH reuse_port = true binds and serves 2 QUIC shards on Unix!
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    {
        let sharded_toml = DEFAULT_REF_PROFILE_TOML
            .replace("reuse_port  = false", "reuse_port  = true")
            .replace(
                "endpoints                   = 1",
                "endpoints                   = 2",
            );
        let mut sharded_cfg = RefServerConfig::ephemeral_loopback();
        sharded_cfg.profile = Profile::from_toml_str(&sharded_toml).unwrap();
        let server = RefServerHandle::start(sharded_cfg)
            .await
            .expect("start 2-shard ref-server");
        assert_eq!(server.ready_info().quic_endpoints, 2);

        let snap = server.probe().snapshot();
        assert!(snap.sockets.iter().any(|s| s.section == "quic_public"));
        assert!(snap.sockets.iter().any(|s| s.section == "quic_public#1"));

        let mut q_cfg = QuinnDriverConfig::new(
            server.ready_info().quic_addr,
            "localhost",
            server.ca_cert_pem().to_vec(),
        );
        q_cfg.connections = 4;
        q_cfg.payload = PayloadRange::fixed(256);
        let driver = QuinnDriver::connect(q_cfg)
            .await
            .expect("connect sharded quic");
        for seq in 0..8 {
            let out = driver.execute(seq).await;
            assert!(out.ok, "sharded QUIC RPC {seq} failed: {out:?}");
        }
        driver.close().await;
        server.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ref_server_shutdown_terminates_established_http1_keepalive_connections() {
    let server = RefServerHandle::start(RefServerConfig::ephemeral_loopback())
        .await
        .expect("start ref-server");
    let http_addr = server.ready_info().http_addr;

    let mut cfg = Http1DriverConfig::new(http_addr);
    cfg.connections = 1;
    let driver = Http1Driver::connect(cfg).await.expect("connect keep-alive");

    // 1. Established keep-alive connection serves requests cleanly while running.
    let before = driver.execute(1).await;
    assert!(
        before.ok,
        "expected request before shutdown to succeed: {before:?}"
    );

    // 2. Shut down server while the keep-alive client remains connected.
    server.shutdown().await;

    // 3. Subsequent requests on the established connection MUST fail (server is gone).
    let after = driver.execute(2).await;
    assert!(
        !after.ok,
        "established keep-alive connection must not serve requests after shutdown: {after:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enforced_max_response_bytes_and_unbounded_workload_rejection_in_capped_mode() {
    // 1. Custom Workload returning `max_request_bytes() -> None` works in uncapped mode,
    //    but MUST be explicitly rejected when `max_bytes` is set.
    struct UnboundedWorkload;
    impl Workload for UnboundedWorkload {
        fn name(&self) -> &str {
            "unbounded"
        }
        fn execute(&self, _seq: u64) -> Pin<Box<dyn Future<Output = RequestOutcome> + Send + '_>> {
            Box::pin(async { RequestOutcome::ok(32, 32) })
        }
    }

    let uncapped_cfg = LoadConfig::new(50.0, Duration::from_millis(60));
    let uncapped_rep = run_load(
        uncapped_cfg,
        vec![WeightedWorkload::new(1.0, Arc::new(UnboundedWorkload))],
    )
    .await
    .expect("uncapped run accepts unbounded workload");
    assert!(uncapped_rep.aggregate.ok > 0);

    let mut capped_cfg = LoadConfig::new(50.0, Duration::from_millis(60));
    capped_cfg.max_bytes = Some(4096);
    let capped_err = run_load(
        capped_cfg,
        vec![WeightedWorkload::new(1.0, Arc::new(UnboundedWorkload))],
    )
    .await;
    assert!(
        matches!(capped_err, Err(Error::InvalidConfig { ref field, .. }) if field == "max_bytes"),
        "capped mode must reject workload with unknown max_request_bytes: {capped_err:?}"
    );

    // 2. Built-in drivers enforce `max_response_bytes` at runtime so an oversized server
    //    response cannot exceed the pre-dispatch `--max-bytes` reservation.
    let server = RefServerHandle::start(RefServerConfig::ephemeral_loopback())
        .await
        .expect("start ref-server");
    let ready = server.ready_info().clone();

    // 2a. Http1Driver: server returns 64 KiB, driver enforces max_response_bytes = 1 KiB.
    let mut h_cfg = Http1DriverConfig::new(ready.http_addr);
    h_cfg.path_template = "/items/doc?bytes=65536".to_owned();
    h_cfg.max_response_bytes = Some(1024);
    h_cfg.connections = 1;
    let h_driver = Arc::new(Http1Driver::connect(h_cfg).await.expect("connect http1"));
    let h_bound = h_driver.max_request_bytes().unwrap();
    let h_out = h_driver.execute(1).await;
    assert!(
        !h_out.ok,
        "Http1Driver must abort 64 KiB response exceeding max_response_bytes=1024: {h_out:?}"
    );
    assert!(
        h_out.bytes_tx + h_out.bytes_rx <= h_bound,
        "aborted HTTP bytes ({} + {}) must not exceed reserved bound ({h_bound})",
        h_out.bytes_tx,
        h_out.bytes_rx
    );

    // 2b. GrpcDriver: ref-server echoes 512B payload, driver enforces max_response_bytes = 128B.
    let mut g_cfg = GrpcDriverConfig::new(format!("http://{}", ready.grpc_addr), "api.V1/Get");
    g_cfg.payload = PayloadRange::fixed(512);
    g_cfg.max_response_bytes = Some(128);
    g_cfg.connections = 1;
    let g_driver = GrpcDriver::connect(g_cfg).await.expect("connect grpc");
    let g_bound = g_driver.max_request_bytes().unwrap();
    let g_out = g_driver.execute(1).await;
    assert!(
        !g_out.ok,
        "GrpcDriver must abort 512B response exceeding max_response_bytes=128: {g_out:?}"
    );
    assert!(g_out.bytes_tx + g_out.bytes_rx <= g_bound);

    // 2c. QuinnDriver: ref-server echoes 512B payload, driver enforces max_response_bytes = 128B
    //     and stops stream immediately upon reading the 4-byte length header!
    let mut q_cfg =
        QuinnDriverConfig::new(ready.quic_addr, "localhost", server.ca_cert_pem().to_vec());
    q_cfg.payload = PayloadRange::fixed(512);
    q_cfg.max_response_bytes = Some(128);
    q_cfg.connections = 1;
    let q_driver = QuinnDriver::connect(q_cfg).await.expect("connect quinn");
    let q_bound = q_driver.max_request_bytes().unwrap();
    let q_out = q_driver.execute(1).await;
    assert!(
        !q_out.ok,
        "QuinnDriver must abort 512B response exceeding max_response_bytes=128: {q_out:?}"
    );
    assert_eq!(q_out.bytes_rx, 4, "must stop reading after 4-byte header");
    assert!(q_out.bytes_tx + q_out.bytes_rx <= q_bound);

    q_driver.close().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quinn_partial_write_charges_transmitted_bytes_and_http_204_counts_headers() {
    // 1. Astra 4738829202: HTTP 204 No Content with a 2 KiB response header MUST record
    //    >= 2048 application rx_bytes (not 0), and LoadReport explicitly scopes byte
    //    accounting to `ByteAccountingScope::ApplicationLayer`.
    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_srv = tokio::spawn(async move {
        if let Ok((stream, _)) = http_listener.accept().await {
            let io = hyper_util::rt::TokioIo::new(stream);
            let svc = hyper::service::service_fn(
                |_req: http::Request<hyper::body::Incoming>| async move {
                    let mut resp =
                        http::Response::new(http_body_util::Full::new(bytes::Bytes::new()));
                    *resp.status_mut() = http::StatusCode::NO_CONTENT;
                    resp.headers_mut().insert(
                        "x-large-meta",
                        http::HeaderValue::from_str(&"h".repeat(2048)).unwrap(),
                    );
                    Ok::<_, std::convert::Infallible>(resp)
                },
            );
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .await;
        }
    });

    let mut h_cfg = Http1DriverConfig::new(http_addr);
    h_cfg.connections = 1;
    let h_driver = Arc::new(Http1Driver::connect(h_cfg).await.expect("connect 204 srv"));
    let h_bound = h_driver
        .max_request_bytes()
        .expect("Http1Driver declares enforced reservation");
    // Exact single-request budget MUST admit 1 request and bound reported bytes <= h_bound!
    let mut cfg_204 = LoadConfig::new(20.0, Duration::from_millis(120));
    cfg_204.max_bytes = Some(h_bound);
    let rep_204 = run_load(cfg_204, vec![WeightedWorkload::new(1.0, h_driver)])
        .await
        .expect("run 204 load");
    assert_eq!(
        rep_204.byte_accounting_scope,
        tokio_tune_loadgen::ByteAccountingScope::ApplicationLayer
    );
    assert_eq!(
        rep_204.aggregate.ok, 1,
        "exact single-request budget must admit exactly 1 request: {:?}",
        rep_204.aggregate
    );
    assert!(
        rep_204.total_bytes_rx >= 2048,
        "204 response with 2 KiB header must charge >= 2048 rx_bytes, got {}",
        rep_204.total_bytes_rx
    );
    assert!(
        rep_204.total_bytes_tx + rep_204.total_bytes_rx <= h_bound,
        "reported bytes ({} + {}) must not exceed reserved bound ({h_bound})",
        rep_204.total_bytes_tx,
        rep_204.total_bytes_rx
    );
    let _ = http_srv.await;

    // 1b. Codex 4738925852: HTTP server sending a 16 KiB response header against
    //     default Http1Driver (max_response_header_bytes = 8192) MUST be aborted
    //     by Hyper (`!out.ok`), charge conservatively, and remain `<= max_request_bytes()`.
    let big_hdr_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let big_hdr_addr = big_hdr_listener.local_addr().unwrap();
    let big_hdr_srv = tokio::spawn(async move {
        if let Ok((stream, _)) = big_hdr_listener.accept().await {
            let io = hyper_util::rt::TokioIo::new(stream);
            let svc = hyper::service::service_fn(
                |_req: http::Request<hyper::body::Incoming>| async move {
                    let mut resp =
                        http::Response::new(http_body_util::Full::new(bytes::Bytes::new()));
                    *resp.status_mut() = http::StatusCode::NO_CONTENT;
                    resp.headers_mut().insert(
                        "x-huge-header",
                        http::HeaderValue::from_str(&"x".repeat(16 * 1024)).unwrap(),
                    );
                    Ok::<_, std::convert::Infallible>(resp)
                },
            );
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .await;
        }
    });
    let mut big_cfg = Http1DriverConfig::new(big_hdr_addr);
    big_cfg.connections = 1;
    let big_driver = Http1Driver::connect(big_cfg)
        .await
        .expect("connect big-header srv");
    let big_bound = big_driver.max_request_bytes().unwrap();
    let big_out = big_driver.execute(1).await;
    assert!(
        !big_out.ok,
        "16 KiB response header must be aborted by default 8 KiB max_buf_size: {big_out:?}"
    );
    assert!(
        big_out.bytes_rx >= tokio_tune_loadgen::DEFAULT_MAX_RESPONSE_HEADER_BYTES as u64,
        "aborted oversized-header response must conservatively charge header limit, got {}",
        big_out.bytes_rx
    );
    assert!(
        big_out.bytes_tx + big_out.bytes_rx <= big_bound,
        "aborted oversized-header bytes ({} + {}) must not exceed bound ({big_bound})",
        big_out.bytes_tx,
        big_out.bytes_rx
    );
    let _ = big_hdr_srv.await;

    // 1c. Reject invalid `max_response_header_bytes` below Hyper's 8 KiB minimum.
    let mut bad_hdr_cfg = Http1DriverConfig::new(big_hdr_addr);
    bad_hdr_cfg.max_response_header_bytes = Some(4096);
    assert!(matches!(
        Http1Driver::connect(bad_hdr_cfg).await,
        Err(Error::InvalidConfig { ref field, .. }) if field == "http1.max_response_header_bytes"
    ));

    // 2. Codex 4738843120: QUIC peer reads part of a large payload and sends STOP_SENDING.
    //    QuinnDriver MUST charge the partially written payload bytes (not just the 4-byte header!).
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let ca_pem = certified.cert.pem().into_bytes();
    let cert_der = certified.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
    );
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    srv_tls.alpn_protocols = vec![tokio_tune_loadgen::REF_QUIC_ALPN.to_vec()];
    let mut quic_srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap(),
    ));
    // Small stream receive window (16 KiB) forces client `send.write` of a 512 KiB payload to block
    // after the first chunks so STOP_SENDING triggers mid-write!
    let mut tc = quinn::TransportConfig::default();
    tc.stream_receive_window(quinn::VarInt::from_u32(16 * 1024));
    quic_srv_cfg.transport_config(Arc::new(tc));

    let srv_ep = quinn::Endpoint::server(quic_srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let quic_addr = srv_ep.local_addr().unwrap();
    let ep_clone = srv_ep.clone();
    let q_srv = tokio::spawn(async move {
        if let Some(incoming) = ep_clone.accept().await
            && let Ok(conn) = incoming.await
            && let Ok((_send, mut recv)) = conn.accept_bi().await
        {
            let mut prefix = vec![0u8; 4 + 4096];
            let _ = recv.read_exact(&mut prefix).await;
            let _ = recv.stop(1u32.into());
            // Keep connection alive briefly so STOP_SENDING reaches the client cleanly.
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });

    let mut q_cfg = QuinnDriverConfig::new(quic_addr, "localhost", ca_pem);
    q_cfg.payload = PayloadRange::fixed(512 * 1024);
    q_cfg.connections = 1;
    let q_driver = QuinnDriver::connect(q_cfg).await.expect("connect quic");
    let out = q_driver.execute(1).await;
    assert!(!out.ok, "stopped QUIC stream must fail: {out:?}");
    assert!(
        out.bytes_tx >= 4 + 4096,
        "partial QUIC write failure must charge transmitted payload bytes (>= 4100), got {}",
        out.bytes_tx
    );

    q_driver.close().await;
    srv_ep.close(0u32.into(), b"done");
    let _ = q_srv.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_metadata_bound_and_accounting_enforced() {
    use http_body_util::BodyExt;

    async fn spawn_grpc_meta_server(
        init_meta_len: usize,
        trailer_meta_len: usize,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let io = hyper_util::rt::TokioIo::new(stream);
                let svc = hyper::service::service_fn(
                    move |_req: http::Request<hyper::body::Incoming>| async move {
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                        if trailer_meta_len > 0 {
                            trailers.insert(
                                "x-trail-meta",
                                http::HeaderValue::from_str(&"t".repeat(trailer_meta_len)).unwrap(),
                            );
                        }
                        let body =
                            http_body_util::Full::new(bytes::Bytes::from_static(&[0, 0, 0, 0, 0]))
                                .map_err(|never| -> std::io::Error { match never {} })
                                .with_trailers(std::future::ready(Some(Ok(trailers))));
                        let mut resp = http::Response::new(body);
                        resp.headers_mut().insert(
                            http::header::CONTENT_TYPE,
                            http::HeaderValue::from_static("application/grpc"),
                        );
                        if init_meta_len > 0 {
                            resp.headers_mut().insert(
                                "x-init-meta",
                                http::HeaderValue::from_str(&"m".repeat(init_meta_len)).unwrap(),
                            );
                        }
                        Ok::<_, std::convert::Infallible>(resp)
                    },
                );
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
            }
        });
        (addr, handle)
    }

    // 1. 2 KiB initial metadata + 2 KiB trailing metadata within 8 KiB per-block
    //    default limit MUST succeed, account for both blocks in `rx_bytes`, and
    //    stay within an exact single-request `max_bytes = Some(g_bound)` cap.
    let (ok_addr, ok_srv) = spawn_grpc_meta_server(2048, 2048).await;
    let mut g_cfg = GrpcDriverConfig::new(format!("http://{ok_addr}"), "api.V1/Get");
    g_cfg.payload = PayloadRange::fixed(16);
    g_cfg.connections = 1;
    let g_driver = Arc::new(GrpcDriver::connect(g_cfg).await.expect("connect ok grpc"));
    let g_bound = g_driver.max_request_bytes().unwrap();
    let mut cfg_exact = LoadConfig::new(20.0, Duration::from_millis(120));
    cfg_exact.max_bytes = Some(g_bound);
    let rep = run_load(cfg_exact, vec![WeightedWorkload::new(1.0, g_driver)])
        .await
        .expect("run exact-cap grpc");
    assert_eq!(
        rep.aggregate.ok, 1,
        "expected 1 ok gRPC call: {:?}",
        rep.aggregate
    );
    assert!(
        rep.total_bytes_rx >= 4096 + 5,
        "gRPC rx_bytes must include both 2 KiB initial and 2 KiB trailing metadata, got {}",
        rep.total_bytes_rx
    );
    assert!(
        rep.total_bytes_tx + rep.total_bytes_rx <= g_bound,
        "reported bytes ({} + {}) must not exceed reserved bound ({g_bound})",
        rep.total_bytes_tx,
        rep.total_bytes_rx
    );
    ok_srv.abort();

    // 2. 16 KiB initial metadata exceeding default 8 KiB SETTINGS_MAX_HEADER_LIST_SIZE
    //    MUST be rejected by HTTP/2, charge conservatively, and stay <= bound.
    let (big_init_addr, big_init_srv) = spawn_grpc_meta_server(16 * 1024, 0).await;
    let mut init_cfg = GrpcDriverConfig::new(format!("http://{big_init_addr}"), "api.V1/Get");
    init_cfg.payload = PayloadRange::fixed(16);
    init_cfg.connections = 1;
    let init_driver = GrpcDriver::connect(init_cfg)
        .await
        .expect("connect big-init grpc");
    let init_bound = init_driver.max_request_bytes().unwrap();
    let init_out = init_driver.execute(1).await;
    assert!(
        !init_out.ok,
        "16 KiB initial metadata must be rejected by default 8 KiB header list limit: {init_out:?}"
    );
    assert!(
        init_out.bytes_rx >= u64::from(tokio_tune_loadgen::DEFAULT_MAX_GRPC_HEADER_LIST_BYTES),
        "rejected oversized initial metadata must charge conservatively, got {}",
        init_out.bytes_rx
    );
    assert!(init_out.bytes_tx + init_out.bytes_rx <= init_bound);
    big_init_srv.abort();

    // 3. 40 KiB trailing metadata exceeding `h2`'s 4x (`32 KiB`) hard-abort
    //    `GOAWAY` ceiling MUST fail (`!out.ok`), charge conservatively, and stay <= bound.
    let (big_trail_addr, big_trail_srv) = spawn_grpc_meta_server(0, 40 * 1024).await;
    let mut trail_cfg = GrpcDriverConfig::new(format!("http://{big_trail_addr}"), "api.V1/Get");
    trail_cfg.payload = PayloadRange::fixed(16);
    trail_cfg.connections = 1;
    let trail_driver = GrpcDriver::connect(trail_cfg)
        .await
        .expect("connect big-trail grpc");
    let trail_bound = trail_driver.max_request_bytes().unwrap();
    let trail_out = trail_driver.execute(1).await;
    assert!(
        !trail_out.ok,
        "40 KiB trailing metadata must be rejected by h2 4x header-list GOAWAY ceiling: {trail_out:?}"
    );
    assert!(
        trail_out.bytes_rx >= u64::from(tokio_tune_loadgen::DEFAULT_MAX_GRPC_HEADER_LIST_BYTES) * 4,
        "rejected oversized trailing metadata must charge conservatively up to 4x ceiling, got {}",
        trail_out.bytes_rx
    );
    assert!(trail_out.bytes_tx + trail_out.bytes_rx <= trail_bound);
    big_trail_srv.abort();

    // 4. Reject invalid `max_response_header_bytes` below 1 KiB minimum.
    let mut bad_cfg = GrpcDriverConfig::new(format!("http://{ok_addr}"), "api.V1/Get");
    bad_cfg.max_response_header_bytes = Some(512);
    assert!(matches!(
        GrpcDriver::connect(bad_cfg).await,
        Err(Error::InvalidConfig { ref field, .. }) if field == "grpc.max_response_header_bytes"
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ref_server_grpc_trailers_and_driver_request_header_accounting() {
    use http_body_util::BodyExt;
    use tower::{Service, ServiceExt};

    // 1. Codex 4739309334: ref-server MUST send `grpc-status: 0` in response trailers
    //    (not initial headers) on successful echo calls for grpc-go/ghz interoperability.
    let server = RefServerHandle::start(RefServerConfig::ephemeral_loopback())
        .await
        .expect("start ref-server");
    let grpc_addr = server.ready_info().grpc_addr;
    let mut ch = tonic::transport::Endpoint::from_shared(format!("http://{grpc_addr}"))
        .unwrap()
        .connect()
        .await
        .expect("connect tonic");
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri("/api.V1/Get")
        .header(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/grpc"),
        )
        .header(http::header::TE, http::HeaderValue::from_static("trailers"))
        .body(tonic::body::Body::new(http_body_util::Full::new(
            bytes::Bytes::from_static(&[0, 0, 0, 0, 3, b'a', b'b', b'c']),
        )))
        .unwrap();
    ch.ready().await.unwrap();
    let resp = ch.call(req).await.expect("raw tonic call");
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert!(
        resp.headers().get("grpc-status").is_none(),
        "successful gRPC echo with DATA must send grpc-status in trailers, not initial headers: {:?}",
        resp.headers()
    );
    let collected = resp.into_body().collect().await.unwrap();
    let trailers = collected
        .trailers()
        .expect("successful gRPC response must include trailing HEADERS");
    assert_eq!(
        trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("0")
    );
    assert_eq!(
        collected.to_bytes().as_ref(),
        &[0, 0, 0, 0, 3, b'a', b'b', b'c']
    );
    server.shutdown().await;

    // 2. Astra 4739313867: Compare GrpcDriver's reported request header-list bytes
    //    against the actual RFC 9113 header-list size (including Tonic's `user-agent`)
    //    observed by a loopback HTTP/2 server.
    let observed_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let saw_tonic_ua = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let obs_clone = Arc::clone(&observed_bytes);
    let ua_clone = Arc::clone(&saw_tonic_ua);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let h2_srv = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let io = hyper_util::rt::TokioIo::new(stream);
            let svc =
                hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let obs = Arc::clone(&obs_clone);
                    let ua = Arc::clone(&ua_clone);
                    async move {
                        // Compute exact RFC 9113 uncompressed header-list size of the request:
                        // pseudo-headers (`:method`, `:scheme`, `:authority`, `:path`) + regular headers.
                        let method_sz = ":method".len() + req.method().as_str().len() + 32;
                        let scheme_sz =
                            ":scheme".len() + req.uri().scheme_str().unwrap_or("http").len() + 32;
                        let auth_sz = ":authority".len()
                            + req.uri().authority().map(|a| a.as_str().len()).unwrap_or(0)
                            + 32;
                        let path_sz = ":path".len()
                            + req
                                .uri()
                                .path_and_query()
                                .map(|p| p.as_str().len())
                                .unwrap_or(0)
                            + 32;
                        let regular_sz: usize = req
                            .headers()
                            .iter()
                            .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 32)
                            .sum();
                        if req
                            .headers()
                            .get(http::header::USER_AGENT)
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|v| v.starts_with("tonic/"))
                        {
                            ua.store(true, Ordering::Release);
                        }
                        obs.store(
                            method_sz + scheme_sz + auth_sz + path_sz + regular_sz,
                            Ordering::Release,
                        );
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                        let body =
                            http_body_util::Full::new(bytes::Bytes::from_static(&[0, 0, 0, 0, 0]))
                                .map_err(|never| -> std::io::Error { match never {} })
                                .with_trailers(std::future::ready(Some(Ok(trailers))));
                        let mut resp = http::Response::new(body);
                        resp.headers_mut().insert(
                            http::header::CONTENT_TYPE,
                            http::HeaderValue::from_static("application/grpc"),
                        );
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
            let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        }
    });

    let mut g_cfg = GrpcDriverConfig::new(format!("http://{addr}"), "api.V1/Get");
    g_cfg.payload = PayloadRange::fixed(32);
    g_cfg.connections = 1;
    let g_driver = GrpcDriver::connect(g_cfg).await.expect("connect h2 obs");
    let out = g_driver.execute(1).await;
    assert!(out.ok, "gRPC call failed: {out:?}");
    assert!(
        saw_tonic_ua.load(Ordering::Acquire),
        "loopback server must observe Tonic's user-agent header"
    );
    let observed_hdr = observed_bytes.load(Ordering::Acquire) as u64;
    let reported_hdr = out.bytes_tx.saturating_sub(5 + 32);
    assert!(
        reported_hdr >= observed_hdr,
        "GrpcDriver reported request headers ({reported_hdr}) must not underreport observed server headers ({observed_hdr})"
    );
    assert!(
        reported_hdr <= observed_hdr + 8,
        "GrpcDriver reported request headers ({reported_hdr}) should closely track observed server headers ({observed_hdr})"
    );
    h2_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http1_1xx_informational_allowance_and_flood_protection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Case A (Astra 4739567719): Valid RFC 8297 `103 Early Hints` (within the
    // cumulative 8 KiB allowance) followed by `200 OK` + 2-byte body MUST
    // succeed (`out.ok`), charge both the `103` head and final response, stay
    // `<= max_request_bytes()`, and leave the keep-alive connection reusable.
    let valid_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let valid_addr = valid_listener.local_addr().unwrap();
    let valid_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = valid_listener.accept().await {
            for _ in 0..2 {
                let mut req_buf = [0u8; 1024];
                if stream.read(&mut req_buf).await.unwrap_or(0) == 0 {
                    break;
                }
                let hint = format!(
                    "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload; pad={}\r\n\r\n",
                    "p".repeat(1024)
                );
                let _ = stream.write_all(hint.as_bytes()).await;
                let _ = stream.flush().await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                let _ = stream.flush().await;
            }
        }
    });

    let mut valid_cfg = Http1DriverConfig::new(valid_addr);
    valid_cfg.connections = 1;
    let valid_driver = Http1Driver::connect(valid_cfg)
        .await
        .expect("connect valid 103 srv");
    let valid_bound = valid_driver.max_request_bytes().unwrap();
    for seq in 1..=2 {
        let ok_out = valid_driver.execute(seq).await;
        assert!(
            ok_out.ok,
            "valid RFC 8297 103 Early Hints + 200 OK must succeed (req {seq}): {ok_out:?}"
        );
        assert!(
            ok_out.bytes_rx >= 1024 + 32 + 2,
            "valid 103 Early Hints must charge 1xx head + final head + body, got {}",
            ok_out.bytes_rx
        );
        assert!(
            ok_out.bytes_tx + ok_out.bytes_rx <= valid_bound,
            "valid 103 bytes ({} + {}) must not exceed bound ({valid_bound})",
            ok_out.bytes_tx,
            ok_out.bytes_rx
        );
    }
    drop(valid_driver);
    let _ = valid_srv.await;

    // Case B (Codex Security 4739357333): Streamed flood of 20 x 2 KiB `103`
    // blocks exceeding the 8 KiB cumulative allowance MUST abort, charge
    // conservatively, and stay strictly within `max_request_bytes()`.
    let flood_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let flood_addr = flood_listener.local_addr().unwrap();
    let flood_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = flood_listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf).await;
            let hint = format!(
                "HTTP/1.1 103 Early Hints\r\nLink: {}\r\n\r\n",
                "a".repeat(2048)
            );
            for _ in 0..20 {
                if stream.write_all(hint.as_bytes()).await.is_err() {
                    break;
                }
                let _ = stream.flush().await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    let mut cfg = Http1DriverConfig::new(flood_addr);
    cfg.connections = 1;
    let driver = Http1Driver::connect(cfg).await.expect("connect 1xx flood");
    let bound = driver.max_request_bytes().unwrap();
    let out = driver.execute(1).await;
    assert!(
        !out.ok,
        "1xx informational flood exceeding 8 KiB allowance must be rejected: {out:?}"
    );
    assert!(
        out.bytes_rx >= tokio_tune_loadgen::DEFAULT_MAX_RESPONSE_HEADER_BYTES as u64,
        "1xx informational flood must charge >= 8 KiB, got {}",
        out.bytes_rx
    );
    assert!(
        out.bytes_tx + out.bytes_rx <= bound,
        "aborted 1xx bytes ({} + {}) must not exceed bound ({bound})",
        out.bytes_tx,
        out.bytes_rx
    );
    let _ = flood_srv.await;

    // Case C: Coalesced burst of 6 x 2 KiB `103` blocks (12 KiB > 8 KiB) + `200 OK`
    // in a single TCP write MUST be rejected, charged, and stay `<= max_request_bytes()`.
    let burst_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let burst_addr = burst_listener.local_addr().unwrap();
    let burst_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = burst_listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf).await;
            let one_hint = format!(
                "HTTP/1.1 103 Early Hints\r\nLink: {}\r\n\r\n",
                "b".repeat(2048)
            );
            let mut payload = String::new();
            for _ in 0..6 {
                payload.push_str(&one_hint);
            }
            payload.push_str("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            let _ = stream.write_all(payload.as_bytes()).await;
            let _ = stream.flush().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    let mut burst_cfg = Http1DriverConfig::new(burst_addr);
    burst_cfg.connections = 1;
    let burst_driver = Http1Driver::connect(burst_cfg)
        .await
        .expect("connect 1xx burst");
    let burst_bound = burst_driver.max_request_bytes().unwrap();
    let burst_out = burst_driver.execute(1).await;
    assert!(
        !burst_out.ok,
        "coalesced 12 KiB 1xx burst + 200 response must be rejected: {burst_out:?}"
    );
    assert!(
        burst_out.bytes_rx >= tokio_tune_loadgen::DEFAULT_MAX_RESPONSE_HEADER_BYTES as u64,
        "coalesced excessive 1xx burst must charge >= 8 KiB, got {}",
        burst_out.bytes_rx
    );
    assert!(
        burst_out.bytes_tx + burst_out.bytes_rx <= burst_bound,
        "coalesced 1xx bytes ({} + {}) must not exceed bound ({burst_bound})",
        burst_out.bytes_tx,
        burst_out.bytes_rx
    );
    let _ = burst_srv.await;

    // Case D (Codex Security 4739616255): HTTP/1.1 response with a 7 KiB
    // status-line reason phrase and `Content-Length: 0` MUST charge the
    // complete raw response head (>= 7000 bytes), not just reconstructed HeaderMap bytes.
    let reason_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reason_addr = reason_listener.local_addr().unwrap();
    let reason_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = reason_listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf).await;
            let resp = format!(
                "HTTP/1.1 200 {}\r\nContent-Length: 0\r\n\r\n",
                "R".repeat(7000)
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    let mut reason_cfg = Http1DriverConfig::new(reason_addr);
    reason_cfg.connections = 1;
    let reason_driver = Http1Driver::connect(reason_cfg)
        .await
        .expect("connect 7KiB reason srv");
    let reason_bound = reason_driver.max_request_bytes().unwrap();
    let reason_out = reason_driver.execute(1).await;
    assert!(
        reason_out.ok,
        "7 KiB reason phrase within 8 KiB max_buf_size should succeed: {reason_out:?}"
    );
    assert!(
        reason_out.bytes_rx >= 7000,
        "complete raw HTTP/1.1 head (including 7 KiB reason phrase) must be charged, got {}",
        reason_out.bytes_rx
    );
    assert!(
        reason_out.bytes_tx + reason_out.bytes_rx <= reason_bound,
        "7 KiB reason response bytes ({} + {}) must not exceed bound ({reason_bound})",
        reason_out.bytes_tx,
        reason_out.bytes_rx
    );
    let _ = reason_srv.await;

    // Case E (Codex 4739729633): HTTP/1.1 POST MUST charge the exact complete
    // serialized request bytes written on the socket (including Hyper's
    // `Content-Length`, request line, `Host`, and CRLFs), matching server reads.
    let post_raw_received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let post_rx_clone = Arc::clone(&post_raw_received);
    let post_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let post_addr = post_listener.local_addr().unwrap();
    let post_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = post_listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 2048];
            // Read until we have the full headers + 256-byte body.
            while let Ok(n) = stream.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    && buf.len() >= pos + 4 + 256
                {
                    break;
                }
            }
            post_rx_clone.store(buf.len(), Ordering::Release);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = stream.flush().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    let mut post_cfg = Http1DriverConfig::new(post_addr);
    post_cfg.method = HttpMethod::Post;
    post_cfg.path_template = "/echo".to_owned();
    post_cfg.payload = PayloadRange::fixed(256);
    post_cfg.connections = 1;
    let post_driver = Http1Driver::connect(post_cfg)
        .await
        .expect("connect post raw srv");
    let post_bound = post_driver.max_request_bytes().unwrap();
    let post_out = post_driver.execute(1).await;
    assert!(post_out.ok, "POST echo must succeed: {post_out:?}");
    let observed_raw_tx = post_raw_received.load(Ordering::Acquire) as u64;
    assert_eq!(
        post_out.bytes_tx, observed_raw_tx,
        "HTTP/1.1 POST bytes_tx ({}) must equal exact serialized bytes received by server ({observed_raw_tx})",
        post_out.bytes_tx
    );
    assert!(post_out.bytes_tx + post_out.bytes_rx <= post_bound);
    let _ = post_srv.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_1xx_informational_frames_are_charged_and_bounded() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn hpack_push_str(out: &mut Vec<u8>, bytes: &[u8]) {
        let len = bytes.len();
        if len < 127 {
            out.push(len as u8);
        } else {
            out.push(127);
            let mut rem = len - 127;
            while rem >= 128 {
                out.push(((rem & 0x7f) as u8) | 0x80);
                rem >>= 7;
            }
            out.push(rem as u8);
        }
        out.extend_from_slice(bytes);
    }

    fn hpack_literal(out: &mut Vec<u8>, name: &[u8], val: &[u8]) {
        out.push(0x00); // Literal header field without indexing, new name
        hpack_push_str(out, name);
        hpack_push_str(out, val);
    }

    fn write_h2_frame(
        out: &mut Vec<u8>,
        frame_type: u8,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
    ) {
        let len = payload.len();
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
        out.push(frame_type);
        out.push(flags);
        out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(payload);
    }

    async fn spawn_raw_h2_103_server(
        num_103_blocks: usize,
        hint_val_len: usize,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                // 1. Read client 24-byte HTTP/2 connection preface.
                let mut preface = [0u8; 24];
                if stream.read_exact(&mut preface).await.is_err() {
                    return;
                }
                // 2. Send server SETTINGS + SETTINGS ACK so handshake finishes.
                let mut init = Vec::new();
                write_h2_frame(&mut init, 0x04, 0x00, 0, &[]);
                if stream.write_all(&init).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;

                // 3. Read client frames until a request stream sees END_STREAM (flag 0x01 on DATA or HEADERS).
                let stream_id = loop {
                    let mut hdr = [0u8; 9];
                    if stream.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    let len =
                        ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
                    let ftype = hdr[3];
                    let flags = hdr[4];
                    let sid = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
                    let mut body = vec![0u8; len];
                    if len > 0 && stream.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    if ftype == 0x04 && (flags & 0x01) == 0 {
                        // ACK client SETTINGS.
                        let mut ack = Vec::new();
                        write_h2_frame(&mut ack, 0x04, 0x01, 0, &[]);
                        let _ = stream.write_all(&ack).await;
                        let _ = stream.flush().await;
                    }
                    if sid != 0 && (ftype == 0x00 || ftype == 0x01) && (flags & 0x01) != 0 {
                        break sid;
                    }
                };

                // 4. Send `num_103_blocks` interim `103 Early Hints` HEADERS frames
                //    (each < 8 KiB SETTINGS_MAX_HEADER_LIST_SIZE).
                let hint_val = vec![b'h'; hint_val_len];
                for _ in 0..num_103_blocks {
                    let mut hpack = Vec::with_capacity(hint_val_len + 32);
                    hpack.extend_from_slice(&[0x08, 0x03, b'1', b'0', b'3']); // :status: 103
                    hpack_literal(&mut hpack, b"x-hint", &hint_val);
                    let mut frame = Vec::with_capacity(hpack.len() + 9);
                    write_h2_frame(&mut frame, 0x01, 0x04, stream_id, &hpack);
                    if stream.write_all(&frame).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                }

                // 5. Send final 200 OK gRPC HEADERS + empty 5-byte DATA + grpc-status: 0 trailers.
                let mut reply = Vec::new();
                let mut ok_hdrs = Vec::new();
                ok_hdrs.push(0x88); // :status: 200
                hpack_literal(&mut ok_hdrs, b"content-type", b"application/grpc");
                write_h2_frame(&mut reply, 0x01, 0x04, stream_id, &ok_hdrs);
                write_h2_frame(&mut reply, 0x00, 0x00, stream_id, &[0, 0, 0, 0, 0]);
                let mut trailers = Vec::new();
                hpack_literal(&mut trailers, b"grpc-status", b"0");
                write_h2_frame(&mut reply, 0x01, 0x05, stream_id, &trailers);
                let _ = stream.write_all(&reply).await;
                let _ = stream.flush().await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        (addr, handle)
    }

    // 1. Codex Security 4739831420 (sub-limit 1xx burst):
    //    5 x 4 KiB `103 Early Hints` frames (20 KiB total, < rx_max) followed by a tiny
    //    gRPC `200 OK` response. `h2` silently skips 1xx frames, so `BoundedGrpcIo` MUST
    //    account for all >= 20,000 raw bytes read in `out.bytes_rx` and stay <= bound.
    let (burst_addr, burst_srv) = spawn_raw_h2_103_server(5, 4096).await;
    let mut g_cfg = GrpcDriverConfig::new(format!("http://{burst_addr}"), "api.V1/Get");
    g_cfg.payload = PayloadRange::fixed(16);
    g_cfg.connections = 1;
    let g_driver = GrpcDriver::connect(g_cfg).await.expect("connect 103 h2");
    let g_bound = g_driver.max_request_bytes().unwrap();
    let burst_out = g_driver.execute(1).await;
    assert!(
        burst_out.ok,
        "sub-limit 103 burst + valid gRPC reply should succeed: {burst_out:?}"
    );
    assert!(
        burst_out.bytes_rx >= 5 * 4096,
        "skipped HTTP/2 103 Early Hints frames must be charged in rx_bytes (>= 20480), got {}",
        burst_out.bytes_rx
    );
    assert!(
        burst_out.bytes_tx + burst_out.bytes_rx <= g_bound,
        "103 burst bytes ({} + {}) must not exceed bound ({g_bound})",
        burst_out.bytes_tx,
        burst_out.bytes_rx
    );
    burst_srv.abort();

    // 2. Codex Security 4739831420 (over-limit 1xx flood):
    //    30 x 4 KiB `103 Early Hints` frames (120 KiB > ~65 KiB rx_max) MUST exhaust
    //    `BoundedGrpcIo`'s RX credit gate, abort the RPC (`!out.ok`), charge conservatively
    //    up to rx_max, and stay <= max_request_bytes().
    let (flood_addr, flood_srv) = spawn_raw_h2_103_server(30, 4096).await;
    let mut f_cfg = GrpcDriverConfig::new(format!("http://{flood_addr}"), "api.V1/Get");
    f_cfg.payload = PayloadRange::fixed(16);
    f_cfg.connections = 1;
    let f_driver = GrpcDriver::connect(f_cfg)
        .await
        .expect("connect 103 flood h2");
    let f_bound = f_driver.max_request_bytes().unwrap();
    let flood_out = f_driver.execute(1).await;
    assert!(
        !flood_out.ok,
        "over-limit HTTP/2 103 Early Hints flood must abort via BoundedGrpcIo credit gate: {flood_out:?}"
    );
    assert!(
        flood_out.bytes_rx >= u64::from(tokio_tune_loadgen::DEFAULT_MAX_GRPC_HEADER_LIST_BYTES) * 8,
        "aborted 103 flood must charge full rx_max credit, got {}",
        flood_out.bytes_rx
    );
    assert!(
        flood_out.bytes_tx + flood_out.bytes_rx <= f_bound,
        "aborted 103 flood bytes ({} + {}) must not exceed bound ({f_bound})",
        flood_out.bytes_tx,
        flood_out.bytes_rx
    );
    flood_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http1_get_exact_tx_and_poisson_first_arrival_sampled() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Astra 4739939904: Completed HTTP/1.1 GET must report exact raw bytes written
    //    on the socket (not inflated by the conservative error-path estimate).
    let get_raw_received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let get_rx_clone = Arc::clone(&get_raw_received);
    let get_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let get_addr = get_listener.local_addr().unwrap();
    let get_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = get_listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while let Ok(n) = stream.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            get_rx_clone.store(buf.len(), Ordering::Release);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            let _ = stream.flush().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    let mut get_cfg = Http1DriverConfig::new(get_addr);
    get_cfg.path_template = "/healthz".to_owned();
    get_cfg.connections = 1;
    let get_driver = Http1Driver::connect(get_cfg)
        .await
        .expect("connect get raw srv");
    let get_out = get_driver.execute(1).await;
    assert!(get_out.ok, "GET failed: {get_out:?}");
    let observed_get_tx = get_raw_received.load(Ordering::Acquire) as u64;
    assert_eq!(
        get_out.bytes_tx, observed_get_tx,
        "HTTP/1.1 GET bytes_tx ({}) must equal exact raw bytes received by server ({observed_get_tx})",
        get_out.bytes_tx
    );
    let _ = get_srv.await;

    // 2. Codex 4739952330: Homogeneous Poisson process MUST sample the first arrival
    //    exponentially instead of forcing seq=0 at t=0. At rate=1 rps over 5ms,
    //    E[N(T)] = 0.005 so P(N=0) ~= 99.5% (zero arrivals on almost every seed).
    let stub = Arc::new(MockWorkload {
        name: "fast".to_owned(),
        est_bytes: 128,
        tx: 64,
        rx: 64,
        delay: Duration::ZERO,
        ok: true,
        calls: Arc::new(AtomicU64::new(0)),
    });
    let mut zero_count = 0usize;
    for seed in 1u64..=10 {
        let mut p_cfg = LoadConfig::new(1.0, Duration::from_millis(5));
        p_cfg.arrival = ArrivalMode::Poisson;
        p_cfg.warmup = Duration::ZERO;
        p_cfg.seed = seed;
        let rep = run_load(
            p_cfg,
            vec![WeightedWorkload::new(1.0, Arc::clone(&stub) as _)],
        )
        .await
        .expect("poisson low-rate run");
        if rep.aggregate.scheduled == 0 {
            zero_count += 1;
        }
    }
    assert!(
        zero_count >= 8,
        "Poisson 1 rps over 5ms must usually have 0 arrivals when seq=0 is sampled exponentially (got {zero_count}/10 zero-arrival runs)"
    );

    // 3. Astra 4739939911: GrpcDriver with a profile whose [h2] section omits `tcp_nodelay`
    //    still connects and completes RPCs cleanly with Tonic's default `TCP_NODELAY = true`.
    let server = RefServerHandle::start(RefServerConfig::ephemeral_loopback())
        .await
        .expect("start ref-server");
    let profile_no_nodelay = tokio_tune::Profile::from_toml_str(
        r#"
schema_version = 2
[meta]
generated_by = "nodelay-default-test"
[network]
target_rtt = "2ms"
target_bandwidth = "1Gbit"
[h2.grpc]
adaptive_window = true
"#,
    )
    .expect("parse profile without tcp_nodelay");
    let mut g_cfg = GrpcDriverConfig::new(
        format!("http://{}", server.ready_info().grpc_addr),
        "api.V1/Get",
    );
    g_cfg.connections = 1;
    g_cfg.profile = Some((profile_no_nodelay, "grpc".to_owned()));
    let g_driver = GrpcDriver::connect(g_cfg).await.expect("connect grpc");
    let g_out = g_driver.execute(1).await;
    assert!(
        g_out.ok,
        "gRPC call with omitted tcp_nodelay failed: {g_out:?}"
    );
    server.shutdown().await;
}

#[tokio::test]
async fn measurement_boundary_barrier_isolates_warmup_from_measured_window() {
    let dir = std::env::temp_dir().join(format!(
        "tokio-tune-loadgen-barrier-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let warmup_done = dir.join("warmup.done");
    let measure_go = dir.join("measure.go");
    let measure_done = dir.join("measure.done");

    let calls = Arc::new(AtomicU64::new(0));
    let stub = Arc::new(MockWorkload {
        name: "barrier".to_owned(),
        est_bytes: 128,
        tx: 64,
        rx: 64,
        delay: Duration::from_millis(5),
        ok: true,
        calls: Arc::clone(&calls),
    });

    let mut cfg = LoadConfig::new(200.0, Duration::from_millis(100));
    cfg.warmup = Duration::from_millis(80);
    cfg.warmup_done_file = Some(warmup_done.clone());
    cfg.measure_go_file = Some(measure_go.clone());
    cfg.measure_done_file = Some(measure_done.clone());

    let w_done_c = warmup_done.clone();
    let go_c = measure_go.clone();
    let m_done_c = measure_done.clone();
    let calls_c = Arc::clone(&calls);

    let coord = tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !w_done_c.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for warmup_done_file"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Snapshot right after warmup drained and before releasing go_file.
        let before = calls_c.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            calls_c.load(Ordering::SeqCst),
            before,
            "zero requests must execute while paused at measure_go_file barrier"
        );
        std::fs::write(&go_c, b"go\n").unwrap();

        while !m_done_c.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for measure_done_file"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let after = calls_c.load(Ordering::SeqCst);
        (before, after)
    });

    let report = run_load(
        cfg,
        vec![WeightedWorkload::new(1.0, Arc::clone(&stub) as _)],
    )
    .await
    .expect("barrier load run");
    let (before_calls, after_calls) = coord.await.unwrap();

    assert!(report.warmup_requests > 0);
    assert_eq!(before_calls, report.warmup_requests);
    assert_eq!(
        after_calls - before_calls,
        report.aggregate.ok,
        "requests executed between warmup_done and measure_done must exactly equal measured ok requests"
    );

    // Also verify early byte-cap stop during warmup writes both markers and never hangs on go_file.
    let w2 = dir.join("warmup2.done");
    let g2 = dir.join("never_created.go");
    let d2 = dir.join("measure2.done");
    let mut cfg_cap = LoadConfig::new(200.0, Duration::from_millis(100));
    cfg_cap.warmup = Duration::from_millis(100);
    cfg_cap.max_bytes = Some(256); // 2 requests max -> hits cap during warmup
    cfg_cap.warmup_done_file = Some(w2.clone());
    cfg_cap.measure_go_file = Some(g2);
    cfg_cap.measure_done_file = Some(d2.clone());
    let cap_rep = run_load(cfg_cap, vec![WeightedWorkload::new(1.0, stub as _)])
        .await
        .expect("warmup byte-capped barrier run");
    assert!(cap_rep.stopped_by_byte_cap);
    assert!(w2.exists());
    assert!(d2.exists());

    // Also verify writing "abort\n" to measure_go_file aborts immediately without
    // executing any measured requests.
    let w3 = dir.join("warmup3.done");
    let g3 = dir.join("abort.go");
    let d3 = dir.join("measure3.done");
    std::fs::write(&g3, b"abort\n").unwrap();
    let count_before_abort = calls.load(Ordering::SeqCst);
    let mut cfg_abort = LoadConfig::new(200.0, Duration::from_secs(5));
    cfg_abort.warmup = Duration::ZERO;
    cfg_abort.warmup_done_file = Some(w3.clone());
    cfg_abort.measure_go_file = Some(g3);
    cfg_abort.measure_done_file = Some(d3.clone());
    let abort_err = run_load(
        cfg_abort,
        vec![WeightedWorkload::new(
            1.0,
            Arc::new(MockWorkload {
                name: "abort".to_owned(),
                est_bytes: 128,
                tx: 64,
                rx: 64,
                delay: Duration::from_millis(5),
                ok: true,
                calls: Arc::clone(&calls),
            }),
        )],
    )
    .await
    .expect_err("abort gate must error immediately");
    assert!(abort_err.to_string().contains("aborted by harness"));
    assert!(w3.exists());
    assert!(!d3.exists());
    assert_eq!(calls.load(Ordering::SeqCst), count_before_abort);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sparse_latency_histogram_roundtrip_and_mixed_workload_merge() {
    use tokio_tune_loadgen::SparseLatencyHistogram;

    let mut h1 = HdrHistogram::new_default();
    h1.record_n(1_000_000, 1000); // 1,000 requests at 1 ms

    let mut h2 = HdrHistogram::new_default();
    h2.record_n(100_000_000, 1); // 1 request at 100 ms

    let s1 = h1.to_sparse();
    let s2 = h2.to_sparse();
    s1.validate().unwrap();
    s2.validate().unwrap();

    // JSON round-trip preserves exact bins and bounds.
    let s1_rt: SparseLatencyHistogram =
        serde_json::from_str(&serde_json::to_string(&s1).unwrap()).unwrap();
    assert_eq!(s1_rt, s1);

    let mut direct = h1.clone();
    direct.merge(&h2).unwrap();
    for q in [0.0, 0.50, 0.90, 0.95, 0.99, 0.999, 1.0] {
        let from_sparse = SparseLatencyHistogram::merged_value_at_quantile(&[&s1, &s2], q).unwrap();
        let from_direct = direct.value_at_quantile(q).unwrap();
        assert_eq!(from_sparse, from_direct, "mismatch at quantile {q}");
    }
    // 1,000 x 1ms + 1 x 100ms -> p50 and p99 are ~1ms (within 0.1% HDR precision), max is 100ms.
    let p50 = SparseLatencyHistogram::merged_value_at_quantile(&[&s1, &s2], 0.50).unwrap();
    let p99 = SparseLatencyHistogram::merged_value_at_quantile(&[&s1, &s2], 0.99).unwrap();
    let max = SparseLatencyHistogram::merged_value_at_quantile(&[&s1, &s2], 1.0).unwrap();
    assert!((1_000_000..=1_002_000).contains(&p50), "p50={p50}");
    assert!((1_000_000..=1_002_000).contains(&p99), "p99={p99}");
    assert_eq!(max, 100_000_000);

    // Invalid sparse histograms fail validation.
    let mut bad_sum = s1.clone();
    bad_sum.total_count += 1;
    assert!(bad_sum.validate().is_err());

    let mut bad_range = s1.clone();
    bad_range.bins = vec![(10, 5, 1000)];
    assert!(bad_range.validate().is_err());

    let mut zero_bin = s1.clone();
    zero_bin.bins = vec![(1_000_000, 1_000_000, 0)];
    zero_bin.total_count = 0;
    assert!(zero_bin.validate().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quinn_ip_san_only_certificate_verification_on_loopback() {
    let dir = std::env::temp_dir().join(format!(
        "tokio-tune-loadgen-ipsan-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let ca_path = dir.join("ca.pem");

    // Configure ref-server with ONLY the IP literal SAN (`127.0.0.1`), matching
    // `ref-server --tls-san {srv_ip}` in the privileged netns fixture.
    let mut srv_cfg = RefServerConfig::ephemeral_loopback();
    srv_cfg.tls_sans = vec!["127.0.0.1".to_owned()];
    srv_cfg.write_ca_cert = Some(ca_path.clone());
    let server = RefServerHandle::start(srv_cfg)
        .await
        .expect("start IP-SAN ref-server");
    let quic_addr = server.ready_info().quic_addr;

    // 1. Default server name `localhost` MUST fail TLS verification against IP-SAN-only cert.
    let mut bad_cfg = QuinnDriverConfig::new(quic_addr, "localhost", server.ca_cert_pem().to_vec());
    bad_cfg.connections = 1;
    assert!(
        QuinnDriver::connect(bad_cfg).await.is_err(),
        "localhost verification must fail when cert only carries IP SAN 127.0.0.1"
    );

    // 2. Explicit IP server name `127.0.0.1` succeeds via QuinnDriver.
    let mut ok_cfg = QuinnDriverConfig::new(quic_addr, "127.0.0.1", server.ca_cert_pem().to_vec());
    ok_cfg.connections = 1;
    ok_cfg.payload = PayloadRange::fixed(512);
    let driver = QuinnDriver::connect(ok_cfg)
        .await
        .expect("QUIC handshake with IP SAN 127.0.0.1 must succeed");
    let out = driver.execute(0).await;
    assert!(out.ok, "QUIC RPC with IP SAN failed: {out:?}");
    driver.close().await;

    // 3. Exercise the exact CLI `--server-name 127.0.0.1 --ca-cert <ca>` invocation path.
    let bin = env!("CARGO_BIN_EXE_tokio-tune-loadgen");
    let cli_out = tokio::process::Command::new(bin)
        .args([
            "--driver",
            "quinn",
            "--target",
            &quic_addr.to_string(),
            "--server-name",
            "127.0.0.1",
            "--ca-cert",
            ca_path.to_str().unwrap(),
            "--rate",
            "40",
            "--duration",
            "150ms",
            "--warmup",
            "0ms",
            "--connections",
            "1",
            "--streams-per-conn",
            "2",
            "--payload",
            "256B",
        ])
        .output()
        .await
        .expect("run tokio-tune-loadgen CLI");
    assert!(
        cli_out.status.success(),
        "tokio-tune-loadgen CLI failed: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let report: tokio_tune_loadgen::LoadReport =
        serde_json::from_slice(&cli_out.stdout).expect("parse loadgen JSON report");
    assert!(report.aggregate.ok > 0);
    assert_eq!(report.aggregate.error_rate, 0.0);
    assert!(report.aggregate.latency_histogram.is_some());

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
