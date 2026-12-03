//! Unit, mock-runner, CLI, and privileged Linux integration tests for the
//! provider abstraction (`provider.rs`) and 3-netns `LocalNetns` trial runner
//! (`netns_runner.rs`, `docs/design.md` §8, §10.2).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use cargo_tokio_tune::cli::run_with_args;
use cargo_tokio_tune::harness_config::{
    HarnessConfig, NetemConfig, PayloadSpec, ReadyProbe, ScenarioConfig, WorkloadDriver,
    WorkloadSpec, default_scenarios,
};
use cargo_tokio_tune::netns_runner::{
    ContaminationThresholds, DEFAULT_CLIENT_IP, DEFAULT_ENDPOINT_QDISC, DEFAULT_PATH_CLIENT_IP,
    DEFAULT_PATH_SERVER_IP, DEFAULT_SERVER_IP, LoadgenAggregateMetrics, LoadgenLatencyHistogram,
    LoadgenLatencySummary, LoadgenSummaryReport, LoadgenTelemetrySummary, LocalNetns,
    LocalNetnsConfig, NetnsTopologyNames, ProbeObservation, ProcStatCpuDelta, ProcStatCpuSnapshot,
    SysctlScope, SysctlTransaction, TrialAttemptObservation, TrialExecutionSpec,
    aggregate_loadgen_reports, allocate_byte_budget, build_loadgen_args, build_netem_tc_args,
    classify_sysctl_scope, detect_host_allowed_cpus, evaluate_contamination,
    evaluate_trial_observation, extract_target_host, find_root_qdisc,
    parse_cpus_allowed_list_from_status, parse_proc_stat_cpu,
    parse_proc_stat_state_and_start_ticks, parse_tc_qdisc_stats, probe_ready_once,
    read_host_proc_stat_cpu, run_trial_attempts_with_retries, split_qdisc_and_sysctls,
    validate_netns_name, validate_qdisc_name, validate_supported_ready_probe, validate_sysctl_key,
    validate_sysctl_value, verify_qdisc_trial,
};
use cargo_tokio_tune::provider::{
    CommandRunner, ExecOutput, ExecRequest, FileTransfer, NodeHandle, NodeRole, Provider,
    ProviderError, SystemCommandRunner, TopologySpec, format_cpu_list, split_command_line,
    validate_netns_prefix,
};
use cargo_tokio_tune::stats::{Regime, TrialStatus};
use semver::Version;
use tokio_tune::{Bandwidth, ByteSize, DurationSpec, HostFingerprint, Percent};
use tokio_tune_probe::{Probe, TransportCountersSnapshot};

// ============================================================================
// Mock CommandRunner for deterministic, unprivileged provider/sysctl tests
// ============================================================================

type MockResponder = Box<dyn Fn(&ExecRequest) -> Result<ExecOutput, ProviderError> + Send + Sync>;

struct MockRunner {
    recorded: Arc<Mutex<Vec<ExecRequest>>>,
    responder: MockResponder,
}

impl MockRunner {
    fn ok_all() -> (Self, Arc<Mutex<Vec<ExecRequest>>>) {
        Self::with_responder(|_| {
            Ok(ExecOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            })
        })
    }

    fn with_responder<F>(f: F) -> (Self, Arc<Mutex<Vec<ExecRequest>>>)
    where
        F: Fn(&ExecRequest) -> Result<ExecOutput, ProviderError> + Send + Sync + 'static,
    {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let runner = Self {
            recorded: Arc::clone(&recorded),
            responder: Box::new(f),
        };
        (runner, recorded)
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        req.validate()?;
        self.recorded.lock().unwrap().push(req.clone());
        (self.responder)(req)
    }
}

fn cmd_str(req: &ExecRequest) -> String {
    if req.args.is_empty() {
        req.program.clone()
    } else {
        format!("{} {}", req.program, req.args.join(" "))
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tokio-tune-p24-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// ============================================================================
// Fixtures
// ============================================================================

const SAMPLE_SNMP_BEFORE: &str = "\
Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes ReasmTimeout ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates
Ip: 2 64 1000 0 0 0 0 0 1000 1000 0 0 0 0 0 0 0 0 0
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors
Tcp: 1 200 120000 -1 10 10 0 0 1 500 500 2 0 0 0
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors
Udp: 100 0 0 100 0 0 0 0 0
";

const SAMPLE_NETSTAT_BEFORE: &str = "\
TcpExt: SyncookiesSent SyncookiesRecv SyncookiesFailed ListenOverflows ListenDrops TCPRcvCoalesce TCPTimeouts
TcpExt: 0 0 0 0 0 10 1
IpExt: InOctets OutOctets
IpExt: 50000 50000
";

const SAMPLE_SNMP6_BEFORE: &str = "\
Udp6InDatagrams                 10
Udp6OutDatagrams                10
Udp6RcvbufErrors                0
Udp6SndbufErrors                0
";

const SAMPLE_NSTAT_BEFORE: &str = "\
#kernel
TcpInSegs                       500                0.0
TcpOutSegs                      500                0.0
TcpRetransSegs                  2                  0.0
UdpInDatagrams                  100                0.0
UdpOutDatagrams                 100                0.0
UdpInErrors                     0                  0.0
UdpRcvbufErrors                 0                  0.0
UdpSndbufErrors                 0                  0.0
TcpExtListenOverflows           0                  0.0
TcpExtListenDrops               0                  0.0
";

const QDISC_FQ_BEFORE: &str = "\
qdisc fq 8001: root refcnt 2 limit 10000p flow_limit 100p buckets 1024 orphan_mask 1023 quantum 3028b initial_quantum 15140b low_rate_threshold 550Kbit refill_delay 40ms timer_slack 10us horizon 10s horizon_drop
 Sent 1200 bytes 10 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
";

const QDISC_FQ_AFTER: &str = "\
qdisc fq 8001: root refcnt 2 limit 10000p flow_limit 100p buckets 1024 orphan_mask 1023 quantum 3028b initial_quantum 15140b low_rate_threshold 550Kbit refill_delay 40ms timer_slack 10us horizon 10s horizon_drop
 Sent 1249200 bytes 934 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
";

const QDISC_NOQUEUE: &str = "\
qdisc noqueue 0: root refcnt 2
 Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
";

const SAMPLE_HARNESS_TOML: &str = r#"
[target]
run = "/bin/echo target"
ready = { tcp = "127.0.0.1:8080" }
server_cpus = "half"

[[workload]]
name = "quic"
driver = "quinn"
weight = 3
payload = "16KiB"
connections = 4
streams_per_conn = 8

[[workload]]
name = "http"
driver = "http1"
weight = 1
payload = "4KiB"
connections = 8
method = "POST"
path = "/echo"

[[scenario]]
name = "lan"
netem = {}

[[scenario]]
name = "cross_region"
netem = { delay = "40ms", jitter = "2ms", loss = "0.05%", rate = "1gbit" }

[slo]
p99 = "200ms"
max_error_rate = "0.1%"
"#;

fn make_transport_snapshot(
    inode: &str,
    tcp_in: u64,
    tcp_out: u64,
    tcp_retrans: u64,
    udp_in: u64,
    udp_out: u64,
    udp_rcvbuf_err: u64,
) -> TransportCountersSnapshot {
    let mut map = BTreeMap::new();
    map.insert("TcpInSegs".to_owned(), tcp_in);
    map.insert("TcpOutSegs".to_owned(), tcp_out);
    map.insert("TcpRetransSegs".to_owned(), tcp_retrans);
    map.insert("TcpInErrs".to_owned(), 0);
    map.insert("UdpInDatagrams".to_owned(), udp_in);
    map.insert("UdpOutDatagrams".to_owned(), udp_out);
    map.insert("UdpInErrors".to_owned(), 0);
    map.insert("UdpRcvbufErrors".to_owned(), udp_rcvbuf_err);
    map.insert("UdpSndbufErrors".to_owned(), 0);
    map.insert("TcpExtListenOverflows".to_owned(), 0);
    map.insert("TcpExtListenDrops".to_owned(), 0);
    TransportCountersSnapshot::from_counters(Some(inode.to_owned()), map, true, true, false)
}

fn make_nstat_map(
    tcp_in: u64,
    tcp_out: u64,
    tcp_retrans: u64,
    udp_in: u64,
    udp_out: u64,
    udp_rcvbuf_err: u64,
) -> BTreeMap<String, u64> {
    BTreeMap::from([
        ("TcpInSegs".to_owned(), tcp_in),
        ("TcpOutSegs".to_owned(), tcp_out),
        ("TcpRetransSegs".to_owned(), tcp_retrans),
        ("TcpInErrs".to_owned(), 0),
        ("UdpInDatagrams".to_owned(), udp_in),
        ("UdpOutDatagrams".to_owned(), udp_out),
        ("UdpInErrors".to_owned(), 0),
        ("UdpRcvbufErrors".to_owned(), udp_rcvbuf_err),
        ("UdpSndbufErrors".to_owned(), 0),
        ("TcpExtListenOverflows".to_owned(), 0),
        ("TcpExtListenDrops".to_owned(), 0),
    ])
}

fn make_clean_loadgen_report(rate: f64, cpu_ratio: Option<f64>) -> LoadgenSummaryReport {
    LoadgenSummaryReport {
        target_rate_rps: rate,
        configured_duration_ms: Some(5_000),
        active_measure_duration_ms: Some(5_000),
        warmup_requests: 100,
        stopped_by_byte_cap: false,
        aggregate: LoadgenAggregateMetrics {
            scheduled: 1000,
            ok: 1000,
            goodput_rps: rate,
            error_rate: 0.0,
            latency: LoadgenLatencySummary {
                p50_ns: 2_000_000,
                p90_ns: 4_000_000,
                p95_ns: 5_000_000,
                p99_ns: 8_000_000,
                p999_ns: 12_000_000,
                max_ns: 15_000_000,
            },
            latency_histogram: None,
        },
        telemetry: LoadgenTelemetrySummary {
            cpu_available: cpu_ratio.is_some(),
            cpu_saturation_ratio: cpu_ratio,
            saturated: false,
            saturation_reasons: Vec::new(),
        },
    }
}

fn make_trial_spec() -> TrialExecutionSpec {
    TrialExecutionSpec {
        run_id: "run-test-1".to_owned(),
        shard_id: "shard-0".to_owned(),
        candidate_id: "cand-a".to_owned(),
        is_baseline: false,
        profile_path: None,
        scenario_name: "cross_region".to_owned(),
        regime: Regime::Peak,
        offered_rps: 1000.0,
        duration: Duration::from_secs(5),
        warmup: Duration::from_secs(1),
        pair_index: Some(0),
        ab_order: None,
        qdisc: "fq".to_owned(),
        sysctls: BTreeMap::new(),
        knobs: BTreeMap::new(),
        loadgen_bin: Some(PathBuf::from("tokio-tune-loadgen")),
        quinn_ca_cert: None,
        max_bytes: None,
        probe_ready_helper: None,
        contamination: ContaminationThresholds::default(),
        max_retries: 2,
    }
}

fn make_clean_observation() -> TrialAttemptObservation {
    TrialAttemptObservation {
        expected_qdisc: "fq".to_owned(),
        qdisc_server_before: QDISC_FQ_BEFORE.to_owned(),
        qdisc_server_after: QDISC_FQ_AFTER.to_owned(),
        qdisc_client_before: QDISC_FQ_BEFORE.to_owned(),
        qdisc_client_after: QDISC_FQ_AFTER.to_owned(),
        proc_stat_before: Some(ProcStatCpuSnapshot {
            user: 1000,
            nice: 0,
            system: 500,
            idle: 8000,
            iowait: 100,
            irq: 10,
            softirq: 20,
            steal: 5,
        }),
        proc_stat_after: Some(ProcStatCpuSnapshot {
            user: 2000,
            nice: 0,
            system: 800,
            idle: 8680,
            iowait: 100,
            irq: 10,
            softirq: 20,
            steal: 15, // 10 / 2000 = 0.5% steal (< 2%)
        }),
        probe: ProbeObservation::Unconfigured,
        server_proc_before: Some(make_transport_snapshot(
            "net:[4026532200]",
            500,
            500,
            2,
            100,
            100,
            0,
        )),
        server_proc_after: Some(make_transport_snapshot(
            "net:[4026532200]",
            1500,
            1500,
            2,
            500,
            500,
            0,
        )),
        client_proc_before: Some(make_transport_snapshot(
            "net:[4026532201]",
            500,
            500,
            2,
            100,
            100,
            0,
        )),
        client_proc_after: Some(make_transport_snapshot(
            "net:[4026532201]",
            1500,
            1500,
            2,
            500,
            500,
            0,
        )),
        nstat_server_before: Some(make_nstat_map(500, 500, 2, 100, 100, 0)),
        nstat_server_after: Some(make_nstat_map(1500, 1500, 2, 500, 500, 0)),
        nstat_client_before: Some(make_nstat_map(500, 500, 2, 100, 100, 0)),
        nstat_client_after: Some(make_nstat_map(1500, 1500, 2, 500, 500, 0)),
        loadgen_reports: vec![make_clean_loadgen_report(1000.0, Some(0.35))],
        ebpf_cid_evidence: None,
    }
}

// ============================================================================
// 1. Provider, TopologySpec, ExecRequest, split_command_line, SystemCommandRunner
// ============================================================================

#[test]
fn topology_spec_and_prefix_validation() {
    let lan = default_scenarios().remove(0);
    let valid = TopologySpec::new("run_1.a-b", vec![0, 1], vec![2, 3], lan.clone());
    valid.validate().unwrap();

    // Prefix checks
    assert!(validate_netns_prefix("tt").is_ok());
    assert!(validate_netns_prefix("ci_99").is_ok());
    assert!(validate_netns_prefix("").is_err());
    assert!(validate_netns_prefix("1abc").is_err());
    assert!(validate_netns_prefix("toolongpx").is_err());
    assert!(validate_netns_prefix("bad-px").is_err());

    // Invalid run_id
    let mut bad = valid.clone();
    bad.run_id = "bad run".to_owned();
    assert!(bad.validate().is_err());

    // Invalid MTU
    let mut bad_mtu = valid.clone();
    bad_mtu.mtu = 500;
    assert!(bad_mtu.validate().is_err());
    bad_mtu.mtu = 9001;
    assert!(bad_mtu.validate().is_err());

    // Empty / duplicate / overlapping CPUs
    let mut bad_cpus = valid.clone();
    bad_cpus.server_cpus.clear();
    assert!(bad_cpus.validate().is_err());

    let mut bad_cli = valid.clone();
    bad_cli.client_cpus.clear();
    assert!(bad_cli.validate().is_err());

    let mut dup_srv = valid.clone();
    dup_srv.server_cpus = vec![0, 0];
    assert!(dup_srv.validate().is_err());

    let mut dup_cli = valid.clone();
    dup_cli.client_cpus = vec![2, 2];
    assert!(dup_cli.validate().is_err());

    let mut overlap = valid;
    overlap.client_cpus = vec![1, 2];
    assert!(overlap.validate().is_err());
}

#[test]
fn exec_request_and_command_line_splitting() {
    let req = ExecRequest::new("/bin/echo")
        .arg("hello")
        .args(["world"])
        .env("TOKIO_TUNE_PROFILE", "/tmp/p.toml")
        .cwd("/tmp")
        .cpus(vec![0, 2])
        .timeout(Duration::from_secs(5));
    req.validate().unwrap();

    assert!(ExecRequest::new("").validate().is_err());
    assert!(ExecRequest::new("bad\0prog").validate().is_err());
    assert!(ExecRequest::new("ok").arg("a\0b").validate().is_err());
    assert!(ExecRequest::new("ok").env("A=B", "1").validate().is_err());
    assert!(ExecRequest::new("ok").env(" BAD", "1").validate().is_err());
    assert!(
        ExecRequest::new("ok")
            .env("GOOD", "a\0b")
            .validate()
            .is_err()
    );
    assert!(ExecRequest::new("ok").cpus(vec![]).validate().is_err());
    assert!(ExecRequest::new("ok").cpus(vec![1, 1]).validate().is_err());
    assert!(
        ExecRequest::new("ok")
            .timeout(Duration::ZERO)
            .validate()
            .is_err()
    );

    // format_cpu_list sorts and rejects duplicates/empty
    assert_eq!(format_cpu_list(&[3, 1, 2]).unwrap(), "1,2,3");
    assert!(format_cpu_list(&[]).is_err());
    assert!(format_cpu_list(&[2, 2]).is_err());

    // split_command_line quotes, escapes, and error cases
    let (prog, args) =
        split_command_line(r#"/usr/bin/api --name "hello \"world\"" --tag 'a b' --path foo\ bar"#)
            .unwrap();
    assert_eq!(prog, "/usr/bin/api");
    assert_eq!(
        args,
        vec![
            "--name",
            "hello \"world\"",
            "--tag",
            "a b",
            "--path",
            "foo bar"
        ]
    );
    assert!(split_command_line("").is_err());
    assert!(split_command_line("   ").is_err());
    assert!(split_command_line("cmd\nnext").is_err());
    assert!(split_command_line("cmd 'unclosed").is_err());
    assert!(split_command_line("cmd \"unclosed").is_err());
    assert!(split_command_line("cmd trailing\\").is_err());
}

#[test]
fn system_command_runner_exec_env_cwd_and_timeout() {
    let runner = SystemCommandRunner;
    let out = runner
        .run(&ExecRequest::new("env").env("TOKIO_TUNE_TEST_ENV", "42"))
        .unwrap();
    assert!(out.is_success());
    assert!(out.stdout.contains("TOKIO_TUNE_TEST_ENV=42"));

    let pwd_out = runner.run(&ExecRequest::new("pwd").cwd("/tmp")).unwrap();
    assert!(pwd_out.is_success());
    assert!(pwd_out.stdout.trim().ends_with("tmp"));

    let false_out = runner.run(&ExecRequest::new("false")).unwrap();
    assert!(!false_out.is_success());
    assert_ne!(false_out.exit_code, 0);

    let err = runner
        .run(
            &ExecRequest::new("sleep")
                .arg("5")
                .timeout(Duration::from_millis(80)),
        )
        .unwrap_err();
    assert!(matches!(err, ProviderError::Timeout { .. }), "got {err:?}");
}

#[test]
fn validators_for_qdisc_netns_and_sysctls() {
    for q in ["fq", "fq_codel", "cake", "pfifo_fast"] {
        validate_qdisc_name(q).unwrap();
    }
    assert!(validate_qdisc_name("noqueue").is_err());
    assert!(validate_qdisc_name("fq; rm -rf /").is_err());

    validate_netns_name("tt-server").unwrap();
    validate_netns_name("ns_1.test").unwrap();
    assert!(validate_netns_name("").is_err());
    assert!(validate_netns_name("-bad").is_err());
    assert!(validate_netns_name("../etc").is_err());
    assert!(validate_netns_name("a b").is_err());

    validate_sysctl_key("net.ipv4.tcp_notsent_lowat").unwrap();
    assert!(validate_sysctl_key("single").is_err());
    assert!(validate_sysctl_key("net.IPV4.bad").is_err());
    assert!(validate_sysctl_key("net..bad").is_err());

    validate_sysctl_value("net.ipv4.tcp_rmem", "4096 131072 6291456").unwrap();
    assert!(validate_sysctl_value("k", "   ").is_err());
    assert!(validate_sysctl_value("k", "1; whoami").is_err());
    assert!(validate_sysctl_value("k", "1\n2").is_err());
}

// ============================================================================
// 2. 3-netns LocalNetns mock-runner tests
// ============================================================================

#[test]
fn local_netns_plan_and_provision_lan_and_cross_region_symmetric_bdp_limit() {
    let lock_dir = temp_dir("locks-plan-provision");
    let (mock, log) = MockRunner::ok_all();
    let provider = LocalNetns::with_runner(
        LocalNetnsConfig {
            prefix: "tt".to_owned(),
            mtu: 1500,
            use_sudo: false,
            default_qdisc: DEFAULT_ENDPOINT_QDISC.to_owned(),
            lock_dir: lock_dir.clone(),
            ..LocalNetnsConfig::default()
        },
        mock,
    )
    .unwrap();
    assert_eq!(provider.name(), "local_netns");

    // 1. Unimpaired LAN: no netem on router, explicit `tc qdisc replace ... fq` on endpoints
    let lan = default_scenarios().remove(0);
    let topo_lan = TopologySpec::new("run-lan", vec![0, 1], vec![2, 3], lan);
    let lan_cmds = provider.plan_setup_commands(&topo_lan, "fq").unwrap();
    let lan_strs: Vec<String> = lan_cmds.iter().map(cmd_str).collect();
    assert!(!lan_strs.iter().any(|s| s.contains(" netem ")));
    assert!(lan_strs.contains(&"ip netns exec tt-path sysctl -w net.ipv4.ip_forward=1".to_owned()));
    assert!(
        lan_strs.contains(&"ip netns exec tt-server tc qdisc replace dev tt-s root fq".to_owned())
    );
    assert!(
        lan_strs.contains(&"ip netns exec tt-client tc qdisc replace dev tt-c root fq".to_owned())
    );
    assert!(lan_strs.contains(&format!(
        "ip netns exec tt-client ip addr add {DEFAULT_CLIENT_IP}/24 dev tt-c"
    )));
    assert!(lan_strs.contains(&format!(
        "ip netns exec tt-path ip addr add {DEFAULT_PATH_CLIENT_IP}/24 dev tt-pc"
    )));
    assert!(lan_strs.contains(&format!(
        "ip netns exec tt-path ip addr add {DEFAULT_PATH_SERVER_IP}/24 dev tt-ps"
    )));
    assert!(lan_strs.contains(&format!(
        "ip netns exec tt-server ip addr add {DEFAULT_SERVER_IP}/24 dev tt-s"
    )));

    // 2. Cross-region with auto-computed BDP-safe limit (limit: None => 2 * (1Gbps * 80ms / 8) / 1500 = 13334)
    let cross_auto = ScenarioConfig {
        name: "cross_auto".to_owned(),
        netem: NetemConfig {
            delay: Some(DurationSpec::new(Duration::from_millis(40))),
            jitter: Some(DurationSpec::new(Duration::from_millis(2))),
            loss: Some(Percent::new(0.05).unwrap()),
            rate: Some(Bandwidth::from_bits_per_sec(1_000_000_000)),
            limit: None,
        },
    };
    let mut topo_cross = TopologySpec::new("run-cross", vec![0, 1], vec![2, 3], cross_auto);
    topo_cross.prefix = "ci9".to_owned();
    let nodes = provider.provision(&topo_cross).unwrap();
    assert_eq!(nodes.server.address, DEFAULT_SERVER_IP);
    assert_eq!(nodes.server.namespace.as_deref(), Some("ci9-server"));
    assert_eq!(nodes.clients[0].address, DEFAULT_CLIENT_IP);
    assert_eq!(nodes.clients[0].namespace.as_deref(), Some("ci9-client"));
    assert_eq!(
        nodes.router.as_ref().and_then(|r| r.namespace.as_deref()),
        Some("ci9-path")
    );

    let executed: Vec<String> = log.lock().unwrap().iter().map(cmd_str).collect();
    assert!(executed.iter().any(|s| s == "modprobe sch_netem"));
    assert!(executed.iter().any(|s| {
        s == "ip netns exec ci9-path tc qdisc replace dev ci9-pc root netem limit 13334 delay 40000us 2000us loss 0.05% rate 1000000000bit"
    }));
    assert!(executed.iter().any(|s| {
        s == "ip netns exec ci9-path tc qdisc replace dev ci9-ps root netem limit 13334 delay 40000us 2000us loss 0.05% rate 1000000000bit"
    }));

    // Teardown by run_id must clean the custom `ci9` prefix (not default `tt`)
    log.lock().unwrap().clear();
    provider.teardown("run-cross").unwrap();
    let td_cmds: Vec<String> = log.lock().unwrap().iter().map(cmd_str).collect();
    assert!(td_cmds.contains(&"ip link del ci9-c".to_owned()));
    assert!(td_cmds.contains(&"ip link del ci9-s".to_owned()));
    assert!(td_cmds.contains(&"ip netns del ci9-client".to_owned()));
    assert!(td_cmds.contains(&"ip netns del ci9-path".to_owned()));
    assert!(td_cmds.contains(&"ip netns del ci9-server".to_owned()));
    let _ = std::fs::remove_dir_all(&lock_dir);
}

#[test]
fn local_netns_provision_rollback_and_sch_netem_hint() {
    let lock_dir = temp_dir("locks-rollback");
    let (mock, log) = MockRunner::with_responder(|req| {
        if req.args.iter().any(|a| a == "netem") {
            return Ok(ExecOutput {
                exit_code: 2,
                stdout: String::new(),
                stderr: "Error: Specified qdisc kind is unknown.".to_owned(),
            });
        }
        Ok(ExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    });
    let provider = LocalNetns::with_runner(
        LocalNetnsConfig {
            lock_dir: lock_dir.clone(),
            ..LocalNetnsConfig::default()
        },
        mock,
    )
    .unwrap();
    let cross = default_scenarios().remove(1);
    let topo = TopologySpec::new("run-fail", vec![0], vec![1], cross);
    let err = provider.provision(&topo).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("linux-modules-extra"), "got: {msg}");

    // Verify rollback cleaned up namespaces after the failed netem command
    let cmds: Vec<String> = log.lock().unwrap().iter().map(cmd_str).collect();
    let last_three = &cmds[cmds.len() - 3..];
    assert_eq!(
        last_three,
        &[
            "ip netns del tt-client",
            "ip netns del tt-path",
            "ip netns del tt-server"
        ]
    );
    let _ = std::fs::remove_dir_all(&lock_dir);
}

#[test]
fn local_netns_apply_scenario_unimpaired_and_teardown_errors() {
    let lock_dir = temp_dir("locks-teardown-err");
    // Benign "Cannot delete qdisc" / "Cannot find device" tolerated
    let (mock_benign, _) = MockRunner::with_responder(|req| {
        if req.args.iter().any(|a| a == "del") {
            return Ok(ExecOutput {
                exit_code: 2,
                stdout: String::new(),
                stderr: "RTNETLINK answers: No such file or directory".to_owned(),
            });
        }
        Ok(ExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    });
    let p_benign = LocalNetns::with_runner(
        LocalNetnsConfig {
            lock_dir: lock_dir.clone(),
            ..LocalNetnsConfig::default()
        },
        mock_benign,
    )
    .unwrap();
    let lan = default_scenarios().remove(0);
    p_benign.apply_scenario("tt", &lan, 1500).unwrap();
    p_benign.teardown_prefix("tt").unwrap();
    assert!(p_benign.apply_scenario("tt", &lan, 400).is_err());

    // Non-benign permission error MUST propagate with exact sudo program/args
    let (mock_perm, _) = MockRunner::with_responder(|_| {
        Ok(ExecOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "Operation not permitted".to_owned(),
        })
    });
    let p_perm = LocalNetns::with_runner(
        LocalNetnsConfig {
            use_sudo: true,
            lock_dir: lock_dir.clone(),
            ..LocalNetnsConfig::default()
        },
        mock_perm,
    )
    .unwrap();
    let err = p_perm.teardown_prefix("tt").unwrap_err();
    match err {
        ProviderError::CommandFailed { program, args, .. } => {
            assert_eq!(program, "sudo");
            assert_eq!(args[0], "-n");
            assert_eq!(args[1], "ip");
        }
        other => panic!("expected CommandFailed, got {other:?}"),
    }
    let err2 = p_perm.apply_scenario("tt", &lan, 1500).unwrap_err();
    assert!(matches!(err2, ProviderError::CommandFailed { ref program, .. } if program == "sudo"));
    let _ = std::fs::remove_dir_all(&lock_dir);
}

#[test]
fn local_netns_wrap_node_exec_sudo_env_forwarding_and_provider_methods() {
    use cargo_tokio_tune::netns_runner::WorkloadPrivilegePolicy;

    let (mock, log) = MockRunner::ok_all();
    let provider = LocalNetns::with_runner(
        LocalNetnsConfig {
            use_sudo: true,
            privilege_policy: WorkloadPrivilegePolicy::DropTo {
                uid: 65534,
                gid: 65534,
            },
            ..LocalNetnsConfig::default()
        },
        mock,
    )
    .unwrap();
    let node = NodeHandle {
        id: "tt-server".to_owned(),
        role: NodeRole::Server,
        address: DEFAULT_SERVER_IP.to_owned(),
        namespace: Some("tt-server".to_owned()),
        interface: Some("tt-s".to_owned()),
        allowed_cpus: vec![0, 1],
        metadata: BTreeMap::new(),
    };
    let req = ExecRequest::new("/opt/bin/api")
        .args(["--port", "4433"])
        .env("TOKIO_TUNE_PROFILE", "/tmp/cand.toml");
    let wrapped = provider.wrap_node_exec(&node, &req).unwrap();
    assert_eq!(wrapped.program, "sudo");
    assert!(wrapped.clear_env);
    assert_eq!(
        wrapped.args,
        vec![
            "-n",
            "ip",
            "netns",
            "exec",
            "tt-server",
            "unshare",
            "--pid",
            "--fork",
            "--mount-proc",
            "--kill-child",
            "--",
            "setpriv",
            "--reuid",
            "65534",
            "--regid",
            "65534",
            "--clear-groups",
            "--no-new-privs",
            "--",
            "taskset",
            "-c",
            "0,1",
            "env",
            "-i",
            "--",
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "TOKIO_TUNE_PROFILE=/tmp/cand.toml",
            "/opt/bin/api",
            "--port",
            "4433",
        ]
    );
    assert!(wrapped.env.is_empty());

    // Reject program with '=' when forwarding env via `env --`
    let bad_prog = ExecRequest::new("a=b").env("FOO", "1");
    assert!(provider.wrap_node_exec(&node, &bad_prog).is_err());

    // exec delegates to runner
    let out = provider.exec(&node, &req).unwrap();
    assert!(out.is_success());
    assert_eq!(log.lock().unwrap().len(), 1);

    // fingerprint & estimate_cost
    let fp = provider.fingerprint(&node).unwrap();
    assert!(!fp.arch.is_empty());
    let lan = default_scenarios().remove(0);
    let topo = TopologySpec::new("cost-test", vec![0], vec![1], lan);
    let cost = provider
        .estimate_cost(&topo, Duration::from_secs(60))
        .unwrap();
    assert_eq!(cost.estimated_usd, 0.0);
    assert_eq!(cost.currency, "USD");

    // push copies file and sets executable mode on Unix
    let dir = temp_dir("push");
    let src = dir.join("src.bin");
    let dst = dir.join("nested/dst.bin");
    std::fs::write(&src, b"#!/bin/sh\necho hi\n").unwrap();
    provider
        .push(
            &node,
            &[FileTransfer {
                local_path: src,
                remote_path: dst.clone(),
                executable: true,
            }],
        )
        .unwrap();
    assert_eq!(std::fs::read(&dst).unwrap(), b"#!/bin/sh\necho hi\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dst).unwrap().permissions().mode();
        assert_eq!(mode & 0o111, 0o111);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn local_netns_snapshot_nstat_and_proc_parsing() {
    let (mock, _) = MockRunner::with_responder(|req| {
        let joined = req.args.join(" ");
        let stdout = if joined.contains("nstat -az") {
            SAMPLE_NSTAT_BEFORE.to_owned()
        } else if joined.contains("readlink /proc/self/ns/net") {
            "net:[4026539999]\n".to_owned()
        } else if joined.contains("cat /proc/net/snmp6") {
            SAMPLE_SNMP6_BEFORE.to_owned()
        } else if joined.contains("cat /proc/net/snmp") {
            SAMPLE_SNMP_BEFORE.to_owned()
        } else if joined.contains("cat /proc/net/netstat") {
            SAMPLE_NETSTAT_BEFORE.to_owned()
        } else {
            String::new()
        };
        Ok(ExecOutput {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        })
    });
    let provider = LocalNetns::with_runner(LocalNetnsConfig::default(), mock).unwrap();

    let nstat = provider.snapshot_nstat("tt-server").unwrap();
    assert_eq!(nstat.get("TcpInSegs"), Some(&500));
    assert_eq!(nstat.get("UdpRcvbufErrors"), Some(&0));

    let snap = provider.snapshot_netns_proc("tt-server").unwrap();
    assert_eq!(snap.netns_inode.as_deref(), Some("net:[4026539999]"));
    assert!(snap.snmp_available);
    assert!(snap.netstat_available);
    assert!(snap.snmp6_available);
    assert!(snap.parse_errors.is_empty());
    assert_eq!(snap.counters.get("TcpRetransSegs"), Some(&2));
    assert_eq!(snap.counters.get("Udp6InDatagrams"), Some(&10));
}

// ============================================================================
// 3. `tc -s qdisc show` parser & pre/post verification
// ============================================================================

#[test]
fn tc_qdisc_parser_and_verification_cases() {
    let parsed = parse_tc_qdisc_stats(QDISC_FQ_AFTER).unwrap();
    let root = find_root_qdisc(&parsed).unwrap();
    assert_eq!(root.kind, "fq");
    assert_eq!(root.handle, "8001:");
    assert_eq!(root.bytes_sent, Some(1_249_200));
    assert_eq!(root.packets_sent, Some(934));
    assert_eq!(root.dropped, Some(0));
    assert_eq!(root.overlimits, Some(0));
    assert_eq!(root.requeues, Some(0));

    // Malformed / empty outputs fail
    assert!(parse_tc_qdisc_stats("").is_err());
    assert!(parse_tc_qdisc_stats("Sent 10 bytes 1 pkt").is_err());
    assert!(parse_tc_qdisc_stats("qdisc fq").is_err());

    // Valid pre/post with non-zero packet progress
    let ok = verify_qdisc_trial("fq", QDISC_FQ_BEFORE, QDISC_FQ_AFTER);
    assert!(ok.ok);
    assert_eq!(ok.packets_delta, Some(924));
    assert_eq!(ok.bytes_delta, Some(1_248_000));

    // Fail: pre-trial is default veth `noqueue`
    let bad_pre = verify_qdisc_trial("fq", QDISC_NOQUEUE, QDISC_FQ_AFTER);
    assert!(!bad_pre.ok);
    assert!(
        bad_pre
            .failure_reason
            .as_deref()
            .unwrap()
            .contains("noqueue")
    );

    // Fail: post-trial swapped to another qdisc
    let bad_post = verify_qdisc_trial("fq", QDISC_FQ_BEFORE, QDISC_NOQUEUE);
    assert!(!bad_post.ok);
    assert!(
        bad_post
            .failure_reason
            .as_deref()
            .unwrap()
            .contains("changed to `noqueue`")
    );

    // Fail: 0 packets observed (not on active data path)
    let zero_pkts = verify_qdisc_trial("fq", QDISC_FQ_BEFORE, QDISC_FQ_BEFORE);
    assert!(!zero_pkts.ok);
    assert_eq!(zero_pkts.packets_delta, Some(0));
    assert!(
        zero_pkts
            .failure_reason
            .as_deref()
            .unwrap()
            .contains("0 packets")
    );

    // Fail: packet counter regressed (qdisc replaced mid-trial)
    let regressed = verify_qdisc_trial("fq", QDISC_FQ_AFTER, QDISC_FQ_BEFORE);
    assert!(!regressed.ok);
    assert!(
        regressed
            .failure_reason
            .as_deref()
            .unwrap()
            .contains("regressed")
    );

    // Fail: missing `-s` Sent line
    let no_stats = "qdisc fq 8001: root refcnt 2\n";
    let missing = verify_qdisc_trial("fq", no_stats, QDISC_FQ_AFTER);
    assert!(!missing.ok);
    assert!(
        missing
            .failure_reason
            .as_deref()
            .unwrap()
            .contains("missing `Sent")
    );

    // build_netem_tc_args returns None for unimpaired
    assert!(build_netem_tc_args("tt-pc", &NetemConfig::default(), 1500).is_none());
}

// ============================================================================
// 4. `/proc/stat` steal time, `/proc/self/status` affinity & contamination
// ============================================================================

#[test]
fn proc_stat_steal_affinity_and_contamination_detection() {
    let raw_before = "\
cpu  1000 10 500 8000 100 10 20 5 0 0
cpu0 500 5 250 4000 50 5 10 2 0 0
";
    let raw_after = "\
cpu  2000 10 800 8600 100 10 20 85 0 0
cpu0 1000 5 400 4300 50 5 10 42 0 0
";
    let s1 = parse_proc_stat_cpu(raw_before).unwrap();
    let s2 = parse_proc_stat_cpu(raw_after).unwrap();
    let delta = ProcStatCpuDelta::between(&s1, &s2).unwrap();
    assert_eq!(delta.steal_ticks, 80);
    assert_eq!(delta.total_ticks, 1980);
    assert!((delta.steal_ratio - (80.0 / 1980.0)).abs() < 1e-12);

    // Error cases: missing steal (< 8 fields), missing cpu line, counter regression, zero ticks
    assert!(parse_proc_stat_cpu("cpu  1 2 3 4 5 6 7\n").is_err());
    assert!(parse_proc_stat_cpu("cpu0 1 2 3 4 5 6 7 8\n").is_err());
    assert!(ProcStatCpuDelta::between(&s2, &s1).is_err());
    assert!(ProcStatCpuDelta::between(&s1, &s1).is_err());

    // Live host /proc/stat & affinity detection on Linux
    #[cfg(target_os = "linux")]
    {
        let _ = read_host_proc_stat_cpu().unwrap();
    }
    assert!(!detect_host_allowed_cpus().is_empty());

    // /proc/self/status Cpus_allowed_list parsing
    let status_raw = "Name:\tapi\nCpus_allowed:\tf0\nCpus_allowed_list:\t4-7\n";
    assert_eq!(
        parse_cpus_allowed_list_from_status(status_raw).unwrap(),
        vec![4, 5, 6, 7]
    );
    assert!(parse_cpus_allowed_list_from_status("Name:\tapi\n").is_err());

    // Threshold validation
    let thresholds = ContaminationThresholds::default();
    thresholds.validate().unwrap();
    assert!(
        ContaminationThresholds {
            max_steal_ratio: 0.0,
            ..thresholds
        }
        .validate()
        .is_err()
    );
    assert!(
        ContaminationThresholds {
            max_loadgen_cpu_utilization: 1.5,
            ..thresholds
        }
        .validate()
        .is_err()
    );

    // High steal -> contaminated
    let high_steal =
        evaluate_contamination(Some(&delta), Some(0.30), false, &[], &thresholds).unwrap();
    assert!(high_steal.contaminated);
    assert!(high_steal.reasons.iter().any(|r| r.contains("steal")));

    // Missing steal -> fail closed
    let missing_steal = evaluate_contamination(None, Some(0.30), false, &[], &thresholds).unwrap();
    assert!(missing_steal.contaminated);

    // High loadgen CPU -> contaminated
    let ok_delta = ProcStatCpuDelta {
        total_ticks: 1000,
        steal_ticks: 5,
        steal_ratio: 0.005,
    };
    let high_lg =
        evaluate_contamination(Some(&ok_delta), Some(0.85), false, &[], &thresholds).unwrap();
    assert!(high_lg.contaminated);
    assert!(high_lg.reasons.iter().any(|r| r.contains("loadgen CPU")));

    // Missing loadgen CPU -> fail closed
    let missing_lg =
        evaluate_contamination(Some(&ok_delta), None, false, &[], &thresholds).unwrap();
    assert!(missing_lg.contaminated);

    // Loadgen self-saturation flag -> contaminated
    let flagged = evaluate_contamination(
        Some(&ok_delta),
        Some(0.40),
        true,
        &["scheduler lag p99 > 5ms".to_owned()],
        &thresholds,
    )
    .unwrap();
    assert!(flagged.contaminated);
    assert!(flagged.reasons.iter().any(|r| r.contains("scheduler lag")));

    // Clean -> passes
    let clean =
        evaluate_contamination(Some(&ok_delta), Some(0.40), false, &[], &thresholds).unwrap();
    assert!(!clean.contaminated);
    assert!(clean.reasons.is_empty());
}

// ============================================================================
// 5. RAII SysctlTransaction tests (scope split, reverse restore, drop, rollback)
// ============================================================================

#[test]
fn sysctl_scope_split_and_transaction_lifecycle() {
    let k68 = Version::new(6, 8, 0);
    assert_eq!(
        classify_sysctl_scope("net.ipv4.tcp_notsent_lowat", Some(&k68)),
        SysctlScope::Netns
    );
    assert_eq!(
        classify_sysctl_scope("net.core.somaxconn", Some(&k68)),
        SysctlScope::Netns
    );
    assert_eq!(
        classify_sysctl_scope("net.core.rmem_max", Some(&k68)),
        SysctlScope::Host
    );

    // split_qdisc_and_sysctls routes default_qdisc separately and validates qdisc
    let raw = BTreeMap::from([
        ("net.core.default_qdisc".to_owned(), "fq".to_owned()),
        ("net.core.rmem_max".to_owned(), "16777216".to_owned()),
        ("net.ipv4.tcp_notsent_lowat".to_owned(), "131072".to_owned()),
    ]);
    let (qdisc, filtered) = split_qdisc_and_sysctls(&raw).unwrap();
    assert_eq!(qdisc.as_deref(), Some("fq"));
    assert!(!filtered.contains_key("net.core.default_qdisc"));
    assert_eq!(filtered.len(), 2);

    // Reject net.core.default_qdisc passed directly to SysctlTransaction::apply
    let (mock_reject, _) = MockRunner::ok_all();
    assert!(SysctlTransaction::apply(&mock_reject, false, "tt-server", Some(&k68), &raw).is_err());

    // Full snapshot -> apply (host vs netns) -> reverse-order restore
    let (mock, log) = MockRunner::with_responder(|req| {
        let joined = req.args.join(" ");
        let stdout = if joined.contains("-n net.core.rmem_max") {
            "212992\n".to_owned()
        } else if joined.contains("-n net.ipv4.tcp_notsent_lowat") {
            "4294967295\n".to_owned()
        } else if joined.contains("-n net.ipv4.tcp_rmem") {
            "4096\t131072\t6291456\n".to_owned()
        } else {
            String::new()
        };
        Ok(ExecOutput {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        })
    });
    let entries = BTreeMap::from([
        ("net.core.rmem_max".to_owned(), "16777216".to_owned()),
        ("net.ipv4.tcp_notsent_lowat".to_owned(), "131072".to_owned()),
        (
            "net.ipv4.tcp_rmem".to_owned(),
            "4096 131072 16777216".to_owned(),
        ),
    ]);
    let lock_dir_lifecycle = temp_dir("sysctl-lifecycle-lock");
    let tx = SysctlTransaction::apply_with_lock_dir(
        &mock,
        false,
        "tt-server",
        Some(&k68),
        &entries,
        &lock_dir_lifecycle,
        false,
    )
    .unwrap();
    assert_eq!(
        tx.applied_keys(),
        vec![
            "net.core.rmem_max",
            "net.ipv4.tcp_notsent_lowat",
            "net.ipv4.tcp_rmem",
        ]
    );
    tx.restore().unwrap();
    let _ = std::fs::remove_dir_all(&lock_dir_lifecycle);

    let cmds: Vec<String> = log.lock().unwrap().iter().map(cmd_str).collect();
    assert_eq!(
        cmds,
        vec![
            // Phase 1: snapshots
            "sysctl -n net.core.rmem_max",
            "ip netns exec tt-server sysctl -n net.ipv4.tcp_notsent_lowat",
            "ip netns exec tt-server sysctl -n net.ipv4.tcp_rmem",
            // Phase 2: apply
            "sysctl -w net.core.rmem_max=16777216",
            "ip netns exec tt-server sysctl -w net.ipv4.tcp_notsent_lowat=131072",
            "ip netns exec tt-server sysctl -w net.ipv4.tcp_rmem=4096 131072 16777216",
            // Phase 3: restore in reverse order with tab-normalized original values
            "ip netns exec tt-server sysctl -w net.ipv4.tcp_rmem=4096 131072 6291456",
            "ip netns exec tt-server sysctl -w net.ipv4.tcp_notsent_lowat=4294967295",
            "sysctl -w net.core.rmem_max=212992",
        ]
    );
}

#[test]
fn sysctl_transaction_drop_rollback_and_restore_error_aggregation() {
    let k68 = Version::new(6, 8, 0);
    let lock_dir = temp_dir("sysctl-drop-rollback-lock");

    // 1. Drop auto-restores without explicit restore()
    let (mock_drop, log_drop) = MockRunner::with_responder(|req| {
        let stdout = if req.args.iter().any(|a| a == "-n") {
            "212992\n".to_owned()
        } else {
            String::new()
        };
        Ok(ExecOutput {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        })
    });
    {
        let entries = BTreeMap::from([("net.core.rmem_max".to_owned(), "8388608".to_owned())]);
        let _tx = SysctlTransaction::apply_with_lock_dir(
            &mock_drop,
            false,
            "tt-server",
            Some(&k68),
            &entries,
            &lock_dir,
            false,
        )
        .unwrap();
    }
    let drop_cmds: Vec<String> = log_drop.lock().unwrap().iter().map(cmd_str).collect();
    assert_eq!(
        drop_cmds.last().unwrap(),
        "sysctl -w net.core.rmem_max=212992"
    );

    // 2. Partial apply failure immediately rolls back first key
    let (mock_rb, log_rb) = MockRunner::with_responder(|req| {
        let joined = req.args.join(" ");
        if joined.contains("-n ") {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: "100\n".to_owned(),
                stderr: String::new(),
            });
        }
        if joined.contains("-w net.ipv4.tcp_notsent_lowat=131072") {
            return Ok(ExecOutput {
                exit_code: 255,
                stdout: String::new(),
                stderr: "sysctl: permission denied".to_owned(),
            });
        }
        Ok(ExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    });
    let entries = BTreeMap::from([
        ("net.core.rmem_max".to_owned(), "8388608".to_owned()),
        ("net.ipv4.tcp_notsent_lowat".to_owned(), "131072".to_owned()),
    ]);
    assert!(
        SysctlTransaction::apply_with_lock_dir(
            &mock_rb,
            false,
            "tt-server",
            Some(&k68),
            &entries,
            &lock_dir,
            false,
        )
        .is_err()
    );
    let rb_cmds: Vec<String> = log_rb.lock().unwrap().iter().map(cmd_str).collect();
    assert_eq!(rb_cmds.last().unwrap(), "sysctl -w net.core.rmem_max=100");

    // 3. Restore failure attempts EVERY remaining key before returning error
    let rf_state = Arc::new(Mutex::new(BTreeMap::from([
        ("net.core.rmem_max".to_owned(), "100".to_owned()),
        ("net.ipv4.tcp_notsent_lowat".to_owned(), "100".to_owned()),
    ])));
    let rf_state_cb = Arc::clone(&rf_state);
    let (mock_rf, log_rf) = MockRunner::with_responder(move |req| {
        let joined = req.args.join(" ");
        if let Some(pos) = req.args.iter().position(|a| a == "-n")
            && let Some(key) = req.args.get(pos + 1)
        {
            let val = rf_state_cb
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .unwrap_or_else(|| "100".to_owned());
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: format!("{val}\n"),
                stderr: String::new(),
            });
        }
        if joined.contains("=100") {
            return Ok(ExecOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "restore failed".to_owned(),
            });
        }
        if let Some(pos) = req.args.iter().position(|a| a == "-w")
            && let Some(kv) = req.args.get(pos + 1)
            && let Some((k, v)) = kv.split_once('=')
        {
            rf_state_cb
                .lock()
                .unwrap()
                .insert(k.to_owned(), v.to_owned());
        }
        Ok(ExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    });
    let tx = SysctlTransaction::apply_with_lock_dir(
        &mock_rf,
        false,
        "tt-server",
        Some(&k68),
        &entries,
        &lock_dir,
        false,
    )
    .unwrap();
    let err = tx.restore().unwrap_err();
    assert!(err.to_string().contains("failed to restore 2 sysctl(s)"));
    let rf_cmds: Vec<String> = log_rf.lock().unwrap().iter().map(cmd_str).collect();
    assert_eq!(
        rf_cmds.iter().filter(|c| c.contains("=100")).count(),
        2,
        "must attempt every key during restore"
    );
    let _ = std::fs::remove_dir_all(&lock_dir);
}

// ============================================================================
// 6. Byte budget, loadgen args/aggregation, readiness probes, trial scoring/retry
// ============================================================================

#[test]
fn byte_budget_loadgen_args_and_aggregation() {
    let allocs = allocate_byte_budget(100, &[1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0]);
    assert_eq!(allocs, vec![33, 33, 33]);
    assert!(allocs.iter().sum::<u64>() <= 100);
    assert!(allocate_byte_budget(100, &[]).is_empty());

    let quic_w = WorkloadSpec {
        name: "q".to_owned(),
        driver: WorkloadDriver::Quinn,
        weight: 1.0,
        target: None,
        server_name: None,
        payload: Some(PayloadSpec::fixed(16_384)),
        connections: Some(4),
        streams_per_conn: Some(8),
        proto: None,
        method: None,
        path: None,
        max_response_bytes: None,
        extra_args: Vec::new(),
    };
    let q_args = build_loadgen_args(
        &quic_w,
        500.0,
        Duration::from_secs(10),
        Duration::from_secs(2),
        DEFAULT_SERVER_IP,
        Some(Path::new("/tmp/ca.pem")),
        Some(1_000_000),
    )
    .unwrap();
    assert!(q_args.windows(2).any(|w| w == ["--driver", "quinn"]));
    assert!(
        q_args
            .windows(2)
            .any(|w| w == ["--target", "10.200.2.2:4433"])
    );
    assert!(
        q_args
            .windows(2)
            .any(|w| w == ["--server-name", "10.200.2.2"])
    );
    assert!(q_args.windows(2).any(|w| w == ["--ca-cert", "/tmp/ca.pem"]));
    assert!(q_args.windows(2).any(|w| w == ["--max-bytes", "1000000"]));

    let grpc_w = WorkloadSpec {
        name: "g".to_owned(),
        driver: WorkloadDriver::Grpc,
        weight: 1.0,
        target: None,
        server_name: None,
        payload: None,
        connections: None,
        streams_per_conn: None,
        proto: None,
        method: Some("/echo.Echo/Say".to_owned()),
        path: None,
        max_response_bytes: None,
        extra_args: Vec::new(),
    };
    let g_args = build_loadgen_args(
        &grpc_w,
        250.0,
        Duration::from_secs(5),
        Duration::ZERO,
        DEFAULT_SERVER_IP,
        None,
        None,
    )
    .unwrap();
    assert!(
        g_args
            .windows(2)
            .any(|w| w == ["--method", "/echo.Echo/Say"])
    );

    let http_w = WorkloadSpec {
        name: "h".to_owned(),
        driver: WorkloadDriver::Http1,
        weight: 1.0,
        target: None,
        server_name: None,
        payload: None,
        connections: None,
        streams_per_conn: None,
        proto: None,
        method: Some("POST".to_owned()),
        path: Some("/echo".to_owned()),
        max_response_bytes: Some(ByteSize::from_bytes(65_536)),
        extra_args: Vec::new(),
    };
    let h_args = build_loadgen_args(
        &http_w,
        250.0,
        Duration::from_secs(5),
        Duration::ZERO,
        DEFAULT_SERVER_IP,
        None,
        None,
    )
    .unwrap();
    assert!(h_args.windows(2).any(|w| w == ["--http-method", "post"]));
    assert!(h_args.windows(2).any(|w| w == ["--path", "/echo"]));
    assert!(
        h_args
            .windows(2)
            .any(|w| w == ["--max-response-bytes", "65536"])
    );

    let unsupported = WorkloadSpec {
        driver: WorkloadDriver::Oha,
        ..http_w
    };
    assert!(matches!(
        build_loadgen_args(
            &unsupported,
            100.0,
            Duration::from_secs(1),
            Duration::ZERO,
            DEFAULT_SERVER_IP,
            None,
            None
        ),
        Err(ProviderError::Unsupported { .. })
    ));

    // aggregate_loadgen_reports: empty, single, multi-workload
    assert!(aggregate_loadgen_reports(&[]).is_err());
    let mut r1 = make_clean_loadgen_report(600.0, Some(0.20));
    r1.aggregate.latency_histogram = Some(LoadgenLatencyHistogram {
        sig_digits: 3,
        max_value_ns: 600_000_000_000,
        total_count: 1000,
        min_ns: 2_000_000,
        max_ns: 9_000_000,
        bins: vec![(1_998_848, 2_000_895, 990), (8_994_816, 9_003_007, 10)],
    });
    let mut r2 = make_clean_loadgen_report(400.0, Some(0.30));
    r2.aggregate.scheduled = 500;
    r2.aggregate.ok = 450;
    r2.aggregate.latency.p99_ns = 11_000_000;
    r2.aggregate.latency_histogram = Some(LoadgenLatencyHistogram {
        sig_digits: 3,
        max_value_ns: 600_000_000_000,
        total_count: 450,
        min_ns: 2_000_000,
        max_ns: 11_000_000,
        bins: vec![(1_998_848, 2_000_895, 430), (10_993_664, 11_001_855, 20)],
    });
    r2.telemetry.saturated = true;
    r2.telemetry.saturation_reasons.push("lag".to_owned());

    let single = aggregate_loadgen_reports(std::slice::from_ref(&r1)).unwrap();
    assert_eq!(single.goodput_rps, 600.0);
    assert_eq!(single.cpu_saturation_ratio, Some(0.20));
    assert!(single.latency.is_some());
    assert_eq!(single.missing_latency_histograms, 0);

    let multi = aggregate_loadgen_reports(&[r1, r2]).unwrap();
    assert!((multi.goodput_rps - 1000.0).abs() < 1e-9);
    assert_eq!(multi.completed_requests, 1450);
    assert!((multi.error_rate - (50.0 / 1500.0)).abs() < 1e-9);
    assert_eq!(multi.missing_latency_histograms, 0);
    assert_eq!(multi.latency.unwrap().p99_ns, 11_000_000);
    assert!((multi.cpu_saturation_ratio.unwrap() - 0.50).abs() < 1e-9);
    assert!(multi.saturated);
    assert_eq!(multi.saturation_reasons, vec!["lag"]);
}

#[test]
fn probe_ready_once_tcp_http_fragmented_and_unix() {
    // 1. TCP listener (IPv4 literal + localhost resolution)
    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let accept_tcp = thread::spawn(move || {
        for _ in 0..2 {
            let _ = tcp_listener.accept();
        }
    });
    probe_ready_once(
        &ReadyProbe::Tcp(tcp_addr.to_string()),
        Duration::from_secs(1),
    )
    .unwrap();
    probe_ready_once(
        &ReadyProbe::Tcp(format!("localhost:{}", tcp_addr.port())),
        Duration::from_secs(1),
    )
    .unwrap();
    accept_tcp.join().unwrap();

    // 2. HTTP 200 (split across two TCP writes to exercise looped read) & HTTP 503 failure
    let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_srv = thread::spawn(move || {
        // First request -> 200 OK split across 2 writes
        if let Ok((mut s, _)) = http_listener.accept() {
            let mut req_buf = [0u8; 256];
            let _ = std::io::Read::read(&mut s, &mut req_buf);
            let _ = s.write_all(b"HTTP/1.1 ");
            let _ = s.flush();
            thread::sleep(Duration::from_millis(10));
            let _ = s.write_all(b"200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
        // Second request -> 503 Service Unavailable
        if let Ok((mut s, _)) = http_listener.accept() {
            let mut req_buf = [0u8; 256];
            let _ = std::io::Read::read(&mut s, &mut req_buf);
            let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
        }
    });
    probe_ready_once(
        &ReadyProbe::Http(format!("http://{http_addr}/healthz")),
        Duration::from_secs(1),
    )
    .unwrap();
    let err_503 = probe_ready_once(
        &ReadyProbe::Http(format!("http://{http_addr}/healthz")),
        Duration::from_secs(1),
    )
    .unwrap_err();
    assert!(err_503.to_string().contains("503"));
    http_srv.join().unwrap();

    // Unsupported https://
    assert!(matches!(
        probe_ready_once(
            &ReadyProbe::Http("https://127.0.0.1:443/healthz".to_owned()),
            Duration::from_millis(200)
        ),
        Err(ProviderError::Unsupported { .. })
    ));

    // 3. Unix socket
    #[cfg(unix)]
    {
        let dir = temp_dir("unix-ready");
        let sock_path = dir.join("ready.sock");
        let ul = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let u_srv = thread::spawn(move || {
            let _ = ul.accept();
        });
        probe_ready_once(&ReadyProbe::Unix(sock_path.clone()), Duration::from_secs(1)).unwrap();
        u_srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn trial_evaluation_and_retry_pipeline() {
    let spec = make_trial_spec();
    let fp = HostFingerprint::detect();

    // 1. Clean Valid pass
    let clean_obs = make_clean_observation();
    let eval = evaluate_trial_observation(&spec, &fp, &clean_obs).unwrap();
    assert_eq!(eval.record.status, TrialStatus::Valid);
    assert!(eval.server_qdisc.ok);
    assert!(eval.client_qdisc.ok);
    assert!(eval.server_cross_check.as_ref().unwrap().is_ok());
    assert!(eval.client_cross_check.as_ref().unwrap().is_ok());
    assert!(!eval.contamination.contaminated);

    // 2. Clean pass with real tokio-tune-probe snapshots (verifies ProbeDelta::between + server_cpu_secs)
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let probe = Probe::new(rt.handle().clone());
    let mut pb = probe.snapshot();
    let mut pa = probe.snapshot();
    pb.transport = make_transport_snapshot("net:[4026532200]", 500, 500, 2, 100, 100, 0);
    pa.transport = make_transport_snapshot("net:[4026532200]", 1500, 1500, 2, 500, 500, 0);
    let mut probe_obs = make_clean_observation();
    probe_obs.probe = ProbeObservation::configured(Ok(pb.clone()), Ok(pa.clone()));
    let probe_eval = evaluate_trial_observation(&spec, &fp, &probe_obs).unwrap();
    assert_eq!(probe_eval.record.status, TrialStatus::Valid);
    #[cfg(target_os = "linux")]
    assert!(probe_eval.record.server_cpu_secs.is_some());

    // 3. Mismatched probe_instance_id (mid-trial restart) -> Discarded (fail closed)
    let mut restart_obs = make_clean_observation();
    let mut pa_restarted = pa;
    pa_restarted.probe_instance_id = "restarted-instance".to_owned();
    restart_obs.probe = ProbeObservation::configured(Ok(pb.clone()), Ok(pa_restarted));
    let restart_eval = evaluate_trial_observation(&spec, &fp, &restart_obs).unwrap();
    assert!(matches!(
        restart_eval.record.status,
        TrialStatus::Discarded { ref reason } if reason.contains("in-process probe delta invalid")
    ));

    // 4. Configured probe failed after trial -> Discarded preserving diagnostic
    let mut asym_obs = make_clean_observation();
    asym_obs.probe =
        ProbeObservation::configured(Ok(pb), Err("connection refused on probe.sock".to_owned()));
    let asym_eval = evaluate_trial_observation(&spec, &fp, &asym_obs).unwrap();
    assert!(matches!(
        asym_eval.record.status,
        TrialStatus::Discarded { ref reason }
            if reason.contains("configured in-process probe failed after trial")
                && reason.contains("connection refused on probe.sock")
    ));

    // 5. Qdisc 0 packets -> Discarded
    let mut zero_qdisc = make_clean_observation();
    zero_qdisc.qdisc_server_after = QDISC_FQ_BEFORE.to_owned();
    let q_eval = evaluate_trial_observation(&spec, &fp, &zero_qdisc).unwrap();
    assert!(matches!(
        q_eval.record.status,
        TrialStatus::Discarded { ref reason } if reason.contains("server qdisc check failed")
    ));

    // 6. Missing or mismatched nstat cross-check -> Discarded
    let mut missing_nstat = make_clean_observation();
    missing_nstat.nstat_client_after = None;
    let n_eval = evaluate_trial_observation(&spec, &fp, &missing_nstat).unwrap();
    assert!(matches!(
        n_eval.record.status,
        TrialStatus::Discarded { ref reason } if reason.contains("client nstat cross-check missing")
    ));

    let mut mismatch_nstat = make_clean_observation();
    mismatch_nstat.nstat_server_after = Some(make_nstat_map(1500, 1500, 2, 9999, 500, 0));
    let m_eval = evaluate_trial_observation(&spec, &fp, &mismatch_nstat).unwrap();
    assert!(matches!(
        m_eval.record.status,
        TrialStatus::Discarded { ref reason } if reason.contains("server nstat cross-check failed")
    ));

    // 7. Automatic retry on steal contamination: attempt 0 discarded, attempt 1 valid
    let mut contaminated_obs = make_clean_observation();
    contaminated_obs.proc_stat_after.as_mut().unwrap().steal = 200; // > 2% steal
    let outcome = run_trial_attempts_with_retries(2, |attempt| {
        if attempt == 0 {
            evaluate_trial_observation(&spec, &fp, &contaminated_obs)
        } else {
            evaluate_trial_observation(&spec, &fp, &clean_obs)
        }
    })
    .unwrap();
    assert_eq!(outcome.attempts.len(), 2);
    assert!(matches!(
        outcome.attempts[0].status,
        TrialStatus::Discarded { .. }
    ));
    assert_eq!(outcome.record.status, TrialStatus::Valid);

    // 8. Retry exhaustion preserves all 1 + max_retries discarded attempts
    let exhausted = run_trial_attempts_with_retries(2, |_| {
        evaluate_trial_observation(&spec, &fp, &contaminated_obs)
    })
    .unwrap();
    assert_eq!(exhausted.attempts.len(), 3);
    assert!(matches!(
        exhausted.record.status,
        TrialStatus::Discarded { .. }
    ));
}

// ============================================================================
// 7. CLI integration tests (`env setup|teardown`, `run --dry-run`, `internal-probe-ready`)
// ============================================================================

#[test]
fn cli_env_and_run_dry_run_and_internal_probe_ready() {
    let dir = temp_dir("cli");
    let cfg_path = dir.join("tokio-tune.toml");
    std::fs::write(&cfg_path, SAMPLE_HARNESS_TOML).unwrap();

    // 1. `cargo tokio-tune env setup --dry-run --json`
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "tokio-tune",
            "env",
            "setup",
            "--config",
            cfg_path.to_str().unwrap(),
            "--scenario",
            "cross_region",
            "--prefix",
            "t1",
            "--sudo",
            "--dry-run",
            "--json",
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let setup_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(setup_json["dry_run"], true);
    assert_eq!(setup_json["prefix"], "t1");
    assert_eq!(setup_json["scenario"], "cross_region");
    assert!(setup_json["commands"].as_array().unwrap().len() >= 15);

    // 2. `cargo tokio-tune env setup --dry-run` (text) & `env teardown --dry-run`
    out.clear();
    run_with_args(
        ["cargo-tokio-tune", "env", "setup", "--dry-run"],
        &mut out,
        &mut err,
    )
    .unwrap();
    assert!(
        String::from_utf8(out.clone())
            .unwrap()
            .contains("Dry-run 3-netns setup")
    );

    out.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "env",
            "teardown",
            "--prefix",
            "t1",
            "--dry-run",
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    assert!(
        String::from_utf8(out.clone())
            .unwrap()
            .contains("t1-server")
    );

    // 3. `cargo tokio-tune run --dry-run` with --sysctl routing default_qdisc & --max-bytes split
    out.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "run",
            "--config",
            cfg_path.to_str().unwrap(),
            "--scenario",
            "cross_region",
            "--rate",
            "400",
            "--duration",
            "5s",
            "--warmup",
            "1s",
            "--max-bytes",
            "1000",
            "--sysctl",
            "net.core.default_qdisc=fq_codel",
            "--sysctl",
            "net.ipv4.tcp_notsent_lowat=131072",
            "--dry-run",
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let run_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(run_json["dry_run"], true);
    assert_eq!(run_json["effective_netem_limit"], 13334);
    assert_eq!(run_json["qdisc"], "fq_codel");
    assert_eq!(run_json["sysctls"]["net.ipv4.tcp_notsent_lowat"], "131072");
    assert!(run_json["sysctls"].get("net.core.default_qdisc").is_none());
    let invs = run_json["loadgen_invocations"].as_array().unwrap();
    assert_eq!(invs.len(), 2);
    // 3:1 weights => 750 and 250 bytes
    assert!(
        invs[0]["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "750")
    );
    assert!(
        invs[1]["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "250")
    );

    // Reject invalid --rate 0, --duration 0s, and bad --sysctl format
    assert!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "run",
                "--config",
                cfg_path.to_str().unwrap(),
                "--rate",
                "0",
                "--dry-run",
            ],
            &mut out,
            &mut err,
        )
        .is_err()
    );
    assert!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "run",
                "--config",
                cfg_path.to_str().unwrap(),
                "--duration",
                "0s",
                "--dry-run",
            ],
            &mut out,
            &mut err,
        )
        .is_err()
    );
    assert!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "run",
                "--config",
                cfg_path.to_str().unwrap(),
                "--sysctl",
                "no_equals_sign",
                "--dry-run",
            ],
            &mut out,
            &mut err,
        )
        .is_err()
    );

    // 4. Hidden `internal-probe-ready --tcp` against ephemeral listener
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let _ = listener.accept();
    });
    run_with_args(
        [
            "cargo-tokio-tune",
            "internal-probe-ready",
            "--tcp",
            &addr.to_string(),
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    srv.join().unwrap();

    // Missing target error
    assert!(
        run_with_args(
            ["cargo-tokio-tune", "internal-probe-ready"],
            &mut out,
            &mut err
        )
        .is_err()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn netns_topology_names_derivation() {
    let names = NetnsTopologyNames::from_prefix("tt").unwrap();
    assert_eq!(names.client_ns, "tt-client");
    assert_eq!(names.path_ns, "tt-path");
    assert_eq!(names.server_ns, "tt-server");
    assert_eq!(names.client_veth, "tt-c");
    assert_eq!(names.path_client_veth, "tt-pc");
    assert_eq!(names.path_server_veth, "tt-ps");
    assert_eq!(names.server_veth, "tt-s");
}

#[test]
fn local_netns_endpoint_qdisc_helpers_accessors_and_edge_cases() {
    // Reject out-of-range MTU in LocalNetns::with_runner
    let (mock_bad, _) = MockRunner::ok_all();
    assert!(
        LocalNetns::with_runner(
            LocalNetnsConfig {
                mtu: 100,
                ..LocalNetnsConfig::default()
            },
            mock_bad,
        )
        .is_err()
    );

    let (mock, log) = MockRunner::with_responder(|req| {
        let joined = req.args.join(" ");
        let stdout = if joined.contains("-s qdisc show") {
            QDISC_FQ_AFTER.to_owned()
        } else {
            String::new()
        };
        Ok(ExecOutput {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        })
    });
    let provider = LocalNetns::with_runner(LocalNetnsConfig::default(), mock).unwrap();
    assert_eq!(provider.config().mtu, 1500);
    assert_eq!(provider.prefix_for_run("unknown-run"), "tt");
    let _ = provider.runner();

    provider.apply_endpoint_qdisc("tt", "fq_codel").unwrap();
    let (srv_q, cli_q) = provider.read_endpoint_qdisc_stats("tt").unwrap();
    assert!(srv_q.contains("qdisc fq "));
    assert!(cli_q.contains("qdisc fq "));
    assert!(provider.apply_endpoint_qdisc("tt", "noqueue").is_err());

    let cmds: Vec<String> = log.lock().unwrap().iter().map(cmd_str).collect();
    assert!(
        cmds.contains(
            &"ip netns exec tt-server tc qdisc replace dev tt-s root fq_codel".to_owned()
        )
    );
    assert!(
        cmds.contains(
            &"ip netns exec tt-client tc qdisc replace dev tt-c root fq_codel".to_owned()
        )
    );
    assert!(cmds.contains(&"ip netns exec tt-server tc -s qdisc show dev tt-s".to_owned()));
    assert!(cmds.contains(&"ip netns exec tt-client tc -s qdisc show dev tt-c".to_owned()));

    // wrap_node_exec with namespace == None runs directly with taskset and preserves env map
    let host_node = NodeHandle {
        id: "host-0".to_owned(),
        role: NodeRole::Server,
        address: "127.0.0.1".to_owned(),
        namespace: None,
        interface: None,
        allowed_cpus: vec![2, 3],
        metadata: BTreeMap::new(),
    };
    let req = ExecRequest::new("/bin/app").env("FOO", "bar");
    let wrapped = provider.wrap_node_exec(&host_node, &req).unwrap();
    assert_eq!(wrapped.program, "taskset");
    assert_eq!(wrapped.args, vec!["-c", "2,3", "/bin/app"]);
    assert_eq!(wrapped.env.get("FOO").map(String::as_str), Some("bar"));

    // Reject invalid namespace name in wrap_node_exec
    let bad_ns_node = NodeHandle {
        namespace: Some("-bad".to_owned()),
        ..host_node
    };
    assert!(provider.wrap_node_exec(&bad_ns_node, &req).is_err());

    // Partial netem impairments (delay-only, loss-only, rate-only)
    let delay_only = NetemConfig {
        delay: Some(DurationSpec::new(Duration::from_millis(15))),
        ..NetemConfig::default()
    };
    let d_args = build_netem_tc_args("tt-pc", &delay_only, 1500).unwrap();
    assert!(d_args.windows(2).any(|w| w == ["delay", "15000us"]));
    assert!(!d_args.iter().any(|a| a == "loss" || a == "rate"));

    let loss_only = NetemConfig {
        loss: Some(Percent::new(0.25).unwrap()),
        ..NetemConfig::default()
    };
    let l_args = build_netem_tc_args("tt-pc", &loss_only, 1500).unwrap();
    assert!(l_args.windows(2).any(|w| w == ["loss", "0.25%"]));

    let rate_only = NetemConfig {
        rate: Some(Bandwidth::from_bits_per_sec(500_000_000)),
        ..NetemConfig::default()
    };
    let r_args = build_netem_tc_args("tt-pc", &rate_only, 1500).unwrap();
    assert!(r_args.windows(2).any(|w| w == ["rate", "500000000bit"]));

    // verify_qdisc_trial parse errors & missing root qdisc (ingress-only)
    let ingress_only = "qdisc ingress ffff: parent ffff:fff1 ----------------\n Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)\n";
    assert!(!verify_qdisc_trial("fq", "", QDISC_FQ_AFTER).ok);
    assert!(!verify_qdisc_trial("fq", QDISC_FQ_BEFORE, "").ok);
    assert!(!verify_qdisc_trial("fq", ingress_only, QDISC_FQ_AFTER).ok);
    assert!(!verify_qdisc_trial("fq", QDISC_FQ_BEFORE, ingress_only).ok);

    // evaluate_contamination invalid delta, invalid loadgen CPU, and saturated without explicit reasons
    let t = ContaminationThresholds::default();
    let zero_delta = ProcStatCpuDelta {
        total_ticks: 0,
        steal_ticks: 0,
        steal_ratio: 0.0,
    };
    let bad_c = evaluate_contamination(Some(&zero_delta), Some(-0.2), true, &[], &t).unwrap();
    assert!(bad_c.contaminated);
    assert_eq!(bad_c.reasons.len(), 3);
}

#[cfg(unix)]
#[test]
fn fetch_probe_snapshot_unix_live_ipc_and_error() {
    use cargo_tokio_tune::netns_runner::fetch_probe_snapshot_unix;
    use std::sync::mpsc;
    use tokio_tune_probe::ProbeServer;

    let dir = temp_dir("probe-ipc");
    let sock = dir.join("probe.sock");
    let missing_sock = dir.join("missing.sock");

    assert!(fetch_probe_snapshot_unix(&missing_sock).is_err());

    let (ready_tx, ready_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = mpsc::channel();
    let sock_srv = sock.clone();
    let srv_thread = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let probe = Probe::new(rt.handle().clone());
        rt.block_on(async move {
            let server = ProbeServer::bind_unix(&sock_srv, probe).expect("bind unix probe server");
            ready_tx.send(()).unwrap();
            while stop_rx.try_recv().is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            server.shutdown().await;
        });
    });

    ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let snap = fetch_probe_snapshot_unix(&sock).expect("fetch unix probe snapshot");
    assert_eq!(snap.pid, std::process::id());
    assert!(!snap.probe_instance_id.is_empty());

    let _ = stop_tx.send(());
    srv_thread.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_local_netns_trial_validation_errors_and_cli_extra_flags() {
    use cargo_tokio_tune::netns_runner::run_local_netns_trial;
    use cargo_tokio_tune::provider::ProvisionedNodes;

    let harness = HarnessConfig::from_toml_str(SAMPLE_HARNESS_TOML).unwrap();
    let provider = LocalNetns::new(LocalNetnsConfig::default()).unwrap();
    let valid_nodes = ProvisionedNodes {
        run_id: "r1".to_owned(),
        server: NodeHandle {
            id: "tt-server".to_owned(),
            role: NodeRole::Server,
            address: DEFAULT_SERVER_IP.to_owned(),
            namespace: Some("tt-server".to_owned()),
            interface: Some("tt-s".to_owned()),
            allowed_cpus: vec![0],
            metadata: BTreeMap::from([("prefix".to_owned(), "tt".to_owned())]),
        },
        clients: vec![NodeHandle {
            id: "tt-client".to_owned(),
            role: NodeRole::Client,
            address: DEFAULT_CLIENT_IP.to_owned(),
            namespace: Some("tt-client".to_owned()),
            interface: Some("tt-c".to_owned()),
            allowed_cpus: vec![1],
            metadata: BTreeMap::from([("prefix".to_owned(), "tt".to_owned())]),
        }],
        router: None,
    };

    let base_spec = make_trial_spec();

    // Non-positive rate & zero duration
    let mut bad_rate = base_spec.clone();
    bad_rate.offered_rps = 0.0;
    assert!(run_local_netns_trial(&provider, &harness, &valid_nodes, &bad_rate).is_err());

    let mut bad_dur = base_spec.clone();
    bad_dur.duration = Duration::ZERO;
    assert!(run_local_netns_trial(&provider, &harness, &valid_nodes, &bad_dur).is_err());

    // Unknown scenario
    let mut bad_scen = base_spec.clone();
    bad_scen.scenario_name = "no_such_scenario".to_owned();
    assert!(run_local_netns_trial(&provider, &harness, &valid_nodes, &bad_scen).is_err());

    // Invalid qdisc
    let mut bad_qdisc = base_spec.clone();
    bad_qdisc.qdisc = "noqueue".to_owned();
    assert!(run_local_netns_trial(&provider, &harness, &valid_nodes, &bad_qdisc).is_err());

    // Missing server namespace / missing clients / missing client namespace
    let mut no_srv_ns = valid_nodes.clone();
    no_srv_ns.server.namespace = None;
    assert!(run_local_netns_trial(&provider, &harness, &no_srv_ns, &base_spec).is_err());

    let mut no_clients = valid_nodes.clone();
    no_clients.clients.clear();
    assert!(run_local_netns_trial(&provider, &harness, &no_clients, &base_spec).is_err());

    let mut no_cli_ns = valid_nodes.clone();
    no_cli_ns.clients[0].namespace = None;
    assert!(run_local_netns_trial(&provider, &harness, &no_cli_ns, &base_spec).is_err());

    // Unsupported external workload fails before invoking any privileged command
    let mut oha_harness = harness;
    oha_harness.workloads[0].driver = WorkloadDriver::Oha;
    assert!(matches!(
        run_local_netns_trial(&provider, &oha_harness, &valid_nodes, &base_spec),
        Err(ProviderError::Unsupported { .. })
    ));

    // CLI extra coverage: all CliRegime variants, default (omitted) scenario, internal-probe-ready --http & --unix
    let dir = temp_dir("cli-extra");
    let cfg_path = dir.join("tokio-tune.toml");
    std::fs::write(&cfg_path, SAMPLE_HARNESS_TOML).unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    for regime in ["idle", "moderate", "peak", "overload", "knee"] {
        out.clear();
        run_with_args(
            [
                "cargo-tokio-tune",
                "run",
                "--config",
                cfg_path.to_str().unwrap(),
                "--regime",
                regime,
                "--dry-run",
            ],
            &mut out,
            &mut err,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["scenario"], "lan");
        assert_eq!(v["regime"], regime);
    }

    // Missing scenario error
    assert!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "env",
                "setup",
                "--config",
                cfg_path.to_str().unwrap(),
                "--scenario",
                "unknown_scen",
                "--dry-run",
            ],
            &mut out,
            &mut err,
        )
        .is_err()
    );

    // internal-probe-ready --http and --unix
    let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_srv = thread::spawn(move || {
        if let Ok((mut s, _)) = http_listener.accept() {
            let mut req_buf = [0u8; 256];
            let _ = std::io::Read::read(&mut s, &mut req_buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });
    run_with_args(
        [
            "cargo-tokio-tune",
            "internal-probe-ready",
            "--http",
            &format!("http://{http_addr}/healthz"),
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    http_srv.join().unwrap();

    #[cfg(unix)]
    {
        let sock_path = dir.join("cli-ready.sock");
        let ul = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let u_srv = thread::spawn(move || {
            let _ = ul.accept();
        });
        run_with_args(
            [
                "cargo-tokio-tune",
                "internal-probe-ready",
                "--unix",
                sock_path.to_str().unwrap(),
            ],
            &mut out,
            &mut err,
        )
        .unwrap();
        u_srv.join().unwrap();
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cleanup_stale_unix_socket_removes_dead_socket_and_rejects_live_or_non_socket() {
    use cargo_tokio_tune::netns_runner::cleanup_stale_unix_socket;
    use std::os::unix::net::UnixListener;

    let dir = temp_dir("stale-sock");
    let sock_path = dir.join("probe.sock");

    // 1. Non-existent path -> Ok(false)
    assert!(!cleanup_stale_unix_socket(&sock_path).unwrap());

    // 2. Actively bound live Unix socket -> refused (Err) and left intact
    let live_listener = UnixListener::bind(&sock_path).unwrap();
    let live_err = cleanup_stale_unix_socket(&sock_path).unwrap_err();
    assert!(live_err.to_string().contains("actively in use"));
    assert!(sock_path.exists());

    // 3. Drop listener without unlinking (simulates SIGKILL leaving stale socket) -> removed & rebindable
    drop(live_listener);
    assert!(sock_path.exists());
    assert!(cleanup_stale_unix_socket(&sock_path).unwrap());
    assert!(!sock_path.exists());
    let _rebound = UnixListener::bind(&sock_path).expect("re-binding after stale cleanup succeeds");

    // 4. Regular file -> refused (Err) and left intact
    let regular = dir.join("regular.txt");
    std::fs::write(&regular, b"keep me").unwrap();
    assert!(cleanup_stale_unix_socket(&regular).is_err());
    assert!(regular.exists());

    // 5. Symlink pointing to a dead socket -> refused (never follows/removes symlinks)
    let dead_target = dir.join("dead.sock");
    {
        let _l = UnixListener::bind(&dead_target).unwrap();
    }
    let link = dir.join("link.sock");
    std::os::unix::fs::symlink(&dead_target, &link).unwrap();
    assert!(cleanup_stale_unix_socket(&link).is_err());
    assert!(dead_target.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
fn is_process_running_non_zombie(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => false,
            Ok(raw) => {
                match cargo_tokio_tune::netns_runner::parse_proc_stat_state_and_start_ticks(&raw) {
                    Some(('Z' | 'X' | 'x', _)) => false,
                    Some(_) => true,
                    None => false,
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

#[cfg(unix)]
fn wait_until_not_running(pid: u32, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if !is_process_running_non_zombie(pid) {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    !is_process_running_non_zombie(pid)
}

#[cfg(unix)]
#[test]
fn process_tree_guard_terminates_wrapper_and_descendants_without_stderr_deadlock() {
    use cargo_tokio_tune::netns_runner::ProcessTreeGuard;
    use std::time::Instant;

    let dir = temp_dir("proc-tree");
    let child_pid_file = dir.join("child.pid");
    let script = format!(
        "sleep 30 & echo $! > {}; echo wrapper_ready >&2; wait",
        child_pid_file.display()
    );
    let req = ExecRequest::new("sh").args(["-c", &script]);
    let mut guard = ProcessTreeGuard::spawn(&req, false).expect("spawn wrapper");
    assert!(guard.pid() > 0);

    // Wait briefly until the background `sleep 30` child has written its PID.
    let deadline = Instant::now() + Duration::from_secs(3);
    while !child_pid_file.exists()
        || std::fs::read_to_string(&child_pid_file)
            .unwrap()
            .trim()
            .is_empty()
    {
        assert!(
            Instant::now() < deadline,
            "wrapper did not record child pid"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let child_pid: u32 = std::fs::read_to_string(&child_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    thread::sleep(Duration::from_millis(30));

    // Stopping the guard MUST kill both wrapper AND background `sleep 30` child
    // (which inherited stderr!) without deadlocking in finish_stderr().
    let stop_start = Instant::now();
    guard.stop();
    let elapsed = stop_start.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "ProcessTreeGuard::stop took too long ({elapsed:?}), likely blocked on descendant stderr"
    );
    assert!(
        guard.captured_stderr().contains("wrapper_ready"),
        "expected captured stderr, got: {:?}",
        guard.captured_stderr()
    );

    // Verify grandchild process is terminated (distinguishing an active process
    // from a terminated zombie awaiting PID 1 reaping, where `kill -0` still
    // returns 0).
    assert!(
        wait_until_not_running(child_pid, Duration::from_millis(500)),
        "descendant pid {child_pid} is still running after ProcessTreeGuard::stop()"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn process_tree_guard_kills_surviving_descendants_when_wrapper_exits_early() {
    use cargo_tokio_tune::netns_runner::ProcessTreeGuard;
    use std::time::Instant;

    let dir = temp_dir("proc-tree-early-exit");
    let child_pid_file = dir.join("child.pid");
    let script = format!(
        "sleep 60 & echo $! > {}; echo early_wrapper_exit >&2; exit 7",
        child_pid_file.display()
    );
    let req = ExecRequest::new("sh").args(["-c", &script]);
    let mut guard = ProcessTreeGuard::spawn(&req, false).expect("spawn wrapper");

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut exit_code = None;
    while Instant::now() < deadline {
        if let Some(code) = guard.has_exited() {
            exit_code = Some(code);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(exit_code, Some(7));
    assert!(
        guard.captured_stderr().contains("early_wrapper_exit"),
        "expected stderr before early exit, got: {:?}",
        guard.captured_stderr()
    );

    let child_pid: u32 = std::fs::read_to_string(&child_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    drop(guard);

    assert!(
        wait_until_not_running(child_pid, Duration::from_millis(500)),
        "background descendant pid {child_pid} survived early wrapper exit"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn privilege_drop_policy_and_cli_run_as_flags() {
    use cargo_tokio_tune::netns_runner::{
        WorkloadPrivilegePolicy, parse_proc_status_uid_gid, resolve_workload_uid_gid_from,
    };

    let status = "Name:\tapi\nUid:\t1000\t1000\t1000\t1000\nGid:\t1001\t1001\t1001\t1001\n";
    assert_eq!(parse_proc_status_uid_gid(status), Some((1000, 1001)));
    assert_eq!(parse_proc_status_uid_gid("Name:\tapi\n"), None);

    // Non-root invoker drops to current (uid, gid)
    assert_eq!(
        resolve_workload_uid_gid_from(
            WorkloadPrivilegePolicy::DropToInvoker,
            Some((1000, 1001)),
            None
        )
        .unwrap(),
        Some((1000, 1001))
    );
    // Root launched via sudo falls back to SUDO_UID/SUDO_GID
    assert_eq!(
        resolve_workload_uid_gid_from(
            WorkloadPrivilegePolicy::DropToInvoker,
            Some((0, 0)),
            Some((1002, 1002))
        )
        .unwrap(),
        Some((1002, 1002))
    );
    // Pure root without SUDO_UID fails closed
    assert!(
        resolve_workload_uid_gid_from(WorkloadPrivilegePolicy::DropToInvoker, Some((0, 0)), None)
            .is_err()
    );
    // Explicit DropTo requires uid > 0
    assert_eq!(
        resolve_workload_uid_gid_from(
            WorkloadPrivilegePolicy::DropTo {
                uid: 65534,
                gid: 65534
            },
            Some((0, 0)),
            None
        )
        .unwrap(),
        Some((65534, 65534))
    );
    assert!(
        resolve_workload_uid_gid_from(
            WorkloadPrivilegePolicy::DropTo { uid: 0, gid: 0 },
            Some((0, 0)),
            None
        )
        .is_err()
    );
    // Explicit AllowRoot opts out of privilege drop
    assert_eq!(
        resolve_workload_uid_gid_from(WorkloadPrivilegePolicy::AllowRoot, Some((0, 0)), None)
            .unwrap(),
        None
    );

    // LocalNetns::with_runner rejects DropTo { uid: 0 }
    let (mock, _) = MockRunner::ok_all();
    assert!(
        LocalNetns::with_runner(
            LocalNetnsConfig {
                privilege_policy: WorkloadPrivilegePolicy::DropTo { uid: 0, gid: 1000 },
                ..LocalNetnsConfig::default()
            },
            mock,
        )
        .is_err()
    );

    // AllowRoot skips setpriv wrapper inside netns
    let (mock_root, _) = MockRunner::ok_all();
    let p_root = LocalNetns::with_runner(
        LocalNetnsConfig {
            privilege_policy: WorkloadPrivilegePolicy::AllowRoot,
            ..LocalNetnsConfig::default()
        },
        mock_root,
    )
    .unwrap();
    let ns_node = NodeHandle {
        id: "tt-server".to_owned(),
        role: NodeRole::Server,
        address: DEFAULT_SERVER_IP.to_owned(),
        namespace: Some("tt-server".to_owned()),
        interface: Some("tt-s".to_owned()),
        allowed_cpus: vec![0],
        metadata: BTreeMap::new(),
    };
    let w_root = p_root
        .wrap_node_exec(&ns_node, &ExecRequest::new("/bin/app"))
        .unwrap();
    assert!(!w_root.args.iter().any(|a| a == "setpriv"));

    // CLI --run-as and --allow-root-workload validation
    let dir = temp_dir("cli-run-as");
    let cfg_path = dir.join("tokio-tune.toml");
    std::fs::write(&cfg_path, SAMPLE_HARNESS_TOML).unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();

    run_with_args(
        [
            "cargo-tokio-tune",
            "run",
            "--config",
            cfg_path.to_str().unwrap(),
            "--run-as",
            "1001:1001",
            "--dry-run",
        ],
        &mut out,
        &mut err,
    )
    .unwrap();

    run_with_args(
        [
            "cargo-tokio-tune",
            "run",
            "--config",
            cfg_path.to_str().unwrap(),
            "--allow-root-workload",
            "--dry-run",
        ],
        &mut out,
        &mut err,
    )
    .unwrap();

    // Reject uid=0, malformed --run-as, and conflicting --run-as + --allow-root-workload
    for bad_args in [
        vec!["--run-as", "0:1000"],
        vec!["--run-as", "notauid"],
        vec!["--run-as", "abc:1000"],
        vec!["--run-as", "1000:abc"],
        vec!["--run-as", "1000:1000", "--allow-root-workload"],
    ] {
        let mut argv = vec![
            "cargo-tokio-tune",
            "run",
            "--config",
            cfg_path.to_str().unwrap(),
            "--dry-run",
        ];
        argv.extend(bad_args);
        assert!(run_with_args(argv, &mut out, &mut err).is_err());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn barrier_helpers_append_args_and_detect_ready_early_exit_and_timeout() {
    use cargo_tokio_tune::netns_runner::{
        BarrierWaitStatus, append_loadgen_barrier_args, wait_for_barrier_files,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = temp_dir("barrier-helpers");
    let w = dir.join("w0.done");
    let g = dir.join("measure.go");
    let d = dir.join("m0.done");

    let mut args = vec!["--driver".to_owned(), "http1".to_owned()];
    append_loadgen_barrier_args(&mut args, &w, &g, &d);
    assert!(
        args.windows(2)
            .any(|p| p[0] == "--warmup-done-file" && p[1] == w.display().to_string())
    );
    assert!(
        args.windows(2)
            .any(|p| p[0] == "--measure-go-file" && p[1] == g.display().to_string())
    );
    assert!(
        args.windows(2)
            .any(|p| p[0] == "--measure-done-file" && p[1] == d.display().to_string())
    );

    let flag = Arc::new(AtomicBool::new(false));
    // 1. Timeout when marker never appears
    assert_eq!(
        wait_for_barrier_files(
            std::slice::from_ref(&w),
            std::slice::from_ref(&flag),
            Duration::from_millis(20),
        ),
        BarrierWaitStatus::TimedOut
    );
    // 2. WorkerExitedEarly when worker flag is set before marker appears
    flag.store(true, Ordering::Release);
    assert_eq!(
        wait_for_barrier_files(
            std::slice::from_ref(&w),
            std::slice::from_ref(&flag),
            Duration::from_millis(50),
        ),
        BarrierWaitStatus::WorkerExitedEarly
    );
    // 3. AllReady once marker exists
    flag.store(false, Ordering::Release);
    std::fs::write(&w, b"ok\n").unwrap();
    assert_eq!(
        wait_for_barrier_files(
            std::slice::from_ref(&w),
            std::slice::from_ref(&flag),
            Duration::from_millis(50),
        ),
        BarrierWaitStatus::AllReady
    );

    // 4. Multi-worker: worker 0 wrote its marker and exited cleanly while
    //    worker 1 is still measuring -> MUST NOT trigger WorkerExitedEarly!
    let m0 = dir.join("measure-0.done");
    let m1 = dir.join("measure-1.done");
    std::fs::write(&m0, b"done\n").unwrap();
    let f0 = Arc::new(AtomicBool::new(true));
    let f1 = Arc::new(AtomicBool::new(false));
    let m1_writer = m1.clone();
    let bg = thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        std::fs::write(&m1_writer, b"done\n").unwrap();
    });
    assert_eq!(
        wait_for_barrier_files(
            &[m0.clone(), m1.clone()],
            &[Arc::clone(&f0), Arc::clone(&f1)],
            Duration::from_secs(2)
        ),
        BarrierWaitStatus::AllReady
    );
    bg.join().unwrap();

    // 5. Multi-worker: worker 0 finished cleanly with marker, worker 1 exited
    //    WITHOUT writing its marker -> MUST return WorkerExitedEarly!
    let m2_missing = dir.join("measure-2-missing.done");
    f1.store(true, Ordering::Release);
    assert_eq!(
        wait_for_barrier_files(&[m0, m2_missing], &[f0, f1], Duration::from_secs(1)),
        BarrierWaitStatus::WorkerExitedEarly
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn aggregate_loadgen_reports_computes_combined_distribution_percentiles() {
    // 1. Astra's exact mixed-workload counterexample:
    //    - Workload A: 989 requests at 1 ms + 11 requests at 100 ms (ok = 1000, p99 = 100 ms)
    //    - Workload B: 1000 requests at 1 ms (ok = 1000, p99 = 1 ms)
    //    True pooled distribution has 1989/2000 at 1 ms -> actual pooled p99 = 1 ms.
    let mut workload_a_summary = make_clean_loadgen_report(1000.0, Some(0.20));
    workload_a_summary.aggregate.scheduled = 1000;
    workload_a_summary.aggregate.ok = 1000;
    workload_a_summary.aggregate.latency = LoadgenLatencySummary {
        p50_ns: 1_000_000,
        p90_ns: 1_000_000,
        p95_ns: 1_000_000,
        p99_ns: 100_000_000,
        p999_ns: 100_000_000,
        max_ns: 100_000_000,
    };

    let mut workload_b_summary = make_clean_loadgen_report(1000.0, Some(0.20));
    workload_b_summary.aggregate.scheduled = 1000;
    workload_b_summary.aggregate.ok = 1000;
    workload_b_summary.aggregate.latency = LoadgenLatencySummary {
        p50_ns: 1_000_000,
        p90_ns: 1_000_000,
        p95_ns: 1_000_000,
        p99_ns: 1_000_000,
        p999_ns: 1_000_000,
        max_ns: 1_000_000,
    };

    // 1a. Summary-only multi-workload reports CANNOT produce a measured pooled p99:
    //     `latency` MUST be `None` (never fabricated 100 ms) and trial evaluation
    //     MUST discard the attempt non-retryably so it never enters scoring/SLO/equivalence.
    let summary_only =
        aggregate_loadgen_reports(&[workload_a_summary.clone(), workload_b_summary.clone()])
            .unwrap();
    assert_eq!(summary_only.completed_requests, 2000);
    assert!(summary_only.latency.is_none());
    assert_eq!(summary_only.missing_latency_histograms, 2);

    let spec = make_trial_spec();
    let fp = HostFingerprint::detect();
    let mut summary_obs = make_clean_observation();
    summary_obs.loadgen_reports = vec![workload_a_summary.clone(), workload_b_summary.clone()];
    let eval_summary = evaluate_trial_observation(&spec, &fp, &summary_obs).unwrap();
    assert!(!eval_summary.retryable);
    assert!(
        matches!(
            eval_summary.record.status,
            TrialStatus::Discarded { ref reason } if reason.contains("latency_histogram")
        ),
        "expected non-retryable discard for summary-only mixed workload, got {:?}",
        eval_summary.record.status
    );

    // 1b. With lossless sparse HDR histograms on both workloads, pooled p99 is
    //     measured exactly as 1 ms and the trial is Valid!
    let mut workload_a_hist = workload_a_summary.clone();
    workload_a_hist.aggregate.latency_histogram = Some(LoadgenLatencyHistogram {
        sig_digits: 3,
        max_value_ns: 600_000_000_000,
        total_count: 1000,
        min_ns: 1_000_000,
        max_ns: 100_000_000,
        bins: vec![(999_936, 1_000_000, 989), (99_942_400, 100_000_000, 11)],
    });
    let mut workload_b_hist = workload_b_summary.clone();
    workload_b_hist.aggregate.latency_histogram = Some(LoadgenLatencyHistogram {
        sig_digits: 3,
        max_value_ns: 600_000_000_000,
        total_count: 1000,
        min_ns: 1_000_000,
        max_ns: 1_000_000,
        bins: vec![(999_936, 1_000_447, 1000)],
    });

    let hist_combined =
        aggregate_loadgen_reports(&[workload_a_hist.clone(), workload_b_hist.clone()]).unwrap();
    assert_eq!(hist_combined.missing_latency_histograms, 0);
    let measured = hist_combined.latency.expect("measured merged percentiles");
    assert_eq!(measured.p50_ns, 1_000_000);
    assert_eq!(measured.p99_ns, 1_000_000);
    assert_eq!(measured.p999_ns, 100_000_000);
    assert_eq!(measured.max_ns, 100_000_000);

    let mut hist_obs = make_clean_observation();
    hist_obs.loadgen_reports = vec![workload_a_hist.clone(), workload_b_hist.clone()];
    let eval_hist = evaluate_trial_observation(&spec, &fp, &hist_obs).unwrap();
    assert_eq!(eval_hist.record.status, TrialStatus::Valid);
    assert_eq!(eval_hist.record.latency.p99_ns, 1_000_000);

    // 2. Partial histograms (1 histogram + 1 summary-only active workload) MUST
    //    also refuse fabricated pooled percentiles (`latency == None`).
    let partial =
        aggregate_loadgen_reports(&[workload_a_hist.clone(), workload_b_summary.clone()]).unwrap();
    assert!(partial.latency.is_none());
    assert_eq!(partial.missing_latency_histograms, 1);

    // 3. Single active workload + zero-ok peer requires no cross-process quantile
    //    merge, so single-workload summary percentiles remain exact.
    let mut zero_ok = make_clean_loadgen_report(0.0, Some(0.05));
    zero_ok.aggregate.scheduled = 10;
    zero_ok.aggregate.ok = 0;
    zero_ok.aggregate.error_rate = 1.0;
    zero_ok.aggregate.latency.p99_ns = 999_000_000;
    let with_zero = aggregate_loadgen_reports(&[workload_b_summary, zero_ok]).unwrap();
    assert_eq!(with_zero.missing_latency_histograms, 0);
    assert_eq!(with_zero.latency.unwrap().p99_ns, 1_000_000);

    // 4. Corrupt sparse histogram (bin sum != total_count) and total_count != ok
    //    both fail closed.
    let mut bad_sum = workload_a_hist.clone();
    bad_sum
        .aggregate
        .latency_histogram
        .as_mut()
        .unwrap()
        .total_count = 999;
    assert!(aggregate_loadgen_reports(&[bad_sum, workload_b_hist.clone()]).is_err());

    let mut count_mismatch = workload_a_hist;
    count_mismatch.aggregate.ok = 1005;
    assert!(aggregate_loadgen_reports(&[count_mismatch, workload_b_hist]).is_err());
}

#[cfg(unix)]
#[test]
fn loadgen_worker_pool_cancels_and_joins_workers_on_early_drop() {
    use cargo_tokio_tune::netns_runner::{BarrierDirGuard, LoadgenWorkerPool};
    use std::time::Instant;

    let barrier = BarrierDirGuard::create("pool-drop", 0, None, false).unwrap();
    let pid_file = barrier.markers_dir().join("worker.pid");
    let script = format!("sleep 30 & echo $! > {}; wait", pid_file.display());
    let req = ExecRequest::new("sh").args(["-c", &script]);

    let (pool, exited) = LoadgenWorkerPool::spawn(
        vec![req],
        barrier.gate_dir().to_path_buf(),
        barrier.world_readable_gate(),
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while !pid_file.exists()
        || std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .is_empty()
    {
        assert!(Instant::now() < deadline, "worker did not write pid");
        thread::sleep(Duration::from_millis(10));
    }
    let child_pid: u32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    // Simulate an early `?` error (e.g. failed qdisc snapshot) dropping the pool
    // without explicitly releasing `measure.go` or calling `join_all()`.
    let drop_start = Instant::now();
    drop(pool);
    assert!(
        drop_start.elapsed() < Duration::from_secs(2),
        "LoadgenWorkerPool drop should cancel and join promptly"
    );
    assert!(
        exited[0].load(std::sync::atomic::Ordering::Acquire),
        "worker thread must have been joined before pool drop returned"
    );
    assert_eq!(
        std::fs::read_to_string(barrier.gate_file()).unwrap().trim(),
        "abort",
        "early pool drop must write abort gate"
    );
    assert!(
        wait_until_not_running(child_pid, Duration::from_millis(500)),
        "worker descendant pid {child_pid} survived LoadgenWorkerPool drop"
    );
}

#[test]
fn wrap_node_exec_forwards_untrusted_env_strictly_after_setpriv_when_root_or_netns() {
    use cargo_tokio_tune::netns_runner::WorkloadPrivilegePolicy;

    let provider = LocalNetns::with_runner(
        LocalNetnsConfig {
            use_sudo: false,
            privilege_policy: WorkloadPrivilegePolicy::DropToInvoker,
            ..LocalNetnsConfig::default()
        },
        MockRunner::ok_all().0,
    )
    .unwrap();

    let malicious_req = ExecRequest::new("/usr/local/bin/ref-server")
        .args(["--listen", "10.200.2.2:8080"])
        .env("LD_PRELOAD", "/tmp/attacker.so")
        .env("PATH", "/tmp/attacker-bin:/usr/bin")
        .env("TOKIO_TUNE_PROFILE", "/tmp/profile.toml");

    // Case 1: CLI invoked as root via `sudo cargo tokio-tune run` (`use_sudo = false`,
    //         current = (0, 0), SUDO_UID/GID = (1000, 1000)) inside a netns.
    let ns_node = NodeHandle {
        id: "tt-server".to_owned(),
        role: NodeRole::Server,
        address: DEFAULT_SERVER_IP.to_owned(),
        namespace: Some("tt-server".to_owned()),
        interface: Some("tt-s".to_owned()),
        allowed_cpus: vec![0, 1],
        metadata: BTreeMap::new(),
    };
    let wrapped_ns = provider
        .wrap_node_exec_with_ids(&ns_node, &malicious_req, Some((0, 0)), Some((1000, 1000)))
        .unwrap();
    assert_eq!(wrapped_ns.program, "ip");
    assert!(
        wrapped_ns.env.is_empty(),
        "outer root `ip` process MUST NOT receive untrusted workload env: {:?}",
        wrapped_ns.env
    );
    let setpriv_pos = wrapped_ns.args.iter().position(|a| a == "setpriv").unwrap();
    let env_pos = wrapped_ns.args.iter().position(|a| a == "env").unwrap();
    let ld_pos = wrapped_ns
        .args
        .iter()
        .position(|a| a == "LD_PRELOAD=/tmp/attacker.so")
        .unwrap();
    let path_pos = wrapped_ns
        .args
        .iter()
        .position(|a| a == "PATH=/tmp/attacker-bin:/usr/bin")
        .unwrap();
    assert!(setpriv_pos < env_pos);
    assert!(env_pos < ld_pos);
    assert!(env_pos < path_pos);

    // Case 2: CLI invoked directly as root with `--run-as 1000:1000` and no netns.
    let drop_provider = LocalNetns::with_runner(
        LocalNetnsConfig {
            use_sudo: false,
            privilege_policy: WorkloadPrivilegePolicy::DropTo {
                uid: 1000,
                gid: 1000,
            },
            ..LocalNetnsConfig::default()
        },
        MockRunner::ok_all().0,
    )
    .unwrap();
    let host_node = NodeHandle {
        namespace: None,
        ..ns_node
    };
    let wrapped_root_host = drop_provider
        .wrap_node_exec_with_ids(&host_node, &malicious_req, Some((0, 0)), None)
        .unwrap();
    assert_eq!(wrapped_root_host.program, "setpriv");
    assert!(
        wrapped_root_host.env.is_empty(),
        "outer root `setpriv` process MUST NOT receive untrusted workload env"
    );
    assert!(
        wrapped_root_host
            .args
            .iter()
            .any(|a| a == "LD_PRELOAD=/tmp/attacker.so")
    );
}

#[cfg(unix)]
#[test]
fn barrier_dirs_separate_gate_from_markers_and_reject_symlinks() {
    use cargo_tokio_tune::netns_runner::{BarrierDirGuard, write_gate_file_atomic_nofollow};

    let barrier = BarrierDirGuard::create("symlink-test", 0, None, false).unwrap();
    let gate_dir = barrier.gate_dir().to_path_buf();
    let markers_dir = barrier.markers_dir().to_path_buf();
    assert_ne!(gate_dir, markers_dir);
    assert!(gate_dir.is_dir());
    assert!(markers_dir.is_dir());

    // Plant a symlink at `measure.go` pointing to a victim file outside `gate_dir`.
    let victim_dir = temp_dir("gate-victim");
    let victim = victim_dir.join("victim.txt");
    std::fs::write(&victim, b"untouched-secret\n").unwrap();
    let symlink_gate = gate_dir.join("measure.go");
    std::os::unix::fs::symlink(&victim, &symlink_gate).unwrap();

    // `write_gate_file_atomic_nofollow` MUST fail and leave `victim` untouched.
    assert!(write_gate_file_atomic_nofollow(&gate_dir, "measure.go", b"go\n", false).is_err());
    assert_eq!(
        std::fs::read_to_string(&victim).unwrap(),
        "untouched-secret\n"
    );

    // Removing the symlink allows clean atomic creation; invalid path components are rejected.
    std::fs::remove_file(&symlink_gate).unwrap();
    assert!(write_gate_file_atomic_nofollow(&gate_dir, "../escape", b"go\n", false).is_err());
    let created = write_gate_file_atomic_nofollow(&gate_dir, "measure.go", b"go\n", false).unwrap();
    assert_eq!(std::fs::read_to_string(&created).unwrap(), "go\n");

    drop(barrier);
    assert!(!gate_dir.exists());
    assert!(!markers_dir.exists());
    let _ = std::fs::remove_dir_all(&victim_dir);
}

#[test]
fn attach_existing_topology_and_cli_default_run_hold_exclusive_prefix_lease() {
    use cargo_tokio_tune::cli::run_with_args;
    use cargo_tokio_tune::harness_config::default_scenarios;
    use cargo_tokio_tune::netns_runner::default_netns_lock_dir;

    let lock_dir = temp_dir("existing-topo-lease");
    let cfg = LocalNetnsConfig {
        prefix: "exist0".to_owned(),
        lock_dir: lock_dir.clone(),
        ..LocalNetnsConfig::default()
    };
    let p1 = LocalNetns::with_runner(cfg.clone(), MockRunner::ok_all().0).unwrap();
    let p2 = LocalNetns::with_runner(cfg, MockRunner::ok_all().0).unwrap();

    let lan = default_scenarios().into_iter().next().unwrap();
    let mut topo1 = TopologySpec::new("run-a", vec![0], vec![1], lan.clone());
    topo1.prefix = "exist0".to_owned();
    let mut topo2 = TopologySpec::new("run-b", vec![0], vec![1], lan);
    topo2.prefix = "exist0".to_owned();

    // 1. First runner attaches to existing topology and holds exclusive lease.
    let (_nodes1, lease1) = p1.attach_existing_topology(&topo1).unwrap();
    assert_eq!(lease1.prefix(), "exist0");
    assert_eq!(lease1.run_id(), "run-a");

    // 2. Concurrent runner on same prefix (attach or teardown) MUST fail with Conflict.
    assert!(matches!(
        p2.attach_existing_topology(&topo2),
        Err(ProviderError::Conflict { .. })
    ));
    assert!(matches!(
        p2.teardown_prefix("exist0"),
        Err(ProviderError::Conflict { .. })
    ));

    // 3. Releasing lease allows another runner to attach AND tear down cleanly.
    drop(lease1);
    let (_nodes2, lease2) = p2.attach_existing_topology(&topo2).unwrap();
    p2.teardown("run-b").unwrap();
    drop(lease2);

    // 4. End-to-end CLI default `run` (without `--provision`) MUST acquire the
    //    prefix lease and fail immediately with `ProviderError::Conflict` if
    //    another live run already holds the prefix lockfile.
    let cli_prefix = format!("c{:05x}", std::process::id() & 0xfffff);
    let default_provider = LocalNetns::with_runner(
        LocalNetnsConfig {
            prefix: cli_prefix.clone(),
            lock_dir: default_netns_lock_dir(),
            ..LocalNetnsConfig::default()
        },
        MockRunner::ok_all().0,
    )
    .unwrap();
    let _active_holder = default_provider
        .acquire_prefix_lease(&cli_prefix, "holder-run")
        .unwrap();

    let cfg_dir = temp_dir("cli-existing-lock");
    let cfg_path = cfg_dir.join("tokio-tune.toml");
    std::fs::write(&cfg_path, SAMPLE_HARNESS_TOML).unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let cli_res = run_with_args(
        [
            "cargo-tokio-tune",
            "run",
            "--config",
            cfg_path.to_str().unwrap(),
            "--prefix",
            &cli_prefix,
            "--scenario",
            "lan",
            "--rate",
            "100",
            "--duration",
            "1s",
            "--warmup",
            "0s",
        ],
        &mut out,
        &mut err,
    );
    assert!(
        matches!(
            cli_res,
            Err(cargo_tokio_tune::cli::CliError::Provider(
                ProviderError::Conflict { .. }
            ))
        ),
        "default `run` against existing topology must fail with Conflict when prefix is locked, got: {cli_res:?}"
    );
    drop(_active_holder);
    let _ = std::fs::remove_dir_all(&lock_dir);
    let _ = std::fs::remove_dir_all(&cfg_dir);
}

#[test]
fn sysctl_transaction_serializes_host_scoped_overrides_across_prefixes() {
    let lock_dir = temp_dir("host-sysctl-lock");
    let (runner, _rec) = MockRunner::with_responder(|req| {
        if req.program == "sysctl" && req.args.iter().any(|a| a == "-n") {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: "212992\n".to_owned(),
                stderr: String::new(),
            });
        }
        if req.program == "ip" && req.args.iter().any(|a| a == "-n") {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: "4294967295\n".to_owned(),
                stderr: String::new(),
            });
        }
        Ok(ExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    });
    let kernel = Version::new(6, 8, 0);

    // 1. Netns-only overrides on distinct prefixes do NOT contend on the host lock.
    let netns_only =
        BTreeMap::from([("net.ipv4.tcp_notsent_lowat".to_owned(), "131072".to_owned())]);
    let tx_ns_a = SysctlTransaction::apply_with_lock_dir(
        &runner,
        false,
        "a-server",
        Some(&kernel),
        &netns_only,
        &lock_dir,
        false,
    )
    .unwrap();
    let tx_ns_b = SysctlTransaction::apply_with_lock_dir(
        &runner,
        false,
        "b-server",
        Some(&kernel),
        &netns_only,
        &lock_dir,
        false,
    )
    .unwrap();
    tx_ns_a.restore().unwrap();
    tx_ns_b.restore().unwrap();

    // 2. Host-scoped overrides (`net.core.rmem_max`) MUST serialize against
    //    BOTH other host-scoped writers AND baseline/netns-only shared readers.
    let empty_baseline = BTreeMap::new();
    let host_override = BTreeMap::from([("net.core.rmem_max".to_owned(), "16777216".to_owned())]);
    let tx_host_a = SysctlTransaction::apply_with_lock_dir(
        &runner,
        false,
        "a-server",
        Some(&kernel),
        &host_override,
        &lock_dir,
        false,
    )
    .unwrap();
    let conflict_writer = SysctlTransaction::apply_with_lock_dir(
        &runner,
        false,
        "b-server",
        Some(&kernel),
        &host_override,
        &lock_dir,
        false,
    );
    assert!(
        matches!(conflict_writer, Err(ProviderError::Conflict { .. })),
        "second prefix overriding host-scoped sysctl while first is active MUST fail with Conflict"
    );
    let conflict_baseline = SysctlTransaction::apply_with_lock_dir(
        &runner,
        false,
        "c-server",
        Some(&kernel),
        &empty_baseline,
        &lock_dir,
        false,
    );
    assert!(
        matches!(conflict_baseline, Err(ProviderError::Conflict { .. })),
        "baseline trial with no sysctl overrides MUST be blocked while a host-scoped writer holds the host lease"
    );
    let conflict_netns = SysctlTransaction::apply_with_lock_dir(
        &runner,
        false,
        "d-server",
        Some(&kernel),
        &netns_only,
        &lock_dir,
        false,
    );
    assert!(
        matches!(conflict_netns, Err(ProviderError::Conflict { .. })),
        "netns-only trial MUST be blocked while a host-scoped writer holds the host lease"
    );

    // Restoring the first writer releases the exclusive lease so a baseline
    // and netns-only reader can both run concurrently, while blocking any new
    // exclusive host-scoped writer until ALL readers finish.
    tx_host_a.restore().unwrap();
    let tx_base = SysctlTransaction::apply_with_lock_dir(
        &runner,
        false,
        "b-server",
        Some(&kernel),
        &empty_baseline,
        &lock_dir,
        false,
    )
    .unwrap();
    let tx_ns_concurrent = SysctlTransaction::apply_with_lock_dir(
        &runner,
        false,
        "c-server",
        Some(&kernel),
        &netns_only,
        &lock_dir,
        false,
    )
    .unwrap();
    let conflict_writer_during_baseline = SysctlTransaction::apply_with_lock_dir(
        &runner,
        false,
        "d-server",
        Some(&kernel),
        &host_override,
        &lock_dir,
        false,
    );
    assert!(
        matches!(
            conflict_writer_during_baseline,
            Err(ProviderError::Conflict { .. })
        ),
        "host-scoped writer MUST be blocked while a baseline/netns-only shared reader is active"
    );
    tx_base.restore().unwrap();
    // Still blocked until the second shared reader restores.
    assert!(matches!(
        SysctlTransaction::apply_with_lock_dir(
            &runner,
            false,
            "d-server",
            Some(&kernel),
            &host_override,
            &lock_dir,
            false,
        ),
        Err(ProviderError::Conflict { .. })
    ));
    tx_ns_concurrent.restore().unwrap();

    // Once all shared readers finish, the exclusive host writer succeeds.
    let tx_host_b = SysctlTransaction::apply_with_lock_dir(
        &runner,
        false,
        "d-server",
        Some(&kernel),
        &host_override,
        &lock_dir,
        false,
    )
    .unwrap();
    tx_host_b.restore().unwrap();
    let _ = std::fs::remove_dir_all(&lock_dir);
}

#[test]
fn stale_lock_reclamation_is_serialized_under_concurrency_and_atomic() {
    use cargo_tokio_tune::cli::run_with_args;
    use cargo_tokio_tune::netns_runner::lock_file_acquire_direct;
    use std::sync::{Arc, Barrier};

    let lock_dir = temp_dir("flock-stale-race");

    // Plant a stale lockfile owned by a provably dead PID (999_999_991).
    let stale_path = lock_dir.join("race0.lock");
    std::fs::write(
        &stale_path,
        r#"{"prefix":"race0","run_id":"dead-run","pid":999999991,"proc_start_ticks":123}"#,
    )
    .unwrap();

    // Spawn 8 concurrent contenders racing to reclaim the stale lockfile.
    // Exactly ONE must succeed and all 7 others must fail with Conflict.
    let contender_count = 8usize;
    let barrier = Arc::new(Barrier::new(contender_count));
    let mut winners = Vec::new();
    let mut conflicts = 0usize;
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for idx in 0..contender_count {
            let b = Arc::clone(&barrier);
            let dir = lock_dir.clone();
            handles.push(s.spawn(move || {
                b.wait();
                let rid = format!("winner-{idx}");
                (
                    rid.clone(),
                    lock_file_acquire_direct(&dir, "race0", &rid, std::process::id()),
                )
            }));
        }
        for h in handles {
            let (rid, res) = h.join().unwrap();
            match res {
                Ok(_) => winners.push(rid),
                Err(ProviderError::Conflict { .. }) => conflicts += 1,
                Err(other) => panic!("unexpected lock error: {other}"),
            }
        }
    });
    assert_eq!(
        winners.len(),
        1,
        "exactly one contender must reclaim the stale lockfile; got winners={winners:?}"
    );
    assert_eq!(conflicts, contender_count - 1);

    // Published lockfile must be valid complete JSON owned by the single winner,
    // with no leftover `.tmp-*` staging files.
    let raw = std::fs::read_to_string(&stale_path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed["run_id"].as_str(), Some(winners[0].as_str()));
    let leftover_tmps: Vec<_> = std::fs::read_dir(&lock_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "no leftover temp files expected: {leftover_tmps:?}"
    );

    // Also test hidden `__internal-lock host-acquire-shared|host-acquire-exclusive|host-release`.
    let pid_s = std::process::id().to_string();
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-lock",
            "host-acquire-shared",
            "--lock-dir",
            lock_dir.to_str().unwrap(),
            "--name",
            "__host_sysctls__",
            "--run-id",
            "base-1",
            "--holder-pid",
            &pid_s,
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    // Exclusive writer rejected while shared reader active.
    assert!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "__internal-lock",
                "host-acquire-exclusive",
                "--lock-dir",
                lock_dir.to_str().unwrap(),
                "--name",
                "__host_sysctls__",
                "--run-id",
                "writer-1",
                "--holder-pid",
                &pid_s,
            ],
            &mut out,
            &mut err,
        )
        .is_err()
    );
    assert!(String::from_utf8_lossy(&err).contains("LOCK_CONFLICT:"));
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-lock",
            "host-release",
            "--lock-dir",
            lock_dir.to_str().unwrap(),
            "--name",
            "__host_sysctls__",
            "--run-id",
            "base-1",
            "--holder-pid",
            &pid_s,
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    // Exclusive writer succeeds after shared reader releases.
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-lock",
            "host-acquire-exclusive",
            "--lock-dir",
            lock_dir.to_str().unwrap(),
            "--name",
            "__host_sysctls__",
            "--run-id",
            "writer-1",
            "--holder-pid",
            &pid_s,
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-lock",
            "host-release",
            "--lock-dir",
            lock_dir.to_str().unwrap(),
            "--name",
            "__host_sysctls__",
            "--run-id",
            "writer-1",
            "--holder-pid",
            &pid_s,
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let _ = std::fs::remove_dir_all(&lock_dir);
}

#[test]
fn non_root_sudo_isolates_workload_uid_and_pid_namespace() {
    use cargo_tokio_tune::netns_runner::{
        DEFAULT_ISOLATED_WORKLOAD_GID, DEFAULT_ISOLATED_WORKLOAD_UID, WorkloadPrivilegePolicy,
        resolve_workload_uid_gid_for_mode,
    };

    // 1. Non-root `--sudo` without `--run-as` resolves DropToInvoker to the
    //    dedicated isolated UID (`65534:65534`), strictly distinct from controller UID.
    assert_eq!(
        resolve_workload_uid_gid_for_mode(
            WorkloadPrivilegePolicy::DropToInvoker,
            Some((1000, 1000)),
            None,
            true,
        )
        .unwrap(),
        Some((DEFAULT_ISOLATED_WORKLOAD_UID, DEFAULT_ISOLATED_WORKLOAD_GID))
    );

    // 2. Non-root `--sudo` explicitly passing `--run-as <same_uid>` is rejected
    //    so a workload cannot SIGKILL or tamper with the non-root controller.
    assert!(matches!(
        resolve_workload_uid_gid_for_mode(
            WorkloadPrivilegePolicy::DropTo {
                uid: 1000,
                gid: 1000
            },
            Some((1000, 1000)),
            None,
            true,
        ),
        Err(ProviderError::InvalidInput { .. })
    ));

    // 3. Non-root `--sudo` with distinct `--run-as` succeeds.
    assert_eq!(
        resolve_workload_uid_gid_for_mode(
            WorkloadPrivilegePolicy::DropTo {
                uid: 2000,
                gid: 2000
            },
            Some((1000, 1000)),
            None,
            true,
        )
        .unwrap(),
        Some((2000, 2000))
    );

    // 4. Root controller (`sudo cargo-tokio-tune`) drops to SUDO_UID:SUDO_GID.
    assert_eq!(
        resolve_workload_uid_gid_for_mode(
            WorkloadPrivilegePolicy::DropToInvoker,
            Some((0, 0)),
            Some((1000, 1000)),
            false,
        )
        .unwrap(),
        Some((1000, 1000))
    );

    // 5. `wrap_node_exec_with_ids` under non-root `--sudo` inserts BOTH
    //    `unshare --pid --fork --mount-proc --kill-child --` AND
    //    `setpriv --reuid 65534 --regid 65534 ...`.
    let provider = LocalNetns::with_runner(
        LocalNetnsConfig {
            use_sudo: true,
            privilege_policy: WorkloadPrivilegePolicy::DropToInvoker,
            ..LocalNetnsConfig::default()
        },
        MockRunner::ok_all().0,
    )
    .unwrap();
    let ns_node = NodeHandle {
        id: "tt-server".to_owned(),
        role: NodeRole::Server,
        address: DEFAULT_SERVER_IP.to_owned(),
        namespace: Some("tt-server".to_owned()),
        interface: Some("tt-s".to_owned()),
        allowed_cpus: vec![0],
        metadata: BTreeMap::new(),
    };
    let wrapped = provider
        .wrap_node_exec_with_ids(
            &ns_node,
            &ExecRequest::new("/opt/bin/api"),
            Some((1000, 1000)),
            None,
        )
        .unwrap();
    let unshare_pos = wrapped.args.iter().position(|a| a == "unshare").unwrap();
    let setpriv_pos = wrapped.args.iter().position(|a| a == "setpriv").unwrap();
    assert!(unshare_pos < setpriv_pos);
    assert!(wrapped.args.iter().any(|a| a == "--pid"));
    assert!(wrapped.args.iter().any(|a| a == "--mount-proc"));
    assert!(wrapped.args.iter().any(|a| a == "--kill-child"));
    assert!(wrapped.args.windows(2).any(|w| w == ["--reuid", "65534"]));
}

#[cfg(unix)]
#[test]
fn workload_identity_probe_snapshot_and_socket_cleanup_helpers() {
    use cargo_tokio_tune::cli::run_with_args;
    use cargo_tokio_tune::netns_runner::build_workload_helper_request;
    use std::os::unix::net::{UnixDatagram, UnixListener};
    use tokio_tune_probe::{Probe, ProbeServer, ProbeSnapshot};

    // 1. Deterministic `build_workload_helper_request` wrapping across all modes.
    let same = build_workload_helper_request(
        "cargo-tokio-tune",
        vec!["__internal-probe-snapshot".into()],
        Some((1000, 1000)),
        Some((1000, 1000)),
        false,
    )
    .unwrap();
    assert_eq!(same.program, "cargo-tokio-tune");

    let root_drop = build_workload_helper_request(
        "cargo-tokio-tune",
        vec!["__internal-probe-snapshot".into()],
        Some((0, 0)),
        Some((1000, 1000)),
        false,
    )
    .unwrap();
    assert_eq!(root_drop.program, "setpriv");
    assert!(root_drop.args.windows(2).any(|w| w == ["--reuid", "1000"]));

    let sudo_drop = build_workload_helper_request(
        "cargo-tokio-tune",
        vec!["__internal-probe-snapshot".into()],
        Some((1000, 1000)),
        Some((65534, 65534)),
        true,
    )
    .unwrap();
    assert_eq!(sudo_drop.program, "sudo");
    assert_eq!(sudo_drop.args[0], "-n");
    assert_eq!(sudo_drop.args[1], "setpriv");
    assert!(sudo_drop.args.windows(2).any(|w| w == ["--reuid", "65534"]));

    assert!(
        build_workload_helper_request(
            "cargo-tokio-tune",
            vec!["__internal-probe-snapshot".into()],
            Some((1000, 1000)),
            Some((65534, 65534)),
            false,
        )
        .is_err()
    );

    // 2. Hidden CLI `__internal-probe-snapshot` against a live ProbeServer.
    let dir = temp_dir("internal-probe-helpers");
    let live_probe_sock = dir.join("probe.sock");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let probe = Probe::new(rt.handle().clone());
    let server = rt.block_on(async { ProbeServer::bind_unix(&live_probe_sock, probe).unwrap() });

    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-probe-snapshot",
            "--socket",
            live_probe_sock.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let parsed: ProbeSnapshot = serde_json::from_slice(&out).unwrap();
    assert!(parsed.pid > 0);
    rt.block_on(async { server.shutdown().await });
    drop(rt);

    // 3. Hidden CLI `__internal-probe-socket-cleanup`: `--stat-only`, live
    //    datagram rejection, inode-mismatch rejection, and stale stream cleanup.
    let dgram_sock = dir.join("live.dgram.sock");
    let _dgram = UnixDatagram::bind(&dgram_sock).unwrap();
    out.clear();
    assert!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "__internal-probe-socket-cleanup",
                "--socket",
                dgram_sock.to_str().unwrap(),
            ],
            &mut out,
            &mut err,
        )
        .is_err()
    );
    assert!(dgram_sock.exists());

    let stale_sock = dir.join("stale.stream.sock");
    {
        let _listener = UnixListener::bind(&stale_sock).unwrap();
    }
    out.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-probe-socket-cleanup",
            "--socket",
            stale_sock.to_str().unwrap(),
            "--stat-only",
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let stat_line = String::from_utf8(out.clone()).unwrap();
    let (dev_s, ino_s) = stat_line.trim().split_once(':').unwrap();
    let _dev: u64 = dev_s.parse().unwrap();
    let ino: u64 = ino_s.parse().unwrap();

    // Mismatched inode rejected.
    assert!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "__internal-probe-socket-cleanup",
                "--socket",
                stale_sock.to_str().unwrap(),
                "--expected-dev",
                dev_s,
                "--expected-ino",
                &(ino + 1).to_string(),
            ],
            &mut out,
            &mut err,
        )
        .is_err()
    );
    assert!(stale_sock.exists());

    // Matching inode removes stale stream socket and reports `removed`.
    out.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-probe-socket-cleanup",
            "--socket",
            stale_sock.to_str().unwrap(),
            "--expected-dev",
            dev_s,
            "--expected-ino",
            ino_s,
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    assert_eq!(String::from_utf8(out).unwrap().trim(), "removed");
    assert!(!stale_sock.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cross_uid_helper_dispatch_and_lock_edge_cases() {
    use cargo_tokio_tune::cli::run_with_args;
    use cargo_tokio_tune::netns_runner::{
        HostSysctlLockMode, cleanup_stale_unix_socket_for_workload_with_runner,
        fetch_probe_snapshot_unix_for_workload_with_runner, host_sysctl_lock_acquire_direct,
        host_sysctl_lock_release_direct, lock_file_acquire_direct, lock_file_release_direct,
        lock_file_verify_direct, run_sudo_lock_helper_with_runner, stat_owned_unix_socket,
    };
    use std::os::unix::fs::PermissionsExt;
    use tokio_tune_probe::Probe;

    // 1. `run_sudo_lock_helper_with_runner` covers success, conflict prefixes,
    //    `--owned-in-process`, and generic command failure.
    let (mock_ok, log_ok) = MockRunner::ok_all();
    run_sudo_lock_helper_with_runner(
        &mock_ok,
        "verify",
        Path::new("/run/tokio-tune-locks"),
        "tt",
        Some("r1"),
        1234,
        true,
    )
    .unwrap();
    let logged = log_ok.lock().unwrap();
    assert_eq!(logged[0].program, "sudo");
    assert!(logged[0].args.iter().any(|a| a == "--owned-in-process"));

    let (mock_conflict, _) = MockRunner::with_responder(|_| {
        Ok(ExecOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "LOCK_CONFLICT: owned by active run".to_owned(),
        })
    });
    assert!(matches!(
        run_sudo_lock_helper_with_runner(
            &mock_conflict,
            "acquire",
            Path::new("/run/tokio-tune-locks"),
            "tt",
            Some("r2"),
            1234,
            false,
        ),
        Err(ProviderError::Conflict { .. })
    ));

    let (mock_conflict2, _) = MockRunner::with_responder(|_| {
        Ok(ExecOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "error: provider resource conflict on tt".to_owned(),
        })
    });
    assert!(matches!(
        run_sudo_lock_helper_with_runner(
            &mock_conflict2,
            "acquire",
            Path::new("/run/tokio-tune-locks"),
            "tt",
            Some("r2"),
            1234,
            false,
        ),
        Err(ProviderError::Conflict { .. })
    ));

    let (mock_fail, _) = MockRunner::with_responder(|_| {
        Ok(ExecOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "sudo: a password is required".to_owned(),
        })
    });
    assert!(matches!(
        run_sudo_lock_helper_with_runner(
            &mock_fail,
            "acquire",
            Path::new("/run/tokio-tune-locks"),
            "tt",
            Some("r2"),
            1234,
            false,
        ),
        Err(ProviderError::CommandFailed { .. })
    ));

    // 2. `fetch_probe_snapshot_unix_for_workload_with_runner`: cross-UID JSON
    //    parse, non-zero exit with/without stderr, and invalid JSON.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    let sample_snap = Probe::new(rt.handle().clone()).snapshot();
    let sample_json = serde_json::to_string(&sample_snap).unwrap();
    let sample_json_clone = sample_json.clone();
    let (mock_probe_ok, log_probe) = MockRunner::with_responder(move |_| {
        Ok(ExecOutput {
            exit_code: 0,
            stdout: sample_json_clone.clone(),
            stderr: String::new(),
        })
    });
    let fetched = fetch_probe_snapshot_unix_for_workload_with_runner(
        &mock_probe_ok,
        Path::new("/tmp/fake.probe.sock"),
        Some((65534, 65534)),
        true,
        Some(Path::new("/opt/bin/cargo-tokio-tune")),
    )
    .unwrap();
    assert_eq!(fetched.pid, sample_snap.pid);
    let probe_cmd = &log_probe.lock().unwrap()[0];
    assert_eq!(probe_cmd.program, "sudo");
    assert!(
        probe_cmd
            .args
            .iter()
            .any(|a| a == "__internal-probe-snapshot")
    );

    for (code, stdout, stderr) in [
        (1, "", "permission denied"),
        (1, "", ""),
        (0, "not-valid-json", ""),
    ] {
        let out_s = stdout.to_owned();
        let err_s = stderr.to_owned();
        let (m, _) = MockRunner::with_responder(move |_| {
            Ok(ExecOutput {
                exit_code: code,
                stdout: out_s.clone(),
                stderr: err_s.clone(),
            })
        });
        assert!(
            fetch_probe_snapshot_unix_for_workload_with_runner(
                &m,
                Path::new("/tmp/fake.probe.sock"),
                Some((65534, 65534)),
                true,
                Some(Path::new("/opt/bin/cargo-tokio-tune")),
            )
            .is_err()
        );
    }

    // 3. `cleanup_stale_unix_socket_for_workload_with_runner`: cross-UID
    //    absent path, non-socket, mismatched UID, and PermissionDenied dir
    //    delegating to `__internal-probe-socket-cleanup`.
    let dir = temp_dir("cross-uid-cleanup-runner");
    let absent = dir.join("missing.sock");
    assert!(
        !cleanup_stale_unix_socket_for_workload_with_runner(
            &mock_ok,
            &absent,
            None,
            Some((65534, 65534)),
            true,
            None,
        )
        .unwrap()
    );
    let regular = dir.join("regular.txt");
    std::fs::write(&regular, b"hi").unwrap();
    assert!(
        cleanup_stale_unix_socket_for_workload_with_runner(
            &mock_ok,
            &regular,
            None,
            Some((65534, 65534)),
            true,
            None,
        )
        .is_err()
    );
    assert!(stat_owned_unix_socket(&regular).is_err());
    assert!(stat_owned_unix_socket(&absent).is_err());

    // Simulate a workload-private directory (`0000`) where non-root controller
    // gets `PermissionDenied` on `symlink_metadata`, verifying clean delegation
    // to `__internal-probe-socket-cleanup` with expected inode args.
    let priv_dir = dir.join("workload-private");
    std::fs::create_dir(&priv_dir).unwrap();
    let hidden_sock = priv_dir.join("probe.sock");
    std::fs::set_permissions(&priv_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

    let (mock_removed, log_rm) = MockRunner::with_responder(|_| {
        Ok(ExecOutput {
            exit_code: 0,
            stdout: "removed\n".to_owned(),
            stderr: String::new(),
        })
    });
    let removed = cleanup_stale_unix_socket_for_workload_with_runner(
        &mock_removed,
        &hidden_sock,
        Some((1, 2)),
        Some((65534, 65534)),
        true,
        Some(Path::new("/opt/bin/cargo-tokio-tune")),
    )
    .unwrap();
    assert!(removed);
    let rm_cmd = &log_rm.lock().unwrap()[0];
    assert!(
        rm_cmd
            .args
            .iter()
            .any(|a| a == "__internal-probe-socket-cleanup")
    );
    assert!(rm_cmd.args.windows(2).any(|w| w == ["--expected-dev", "1"]));
    assert!(rm_cmd.args.windows(2).any(|w| w == ["--expected-ino", "2"]));

    for (stderr, expected_err) in [("socket in use", true), ("", true)] {
        let err_s = stderr.to_owned();
        let (m, _) = MockRunner::with_responder(move |_| {
            Ok(ExecOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: err_s.clone(),
            })
        });
        let res = cleanup_stale_unix_socket_for_workload_with_runner(
            &m,
            &hidden_sock,
            None,
            Some((65534, 65534)),
            true,
            None,
        );
        assert_eq!(res.is_err(), expected_err);
    }
    std::fs::set_permissions(&priv_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // 4. Lock edge cases: dead-PID pruning in `__host_sysctls__.lock`,
    //    corrupt lockfile rejection, `holder_pid == 0`, missing lock_dir,
    //    and CLI partial `--expected-dev` validation.
    let lock_dir = dir.join("locks");
    let absent_lock_dir = dir.join("never-created-locks");
    lock_file_release_direct(&absent_lock_dir, "p0", None, std::process::id()).unwrap();
    lock_file_verify_direct(&absent_lock_dir, "p0", None, std::process::id(), false).unwrap();
    host_sysctl_lock_release_direct(&absent_lock_dir, "r0", std::process::id()).unwrap();
    assert!(lock_file_acquire_direct(&lock_dir, "p0", "r0", 0).is_err());
    assert!(
        host_sysctl_lock_acquire_direct(&lock_dir, HostSysctlLockMode::Shared, "r0", 0).is_err()
    );

    std::fs::create_dir_all(&lock_dir).unwrap();
    // Corrupt prefix lockfile -> Conflict
    std::fs::write(lock_dir.join("corrupt.lock"), b"{not json").unwrap();
    assert!(matches!(
        lock_file_acquire_direct(&lock_dir, "corrupt", "r1", std::process::id()),
        Err(ProviderError::Conflict { .. })
    ));
    // Corrupt host sysctl lockfile -> Conflict
    let host_lock = lock_dir.join("__host_sysctls__.lock");
    std::fs::write(&host_lock, b"{not json").unwrap();
    assert!(matches!(
        host_sysctl_lock_acquire_direct(
            &lock_dir,
            HostSysctlLockMode::Shared,
            "r1",
            std::process::id()
        ),
        Err(ProviderError::Conflict { .. })
    ));
    // Stale dead-PID exclusive writer in `__host_sysctls__.lock` is pruned automatically!
    std::fs::write(
        &host_lock,
        r#"{"holders":[{"run_id":"dead-writer","pid":999999992,"proc_start_ticks":1,"exclusive":true}]}"#,
    )
    .unwrap();
    host_sysctl_lock_acquire_direct(
        &lock_dir,
        HostSysctlLockMode::Exclusive,
        "live-writer",
        std::process::id(),
    )
    .unwrap();
    host_sysctl_lock_release_direct(&lock_dir, "live-writer", std::process::id()).unwrap();
    assert!(!host_lock.exists());

    // CLI partial expected-dev without expected-ino rejected
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "__internal-probe-socket-cleanup",
                "--socket",
                absent.to_str().unwrap(),
                "--expected-dev",
                "1",
            ],
            &mut out,
            &mut err,
        )
        .is_err()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn failed_host_sysctl_restore_blocks_subsequent_baseline_until_recovered() {
    use cargo_tokio_tune::cli::run_with_args;
    use cargo_tokio_tune::netns_runner::{
        HostSysctlLockMode, host_sysctl_lock_acquire_direct, inspect_dirty_host_sysctls,
        recover_dirty_host_sysctls,
    };

    let k68 = Version::new(6, 8, 0);
    let lock_dir = temp_dir("dirty-host-sysctl-recovery");

    // 1. Mock runner applies `net.core.rmem_max=16777216` but rejects restoring `212992`.
    let rmem_val = Arc::new(Mutex::new("212992".to_owned()));
    let rmem_val_cb = Arc::clone(&rmem_val);
    let (failing_restore_runner, _) = MockRunner::with_responder(move |req| {
        let joined = req.args.join(" ");
        if joined.contains("-n net.core.rmem_max") {
            let cur = rmem_val_cb.lock().unwrap().clone();
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: format!("{cur}\n"),
                stderr: String::new(),
            });
        }
        if joined.contains("-w net.core.rmem_max=212992") {
            return Ok(ExecOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "sysctl: restore rejected".to_owned(),
            });
        }
        if joined.contains("-w net.core.rmem_max=16777216") {
            *rmem_val_cb.lock().unwrap() = "16777216".to_owned();
        }
        Ok(ExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    });

    let host_override = BTreeMap::from([("net.core.rmem_max".to_owned(), "16777216".to_owned())]);
    let tx1 = SysctlTransaction::apply_with_lock_dir(
        &failing_restore_runner,
        false,
        "a-server",
        Some(&k68),
        &host_override,
        &lock_dir,
        false,
    )
    .unwrap();
    assert!(
        tx1.restore().is_err(),
        "failed restore write must return Err"
    );

    // 2. Dirty recovery record MUST remain persisted with original default `212992`.
    let dirty = inspect_dirty_host_sysctls(&lock_dir).unwrap();
    assert_eq!(
        dirty,
        BTreeMap::from([("net.core.rmem_max".to_owned(), "212992".to_owned())])
    );

    // 3. Direct shared lease AND subsequent baseline trial using the failing
    //    runner MUST BOTH be rejected with Conflict while dirty record persists.
    assert!(matches!(
        host_sysctl_lock_acquire_direct(
            &lock_dir,
            HostSysctlLockMode::Shared,
            "baseline-direct",
            std::process::id(),
        ),
        Err(ProviderError::Conflict { .. })
    ));
    let empty_baseline = BTreeMap::new();
    assert!(matches!(
        SysctlTransaction::apply_with_lock_dir(
            &failing_restore_runner,
            false,
            "b-server",
            Some(&k68),
            &empty_baseline,
            &lock_dir,
            false,
        ),
        Err(ProviderError::Conflict { .. })
    ));
    assert_eq!(
        inspect_dirty_host_sysctls(&lock_dir)
            .unwrap()
            .get("net.core.rmem_max")
            .map(String::as_str),
        Some("212992"),
        "dirty record must remain preserved when recovery write fails"
    );

    // 4. Once sysctl writes succeed again, the next baseline automatically
    //    recovers `net.core.rmem_max=212992` BEFORE acquiring its shared lease.
    let (ok_runner, ok_log) = MockRunner::ok_all();
    let tx_base = SysctlTransaction::apply_with_lock_dir(
        &ok_runner,
        false,
        "b-server",
        Some(&k68),
        &empty_baseline,
        &lock_dir,
        false,
    )
    .unwrap();
    let recovery_cmds: Vec<String> = ok_log.lock().unwrap().iter().map(cmd_str).collect();
    assert!(
        recovery_cmds
            .iter()
            .any(|c| c == "sysctl -w net.core.rmem_max=212992"),
        "expected automatic host default recovery write, got: {recovery_cmds:?}"
    );
    assert!(inspect_dirty_host_sysctls(&lock_dir).unwrap().is_empty());
    tx_base.restore().unwrap();

    // 5. Dead/crashed exclusive writer with `pending_host_originals` has its
    //    originals promoted into `dirty_host_sysctls`, blocking baselines until
    //    `recover_dirty_host_sysctls` restores them.
    let host_lock = lock_dir.join("__host_sysctls__.lock");
    std::fs::write(
        &host_lock,
        r#"{"holders":[{"run_id":"crashed-writer","pid":999999993,"proc_start_ticks":1,"exclusive":true,"pending_host_originals":{"net.core.wmem_max":"212992"}}]}"#,
    )
    .unwrap();
    assert!(matches!(
        host_sysctl_lock_acquire_direct(
            &lock_dir,
            HostSysctlLockMode::Shared,
            "after-crash",
            std::process::id(),
        ),
        Err(ProviderError::Conflict { .. })
    ));
    let (rec_runner, rec_log) = MockRunner::ok_all();
    assert_eq!(
        recover_dirty_host_sysctls(&rec_runner, false, &lock_dir, false).unwrap(),
        1
    );
    assert!(
        rec_log
            .lock()
            .unwrap()
            .iter()
            .map(cmd_str)
            .any(|c| c == "sysctl -w net.core.wmem_max=212992")
    );
    assert!(inspect_dirty_host_sysctls(&lock_dir).unwrap().is_empty());
    assert!(!host_lock.exists());

    // 6. Hidden CLI `__internal-lock` dirty-host recovery roundtrip.
    let pid_s = std::process::id().to_string();
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-lock",
            "host-acquire-exclusive",
            "--lock-dir",
            lock_dir.to_str().unwrap(),
            "--name",
            "__host_sysctls__",
            "--run-id",
            "cli-w1",
            "--holder-pid",
            &pid_s,
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-lock",
            "host-record-originals",
            "--lock-dir",
            lock_dir.to_str().unwrap(),
            "--name",
            "__host_sysctls__",
            "--run-id",
            "cli-w1",
            "--holder-pid",
            &pid_s,
            "--dirty-json",
            r#"{"net.core.rmem_max":"212992"}"#,
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-lock",
            "host-release",
            "--lock-dir",
            lock_dir.to_str().unwrap(),
            "--name",
            "__host_sysctls__",
            "--run-id",
            "cli-w1",
            "--holder-pid",
            &pid_s,
            "--dirty-json",
            r#"{"net.core.rmem_max":"212992"}"#,
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    out.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-lock",
            "host-begin-recovery",
            "--lock-dir",
            lock_dir.to_str().unwrap(),
            "--name",
            "__host_sysctls__",
            "--run-id",
            "cli-rec1",
            "--holder-pid",
            &pid_s,
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let parsed_dirty: BTreeMap<String, String> = serde_json::from_slice(&out).unwrap();
    assert_eq!(
        parsed_dirty.get("net.core.rmem_max").map(String::as_str),
        Some("212992")
    );
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-lock",
            "host-finish-recovery",
            "--lock-dir",
            lock_dir.to_str().unwrap(),
            "--name",
            "__host_sysctls__",
            "--run-id",
            "cli-rec1",
            "--holder-pid",
            &pid_s,
            "--dirty-json",
            r#"["net.core.rmem_max"]"#,
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    assert!(inspect_dirty_host_sysctls(&lock_dir).unwrap().is_empty());

    // 7. Fault injection: if finalizing/removing `__host_sysctls__.lock` fails
    //    (e.g. lock directory becomes read-only after sysctl write succeeds),
    //    `recover_dirty_host_sysctls` MUST propagate the I/O error rather than
    //    falsely returning `Ok(1)`.
    #[cfg(unix)]
    if !matches!(
        cargo_tokio_tune::netns_runner::detect_current_uid_gid(),
        Some((0, _))
    ) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(
            &host_lock,
            r#"{"holders":[],"dirty_host_sysctls":{"net.core.rmem_max":"212992"}}"#,
        )
        .unwrap();
        let ro_dir = lock_dir.clone();
        let (ro_runner, _) = MockRunner::with_responder(move |_| {
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            Ok(ExecOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            })
        });
        let finish_err = recover_dirty_host_sysctls(&ro_runner, false, &lock_dir, false);
        std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            matches!(finish_err, Err(ProviderError::Io { .. })),
            "read-only lock dir during recovery finalization MUST propagate ProviderError::Io, got: {finish_err:?}"
        );
        // Clean up the left-behind recovery holder so subsequent steps start clean.
        let _ = std::fs::remove_file(&host_lock);
    }

    // 8. Fault injection: Linux PID reuse where a crashed writer saved the
    //    EXACT SAME numeric PID as the current controller but with an older
    //    `proc_start_ticks` (`1`). Both `inspect_dirty_host_sysctls` and
    //    `recover_dirty_host_sysctls` (and prefix lock acquisition) MUST treat
    //    the mismatched-start-time holder as stale, promote its originals, and
    //    recover cleanly!
    #[cfg(target_os = "linux")]
    {
        use cargo_tokio_tune::netns_runner::lock_file_acquire_direct;
        let my_pid = std::process::id();
        std::fs::write(
            &host_lock,
            format!(
                r#"{{"holders":[{{"run_id":"reused-pid-writer","pid":{my_pid},"proc_start_ticks":1,"exclusive":true,"pending_host_originals":{{"net.core.rmem_max":"212992"}}}}]}}"#
            ),
        )
        .unwrap();
        let (reuse_runner, reuse_log) = MockRunner::ok_all();
        assert_eq!(
            recover_dirty_host_sysctls(&reuse_runner, false, &lock_dir, false).unwrap(),
            1,
            "same-PID holder with older proc_start_ticks MUST be promoted and recovered"
        );
        assert!(
            reuse_log
                .lock()
                .unwrap()
                .iter()
                .map(cmd_str)
                .any(|c| c == "sysctl -w net.core.rmem_max=212992")
        );
        assert!(!host_lock.exists());

        // Same-PID PID reuse for prefix locks is also reclaimed cleanly.
        let reused_prefix_lock = lock_dir.join("reuse0.lock");
        std::fs::write(
            &reused_prefix_lock,
            format!(
                r#"{{"prefix":"reuse0","run_id":"old-incarnation","pid":{my_pid},"proc_start_ticks":1}}"#
            ),
        )
        .unwrap();
        lock_file_acquire_direct(&lock_dir, "reuse0", "new-incarnation", my_pid)
            .expect("prefix lock from older incarnation of same PID must be reclaimed");
    }

    let _ = std::fs::remove_dir_all(&lock_dir);
}

#[cfg(unix)]
#[test]
fn process_tree_guard_and_runner_clear_ambient_secrets_when_clear_env_set() {
    use cargo_tokio_tune::netns_runner::{ProcessTreeGuard, WorkloadPrivilegePolicy};

    // Confirm the test process actually has ambient vars (e.g. CARGO or HOME/USER)
    // that would leak without `env_clear()`.
    let ambient_keys: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| !matches!(k.as_str(), "PATH" | "LANG" | "LC_ALL" | "TERM" | "TZ"))
        .collect();
    assert!(
        !ambient_keys.is_empty(),
        "test process should have non-allowlisted ambient env vars to test stripping"
    );

    // 1. `SystemCommandRunner::run` with `clear_env = true` strips all ambient vars.
    let req = ExecRequest::new("/usr/bin/env")
        .clear_env(true)
        .env("EXPLICIT_WORKLOAD_VAR", "ok");
    let out = SystemCommandRunner.run(&req).unwrap();
    assert!(out.is_success());
    let seen_keys: Vec<&str> = out
        .stdout
        .lines()
        .filter_map(|line| line.split_once('=').map(|(k, _)| k))
        .collect();
    assert!(seen_keys.contains(&"EXPLICIT_WORKLOAD_VAR"));
    assert!(seen_keys.contains(&"PATH"));
    for k in &ambient_keys {
        assert!(
            !seen_keys.contains(&k.as_str()),
            "ambient controller variable `{k}` leaked through SystemCommandRunner despite clear_env=true"
        );
    }

    // 2. `ProcessTreeGuard::spawn` with `clear_env = true` also strips all ambient vars.
    //    `/bin/sh` synthesizes `PWD` (and some shells synthesize `SHLVL`/`_`) on
    //    startup when absent, so filter those shell-synthesized names while
    //    ensuring non-shell ambient vars (e.g. `HOME`/`CARGO_*`) were tested.
    let non_shell_ambient: Vec<&str> = ambient_keys
        .iter()
        .map(String::as_str)
        .filter(|k| !matches!(*k, "PWD" | "SHLVL" | "_"))
        .collect();
    assert!(
        !non_shell_ambient.is_empty(),
        "test process should have non-shell ambient env vars to test stripping"
    );
    let guard_req = ExecRequest::new("/bin/sh")
        .args(["-c", "/usr/bin/env >&2"])
        .clear_env(true)
        .env("EXPLICIT_TARGET_VAR", "present");
    let mut guard = ProcessTreeGuard::spawn(&guard_req, false).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while guard.has_exited().is_none() && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    guard.stop();
    let stderr = guard.captured_stderr();
    let guard_keys: Vec<&str> = stderr
        .lines()
        .filter_map(|line| line.split_once('=').map(|(k, _)| k))
        .collect();
    assert!(guard_keys.contains(&"EXPLICIT_TARGET_VAR"));
    assert!(guard_keys.contains(&"PATH"));
    for k in &non_shell_ambient {
        assert!(
            !guard_keys.contains(k),
            "ambient controller variable `{k}` leaked through ProcessTreeGuard despite clear_env=true"
        );
    }

    // 3. `wrap_node_exec_with_ids` sets `clear_env = true` and inserts
    //    post-`setpriv` `env -i -- PATH=...` even when `cmd.env` is empty.
    let provider = LocalNetns::with_runner(
        LocalNetnsConfig {
            use_sudo: false,
            privilege_policy: WorkloadPrivilegePolicy::DropToInvoker,
            ..LocalNetnsConfig::default()
        },
        MockRunner::ok_all().0,
    )
    .unwrap();
    let ns_node = NodeHandle {
        id: "tt-server".to_owned(),
        role: NodeRole::Server,
        address: DEFAULT_SERVER_IP.to_owned(),
        namespace: Some("tt-server".to_owned()),
        interface: Some("tt-s".to_owned()),
        allowed_cpus: vec![0],
        metadata: BTreeMap::new(),
    };
    let wrapped = provider
        .wrap_node_exec_with_ids(
            &ns_node,
            &ExecRequest::new("/opt/bin/api"),
            Some((0, 0)),
            Some((1000, 1000)),
        )
        .unwrap();
    assert!(wrapped.clear_env);
    assert!(wrapped.env.is_empty());
    let setpriv_pos = wrapped.args.iter().position(|a| a == "setpriv").unwrap();
    let env_pos = wrapped.args.iter().position(|a| a == "env").unwrap();
    assert!(setpriv_pos < env_pos);
    assert_eq!(wrapped.args[env_pos + 1], "-i");
    assert_eq!(wrapped.args[env_pos + 2], "--");
}

#[test]
fn barrier_privilege_plan_supports_sudo_run_as_and_rejects_unprivileged_uid_switch() {
    use cargo_tokio_tune::netns_runner::BarrierPrivilegePlan;

    let markers = PathBuf::from("/tmp/tokio-tune-markers-test");

    // 1. Same UID (non-root invoker dropping to self): 0700 direct, no setpriv.
    let same = BarrierPrivilegePlan::resolve(Some((1000, 1000)), Some((1000, 1000)), true).unwrap();
    assert_eq!(same.gate_dir_mode, 0o700);
    assert!(!same.world_readable_gate);
    assert_eq!(same.markers_drop_to, None);
    assert!(same.markers_mkdir_command(&markers).is_none());
    assert!(same.markers_rm_command(&markers).is_none());

    // 2. Root controller dropping to 1001:1001: gate 0755, markers 0700 via setpriv.
    let root_drop = BarrierPrivilegePlan::resolve(Some((0, 0)), Some((1001, 1001)), false).unwrap();
    assert_eq!(root_drop.gate_dir_mode, 0o755);
    assert!(root_drop.world_readable_gate);
    assert_eq!(root_drop.markers_drop_to, Some((1001, 1001)));
    assert_eq!(root_drop.markers_dir_mode, "700");
    assert!(!root_drop.use_sudo_for_markers);
    let root_mk = root_drop.markers_mkdir_command(&markers).unwrap();
    assert_eq!(root_mk.program, "setpriv");
    assert!(root_mk.args.windows(2).any(|w| w == ["-m", "700"]));

    // 3. Non-root controller with `--sudo --run-as 1001:1001`: gate 0755,
    //    markers 0711 via `sudo -n setpriv` so workload writes markers and
    //    non-root controller can `symlink_metadata` known marker filenames.
    let sudo_drop =
        BarrierPrivilegePlan::resolve(Some((1000, 1000)), Some((1001, 1001)), true).unwrap();
    assert_eq!(sudo_drop.gate_dir_mode, 0o755);
    assert!(sudo_drop.world_readable_gate);
    assert_eq!(sudo_drop.markers_drop_to, Some((1001, 1001)));
    assert_eq!(sudo_drop.markers_dir_mode, "711");
    assert!(sudo_drop.use_sudo_for_markers);
    let sudo_mk = sudo_drop.markers_mkdir_command(&markers).unwrap();
    assert_eq!(sudo_mk.program, "sudo");
    assert_eq!(sudo_mk.args[0], "-n");
    assert_eq!(sudo_mk.args[1], "setpriv");
    assert!(sudo_mk.args.windows(2).any(|w| w == ["--reuid", "1001"]));
    assert!(sudo_mk.args.windows(2).any(|w| w == ["-m", "711"]));
    let sudo_rm = sudo_drop.markers_rm_command(&markers).unwrap();
    assert_eq!(sudo_rm.program, "sudo");
    assert!(sudo_rm.args.windows(2).any(|w| w == ["rm", "-rf"]));

    // 4. Non-root controller attempting `--run-as 1001:1001` WITHOUT `--sudo`
    //    must fail closed before starting a trial.
    assert!(matches!(
        BarrierPrivilegePlan::resolve(Some((1000, 1000)), Some((1001, 1001)), false),
        Err(ProviderError::InvalidInput { .. })
    ));
}

#[test]
fn internal_lock_cli_roundtrip_and_conflict_reporting() {
    use cargo_tokio_tune::cli::run_with_args;

    let lock_dir = temp_dir("internal-lock-cli");
    let pid_s = std::process::id().to_string();
    let mut out = Vec::new();
    let mut err = Vec::new();

    // 1. Acquire lock via hidden `__internal-lock acquire`.
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-lock",
            "acquire",
            "--lock-dir",
            lock_dir.to_str().unwrap(),
            "--name",
            "priv0",
            "--run-id",
            "run-1",
            "--holder-pid",
            &pid_s,
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    assert!(lock_dir.join("priv0.lock").exists());

    // 2. Second acquire fails with Conflict and prints `LOCK_CONFLICT:` on stderr.
    err.clear();
    let dup = run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-lock",
            "acquire",
            "--lock-dir",
            lock_dir.to_str().unwrap(),
            "--name",
            "priv0",
            "--run-id",
            "run-2",
            "--holder-pid",
            &pid_s,
        ],
        &mut out,
        &mut err,
    );
    assert!(matches!(
        dup,
        Err(cargo_tokio_tune::cli::CliError::Provider(
            ProviderError::Conflict { .. }
        ))
    ));
    assert!(String::from_utf8_lossy(&err).contains("LOCK_CONFLICT:"));

    // 3. Verify passes for owning run-id and rejects mismatched run-id.
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-lock",
            "verify",
            "--lock-dir",
            lock_dir.to_str().unwrap(),
            "--name",
            "priv0",
            "--run-id",
            "run-1",
            "--holder-pid",
            &pid_s,
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    assert!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "__internal-lock",
                "verify",
                "--lock-dir",
                lock_dir.to_str().unwrap(),
                "--name",
                "priv0",
                "--run-id",
                "other-run",
                "--holder-pid",
                &pid_s,
            ],
            &mut out,
            &mut err,
        )
        .is_err()
    );

    // 4. Release cleans up lockfile cleanly.
    run_with_args(
        [
            "cargo-tokio-tune",
            "__internal-lock",
            "release",
            "--lock-dir",
            lock_dir.to_str().unwrap(),
            "--name",
            "priv0",
            "--run-id",
            "run-1",
            "--holder-pid",
            &pid_s,
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    assert!(!lock_dir.join("priv0.lock").exists());

    // 5. Validation & symlink/conflict edge cases.
    assert!(cargo_tokio_tune::netns_runner::validate_lock_name("").is_err());
    assert!(cargo_tokio_tune::netns_runner::validate_lock_name("../escape").is_err());
    assert!(
        cargo_tokio_tune::netns_runner::select_lock_dir(true).ends_with("tokio-tune-locks")
            || cargo_tokio_tune::netns_runner::select_lock_dir(true)
                .ends_with("tokio-tune-netns-locks")
    );
    assert!(
        run_with_args(
            [
                "cargo-tokio-tune",
                "__internal-lock",
                "acquire",
                "--lock-dir",
                lock_dir.to_str().unwrap(),
                "--name",
                "priv0",
                "--holder-pid",
                &pid_s,
            ],
            &mut out,
            &mut err,
        )
        .is_err(),
        "acquire without --run-id must fail"
    );
    #[cfg(unix)]
    {
        let sym_lock_dir = lock_dir.join("sym-lock-dir");
        std::os::unix::fs::symlink(&lock_dir, &sym_lock_dir).unwrap();
        assert!(
            cargo_tokio_tune::netns_runner::lock_file_acquire_direct(
                &sym_lock_dir,
                "priv0",
                "run-sym",
                std::process::id(),
            )
            .is_err(),
            "symlink lock_dir must be rejected"
        );
    }
    let _ = std::fs::remove_dir_all(&lock_dir);
}

#[cfg(unix)]
#[test]
fn trial_jsonl_output_pinned_with_nofollow_blocks_preexisting_and_mid_trial_symlinks() {
    use cargo_tokio_tune::cli::run_with_args;
    use cargo_tokio_tune::stats::{
        append_trial_jsonl_to_writer, open_trial_jsonl_append_nofollow, read_trials_jsonl,
    };

    let dir = temp_dir("out-nofollow");
    let victim = dir.join("victim.sh");
    std::fs::write(&victim, b"# untouched\n").unwrap();

    // 0. Non-regular path (directory) is rejected.
    assert!(open_trial_jsonl_append_nofollow(&dir).is_err());

    // 1. Pre-existing symlink at `--out` is rejected atomically via O_NOFOLLOW.
    let pre_link = dir.join("pre_link.jsonl");
    std::os::unix::fs::symlink(&victim, &pre_link).unwrap();
    assert!(open_trial_jsonl_append_nofollow(&pre_link).is_err());
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "# untouched\n");

    // 2. Mid-trial symlink swap after pinning descriptor writes ONLY to the
    //    original unlinked inode and never touches the symlink target.
    let out_path = dir.join("trials.jsonl");
    let mut pinned = open_trial_jsonl_append_nofollow(&out_path).unwrap();
    std::fs::remove_file(&out_path).unwrap();
    std::os::unix::fs::symlink(&victim, &out_path).unwrap();

    let eval = evaluate_trial_observation(
        &make_trial_spec(),
        &HostFingerprint::detect(),
        &make_clean_observation(),
    )
    .unwrap();
    append_trial_jsonl_to_writer(&mut pinned, &out_path, &eval.record).unwrap();
    drop(pinned);
    assert_eq!(
        std::fs::read_to_string(&victim).unwrap(),
        "# untouched\n",
        "symlink swap after pinning MUST NOT redirect writes to victim"
    );

    // 3. Normal non-symlink output appends and round-trips cleanly.
    let clean_path = dir.join("clean.jsonl");
    let mut clean_file = open_trial_jsonl_append_nofollow(&clean_path).unwrap();
    append_trial_jsonl_to_writer(&mut clean_file, &clean_path, &eval.record).unwrap();
    assert_eq!(read_trials_jsonl(&clean_path).unwrap().len(), 1);

    // 4. End-to-end CLI `run --out <symlink>` fails before launching workload.
    let cfg_path = dir.join("tokio-tune.toml");
    std::fs::write(&cfg_path, SAMPLE_HARNESS_TOML).unwrap();
    let cli_prefix = format!("o{:05x}", std::process::id() & 0xfffff);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let res = run_with_args(
        [
            "cargo-tokio-tune",
            "run",
            "--config",
            cfg_path.to_str().unwrap(),
            "--prefix",
            &cli_prefix,
            "--out",
            pre_link.to_str().unwrap(),
            "--rate",
            "100",
            "--duration",
            "1s",
            "--warmup",
            "0s",
        ],
        &mut out,
        &mut err,
    );
    assert!(
        res.is_err(),
        "CLI `run --out <symlink>` must fail immediately"
    );
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "# untouched\n");

    // 5. Symlinked ancestor directory (`results -> victim_dir`) is rejected
    //    both for direct children and nested non-existent subdirectories, and
    //    in `write_trials_jsonl` as well as `open_trial_jsonl_append_nofollow`.
    use cargo_tokio_tune::stats::write_trials_jsonl;
    let victim_dir = dir.join("victim_dir");
    std::fs::create_dir_all(&victim_dir).unwrap();
    let sym_results = dir.join("results");
    std::os::unix::fs::symlink(&victim_dir, &sym_results).unwrap();

    let via_sym = sym_results.join("pwn.jsonl");
    assert!(
        open_trial_jsonl_append_nofollow(&via_sym).is_err(),
        "symlink ancestor directory must be rejected"
    );
    assert!(!victim_dir.join("pwn.jsonl").exists());

    let nested_via_sym = sym_results.join("deep/nested/pwn.jsonl");
    assert!(
        open_trial_jsonl_append_nofollow(&nested_via_sym).is_err(),
        "nested path beneath symlink ancestor must fail without creating subdirectories"
    );
    assert!(!victim_dir.join("deep").exists());

    assert!(
        write_trials_jsonl(&via_sym, std::slice::from_ref(&eval.record)).is_err(),
        "write_trials_jsonl must also reject symlink ancestor directories"
    );
    assert!(!victim_dir.join("pwn.jsonl").exists());

    // Dangling symlink ancestor must also fail closed.
    let dangling_parent = dir.join("dangling_results");
    std::os::unix::fs::symlink(dir.join("does_not_exist"), &dangling_parent).unwrap();
    assert!(open_trial_jsonl_append_nofollow(&dangling_parent.join("out.jsonl")).is_err());

    // Invalid path endings (empty, trailing slash, `.`, `..`) fail closed.
    for bad in ["", ".", "..", "foo/", "foo/.", "foo/.."] {
        assert!(
            open_trial_jsonl_append_nofollow(Path::new(bad)).is_err(),
            "invalid output path `{bad}` must fail"
        );
    }

    // Legitimate nested non-symlink subdirectories are created and written cleanly.
    let nested_clean = dir.join("nested/sub/trials.jsonl");
    write_trials_jsonl(&nested_clean, std::slice::from_ref(&eval.record)).unwrap();
    assert_eq!(read_trials_jsonl(&nested_clean).unwrap().len(), 1);

    // 6. Search-only (`0111`) ancestor and write+search-only (`0300`) output
    //    directories succeed via `O_PATH | O_DIRECTORY | O_NOFOLLOW` without
    //    requiring directory read/list permission.
    use std::os::unix::fs::PermissionsExt;
    let trav_dir = dir.join("trav-0111");
    let wx_dir = trav_dir.join("out-0300");
    std::fs::create_dir_all(&wx_dir).unwrap();
    let wx_existing = wx_dir.join("existing.jsonl");
    std::fs::write(&wx_existing, b"").unwrap();
    std::fs::set_permissions(&wx_dir, std::fs::Permissions::from_mode(0o300)).unwrap();
    std::fs::set_permissions(&trav_dir, std::fs::Permissions::from_mode(0o111)).unwrap();

    let wx_write_res = write_trials_jsonl(&wx_existing, std::slice::from_ref(&eval.record));
    let wx_append_res = open_trial_jsonl_append_nofollow(&wx_dir.join("created.jsonl"));

    // Restore directory modes before asserting and cleaning up.
    std::fs::set_permissions(&trav_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&wx_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    wx_write_res.expect("write_trials_jsonl must succeed in 0300 dir under 0111 ancestor");
    assert_eq!(read_trials_jsonl(&wx_existing).unwrap().len(), 1);
    let mut created_f =
        wx_append_res.expect("open_trial_jsonl_append_nofollow must succeed in 0300 dir");
    append_trial_jsonl_to_writer(&mut created_f, &wx_dir.join("created.jsonl"), &eval.record)
        .unwrap();
    assert_eq!(
        read_trials_jsonl(&wx_dir.join("created.jsonl"))
            .unwrap()
            .len(),
        1
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn failing_sysctl_write_is_rolled_back_and_preserved_in_dirty_recovery_if_restore_fails() {
    use cargo_tokio_tune::netns_runner::recover_dirty_host_sysctls;

    let k68 = Version::new(6, 8, 0);
    let orig_udp_mem = "4096 8192 16384";
    let bad_udp_mem = "8192 invalid 32768";

    // Part A: failing vector-valued sysctl write immediately triggers rollback
    // for the attempted key itself (restoring `net.ipv4.udp_mem` to its original).
    let lock_dir_a = temp_dir("sysctl-partial-rollback-ok");
    let (runner_a, log_a) = MockRunner::with_responder(move |req| {
        let joined = req.args.join(" ");
        if joined == "-n net.ipv4.udp_mem" {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: format!("{orig_udp_mem}\n"),
                stderr: String::new(),
            });
        }
        if joined == format!("-w net.ipv4.udp_mem={bad_udp_mem}") {
            return Ok(ExecOutput {
                exit_code: 255,
                stdout: String::new(),
                stderr: "sysctl: setting key \"net.ipv4.udp_mem\": Invalid argument".to_owned(),
            });
        }
        Ok(ExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    });
    let entries = BTreeMap::from([("net.ipv4.udp_mem".to_owned(), bad_udp_mem.to_owned())]);
    assert!(
        SysctlTransaction::apply_with_lock_dir(
            &runner_a,
            false,
            "tt-server",
            Some(&k68),
            &entries,
            &lock_dir_a,
            false,
        )
        .is_err()
    );
    let cmds_a: Vec<String> = log_a.lock().unwrap().iter().map(cmd_str).collect();
    assert!(
        cmds_a
            .iter()
            .any(|c| c == &format!("sysctl -w net.ipv4.udp_mem={orig_udp_mem}")),
        "failing sysctl write must immediately attempt rollback of attempted key: {cmds_a:?}"
    );
    let _ = std::fs::remove_dir_all(&lock_dir_a);

    // Part B: simulate a real partial vector-valued write that mutates the first
    // element (`4096 -> 8192`) before failing, followed by a failed rollback
    // restore. Because readback (`8192 8192 16384`) differs from original
    // (`4096 8192 16384`), the dirty recovery record MUST be retained and block
    // subsequent baseline trials until recovery restores it.
    let lock_dir_b = temp_dir("sysctl-partial-rollback-dirty");
    let udp_mem_cur = Arc::new(Mutex::new(orig_udp_mem.to_owned()));
    let udp_mem_cb = Arc::clone(&udp_mem_cur);
    let (runner_b, _) = MockRunner::with_responder(move |req| {
        let joined = req.args.join(" ");
        if joined == "-n net.ipv4.udp_mem" {
            let cur = udp_mem_cb.lock().unwrap().clone();
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: format!("{cur}\n"),
                stderr: String::new(),
            });
        }
        if joined == format!("-w net.ipv4.udp_mem={bad_udp_mem}") {
            // Simulate kernel `do_proc_dointvec` mutating element 0 before erroring.
            *udp_mem_cb.lock().unwrap() = "8192 8192 16384".to_owned();
        }
        // Fail both the candidate write AND the rollback restore write.
        Ok(ExecOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "sysctl write failed".to_owned(),
        })
    });
    assert!(
        SysctlTransaction::apply_with_lock_dir(
            &runner_b,
            false,
            "tt-server",
            Some(&k68),
            &entries,
            &lock_dir_b,
            false,
        )
        .is_err()
    );

    // Subsequent baseline trial with the failing runner MUST fail closed (dirty
    // recovery cannot restore `net.ipv4.udp_mem`).
    assert!(
        SysctlTransaction::apply_with_lock_dir(
            &runner_b,
            false,
            "tt-server",
            Some(&k68),
            &BTreeMap::new(),
            &lock_dir_b,
            false,
        )
        .is_err()
    );

    // Once sysctl writes succeed again, recovery restores `net.ipv4.udp_mem` to
    // its saved original and clears the dirty record.
    let (ok_runner, ok_log) = MockRunner::ok_all();
    let recovered = recover_dirty_host_sysctls(&ok_runner, false, &lock_dir_b, false).unwrap();
    assert_eq!(recovered, 1);
    let ok_cmds: Vec<String> = ok_log.lock().unwrap().iter().map(cmd_str).collect();
    assert!(
        ok_cmds
            .iter()
            .any(|c| c == &format!("sysctl -w net.ipv4.udp_mem={orig_udp_mem}")),
        "dirty recovery must restore partially mutated host sysctl original: {ok_cmds:?}"
    );
    let _ = std::fs::remove_dir_all(&lock_dir_b);

    // Part C: readable, read-only host sysctl (`kernel.osrelease`) rejects both
    // candidate write and rollback restore, but readback proves its value never
    // changed. The transaction returns the write error WITHOUT retaining a dirty
    // record, so the next baseline trial succeeds cleanly.
    let lock_dir_c = temp_dir("sysctl-readonly-unchanged");
    let (ro_runner, _) = MockRunner::with_responder(|req| {
        let joined = req.args.join(" ");
        if joined == "-n kernel.osrelease" {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: "6.8.0-1018-azure\n".to_owned(),
                stderr: String::new(),
            });
        }
        Ok(ExecOutput {
            exit_code: 255,
            stdout: String::new(),
            stderr: "sysctl: permission denied on key \"kernel.osrelease\"".to_owned(),
        })
    });
    let ro_entries = BTreeMap::from([("kernel.osrelease".to_owned(), "9.9.9".to_owned())]);
    assert!(
        SysctlTransaction::apply_with_lock_dir(
            &ro_runner,
            false,
            "tt-server",
            Some(&k68),
            &ro_entries,
            &lock_dir_c,
            false,
        )
        .is_err()
    );
    assert!(
        cargo_tokio_tune::netns_runner::inspect_dirty_host_sysctls(&lock_dir_c)
            .unwrap()
            .is_empty(),
        "read-only unchanged host sysctl must NOT leave a dirty recovery record"
    );
    let baseline_after_ro = SysctlTransaction::apply_with_lock_dir(
        &ro_runner,
        false,
        "tt-server",
        Some(&k68),
        &BTreeMap::new(),
        &lock_dir_c,
        false,
    )
    .expect("subsequent baseline must succeed when read-only sysctl never changed");
    baseline_after_ro.restore().unwrap();
    let _ = std::fs::remove_dir_all(&lock_dir_c);

    // Part D: when readback fails after a failed restore, fail closed and keep
    // the dirty record; when `recover_dirty_host_sysctls` later encounters an
    // unwritable key whose readback matches its saved original, recovery clears
    // the key cleanly.
    let lock_dir_d = temp_dir("sysctl-readback-fail-closed");
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reads_cb = Arc::clone(&reads);
    let (fail_readback_runner, _) = MockRunner::with_responder(move |req| {
        let joined = req.args.join(" ");
        if joined == "-n kernel.osrelease" {
            let n = reads_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                // Initial pre-write snapshot succeeds.
                return Ok(ExecOutput {
                    exit_code: 0,
                    stdout: "6.8.0-1018-azure\n".to_owned(),
                    stderr: String::new(),
                });
            }
            // Post-failure readback fails -> must fail closed and retain dirty record!
            return Ok(ExecOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "sysctl readback failed".to_owned(),
            });
        }
        Ok(ExecOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "sysctl write failed".to_owned(),
        })
    });
    assert!(
        SysctlTransaction::apply_with_lock_dir(
            &fail_readback_runner,
            false,
            "tt-server",
            Some(&k68),
            &ro_entries,
            &lock_dir_d,
            false,
        )
        .is_err()
    );
    assert_eq!(
        cargo_tokio_tune::netns_runner::inspect_dirty_host_sysctls(&lock_dir_d)
            .unwrap()
            .get("kernel.osrelease")
            .map(String::as_str),
        Some("6.8.0-1018-azure"),
        "failed readback after failed restore must retain dirty record"
    );
    // Once readback works again (even if write stays EACCES), recovery clears it.
    assert_eq!(
        recover_dirty_host_sysctls(&ro_runner, false, &lock_dir_d, false).unwrap(),
        1
    );
    assert!(
        cargo_tokio_tune::netns_runner::inspect_dirty_host_sysctls(&lock_dir_d)
            .unwrap()
            .is_empty()
    );
    let _ = std::fs::remove_dir_all(&lock_dir_d);
}

#[test]
fn ipc_namespaced_sysctls_classify_as_host_scoped_and_serialize_exclusively() {
    let k68 = Version::new(6, 8, 0);

    // `kernel.shm_rmid_forced` is IPC-namespaced (NOT network-namespaced), so
    // `ip netns exec` does not isolate it; LocalNetns MUST treat it as Host.
    assert_eq!(
        classify_sysctl_scope("kernel.shm_rmid_forced", Some(&k68)),
        SysctlScope::Host
    );
    assert_eq!(
        classify_sysctl_scope("kernel.shm_rmid_forced", None),
        SysctlScope::Host
    );
    assert_eq!(
        classify_sysctl_scope("kernel.msgmni", Some(&k68)),
        SysctlScope::Host
    );
    // Network-namespaced `net.*` sysctls remain Netns on modern kernels.
    assert_eq!(
        classify_sysctl_scope("net.ipv4.tcp_notsent_lowat", Some(&k68)),
        SysctlScope::Netns
    );
    assert_eq!(
        classify_sysctl_scope("net.core.somaxconn", Some(&k68)),
        SysctlScope::Netns
    );

    // Applying `kernel.shm_rmid_forced` via `SysctlTransaction` MUST take the
    // exclusive host-sysctl lease and invoke global `sysctl` (never `ip netns exec`).
    let lock_dir = temp_dir("ipc-sysctl-host-lock");
    let (runner, calls) = MockRunner::with_responder(|req| {
        if req.program == "sysctl" && req.args.first().map(String::as_str) == Some("-n") {
            Ok(ExecOutput {
                exit_code: 0,
                stdout: "0\n".to_owned(),
                stderr: String::new(),
            })
        } else {
            Ok(ExecOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    });
    let mut sysctls = BTreeMap::new();
    sysctls.insert("kernel.shm_rmid_forced".to_owned(), "1".to_owned());

    let tx = SysctlTransaction::apply_with_lock_dir(
        &runner,
        false,
        "tt-server",
        Some(&k68),
        &sysctls,
        &lock_dir,
        false,
    )
    .unwrap();
    // An exclusive host-sysctl lease MUST block concurrent baseline trials!
    let concurrent = SysctlTransaction::apply_with_lock_dir(
        &runner,
        false,
        "tt2-server",
        Some(&k68),
        &BTreeMap::new(),
        &lock_dir,
        false,
    );
    assert!(
        matches!(concurrent, Err(ProviderError::Conflict { .. })),
        "exclusive host lease for IPC sysctl must block concurrent trials: {:?}",
        concurrent.err()
    );
    let recorded = calls.lock().unwrap().clone();
    assert!(
        recorded.iter().all(|c| c.program == "sysctl"),
        "IPC sysctl must run via global `sysctl`, never `ip netns exec`: {recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .any(|c| c.args == vec!["-w", "kernel.shm_rmid_forced=1"])
    );
    tx.restore().unwrap();
    let _ = std::fs::remove_dir_all(&lock_dir);
}

#[cfg(unix)]
#[test]
fn default_loadgen_bin_resolves_installed_sibling_and_honors_explicit_override() {
    use std::os::unix::fs::PermissionsExt;

    use cargo_tokio_tune::cli::run_with_args;
    use cargo_tokio_tune::netns_runner::{DEFAULT_LOADGEN_BIN, resolve_loadgen_bin_with_exe};

    let dir = temp_dir("loadgen-sibling");
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let cargo_exe = bin_dir.join("cargo-tokio-tune");
    let sibling_loadgen = bin_dir.join("tokio-tune-loadgen");
    std::fs::write(&cargo_exe, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&cargo_exe, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Without a sibling binary, default falls back to bare `tokio-tune-loadgen`.
    assert_eq!(
        resolve_loadgen_bin_with_exe(None, Some(&cargo_exe)),
        PathBuf::from(DEFAULT_LOADGEN_BIN)
    );

    // 2. Non-executable sibling file is ignored.
    std::fs::write(&sibling_loadgen, b"not executable").unwrap();
    std::fs::set_permissions(&sibling_loadgen, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        resolve_loadgen_bin_with_exe(None, Some(&cargo_exe)),
        PathBuf::from(DEFAULT_LOADGEN_BIN)
    );

    // 3. Executable sibling resolves to its canonical absolute path so the
    //    restricted wrapper PATH still launches `./bin/tokio-tune-loadgen`.
    std::fs::set_permissions(&sibling_loadgen, std::fs::Permissions::from_mode(0o755)).unwrap();
    let expected_abs = std::fs::canonicalize(&sibling_loadgen).unwrap();
    assert_eq!(
        resolve_loadgen_bin_with_exe(None, Some(&cargo_exe)),
        expected_abs
    );

    // 4. Symlinked `cargo-tokio-tune` in another dir still locates the sibling
    //    next to the canonical executable.
    let link_dir = dir.join("links");
    std::fs::create_dir_all(&link_dir).unwrap();
    let linked_exe = link_dir.join("cargo-tokio-tune");
    std::os::unix::fs::symlink(&cargo_exe, &linked_exe).unwrap();
    assert_eq!(
        resolve_loadgen_bin_with_exe(None, Some(&linked_exe)),
        expected_abs
    );

    // 5. Explicit `--loadgen-bin` is ALWAYS honored verbatim (both custom paths
    //    and explicit bare name).
    assert_eq!(
        resolve_loadgen_bin_with_exe(Some(Path::new("/opt/custom/loadgen")), Some(&cargo_exe)),
        PathBuf::from("/opt/custom/loadgen")
    );
    assert_eq!(
        resolve_loadgen_bin_with_exe(Some(Path::new("tokio-tune-loadgen")), Some(&cargo_exe)),
        PathBuf::from("tokio-tune-loadgen")
    );

    // 6. CLI `run --dry-run --loadgen-bin /opt/custom/loadgen` reflects explicit override.
    let cfg_path = dir.join("tokio-tune.toml");
    std::fs::write(&cfg_path, SAMPLE_HARNESS_TOML).unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "run",
            "--config",
            cfg_path.to_str().unwrap(),
            "--loadgen-bin",
            "/opt/custom/loadgen",
            "--dry-run",
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let plan: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(
        plan["loadgen_invocations"][0]["program"].as_str(),
        Some("/opt/custom/loadgen")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cleanup_stale_unix_socket_rejects_live_datagram_and_enforces_owned_inode() {
    use cargo_tokio_tune::netns_runner::{
        ProbeSocketCleanupGuard, cleanup_stale_unix_socket, cleanup_stale_unix_socket_for_workload,
    };
    use std::os::unix::net::{UnixDatagram, UnixListener};

    let dir = temp_dir("probe-dgram-inode");

    // 1. Live Unix DATAGRAM socket returns EPROTOTYPE on UnixStream::connect;
    //    cleanup MUST refuse to unlink it and leave the live socket intact!
    let dgram_path = dir.join("live.dgram.sock");
    let _dgram = UnixDatagram::bind(&dgram_path).unwrap();
    assert!(
        cleanup_stale_unix_socket(&dgram_path).is_err(),
        "live Unix datagram socket must NEVER be treated as stale"
    );
    assert!(
        dgram_path.exists(),
        "live Unix datagram socket must remain on disk"
    );

    // 2. Stale stream socket with mismatched expected UID is rejected.
    let stale_path = dir.join("stale.stream.sock");
    {
        let _listener = UnixListener::bind(&stale_path).unwrap();
    }
    assert!(
        cleanup_stale_unix_socket_for_workload(&stale_path, None, Some((65534, 65534)), false)
            .is_err()
    );
    assert!(stale_path.exists());

    // 3. ProbeSocketCleanupGuard without `record_created_socket()` does NOT
    //    remove a pre-existing socket on drop.
    {
        let _unrecorded = ProbeSocketCleanupGuard::new(Some(stale_path.clone()), None, false);
    }
    assert!(
        stale_path.exists(),
        "unrecorded ProbeSocketCleanupGuard must not unlink pre-existing socket"
    );

    // 4. ProbeSocketCleanupGuard with `record_created_socket()` refuses to
    //    unlink if the socket was replaced with a different inode.
    let mut swapped_guard = ProbeSocketCleanupGuard::new(Some(stale_path.clone()), None, false);
    swapped_guard.record_created_socket();
    let orig_inode = swapped_guard.owned_inode().expect("recorded inode");
    // Bind a distinct socket path BEFORE replacing `stale_path` so tmpfs/ext4
    // cannot immediately reuse the freed inode number.
    let replacement_tmp = dir.join("replacement.stream.sock");
    {
        let _replacement = UnixListener::bind(&replacement_tmp).unwrap();
    }
    std::fs::rename(&replacement_tmp, &stale_path).unwrap();
    {
        use std::os::unix::fs::MetadataExt;
        let new_meta = std::fs::symlink_metadata(&stale_path).unwrap();
        assert_ne!(
            (new_meta.dev(), new_meta.ino()),
            orig_inode,
            "replacement socket must have a distinct inode"
        );
    }
    drop(swapped_guard);
    assert!(
        stale_path.exists(),
        "guard must not unlink socket whose inode changed from {orig_inode:?}"
    );

    // 5. ProbeSocketCleanupGuard with matching recorded inode removes stale
    //    stream socket cleanly on drop.
    {
        let mut owned_guard = ProbeSocketCleanupGuard::new(Some(stale_path.clone()), None, false);
        owned_guard.record_created_socket();
        assert!(owned_guard.owned_inode().is_some());
    }
    assert!(
        !stale_path.exists(),
        "guard must remove owned stale stream socket with matching inode on drop"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trial_evaluation_discards_byte_capped_and_zero_measurement_runs_without_retrying() {
    let spec = make_trial_spec();
    let fp = HostFingerprint::detect();

    // 1. Exact reproducer: byte cap hit during warmup (valid qdisc traffic,
    //    stopped_by_byte_cap=true, active_measure_duration_ms=0, scheduled=0, error_rate=0.0).
    let mut cap_warmup = make_clean_observation();
    cap_warmup.loadgen_reports = vec![LoadgenSummaryReport {
        target_rate_rps: 1000.0,
        configured_duration_ms: Some(5_000),
        active_measure_duration_ms: Some(0),
        warmup_requests: 50,
        stopped_by_byte_cap: true,
        aggregate: LoadgenAggregateMetrics {
            scheduled: 0,
            ok: 0,
            goodput_rps: 0.0,
            error_rate: 0.0,
            latency: LoadgenLatencySummary {
                p50_ns: 0,
                p90_ns: 0,
                p95_ns: 0,
                p99_ns: 0,
                p999_ns: 0,
                max_ns: 0,
            },
            latency_histogram: None,
        },
        telemetry: LoadgenTelemetrySummary {
            cpu_available: true,
            cpu_saturation_ratio: Some(0.10),
            saturated: false,
            saturation_reasons: Vec::new(),
        },
    }];

    let eval = evaluate_trial_observation(&spec, &fp, &cap_warmup).unwrap();
    assert!(!eval.retryable, "byte-capped stop must not be retried");
    match &eval.record.status {
        TrialStatus::Discarded { reason } => {
            assert!(
                reason.contains("stopped_by_byte_cap"),
                "expected byte-cap reason, got: {reason}"
            );
            assert!(
                reason.contains("0ms"),
                "expected zero active duration reason, got: {reason}"
            );
            assert!(
                reason.contains("0 requests"),
                "expected zero scheduled reason, got: {reason}"
            );
        }
        other => panic!("expected Discarded for warmup byte-cap stop, got {other:?}"),
    }

    // run_trial_attempts_with_retries must stop after 1 attempt without burning egress on retries.
    let mut calls = 0usize;
    let outcome = run_trial_attempts_with_retries(3, |_| {
        calls += 1;
        evaluate_trial_observation(&spec, &fp, &cap_warmup)
    })
    .unwrap();
    assert_eq!(calls, 1, "must not retry a non-retryable byte-cap discard");
    assert_eq!(outcome.attempts.len(), 1);
    assert!(matches!(
        outcome.record.status,
        TrialStatus::Discarded { .. }
    ));

    // 2. Mid-measurement byte cap stop (scheduled > 0, active_measure_duration_ms > 0) -> Discarded.
    let mut mid_cap = make_clean_observation();
    mid_cap.loadgen_reports[0].stopped_by_byte_cap = true;
    mid_cap.loadgen_reports[0].active_measure_duration_ms = Some(400);
    let mid_eval = evaluate_trial_observation(&spec, &fp, &mid_cap).unwrap();
    assert!(!mid_eval.retryable);
    assert!(matches!(
        mid_eval.record.status,
        TrialStatus::Discarded { ref reason } if reason.contains("stopped_by_byte_cap")
    ));

    // 3. Zero scheduled requests without byte cap -> Discarded (retryable).
    let mut zero_sched = make_clean_observation();
    zero_sched.loadgen_reports[0].aggregate.scheduled = 0;
    zero_sched.loadgen_reports[0].aggregate.ok = 0;
    zero_sched.loadgen_reports[0].active_measure_duration_ms = Some(0);
    let zero_eval = evaluate_trial_observation(&spec, &fp, &zero_sched).unwrap();
    assert!(zero_eval.retryable);
    assert!(matches!(
        zero_eval.record.status,
        TrialStatus::Discarded { ref reason } if reason.contains("0ms") && reason.contains("0 requests")
    ));
}

#[test]
fn local_netns_prefix_ownership_lock_prevents_clobber_and_rolls_back_only_created_resources() {
    let lock_dir = temp_dir("locks-ownership");
    let lan = default_scenarios().remove(0);

    // 1. First run acquires ownership of default prefix `tt`.
    let (mock_a, log_a) = MockRunner::ok_all();
    let prov_a = LocalNetns::with_runner(
        LocalNetnsConfig {
            lock_dir: lock_dir.clone(),
            ..LocalNetnsConfig::default()
        },
        mock_a,
    )
    .unwrap();
    let topo_a = TopologySpec::new("run-a", vec![0], vec![1], lan.clone());
    prov_a.provision(&topo_a).unwrap();
    // Provisioning must NOT blindly run upfront `ip link del` / `ip netns del`.
    let a_cmds: Vec<String> = log_a.lock().unwrap().iter().map(cmd_str).collect();
    assert!(
        !a_cmds.iter().any(|c| c.contains(" del ")),
        "provision must not blindly delete existing namespaces/devices up front: {a_cmds:?}"
    );

    // 2. Second concurrent run on the SAME prefix `tt` with distinct run_id fails with Conflict
    //    and runs ZERO ip/tc commands (preserving run-a's live topology).
    let (mock_b, log_b) = MockRunner::ok_all();
    let prov_b = LocalNetns::with_runner(
        LocalNetnsConfig {
            lock_dir: lock_dir.clone(),
            ..LocalNetnsConfig::default()
        },
        mock_b,
    )
    .unwrap();
    let topo_b = TopologySpec::new("run-b", vec![0], vec![1], lan.clone());
    let conflict = prov_b.provision(&topo_b).unwrap_err();
    assert!(
        matches!(conflict, ProviderError::Conflict { ref resource, .. } if resource == "tt"),
        "expected Conflict on prefix tt, got {conflict:?}"
    );
    assert!(
        log_b.lock().unwrap().is_empty(),
        "conflicting second provision must not execute any ip/tc command"
    );

    // Second run also cannot tear down run-a's live prefix.
    assert!(matches!(
        prov_b.teardown("run-b"),
        Err(ProviderError::Conflict { .. })
    ));
    assert!(matches!(
        prov_b.teardown_prefix("tt"),
        Err(ProviderError::Conflict { .. })
    ));
    assert!(log_b.lock().unwrap().is_empty());

    // Owner run-a tears down cleanly and releases the lockfile.
    prov_a.teardown("run-a").unwrap();
    assert!(!lock_dir.join("tt.lock").exists());

    // 3. Partial rollback: if `ip netns add tt-path` fails because `tt-path` already existed,
    //    rollback deletes ONLY `tt-client` (created by this attempt) and leaves `tt-path`/`tt-server` alone.
    let (mock_partial, log_partial) = MockRunner::with_responder(|req| {
        if cmd_str(req) == "ip netns add tt-path" {
            return Ok(ExecOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "Cannot create namespace file \"/run/netns/tt-path\": File exists"
                    .to_owned(),
            });
        }
        Ok(ExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    });
    let prov_partial = LocalNetns::with_runner(
        LocalNetnsConfig {
            lock_dir: lock_dir.clone(),
            ..LocalNetnsConfig::default()
        },
        mock_partial,
    )
    .unwrap();
    let topo_p = TopologySpec::new("run-partial", vec![0], vec![1], lan.clone());
    assert!(prov_partial.provision(&topo_p).is_err());
    let partial_cmds: Vec<String> = log_partial.lock().unwrap().iter().map(cmd_str).collect();
    assert_eq!(
        partial_cmds,
        vec![
            "ip netns add tt-client",
            "ip netns add tt-path",
            "ip netns del tt-client",
        ],
        "rollback must delete ONLY the namespace created by this attempt"
    );
    assert!(
        !lock_dir.join("tt.lock").exists(),
        "failed provision must release its prefix lock"
    );

    // 4. Partial rollback on 2nd veth pair creation deletes ONLY the 1st root veth + 3 created namespaces.
    let (mock_veth, log_veth) = MockRunner::with_responder(|req| {
        if cmd_str(req).starts_with("ip link add tt-s ") {
            return Ok(ExecOutput {
                exit_code: 2,
                stdout: String::new(),
                stderr: "RTNETLINK answers: File exists".to_owned(),
            });
        }
        Ok(ExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    });
    let prov_veth = LocalNetns::with_runner(
        LocalNetnsConfig {
            lock_dir: lock_dir.clone(),
            ..LocalNetnsConfig::default()
        },
        mock_veth,
    )
    .unwrap();
    let topo_v = TopologySpec::new("run-veth", vec![0], vec![1], lan.clone());
    assert!(prov_veth.provision(&topo_v).is_err());
    let veth_cmds: Vec<String> = log_veth.lock().unwrap().iter().map(cmd_str).collect();
    let dels: Vec<&String> = veth_cmds.iter().filter(|c| c.contains(" del ")).collect();
    assert_eq!(
        dels,
        vec![
            &"ip link del tt-c".to_owned(),
            &"ip netns del tt-client".to_owned(),
            &"ip netns del tt-path".to_owned(),
            &"ip netns del tt-server".to_owned(),
        ]
    );

    // 5. Stale lockfile from a provably dead PID is cleanly reclaimed on Linux.
    #[cfg(target_os = "linux")]
    {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let dead_pid = child.id();
        let _ = child.wait();
        let stale_json = serde_json::json!({
            "prefix": "tt",
            "run_id": "crashed-run",
            "pid": dead_pid,
            "proc_start_ticks": 1u64
        });
        std::fs::write(lock_dir.join("tt.lock"), stale_json.to_string()).unwrap();

        let (mock_reclaim, _) = MockRunner::ok_all();
        let prov_reclaim = LocalNetns::with_runner(
            LocalNetnsConfig {
                lock_dir: lock_dir.clone(),
                ..LocalNetnsConfig::default()
            },
            mock_reclaim,
        )
        .unwrap();
        let topo_r = TopologySpec::new("run-reclaim", vec![0], vec![1], lan);
        prov_reclaim
            .provision(&topo_r)
            .expect("stale dead-PID lockfile should be reclaimed");
        prov_reclaim.teardown("run-reclaim").unwrap();
    }

    // 6. Verify /proc/<pid>/stat parser handles spaces and parentheses inside comm.
    let sample_stat =
        "1234 (my (weird) proc) S 1 1234 1234 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 1 0 987654 100 10";
    assert_eq!(
        parse_proc_stat_state_and_start_ticks(sample_stat),
        Some(('S', 987_654))
    );

    let _ = std::fs::remove_dir_all(&lock_dir);
}

#[test]
fn configured_probe_read_failure_discards_trial_with_original_diagnostic() {
    let spec = make_trial_spec();
    let fp = HostFingerprint::detect();

    // 1. Both before and after configured probe reads failed, while `/proc/net`
    //    fallback counters are clean -> MUST discard with both diagnostics, NEVER
    //    silently degrade to no-probe `/proc/net` fallback.
    let mut both_fail = make_clean_observation();
    both_fail.probe = ProbeObservation::configured(
        Err("failed to fetch probe snapshot before: No such file or directory".to_owned()),
        Err("failed to fetch probe snapshot after: Connection refused".to_owned()),
    );
    let eval_both = evaluate_trial_observation(&spec, &fp, &both_fail).unwrap();
    assert!(eval_both.record.server_cpu_secs.is_none());
    match &eval_both.record.status {
        TrialStatus::Discarded { reason } => {
            assert!(
                reason.contains("No such file or directory"),
                "missing before error diagnostic: {reason}"
            );
            assert!(
                reason.contains("Connection refused"),
                "missing after error diagnostic: {reason}"
            );
        }
        other => {
            panic!("expected Discarded when configured probe failed both reads, got {other:?}")
        }
    }

    // 2. Before failed, after succeeded -> Discarded preserving before diagnostic.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let probe = Probe::new(rt.handle().clone());
    let snap = probe.snapshot();
    let mut before_fail = make_clean_observation();
    before_fail.probe =
        ProbeObservation::configured(Err("probe socket permission denied".to_owned()), Ok(snap));
    let eval_before = evaluate_trial_observation(&spec, &fp, &before_fail).unwrap();
    assert!(matches!(
        eval_before.record.status,
        TrialStatus::Discarded { ref reason }
            if reason.contains("configured in-process probe failed before trial")
                && reason.contains("probe socket permission denied")
    ));
}

#[test]
fn quinn_server_name_config_and_extract_target_host() {
    assert_eq!(
        extract_target_host("10.200.2.2:4433").as_deref(),
        Some("10.200.2.2")
    );
    assert_eq!(
        extract_target_host("[fd00::2]:4433").as_deref(),
        Some("fd00::2")
    );
    assert_eq!(
        extract_target_host("api.internal:4433").as_deref(),
        Some("api.internal")
    );
    assert_eq!(
        extract_target_host("https://svc.example.com:8443/v1").as_deref(),
        Some("svc.example.com")
    );
    assert_eq!(extract_target_host("   "), None);

    // Explicit `server_name` in TOML config parses and overrides target-derived name.
    let toml_with_sn = r#"
[target]
run = "/bin/echo target"
ready = { tcp = "10.200.2.2:8080" }

[[workload]]
name = "quic"
driver = "quinn"
target = "10.200.2.2:4433"
server_name = "quic.internal"

[[scenario]]
name = "lan"
netem = {}

[slo]
p99 = "200ms"
max_error_rate = "0.1%"
"#;
    let harness = HarnessConfig::from_toml_str(toml_with_sn).unwrap();
    assert_eq!(
        harness.workloads[0].server_name.as_deref(),
        Some("quic.internal")
    );
    let explicit_args = build_loadgen_args(
        &harness.workloads[0],
        100.0,
        Duration::from_secs(5),
        Duration::ZERO,
        DEFAULT_SERVER_IP,
        Some(Path::new("/tmp/ca.pem")),
        None,
    )
    .unwrap();
    assert!(
        explicit_args
            .windows(2)
            .any(|w| w == ["--server-name", "quic.internal"])
    );

    // Omitted `server_name` derives from explicit IP target (`10.200.2.2:4433` -> `10.200.2.2`).
    let mut derived_w = harness.workloads[0].clone();
    derived_w.server_name = None;
    let derived_args = build_loadgen_args(
        &derived_w,
        100.0,
        Duration::from_secs(5),
        Duration::ZERO,
        "10.0.0.99",
        Some(Path::new("/tmp/ca.pem")),
        None,
    )
    .unwrap();
    assert!(
        derived_args
            .windows(2)
            .any(|w| w == ["--server-name", "10.200.2.2"])
    );

    // Whitespace or empty `server_name` fails config validation.
    let bad_sn = toml_with_sn.replace("quic.internal", "bad name");
    assert!(HarnessConfig::from_toml_str(&bad_sn).is_err());
    let empty_sn = toml_with_sn.replace("quic.internal", "   ");
    assert!(HarnessConfig::from_toml_str(&empty_sn).is_err());
}

#[test]
fn https_ready_probe_rejected_immediately_before_provision_or_spawn() {
    use cargo_tokio_tune::netns_runner::run_local_netns_trial;
    use cargo_tokio_tune::provider::ProvisionedNodes;

    let https_probe = ReadyProbe::Http("https://10.200.2.2:8443/healthz".to_owned());
    assert!(matches!(
        validate_supported_ready_probe(&https_probe),
        Err(ProviderError::Unsupported { .. })
    ));
    assert!(
        validate_supported_ready_probe(&ReadyProbe::Http(
            "http://10.200.2.2:8080/healthz".to_owned()
        ))
        .is_ok()
    );

    let https_toml = r#"
[target]
run = "/bin/sleep 60"
ready = { http = "https://10.200.2.2:8443/healthz" }
ready_timeout = "30s"

[[workload]]
name = "http"
driver = "http1"

[[scenario]]
name = "lan"
netem = {}

[slo]
p99 = "200ms"
max_error_rate = "0.1%"
"#;
    let harness = HarnessConfig::from_toml_str(https_toml).unwrap();
    let provider = LocalNetns::new(LocalNetnsConfig::default()).unwrap();
    let nodes = ProvisionedNodes {
        run_id: "r-https".to_owned(),
        server: NodeHandle {
            id: "tt-server".to_owned(),
            role: NodeRole::Server,
            address: DEFAULT_SERVER_IP.to_owned(),
            namespace: Some("tt-server".to_owned()),
            interface: Some("tt-s".to_owned()),
            allowed_cpus: vec![0],
            metadata: BTreeMap::from([("prefix".to_owned(), "tt".to_owned())]),
        },
        clients: vec![NodeHandle {
            id: "tt-client".to_owned(),
            role: NodeRole::Client,
            address: DEFAULT_CLIENT_IP.to_owned(),
            namespace: Some("tt-client".to_owned()),
            interface: Some("tt-c".to_owned()),
            allowed_cpus: vec![1],
            metadata: BTreeMap::from([("prefix".to_owned(), "tt".to_owned())]),
        }],
        router: None,
    };
    let mut spec = make_trial_spec();
    spec.scenario_name = "lan".to_owned();

    // 1. Direct `run_local_netns_trial` fails immediately with `Unsupported` (not after 30s timeout).
    let start = std::time::Instant::now();
    let err = run_local_netns_trial(&provider, &harness, &nodes, &spec).unwrap_err();
    assert!(
        matches!(err, ProviderError::Unsupported { .. }),
        "expected Unsupported for https:// ready probe, got {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "must reject unsupported https:// ready probe immediately, took {:?}",
        start.elapsed()
    );

    // 2. CLI `cargo tokio-tune run` rejects `https://` ready probe before provisioning or dry-run.
    let dir = temp_dir("https-ready-cli");
    let cfg_path = dir.join("tokio-tune.toml");
    std::fs::write(&cfg_path, https_toml).unwrap();
    let mut out = Vec::new();
    let mut err_buf = Vec::new();
    let cli_err = run_with_args(
        [
            "cargo-tokio-tune",
            "run",
            "--config",
            cfg_path.to_str().unwrap(),
            "--provision",
        ],
        &mut out,
        &mut err_buf,
    )
    .unwrap_err();
    assert!(
        cli_err.to_string().contains("plaintext `http://`"),
        "expected clear https:// rejection before provision, got: {cli_err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// 8. Privileged Linux 3-netns integration test against `examples/ref-server`
// ============================================================================

/// Live 3-namespace (`client` <-> `path` <-> `server`) integration test running
/// both `lan` and `cross_region` trials against `examples/ref-server` and
/// `tokio-tune-loadgen`.
///
/// Run on a Linux host with `CAP_NET_ADMIN` / passwordless sudo after building
/// `ref-server` and `tokio-tune-loadgen`:
/// ```sh
/// cargo build -p tokio-tune-ref-server -p tokio-tune-loadgen -p cargo-tokio-tune
/// cargo test -p cargo-tokio-tune --test local_netns_runner -- --ignored --nocapture
/// ```
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Linux CAP_NET_ADMIN / root privileges for ip netns + tc netem"]
fn privileged_linux_netns_lan_and_cross_region_ref_server_trials() {
    use cargo_tokio_tune::netns_runner::{
        WorkloadPrivilegePolicy, build_workload_helper_request, detect_current_uid_gid,
        detect_sudo_uid_gid, resolve_workload_uid_gid_for_mode, run_local_netns_trial,
    };

    let cargo_bin = PathBuf::from(env!("CARGO_BIN_EXE_cargo-tokio-tune"));
    let target_dir = cargo_bin
        .parent()
        .expect("cargo-tokio-tune binary has parent target dir");
    let ref_server_bin = target_dir.join("ref-server");
    let loadgen_bin = target_dir.join("tokio-tune-loadgen");
    assert!(
        ref_server_bin.exists(),
        "build ref-server first: `cargo build -p tokio-tune-ref-server`"
    );
    assert!(
        loadgen_bin.exists(),
        "build tokio-tune-loadgen first: `cargo build -p tokio-tune-loadgen`"
    );

    let use_sudo = std::env::var("TOKIO_TUNE_TEST_SUDO")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    // Keep controller artifacts in `controller_dir` and give the isolated
    // workload identity (e.g. `65534:65534` under `TOKIO_TUNE_TEST_SUDO=1`, or
    // `SUDO_UID` under `sudo`) its own private writable `workload_dir` (`0711`)
    // for `ca.pem` and `probe.sock`.
    let controller_dir = temp_dir("live-netns-ctrl");
    let workload_dir = std::env::temp_dir().join(format!(
        "tokio-tune-live-netns-wl-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let current_uid_gid = detect_current_uid_gid();
    let workload_drop_to = resolve_workload_uid_gid_for_mode(
        WorkloadPrivilegePolicy::DropToInvoker,
        current_uid_gid,
        detect_sudo_uid_gid(),
        use_sudo,
    )
    .expect("resolve workload identity for live netns test");
    let mkdir_req = build_workload_helper_request(
        "mkdir",
        vec![
            "-m".to_owned(),
            "711".to_owned(),
            "--".to_owned(),
            workload_dir.display().to_string(),
        ],
        current_uid_gid,
        workload_drop_to,
        use_sudo,
    )
    .expect("build workload fixture mkdir request");
    let mkdir_out = SystemCommandRunner
        .run(&mkdir_req)
        .expect("create workload fixture dir");
    assert!(
        mkdir_out.is_success(),
        "failed to create workload fixture dir `{}`: {}",
        workload_dir.display(),
        mkdir_out.stderr
    );

    let probe_sock = workload_dir.join("probe.sock");
    let ca_cert = workload_dir.join("ca.pem");

    let allowed = detect_host_allowed_cpus();
    let (server_cpus, client_cpus) = cargo_tokio_tune::harness_config::CpuAllocation::Half
        .partition_for_allowed_cpus(&allowed)
        .expect("need >= 2 CPUs for live 3-netns test");

    let cfg_toml = format!(
        r#"
[target]
run = "{ref_server} --quic {srv_ip}:4433 --grpc {srv_ip}:50051 --http {srv_ip}:8080 --probe-unix {probe} --write-ca-cert {ca} --tls-san {srv_ip}"
ready = {{ http = "http://{srv_ip}:8080/healthz" }}
probe_socket = "{probe}"
ready_timeout = "15s"

[[workload]]
name = "http"
driver = "http1"
weight = 1
target = "{srv_ip}:8080"
payload = "1KiB"
connections = 4
method = "POST"
path = "/echo"

[[workload]]
name = "quic"
driver = "quinn"
weight = 1
target = "{srv_ip}:4433"
payload = "1KiB"
connections = 2
streams_per_conn = 4

[[scenario]]
name = "lan"
netem = {{}}

[[scenario]]
name = "cross_region"
netem = {{ delay = "40ms", jitter = "2ms", loss = "0.05%", rate = "1gbit", limit = 20000 }}

[slo]
p99 = "500ms"
max_error_rate = "5%"
"#,
        ref_server = ref_server_bin.display(),
        srv_ip = DEFAULT_SERVER_IP,
        probe = probe_sock.display(),
        ca = ca_cert.display(),
    );
    let harness = HarnessConfig::from_toml_str(&cfg_toml).unwrap();

    let prefix = "ttit";
    let provider = LocalNetns::new(LocalNetnsConfig {
        prefix: prefix.to_owned(),
        mtu: 1500,
        use_sudo,
        default_qdisc: "fq".to_owned(),
        ..LocalNetnsConfig::default()
    })
    .unwrap();

    let mut topo = TopologySpec::new(
        "live-it",
        server_cpus,
        client_cpus,
        harness.scenarios[0].clone(),
    );
    topo.prefix = prefix.to_owned();

    let nodes = provider
        .provision(&topo)
        .expect("provision 3-netns topology");

    let run_result = (|| -> Result<(), ProviderError> {
        for scen_name in ["lan", "cross_region"] {
            let spec = TrialExecutionSpec {
                run_id: "live-it".to_owned(),
                shard_id: "local-0".to_owned(),
                candidate_id: "baseline".to_owned(),
                is_baseline: true,
                profile_path: None,
                scenario_name: scen_name.to_owned(),
                regime: Regime::Moderate,
                offered_rps: 50.0,
                duration: Duration::from_secs(2),
                warmup: Duration::from_millis(500),
                pair_index: None,
                ab_order: None,
                qdisc: "fq".to_owned(),
                sysctls: BTreeMap::from([(
                    "net.ipv4.tcp_notsent_lowat".to_owned(),
                    "131072".to_owned(),
                )]),
                knobs: BTreeMap::new(),
                loadgen_bin: Some(loadgen_bin.clone()),
                quinn_ca_cert: Some(ca_cert.clone()),
                max_bytes: None,
                probe_ready_helper: Some(cargo_bin.clone()),
                contamination: ContaminationThresholds {
                    max_steal_ratio: 0.20,
                    max_loadgen_cpu_utilization: 0.95,
                },
                max_retries: 1,
            };
            let outcome = run_local_netns_trial(&provider, &harness, &nodes, &spec)?;
            assert_eq!(
                outcome.record.status,
                TrialStatus::Valid,
                "scenario `{scen_name}` trial discarded: {:?}",
                outcome.record.status
            );
            assert!(outcome.server_qdisc.as_ref().unwrap().ok);
            assert!(outcome.client_qdisc.as_ref().unwrap().ok);
            assert!(outcome.server_cross_check.as_ref().unwrap().is_ok());
            assert!(outcome.client_cross_check.as_ref().unwrap().is_ok());
            assert!(outcome.record.completed_requests > 0);
        }
        Ok(())
    })();

    let _ = provider.teardown("live-it");
    if let Ok(rm_req) = build_workload_helper_request(
        "rm",
        vec![
            "-rf".to_owned(),
            "--".to_owned(),
            workload_dir.display().to_string(),
        ],
        current_uid_gid,
        workload_drop_to,
        use_sudo,
    ) {
        let _ = SystemCommandRunner.run(&rm_req);
    }
    let _ = std::fs::remove_dir_all(&controller_dir);
    run_result.expect("live lan and cross_region trials should succeed");
}
