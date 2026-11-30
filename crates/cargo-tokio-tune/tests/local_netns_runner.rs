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
    DEFAULT_PATH_SERVER_IP, DEFAULT_SERVER_IP, LoadgenAggregateMetrics, LoadgenLatencySummary,
    LoadgenSummaryReport, LoadgenTelemetrySummary, LocalNetns, LocalNetnsConfig,
    NetnsTopologyNames, ProcStatCpuDelta, ProcStatCpuSnapshot, SysctlScope, SysctlTransaction,
    TrialAttemptObservation, TrialExecutionSpec, aggregate_loadgen_reports, allocate_byte_budget,
    build_loadgen_args, build_netem_tc_args, classify_sysctl_scope, detect_host_allowed_cpus,
    evaluate_contamination, evaluate_trial_observation, find_root_qdisc,
    parse_cpus_allowed_list_from_status, parse_proc_stat_cpu, parse_tc_qdisc_stats,
    probe_ready_once, read_host_proc_stat_cpu, run_trial_attempts_with_retries,
    split_qdisc_and_sysctls, validate_netns_name, validate_qdisc_name, validate_sysctl_key,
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
        loadgen_bin: PathBuf::from("tokio-tune-loadgen"),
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
        probe_before: None,
        probe_after: None,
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
    let (mock, log) = MockRunner::ok_all();
    let provider = LocalNetns::with_runner(
        LocalNetnsConfig {
            prefix: "tt".to_owned(),
            mtu: 1500,
            use_sudo: false,
            default_qdisc: DEFAULT_ENDPOINT_QDISC.to_owned(),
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
}

#[test]
fn local_netns_provision_rollback_and_sch_netem_hint() {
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
    let provider = LocalNetns::with_runner(LocalNetnsConfig::default(), mock).unwrap();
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
}

#[test]
fn local_netns_apply_scenario_unimpaired_and_teardown_errors() {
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
    let p_benign = LocalNetns::with_runner(LocalNetnsConfig::default(), mock_benign).unwrap();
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
}

#[test]
fn local_netns_wrap_node_exec_sudo_env_forwarding_and_provider_methods() {
    let (mock, log) = MockRunner::ok_all();
    let provider = LocalNetns::with_runner(
        LocalNetnsConfig {
            use_sudo: true,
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
    assert_eq!(
        wrapped.args,
        vec![
            "-n",
            "ip",
            "netns",
            "exec",
            "tt-server",
            "taskset",
            "-c",
            "0,1",
            "env",
            "--",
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
    let tx = SysctlTransaction::apply(&mock, false, "tt-server", Some(&k68), &entries).unwrap();
    assert_eq!(
        tx.applied_keys(),
        vec![
            "net.core.rmem_max",
            "net.ipv4.tcp_notsent_lowat",
            "net.ipv4.tcp_rmem",
        ]
    );
    tx.restore().unwrap();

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
        let _tx =
            SysctlTransaction::apply(&mock_drop, false, "tt-server", Some(&k68), &entries).unwrap();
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
    assert!(SysctlTransaction::apply(&mock_rb, false, "tt-server", Some(&k68), &entries).is_err());
    let rb_cmds: Vec<String> = log_rb.lock().unwrap().iter().map(cmd_str).collect();
    assert_eq!(rb_cmds.last().unwrap(), "sysctl -w net.core.rmem_max=100");

    // 3. Restore failure attempts EVERY remaining key before returning error
    let (mock_rf, log_rf) = MockRunner::with_responder(|req| {
        let joined = req.args.join(" ");
        if joined.contains("-n ") {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: "100\n".to_owned(),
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
        Ok(ExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    });
    let tx = SysctlTransaction::apply(&mock_rf, false, "tt-server", Some(&k68), &entries).unwrap();
    let err = tx.restore().unwrap_err();
    assert!(err.to_string().contains("failed to restore 2 sysctl(s)"));
    let rf_cmds: Vec<String> = log_rf.lock().unwrap().iter().map(cmd_str).collect();
    assert_eq!(
        rf_cmds.iter().filter(|c| c.contains("=100")).count(),
        2,
        "must attempt every key during restore"
    );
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
    assert!(q_args.windows(2).any(|w| w == ["--ca-cert", "/tmp/ca.pem"]));
    assert!(q_args.windows(2).any(|w| w == ["--max-bytes", "1000000"]));

    let grpc_w = WorkloadSpec {
        name: "g".to_owned(),
        driver: WorkloadDriver::Grpc,
        weight: 1.0,
        target: None,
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
    let r1 = make_clean_loadgen_report(600.0, Some(0.20));
    let mut r2 = make_clean_loadgen_report(400.0, Some(0.30));
    r2.aggregate.scheduled = 500;
    r2.aggregate.ok = 450;
    r2.aggregate.latency.p99_ns = 11_000_000;
    r2.telemetry.saturated = true;
    r2.telemetry.saturation_reasons.push("lag".to_owned());

    let single = aggregate_loadgen_reports(std::slice::from_ref(&r1)).unwrap();
    assert_eq!(single.goodput_rps, 600.0);
    assert_eq!(single.cpu_saturation_ratio, Some(0.20));

    let multi = aggregate_loadgen_reports(&[r1, r2]).unwrap();
    assert!((multi.goodput_rps - 1000.0).abs() < 1e-9);
    assert_eq!(multi.completed_requests, 1450);
    assert!((multi.error_rate - (50.0 / 1500.0)).abs() < 1e-9);
    assert_eq!(multi.latency.p99_ns, 11_000_000);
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
    probe_obs.probe_before = Some(pb.clone());
    probe_obs.probe_after = Some(pa.clone());
    let probe_eval = evaluate_trial_observation(&spec, &fp, &probe_obs).unwrap();
    assert_eq!(probe_eval.record.status, TrialStatus::Valid);
    #[cfg(target_os = "linux")]
    assert!(probe_eval.record.server_cpu_secs.is_some());

    // 3. Mismatched probe_instance_id (mid-trial restart) -> Discarded (fail closed)
    let mut restart_obs = make_clean_observation();
    let mut pa_restarted = pa;
    pa_restarted.probe_instance_id = "restarted-instance".to_owned();
    restart_obs.probe_before = Some(pb.clone());
    restart_obs.probe_after = Some(pa_restarted);
    let restart_eval = evaluate_trial_observation(&spec, &fp, &restart_obs).unwrap();
    assert!(matches!(
        restart_eval.record.status,
        TrialStatus::Discarded { ref reason } if reason.contains("in-process probe delta invalid")
    ));

    // 4. Asymmetric probe (only before present) -> Discarded
    let mut asym_obs = make_clean_observation();
    asym_obs.probe_before = Some(pb);
    asym_obs.probe_after = None;
    let asym_eval = evaluate_trial_observation(&spec, &fp, &asym_obs).unwrap();
    assert!(matches!(
        asym_eval.record.status,
        TrialStatus::Discarded { ref reason } if reason.contains("incomplete in-process probe")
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
    use cargo_tokio_tune::netns_runner::run_local_netns_trial;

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

    let dir = temp_dir("live-netns");
    let probe_sock = dir.join("probe.sock");
    let ca_cert = dir.join("ca.pem");
    let use_sudo = std::env::var("TOKIO_TUNE_TEST_SUDO")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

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
            let _ = std::fs::remove_file(&probe_sock);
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
                loadgen_bin: loadgen_bin.clone(),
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
    let _ = std::fs::remove_dir_all(&dir);
    run_result.expect("live lan and cross_region trials should succeed");
}
