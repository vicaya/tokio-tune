#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::Duration;

use cargo_tokio_tune::harness_config::{
    AggregateMethod, ConfigError, CpuAllocation, DEFAULT_NETEM_MTU_BYTES, DERIVED_SYSCTL_KEYS,
    EquivalenceMarginConfig, HarnessConfig, KnobDomain, KnobValue, MIN_NETEM_LIMIT_PACKETS,
    NetemConfig, PayloadSpec, ReadyProbe, ScenarioConfig, WorkloadDriver, parse_linux_cpu_list,
};
use cargo_tokio_tune::stats::{
    AbOrder, CandidateEvaluation, CandidateScenarioScore, CpuRequestSample, CrossCheckPolicy,
    GuardVerdict, KneeCalibrationConfig, KneeProbeResult, LatencyPercentiles, NetworkHealthInput,
    PairedSample, PairedSummary, Regime, RegimeRole, RegimeSchedule, StatsError,
    TRIAL_SCHEMA_VERSION, TostVerdict, TrialRecord, TrialStatus, append_trial_jsonl,
    calibrate_knee, evaluate_idle_cpu_guard, evaluate_latency_equivalence,
    evaluate_network_health_guard, evaluate_overload_guard, evaluate_tost, rank_candidates,
    rank_minimax_regret, read_trials_jsonl, student_t_cdf, student_t_quantile, write_trials_jsonl,
};
use tempfile::tempdir;
use tokio_tune::{Bandwidth, DurationSpec, HostFingerprint, Percent};
use tokio_tune_probe::{
    CrossCheckTolerance, NstatCrossCheckReport, REQUIRED_GUARD_COUNTERS, TransportCountersDelta,
    TransportCountersSnapshot, cross_check_with_nstat,
};

const GOLDEN_HARNESS_TOML: &str = r#"
[target]
run   = "./bin/api --quic 0.0.0.0:4433 --grpc 0.0.0.0:50051 --http 0.0.0.0:8080"
ready = { tcp = "127.0.0.1:8080" }
server_cpus = "half"

[[workload]]
name             = "quic-rpc"
driver           = "quinn"
weight           = 0.5
payload          = "1KiB..64KiB"
streams_per_conn = 8

[[workload]]
name   = "grpc-unary"
driver = "grpc"
weight = 0.3
proto  = "proto/api.proto"
method = "api.V1/Get"

[[workload]]
name   = "rest-get"
driver = "http1"
weight = 0.2
path   = "/items/{rand}"

[[scenario]]
name  = "lan"
netem = {}

[[scenario]]
name  = "cross_region"
netem = { delay = "40ms", jitter = "2ms", loss = "0.05%", rate = "1gbit", limit = 20000 }

[slo]
p99 = "50ms"

[objective]
equivalence_margin = { rel = "3%", abs = "50us" }
cpu_guard_idle     = 1.05
aggregate          = "minimax_regret"

[space.tokio.main]
event_interval         = { range = [7, 255], log = true }
global_queue_interval  = ["auto", 15, 31, 61, 127]
max_io_events_per_tick = [256, 1024, 4096]

[space.quinn.public]
receive_window = ["bdp", "bdp * 2", "bdp * 4"]
congestion     = ["cubic", "bbr"]
ack_frequency  = ["off", { ack_eliciting_threshold = 2, max_ack_delay = "25ms" }]

[space.h2.grpc]
adaptive_window = [true, false]

[space.sysctl]
"net.ipv4.tcp_notsent_lowat"         = [4294967295, 524288, 131072, 16384]
"net.ipv4.tcp_congestion_control"    = ["cubic", "bbr"]
"net.ipv4.tcp_autocorking"           = [0, 1]
"net.core.busy_poll"                 = [0, 50]
"net.ipv4.tcp_slow_start_after_idle" = [0, 1]

[lightsail]
enabled         = false
role_arn        = "arn:aws:iam::123456789012:role/tokio-tune-lightsail"
budget_usd      = 25
ttl             = "4h"
max_egress_gb   = 200
blueprint       = "ubuntu_24_04"
ip_address_type = "dualstack"

[[lightsail.topology]]
name   = "use1-hub"
server = { region = "us-east-1", bundle = "large_3_0" }
clients = [
  { region = "us-east-1",      bundle = "medium_3_0", scenario = "same_region" },
  { region = "us-east-2",      bundle = "medium_3_0", scenario = "cross_region_near" },
  { region = "eu-west-1",      bundle = "medium_3_0", scenario = "cross_region_far" },
  { region = "ap-northeast-1", bundle = "medium_3_0", scenario = "intercontinental" },
]
"#;

const MINIMAL_HARNESS_TOML: &str = r#"
[target]
run = "./bin/api"
ready = { http = "http://127.0.0.1:8080/healthz" }

[[workload]]
name = "rest"
driver = "http1"
path = "/ping"

[slo]
p99 = "25ms"
"#;

fn make_complete_delta(
    netns: &str,
    udp_rcv_err: u64,
    udp_snd_err: u64,
    tcp_retrans: u64,
    udp6_rcv_err: Option<u64>,
    udp6_snd_err: Option<u64>,
) -> TransportCountersDelta {
    let mut before = BTreeMap::new();
    let mut after = BTreeMap::new();
    for &key in REQUIRED_GUARD_COUNTERS {
        before.insert(key.to_owned(), 100);
        let inc = match key {
            "UdpRcvbufErrors" => udp_rcv_err,
            "UdpSndbufErrors" => udp_snd_err,
            "TcpRetransSegs" => tcp_retrans,
            "UdpInDatagrams" | "UdpOutDatagrams" | "TcpInSegs" | "TcpOutSegs" => 500,
            _ => 0,
        };
        after.insert(key.to_owned(), 100 + inc);
    }
    if let Some(v) = udp6_rcv_err {
        before.insert("Udp6RcvbufErrors".to_owned(), 10);
        after.insert("Udp6RcvbufErrors".to_owned(), 10 + v);
    }
    if let Some(v) = udp6_snd_err {
        before.insert("Udp6SndbufErrors".to_owned(), 10);
        after.insert("Udp6SndbufErrors".to_owned(), 10 + v);
    }
    let snap_b = TransportCountersSnapshot::from_counters(
        Some(netns.to_owned()),
        before,
        true,
        true,
        udp6_rcv_err.is_some() || udp6_snd_err.is_some(),
    );
    let snap_a = TransportCountersSnapshot::from_counters(
        Some(netns.to_owned()),
        after,
        true,
        true,
        udp6_rcv_err.is_some() || udp6_snd_err.is_some(),
    );
    TransportCountersDelta::between(&snap_b, &snap_a)
}

fn sample_host_fingerprint() -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("AuthenticAMD".to_owned()),
        cpu_model: Some("AMD EPYC 7763 64-Core Processor".to_owned()),
        arch: "x86_64".to_owned(),
        cpus: 4,
        l3_cache: Some(tokio_tune::ByteSize::from_bytes(32 * 1024 * 1024)),
        kernel: Some(semver::Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-45-generic".to_owned()),
        numa_nodes: Some(1),
    }
}

fn make_trial_record(candidate_id: &str, is_baseline: bool, regime: Regime) -> TrialRecord {
    let mut knobs = BTreeMap::new();
    if !is_baseline {
        knobs.insert("tokio.main.event_interval".to_owned(), KnobValue::Int(31));
        knobs.insert(
            "quinn.public.congestion".to_owned(),
            KnobValue::String("bbr".to_owned()),
        );
        knobs.insert("h2.grpc.adaptive_window".to_owned(), KnobValue::Bool(true));
        knobs.insert("objective.scale".to_owned(), KnobValue::Float(1.25));
        let mut ack_tbl = BTreeMap::new();
        ack_tbl.insert("ack_eliciting_threshold".to_owned(), KnobValue::Int(2));
        ack_tbl.insert(
            "max_ack_delay".to_owned(),
            KnobValue::String("25ms".to_owned()),
        );
        knobs.insert(
            "quinn.public.ack_frequency".to_owned(),
            KnobValue::Table(ack_tbl),
        );
    }
    TrialRecord {
        schema_version: TRIAL_SCHEMA_VERSION,
        run_id: "run-2026-001".to_owned(),
        shard_id: "shard-0-x86_64".to_owned(),
        candidate_id: candidate_id.to_owned(),
        is_baseline,
        host_class: "amd-epyc-7763-4vcpu-x86_64".to_owned(),
        host_fingerprint: sample_host_fingerprint(),
        host_page_size_bytes: Some(4096),
        scenario: "cross_region".to_owned(),
        regime,
        pair_index: Some(0),
        ab_order: Some(AbOrder::Ab),
        offered_rps: 9_000.0,
        goodput_rps: 8_995.0,
        error_rate: 0.0005,
        latency: LatencyPercentiles {
            p50_ns: 80_400_000,
            p90_ns: 84_000_000,
            p95_ns: 86_000_000,
            p99_ns: 89_500_000,
            p999_ns: 95_000_000,
            max_ns: 110_000_000,
        },
        server_cpu_secs: Some(12.5),
        host_steal_pct: Some(0.15),
        completed_requests: 180_000,
        server_netns: Some(make_complete_delta("net:[1001]", 0, 0, 2, Some(0), Some(0))),
        client_netns: Some(make_complete_delta("net:[1002]", 0, 0, 1, Some(0), Some(0))),
        server_qdisc: None,
        client_qdisc: None,
        ebpf_cid_evidence: None,
        knobs,
        status: TrialStatus::Valid,
        timestamp_unix_ms: 1_764_000_000_000,
    }
}

// ============================================================================
// HarnessConfig golden parsing & validation tests
// ============================================================================

#[test]
fn golden_design_doc_harness_config_parses_verbatim_and_roundtrips() {
    let cfg = HarnessConfig::from_toml_str(GOLDEN_HARNESS_TOML).expect("golden TOML parses");

    assert_eq!(
        cfg.target.run,
        "./bin/api --quic 0.0.0.0:4433 --grpc 0.0.0.0:50051 --http 0.0.0.0:8080"
    );
    assert_eq!(
        cfg.target.ready,
        ReadyProbe::Tcp("127.0.0.1:8080".to_owned())
    );
    assert_eq!(cfg.target.server_cpus, CpuAllocation::Half);
    assert_eq!(
        cfg.target.ready_timeout.as_duration(),
        Duration::from_secs(15)
    );

    assert_eq!(cfg.workloads.len(), 3);
    assert_eq!(cfg.workloads[0].driver, WorkloadDriver::Quinn);
    assert_eq!(
        cfg.workloads[0].payload,
        Some(PayloadSpec::new(1024, 64 * 1024).unwrap())
    );
    assert_eq!(cfg.workloads[0].streams_per_conn, Some(8));
    assert_eq!(cfg.workloads[1].driver, WorkloadDriver::Grpc);
    assert_eq!(cfg.workloads[1].method.as_deref(), Some("api.V1/Get"));
    assert_eq!(cfg.workloads[2].driver, WorkloadDriver::Http1);
    assert_eq!(cfg.workloads[2].path.as_deref(), Some("/items/{rand}"));

    let weights = cfg.normalized_workload_weights();
    assert_eq!(weights.len(), 3);
    assert!((weights[0].1 - 0.5).abs() < 1e-12);
    assert!((weights[1].1 - 0.3).abs() < 1e-12);
    assert!((weights[2].1 - 0.2).abs() < 1e-12);

    assert_eq!(cfg.scenario_names(), vec!["lan", "cross_region"]);
    assert!(cfg.scenarios[0].is_lan());
    assert_eq!(cfg.scenarios[0].nominal_rtt(), Duration::ZERO);
    assert!(!cfg.scenarios[1].is_lan());
    assert_eq!(cfg.scenarios[1].nominal_rtt(), Duration::from_millis(80));
    assert_eq!(
        cfg.scenarios[1]
            .netem
            .effective_limit(DEFAULT_NETEM_MTU_BYTES),
        20_000
    );

    assert_eq!(
        cfg.slo.effective_p99_for(&cfg.scenarios[0]),
        Duration::from_millis(50)
    );
    assert_eq!(
        cfg.slo.effective_p99_for(&cfg.scenarios[1]),
        Duration::from_millis(130)
    );
    assert!((cfg.slo.max_error_fraction() - 0.001).abs() < 1e-12);
    assert!((cfg.slo.overload_max_error_fraction() - 0.01).abs() < 1e-12);

    assert!((cfg.objective.equivalence_margin.rel.as_f64() - 3.0).abs() < 1e-12);
    assert_eq!(
        cfg.objective.equivalence_margin.abs.as_duration(),
        Duration::from_micros(50)
    );
    assert!((cfg.objective.cpu_guard_idle - 1.05).abs() < 1e-12);
    assert_eq!(cfg.objective.aggregate, AggregateMethod::MinimaxRegret);
    assert!((cfg.objective.alpha - 0.05).abs() < 1e-12);
    assert_eq!(cfg.objective.min_pairs, 4);

    assert_eq!(cfg.space.dimension_count(), 12);
    assert!(matches!(
        cfg.space.tokio["main"]["event_interval"],
        KnobDomain::Range(ref r) if r.log && r.range == [7.0, 255.0]
    ));
    match &cfg.space.quinn["public"]["ack_frequency"] {
        KnobDomain::Categorical(vals) => {
            assert_eq!(vals.len(), 2);
            assert_eq!(vals[0], KnobValue::String("off".to_owned()));
            assert!(matches!(vals[1], KnobValue::Table(ref m) if m.len() == 2));
        }
        other => panic!("expected categorical ack_frequency, got {other:?}"),
    }

    let ls = cfg.lightsail.as_ref().expect("lightsail section present");
    assert!(!ls.enabled);
    assert!((ls.budget_usd - 25.0).abs() < 1e-12);
    assert_eq!(ls.ttl.as_duration(), Duration::from_secs(4 * 3600));
    assert_eq!(ls.topologies.len(), 1);
    assert_eq!(ls.topologies[0].clients.len(), 4);

    // File loading & TOML serialization roundtrip.
    let dir = tempdir().unwrap();
    let path = dir.path().join("tokio-tune.toml");
    std::fs::write(&path, GOLDEN_HARNESS_TOML).unwrap();
    let loaded = HarnessConfig::from_file(&path).expect("from_file parses");
    assert_eq!(loaded, cfg);

    let serialized = toml::to_string(&cfg).expect("serializes to TOML");
    let reparsed = HarnessConfig::from_toml_str(&serialized).expect("roundtrips cleanly");
    assert_eq!(reparsed, cfg);
}

#[test]
fn default_scenarios_cpu_partitions_and_bdp_safe_netem_limit() {
    let cfg = HarnessConfig::from_toml_str(MINIMAL_HARNESS_TOML).expect("minimal parses");
    assert_eq!(cfg.scenario_names(), vec!["lan", "cross_region"]);
    assert!(cfg.scenarios[0].is_lan());
    assert_eq!(cfg.scenarios[1].nominal_rtt(), Duration::from_millis(80));

    // CPU partitioning
    assert_eq!(
        CpuAllocation::Half.partition_for_host(4).unwrap(),
        (vec![0, 1], vec![2, 3])
    );
    assert_eq!(
        CpuAllocation::Half.partition_for_host(3).unwrap(),
        (vec![0], vec![1, 2])
    );
    assert_eq!(
        CpuAllocation::Count(2).partition_for_host(6).unwrap(),
        (vec![0, 1], vec![2, 3, 4, 5])
    );
    assert_eq!(
        CpuAllocation::List(vec![2, 0])
            .partition_for_host(4)
            .unwrap(),
        (vec![0, 2], vec![1, 3])
    );

    // Restricted-affinity runners (e.g. cgroup/taskset pinned to CPUs 4-7 or 0,2,4,6)
    let pinned_4_7 = parse_linux_cpu_list("4-7").unwrap();
    assert_eq!(pinned_4_7, vec![4, 5, 6, 7]);
    assert_eq!(
        CpuAllocation::Half
            .partition_for_allowed_cpus(&pinned_4_7)
            .unwrap(),
        (vec![4, 5], vec![6, 7])
    );
    assert_eq!(
        CpuAllocation::Count(2)
            .partition_for_allowed_cpus(&pinned_4_7)
            .unwrap(),
        (vec![4, 5], vec![6, 7])
    );
    assert_eq!(
        CpuAllocation::List(vec![4, 5])
            .partition_for_allowed_cpus(&pinned_4_7)
            .unwrap(),
        (vec![4, 5], vec![6, 7])
    );
    // Unsorted / non-contiguous allowed CPU mask
    assert_eq!(
        CpuAllocation::Half
            .partition_for_allowed_cpus(&[6, 0, 4, 2])
            .unwrap(),
        (vec![0, 2], vec![4, 6])
    );
    // Reject CPU IDs outside the runner's allowed affinity mask and duplicate allowed IDs
    assert!(
        CpuAllocation::List(vec![0, 1])
            .partition_for_allowed_cpus(&pinned_4_7)
            .is_err()
    );
    assert!(
        CpuAllocation::Half
            .partition_for_allowed_cpus(&[4, 4, 5])
            .is_err()
    );
    assert!(
        CpuAllocation::Half
            .partition_for_allowed_cpus(&[4])
            .is_err()
    );

    // Parsed CPU list formats & serialization roundtrip
    let list_toml = MINIMAL_HARNESS_TOML.replace(
        "ready = { http = \"http://127.0.0.1:8080/healthz\" }",
        "ready = { unix = \"/run/api/probe.sock\" }\nserver_cpus = \"0-1,3\"",
    );
    let parsed_list = HarnessConfig::from_toml_str(&list_toml).unwrap();
    assert_eq!(
        parsed_list.target.server_cpus,
        CpuAllocation::List(vec![0, 1, 3])
    );
    assert_eq!(
        parsed_list
            .target
            .server_cpus
            .partition_for_host(4)
            .unwrap(),
        (vec![0, 1, 3], vec![2])
    );
    let serialized = toml::to_string(&parsed_list).unwrap();
    assert_eq!(
        HarnessConfig::from_toml_str(&serialized).unwrap(),
        parsed_list
    );

    let count_toml = MINIMAL_HARNESS_TOML.replace(
        "ready = { http = \"http://127.0.0.1:8080/healthz\" }",
        "ready = { http = \"https://127.0.0.1:8443/ready\" }\nserver_cpus = 2",
    );
    let parsed_count = HarnessConfig::from_toml_str(&count_toml).unwrap();
    assert_eq!(parsed_count.target.server_cpus, CpuAllocation::Count(2));

    // Netem BDP-safe auto-limit calculation (§8):
    // 1 Gbit/s * 80 ms RTT = 10_000_000 bytes BDP -> 2 * BDP = 20_000_000 bytes
    // ceil(20_000_000 / 1500) = 13_334 packets.
    let wan_auto = NetemConfig {
        delay: Some(DurationSpec::new(Duration::from_millis(40))),
        jitter: Some(DurationSpec::new(Duration::from_millis(2))),
        loss: Some(Percent::new(0.05).unwrap()),
        rate: Some(Bandwidth::from_bits_per_sec(1_000_000_000)),
        limit: None,
    };
    assert_eq!(wan_auto.effective_limit(DEFAULT_NETEM_MTU_BYTES), 13_334);
    assert!(!wan_auto.is_unimpaired());

    // LAN / low-BDP clamps to MIN_NETEM_LIMIT_PACKETS (1000)
    assert_eq!(
        NetemConfig::default().effective_limit(DEFAULT_NETEM_MTU_BYTES),
        MIN_NETEM_LIMIT_PACKETS
    );
    let tiny_wan = NetemConfig {
        delay: Some(DurationSpec::new(Duration::from_millis(5))),
        rate: Some(Bandwidth::from_bits_per_sec(1_000_000)),
        ..NetemConfig::default()
    };
    assert_eq!(
        tiny_wan.effective_limit(DEFAULT_NETEM_MTU_BYTES),
        MIN_NETEM_LIMIT_PACKETS
    );

    // PayloadSpec parsing & Display
    let fixed: PayloadSpec = "4KiB".parse().unwrap();
    assert_eq!(fixed, PayloadSpec::fixed(4096));
    assert_eq!(fixed.to_string(), "4KiB");
    let inclusive: PayloadSpec = "1KiB..=8KiB".parse().unwrap();
    assert_eq!(inclusive, PayloadSpec::new(1024, 8192).unwrap());
    assert_eq!(inclusive.to_string(), "1KiB..8KiB");

    // SloConfig with add_scenario_rtt = false
    let mut cfg_no_rtt = cfg.clone();
    cfg_no_rtt.slo.add_scenario_rtt = false;
    assert_eq!(
        cfg_no_rtt.slo.effective_p99_for(&cfg_no_rtt.scenarios[1]),
        Duration::from_millis(25)
    );

    // Scenario named "lan" with artificial loss is NOT treated as zero-loss LAN
    let lossy_lan = ScenarioConfig {
        name: "lan".to_owned(),
        netem: NetemConfig {
            loss: Some(Percent::new(0.5).unwrap()),
            ..NetemConfig::default()
        },
    };
    assert!(!lossy_lan.is_lan());
}

#[test]
fn derived_sysctls_are_rejected_from_space_sysctl() {
    for key in DERIVED_SYSCTL_KEYS {
        let toml =
            format!("{MINIMAL_HARNESS_TOML}\n[space.sysctl]\n\"{key}\" = [16777216, 33554432]\n");
        let err = HarnessConfig::from_toml_str(&toml)
            .expect_err(&format!("derived sysctl `{key}` must be rejected"));
        match err {
            ConfigError::Validation { field, reason } => {
                assert_eq!(field, format!("space.sysctl.{key}"));
                assert!(reason.contains("derived sysctl"), "got: {reason}");
            }
            other => panic!("expected Validation error for `{key}`, got {other:?}"),
        }
    }
}

#[test]
fn config_validation_rejects_malformed_sections_and_invariants() {
    // Missing file returns ConfigError::Io
    let dir = tempdir().unwrap();
    assert!(matches!(
        HarnessConfig::from_file(&dir.path().join("nonexistent.toml")),
        Err(ConfigError::Io { .. })
    ));

    // Unknown top-level field (deny_unknown_fields)
    let err =
        HarnessConfig::from_toml_str(&format!("{MINIMAL_HARNESS_TOML}\nextra = 1\n")).unwrap_err();
    assert!(matches!(err, ConfigError::Toml(_)));

    // Unknown knobs across every space section (including `socket.backlog`)
    for (section, knob) in [
        ("tokio.main", "bogus_knob"),
        ("quinn.public", "nonexistent"),
        ("h2.grpc", "unknown_h2"),
        ("http1.rest", "keepalive"),
        ("socket.udp", "backlog"),
    ] {
        let toml = format!("{MINIMAL_HARNESS_TOML}\n[space.{section}]\n{knob} = [1, 2]\n");
        let err = HarnessConfig::from_toml_str(&toml).unwrap_err();
        assert!(
            matches!(err, ConfigError::Validation { ref field, .. } if field == &format!("space.{section}.{knob}")),
            "unexpected err for {section}.{knob}: {err:?}"
        );
    }

    // Malformed sysctl keys, empty categorical, invalid ranges
    for bad_snippet in [
        "[space.sysctl]\n\"single\" = [1]",
        "[space.sysctl]\n\"Net.Ipv4.Bad\" = [1]",
        "[space.tokio.main]\nevent_interval = []",
        "[space.tokio.main]\nevent_interval = { range = [100, 10] }",
        "[space.tokio.main]\nevent_interval = { range = [0, 100], log = true }",
        "[space.tokio.main]\nevent_interval = { range = [1, 100], step = 0.0 }",
        "[space.tokio.main]\n",
        "[space.quinn.public]\nack_frequency = [{}]",
        "[space.quinn.public]\ncongestion = [\"   \"]",
        "[objective]\nequivalence_margin = { rel = \"0%\", abs = \"0ns\" }",
        "[objective]\ncpu_guard_idle = 0.99",
        "[objective]\nalpha = 0.5",
        "[objective]\nmin_pairs = 1",
        "[[scenario]]\nname = \"bad\"\nnetem = { jitter = \"2ms\" }",
        "[[scenario]]\nname = \"bad\"\nnetem = { rate = \"0bit\" }",
        "[[scenario]]\nname = \"bad\"\nnetem = { limit = 0 }",
        "[[scenario]]\nname = \"dup\"\nnetem = {}\n[[scenario]]\nname = \"dup\"\nnetem = {}",
        "[lightsail]\nenabled = true",
        "[lightsail]\nenabled = true\nrole_arn = \"arn:aws:iam::123456789012:role/r\"",
        "[lightsail]\nrole_arn = \"arn:aws:iam::bad:role/r\"",
        "[lightsail]\nrole_arn = \"arn:aws:iam::123456789012:role/\"",
        "[lightsail]\ndedicated_account_id = \"12345\"",
        "[lightsail]\nttl = \"30m\"",
        "[lightsail]\nbudget_usd = 0",
        "[lightsail]\nmax_egress_gb = -5",
        "[lightsail]\nip_address_type = \"ipv5\"",
    ] {
        let toml = format!("{MINIMAL_HARNESS_TOML}\n{bad_snippet}\n");
        assert!(
            HarnessConfig::from_toml_str(&toml).is_err(),
            "expected validation failure for:\n{bad_snippet}"
        );
    }

    // Bad Lightsail topology cases (empty clients, duplicate topology, duplicate client scenario)
    let bad_ls_clients = format!(
        "{MINIMAL_HARNESS_TOML}
[lightsail]
[[lightsail.topology]]
name = \"t1\"
server = {{ region = \"us-east-1\", bundle = \"large_3_0\" }}
clients = []
"
    );
    assert!(HarnessConfig::from_toml_str(&bad_ls_clients).is_err());

    let dup_ls_scen = format!(
        "{MINIMAL_HARNESS_TOML}
[lightsail]
[[lightsail.topology]]
name = \"t1\"
server = {{ region = \"us-east-1\", bundle = \"large_3_0\" }}
clients = [
  {{ region = \"us-east-1\", bundle = \"medium_3_0\", scenario = \"same\" }},
  {{ region = \"us-east-2\", bundle = \"medium_3_0\", scenario = \"same\" }},
]
"
    );
    assert!(HarnessConfig::from_toml_str(&dup_ls_scen).is_err());

    // ReadyProbe invalid variants
    for bad_ready in [
        ReadyProbe::Tcp("not-an-addr".to_owned()),
        ReadyProbe::Http("http://".to_owned()),
        ReadyProbe::Http("http:///healthz".to_owned()),
        ReadyProbe::Http("http://:8080/healthz".to_owned()),
        ReadyProbe::Http("ftp://127.0.0.1/healthz".to_owned()),
        ReadyProbe::Http("http://127.0.0.1/bad space".to_owned()),
        ReadyProbe::Unix("".into()),
    ] {
        assert!(bad_ready.validate().is_err(), "should fail: {bad_ready:?}");
    }

    // CPU allocation error cases
    assert!(CpuAllocation::Half.partition_for_host(1).is_err());
    assert!(CpuAllocation::Count(0).validate().is_err());
    assert!(CpuAllocation::Count(4).partition_for_host(4).is_err());
    assert!(CpuAllocation::List(vec![]).validate().is_err());
    assert!(CpuAllocation::List(vec![1, 1]).validate().is_err());
    assert!(
        CpuAllocation::List(vec![0, 4])
            .partition_for_host(4)
            .is_err()
    );
    assert!(
        CpuAllocation::List(vec![0, 1, 2, 3])
            .partition_for_host(4)
            .is_err()
    );
    for bad_cpu in ["\"3-1\"", "\"0,0\"", "\"0-5000\"", "\"\"", "-1"] {
        let toml = MINIMAL_HARNESS_TOML.replace(
            "run = \"./bin/api\"",
            &format!("run = \"./bin/api\"\nserver_cpus = {bad_cpu}"),
        );
        assert!(
            HarnessConfig::from_toml_str(&toml).is_err(),
            "bad server_cpus {bad_cpu} should fail"
        );
    }

    // Workload errors: duplicate names, inverted payload, bad gRPC method, bad HTTP method/path
    let bad_grpc = r#"
[target]
run = "./bin/api"
ready = { tcp = "127.0.0.1:8080" }
[[workload]]
name = "g"
driver = "grpc"
method = "///api.V1/Get"
[slo]
p99 = "50ms"
"#;
    assert!(HarnessConfig::from_toml_str(bad_grpc).is_err());

    let bad_http_method = r#"
[target]
run = "./bin/api"
ready = { tcp = "127.0.0.1:8080" }
[[workload]]
name = "h"
driver = "http1"
method = "DELETE"
path = "/ok"
[slo]
p99 = "50ms"
"#;
    assert!(HarnessConfig::from_toml_str(bad_http_method).is_err());

    let bad_http_path = r#"
[target]
run = "./bin/api"
ready = { tcp = "127.0.0.1:8080" }
[[workload]]
name = "h"
driver = "http1"
path = "no-leading-slash"
[slo]
p99 = "50ms"
"#;
    assert!(HarnessConfig::from_toml_str(bad_http_path).is_err());

    assert!("64KiB..1KiB".parse::<PayloadSpec>().is_err());
    assert!("".parse::<PayloadSpec>().is_err());

    // Target validation: empty run, zero ready_timeout, bad env key
    let mut cfg = HarnessConfig::from_toml_str(MINIMAL_HARNESS_TOML).unwrap();
    cfg.target.env.insert("BAD=KEY".to_owned(), "v".to_owned());
    assert!(cfg.validate().is_err());
    cfg.target.env.clear();
    cfg.slo.p99 = DurationSpec::new(Duration::ZERO);
    assert!(cfg.validate().is_err());
    cfg.slo.p99 = DurationSpec::new(Duration::from_millis(25));
    cfg.workloads[0].payload = Some(PayloadSpec {
        min_bytes: 2048,
        max_bytes: 1024,
    });
    assert!(cfg.validate().is_err());
}

// ============================================================================
// Pure-Rust exact Student-t CDF and quantile verification
// ============================================================================

#[test]
fn student_t_cdf_and_quantile_match_published_critical_tables() {
    // Exact Student-t critical values t_{p, df} verified against closed-form trigonometric
    // reduction formula (matching NIST / SciPy stats.t.ppf(p, df) to 15 digits):
    let cases: &[(usize, f64, f64)] = &[
        (1, 0.95, 6.313_751_514_675_046),
        (1, 0.975, 12.706_204_736_174_751),
        (1, 0.995, 63.656_741_162_873_05),
        (2, 0.95, 2.919_985_580_353_725),
        (2, 0.975, 4.302_652_729_749_468),
        (2, 0.995, 9.924_843_200_918_371),
        (3, 0.95, 2.353_363_434_801_818),
        (3, 0.975, 3.182_446_305_283_699),
        (3, 0.995, 5.840_909_309_733_288),
        (5, 0.95, 2.015_048_373_333_028),
        (5, 0.975, 2.570_581_835_636_328),
        (5, 0.995, 4.032_142_983_555_314),
        (10, 0.95, 1.812_461_122_811_671),
        (10, 0.975, 2.228_138_851_986_263),
        (10, 0.995, 3.169_272_672_616_907),
        (30, 0.95, 1.697_260_886_593_983),
        (30, 0.975, 2.042_272_456_301_286),
        (30, 0.995, 2.749_995_653_567_456),
        (120, 0.95, 1.657_650_899_355_234),
        (120, 0.975, 1.979_930_405_082_454),
        (120, 0.995, 2.617_421_145_106_897),
    ];

    for &(df, p, expected_t) in cases {
        let got_t = student_t_quantile(p, df).unwrap();
        assert!(
            (got_t - expected_t).abs() < 1e-9,
            "quantile(p={p}, df={df}): got {got_t}, expected {expected_t}"
        );
        let roundtrip_p = student_t_cdf(got_t, df).unwrap();
        assert!(
            (roundtrip_p - p).abs() < 1e-11,
            "cdf(quantile(p={p}, df={df})): got {roundtrip_p}"
        );
        // Symmetry
        let neg_t = student_t_quantile(1.0 - p, df).unwrap();
        assert!((neg_t + got_t).abs() < 1e-12);
        let neg_p = student_t_cdf(-got_t, df).unwrap();
        assert!((neg_p + roundtrip_p - 1.0).abs() < 1e-12);
    }

    // Large df + tiny t (tests cancellation-free one_minus_x path)
    let cdf_small = student_t_cdf(1e-4, 10_000).unwrap();
    assert!((cdf_small - 0.500_039_893_2).abs() < 1e-7);

    // Special points & invalid inputs
    assert_eq!(student_t_cdf(0.0, 5).unwrap(), 0.5);
    assert_eq!(student_t_cdf(f64::INFINITY, 5).unwrap(), 1.0);
    assert_eq!(student_t_cdf(f64::NEG_INFINITY, 5).unwrap(), 0.0);
    assert_eq!(student_t_cdf(1e200, 5).unwrap(), 1.0);
    assert_eq!(student_t_quantile(0.5, 5).unwrap(), 0.0);
    assert!(student_t_cdf(1.0, 0).is_err());
    assert!(student_t_cdf(f64::NAN, 5).is_err());
    assert!(student_t_quantile(0.5, 0).is_err());
    assert!(student_t_quantile(0.0, 5).is_err());
    assert!(student_t_quantile(1.0, 5).is_err());
    assert!(student_t_quantile(f64::NAN, 5).is_err());
}

// ============================================================================
// Regimes & Baseline Knee Calibration
// ============================================================================

#[test]
fn regime_schedule_and_knee_calibration_converge_and_handle_edge_cases() {
    assert_eq!(Regime::ALL.len(), 5);
    assert_eq!(Regime::Idle.role(), RegimeRole::EquivalenceConstraint);
    assert_eq!(Regime::Moderate.role(), RegimeRole::EquivalenceConstraint);
    assert_eq!(Regime::Peak.role(), RegimeRole::MinimizeP99Objective);
    assert_eq!(Regime::Overload.role(), RegimeRole::NoCollapseConstraint);
    assert_eq!(Regime::Knee.role(), RegimeRole::MaximizeKneeObjective);
    assert_eq!(Regime::Idle.rate_for_knee(10_000.0), Some(500.0));
    assert_eq!(Regime::Knee.rate_for_knee(10_000.0), None);

    let sched = RegimeSchedule::from_baseline_knee(10_000.0).unwrap();
    assert_eq!(sched.rate_for(Regime::Idle), Some(500.0));
    assert_eq!(sched.rate_for(Regime::Moderate), Some(5_000.0));
    assert_eq!(sched.rate_for(Regime::Peak), Some(9_000.0));
    assert_eq!(sched.rate_for(Regime::Overload), Some(11_000.0));
    assert_eq!(sched.rate_for(Regime::Knee), None);
    assert!(RegimeSchedule::from_baseline_knee(0.0).is_err());
    assert!(RegimeSchedule::from_baseline_knee(f64::NAN).is_err());

    // 1. Exponential ramp + binary refinement converging within 2% of true knee (7,320 rps)
    let true_knee = 7_320.0;
    let slo_ns = 50_000_000u64;
    let cfg = KneeCalibrationConfig::new(1_000.0, 50_000.0, slo_ns, 0.001);
    let cal = calibrate_knee(&cfg, |rate| {
        let p99 = if rate <= true_knee {
            10_000_000 + ((rate / true_knee) * 35_000_000.0) as u64
        } else {
            slo_ns + ((rate - true_knee) * 10_000.0) as u64
        };
        Ok(KneeProbeResult {
            offered_rps: rate,
            p99_ns: p99,
            error_rate: 0.0,
            valid: true,
        })
    })
    .unwrap();
    assert!(!cal.hit_upper_bound);
    assert!(cal.knee_rps <= true_knee);
    let rel_err = (true_knee - cal.knee_rps) / true_knee;
    assert!(rel_err <= 0.02, "expected within 2%, got {:.4}", rel_err);
    assert!(cal.upper_fail_rps.unwrap() > true_knee);
    assert!((cal.schedule.peak_rps - cal.knee_rps * 0.90).abs() < 1e-9);

    // 2. Downward backoff when initial rate already violates SLO (via error rate)
    let cfg_high = KneeCalibrationConfig::new(20_000.0, 40_000.0, slo_ns, 0.001);
    let cal_backoff = calibrate_knee(&cfg_high, |rate| {
        Ok(KneeProbeResult {
            offered_rps: rate,
            p99_ns: 20_000_000,
            error_rate: if rate <= 4_500.0 { 0.0 } else { 0.05 },
            valid: true,
        })
    })
    .unwrap();
    assert!(cal_backoff.knee_rps <= 4_500.0);
    assert!((4_500.0 - cal_backoff.knee_rps) / 4_500.0 <= 0.02);

    // 3. Upper bound hit when service never violates SLO
    let cfg_cap = KneeCalibrationConfig::new(1_000.0, 5_000.0, slo_ns, 0.001);
    let cal_cap = calibrate_knee(&cfg_cap, |rate| {
        Ok(KneeProbeResult {
            offered_rps: rate,
            p99_ns: 5_000_000,
            error_rate: 0.0,
            valid: true,
        })
    })
    .unwrap();
    assert!(cal_cap.hit_upper_bound);
    assert_eq!(cal_cap.upper_fail_rps, None);
    assert!((cal_cap.knee_rps - 5_000.0).abs() < 1e-6);

    // 4. Contaminated probes (`valid: false`) are retried and preserved in log
    let mut attempts = 0usize;
    let cal_retry = calibrate_knee(&cfg_cap, |rate| {
        attempts += 1;
        let valid = attempts > 2; // first two probes contaminated
        Ok(KneeProbeResult {
            offered_rps: rate,
            p99_ns: if rate <= 2_500.0 {
                10_000_000
            } else {
                90_000_000
            },
            error_rate: 0.0,
            valid,
        })
    })
    .unwrap();
    assert!(cal_retry.probes.iter().filter(|p| !p.valid).count() == 2);
    assert!(cal_retry.knee_rps <= 2_500.0);

    // 5. Exhausting invalid retries fails with CalibrationFailed
    let err_retry = calibrate_knee(&cfg_cap, |rate| {
        Ok(KneeProbeResult {
            offered_rps: rate,
            p99_ns: 10_000_000,
            error_rate: 0.0,
            valid: false,
        })
    })
    .unwrap_err();
    assert!(matches!(err_retry, StatsError::CalibrationFailed { .. }));

    // 6. Always failing SLO fails with CalibrationFailed
    let mut small_steps = cfg_cap;
    small_steps.max_steps = 4;
    let err_noslo = calibrate_knee(&small_steps, |rate| {
        Ok(KneeProbeResult {
            offered_rps: rate,
            p99_ns: 100_000_000,
            error_rate: 0.0,
            valid: true,
        })
    })
    .unwrap_err();
    assert!(matches!(err_noslo, StatsError::CalibrationFailed { .. }));

    // 7. Invalid KneeCalibrationConfig fields
    for mut bad in [
        KneeCalibrationConfig::new(0.0, 100.0, slo_ns, 0.01),
        KneeCalibrationConfig::new(200.0, 100.0, slo_ns, 0.01),
        KneeCalibrationConfig::new(10.0, 100.0, 0, 0.01),
        KneeCalibrationConfig::new(10.0, 100.0, slo_ns, 1.5),
    ] {
        assert!(calibrate_knee(&bad, |_| unreachable!()).is_err());
        bad.ramp_factor = 1.0;
        assert!(bad.validate().is_err());
    }
    let mut bad_tol = cfg_cap;
    bad_tol.rel_tolerance = 0.0;
    assert!(bad_tol.validate().is_err());
    let mut bad_steps = cfg_cap;
    bad_steps.max_steps = 0;
    assert!(bad_steps.validate().is_err());
}

// ============================================================================
// Paired A/B summary & TOST equivalence tests
// ============================================================================

#[test]
fn paired_summary_and_tost_cover_equivalence_noise_regression_and_boundaries() {
    let margin = EquivalenceMarginConfig::default(); // max(3%, 50us)

    // 1. Tight low-noise equivalent candidate (~+0.5% diff around 10 ms -> margin = 300 us)
    let eq_samples = vec![
        PairedSample::new(0, AbOrder::Ab, 10_000_000.0, 10_040_000.0),
        PairedSample::new(1, AbOrder::Ba, 10_020_000.0, 10_070_000.0),
        PairedSample::new(2, AbOrder::Ab, 9_980_000.0, 10_020_000.0),
        PairedSample::new(3, AbOrder::Ba, 10_010_000.0, 10_060_000.0),
        PairedSample::new(4, AbOrder::Ab, 9_990_000.0, 10_030_000.0),
        PairedSample::new(5, AbOrder::Ba, 10_000_000.0, 10_050_000.0),
    ];
    let eq_res = evaluate_tost(&eq_samples, &margin, 0.05, 4).unwrap();
    assert_eq!(eq_res.verdict, TostVerdict::Equivalent);
    assert!((eq_res.margin_ns - 300_000.0).abs() < 1.0);
    assert!(eq_res.p_tost < 0.05);
    assert!(eq_res.tost_ci_lower.unwrap() > -eq_res.margin_ns);
    assert!(eq_res.tost_ci_upper.unwrap() < eq_res.margin_ns);

    // 2. CRITICAL: Noisy non-equivalence MUST FAIL CLOSED even with mean_diff == 0!
    // Mean diff = 0 ns, but ±8% swing on 10 ms gives huge SE -> 90% CI >> ±300 us.
    let noisy_samples = vec![
        PairedSample::new(0, AbOrder::Ab, 10_000_000.0, 10_800_000.0),
        PairedSample::new(1, AbOrder::Ba, 10_000_000.0, 9_200_000.0),
        PairedSample::new(2, AbOrder::Ab, 10_000_000.0, 10_700_000.0),
        PairedSample::new(3, AbOrder::Ba, 10_000_000.0, 9_300_000.0),
    ];
    let noisy_res = evaluate_tost(&noisy_samples, &margin, 0.05, 4).unwrap();
    assert_eq!(noisy_res.verdict, TostVerdict::NotEquivalent);
    assert!((noisy_res.summary.unwrap().mean_diff).abs() < 1e-9);
    assert!(noisy_res.p_tost >= 0.05);
    assert!(noisy_res.tost_ci_upper.unwrap() > noisy_res.margin_ns);

    // 3. True latency regression (+5% tight) rejected by TOST AND detected by PairedSummary
    let reg_samples = vec![
        PairedSample::new(0, AbOrder::Ab, 10_000_000.0, 10_500_000.0),
        PairedSample::new(1, AbOrder::Ba, 10_000_000.0, 10_510_000.0),
        PairedSample::new(2, AbOrder::Ab, 10_000_000.0, 10_490_000.0),
        PairedSample::new(3, AbOrder::Ba, 10_000_000.0, 10_520_000.0),
    ];
    let reg_res = evaluate_tost(&reg_samples, &margin, 0.05, 4).unwrap();
    assert_eq!(reg_res.verdict, TostVerdict::NotEquivalent);
    assert!(reg_res.summary.unwrap().significantly_higher());
    assert!(!reg_res.summary.unwrap().significantly_lower());

    // 4. Significant latency improvement (-20% peak p99) detected by PairedSummary
    let win_samples = vec![
        PairedSample::new(0, AbOrder::Ab, 40_000_000.0, 31_800_000.0),
        PairedSample::new(1, AbOrder::Ba, 40_500_000.0, 32_100_000.0),
        PairedSample::new(2, AbOrder::Ab, 39_800_000.0, 31_900_000.0),
        PairedSample::new(3, AbOrder::Ba, 40_200_000.0, 32_200_000.0),
    ];
    let win_summary = PairedSummary::from_samples(&win_samples, 0.05).unwrap();
    assert!(win_summary.significantly_lower());
    assert!(!win_summary.significantly_higher());
    assert!(win_summary.p_value_two_sided < 0.001);
    assert!(win_summary.relative_change < -0.19);

    // 5. Absolute floor margin (50 us) dominates at sub-ms LAN baseline (500 us -> 3% = 15 us < 50 us)
    let sub_ms = vec![
        PairedSample::new(0, AbOrder::Ab, 500_000.0, 520_000.0),
        PairedSample::new(1, AbOrder::Ba, 500_000.0, 522_000.0),
        PairedSample::new(2, AbOrder::Ab, 500_000.0, 519_000.0),
        PairedSample::new(3, AbOrder::Ba, 500_000.0, 521_000.0),
    ];
    let sub_res = evaluate_tost(&sub_ms, &margin, 0.05, 4).unwrap();
    assert_eq!(sub_res.margin_ns, 50_000.0);
    assert_eq!(sub_res.verdict, TostVerdict::Equivalent);

    // 6. Zero-variance exact boundary cases
    let zero_eq = vec![
        PairedSample::new(0, AbOrder::Ab, 1_000_000.0, 1_000_000.0),
        PairedSample::new(1, AbOrder::Ba, 1_000_000.0, 1_000_000.0),
        PairedSample::new(2, AbOrder::Ab, 1_000_000.0, 1_000_000.0),
        PairedSample::new(3, AbOrder::Ba, 1_000_000.0, 1_000_000.0),
    ];
    let zero_eq_res = evaluate_tost(&zero_eq, &margin, 0.05, 4).unwrap();
    assert_eq!(zero_eq_res.verdict, TostVerdict::Equivalent);
    assert_eq!(zero_eq_res.p_tost, 0.0);
    assert_eq!(zero_eq_res.summary.unwrap().p_value_two_sided, 1.0);

    let zero_boundary = vec![
        PairedSample::new(0, AbOrder::Ab, 1_000_000.0, 1_050_000.0), // exact +50us margin
        PairedSample::new(1, AbOrder::Ba, 1_000_000.0, 1_050_000.0),
        PairedSample::new(2, AbOrder::Ab, 1_000_000.0, 1_050_000.0),
        PairedSample::new(3, AbOrder::Ba, 1_000_000.0, 1_050_000.0),
    ];
    let zero_bnd_res = evaluate_tost(&zero_boundary, &margin, 0.05, 4).unwrap();
    assert_eq!(zero_bnd_res.verdict, TostVerdict::NotEquivalent);
    assert_eq!(zero_bnd_res.summary.unwrap().p_value_two_sided, 0.0);

    // 7. Insufficient samples fail closed & JSON roundtrip succeeds (no +-Inf!)
    let insuff = evaluate_tost(&eq_samples[..2], &margin, 0.05, 4).unwrap();
    assert_eq!(insuff.verdict, TostVerdict::InsufficientSamples);
    assert_eq!(insuff.tost_ci_lower, None);
    assert_eq!(insuff.tost_ci_upper, None);
    let json = serde_json::to_string(&insuff).unwrap();
    let decoded: cargo_tokio_tune::stats::TostResult = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, insuff);

    // 8. Joint p50 + p99 equivalence requires BOTH to pass
    let joint_pass =
        evaluate_latency_equivalence(&eq_samples, &eq_samples, &margin, 0.05, 4).unwrap();
    assert!(joint_pass.passed);
    let joint_fail_p99 =
        evaluate_latency_equivalence(&eq_samples, &noisy_samples, &margin, 0.05, 4).unwrap();
    assert!(!joint_fail_p99.passed);
    let joint_fail_p50 =
        evaluate_latency_equivalence(&reg_samples, &eq_samples, &margin, 0.05, 4).unwrap();
    assert!(!joint_fail_p50.passed);

    // 9. Duplicate/replayed pair_index MUST be rejected before computing df or checking min_pairs
    let replayed = vec![
        PairedSample::new(7, AbOrder::Ab, 10_000_000.0, 10_000_000.0),
        PairedSample::new(7, AbOrder::Ab, 10_000_000.0, 10_000_000.0),
        PairedSample::new(7, AbOrder::Ab, 10_000_000.0, 10_000_000.0),
        PairedSample::new(7, AbOrder::Ab, 10_000_000.0, 10_000_000.0),
    ];
    assert!(matches!(
        evaluate_tost(&replayed, &margin, 0.05, 4),
        Err(StatsError::InvalidInput { ref reason, .. }) if reason.contains("duplicate pair_index 7")
    ));
    assert!(matches!(
        evaluate_tost(&replayed[..2], &margin, 0.05, 4),
        Err(StatsError::InvalidInput { ref reason, .. }) if reason.contains("duplicate pair_index 7")
    ));
    assert!(matches!(
        PairedSummary::from_samples(&replayed, 0.05),
        Err(StatsError::InvalidInput { ref reason, .. }) if reason.contains("duplicate pair_index 7")
    ));

    // 10. Error inputs
    assert!(PairedSummary::from_samples(&eq_samples[..1], 0.05).is_err());
    assert!(PairedSummary::from_samples(&eq_samples, 0.5).is_err());
    let neg_sample = vec![
        PairedSample::new(0, AbOrder::Ab, -1.0, 1.0),
        PairedSample::new(1, AbOrder::Ba, 1.0, 1.0),
    ];
    assert!(PairedSummary::from_samples(&neg_sample, 0.05).is_err());
    let zero_base = vec![
        PairedSample::new(0, AbOrder::Ab, 0.0, 1.0),
        PairedSample::new(1, AbOrder::Ba, 0.0, 1.0),
    ];
    assert!(PairedSummary::from_samples(&zero_base, 0.05).is_err());
    let zero_margin = EquivalenceMarginConfig {
        rel: Percent::new(0.0).unwrap(),
        abs: DurationSpec::new(Duration::ZERO),
    };
    assert!(evaluate_tost(&eq_samples, &zero_margin, 0.05, 4).is_err());
}

// ============================================================================
// §6.2 Guards: Idle CPU, Network Health, Overload No-Collapse
// ============================================================================

#[test]
fn idle_cpu_guard_enforces_ratio_and_discards_missing_telemetry() {
    let base = vec![
        CpuRequestSample {
            cpu_secs: Some(1.0),
            completed_requests: 10_000,
        },
        CpuRequestSample {
            cpu_secs: Some(1.0),
            completed_requests: 10_000,
        },
    ];
    // 1.04x passes
    let cand_ok = vec![CpuRequestSample {
        cpu_secs: Some(1.04),
        completed_requests: 10_000,
    }];
    let r_ok = evaluate_idle_cpu_guard(&base, &cand_ok, 1.05).unwrap();
    assert!(r_ok.verdict.is_pass());
    assert!((r_ok.ratio.unwrap() - 1.04).abs() < 1e-12);

    // Exact boundary 1.05x passes
    let cand_edge = vec![CpuRequestSample {
        cpu_secs: Some(1.05),
        completed_requests: 10_000,
    }];
    assert!(
        evaluate_idle_cpu_guard(&base, &cand_edge, 1.05)
            .unwrap()
            .verdict
            .is_pass()
    );

    // Busy-poll +38% fails
    let cand_busy = vec![CpuRequestSample {
        cpu_secs: Some(1.38),
        completed_requests: 10_000,
    }];
    let r_fail = evaluate_idle_cpu_guard(&base, &cand_busy, 1.05).unwrap();
    assert!(matches!(r_fail.verdict, GuardVerdict::Fail { .. }));
    assert!(!r_fail.verdict.is_discard());

    // Missing/invalid telemetry -> Discard (fail closed)
    for bad in [
        vec![],
        vec![CpuRequestSample {
            cpu_secs: None,
            completed_requests: 10_000,
        }],
        vec![CpuRequestSample {
            cpu_secs: Some(-0.1),
            completed_requests: 10_000,
        }],
        vec![CpuRequestSample {
            cpu_secs: Some(f64::NAN),
            completed_requests: 10_000,
        }],
        vec![CpuRequestSample {
            cpu_secs: Some(1.0),
            completed_requests: 0,
        }],
    ] {
        let rep = evaluate_idle_cpu_guard(&base, &bad, 1.05).unwrap();
        assert!(rep.verdict.is_discard(), "expected Discard for {bad:?}");
    }
    let zero_base = vec![CpuRequestSample {
        cpu_secs: Some(0.0),
        completed_requests: 10_000,
    }];
    assert!(
        evaluate_idle_cpu_guard(&zero_base, &cand_ok, 1.05)
            .unwrap()
            .verdict
            .is_discard()
    );
    assert!(evaluate_idle_cpu_guard(&base, &cand_ok, 0.95).is_err());
}

fn passing_nstat_cross_check(delta: &TransportCountersDelta) -> NstatCrossCheckReport {
    let mut nstat_b = BTreeMap::new();
    let mut nstat_a = BTreeMap::new();
    for (k, &v) in &delta.deltas {
        nstat_b.insert(k.clone(), 100);
        nstat_a.insert(k.clone(), 100 + v);
    }
    let xc = cross_check_with_nstat(delta, &nstat_b, &nstat_a, CrossCheckTolerance::default());
    assert!(xc.is_ok());
    xc
}

#[test]
fn network_health_guard_checks_udp_buffers_lan_retransmits_and_discards_missing_counters() {
    let srv_clean = make_complete_delta("net:[10]", 0, 0, 2, Some(0), Some(0));
    let cli_clean = make_complete_delta("net:[20]", 0, 0, 1, Some(0), Some(0));
    let base_srv = make_complete_delta("net:[10]", 0, 0, 2, Some(0), Some(0));
    let base_cli = make_complete_delta("net:[20]", 0, 0, 1, Some(0), Some(0));

    let xc_srv_ok = passing_nstat_cross_check(&srv_clean);
    let xc_cli_ok = passing_nstat_cross_check(&cli_clean);

    // 1. Local §8 mode (RequireBoth) passes when BOTH endpoint cross-checks pass
    let rep_ok = evaluate_network_health_guard(&NetworkHealthInput {
        scenario: "lan",
        is_lan: true,
        cross_check_policy: CrossCheckPolicy::RequireBoth,
        candidate_server: Some(&srv_clean),
        candidate_client: Some(&cli_clean),
        baseline_server: Some(&base_srv),
        baseline_client: Some(&base_cli),
        server_cross_check: Some(&xc_srv_ok),
        client_cross_check: Some(&xc_cli_ok),
    });
    assert!(rep_ok.verdict.is_pass());

    // 1b. Local §8 mode (RequireBoth) MUST discard if either or both cross-checks are missing!
    let rep_missing_both_xc = evaluate_network_health_guard(&NetworkHealthInput {
        scenario: "lan",
        is_lan: true,
        cross_check_policy: CrossCheckPolicy::RequireBoth,
        candidate_server: Some(&srv_clean),
        candidate_client: Some(&cli_clean),
        baseline_server: Some(&base_srv),
        baseline_client: Some(&base_cli),
        server_cross_check: None,
        client_cross_check: None,
    });
    assert!(rep_missing_both_xc.verdict.is_discard());
    assert_eq!(rep_missing_both_xc.discard_reasons.len(), 2);

    let rep_missing_cli_xc = evaluate_network_health_guard(&NetworkHealthInput {
        scenario: "lan",
        is_lan: true,
        cross_check_policy: CrossCheckPolicy::RequireBoth,
        candidate_server: Some(&srv_clean),
        candidate_client: Some(&cli_clean),
        baseline_server: Some(&base_srv),
        baseline_client: Some(&base_cli),
        server_cross_check: Some(&xc_srv_ok),
        client_cross_check: None,
    });
    assert!(rep_missing_cli_xc.verdict.is_discard());
    assert_eq!(rep_missing_cli_xc.discard_reasons.len(), 1);

    // 2. WAN with explicit ProbeOnly allows TCP retransmit increase and missing nstat/baseline
    let wan_retrans = make_complete_delta("net:[10]", 0, 0, 25, Some(0), Some(0));
    let rep_wan = evaluate_network_health_guard(&NetworkHealthInput {
        scenario: "cross_region",
        is_lan: false,
        cross_check_policy: CrossCheckPolicy::ProbeOnly,
        candidate_server: Some(&wan_retrans),
        candidate_client: Some(&cli_clean),
        baseline_server: None,
        baseline_client: None,
        server_cross_check: None,
        client_cross_check: None,
    });
    assert!(rep_wan.verdict.is_pass());

    // 3. Fail on server UdpRcvbufErrors, client UdpSndbufErrors, or IPv6 UDP buffer error
    let srv_udp_drop = make_complete_delta("net:[10]", 5, 0, 0, Some(0), Some(0));
    let cli_udp6_drop = make_complete_delta("net:[20]", 0, 2, 0, Some(1), Some(0));
    let rep_udp_fail = evaluate_network_health_guard(&NetworkHealthInput {
        scenario: "cross_region",
        is_lan: false,
        cross_check_policy: CrossCheckPolicy::ProbeOnly,
        candidate_server: Some(&srv_udp_drop),
        candidate_client: Some(&cli_udp6_drop),
        baseline_server: None,
        baseline_client: None,
        server_cross_check: None,
        client_cross_check: None,
    });
    assert!(matches!(rep_udp_fail.verdict, GuardVerdict::Fail { .. }));
    assert_eq!(rep_udp_fail.violations.len(), 3);

    // 4. Fail on LAN TcpRetransSegs increase
    let lan_retrans_bad = make_complete_delta("net:[10]", 0, 0, 3, Some(0), Some(0));
    let xc_lan_bad = passing_nstat_cross_check(&lan_retrans_bad);
    let rep_lan_fail = evaluate_network_health_guard(&NetworkHealthInput {
        scenario: "lan",
        is_lan: true,
        cross_check_policy: CrossCheckPolicy::RequireBoth,
        candidate_server: Some(&lan_retrans_bad),
        candidate_client: Some(&cli_clean),
        baseline_server: Some(&base_srv),
        baseline_client: Some(&base_cli),
        server_cross_check: Some(&xc_lan_bad),
        client_cross_check: Some(&xc_cli_ok),
    });
    assert!(matches!(rep_lan_fail.verdict, GuardVerdict::Fail { .. }));
    assert!(rep_lan_fail.violations[0].contains("TcpRetransSegs"));

    // 5. Discard when server or client delta is missing, or LAN baseline is missing
    let rep_missing = evaluate_network_health_guard(&NetworkHealthInput {
        scenario: "lan",
        is_lan: true,
        cross_check_policy: CrossCheckPolicy::ProbeOnly,
        candidate_server: None,
        candidate_client: Some(&cli_clean),
        baseline_server: Some(&base_srv),
        baseline_client: None,
        server_cross_check: None,
        client_cross_check: None,
    });
    assert!(rep_missing.verdict.is_discard());

    // 6. Discard when delta is incomplete (missing required counters or unverified netns)
    let incomplete_snap =
        TransportCountersSnapshot::from_counters(None, BTreeMap::new(), true, true, false);
    let incomplete_delta = TransportCountersDelta::between(&incomplete_snap, &incomplete_snap);
    assert!(!incomplete_delta.complete);
    let rep_incomp = evaluate_network_health_guard(&NetworkHealthInput {
        scenario: "cross_region",
        is_lan: false,
        cross_check_policy: CrossCheckPolicy::ProbeOnly,
        candidate_server: Some(&incomplete_delta),
        candidate_client: Some(&cli_clean),
        baseline_server: None,
        baseline_client: None,
        server_cross_check: None,
        client_cross_check: None,
    });
    assert!(rep_incomp.verdict.is_discard());

    // 7. Fail closed even if a tampered delta claims `complete: true` without UdpRcvbufErrors
    let mut tampered = srv_clean.clone();
    tampered.deltas.remove("UdpRcvbufErrors");
    let rep_tampered = evaluate_network_health_guard(&NetworkHealthInput {
        scenario: "cross_region",
        is_lan: false,
        cross_check_policy: CrossCheckPolicy::ProbeOnly,
        candidate_server: Some(&tampered),
        candidate_client: Some(&cli_clean),
        baseline_server: None,
        baseline_client: None,
        server_cross_check: None,
        client_cross_check: None,
    });
    assert!(rep_tampered.verdict.is_discard());

    // 8. Discard when supplied nstat cross-check fails (even in ProbeOnly mode)
    let xc_bad = NstatCrossCheckReport {
        probe_complete: true,
        missing_in_probe: vec![],
        missing_in_nstat: vec!["UdpRcvbufErrors".to_owned()],
        nstat_regressed: vec![],
        mismatches: vec![],
    };
    let rep_xc = evaluate_network_health_guard(&NetworkHealthInput {
        scenario: "cross_region",
        is_lan: false,
        cross_check_policy: CrossCheckPolicy::ProbeOnly,
        candidate_server: Some(&srv_clean),
        candidate_client: Some(&cli_clean),
        baseline_server: None,
        baseline_client: None,
        server_cross_check: Some(&xc_bad),
        client_cross_check: Some(&xc_bad),
    });
    assert!(rep_xc.verdict.is_discard());
    assert_eq!(rep_xc.discard_reasons.len(), 2);
}

#[test]
fn overload_guard_enforces_no_collapse_and_serializes_discards() {
    let ok = evaluate_overload_guard(10_000.0, 10_200.0, 0.005, 0.01).unwrap();
    assert!(ok.verdict.is_pass());

    let collapse = evaluate_overload_guard(10_000.0, 8_500.0, 0.02, 0.01).unwrap();
    assert!(matches!(collapse.verdict, GuardVerdict::Fail { .. }));

    // NaN/Inf inputs discard cleanly and roundtrip through serde_json
    let disc = evaluate_overload_guard(10_000.0, f64::NAN, f64::INFINITY, 0.01).unwrap();
    assert!(disc.verdict.is_discard());
    assert_eq!(disc.candidate_goodput_rps, None);
    assert_eq!(disc.candidate_error_rate, None);
    let json = serde_json::to_string(&disc).unwrap();
    let decoded: cargo_tokio_tune::stats::OverloadGuardReport =
        serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, disc);

    assert!(evaluate_overload_guard(10_000.0, 10_000.0, 0.0, 1.5).is_err());
}

// ============================================================================
// Minimax-regret & Mean-loss ranking
// ============================================================================

#[test]
fn minimax_regret_prevents_wan_winner_from_regressing_lan_and_disqualifies_failures() {
    let required = vec!["lan".to_owned(), "cross_region".to_owned()];

    // Candidate A wins big on WAN (0.60) but regresses LAN (1.05).
    // Candidate B wins steadily on both (0.85 LAN, 0.75 WAN) -> B MUST win minimax regret.
    let candidates = vec![
        CandidateEvaluation {
            candidate_id: "cand-wan-only".to_owned(),
            scenarios: vec![
                CandidateScenarioScore {
                    scenario: "lan".to_owned(),
                    guards_passed: true,
                    failure_reasons: vec![],
                    peak_p99_ns: 10_500_000.0,
                    baseline_peak_p99_ns: 10_000_000.0,
                    knee_rps: None,
                    baseline_knee_rps: None,
                },
                CandidateScenarioScore {
                    scenario: "cross_region".to_owned(),
                    guards_passed: true,
                    failure_reasons: vec![],
                    peak_p99_ns: 24_000_000.0,
                    baseline_peak_p99_ns: 40_000_000.0,
                    knee_rps: None,
                    baseline_knee_rps: None,
                },
            ],
        },
        CandidateEvaluation {
            candidate_id: "cand-balanced".to_owned(),
            scenarios: vec![
                CandidateScenarioScore {
                    scenario: "lan".to_owned(),
                    guards_passed: true,
                    failure_reasons: vec![],
                    peak_p99_ns: 8_500_000.0,
                    baseline_peak_p99_ns: 10_000_000.0,
                    knee_rps: None,
                    baseline_knee_rps: None,
                },
                CandidateScenarioScore {
                    scenario: "cross_region".to_owned(),
                    guards_passed: true,
                    failure_reasons: vec![],
                    peak_p99_ns: 30_000_000.0,
                    baseline_peak_p99_ns: 40_000_000.0,
                    knee_rps: None,
                    baseline_knee_rps: None,
                },
            ],
        },
        // Disqualified: failed idle CPU guard in lan
        CandidateEvaluation {
            candidate_id: "cand-busy-poll".to_owned(),
            scenarios: vec![
                CandidateScenarioScore {
                    scenario: "lan".to_owned(),
                    guards_passed: false,
                    failure_reasons: vec!["idle CPU +38%".to_owned()],
                    peak_p99_ns: 5_000_000.0,
                    baseline_peak_p99_ns: 10_000_000.0,
                    knee_rps: None,
                    baseline_knee_rps: None,
                },
                CandidateScenarioScore {
                    scenario: "cross_region".to_owned(),
                    guards_passed: true,
                    failure_reasons: vec![],
                    peak_p99_ns: 20_000_000.0,
                    baseline_peak_p99_ns: 40_000_000.0,
                    knee_rps: None,
                    baseline_knee_rps: None,
                },
            ],
        },
        // Disqualified: missing cross_region
        CandidateEvaluation {
            candidate_id: "cand-incomplete".to_owned(),
            scenarios: vec![CandidateScenarioScore {
                scenario: "lan".to_owned(),
                guards_passed: true,
                failure_reasons: vec![],
                peak_p99_ns: 7_000_000.0,
                baseline_peak_p99_ns: 10_000_000.0,
                knee_rps: None,
                baseline_knee_rps: None,
            }],
        },
    ];

    // Explicit peak-only objective (`knee_weight = 0.0`)
    let ranking = rank_minimax_regret(&required, &candidates, 0.0).unwrap();
    assert_eq!(ranking.winner.as_deref(), Some("cand-balanced"));
    assert_eq!(ranking.ranked.len(), 2);
    assert_eq!(ranking.ineligible.len(), 2);
    assert!((ranking.best_loss_by_scenario["lan"] - 0.85).abs() < 1e-12);
    assert!((ranking.best_loss_by_scenario["cross_region"] - 0.60).abs() < 1e-12);
    assert!((ranking.ranked[0].max_regret - 0.15).abs() < 1e-12);
    assert!((ranking.ranked[1].max_regret - 0.20).abs() < 1e-12);

    // Knee-weighted comparison (`knee_weight = 0.75`) MUST disqualify any candidate missing
    // knee measurements rather than letting it compete on a peak-only score!
    let mixed_knee_cands = vec![
        CandidateEvaluation {
            candidate_id: "no-knee-evidence".to_owned(),
            scenarios: vec![CandidateScenarioScore {
                scenario: "lan".to_owned(),
                guards_passed: true,
                failure_reasons: vec![],
                peak_p99_ns: 5_000_000.0,
                baseline_peak_p99_ns: 10_000_000.0,
                knee_rps: None,
                baseline_knee_rps: None,
            }],
        },
        CandidateEvaluation {
            candidate_id: "measured-2x-knee".to_owned(),
            scenarios: vec![CandidateScenarioScore {
                scenario: "lan".to_owned(),
                guards_passed: true,
                failure_reasons: vec![],
                peak_p99_ns: 9_000_000.0,
                baseline_peak_p99_ns: 10_000_000.0,
                knee_rps: Some(20_000.0),
                baseline_knee_rps: Some(10_000.0),
            }],
        },
    ];
    let knee_rank = rank_minimax_regret(&["lan".to_owned()], &mixed_knee_cands, 0.75).unwrap();
    assert_eq!(knee_rank.winner.as_deref(), Some("measured-2x-knee"));
    assert_eq!(knee_rank.ranked.len(), 1);
    assert!((knee_rank.ranked[0].scenario_loss["lan"] - 0.6).abs() < 1e-12);
    assert_eq!(knee_rank.ineligible.len(), 1);
    assert_eq!(knee_rank.ineligible[0].candidate_id, "no-knee-evidence");
    assert!(knee_rank.ineligible[0].reasons[0].contains("knee_weight > 0"));

    // Explicit peak-only objective (`knee_weight = 0.0`) uses peak-only for BOTH candidates
    let peak_only_rank = rank_minimax_regret(&["lan".to_owned()], &mixed_knee_cands, 0.0).unwrap();
    assert_eq!(peak_only_rank.winner.as_deref(), Some("no-knee-evidence"));
    assert_eq!(peak_only_rank.ranked.len(), 2);
    assert!((peak_only_rank.ranked[0].scenario_loss["lan"] - 0.5).abs() < 1e-12);
    assert!((peak_only_rank.ranked[1].scenario_loss["lan"] - 0.9).abs() < 1e-12);

    // 3-scenario test distinguishing MinimaxRegret vs MeanLoss
    let req3 = vec![
        "lan".to_owned(),
        "cross_region".to_owned(),
        "intercontinental".to_owned(),
    ];
    let cands3 = vec![
        CandidateEvaluation {
            candidate_id: "wan-specialist".to_owned(),
            scenarios: vec![
                CandidateScenarioScore {
                    scenario: "lan".to_owned(),
                    guards_passed: true,
                    failure_reasons: vec![],
                    peak_p99_ns: 11.0,
                    baseline_peak_p99_ns: 10.0,
                    knee_rps: Some(10_000.0),
                    baseline_knee_rps: Some(11_000.0),
                },
                CandidateScenarioScore {
                    scenario: "cross_region".to_owned(),
                    guards_passed: true,
                    failure_reasons: vec![],
                    peak_p99_ns: 6.0,
                    baseline_peak_p99_ns: 10.0,
                    knee_rps: Some(16_666.666_666_7),
                    baseline_knee_rps: Some(10_000.0),
                },
                CandidateScenarioScore {
                    scenario: "intercontinental".to_owned(),
                    guards_passed: true,
                    failure_reasons: vec![],
                    peak_p99_ns: 6.0,
                    baseline_peak_p99_ns: 10.0,
                    knee_rps: Some(16_666.666_666_7),
                    baseline_knee_rps: Some(10_000.0),
                },
            ],
        },
        CandidateEvaluation {
            candidate_id: "balanced".to_owned(),
            scenarios: vec![
                CandidateScenarioScore {
                    scenario: "lan".to_owned(),
                    guards_passed: true,
                    failure_reasons: vec![],
                    peak_p99_ns: 8.0,
                    baseline_peak_p99_ns: 10.0,
                    knee_rps: Some(12_500.0),
                    baseline_knee_rps: Some(10_000.0),
                },
                CandidateScenarioScore {
                    scenario: "cross_region".to_owned(),
                    guards_passed: true,
                    failure_reasons: vec![],
                    peak_p99_ns: 8.0,
                    baseline_peak_p99_ns: 10.0,
                    knee_rps: Some(12_500.0),
                    baseline_knee_rps: Some(10_000.0),
                },
                CandidateScenarioScore {
                    scenario: "intercontinental".to_owned(),
                    guards_passed: true,
                    failure_reasons: vec![],
                    peak_p99_ns: 8.0,
                    baseline_peak_p99_ns: 10.0,
                    knee_rps: Some(12_500.0),
                    baseline_knee_rps: Some(10_000.0),
                },
            ],
        },
    ];
    let mm = rank_candidates(&req3, &cands3, 0.5, AggregateMethod::MinimaxRegret).unwrap();
    assert_eq!(mm.winner.as_deref(), Some("balanced"));
    let ml = rank_candidates(&req3, &cands3, 0.5, AggregateMethod::MeanLoss).unwrap();
    assert_eq!(ml.winner.as_deref(), Some("wan-specialist"));

    // Baseline anchor <= 1.0: single candidate regressing LAN gets positive regret 0.05
    let single = rank_minimax_regret(&required, &candidates[..1], 0.0).unwrap();
    assert!((single.best_loss_by_scenario["lan"] - 1.0).abs() < 1e-12);
    assert!((single.ranked[0].scenario_regret["lan"] - 0.05).abs() < 1e-12);

    // Invalid inputs
    assert!(rank_minimax_regret(&[], &candidates, 0.0).is_err());
    assert!(rank_minimax_regret(&["lan".into(), "lan".into()], &candidates, 0.0).is_err());
    assert!(rank_minimax_regret(&required, &candidates, 1.5).is_err());
    assert!(
        rank_minimax_regret(
            &required,
            &[candidates[0].clone(), candidates[0].clone()],
            0.0
        )
        .is_err()
    );
}

// ============================================================================
// `trials-*.jsonl` persistence & validation tests
// ============================================================================

#[test]
fn trials_jsonl_roundtrip_append_and_validation_errors() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("nested").join("trials-0-x86_64.jsonl");

    let rec_base = make_trial_record("baseline", true, Regime::Idle);
    let rec_cand = make_trial_record("cand-001", false, Regime::Peak);
    let mut rec_disc = make_trial_record("cand-002", false, Regime::Peak);
    rec_disc.status = TrialStatus::Discarded {
        reason: "host CPU steal time 4.2% exceeded threshold".to_owned(),
    };

    write_trials_jsonl(&path, &[rec_base.clone(), rec_cand.clone()]).unwrap();
    append_trial_jsonl(&path, &rec_disc).unwrap();

    // Inject blank line and ensure reader skips it cleanly
    let mut raw = std::fs::read_to_string(&path).unwrap();
    raw.push('\n');
    std::fs::write(&path, raw).unwrap();

    let loaded = read_trials_jsonl(&path).unwrap();
    assert_eq!(loaded, vec![rec_base.clone(), rec_cand, rec_disc]);

    // Unsupported schema_version rejected on both write and read
    let mut bad_ver = rec_base.clone();
    bad_ver.schema_version = 99;
    assert!(append_trial_jsonl(&path, &bad_ver).is_err());

    let bad_path = dir.path().join("bad-ver.jsonl");
    let bad_line = serde_json::to_string(&bad_ver).unwrap();
    std::fs::write(&bad_path, format!("\n{bad_line}\n")).unwrap();
    let err = read_trials_jsonl(&bad_path).unwrap_err();
    assert!(matches!(err, StatsError::JsonlParse { line: 2, .. }));

    // Malformed JSON reports exact line number
    let corrupt_path = dir.path().join("corrupt.jsonl");
    let good_line = serde_json::to_string(&rec_base).unwrap();
    std::fs::write(&corrupt_path, format!("{good_line}\n{{not-json}}\n")).unwrap();
    let err2 = read_trials_jsonl(&corrupt_path).unwrap_err();
    assert!(matches!(err2, StatsError::JsonlParse { line: 2, .. }));

    // Validation catches non-monotonic latency, negative CPU, non-finite knob float, empty fields
    let mut non_mono = rec_base.clone();
    non_mono.latency.p95_ns = non_mono.latency.p99_ns + 1;
    assert!(non_mono.validate().is_err());

    let mut bad_cpu = rec_base.clone();
    bad_cpu.server_cpu_secs = Some(-1.0);
    assert!(bad_cpu.validate().is_err());

    let mut bad_knob = rec_base.clone();
    bad_knob
        .knobs
        .insert("bad".to_owned(), KnobValue::Float(f64::NAN));
    assert!(bad_knob.validate().is_err());

    let mut empty_id = rec_base;
    empty_id.scenario.clear();
    assert!(empty_id.validate().is_err());
}
