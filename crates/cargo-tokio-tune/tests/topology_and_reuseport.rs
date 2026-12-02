//! Phase 6 / P6.2 multi-core topology search & `SO_REUSEPORT` connection-migration
//! safety tests (`docs/design.md` §5, §9.5):
//! - Fail-closed `[topology]` validation refusing `quinn.*.endpoints > 1` without
//!   verified eBPF CID steering or explicit opt-in
//! - `SO_REUSEPORT` companion socket coherence across base & `when` overrides
//! - `bpftool prog list --json` eBPF `BPF_PROG_TYPE_SK_REUSEPORT` probe & parser
//! - Relative-to-host `worker_threads` ratios & separate I/O vs compute splits
//!   across 4/8/16/32/64 vCPUs (plus overcommit & fixed-integer warnings)
//! - Auto-coherence of `socket.<sock>.reuse_port = true` in Sobol materialization
//!   and class-specific `when` override emission
//! - End-to-end multi-core confirmation simulation (`plan` -> `fit` -> `emit`)
//!   and `verify` fail-closed gating.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use cargo_tokio_tune::harness_config::{
    EbpfCidRoutingMode, HarnessConfig, KnobValue, TopologyConfig,
};
use cargo_tokio_tune::pipeline::{
    COMMITTED_CANDIDATE_ID, ClassVerdict, EmitOptions, FitOptions, PipelineMode, PlanOptions,
    apply_knobs_to_profile, build_plan, run_emit, run_fit, synthesize_emitted_profile_with_matches,
};
use cargo_tokio_tune::provider::{CommandRunner, ExecOutput, ExecRequest, ProviderError};
use cargo_tokio_tune::stats::{
    AbOrder, LatencyPercentiles, Regime, TrialRecord, TrialStatus, write_trials_jsonl,
};
use cargo_tokio_tune::topology::{
    EbpfCidProbeResult, EbpfCidStatus, MIN_EBPF_SK_REUSEPORT_KERNEL,
    default_io_compute_split_candidates, default_worker_thread_ratio_candidates,
    evaluate_profile_topology_safety, evaluate_topology_scaling, parse_bpftool_reuseport_json,
    probe_ebpf_cid_steering,
};
use semver::Version;
use tokio_tune::{ByteSize, HostFingerprint, HostMatch, Meta, Profile};
use tokio_tune_probe::netns::TransportCountersDelta;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("tt-p62-{label}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn epyc_fp(cpus: usize) -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("AuthenticAMD".to_owned()),
        cpu_model: Some("AMD EPYC 9354 32-Core Processor".to_owned()),
        arch: "x86_64".to_owned(),
        cpus,
        l3_cache: Some(ByteSize::from_bytes(256 * 1024 * 1024)),
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-49-generic".to_owned()),
        numa_nodes: Some(1),
    }
}

fn intel_fp(cpus: usize) -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("GenuineIntel".to_owned()),
        cpu_model: Some("Intel(R) Xeon(R) Platinum 8370C".to_owned()),
        arch: "x86_64".to_owned(),
        cpus,
        l3_cache: None,
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1018-azure".to_owned()),
        numa_nodes: Some(1),
    }
}

fn clean_counters() -> TransportCountersDelta {
    let mut deltas = BTreeMap::new();
    for key in [
        "UdpRcvbufErrors",
        "UdpSndbufErrors",
        "UdpInErrors",
        "TcpRetransSegs",
        "TcpInSegs",
        "TcpOutSegs",
    ] {
        deltas.insert(key.to_owned(), 0);
    }
    deltas.insert("TcpOutSegs".to_owned(), 10_000);
    TransportCountersDelta {
        before_netns_inode: Some("net:[1]".to_owned()),
        after_netns_inode: Some("net:[1]".to_owned()),
        netns_verified: true,
        netns_mismatch: false,
        deltas,
        missing_counters: Vec::new(),
        regressed_counters: Vec::new(),
        parse_errors: Vec::new(),
        complete: true,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_trial(
    fp: &HostFingerprint,
    run_id: &str,
    shard_id: &str,
    cand_id: &str,
    is_baseline: bool,
    scenario: &str,
    regime: Regime,
    pair_index: Option<usize>,
    p50_ns: u64,
    p99_ns: u64,
    rps: f64,
    cpu_secs: f64,
    knobs: BTreeMap<String, KnobValue>,
) -> TrialRecord {
    TrialRecord {
        schema_version: 1,
        run_id: run_id.to_owned(),
        shard_id: shard_id.to_owned(),
        host_class: fp.class_id(),
        host_fingerprint: fp.clone(),
        host_page_size_bytes: Some(4096),
        candidate_id: cand_id.to_owned(),
        is_baseline,
        pair_index,
        ab_order: pair_index.map(|i| if i % 2 == 0 { AbOrder::Ab } else { AbOrder::Ba }),
        scenario: scenario.to_owned(),
        regime,
        knobs,
        offered_rps: rps,
        goodput_rps: rps,
        error_rate: 0.0,
        completed_requests: 10_000,
        latency: LatencyPercentiles {
            p50_ns,
            p90_ns: (p50_ns + p99_ns) / 2,
            p95_ns: (p50_ns + 3 * p99_ns) / 4,
            p99_ns,
            p999_ns: p99_ns + 100_000,
            max_ns: p99_ns + 500_000,
        },
        server_cpu_secs: Some(cpu_secs),
        host_steal_pct: Some(0.1),
        server_netns: Some(clean_counters()),
        client_netns: Some(clean_counters()),
        server_qdisc: None,
        client_qdisc: None,
        status: TrialStatus::Valid,
        timestamp_unix_ms: 1_700_000_000_000,
    }
}

fn base_harness_prefix() -> &'static str {
    r#"
[target]
run = "./bin/ref-server --quic 0.0.0.0:4433 --grpc 0.0.0.0:50051 --http 0.0.0.0:8080"
ready = { tcp = "127.0.0.1:8080" }

[[workload]]
name = "quic"
driver = "quinn"
target = "10.200.2.2:4433"
weight = 1.0

[[scenario]]
name = "lan"
netem = {}

[[scenario]]
name = "cross_region"
netem = { delay = "35ms", jitter = "2ms", loss = "0.02%", rate = "1Gbit" }

[slo]
p99 = "250ms"

[objective]
min_pairs = 3
"#
}

fn base_multicore_profile_toml() -> &'static str {
    r#"
schema_version = 2

[network]
target_rtt = "70ms"
target_bandwidth = "1Gbit"

[runtime.io]
flavor = "multi_thread"
worker_threads = "cgroup / 2"

[runtime.compute]
flavor = "multi_thread"
worker_threads = "cgroup / 2"

[socket.quic_udp]
recv_buffer = "4MiB"
send_buffer = "4MiB"

[quinn.public]
socket = "quic_udp"
endpoints = 1
congestion = "bbr"
"#
}

// ============================================================================
// Test 1: HarnessConfig fail-closed SO_REUSEPORT connection-migration guards
// ============================================================================

#[test]
fn harness_config_reuseport_connection_migration_guard_fail_closed() {
    let prefix = base_harness_prefix();

    // 1a. Default [topology] refuses categorical `quinn.public.endpoints > 1`.
    let raw_cat = format!("{prefix}\n[space.quinn.public]\nendpoints = [1, 2, 4]\n");
    let err = HarnessConfig::from_toml_str(&raw_cat).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("space.quinn.public.endpoints")
            && msg.contains("SO_REUSEPORT")
            && msg.contains("connection migration"),
        "expected fail-closed SO_REUSEPORT guard error, got: {msg}"
    );

    // 1b. Default [topology] refuses range `quinn.public.endpoints` with upper > 1.
    let raw_range = format!(
        "{prefix}\n[space.quinn.public]\nendpoints = {{ range = [1, 4], scale = \"linear\" }}\n"
    );
    assert!(HarnessConfig::from_toml_str(&raw_range).is_err());

    // 1c. Default [topology] accepts `endpoints = [1]` (no multi-endpoint sharding).
    let raw_one = format!("{prefix}\n[space.quinn.public]\nendpoints = [1]\n");
    assert!(HarnessConfig::from_toml_str(&raw_one).is_ok());

    // 1d. `advisory_only` alone does NOT authorize `endpoints > 1`.
    let raw_adv = format!(
        "{prefix}\n[topology]\nebpf_cid_routing = \"advisory_only\"\n\n[space.quinn.public]\nendpoints = [1, 2]\n"
    );
    assert!(HarnessConfig::from_toml_str(&raw_adv).is_err());

    // 1e. `verified` without `ebpf_cid_program` is refused.
    let raw_missing_prog = format!(
        "{prefix}\n[topology]\nebpf_cid_routing = \"verified\"\n\n[space.quinn.public]\nendpoints = [1, 2]\n"
    );
    let err = HarnessConfig::from_toml_str(&raw_missing_prog).unwrap_err();
    assert!(err.to_string().contains("ebpf_cid_program"));

    // 1f. Whitespace-only or control-char `ebpf_cid_program` and `min_confirm_vcpus = 0` refused.
    let raw_blank_prog = format!("{prefix}\n[topology]\nebpf_cid_program = \"   \"\n");
    assert!(HarnessConfig::from_toml_str(&raw_blank_prog).is_err());
    let raw_ctrl_prog = format!("{prefix}\n[topology]\nebpf_cid_program = \"cid\\nprog\"\n");
    assert!(HarnessConfig::from_toml_str(&raw_ctrl_prog).is_err());
    let raw_zero_vcpu = format!("{prefix}\n[topology]\nmin_confirm_vcpus = 0\n");
    assert!(HarnessConfig::from_toml_str(&raw_zero_vcpu).is_err());

    // 1g. Explicit opt-in `allow_unsafe_reuseport_migration = true` authorizes search.
    let raw_opt_in = format!(
        "{prefix}\n[topology]\nallow_unsafe_reuseport_migration = true\nebpf_cid_routing = \"advisory_only\"\n\n[space.quinn.public]\nendpoints = [1, 2, 4]\n"
    );
    let cfg = HarnessConfig::from_toml_str(&raw_opt_in).unwrap();
    assert!(cfg.topology.permits_multi_endpoint_reuseport());
    assert_eq!(
        cfg.topology.ebpf_cid_routing,
        EbpfCidRoutingMode::AdvisoryOnly
    );

    // 1h. Verified eBPF CID-steering with `ebpf_cid_program` authorizes search.
    let raw_verified = format!(
        "{prefix}\n[topology]\nebpf_cid_routing = \"verified\"\nebpf_cid_program = \"/sys/fs/bpf/quinn_cid\"\n\n[space.quinn.public]\nendpoints = [1, 2, 4]\n"
    );
    let cfg = HarnessConfig::from_toml_str(&raw_verified).unwrap();
    assert!(cfg.topology.permits_multi_endpoint_reuseport());
    assert_eq!(cfg.topology.ebpf_cid_routing, EbpfCidRoutingMode::Verified);
    assert_eq!(cfg.topology.min_confirm_vcpus, 8);
}

// ============================================================================
// Test 2: Profile-level SO_REUSEPORT, companion socket, eBPF, and vCPU guards
// ============================================================================

#[test]
fn evaluate_profile_topology_safety_covers_all_reuseport_and_ebpf_guards() {
    let base_multi = Profile::from_toml_str(
        r#"
schema_version = 2

[runtime.main]
worker_threads = "cgroup"

[socket.quic_udp]
recv_buffer = "4MiB"
send_buffer = "4MiB"
reuse_port = true

[quinn.public]
socket = "quic_udp"
endpoints = 4
"#,
    )
    .unwrap();

    // 2a. Refused by default when neither verified eBPF nor explicit opt-in is set.
    let default_cfg = TopologyConfig::default();
    let rep = evaluate_profile_topology_safety(&base_multi, &default_cfg, &[16], None);
    assert!(!rep.passed);
    assert!(rep.has_multi_endpoint);
    assert_eq!(rep.max_endpoints, 4);
    assert!(
        rep.errors
            .iter()
            .any(|e| e.contains("SO_REUSEPORT") && e.contains("BPF_PROG_TYPE_SK_REUSEPORT"))
    );

    // 2b. Missing socket reference or `reuse_port != true` fails closed.
    let no_rp = Profile::from_toml_str(
        r#"
schema_version = 2
[socket.quic_udp]
recv_buffer = "4MiB"
[quinn.public]
socket = "quic_udp"
endpoints = 2
"#,
    )
    .unwrap();
    let opt_in_cfg = TopologyConfig {
        allow_unsafe_reuseport_migration: true,
        ..TopologyConfig::default()
    };
    let rep_no_rp = evaluate_profile_topology_safety(&no_rp, &opt_in_cfg, &[16], None);
    assert!(!rep_no_rp.passed);
    assert!(
        rep_no_rp
            .errors
            .iter()
            .any(|e| e.contains("[socket.quic_udp].reuse_port = true"))
    );

    let mut no_sock = no_rp.clone();
    no_sock.quinn.get_mut("public").unwrap().socket = None;
    let rep_no_sock = evaluate_profile_topology_safety(&no_sock, &opt_in_cfg, &[16], None);
    assert!(!rep_no_sock.passed);
    assert!(
        rep_no_sock
            .errors
            .iter()
            .any(|e| e.contains("referenced `[socket.<name>]`"))
    );

    let mut missing_sock = no_rp.clone();
    missing_sock.socket.clear();
    let rep_missing_sock =
        evaluate_profile_topology_safety(&missing_sock, &opt_in_cfg, &[16], None);
    assert!(!rep_missing_sock.passed);
    assert!(
        rep_missing_sock
            .errors
            .iter()
            .any(|e| e.contains("missing `[socket.quic_udp]`"))
    );

    // 2c. Base `endpoints = 2` with a `[[socket.quic_udp.when]]` disabling `reuse_port = false` fails!
    let disabled_in_when = Profile::from_toml_str(
        r#"
schema_version = 2
[socket.quic_udp]
recv_buffer = "4MiB"
reuse_port = true

[[socket.quic_udp.when]]
match = { cpu_vendor = "GenuineIntel" }
reuse_port = false

[quinn.public]
socket = "quic_udp"
endpoints = 2
"#,
    )
    .unwrap();
    let rep_dis = evaluate_profile_topology_safety(&disabled_in_when, &opt_in_cfg, &[16], None);
    assert!(!rep_dis.passed);

    // 2d. Class-specific `[[quinn.public.when]]` `endpoints = 4` requires matching `reuse_port = true`.
    let when_only_no_rp = Profile::from_toml_str(
        r#"
schema_version = 2
[socket.quic_udp]
recv_buffer = "4MiB"
[quinn.public]
socket = "quic_udp"
endpoints = 1
[[quinn.public.when]]
match = { cpu_vendor = "AuthenticAMD" }
endpoints = 4
"#,
    )
    .unwrap();
    assert!(!evaluate_profile_topology_safety(&when_only_no_rp, &opt_in_cfg, &[16], None).passed);

    let when_only_with_rp = Profile::from_toml_str(
        r#"
schema_version = 2
[socket.quic_udp]
recv_buffer = "4MiB"
[[socket.quic_udp.when]]
match = { cpu_vendor = "AuthenticAMD" }
reuse_port = true
[quinn.public]
socket = "quic_udp"
endpoints = 1
[[quinn.public.when]]
match = { cpu_vendor = "AuthenticAMD" }
endpoints = 4
"#,
    )
    .unwrap();
    assert!(evaluate_profile_topology_safety(&when_only_with_rp, &opt_in_cfg, &[16], None).passed);

    // 2e. Explicit opt-in passes WITH a migration warning and advisory Markdown.
    let rep_opt = evaluate_profile_topology_safety(&base_multi, &opt_in_cfg, &[16], None);
    assert!(rep_opt.passed);
    assert!(rep_opt.warnings.iter().any(|w| w.contains("NAT rebinding")));
    assert!(rep_opt.advisory_notes_md.contains("Unverified"));
    assert!(
        rep_opt
            .advisory_notes_md
            .contains(&MIN_EBPF_SK_REUSEPORT_KERNEL.to_string())
    );

    // 2f. Advisory-only + opt-in renders advisory-only status line.
    let adv_cfg = TopologyConfig {
        allow_unsafe_reuseport_migration: true,
        ebpf_cid_routing: EbpfCidRoutingMode::AdvisoryOnly,
        ..TopologyConfig::default()
    };
    let rep_adv = evaluate_profile_topology_safety(&base_multi, &adv_cfg, &[16], None);
    assert!(rep_adv.passed);
    assert!(rep_adv.advisory_notes_md.contains("Advisory-only mode"));

    // 2g. Verified eBPF passes without unverified warning; live `NotAttached` probe fails closed!
    let verified_cfg = TopologyConfig {
        ebpf_cid_routing: EbpfCidRoutingMode::Verified,
        ebpf_cid_program: Some("/sys/fs/bpf/quinn_cid".to_owned()),
        ..TopologyConfig::default()
    };
    let rep_ver = evaluate_profile_topology_safety(&base_multi, &verified_cfg, &[16], None);
    assert!(rep_ver.passed);
    assert!(rep_ver.warnings.is_empty());
    assert!(rep_ver.advisory_notes_md.contains("Declared verified"));

    let probe_missing = EbpfCidProbeResult {
        status: EbpfCidStatus::NotAttached,
        program_name: None,
        program_id: None,
        details: "no attached sk_reuseport program".to_owned(),
    };
    let rep_mismatch =
        evaluate_profile_topology_safety(&base_multi, &verified_cfg, &[16], Some(&probe_missing));
    assert!(!rep_mismatch.passed);
    assert!(
        rep_mismatch
            .errors
            .iter()
            .any(|e| e.contains("live bpftool probe"))
    );

    // 2h. Live `VerifiedAttached` probe satisfies the guard and renders live proof.
    let probe_ok = EbpfCidProbeResult {
        status: EbpfCidStatus::VerifiedAttached,
        program_name: Some("quinn_cid_route".to_owned()),
        program_id: Some(77),
        details: "verified attached BPF_PROG_TYPE_SK_REUSEPORT program `quinn_cid_route` (id 77)"
            .to_owned(),
    };
    let rep_live =
        evaluate_profile_topology_safety(&base_multi, &default_cfg, &[16], Some(&probe_ok));
    assert!(rep_live.passed);
    assert!(
        rep_live
            .advisory_notes_md
            .contains("Verified live via bpftool")
    );

    // 2i. Low-vCPU confirmation emits §9.5 transferability warning (< min_confirm_vcpus = 8).
    let rep_small = evaluate_profile_topology_safety(&base_multi, &verified_cfg, &[2, 4], None);
    assert!(rep_small.passed);
    assert!(
        rep_small
            .warnings
            .iter()
            .any(|w| w.contains("≤4-vCPU") && w.contains("tokio-tune-prod-confirm.yml"))
    );
}

// ============================================================================
// Test 3: bpftool eBPF SK_REUSEPORT parser & probe runner
// ============================================================================

struct MockBpftoolRunner {
    outcome: Result<ExecOutput, String>,
}

impl CommandRunner for MockBpftoolRunner {
    fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        assert_eq!(req.program, "bpftool");
        assert_eq!(req.args, vec!["prog", "list", "--json"]);
        match &self.outcome {
            Ok(o) => Ok(o.clone()),
            Err(msg) => Err(ProviderError::CommandIo {
                program: "bpftool".to_owned(),
                source: std::io::Error::new(std::io::ErrorKind::NotFound, msg.clone()),
            }),
        }
    }
}

#[test]
fn bpftool_ebpf_cid_steering_probe_and_parser() {
    let sample_json = r#"[
        {"id": 11, "type": "xdp", "name": "xdp_drop"},
        {"id": 42, "type": "sk_reuseport", "name": "quinn_cid_route"}
    ]"#;

    let hit = parse_bpftool_reuseport_json(sample_json, Some("/sys/fs/bpf/quinn_cid"));
    assert_eq!(hit.status, EbpfCidStatus::VerifiedAttached);
    assert_eq!(hit.program_name.as_deref(), Some("quinn_cid_route"));
    assert_eq!(hit.program_id, Some(42));

    let miss_filter = parse_bpftool_reuseport_json(sample_json, Some("other_prog"));
    assert_eq!(miss_filter.status, EbpfCidStatus::NotAttached);
    assert!(miss_filter.details.contains("other_prog"));

    let empty = parse_bpftool_reuseport_json("[]", None);
    assert_eq!(empty.status, EbpfCidStatus::NotAttached);

    let non_arr = parse_bpftool_reuseport_json("{}", None);
    assert_eq!(non_arr.status, EbpfCidStatus::Unavailable);

    let bad_json = parse_bpftool_reuseport_json("{not json", None);
    assert_eq!(bad_json.status, EbpfCidStatus::Unavailable);

    let runner_ok = MockBpftoolRunner {
        outcome: Ok(ExecOutput {
            exit_code: 0,
            stdout: sample_json.to_owned(),
            stderr: String::new(),
        }),
    };
    let probed_ok = probe_ebpf_cid_steering(&runner_ok, Some("quinn_cid"));
    assert_eq!(probed_ok.status, EbpfCidStatus::VerifiedAttached);

    let runner_eperm = MockBpftoolRunner {
        outcome: Ok(ExecOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "Error: can't get next program: Operation not permitted".to_owned(),
        }),
    };
    let probed_eperm = probe_ebpf_cid_steering(&runner_eperm, None);
    assert_eq!(probed_eperm.status, EbpfCidStatus::Unavailable);
    assert!(probed_eperm.details.contains("status 1"));

    let runner_missing = MockBpftoolRunner {
        outcome: Err("No such file or directory".to_owned()),
    };
    let probed_missing = probe_ebpf_cid_steering(&runner_missing, None);
    assert_eq!(probed_missing.status, EbpfCidStatus::Unavailable);
    assert!(probed_missing.details.contains("bpftool unavailable"));
}

// ============================================================================
// Test 4: Relative-to-host scaling & multi-runtime overcommit detection
// ============================================================================

#[test]
fn relative_to_host_topology_scaling_and_overcommit_detection() {
    let ratios = default_worker_thread_ratio_candidates();
    assert_eq!(ratios.len(), 4);
    for ratio in &ratios {
        let mut knobs = BTreeMap::new();
        knobs.insert("tokio.main.worker_threads".to_owned(), ratio.clone());
        let rep = evaluate_topology_scaling(&knobs, &[4, 8, 16, 32, 64], false).unwrap();
        assert_eq!(rep.rows.len(), 5);
        assert!(rep.fixed_absolute_runtimes.is_empty());
        assert!(rep.warnings.is_empty());
        for row in &rep.rows {
            assert!(!row.overcommitted);
            assert!(row.total_worker_threads >= 1 && row.total_worker_threads <= row.host_vcpus);
        }
    }

    // All curated I/O + compute splits scale across 4..=64 vCPUs without overcommit!
    let splits = default_io_compute_split_candidates();
    assert_eq!(splits.len(), 3);
    for split in &splits {
        let mut knobs = BTreeMap::new();
        knobs.insert(
            "tokio.io.worker_threads".to_owned(),
            KnobValue::String(split.io_worker_threads.clone()),
        );
        knobs.insert(
            "tokio.compute.worker_threads".to_owned(),
            KnobValue::String(split.compute_worker_threads.clone()),
        );
        knobs.insert("quinn.public.endpoints".to_owned(), KnobValue::Int(4));
        knobs.insert("tokio.io.event_interval".to_owned(), KnobValue::Int(61));
        knobs.insert("sysctl.net.core.busy_poll".to_owned(), KnobValue::Int(0));
        let rep = evaluate_topology_scaling(&knobs, &[4, 8, 16, 32, 64], false).unwrap();
        assert!(
            rep.warnings.is_empty(),
            "split {} produced unexpected warnings: {:?}",
            split.label,
            rep.warnings
        );
        for row in &rep.rows {
            assert!(
                !row.overcommitted,
                "split {} overcommitted on {}-vCPU: {:?}",
                split.label, row.host_vcpus, row
            );
        }
    }

    // Overcommitted split warns when `allow_overcommit = false`, silent when `true`.
    let mut over_knobs = BTreeMap::new();
    over_knobs.insert(
        "tokio.io.worker_threads".to_owned(),
        KnobValue::String("cgroup * 3 / 4".to_owned()),
    );
    over_knobs.insert(
        "tokio.compute.worker_threads".to_owned(),
        KnobValue::String("cgroup * 3 / 4".to_owned()),
    );
    let over_rep = evaluate_topology_scaling(&over_knobs, &[8, 16], false).unwrap();
    assert!(over_rep.rows.iter().all(|r| r.overcommitted));
    assert_eq!(over_rep.warnings.len(), 2);
    let over_ok = evaluate_topology_scaling(&over_knobs, &[8, 16], true).unwrap();
    assert!(over_ok.warnings.is_empty());

    // Fixed integer `worker_threads` emits portability warning.
    let mut fixed_knobs = BTreeMap::new();
    fixed_knobs.insert("tokio.main.worker_threads".to_owned(), KnobValue::Int(8));
    let fixed_rep = evaluate_topology_scaling(&fixed_knobs, &[4, 16], false).unwrap();
    assert_eq!(fixed_rep.fixed_absolute_runtimes, vec!["main"]);
    assert!(
        fixed_rep
            .warnings
            .iter()
            .any(|w| w.contains("fixed integer"))
    );

    // Invalid inputs fail cleanly.
    assert!(evaluate_topology_scaling(&fixed_knobs, &[0], false).is_err());
    let mut bad_expr = BTreeMap::new();
    bad_expr.insert(
        "tokio.main.worker_threads".to_owned(),
        KnobValue::String("not_an_expr".to_owned()),
    );
    assert!(evaluate_topology_scaling(&bad_expr, &[8], false).is_err());
    let mut bad_type = BTreeMap::new();
    bad_type.insert(
        "tokio.main.worker_threads".to_owned(),
        KnobValue::Bool(true),
    );
    assert!(evaluate_topology_scaling(&bad_type, &[8], false).is_err());
}

// ============================================================================
// Test 5: Auto-coherence of `reuse_port = true` in Sobol & class `when` emission
// ============================================================================

#[test]
fn sobol_apply_knobs_and_when_override_auto_aligns_reuseport() {
    let base = Profile::from_toml_str(
        r#"
schema_version = 2

[socket.quic_udp]
recv_buffer = "4MiB"
send_buffer = "4MiB"

[[socket.quic_udp.when]]
match = { cpu_vendor = "AuthenticAMD" }
reuse_port = false

[quinn.public]
socket = "quic_udp"
endpoints = 1
"#,
    )
    .unwrap();

    // Auto-aligns `socket.quic_udp.reuse_port = true` and clears conflicting `when` override.
    let mut knobs = BTreeMap::new();
    knobs.insert("quinn.public.endpoints".to_owned(), KnobValue::Int(4));
    let mat = apply_knobs_to_profile(&base, &knobs).unwrap();
    assert_eq!(mat.profile.quinn["public"].endpoints, Some(4));
    assert_eq!(mat.profile.socket["quic_udp"].reuse_port, Some(true));
    assert!(mat.profile.socket["quic_udp"].when.is_empty());

    // Explicit `socket.quic_udp.reuse_port = false` is respected (not silently overwritten).
    knobs.insert(
        "socket.quic_udp.reuse_port".to_owned(),
        KnobValue::Bool(false),
    );
    let mat_explicit = apply_knobs_to_profile(&base, &knobs).unwrap();
    assert_eq!(
        mat_explicit.profile.socket["quic_udp"].reuse_port,
        Some(false)
    );

    // Class-specific `when` override emission: AMD 16-vCPU adopts `endpoints = 4`,
    // while Intel 4-vCPU does not -> emits `[[quinn.public.when]]` AND matching
    // `[[socket.quic_udp.when]]` `reuse_port = true`, leaving base untouched!
    let clean_base = Profile::from_toml_str(base_multicore_profile_toml()).unwrap();
    let amd_fp = epyc_fp(16);
    let amd_match = HostMatch {
        cpu_vendor: amd_fp.cpu_vendor.clone(),
        cpu_model: amd_fp.cpu_model.clone(),
        arch: Some(amd_fp.arch.clone()),
        cpus: Some(amd_fp.cpus),
        ..HostMatch::default()
    };
    let mut amd_knobs = BTreeMap::new();
    amd_knobs.insert("quinn.public.endpoints".to_owned(), KnobValue::Int(4));
    amd_knobs.insert(
        "socket.quic_udp.recv_buffer".to_owned(),
        KnobValue::String("8MiB".to_owned()),
    );
    let mut adopted = BTreeMap::new();
    adopted.insert(amd_fp.class_id(), (amd_fp.clone(), amd_match, amd_knobs));

    let emitted = synthesize_emitted_profile_with_matches(
        &clean_base,
        &adopted,
        false, // class-scoped `when` emission
        Meta::default(),
    )
    .unwrap();
    assert_eq!(emitted.quinn["public"].endpoints, Some(1));
    assert_eq!(emitted.quinn["public"].when.len(), 1);
    assert_eq!(emitted.quinn["public"].when[0].endpoints, Some(4));
    assert_eq!(emitted.socket["quic_udp"].reuse_port, None);
    assert_eq!(emitted.socket["quic_udp"].when.len(), 1);
    assert_eq!(emitted.socket["quic_udp"].when[0].reuse_port, Some(true));

    let ver_cfg = TopologyConfig {
        ebpf_cid_routing: EbpfCidRoutingMode::Verified,
        ebpf_cid_program: Some("quinn_cid".to_owned()),
        ..TopologyConfig::default()
    };
    let guard = evaluate_profile_topology_safety(&emitted, &ver_cfg, &[16], None);
    assert!(
        guard.passed,
        "expected coherent class when override: {:?}",
        guard.errors
    );
}

// ============================================================================
// Test 6: End-to-end multi-core confirmation simulation (16 vCPU + 4 vCPU warning)
// ============================================================================

#[test]
fn multicore_confirmation_simulation_emits_relative_topology_reuseport_and_host_notes() {
    let dir = temp_dir("multicore-e2e");
    let base_profile_path = dir.join("base-profile.toml");
    fs::write(&base_profile_path, base_multicore_profile_toml()).unwrap();

    let harness_toml = format!(
        r#"{}
[topology]
ebpf_cid_routing = "verified"
ebpf_cid_program = "/sys/fs/bpf/quinn_cid_steering"
min_confirm_vcpus = 8

[space.tokio.io]
worker_threads = ["cgroup / 4", "cgroup / 2"]

[space.tokio.compute]
worker_threads = ["cgroup * 3 / 4", "cgroup / 2"]

[space.quinn.public]
endpoints = [1, 2, 4]
"#,
        base_harness_prefix()
    );
    let harness = HarnessConfig::from_toml_str(&harness_toml).unwrap();

    let plan_opts = PlanOptions {
        mode: PipelineMode::Tune,
        run_id: "run-multicore-p62".to_owned(),
        service: Some("edge-gw".to_owned()),
        profile_path: Some(base_profile_path.clone()),
        shards: 1,
        confirm_shards: Some(1),
        points: Some(6),
        runners: vec!["self-hosted-epyc-16".to_owned()],
        min_shards_per_class: 1,
        top_k: 3,
        ..PlanOptions::default()
    };
    let plan = build_plan(&harness, &plan_opts).unwrap();
    let cands = &plan.explore_shards[0].candidates;
    assert_eq!(cands.len(), 6);

    // Pick a winning candidate that has `quinn.public.endpoints > 1` (or inject one deterministically
    // from the planned candidates — check if Sobol already generated `endpoints == 4` and `cgroup / 4`).
    let winner_idx = cands
        .iter()
        .position(|c| {
            c.knobs.get("quinn.public.endpoints") == Some(&KnobValue::Int(4))
                && c.knobs.get("tokio.io.worker_threads")
                    == Some(&KnobValue::String("cgroup / 4".to_owned()))
                && c.knobs.get("tokio.compute.worker_threads")
                    == Some(&KnobValue::String("cgroup * 3 / 4".to_owned()))
        })
        .unwrap_or_else(|| {
            cands
                .iter()
                .position(|c| {
                    matches!(
                        c.knobs.get("quinn.public.endpoints"),
                        Some(KnobValue::Int(n)) if *n > 1
                    )
                })
                .expect("Sobol design must include at least one multi-endpoint candidate")
        });
    let winner = &cands[winner_idx];
    let expected_io = match winner.knobs.get("tokio.io.worker_threads") {
        Some(KnobValue::String(s)) => s.clone(),
        other => panic!("unexpected io worker_threads: {other:?}"),
    };
    let expected_compute = match winner.knobs.get("tokio.compute.worker_threads") {
        Some(KnobValue::String(s)) => s.clone(),
        other => panic!("unexpected compute worker_threads: {other:?}"),
    };
    let expected_endpoints = match winner.knobs.get("quinn.public.endpoints") {
        Some(KnobValue::Int(n)) => *n as usize,
        other => panic!("unexpected endpoints: {other:?}"),
    };
    assert!(expected_endpoints > 1);

    // Simulate 16-vCPU EPYC exploration & confirmation.
    let fp16 = epyc_fp(16);
    let mut explore_recs = Vec::new();
    for scen in ["lan", "cross_region"] {
        let base_peak = if scen == "lan" { 8_000_000 } else { 95_000_000 };
        let base_idle = if scen == "lan" { 800_000 } else { 70_000_000 };
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            let (b_p50, b_p99, rps, cpu) = match regime {
                Regime::Idle => (base_idle, base_idle + 150_000, 200.0, 0.10),
                Regime::Moderate => (base_idle + 200_000, base_idle + 500_000, 4000.0, 0.60),
                Regime::Peak => (base_peak / 2, base_peak, 8000.0, 1.40),
                Regime::Overload => (base_peak, base_peak + 8_000_000, 9000.0, 1.55),
                Regime::Knee => unreachable!(),
            };
            explore_recs.push(make_trial(
                &fp16,
                &plan.run_id,
                "shard-0-X64",
                "baseline",
                true,
                scen,
                regime,
                None,
                b_p50,
                b_p99,
                rps,
                cpu,
                BTreeMap::new(),
            ));
            for (idx, cand) in cands.iter().enumerate() {
                let peak_mult = if idx == winner_idx { 0.62 } else { 0.92 };
                let (c_p50, c_p99) = match regime {
                    Regime::Peak => (
                        ((b_p50 as f64) * peak_mult) as u64,
                        ((b_p99 as f64) * peak_mult) as u64,
                    ),
                    _ => (b_p50, b_p99),
                };
                explore_recs.push(make_trial(
                    &fp16,
                    &plan.run_id,
                    "shard-0-X64",
                    &cand.candidate_id,
                    false,
                    scen,
                    regime,
                    None,
                    c_p50,
                    c_p99,
                    rps,
                    cpu,
                    cand.knobs.clone(),
                ));
            }
        }
    }
    let explore_path = dir.join("trials-0-X64.jsonl");
    write_trials_jsonl(&explore_path, &explore_recs).unwrap();

    let fit = run_fit(
        &harness,
        &plan,
        &FitOptions {
            trials_files: vec![explore_path],
            ..FitOptions::default()
        },
    )
    .unwrap();
    let fit_path = dir.join("fit.json");
    fit.write_to_file(&fit_path).unwrap();

    let top_cands = &fit.per_class[&fp16.class_id()].top_k;
    assert!(
        top_cands
            .iter()
            .any(|t| t.candidate.candidate_id == winner.candidate_id),
        "winning multi-core candidate must enter top_k"
    );

    let mut confirm_recs = Vec::new();
    for pair in 0..4usize {
        let jit = (pair as u64) * 8_000;
        for scen in ["lan", "cross_region"] {
            let base_peak = if scen == "lan" { 8_000_000 } else { 95_000_000 };
            let base_idle = if scen == "lan" { 800_000 } else { 70_000_000 };
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                let (b_p50, b_p99) = match regime {
                    Regime::Idle => (base_idle + jit, base_idle + 150_000 + jit),
                    Regime::Moderate => (base_idle + 200_000 + jit, base_idle + 500_000 + jit),
                    Regime::Peak => (base_peak / 2 + jit, base_peak + jit),
                    Regime::Overload => (base_peak + jit, base_peak + 8_000_000 + jit),
                    Regime::Knee => unreachable!(),
                };
                confirm_recs.push(make_trial(
                    &fp16,
                    &plan.run_id,
                    "shard-0-X64",
                    "baseline",
                    true,
                    scen,
                    regime,
                    Some(pair),
                    b_p50,
                    b_p99,
                    8000.0,
                    0.60,
                    BTreeMap::new(),
                ));
                for item in top_cands {
                    let mult = if item.candidate.candidate_id == winner.candidate_id {
                        0.62
                    } else {
                        0.92
                    };
                    let (c_p50, c_p99) = match regime {
                        Regime::Peak => (
                            ((b_p50 as f64) * mult) as u64,
                            ((b_p99 as f64) * mult) as u64,
                        ),
                        _ => (b_p50, b_p99),
                    };
                    confirm_recs.push(make_trial(
                        &fp16,
                        &plan.run_id,
                        "shard-0-X64",
                        &item.candidate.candidate_id,
                        false,
                        scen,
                        regime,
                        Some(pair),
                        c_p50,
                        c_p99,
                        8000.0,
                        0.60,
                        item.candidate.knobs.clone(),
                    ));
                }
            }
        }
    }
    let confirm_path = dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(&confirm_path, &confirm_recs).unwrap();

    let out_dir = dir.join("tuning/edge-gw");
    let mut emit_opts = EmitOptions::new(PipelineMode::Tune, "edge-gw");
    emit_opts.confirm_files = vec![confirm_path];
    emit_opts.fit_path = Some(fit_path);
    emit_opts.profile_path = Some(base_profile_path.clone());
    emit_opts.out_dir = Some(out_dir.clone());

    let emitted = run_emit(&harness, &plan, &emit_opts).unwrap();
    assert!(emitted.report.overall_passed);
    assert_eq!(
        emitted.report.per_class[&fp16.class_id()].verdict,
        ClassVerdict::Adopt
    );
    assert!(
        !emitted
            .report
            .notes
            .iter()
            .any(|n| n.contains("min_confirm_vcpus")),
        "16-vCPU confirmation must not emit small-runner transferability warning"
    );

    // Load emitted `profile.toml` and verify relative-to-host scaling across 8 & 32 vCPUs!
    let profile_raw = fs::read_to_string(out_dir.join("profile.toml")).unwrap();
    let emitted_profile = Profile::from_toml_str(&profile_raw).unwrap();
    assert_eq!(
        emitted_profile.quinn["public"].endpoints,
        Some(expected_endpoints)
    );
    assert_eq!(
        emitted_profile.socket["quic_udp"].reuse_port,
        Some(true),
        "multi-endpoint QUIC winner must auto-align companion socket reuse_port = true"
    );
    assert_eq!(
        emitted_profile.runtime["io"]
            .worker_threads
            .as_ref()
            .unwrap()
            .as_str(),
        expected_io
    );
    assert_eq!(
        emitted_profile.runtime["compute"]
            .worker_threads
            .as_ref()
            .unwrap()
            .as_str(),
        expected_compute
    );

    let resolved_8 = emitted_profile.resolve(&epyc_fp(8)).unwrap();
    let resolved_32 = emitted_profile.resolve(&epyc_fp(32)).unwrap();
    let io_8 = resolved_8.runtime["io"]
        .worker_threads
        .as_ref()
        .unwrap()
        .value
        .effective;
    let io_32 = resolved_32.runtime["io"]
        .worker_threads
        .as_ref()
        .unwrap()
        .value
        .effective;
    let comp_8 = resolved_8.runtime["compute"]
        .worker_threads
        .as_ref()
        .unwrap()
        .value
        .effective;
    let comp_32 = resolved_32.runtime["compute"]
        .worker_threads
        .as_ref()
        .unwrap()
        .value
        .effective;
    assert_eq!(
        io_32,
        io_8 * 4,
        "relative io worker_threads must scale 4× from 8 -> 32 vCPUs"
    );
    assert_eq!(
        comp_32,
        comp_8 * 4,
        "relative compute worker_threads must scale 4× from 8 -> 32 vCPUs"
    );
    assert!(
        io_32 + comp_32 <= 32,
        "emitted I/O + compute split must not oversubscribe 32 vCPUs"
    );

    // Verify `host-notes.md` includes QUIC SO_REUSEPORT, eBPF CID-steering, and split-runtime notes.
    let host_notes = fs::read_to_string(out_dir.join("host-notes.md")).unwrap();
    assert!(host_notes.contains("QUIC `SO_REUSEPORT` & Multi-Core Topology Notes"));
    assert!(host_notes.contains("BPF_PROG_TYPE_SK_REUSEPORT"));
    assert!(host_notes.contains("SO_ATTACH_REUSEPORT_EBPF"));
    assert!(host_notes.contains("/sys/fs/bpf/quinn_cid_steering"));
    assert!(host_notes.contains("Separate I/O & compute runtimes"));

    // Now simulate a 4-vCPU runner (`< min_confirm_vcpus = 8`): verify §9.5 warning appears in `report.md`.
    let small_dir = dir.join("small");
    fs::create_dir_all(&small_dir).unwrap();
    let fp4 = intel_fp(4);
    let mut small_explore = explore_recs.clone();
    for rec in &mut small_explore {
        rec.host_class = fp4.class_id();
        rec.host_fingerprint = fp4.clone();
    }
    let small_exp_path = small_dir.join("trials-0-X64.jsonl");
    write_trials_jsonl(&small_exp_path, &small_explore).unwrap();
    let small_fit = run_fit(
        &harness,
        &plan,
        &FitOptions {
            trials_files: vec![small_exp_path],
            ..FitOptions::default()
        },
    )
    .unwrap();
    let small_fit_path = small_dir.join("fit.json");
    small_fit.write_to_file(&small_fit_path).unwrap();

    let mut small_confirm = confirm_recs.clone();
    for rec in &mut small_confirm {
        rec.host_class = fp4.class_id();
        rec.host_fingerprint = fp4.clone();
    }
    let small_conf_path = small_dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(&small_conf_path, &small_confirm).unwrap();

    let small_out_dir = dir.join("tuning/edge-gw-small");
    let mut small_emit = EmitOptions::new(PipelineMode::Tune, "edge-gw");
    small_emit.confirm_files = vec![small_conf_path];
    small_emit.fit_path = Some(small_fit_path);
    small_emit.profile_path = Some(base_profile_path);
    small_emit.out_dir = Some(small_out_dir.clone());

    let small_outcome = run_emit(&harness, &plan, &small_emit).unwrap();
    assert!(
        small_outcome
            .report
            .notes
            .iter()
            .any(|n| n.contains("≤4-vCPU") && n.contains("tokio-tune-prod-confirm.yml")),
        "4-vCPU confirmation must emit §9.5 transferability warning: {:?}",
        small_outcome.report.notes
    );
    let report_md = fs::read_to_string(small_out_dir.join("report.md")).unwrap();
    assert!(report_md.contains("tokio-tune-prod-confirm.yml"));
}

// ============================================================================
// Test 7: Verify mode fails closed on unopted multi-endpoint committed profile
// ============================================================================

#[test]
fn verify_mode_rejects_unopted_reuseport_multi_endpoint_committed_profile() {
    let dir = temp_dir("verify-reuseport");
    let committed_path = dir.join("profile.toml");
    fs::write(
        &committed_path,
        r#"
schema_version = 2

[network]
target_rtt = "70ms"
target_bandwidth = "1Gbit"

[runtime.main]
worker_threads = "cgroup"

[socket.quic_udp]
recv_buffer = "4MiB"
send_buffer = "4MiB"
reuse_port = true

[quinn.public]
socket = "quic_udp"
endpoints = 2
"#,
    )
    .unwrap();

    // Default `[topology]` (no eBPF CID routing, no explicit opt-in).
    let default_harness = HarnessConfig::from_toml_str(base_harness_prefix()).unwrap();
    let plan = build_plan(
        &default_harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "run-verify-rp".to_owned(),
            service: Some("edge-gw".to_owned()),
            profile_path: Some(committed_path.clone()),
            shards: 1,
            confirm_shards: Some(1),
            runners: vec!["self-hosted-epyc-16".to_owned()],
            min_shards_per_class: 1,
            ..PlanOptions::default()
        },
    )
    .unwrap();

    let fp16 = epyc_fp(16);
    let mut confirm_recs = Vec::new();
    for pair in 0..4usize {
        let jit = (pair as u64) * 5_000;
        for scen in ["lan", "cross_region"] {
            let base_peak = if scen == "lan" { 8_000_000 } else { 95_000_000 };
            let base_idle = if scen == "lan" { 800_000 } else { 70_000_000 };
            for regime in [
                Regime::Idle,
                Regime::Moderate,
                Regime::Peak,
                Regime::Overload,
            ] {
                let (b_p50, b_p99) = match regime {
                    Regime::Idle => (base_idle + jit, base_idle + 150_000 + jit),
                    Regime::Moderate => (base_idle + 200_000 + jit, base_idle + 500_000 + jit),
                    Regime::Peak => (base_peak / 2 + jit, base_peak + jit),
                    Regime::Overload => (base_peak + jit, base_peak + 8_000_000 + jit),
                    Regime::Knee => unreachable!(),
                };
                confirm_recs.push(make_trial(
                    &fp16,
                    &plan.run_id,
                    "shard-0-X64",
                    "baseline",
                    true,
                    scen,
                    regime,
                    Some(pair),
                    b_p50,
                    b_p99,
                    8000.0,
                    0.50,
                    BTreeMap::new(),
                ));
                let (c_p50, c_p99) = match regime {
                    Regime::Peak => ((b_p50 as f64 * 0.80) as u64, (b_p99 as f64 * 0.80) as u64),
                    _ => (b_p50, b_p99),
                };
                confirm_recs.push(make_trial(
                    &fp16,
                    &plan.run_id,
                    "shard-0-X64",
                    COMMITTED_CANDIDATE_ID,
                    false,
                    scen,
                    regime,
                    Some(pair),
                    c_p50,
                    c_p99,
                    8000.0,
                    0.50,
                    BTreeMap::new(),
                ));
            }
        }
    }
    let confirm_path = dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(&confirm_path, &confirm_recs).unwrap();

    let mut emit_opts = EmitOptions::new(PipelineMode::Verify, "edge-gw");
    emit_opts.confirm_files = vec![confirm_path.clone()];
    emit_opts.profile_path = Some(committed_path.clone());

    let denied = run_emit(&default_harness, &plan, &emit_opts).unwrap();
    assert!(!denied.report.overall_passed);
    let cls = &denied.report.per_class[&fp16.class_id()];
    assert_eq!(cls.verdict, ClassVerdict::CoherenceFailed);
    assert!(
        cls.coherence_errors
            .iter()
            .any(|e| e.contains("SO_REUSEPORT") && e.contains("BPF_PROG_TYPE_SK_REUSEPORT")),
        "expected SO_REUSEPORT coherence failure, got: {:?}",
        cls.coherence_errors
    );

    // Re-run Verify with verified eBPF CID steering -> Verified!
    let verified_harness = HarnessConfig::from_toml_str(&format!(
        "{}\n[topology]\nebpf_cid_routing = \"verified\"\nebpf_cid_program = \"quinn_cid_ebpf\"\n",
        base_harness_prefix()
    ))
    .unwrap();
    let allowed = run_emit(&verified_harness, &plan, &emit_opts).unwrap();
    assert!(allowed.report.overall_passed);
    assert_eq!(
        allowed.report.per_class[&fp16.class_id()].verdict,
        ClassVerdict::Verified
    );

    // Tune mode ALSO fails closed if emitted profile carries `endpoints > 1` without `[topology]` opt-in!
    let tune_dir = dir.join("tune-denied");
    fs::create_dir_all(&tune_dir).unwrap();
    let tune_harness = HarnessConfig::from_toml_str(&format!(
        "{}\n[space.tokio.main]\nevent_interval = [31, 61]\n",
        base_harness_prefix()
    ))
    .unwrap();
    let tune_plan = build_plan(
        &tune_harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "run-tune-rp-deny".to_owned(),
            service: Some("edge-gw".to_owned()),
            profile_path: Some(committed_path.clone()),
            shards: 1,
            confirm_shards: Some(1),
            points: Some(2),
            runners: vec!["self-hosted-epyc-16".to_owned()],
            min_shards_per_class: 1,
            top_k: 1,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    let c0 = &tune_plan.explore_shards[0].candidates[0];
    let mut t_exp = Vec::new();
    let mut t_conf = Vec::new();
    for scen in ["lan", "cross_region"] {
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            t_exp.push(make_trial(
                &fp16,
                &tune_plan.run_id,
                "shard-0-X64",
                "baseline",
                true,
                scen,
                regime,
                None,
                1_000_000,
                5_000_000,
                1000.0,
                0.2,
                BTreeMap::new(),
            ));
            t_exp.push(make_trial(
                &fp16,
                &tune_plan.run_id,
                "shard-0-X64",
                &c0.candidate_id,
                false,
                scen,
                regime,
                None,
                900_000,
                4_000_000,
                1000.0,
                0.2,
                c0.knobs.clone(),
            ));
            for pair in 0..4usize {
                t_conf.push(make_trial(
                    &fp16,
                    &tune_plan.run_id,
                    "shard-0-X64",
                    "baseline",
                    true,
                    scen,
                    regime,
                    Some(pair),
                    1_000_000,
                    5_000_000,
                    1000.0,
                    0.2,
                    BTreeMap::new(),
                ));
                t_conf.push(make_trial(
                    &fp16,
                    &tune_plan.run_id,
                    "shard-0-X64",
                    &c0.candidate_id,
                    false,
                    scen,
                    regime,
                    Some(pair),
                    900_000,
                    4_000_000,
                    1000.0,
                    0.2,
                    c0.knobs.clone(),
                ));
            }
        }
    }
    let t_exp_path = tune_dir.join("trials-0-X64.jsonl");
    write_trials_jsonl(&t_exp_path, &t_exp).unwrap();
    let t_fit = run_fit(
        &tune_harness,
        &tune_plan,
        &FitOptions {
            trials_files: vec![t_exp_path],
            ..FitOptions::default()
        },
    )
    .unwrap();
    let t_fit_path = tune_dir.join("fit.json");
    t_fit.write_to_file(&t_fit_path).unwrap();
    let t_conf_path = tune_dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(&t_conf_path, &t_conf).unwrap();

    let mut t_emit = EmitOptions::new(PipelineMode::Tune, "edge-gw");
    t_emit.confirm_files = vec![t_conf_path];
    t_emit.fit_path = Some(t_fit_path);
    t_emit.profile_path = Some(committed_path);
    t_emit.out_dir = Some(tune_dir.join("out"));
    let tune_err = run_emit(&tune_harness, &tune_plan, &t_emit).unwrap_err();
    assert!(
        tune_err.to_string().contains("topology.reuseport")
            && tune_err.to_string().contains("SO_REUSEPORT"),
        "Tune mode must fail closed on unopted multi-endpoint profile, got: {tune_err}"
    );
}
