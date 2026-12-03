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

use std::time::Duration;

use cargo_tokio_tune::harness_config::{
    EbpfCidRoutingMode, HarnessConfig, KnobValue, TopologyConfig,
};
use cargo_tokio_tune::netns_runner::{
    ContaminationThresholds, TrialExecutionSpec, capture_server_ebpf_cid_evidence,
};
use cargo_tokio_tune::pipeline::{
    COMMITTED_CANDIDATE_ID, ClassVerdict, EmitOptions, FitOptions, PipelineMode, PlanOptions,
    apply_knobs_to_profile, build_plan, run_emit, run_fit, synthesize_emitted_profile_with_matches,
};
use cargo_tokio_tune::provider::{
    CommandRunner, CostEstimate, ExecOutput, ExecRequest, FileTransfer, NodeHandle, NodeRole,
    Provider, ProviderError, ProvisionedNodes, TopologySpec,
};
use cargo_tokio_tune::stats::{
    AbOrder, LatencyPercentiles, Regime, TrialRecord, TrialStatus, write_trials_jsonl,
};
use cargo_tokio_tune::topology::{
    EbpfCidProbeResult, EbpfCidStatus, ListenerReuseportTarget, MIN_EBPF_SK_REUSEPORT_KERNEL,
    RequiredQuicListener, aggregate_trial_ebpf_cid_listeners, default_io_compute_split_candidates,
    default_worker_thread_ratio_candidates, evaluate_profile_topology_safety,
    evaluate_profile_topology_safety_with_required_sockets, evaluate_topology_scaling,
    listener_addr_matches, parse_bpftool_reuseport_json, parse_bpftool_sockarray_cookies,
    parse_ss_udp_listeners, probe_ebpf_cid_steering, summarize_ebpf_cid_evidence_samples,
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

fn verified_listener_probe(
    prog_name: &str,
    prog_id: u64,
    listener_addr: &str,
    group_id: &str,
    socket_count: usize,
) -> EbpfCidProbeResult {
    EbpfCidProbeResult {
        status: EbpfCidStatus::VerifiedAttached,
        program_name: Some(prog_name.to_owned()),
        program_id: Some(prog_id),
        listener_addr: Some(listener_addr.to_owned()),
        reuseport_group_id: Some(group_id.to_owned()),
        listener_socket_count: Some(socket_count),
        supporting_sockarray_map_id: None,
        listener_probes: Vec::new(),
        details: format!(
            "verified BPF_PROG_TYPE_SK_REUSEPORT program `{prog_name}` (id {prog_id}) attached to candidate listener `{listener_addr}` reuseport group `{group_id}` ({socket_count} socket(s))"
        ),
    }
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
        ebpf_cid_evidence: None,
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

    // 2g. Configured `ebpf_cid_routing = "verified"` WITHOUT confirmation evidence (`None`)
    //     MUST FAIL CLOSED on a fresh host (unless explicit opt-in is enabled)!
    let verified_cfg = TopologyConfig {
        ebpf_cid_routing: EbpfCidRoutingMode::Verified,
        ebpf_cid_program: Some("/sys/fs/bpf/quinn_cid".to_owned()),
        ..TopologyConfig::default()
    };
    let rep_no_evidence = evaluate_profile_topology_safety(&base_multi, &verified_cfg, &[16], None);
    assert!(
        !rep_no_evidence.passed,
        "configured verified + program name must NOT pass without listener-specific confirmation evidence"
    );
    assert!(
        rep_no_evidence
            .errors
            .iter()
            .any(|e| e.contains("no confirmation evidence was recorded"))
    );

    // Falling back to explicit opt-in when confirmation evidence is missing passes with a warning.
    let verified_with_opt_in = TopologyConfig {
        allow_unsafe_reuseport_migration: true,
        ..verified_cfg.clone()
    };
    let rep_fallback =
        evaluate_profile_topology_safety(&base_multi, &verified_with_opt_in, &[16], None);
    assert!(rep_fallback.passed);
    assert!(
        rep_fallback
            .warnings
            .iter()
            .any(|w| w
                .contains("falling back to explicit `allow_unsafe_reuseport_migration = true`"))
    );
    assert!(rep_fallback.advisory_notes_md.contains("Unverified"));

    // Platform `Unavailable` (stock Linux `bpftool` + `ss` cannot verify `sk_reuseport_cb->prog`)
    // MUST FAIL CLOSED when `allow_unsafe_reuseport_migration = false`, and falls back cleanly
    // with a warning when `allow_unsafe_reuseport_migration = true`.
    let probe_unavailable = EbpfCidProbeResult {
        status: EbpfCidStatus::Unavailable,
        program_name: Some("quinn_cid_route".to_owned()),
        program_id: Some(77),
        listener_addr: Some("10.200.2.2:4433".to_owned()),
        reuseport_group_id: None,
        listener_socket_count: Some(4),
        supporting_sockarray_map_id: Some(99),
        listener_probes: Vec::new(),
        details:
            "automated SO_ATTACH_REUSEPORT_EBPF verification unavailable via stock Linux ss/bpftool"
                .to_owned(),
    };
    let rep_unavail_denied = evaluate_profile_topology_safety(
        &base_multi,
        &verified_cfg,
        &[16],
        Some(&probe_unavailable),
    );
    assert!(!rep_unavail_denied.passed);
    assert!(
        rep_unavail_denied
            .errors
            .iter()
            .any(|e| e.contains("Unavailable"))
    );
    let rep_unavail_opt_in = evaluate_profile_topology_safety(
        &base_multi,
        &verified_with_opt_in,
        &[16],
        Some(&probe_unavailable),
    );
    assert!(rep_unavail_opt_in.passed);
    assert!(
        rep_unavail_opt_in
            .warnings
            .iter()
            .any(|w| w
                .contains("falling back to explicit `allow_unsafe_reuseport_migration = true`"))
    );
    assert!(
        rep_unavail_opt_in
            .advisory_notes_md
            .contains("unavailable on the confirmation host")
    );

    // Host-wide LoadedUnbound (program owned by another service) or NotAttached MUST FAIL CLOSED
    // even when `verified` + `allow_unsafe_reuseport_migration = true`!
    let probe_unbound = EbpfCidProbeResult {
        status: EbpfCidStatus::LoadedUnbound,
        program_name: Some("quinn_cid_route".to_owned()),
        program_id: Some(77),
        listener_addr: Some("10.200.2.2:4433".to_owned()),
        reuseport_group_id: None,
        listener_socket_count: Some(4),
        supporting_sockarray_map_id: None,
        listener_probes: Vec::new(),
        details: "host-wide program not tied to candidate listener".to_owned(),
    };
    let rep_unbound =
        evaluate_profile_topology_safety(&base_multi, &verified_cfg, &[16], Some(&probe_unbound));
    assert!(!rep_unbound.passed);
    assert!(
        rep_unbound
            .errors
            .iter()
            .any(|e| e.contains("LoadedUnbound"))
    );
    assert!(
        !evaluate_profile_topology_safety(
            &base_multi,
            &verified_with_opt_in,
            &[16],
            Some(&probe_unbound)
        )
        .passed
    );

    let probe_missing = EbpfCidProbeResult {
        status: EbpfCidStatus::NotAttached,
        program_name: None,
        program_id: None,
        listener_addr: Some("10.200.2.2:4433".to_owned()),
        reuseport_group_id: None,
        listener_socket_count: None,
        supporting_sockarray_map_id: None,
        listener_probes: Vec::new(),
        details: "no attached sk_reuseport program".to_owned(),
    };
    let rep_mismatch =
        evaluate_profile_topology_safety(&base_multi, &verified_cfg, &[16], Some(&probe_missing));
    assert!(!rep_mismatch.passed);
    assert!(
        rep_mismatch
            .errors
            .iter()
            .any(|e| e.contains("NotAttached"))
    );

    // 2h. Listener-verified `VerifiedAttached` probe with wrong program name or too few sockets MUST FAIL!
    let probe_wrong_prog =
        verified_listener_probe("unrelated_prog", 77, "10.200.2.2:4433", "grp-4433", 4);
    assert!(
        !evaluate_profile_topology_safety(
            &base_multi,
            &verified_cfg,
            &[16],
            Some(&probe_wrong_prog)
        )
        .passed
    );
    let probe_too_few_sockets =
        verified_listener_probe("quinn_cid_route", 77, "10.200.2.2:4433", "grp-4433", 2);
    assert!(
        !evaluate_profile_topology_safety(
            &base_multi,
            &verified_cfg,
            &[16],
            Some(&probe_too_few_sockets)
        )
        .passed
    );

    // 2i. Complete listener-verified `VerifiedAttached` probe satisfies the guard and renders proof.
    let probe_ok = verified_listener_probe("quinn_cid_route", 77, "10.200.2.2:4433", "grp-4433", 4);
    let rep_live =
        evaluate_profile_topology_safety(&base_multi, &verified_cfg, &[16], Some(&probe_ok));
    assert!(rep_live.passed, "expected pass: {:?}", rep_live.errors);
    assert!(rep_live.warnings.is_empty());
    assert!(
        rep_live
            .advisory_notes_md
            .contains("Verified on candidate listener `10.200.2.2:4433`")
    );
    assert!(rep_live.advisory_notes_md.contains("grp-4433"));
    assert!(
        !rep_live.advisory_notes_md.contains("bpf_prog_id"),
        "deployment hint must not claim stock ss prints bpf_prog_id"
    );

    // 2j. Low-vCPU confirmation emits §9.5 transferability warning (< min_confirm_vcpus = 8).
    let rep_small =
        evaluate_profile_topology_safety(&base_multi, &verified_cfg, &[2, 4], Some(&probe_ok));
    assert!(rep_small.passed);
    assert!(
        rep_small
            .warnings
            .iter()
            .any(|w| w.contains("≤4-vCPU") && w.contains("tokio-tune-prod-confirm.yml"))
    );
}

// ============================================================================
// Test 3: bpftool + stock iproute2 ss -u -l -n -p -e probe & parser
// ============================================================================

struct MockEbpfCmdRunner {
    bpftool_prog_out: Result<ExecOutput, String>,
    ss_out: Result<ExecOutput, String>,
    map_show: BTreeMap<u64, String>,
    map_dump: BTreeMap<u64, String>,
}

impl CommandRunner for MockEbpfCmdRunner {
    fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        match req.program.as_str() {
            "bpftool" if req.args == vec!["prog", "list", "--json"] => {
                match &self.bpftool_prog_out {
                    Ok(o) => Ok(o.clone()),
                    Err(msg) => Err(ProviderError::CommandIo {
                        program: "bpftool".to_owned(),
                        source: std::io::Error::new(std::io::ErrorKind::NotFound, msg.clone()),
                    }),
                }
            }
            "bpftool" if req.args.len() == 5 && req.args[0] == "map" && req.args[1] == "show" => {
                let id: u64 = req.args[3].parse().unwrap();
                match self.map_show.get(&id) {
                    Some(stdout) => Ok(ExecOutput {
                        exit_code: 0,
                        stdout: stdout.clone(),
                        stderr: String::new(),
                    }),
                    None => Ok(ExecOutput {
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: "map not found".to_owned(),
                    }),
                }
            }
            "bpftool" if req.args.len() == 5 && req.args[0] == "map" && req.args[1] == "dump" => {
                let id: u64 = req.args[3].parse().unwrap();
                match self.map_dump.get(&id) {
                    Some(stdout) => Ok(ExecOutput {
                        exit_code: 0,
                        stdout: stdout.clone(),
                        stderr: String::new(),
                    }),
                    None => Ok(ExecOutput {
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: "map dump failed".to_owned(),
                    }),
                }
            }
            "ss" => {
                assert_eq!(
                    req.args,
                    vec!["-u", "-l", "-n", "-p", "-e"],
                    "stock Linux probe must invoke `ss -u -l -n -p -e` without `-b`"
                );
                match &self.ss_out {
                    Ok(o) => Ok(o.clone()),
                    Err(msg) => Err(ProviderError::CommandIo {
                        program: "ss".to_owned(),
                        source: std::io::Error::new(std::io::ErrorKind::NotFound, msg.clone()),
                    }),
                }
            }
            other => panic!("unexpected command `{other}` {:?}", req.args),
        }
    }
}

#[test]
fn bpftool_ebpf_cid_steering_probe_and_parser() {
    let sample_json = r#"[
        {"id": 11, "type": "xdp", "name": "xdp_drop"},
        {"id": 42, "type": "sk_reuseport", "name": "quinn_cid_route", "map_ids": [99]}
    ]"#;

    // Host-wide `bpftool prog list --json` ALONE MUST NEVER return `VerifiedAttached`!
    let hit = parse_bpftool_reuseport_json(sample_json, Some("/sys/fs/bpf/quinn_cid"));
    assert_eq!(hit.status, EbpfCidStatus::LoadedUnbound);
    assert_eq!(hit.program_name.as_deref(), Some("quinn_cid_route"));
    assert_eq!(hit.program_id, Some(42));
    assert!(!hit.has_listener_verified_proof(Some("quinn_cid")));

    let miss_filter = parse_bpftool_reuseport_json(sample_json, Some("other_prog"));
    assert_eq!(miss_filter.status, EbpfCidStatus::NotAttached);
    assert!(miss_filter.details.contains("other_prog"));

    let empty = parse_bpftool_reuseport_json("[]", None);
    assert_eq!(empty.status, EbpfCidStatus::NotAttached);

    let non_arr = parse_bpftool_reuseport_json("{}", None);
    assert_eq!(non_arr.status, EbpfCidStatus::Unavailable);

    let bad_json = parse_bpftool_reuseport_json("{not json", None);
    assert_eq!(bad_json.status, EbpfCidStatus::Unavailable);

    // Address matching checks (IPv4, wildcard, IPv6, port mismatch, IP mismatch):
    assert!(listener_addr_matches("10.200.2.2:4433", "10.200.2.2:4433"));
    assert!(listener_addr_matches("0.0.0.0:4433", "10.200.2.2:4433"));
    assert!(listener_addr_matches("*:4433", "10.200.2.2:4433"));
    assert!(listener_addr_matches("[::]:4433", "[2001:db8::1]:4433"));
    assert!(!listener_addr_matches("10.200.2.2:8443", "10.200.2.2:4433"));
    assert!(!listener_addr_matches("127.0.0.1:4433", "10.200.2.2:4433"));

    // Parse sockarray cookies (both integer and little-endian byte array formats):
    let cookies = parse_bpftool_sockarray_cookies(
        r#"[
            {"key": 0, "formatted": {"value": 6699}},
            {"key": 1, "value": ["0x2c", "0x1a", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]}
        ]"#,
    )
    .unwrap();
    assert!(cookies.contains(&0x1a2b)); // 6699 == 0x1a2b
    assert!(cookies.contains(&0x1a2c));

    let target = ListenerReuseportTarget {
        bind_addr: "10.200.2.2:4433".to_owned(),
        server_pid: Some(4242),
    };

    // Case A: Real iproute2 v6.1.0 `ss -u -l -n -p -e` (`udp_diag` format).
    // Another service on :8443 is in sockarray map 99 (cookie 0x5555), while
    // candidate sockets on 10.200.2.2:4433 (cookies 0x1a2b, 0x1a2c) are NOT!
    let ss_udp_diag = "\
State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
UNCONN 0      0      10.200.2.2:8443    0.0.0.0:*         users:((\"other-svc\",pid=9999,fd=9)) uid:1000 ino:101 sk:5555 cgroup:/system.slice/other-svc.service <->
UNCONN 0      0      10.200.2.2:4433    0.0.0.0:*         users:((\"ref-server\",pid=4242,fd=12)) uid:1000 ino:201 sk:1a2b cgroup:/system.slice/ref-server.service <->
UNCONN 0      0      10.200.2.2:4433    0.0.0.0:*         users:((\"ref-server\",pid=4242,fd=13)) uid:1000 ino:202 sk:1a2c cgroup:/system.slice/ref-server.service <->
";
    let parsed_socks = parse_ss_udp_listeners(ss_udp_diag);
    assert_eq!(parsed_socks.len(), 3);
    assert_eq!(parsed_socks[1].local_addr, "10.200.2.2:4433");
    assert_eq!(parsed_socks[1].port, 4433);
    assert_eq!(parsed_socks[1].pids, vec![4242]);
    assert_eq!(parsed_socks[1].uid, Some(1000));
    assert_eq!(parsed_socks[1].inode, Some(201));
    assert_eq!(parsed_socks[1].socket_cookie, Some(0x1a2b));
    assert_eq!(
        parsed_socks[1].cgroup.as_deref(),
        Some("/system.slice/ref-server.service")
    );

    let mut other_map_show = BTreeMap::new();
    other_map_show.insert(
        99,
        r#"{"id": 99, "type": "reuseport_sockarray"}"#.to_owned(),
    );
    let mut other_map_dump = BTreeMap::new();
    // Map 99 only holds the other service's cookie 0x5555, NOT 0x1a2b / 0x1a2c!
    other_map_dump.insert(99, r#"[{"key": 0, "value": 21845}]"#.to_owned());
    let runner_other_svc = MockEbpfCmdRunner {
        bpftool_prog_out: Ok(ExecOutput {
            exit_code: 0,
            stdout: sample_json.to_owned(),
            stderr: String::new(),
        }),
        ss_out: Ok(ExecOutput {
            exit_code: 0,
            stdout: ss_udp_diag.to_owned(),
            stderr: String::new(),
        }),
        map_show: other_map_show.clone(),
        map_dump: other_map_dump,
    };
    let res_other = probe_ebpf_cid_steering(&runner_other_svc, &target, Some("quinn_cid"));
    assert_eq!(
        res_other.status,
        EbpfCidStatus::LoadedUnbound,
        "program whose sockarray only covers another service must report LoadedUnbound, got {res_other:?}"
    );
    assert!(!res_other.has_listener_verified_proof(Some("quinn_cid")));

    // Case B: Supporting `reuseport_sockarray` map 99 contains candidate listener's
    // cookies (0x1a2b, 0x1a2c). Because stock Linux `ss`/`INET_DIAG` and `bpftool`
    // do not expose `sk_reuseport_cb->prog` group attachment (and sockarray membership
    // alone is supporting evidence only), the probe reports `Unavailable` (NEVER
    // falsely claiming `VerifiedAttached` or `LoadedUnbound`).
    let mut matching_map_dump = BTreeMap::new();
    matching_map_dump.insert(
        99,
        r#"[
            {"key": 0, "value": ["0x2b", "0x1a", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]},
            {"key": 1, "value": ["0x2c", "0x1a", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]}
        ]"#
        .to_owned(),
    );
    let runner_sockarray_match = MockEbpfCmdRunner {
        bpftool_prog_out: Ok(ExecOutput {
            exit_code: 0,
            stdout: sample_json.to_owned(),
            stderr: String::new(),
        }),
        ss_out: Ok(ExecOutput {
            exit_code: 0,
            stdout: ss_udp_diag.to_owned(),
            stderr: String::new(),
        }),
        map_show: other_map_show,
        map_dump: matching_map_dump,
    };
    let res_sockarray_match =
        probe_ebpf_cid_steering(&runner_sockarray_match, &target, Some("quinn_cid"));
    assert_eq!(
        res_sockarray_match.status,
        EbpfCidStatus::Unavailable,
        "stock bpftool+ss with matching sockarray must report Unavailable, got {res_sockarray_match:?}"
    );
    assert_eq!(res_sockarray_match.program_id, Some(42));
    assert_eq!(res_sockarray_match.supporting_sockarray_map_id, Some(99));
    assert_eq!(
        res_sockarray_match.listener_addr.as_deref(),
        Some("10.200.2.2:4433")
    );
    assert_eq!(res_sockarray_match.listener_socket_count, Some(2));
    assert!(!res_sockarray_match.has_listener_verified_proof(Some("quinn_cid")));
    assert!(
        res_sockarray_match.details.contains("supporting evidence")
            && res_sockarray_match
                .details
                .contains("sk_reuseport_cb->prog"),
        "expected platform-unavailable supporting-evidence diagnostic, got: {}",
        res_sockarray_match.details
    );

    // Case C: Real Ubuntu 24.04 `/proc/net/udp` fallback `ss -u -l -n -p -e` output
    // (no `uid:` / `ino:` / `sk:` fields): parses sockets cleanly and reports `Unavailable`.
    let ss_proc_fallback = "\
State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess                              
UNCONN 0      0          10.200.2.2:4433      0.0.0.0:*    users:((\"ref-server\",pid=4242,fd=12))
UNCONN 0      0          10.200.2.2:4433      0.0.0.0:*    users:((\"ref-server\",pid=4242,fd=13))
UNCONN 0      0               [::1]:4433            *:*    users:((\"ref-server\",pid=4242,fd=14))
";
    let parsed_proc = parse_ss_udp_listeners(ss_proc_fallback);
    assert_eq!(parsed_proc.len(), 3);
    assert_eq!(parsed_proc[0].local_addr, "10.200.2.2:4433");
    assert_eq!(parsed_proc[0].pids, vec![4242]);
    assert_eq!(parsed_proc[0].socket_cookie, None);
    assert_eq!(parsed_proc[2].local_addr, "[::1]:4433");
    let runner_proc_fallback = MockEbpfCmdRunner {
        bpftool_prog_out: Ok(ExecOutput {
            exit_code: 0,
            stdout: sample_json.to_owned(),
            stderr: String::new(),
        }),
        ss_out: Ok(ExecOutput {
            exit_code: 0,
            stdout: ss_proc_fallback.to_owned(),
            stderr: String::new(),
        }),
        map_show: BTreeMap::new(),
        map_dump: BTreeMap::new(),
    };
    let res_proc = probe_ebpf_cid_steering(&runner_proc_fallback, &target, Some("quinn_cid"));
    assert_eq!(res_proc.status, EbpfCidStatus::Unavailable);
    assert_eq!(res_proc.listener_socket_count, Some(2));
    assert_eq!(res_proc.supporting_sockarray_map_id, None);
    assert!(res_proc.details.contains("sk_reuseport_cb->prog"));

    // Case C-live (Linux): Exercise `parse_ss_udp_listeners` and `probe_ebpf_cid_steering`
    // against ACTUAL output from the host's installed `ss -u -l -n -p -e` on two real
    // `SO_REUSEPORT` UDP sockets bound by this test process!
    #[cfg(target_os = "linux")]
    {
        let rp_profile =
            Profile::from_toml_str("schema_version = 2\n[socket.quic]\nreuse_port = true\n")
                .unwrap();
        let resolved_rp = rp_profile.resolve(&epyc_fp(4)).unwrap();
        let sock1 = resolved_rp
            .udp_socket("quic", "127.0.0.1:0".parse().unwrap())
            .unwrap();
        let bound_addr = sock1.local_addr().unwrap();
        let sock2 = resolved_rp.udp_socket("quic", bound_addr).unwrap();
        let _keep_alive = (&sock1, &sock2);

        let real_ss = std::process::Command::new("ss")
            .args(["-u", "-l", "-n", "-p", "-e"])
            .output()
            .expect("supported Ubuntu/Linux host must have iproute2 `ss` installed");
        assert!(
            real_ss.status.success(),
            "`ss -u -l -n -p -e` failed: {}",
            String::from_utf8_lossy(&real_ss.stderr)
        );
        let real_ss_stdout = String::from_utf8_lossy(&real_ss.stdout).into_owned();
        let parsed_live = parse_ss_udp_listeners(&real_ss_stdout);
        let my_pid = std::process::id();
        let bind_str = bound_addr.to_string();
        let matched_live: Vec<_> = parsed_live
            .iter()
            .filter(|s| listener_addr_matches(&s.local_addr, &bind_str) && s.pids.contains(&my_pid))
            .collect();
        assert_eq!(
            matched_live.len(),
            2,
            "expected `parse_ss_udp_listeners` to parse both real SO_REUSEPORT sockets on `{bind_str}` (pid {my_pid}) from live `ss -u -l -n -p -e` output:\n{real_ss_stdout}"
        );

        let live_target = ListenerReuseportTarget {
            bind_addr: bind_str,
            server_pid: Some(my_pid),
        };
        let live_runner = MockEbpfCmdRunner {
            bpftool_prog_out: Ok(ExecOutput {
                exit_code: 0,
                stdout: r#"[{"id": 42, "type": "sk_reuseport", "name": "quinn_cid_route", "map_ids": []}]"#
                    .to_owned(),
                stderr: String::new(),
            }),
            ss_out: Ok(ExecOutput {
                exit_code: 0,
                stdout: real_ss_stdout,
                stderr: String::new(),
            }),
            map_show: BTreeMap::new(),
            map_dump: BTreeMap::new(),
        };
        let res_live = probe_ebpf_cid_steering(&live_runner, &live_target, Some("quinn_cid"));
        assert_eq!(
            res_live.status,
            EbpfCidStatus::Unavailable,
            "real stock `ss -u -l -n -p -e` output must report Unavailable on Linux, got {res_live:?}"
        );
        assert_eq!(res_live.listener_socket_count, Some(2));
        assert!(!res_live.has_listener_verified_proof(Some("quinn_cid")));
    }

    // Case D: Wrong PID target -> LoadedUnbound (different process owns the listener).
    let wrong_pid_target = ListenerReuseportTarget {
        bind_addr: "10.200.2.2:4433".to_owned(),
        server_pid: Some(7777),
    };
    let res_wrong_pid =
        probe_ebpf_cid_steering(&runner_proc_fallback, &wrong_pid_target, Some("quinn_cid"));
    assert_eq!(res_wrong_pid.status, EbpfCidStatus::LoadedUnbound);
    assert_eq!(res_wrong_pid.listener_socket_count, Some(0));

    // Case E: `bpftool` EPERM / missing and `ss` missing -> Unavailable.
    let runner_eperm = MockEbpfCmdRunner {
        bpftool_prog_out: Ok(ExecOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "Error: can't get next program: Operation not permitted".to_owned(),
        }),
        ss_out: Ok(ExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        }),
        map_show: BTreeMap::new(),
        map_dump: BTreeMap::new(),
    };
    let probed_eperm = probe_ebpf_cid_steering(&runner_eperm, &target, None);
    assert_eq!(probed_eperm.status, EbpfCidStatus::Unavailable);
    assert!(probed_eperm.details.contains("status 1"));

    let runner_missing = MockEbpfCmdRunner {
        bpftool_prog_out: Err("No such file or directory".to_owned()),
        ss_out: Err("No such file or directory".to_owned()),
        map_show: BTreeMap::new(),
        map_dump: BTreeMap::new(),
    };
    let probed_missing = probe_ebpf_cid_steering(&runner_missing, &target, None);
    assert_eq!(probed_missing.status, EbpfCidStatus::Unavailable);
    assert!(probed_missing.details.contains("bpftool unavailable"));

    let runner_ss_missing = MockEbpfCmdRunner {
        bpftool_prog_out: Ok(ExecOutput {
            exit_code: 0,
            stdout: sample_json.to_owned(),
            stderr: String::new(),
        }),
        ss_out: Err("ss not found".to_owned()),
        map_show: BTreeMap::new(),
        map_dump: BTreeMap::new(),
    };
    let probed_ss_missing = probe_ebpf_cid_steering(&runner_ss_missing, &target, Some("quinn_cid"));
    assert_eq!(probed_ss_missing.status, EbpfCidStatus::Unavailable);
    assert!(probed_ss_missing.details.contains("`ss` unavailable"));

    // Evidence aggregator checks (externally-verified proofs & precedence):
    let ext_verified_a =
        verified_listener_probe("quinn_cid_route", 42, "10.200.2.2:4433", "quic-4433", 2);
    let mut ext_verified_b = ext_verified_a.clone();
    ext_verified_b.supporting_sockarray_map_id = Some(99);

    assert!(summarize_ebpf_cid_evidence_samples(&[None, None], Some("quinn_cid"), 2).is_none());
    let partial =
        summarize_ebpf_cid_evidence_samples(&[Some(&ext_verified_a), None], Some("quinn_cid"), 2)
            .unwrap();
    assert_eq!(partial.status, EbpfCidStatus::Unavailable);
    let too_few =
        summarize_ebpf_cid_evidence_samples(&[Some(&ext_verified_a)], Some("quinn_cid"), 4)
            .unwrap();
    assert_eq!(too_few.status, EbpfCidStatus::LoadedUnbound);
    // Stock-probe `Unavailable` followed by definitive `LoadedUnbound` returns `LoadedUnbound`:
    let unavail_then_unbound = summarize_ebpf_cid_evidence_samples(
        &[Some(&res_sockarray_match), Some(&res_other)],
        Some("quinn_cid"),
        2,
    )
    .unwrap();
    assert_eq!(unavail_then_unbound.status, EbpfCidStatus::LoadedUnbound);
    let unavail_fail = summarize_ebpf_cid_evidence_samples(
        &[Some(&ext_verified_a), Some(&res_sockarray_match)],
        Some("quinn_cid"),
        2,
    )
    .unwrap();
    assert_eq!(unavail_fail.status, EbpfCidStatus::Unavailable);
    let ok_agg = summarize_ebpf_cid_evidence_samples(
        &[Some(&ext_verified_a), Some(&ext_verified_b)],
        Some("quinn_cid"),
        2,
    )
    .unwrap();
    assert_eq!(ok_agg.status, EbpfCidStatus::VerifiedAttached);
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
    assert!(
        !evaluate_profile_topology_safety(&emitted, &ver_cfg, &[16], None).passed,
        "missing confirmation eBPF evidence must reject multi-endpoint override"
    );
    let verified_probe =
        verified_listener_probe("quinn_cid_route", 42, "10.200.2.2:4433", "grp-4433", 4);
    let guard = evaluate_profile_topology_safety(&emitted, &ver_cfg, &[16], Some(&verified_probe));
    assert!(
        guard.passed,
        "expected coherent class when override with listener proof: {:?}",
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
    let no_ebpf_dir = dir.join("no-ebpf");
    fs::create_dir_all(&no_ebpf_dir).unwrap();
    let confirm_path_no_ebpf = no_ebpf_dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(&confirm_path_no_ebpf, &confirm_recs).unwrap();

    // 6a. Fresh host where `[topology].ebpf_cid_routing = "verified"` is configured
    //     but confirmation trials carry NO eBPF attachment evidence -> MUST FAIL CLOSED!
    let mut no_ebpf_emit = EmitOptions::new(PipelineMode::Tune, "edge-gw");
    no_ebpf_emit.confirm_files = vec![confirm_path_no_ebpf.clone()];
    no_ebpf_emit.fit_path = Some(fit_path.clone());
    no_ebpf_emit.profile_path = Some(base_profile_path.clone());
    no_ebpf_emit.out_dir = Some(dir.join("tuning/edge-gw-denied"));
    let missing_err = run_emit(&harness, &plan, &no_ebpf_emit).unwrap_err();
    assert!(
        missing_err.to_string().contains("topology.reuseport")
            && missing_err
                .to_string()
                .contains("no confirmation evidence was recorded"),
        "Tune mode must reject verified config without confirmation eBPF evidence, got: {missing_err}"
    );

    // 6b. Missing evidence falls back to explicit `allow_unsafe_reuseport_migration = true` with warning!
    let mut opt_in_harness = harness.clone();
    opt_in_harness.topology.allow_unsafe_reuseport_migration = true;
    let mut opt_in_emit = EmitOptions::new(PipelineMode::Tune, "edge-gw");
    opt_in_emit.confirm_files = vec![confirm_path_no_ebpf];
    opt_in_emit.fit_path = Some(fit_path.clone());
    opt_in_emit.profile_path = Some(base_profile_path.clone());
    opt_in_emit.out_dir = Some(dir.join("tuning/edge-gw-opt-in"));
    let opt_in_out = run_emit(&opt_in_harness, &plan, &opt_in_emit).unwrap();
    assert!(opt_in_out.report.overall_passed);
    assert!(
        opt_in_out
            .report
            .notes
            .iter()
            .any(|n| n
                .contains("falling back to explicit `allow_unsafe_reuseport_migration = true`")),
        "expected opt-in fallback warning in notes: {:?}",
        opt_in_out.report.notes
    );

    // 6c. Stamp listener-specific verified eBPF CID evidence onto confirmation trials -> SUCCEEDS!
    let verified_evidence = verified_listener_probe(
        "quinn_cid_steering",
        88,
        "10.200.2.2:4433",
        "sockarray-map-55",
        expected_endpoints,
    );
    for rec in &mut confirm_recs {
        if !rec.is_baseline {
            rec.ebpf_cid_evidence = Some(verified_evidence.clone());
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

    // Configured `ebpf_cid_routing = "verified"` + program name WITHOUT confirmation evidence
    // (fresh host) MUST FAIL CLOSED in Verify mode too!
    let verified_harness = HarnessConfig::from_toml_str(&format!(
        "{}\n[topology]\nebpf_cid_routing = \"verified\"\nebpf_cid_program = \"quinn_cid_ebpf\"\n",
        base_harness_prefix()
    ))
    .unwrap();
    let denied_fresh = run_emit(&verified_harness, &plan, &emit_opts).unwrap();
    assert!(!denied_fresh.report.overall_passed);
    assert_eq!(
        denied_fresh.report.per_class[&fp16.class_id()].verdict,
        ClassVerdict::CoherenceFailed
    );
    assert!(
        denied_fresh.report.per_class[&fp16.class_id()]
            .coherence_errors
            .iter()
            .any(|e| e.contains("no confirmation evidence was recorded")),
        "expected missing confirmation evidence error, got: {:?}",
        denied_fresh.report.per_class[&fp16.class_id()].coherence_errors
    );

    // Explicit opt-in fallback (`allow_unsafe_reuseport_migration = true`) passes Verify with warning.
    let mut verify_opt_in_harness = verified_harness.clone();
    verify_opt_in_harness
        .topology
        .allow_unsafe_reuseport_migration = true;
    let opt_in_verified = run_emit(&verify_opt_in_harness, &plan, &emit_opts).unwrap();
    assert!(opt_in_verified.report.overall_passed);
    assert_eq!(
        opt_in_verified.report.per_class[&fp16.class_id()].verdict,
        ClassVerdict::Verified
    );
    assert!(
        opt_in_verified.report.per_class[&fp16.class_id()]
            .coherence_warnings
            .iter()
            .any(|w| w.contains("allow_unsafe_reuseport_migration = true"))
    );

    // Host-wide `LoadedUnbound` evidence (program owned by another service) MUST FAIL CLOSED in Verify!
    let mut unbound_recs = confirm_recs.clone();
    let unbound_ev = EbpfCidProbeResult {
        status: EbpfCidStatus::LoadedUnbound,
        program_name: Some("quinn_cid_ebpf".to_owned()),
        program_id: Some(77),
        listener_addr: Some("10.200.2.2:4433".to_owned()),
        reuseport_group_id: None,
        listener_socket_count: Some(2),
        supporting_sockarray_map_id: None,
        listener_probes: Vec::new(),
        details: "program loaded host-wide on another service, not candidate listener".to_owned(),
    };
    for rec in &mut unbound_recs {
        if !rec.is_baseline {
            rec.ebpf_cid_evidence = Some(unbound_ev.clone());
        }
    }
    let unbound_dir = dir.join("unbound");
    fs::create_dir_all(&unbound_dir).unwrap();
    let unbound_confirm_path = unbound_dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(&unbound_confirm_path, &unbound_recs).unwrap();
    let mut unbound_emit_opts = emit_opts.clone();
    unbound_emit_opts.confirm_files = vec![unbound_confirm_path];
    let denied_unbound = run_emit(&verified_harness, &plan, &unbound_emit_opts).unwrap();
    assert!(!denied_unbound.report.overall_passed);
    assert_eq!(
        denied_unbound.report.per_class[&fp16.class_id()].verdict,
        ClassVerdict::CoherenceFailed
    );
    assert!(
        denied_unbound.report.per_class[&fp16.class_id()]
            .coherence_errors
            .iter()
            .any(|e| e.contains("LoadedUnbound"))
    );

    // Carrying listener-specific `VerifiedAttached` confirmation evidence -> Verified!
    let mut verified_recs = confirm_recs;
    let ok_ev = verified_listener_probe("quinn_cid_ebpf", 77, "10.200.2.2:4433", "quic-4433", 2);
    for rec in &mut verified_recs {
        if !rec.is_baseline {
            rec.ebpf_cid_evidence = Some(ok_ev.clone());
        }
    }
    let verified_dir = dir.join("verified");
    fs::create_dir_all(&verified_dir).unwrap();
    let verified_confirm_path = verified_dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(&verified_confirm_path, &verified_recs).unwrap();
    let mut verified_emit_opts = emit_opts;
    verified_emit_opts.confirm_files = vec![verified_confirm_path];
    let allowed = run_emit(&verified_harness, &plan, &verified_emit_opts).unwrap();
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

#[test]
fn listener_addr_matches_url_and_per_class_required_sockets_heterogeneous_profile() {
    assert!(listener_addr_matches(
        "10.200.2.2:4433",
        "https://10.200.2.2:4433/echo"
    ));
    assert!(listener_addr_matches(
        "[::]:4433",
        "quic://[2001:db8::1]:4433/stream"
    ));
    assert!(!listener_addr_matches(
        "10.200.2.2:4434",
        "https://10.200.2.2:4433/echo"
    ));

    let profile = Profile::from_toml_str(
        r#"
schema_version = 2

[socket.quic]
reuse_port = true

[quinn.public]
socket = "quic"
endpoints = 2

[[quinn.public.when]]
match = { cpus = 16 }
endpoints = 4
"#,
    )
    .unwrap();
    let topo = TopologyConfig {
        ebpf_cid_routing: EbpfCidRoutingMode::Verified,
        ebpf_cid_program: Some("/sys/fs/bpf/quinn_cid_steering".to_owned()),
        allow_unsafe_reuseport_migration: false,
        min_confirm_vcpus: 4,
        ..TopologyConfig::default()
    };
    let probe_2_sockets = EbpfCidProbeResult {
        status: EbpfCidStatus::VerifiedAttached,
        program_name: Some("quinn_cid_steering".to_owned()),
        program_id: Some(42),
        listener_addr: Some("10.200.2.2:4433".to_owned()),
        reuseport_group_id: Some("sk-reuseport-prog-42@10.200.2.2:4433".to_owned()),
        listener_socket_count: Some(2),
        supporting_sockarray_map_id: Some(9),
        listener_probes: Vec::new(),
        details: "verified 2 sockets".to_owned(),
    };

    // Global profile check requires max_endpoints = 4, so 2 sockets fail globally:
    let global_rep =
        evaluate_profile_topology_safety(&profile, &topo, &[4], Some(&probe_2_sockets));
    assert!(!global_rep.passed);

    // Per-class check for a 4-vCPU class resolving to `endpoints = 2` passes with 2 verified sockets:
    let class_rep = evaluate_profile_topology_safety_with_required_sockets(
        &profile,
        &topo,
        &[4],
        Some(&probe_2_sockets),
        Some(2),
    );
    assert!(
        class_rep.passed,
        "4-vCPU class resolving to endpoints=2 must pass with 2 verified reuseport sockets: {:?}",
        class_rep.errors
    );

    // While a 16-vCPU class resolving to `endpoints = 4` still rejects only 2 sockets:
    let big_class_rep = evaluate_profile_topology_safety_with_required_sockets(
        &profile,
        &topo,
        &[16],
        Some(&probe_2_sockets),
        Some(4),
    );
    assert!(!big_class_rep.passed);
}

#[test]
fn capture_server_ebpf_evidence_and_probe_error_paths_fail_closed() {
    struct MockServerProvider {
        progs_json: String,
        ss_out: String,
        map_show_json: String,
        map_dump_json: String,
    }
    impl Provider for MockServerProvider {
        fn name(&self) -> &'static str {
            "mock-ebpf"
        }
        fn provision(&self, _: &TopologySpec) -> Result<ProvisionedNodes, ProviderError> {
            unreachable!()
        }
        fn fingerprint(&self, _: &NodeHandle) -> Result<HostFingerprint, ProviderError> {
            unreachable!()
        }
        fn exec(&self, _: &NodeHandle, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
            let stdout = if req.program == "bpftool"
                && req.args.first().map(String::as_str) == Some("prog")
            {
                self.progs_json.clone()
            } else if req.program == "ss" {
                assert_eq!(req.args, vec!["-u", "-l", "-n", "-p", "-e"]);
                self.ss_out.clone()
            } else if req.program == "bpftool"
                && req.args.get(1).map(String::as_str) == Some("show")
            {
                self.map_show_json.clone()
            } else {
                self.map_dump_json.clone()
            };
            Ok(ExecOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            })
        }
        fn push(&self, _: &NodeHandle, _: &[FileTransfer]) -> Result<(), ProviderError> {
            unreachable!()
        }
        fn teardown(&self, _: &str) -> Result<(), ProviderError> {
            unreachable!()
        }
        fn estimate_cost(
            &self,
            _: &TopologySpec,
            _: Duration,
        ) -> Result<CostEstimate, ProviderError> {
            unreachable!()
        }
    }

    let dir = temp_dir("ebpf-capture-edges");
    let multi_profile_path = dir.join("multi.toml");
    fs::write(
        &multi_profile_path,
        r#"
schema_version = 2
[socket.quic]
reuse_port = true
[quinn.public]
socket = "quic"
endpoints = 2
"#,
    )
    .unwrap();

    let harness_disabled = HarnessConfig::from_toml_str(&format!(
        "{}\n[topology]\nallow_unsafe_reuseport_migration = true\n",
        base_harness_prefix()
    ))
    .unwrap();
    let server_node = NodeHandle {
        id: "srv".to_owned(),
        role: NodeRole::Server,
        address: "10.200.2.2".to_owned(),
        namespace: Some("tt-srv".to_owned()),
        interface: Some("veth-srv".to_owned()),
        allowed_cpus: vec![0, 1],
        metadata: BTreeMap::new(),
    };
    let provider = MockServerProvider {
        progs_json: r#"[{"id":77,"type":"sk_reuseport","name":"quinn_cid_steering","map_ids":[11]}]"#.to_owned(),
        ss_out: "\
State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
UNCONN 0      0      10.200.2.2:4433    0.0.0.0:*         users:((\"ref-server\",pid=900,fd=7)) uid:1000 ino:101 sk:1001 cgroup:/system.slice/ref-server.service <->
UNCONN 0      0      10.200.2.2:4433    0.0.0.0:*         users:((\"ref-server\",pid=900,fd=8)) uid:1000 ino:102 sk:1002 cgroup:/system.slice/ref-server.service <->
".to_owned(),
        map_show_json: r#"{"id":11,"type":"reuseport_sockarray"}"#.to_owned(),
        map_dump_json: r#"[{"key":0,"value":4097},{"key":1,"value":4098}]"#.to_owned(),
    };

    let make_spec = |is_baseline: bool,
                     profile_path: Option<PathBuf>,
                     knobs: BTreeMap<String, KnobValue>| TrialExecutionSpec {
        run_id: "r1".to_owned(),
        shard_id: "s0".to_owned(),
        candidate_id: if is_baseline {
            "baseline".to_owned()
        } else {
            "c1".to_owned()
        },
        is_baseline,
        profile_path,
        scenario_name: "lan".to_owned(),
        regime: Regime::Peak,
        offered_rps: 100.0,
        duration: Duration::from_secs(1),
        warmup: Duration::from_secs(0),
        pair_index: Some(0),
        ab_order: None,
        qdisc: "fq".to_owned(),
        sysctls: BTreeMap::new(),
        knobs,
        loadgen_bin: None,
        quinn_ca_cert: None,
        max_bytes: None,
        probe_ready_helper: None,
        contamination: ContaminationThresholds::default(),
        max_retries: 0,
    };

    // Baseline and single-endpoint disabled trials skip probing:
    assert!(
        capture_server_ebpf_cid_evidence(
            &provider,
            &server_node,
            &harness_disabled,
            &make_spec(true, None, BTreeMap::new())
        )
        .is_none()
    );
    assert!(
        capture_server_ebpf_cid_evidence(
            &provider,
            &server_node,
            &harness_disabled,
            &make_spec(false, None, BTreeMap::new())
        )
        .is_none()
    );

    // Multi-endpoint knob triggers live stock-tooling capture via provider.exec ->
    // reports `Unavailable` with supporting sockarray map 11 and 2 sockets observed:
    let mut knobs = BTreeMap::new();
    knobs.insert("quinn.public.endpoints".to_owned(), KnobValue::Int(2));
    let cap_knob = capture_server_ebpf_cid_evidence(
        &provider,
        &server_node,
        &harness_disabled,
        &make_spec(false, None, knobs),
    )
    .expect("multi-endpoint knob must capture eBPF evidence");
    assert_eq!(cap_knob.status, EbpfCidStatus::Unavailable);
    assert_eq!(cap_knob.listener_socket_count, Some(2));
    assert_eq!(cap_knob.supporting_sockarray_map_id, Some(11));

    // Multi-endpoint profile_path also triggers capture:
    let cap_prof = capture_server_ebpf_cid_evidence(
        &provider,
        &server_node,
        &harness_disabled,
        &make_spec(false, Some(multi_profile_path), BTreeMap::new()),
    )
    .expect("multi-endpoint profile must capture eBPF evidence");
    assert_eq!(cap_prof.status, EbpfCidStatus::Unavailable);
    assert_eq!(cap_prof.supporting_sockarray_map_id, Some(11));

    // Probe error paths: bpftool exit!=0, bpftool Err, invalid JSON, empty progs, ss exit!=0, ss Err, non-sockarray map.
    struct FnRunner<F>(F);
    impl<F: Fn(&ExecRequest) -> Result<ExecOutput, ProviderError> + Send + Sync> CommandRunner
        for FnRunner<F>
    {
        fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
            (self.0)(req)
        }
    }
    let target = ListenerReuseportTarget {
        bind_addr: "10.200.2.2:4433".to_owned(),
        server_pid: None,
    };
    let r_bpftool_fail = probe_ebpf_cid_steering(
        &FnRunner(|_: &ExecRequest| {
            Ok(ExecOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "EPERM".to_owned(),
            })
        }),
        &target,
        None,
    );
    assert_eq!(r_bpftool_fail.status, EbpfCidStatus::Unavailable);

    let r_bpftool_err = probe_ebpf_cid_steering(
        &FnRunner(|_: &ExecRequest| {
            Err(ProviderError::Telemetry {
                reason: "spawn bpftool: ENOENT".to_owned(),
            })
        }),
        &target,
        None,
    );
    assert_eq!(r_bpftool_err.status, EbpfCidStatus::Unavailable);

    let r_bad_json = probe_ebpf_cid_steering(
        &FnRunner(|_: &ExecRequest| {
            Ok(ExecOutput {
                exit_code: 0,
                stdout: "{not json".to_owned(),
                stderr: String::new(),
            })
        }),
        &target,
        None,
    );
    assert_eq!(r_bad_json.status, EbpfCidStatus::Unavailable);

    let r_empty = probe_ebpf_cid_steering(
        &FnRunner(|_: &ExecRequest| {
            Ok(ExecOutput {
                exit_code: 0,
                stdout: "[]".to_owned(),
                stderr: String::new(),
            })
        }),
        &target,
        Some("quinn_cid"),
    );
    assert_eq!(r_empty.status, EbpfCidStatus::NotAttached);

    let r_ss_fail = probe_ebpf_cid_steering(
        &FnRunner(|req: &ExecRequest| {
            if req.program == "bpftool" {
                Ok(ExecOutput {
                    exit_code: 0,
                    stdout: r#"[{"id":5,"type":"sk_reuseport","name":"quinn_cid","map_ids":[]}]"#
                        .to_owned(),
                    stderr: String::new(),
                })
            } else {
                Ok(ExecOutput {
                    exit_code: 2,
                    stdout: String::new(),
                    stderr: "ss error".to_owned(),
                })
            }
        }),
        &target,
        None,
    );
    assert_eq!(r_ss_fail.status, EbpfCidStatus::Unavailable);

    let r_ss_err = probe_ebpf_cid_steering(
        &FnRunner(|req: &ExecRequest| {
            if req.program == "bpftool" {
                Ok(ExecOutput {
                    exit_code: 0,
                    stdout: r#"[{"id":5,"type":"sk_reuseport","name":"quinn_cid","map_ids":[]}]"#
                        .to_owned(),
                    stderr: String::new(),
                })
            } else {
                Err(ProviderError::Telemetry {
                    reason: "ss missing".to_owned(),
                })
            }
        }),
        &target,
        None,
    );
    assert_eq!(r_ss_err.status, EbpfCidStatus::Unavailable);

    // Non-sockarray map (`type: "hash"`) is skipped -> without a dumped sockarray
    // stock tooling cannot prove or rule out attachment and reports `Unavailable`:
    let r_non_sockarray = probe_ebpf_cid_steering(
        &FnRunner(|req: &ExecRequest| {
            if req.program == "bpftool" && req.args.first().map(String::as_str) == Some("prog") {
                Ok(ExecOutput {
                    exit_code: 0,
                    stdout: r#"[{"id":5,"type":"sk_reuseport","name":"quinn_cid","map_ids":[88]}]"#
                        .to_owned(),
                    stderr: String::new(),
                })
            } else if req.program == "ss" {
                Ok(ExecOutput {
                    exit_code: 0,
                    stdout: "udp UNCONN 0 0 10.200.2.2:4433 0.0.0.0:* users:((\"srv\",pid=10,fd=3))\n\tuid:1000 ino:50 sk:aa cgroup:/user.slice <->\n".to_owned(),
                    stderr: String::new(),
                })
            } else {
                Ok(ExecOutput {
                    exit_code: 0,
                    stdout: r#"{"id":88,"type":"hash"}"#.to_owned(),
                    stderr: String::new(),
                })
            }
        }),
        &target,
        None,
    );
    assert_eq!(r_non_sockarray.status, EbpfCidStatus::Unavailable);
    assert_eq!(r_non_sockarray.supporting_sockarray_map_id, None);

    // Parse byte-array sockarray cookies & continuation lines in `ss`:
    let cookies = parse_bpftool_sockarray_cookies(
        r#"[{"key":["0x00","0x00","0x00","0x00"],"value":["0x01","0x10","0x00","0x00","0x00","0x00","0x00","0x00"]}]"#,
    )
    .unwrap();
    assert!(cookies.contains(&0x1001));
    let parsed_ss = parse_ss_udp_listeners(
        "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\nudp UNCONN 0 0 [::1]:4433 [::]:* users:((\"srv\",pid=42,fd=5))\n\tuid:1000 ino:99 sk:2002 cgroup:/user.slice/app.service <->\n",
    );
    assert_eq!(parsed_ss.len(), 1);
    assert_eq!(parsed_ss[0].uid, Some(1000));
    assert_eq!(parsed_ss[0].inode, Some(99));
    assert_eq!(parsed_ss[0].socket_cookie, Some(0x2002));
    assert_eq!(
        parsed_ss[0].cgroup.as_deref(),
        Some("/user.slice/app.service")
    );

    // summarize_ebpf_cid_evidence_samples edge cases:
    let verified_sample =
        verified_listener_probe("quinn_cid_steering", 77, "10.200.2.2:4433", "quic-4433", 2);
    assert!(summarize_ebpf_cid_evidence_samples(&[], None, 2).is_none());
    assert!(summarize_ebpf_cid_evidence_samples(&[None, None], None, 2).is_none());
    let partial =
        summarize_ebpf_cid_evidence_samples(&[Some(&verified_sample), None], None, 2).unwrap();
    assert_eq!(partial.status, EbpfCidStatus::Unavailable);
    let too_few = summarize_ebpf_cid_evidence_samples(&[Some(&verified_sample)], None, 4).unwrap();
    assert_eq!(too_few.status, EbpfCidStatus::LoadedUnbound);
    let wrong_prog =
        summarize_ebpf_cid_evidence_samples(&[Some(&verified_sample)], Some("other_prog"), 2)
            .unwrap();
    assert_eq!(
        wrong_prog.program_name.as_deref(),
        Some("quinn_cid_steering")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn two_port_quic_listeners_require_verified_steering_on_every_distinct_listener() {
    struct TwoPortProvider {
        ss_out: String,
        map_dump_json: String,
    }
    impl Provider for TwoPortProvider {
        fn name(&self) -> &'static str {
            "mock-two-port"
        }
        fn provision(&self, _: &TopologySpec) -> Result<ProvisionedNodes, ProviderError> {
            unreachable!()
        }
        fn fingerprint(&self, _: &NodeHandle) -> Result<HostFingerprint, ProviderError> {
            unreachable!()
        }
        fn exec(&self, _: &NodeHandle, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
            let stdout = if req.program == "bpftool"
                && req.args.first().map(String::as_str) == Some("prog")
            {
                r#"[{"id":77,"type":"sk_reuseport","name":"quinn_cid_steering","map_ids":[11]}]"#
                    .to_owned()
            } else if req.program == "ss" {
                assert_eq!(req.args, vec!["-u", "-l", "-n", "-p", "-e"]);
                self.ss_out.clone()
            } else if req.program == "bpftool"
                && req.args.get(1).map(String::as_str) == Some("show")
            {
                r#"{"id":11,"type":"reuseport_sockarray"}"#.to_owned()
            } else {
                self.map_dump_json.clone()
            };
            Ok(ExecOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            })
        }
        fn push(&self, _: &NodeHandle, _: &[FileTransfer]) -> Result<(), ProviderError> {
            unreachable!()
        }
        fn teardown(&self, _: &str) -> Result<(), ProviderError> {
            unreachable!()
        }
        fn estimate_cost(
            &self,
            _: &TopologySpec,
            _: Duration,
        ) -> Result<CostEstimate, ProviderError> {
            unreachable!()
        }
    }

    let dir = temp_dir("two-port-quic");
    let two_port_harness_toml = r#"
[target]
run = "./bin/ref-server --quic 0.0.0.0:4433 --quic-admin 0.0.0.0:4434"
ready = { tcp = "127.0.0.1:8080" }

[[workload]]
name = "quic-public"
driver = "quinn"
target = "10.200.2.2:4433"
weight = 0.7

[[workload]]
name = "quic-admin"
driver = "quinn"
target = "10.200.2.2:4434"
weight = 0.3

[[scenario]]
name = "lan"
netem = {}

[slo]
p99 = "250ms"

[objective]
min_pairs = 3

[topology]
ebpf_cid_routing = "verified"
ebpf_cid_program = "/sys/fs/bpf/quinn_cid_steering"
min_confirm_vcpus = 8

[space.quinn.public]
endpoints = [1, 2]
"#;
    let two_port_harness = HarnessConfig::from_toml_str(two_port_harness_toml).unwrap();

    let server_node = NodeHandle {
        id: "srv".to_owned(),
        role: NodeRole::Server,
        address: "10.200.2.2".to_owned(),
        namespace: Some("tt-srv".to_owned()),
        interface: Some("veth-srv".to_owned()),
        allowed_cpus: vec![0, 1],
        metadata: BTreeMap::new(),
    };

    let mut knobs = BTreeMap::new();
    knobs.insert("quinn.public.endpoints".to_owned(), KnobValue::Int(2));
    let spec = TrialExecutionSpec {
        run_id: "r-two-port".to_owned(),
        shard_id: "shard-0-X64".to_owned(),
        candidate_id: "c1".to_owned(),
        is_baseline: false,
        profile_path: None,
        scenario_name: "lan".to_owned(),
        regime: Regime::Peak,
        offered_rps: 100.0,
        duration: Duration::from_secs(1),
        warmup: Duration::from_secs(0),
        pair_index: Some(0),
        ab_order: None,
        qdisc: "fq".to_owned(),
        sysctls: BTreeMap::new(),
        knobs,
        loadgen_bin: None,
        quinn_ca_cert: None,
        max_bytes: None,
        probe_ready_helper: None,
        contamination: ContaminationThresholds::default(),
        max_retries: 0,
    };

    // Real stock iproute2 v6.1.0 `ss -u -l -n -p -e` output for two distinct QUIC
    // listener ports (:4433 with cookies 0x1001/0x1002 and :4434 with 0x2001/0x2002):
    let ss_two_ports = "\
State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
UNCONN 0      0      10.200.2.2:4433    0.0.0.0:*         users:((\"ref-server\",pid=900,fd=7)) uid:1000 ino:101 sk:1001 cgroup:/system.slice/ref-server.service <->
UNCONN 0      0      10.200.2.2:4433    0.0.0.0:*         users:((\"ref-server\",pid=900,fd=8)) uid:1000 ino:102 sk:1002 cgroup:/system.slice/ref-server.service <->
UNCONN 0      0      10.200.2.2:4434    0.0.0.0:*         users:((\"ref-server\",pid=900,fd=9)) uid:1000 ino:103 sk:2001 cgroup:/system.slice/ref-server.service <->
UNCONN 0      0      10.200.2.2:4434    0.0.0.0:*         users:((\"ref-server\",pid=900,fd=10)) uid:1000 ino:104 sk:2002 cgroup:/system.slice/ref-server.service <->
";
    // 1. Sockarray map 11 contains ONLY :4433's cookies (4097=0x1001, 4098=0x1002),
    //    NOT :4434's cookies (8193=0x2001, 8194=0x2002).
    //    Live capture collects per-listener probes for BOTH ports and prioritizes the
    //    definitive negative `LoadedUnbound` on :4434 over `Unavailable` on :4433!
    let cap_partial = capture_server_ebpf_cid_evidence(
        &TwoPortProvider {
            ss_out: ss_two_ports.to_owned(),
            map_dump_json: r#"[{"key":0,"value":4097},{"key":1,"value":4098}]"#.to_owned(),
        },
        &server_node,
        &two_port_harness,
        &spec,
    )
    .expect("two-port capture must return aggregate result");
    assert_eq!(
        cap_partial.status,
        EbpfCidStatus::LoadedUnbound,
        "definitive LoadedUnbound on :4434 must take precedence over Unavailable on :4433: {cap_partial:?}"
    );
    assert_eq!(
        cap_partial.listener_addr.as_deref(),
        Some("10.200.2.2:4434")
    );
    assert_eq!(cap_partial.listener_probes.len(), 2);
    assert_eq!(
        cap_partial.listener_probes[0].status,
        EbpfCidStatus::Unavailable
    );
    assert_eq!(
        cap_partial.listener_probes[0].supporting_sockarray_map_id,
        Some(11)
    );
    assert_eq!(
        cap_partial.listener_probes[1].status,
        EbpfCidStatus::LoadedUnbound
    );

    // 2. When sockarray map 11 covers BOTH :4433 and :4434 on stock iproute2 `ss`,
    //    capture collects BOTH listeners and honestly reports `Unavailable` (NEVER
    //    falsely claiming `VerifiedAttached` without attachment-capable tooling!).
    let cap_both_stock = capture_server_ebpf_cid_evidence(
        &TwoPortProvider {
            ss_out: ss_two_ports.to_owned(),
            map_dump_json:
                r#"[{"key":0,"value":4097},{"key":1,"value":4098},{"key":2,"value":8193},{"key":3,"value":8194}]"#
                    .to_owned(),
        },
        &server_node,
        &two_port_harness,
        &spec,
    )
    .expect("two-port stock capture must return Unavailable aggregate");
    assert_eq!(cap_both_stock.status, EbpfCidStatus::Unavailable);
    assert_eq!(cap_both_stock.listener_probes.len(), 2);
    assert!(cap_both_stock.listener_probes.iter().all(
        |p| p.status == EbpfCidStatus::Unavailable && p.supporting_sockarray_map_id == Some(11)
    ));
    assert!(!cap_both_stock.has_listener_verified_proof(Some("/sys/fs/bpf/quinn_cid_steering")));

    // 3. Selective single-endpoint second listener (`[quinn.quic-public] endpoints=2`,
    //    `[quinn.quic-admin] endpoints=1`): only :4433 is multi-endpoint, so probing
    //    with only :4433 cookies in map 11 probes ONLY :4433 (no false LoadedUnbound on :4434)!
    let selective_prof = dir.join("selective.toml");
    fs::write(
        &selective_prof,
        r#"
schema_version = 2
[socket.quic_pub]
reuse_port = true
[quinn.quic-public]
socket = "quic_pub"
endpoints = 2
[quinn.quic-admin]
endpoints = 1
"#,
    )
    .unwrap();
    let mut selective_spec = spec.clone();
    selective_spec.knobs.clear();
    selective_spec.profile_path = Some(selective_prof);
    let cap_selective = capture_server_ebpf_cid_evidence(
        &TwoPortProvider {
            ss_out: ss_two_ports.to_owned(),
            map_dump_json: r#"[{"key":0,"value":4097},{"key":1,"value":4098}]"#.to_owned(),
        },
        &server_node,
        &two_port_harness,
        &selective_spec,
    )
    .expect("selective profile must still probe multi-endpoint :4433");
    assert_eq!(cap_selective.status, EbpfCidStatus::Unavailable);
    assert_eq!(
        cap_selective.listener_addr.as_deref(),
        Some("10.200.2.2:4433")
    );
    assert_eq!(cap_selective.supporting_sockarray_map_id, Some(11));

    // Construct externally-verified multi-listener evidence covering BOTH :4433 and :4434
    // (as emitted by a `bpf_iter/udp` or service-side `SO_ATTACH_REUSEPORT_EBPF` verifier):
    let only_first_ev =
        verified_listener_probe("quinn_cid_steering", 77, "10.200.2.2:4433", "quic-4433", 2);
    let second_ev =
        verified_listener_probe("quinn_cid_steering", 77, "10.200.2.2:4434", "quic-4434", 2);
    let verified_both_ev = aggregate_trial_ebpf_cid_listeners(
        &[only_first_ev.clone(), second_ev],
        Some("/sys/fs/bpf/quinn_cid_steering"),
        &[
            RequiredQuicListener {
                bind_addr: "10.200.2.2:4433".to_owned(),
                min_endpoints: 2,
            },
            RequiredQuicListener {
                bind_addr: "10.200.2.2:4434".to_owned(),
                min_endpoints: 2,
            },
        ],
    )
    .expect("aggregated externally-verified two-port proof");
    assert_eq!(verified_both_ev.status, EbpfCidStatus::VerifiedAttached);
    assert_eq!(verified_both_ev.listener_probes.len(), 2);

    // 4. End-to-end Verify & Tune pipeline gating on the two-port fixture:
    //    - Stock-tooling `Unavailable` capture (`cap_both_stock`) MUST FAIL CLOSED!
    //    - Externally-verified evidence covering ONLY :4433 (omitting :4434) MUST FAIL CLOSED!
    //    - Externally-verified evidence covering BOTH :4433 and :4434 (`verified_both_ev`) PASSES!
    let committed_path = dir.join("two-port-committed.toml");
    fs::write(
        &committed_path,
        r#"
schema_version = 2

[network]
target_rtt = "10ms"
target_bandwidth = "1Gbit"

[socket.quic]
reuse_port = true

[quinn.public]
socket = "quic"
endpoints = 2
"#,
    )
    .unwrap();

    let fp16 = epyc_fp(16);
    let verify_plan = build_plan(
        &two_port_harness,
        &PlanOptions {
            mode: PipelineMode::Verify,
            run_id: "run-two-port-verify".to_owned(),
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

    let build_verify_confirm = |ev: EbpfCidProbeResult| {
        let mut recs = Vec::new();
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            for pair in 0..3 {
                recs.push(make_trial(
                    &fp16,
                    &verify_plan.run_id,
                    "shard-0-X64",
                    "baseline",
                    true,
                    "lan",
                    regime,
                    Some(pair),
                    1_000_000,
                    5_000_000,
                    1000.0,
                    0.2,
                    BTreeMap::new(),
                ));
                let mut cand = make_trial(
                    &fp16,
                    &verify_plan.run_id,
                    "shard-0-X64",
                    COMMITTED_CANDIDATE_ID,
                    false,
                    "lan",
                    regime,
                    Some(pair),
                    900_000,
                    4_000_000,
                    1000.0,
                    0.2,
                    BTreeMap::new(),
                );
                cand.ebpf_cid_evidence = Some(ev.clone());
                recs.push(cand);
            }
        }
        recs
    };

    // 4a-stock. Verify with stock-tooling `Unavailable` capture -> FAIL CLOSED!
    let v_unavail_dir = dir.join("verify-stock-unavail");
    fs::create_dir_all(&v_unavail_dir).unwrap();
    let v_unavail_path = v_unavail_dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(
        &v_unavail_path,
        &build_verify_confirm(cap_both_stock.clone()),
    )
    .unwrap();
    let mut v_emit = EmitOptions::new(PipelineMode::Verify, "edge-gw");
    v_emit.confirm_files = vec![v_unavail_path];
    v_emit.profile_path = Some(committed_path.clone());
    let v_unavail_out = run_emit(&two_port_harness, &verify_plan, &v_emit).unwrap();
    assert!(!v_unavail_out.report.overall_passed);
    assert_eq!(
        v_unavail_out.report.per_class[&fp16.class_id()].verdict,
        ClassVerdict::CoherenceFailed
    );
    assert!(
        v_unavail_out.report.per_class[&fp16.class_id()]
            .coherence_errors
            .iter()
            .any(|e| e.contains("Unavailable"))
    );

    // 4a. Verify with ONLY first listener (:4433) verified -> FAIL CLOSED naming 10.200.2.2:4434!
    let v_first_dir = dir.join("verify-only-first");
    fs::create_dir_all(&v_first_dir).unwrap();
    let v_first_path = v_first_dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(&v_first_path, &build_verify_confirm(only_first_ev.clone())).unwrap();
    v_emit.confirm_files = vec![v_first_path];
    let v_first_out = run_emit(&two_port_harness, &verify_plan, &v_emit).unwrap();
    assert!(!v_first_out.report.overall_passed);
    assert_eq!(
        v_first_out.report.per_class[&fp16.class_id()].verdict,
        ClassVerdict::CoherenceFailed
    );
    assert!(
        v_first_out.report.per_class[&fp16.class_id()]
            .coherence_errors
            .iter()
            .any(|e| e.contains("10.200.2.2:4434")),
        "Verify must reject missing second listener :4434: {:?}",
        v_first_out.report.per_class[&fp16.class_id()].coherence_errors
    );

    // 4b. Verify with BOTH listeners (:4433 and :4434) externally verified -> PASS!
    let v_both_dir = dir.join("verify-both");
    fs::create_dir_all(&v_both_dir).unwrap();
    let v_both_path = v_both_dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(
        &v_both_path,
        &build_verify_confirm(verified_both_ev.clone()),
    )
    .unwrap();
    v_emit.confirm_files = vec![v_both_path];
    let v_both_out = run_emit(&two_port_harness, &verify_plan, &v_emit).unwrap();
    assert!(
        v_both_out.report.overall_passed,
        "Verify must pass when both distinct QUIC listeners carry verified steering: {:?}",
        v_both_out.report.per_class[&fp16.class_id()].coherence_errors
    );

    // 4c. Tune mode: stock `Unavailable` -> FAIL CLOSED, ONLY first listener -> FAIL CLOSED,
    //     BOTH listeners externally verified -> PASS!
    let tune_plan = build_plan(
        &two_port_harness,
        &PlanOptions {
            mode: PipelineMode::Tune,
            run_id: "run-two-port-tune".to_owned(),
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
    let multi_cand = tune_plan.explore_shards[0]
        .candidates
        .iter()
        .find(|c| c.knobs.get("quinn.public.endpoints") == Some(&KnobValue::Int(2)))
        .expect("plan must include endpoints=2 candidate")
        .clone();

    let mut t_exp = Vec::new();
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
            "lan",
            regime,
            None,
            1_000_000,
            5_000_000,
            1000.0,
            0.2,
            BTreeMap::new(),
        ));
        for c in &tune_plan.explore_shards[0].candidates {
            let p99 = if c.candidate_id == multi_cand.candidate_id {
                3_000_000
            } else {
                4_900_000
            };
            t_exp.push(make_trial(
                &fp16,
                &tune_plan.run_id,
                "shard-0-X64",
                &c.candidate_id,
                false,
                "lan",
                regime,
                None,
                900_000,
                p99,
                1000.0,
                0.2,
                c.knobs.clone(),
            ));
        }
    }
    let t_exp_path = dir.join("trials-0-X64.jsonl");
    write_trials_jsonl(&t_exp_path, &t_exp).unwrap();
    let t_fit = run_fit(
        &two_port_harness,
        &tune_plan,
        &FitOptions {
            trials_files: vec![t_exp_path],
            ..FitOptions::default()
        },
    )
    .unwrap();
    let t_fit_path = dir.join("fit.json");
    t_fit.write_to_file(&t_fit_path).unwrap();

    let build_tune_confirm = |ev: EbpfCidProbeResult| {
        let mut recs = Vec::new();
        for regime in [
            Regime::Idle,
            Regime::Moderate,
            Regime::Peak,
            Regime::Overload,
        ] {
            for pair in 0..3 {
                recs.push(make_trial(
                    &fp16,
                    &tune_plan.run_id,
                    "shard-0-X64",
                    "baseline",
                    true,
                    "lan",
                    regime,
                    Some(pair),
                    1_000_000,
                    5_000_000,
                    1000.0,
                    0.2,
                    BTreeMap::new(),
                ));
                let mut cand = make_trial(
                    &fp16,
                    &tune_plan.run_id,
                    "shard-0-X64",
                    &multi_cand.candidate_id,
                    false,
                    "lan",
                    regime,
                    Some(pair),
                    900_000,
                    3_000_000,
                    1000.0,
                    0.2,
                    multi_cand.knobs.clone(),
                );
                cand.ebpf_cid_evidence = Some(ev.clone());
                recs.push(cand);
            }
        }
        recs
    };

    let t_unavail_dir = dir.join("tune-stock-unavail");
    fs::create_dir_all(&t_unavail_dir).unwrap();
    let t_unavail_path = t_unavail_dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(&t_unavail_path, &build_tune_confirm(cap_both_stock)).unwrap();
    let mut t_emit = EmitOptions::new(PipelineMode::Tune, "edge-gw");
    t_emit.confirm_files = vec![t_unavail_path];
    t_emit.fit_path = Some(t_fit_path.clone());
    t_emit.profile_path = Some(committed_path.clone());
    t_emit.out_dir = Some(t_unavail_dir.join("out"));
    let t_unavail_err = run_emit(&two_port_harness, &tune_plan, &t_emit).unwrap_err();
    assert!(
        t_unavail_err.to_string().contains("Unavailable"),
        "Tune must reject stock-tooling Unavailable capture: {t_unavail_err}"
    );

    let t_first_dir = dir.join("tune-only-first");
    fs::create_dir_all(&t_first_dir).unwrap();
    let t_first_path = t_first_dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(&t_first_path, &build_tune_confirm(only_first_ev)).unwrap();
    t_emit.confirm_files = vec![t_first_path];
    t_emit.out_dir = Some(t_first_dir.join("out"));
    let t_first_err = run_emit(&two_port_harness, &tune_plan, &t_emit).unwrap_err();
    assert!(
        t_first_err.to_string().contains("10.200.2.2:4434"),
        "Tune must reject when only first QUIC listener (:4433) is verified: {t_first_err}"
    );

    let t_both_dir = dir.join("tune-both");
    fs::create_dir_all(&t_both_dir).unwrap();
    let t_both_path = t_both_dir.join("confirm-0-X64.jsonl");
    write_trials_jsonl(&t_both_path, &build_tune_confirm(verified_both_ev)).unwrap();
    t_emit.confirm_files = vec![t_both_path];
    t_emit.out_dir = Some(t_both_dir.join("out"));
    let t_both_out = run_emit(&two_port_harness, &tune_plan, &t_emit).unwrap();
    assert!(t_both_out.report.overall_passed);

    let _ = fs::remove_dir_all(&dir);
}
