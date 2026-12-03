use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tune::{HostFingerprint, Profile};
use tokio_tune_probe::cpu::{
    DEFAULT_CLK_TCK_HZ, parse_auxv_clk_tck, parse_proc_stat, read_process_cpu,
    read_process_cpu_from_sysroot,
};
use tokio_tune_probe::netns::{
    CrossCheckTolerance, REQUIRED_GUARD_COUNTERS, TransportCountersDelta,
    TransportCountersSnapshot, cross_check_with_nstat, parse_nstat_output, parse_proc_net_paired,
    parse_proc_net_snmp6, read_transport_counters, read_transport_counters_from_sysroot,
};
use tokio_tune_probe::runtime::{RuntimeMetricsDelta, capture_runtime_metrics};
use tokio_tune_probe::server::{ProbeClient, ProbeServer};
use tokio_tune_probe::socket::{
    SocketBufferSnapshot, SocketKind, inspect_std_tcp_listener, inspect_std_tcp_stream,
    inspect_std_udp, inspect_tokio_tcp_listener, inspect_tokio_tcp_stream, inspect_tokio_udp,
};
use tokio_tune_probe::{Error, Probe, ProbeDelta};

const SNMP_BEFORE: &str = "\
Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes ReasmTimeout ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates OutTransmits
Ip: 2 64 1000 0 0 0 0 0 1000 900 0 0 0 0 0 0 0 0 0 900
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors
Tcp: 1 200 120000 -1 50 10 0 2 5 5000 4000 3 0 1 0
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors
Udp: 1000 0 0 950 0 0 0 0 0
";

const SNMP_AFTER: &str = "\
Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes ReasmTimeout ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates OutTransmits
Ip: 2 64 1600 0 0 0 0 0 1600 1400 0 0 0 0 0 0 0 0 0 1400
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors
Tcp: 1 200 120000 -1 55 12 0 2 2 5400 4300 5 1 1 0
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors
Udp: 1800 0 2 1700 4 1 0 0 0
";

const NETSTAT_BEFORE: &str = "\
TcpExt: SyncookiesSent ListenOverflows ListenDrops TCPBacklogDrop TCPRcvQDrop TCPSynRetrans TCPRetransFail
TcpExt: 0 0 0 0 0 1 0
IpExt: InOctets OutOctets
IpExt: 100000 80000
";

const NETSTAT_AFTER: &str = "\
TcpExt: SyncookiesSent ListenOverflows ListenDrops TCPBacklogDrop TCPRcvQDrop TCPSynRetrans TCPRetransFail
TcpExt: 0 1 2 0 0 1 0
IpExt: InOctets OutOctets
IpExt: 250000 190000
";

const SNMP6_BEFORE: &str = "\
Udp6InDatagrams                 100
Udp6OutDatagrams                90
Udp6RcvbufErrors                0
Udp6SndbufErrors                0
";

const SNMP6_AFTER: &str = "\
Udp6InDatagrams                 140
Udp6OutDatagrams                120
Udp6RcvbufErrors                3
Udp6SndbufErrors                1
";

#[allow(clippy::too_many_arguments)]
fn write_mock_proc(
    root: &std::path::Path,
    snmp: Option<&str>,
    netstat: Option<&str>,
    snmp6: Option<&str>,
    netns_inode: Option<&str>,
    stat: Option<&str>,
    status: Option<&str>,
    task_entries: &[(u64, &str, u64)],
    clk_tck: Option<usize>,
) {
    fs::create_dir_all(root.join("proc/net")).unwrap();
    fs::create_dir_all(root.join("proc/self")).unwrap();
    if let Some(s) = snmp {
        fs::write(root.join("proc/net/snmp"), s).unwrap();
    }
    if let Some(s) = netstat {
        fs::write(root.join("proc/net/netstat"), s).unwrap();
    }
    if let Some(s) = snmp6 {
        fs::write(root.join("proc/net/snmp6"), s).unwrap();
    }
    #[cfg(unix)]
    if let Some(inode) = netns_inode {
        fs::create_dir_all(root.join("proc/self/ns")).unwrap();
        std::os::unix::fs::symlink(inode, root.join("proc/self/ns/net")).unwrap();
    }
    #[cfg(not(unix))]
    let _ = netns_inode;
    if let Some(s) = stat {
        fs::write(root.join("proc/self/stat"), s).unwrap();
    }
    if let Some(s) = status {
        fs::write(root.join("proc/self/status"), s).unwrap();
    }
    for (tid, raw, start_ticks) in task_entries {
        let dir = root.join(format!("proc/self/task/{tid}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("status"), raw).unwrap();
        let task_stat = format!(
            "{tid} (tokio (worker) #{tid}) S 1 1 1 0 -1 4194304 10 0 0 0 5 2 0 0 20 0 8 0 {start_ticks}\n"
        );
        fs::write(dir.join("stat"), task_stat).unwrap();
    }
    if let Some(hz) = clk_tck {
        let mut auxv = Vec::new();
        auxv.extend_from_slice(&17usize.to_ne_bytes()); // AT_CLKTCK
        auxv.extend_from_slice(&hz.to_ne_bytes());
        auxv.extend_from_slice(&0usize.to_ne_bytes());
        auxv.extend_from_slice(&0usize.to_ne_bytes());
        fs::write(root.join("proc/self/auxv"), auxv).unwrap();
    }
}

#[test]
fn proc_net_snmp_netstat_snmp6_parsers_missing_counters_and_nstat_crosscheck() {
    // 1. Parse paired /proc/net/snmp, /proc/net/netstat, and /proc/net/snmp6 from mock sysroots.
    let before_dir = TempDir::new().unwrap();
    let after_dir = TempDir::new().unwrap();
    write_mock_proc(
        before_dir.path(),
        Some(SNMP_BEFORE),
        Some(NETSTAT_BEFORE),
        Some(SNMP6_BEFORE),
        Some("net:[4026531992]"),
        None,
        None,
        &[],
        None,
    );
    write_mock_proc(
        after_dir.path(),
        Some(SNMP_AFTER),
        Some(NETSTAT_AFTER),
        Some(SNMP6_AFTER),
        Some("net:[4026531992]"),
        None,
        None,
        &[],
        None,
    );

    let before = read_transport_counters_from_sysroot(before_dir.path());
    let after = read_transport_counters_from_sysroot(after_dir.path());
    if cfg!(unix) {
        assert!(before.is_complete(), "before: {before:?}");
        assert!(after.is_complete(), "after: {after:?}");
    }
    assert!(before.snmp6_available);
    assert_eq!(before.udp_rcvbuf_errors(), Some(0));
    assert_eq!(after.udp_rcvbuf_errors(), Some(4));
    assert_eq!(after.udp_sndbuf_errors(), Some(1));
    assert_eq!(after.udp6_rcvbuf_errors(), Some(3));
    assert_eq!(after.udp6_sndbuf_errors(), Some(1));
    assert_eq!(after.tcp_retrans_segs(), Some(5));
    assert_eq!(after.tcp_ext_listen_overflows(), Some(1));
    assert_eq!(after.tcp_ext_listen_drops(), Some(2));
    // TcpMaxConn = -1 sentinel is ignored cleanly without error.
    assert_eq!(before.get("TcpMaxConn"), None);

    // 2. Delta computes exact differences and ignores gauge TcpCurrEstab dropping (5 -> 2).
    let delta = TransportCountersDelta::between(&before, &after);
    if cfg!(unix) {
        assert!(delta.netns_verified);
        assert!(delta.is_complete(), "delta: {delta:?}");
    }
    assert_eq!(delta.get("UdpInDatagrams"), Some(800));
    assert_eq!(delta.get("UdpOutDatagrams"), Some(750));
    assert_eq!(delta.udp_rcvbuf_errors(), Some(4));
    assert_eq!(delta.udp_sndbuf_errors(), Some(1));
    // Combined IPv4 (4+1) + IPv6 (3+1) = 9.
    assert_eq!(delta.total_udp_buf_errors(), Some(9));
    assert_eq!(delta.tcp_retrans_segs(), Some(2));
    assert_eq!(delta.tcp_ext_listen_overflows(), Some(1));
    assert_eq!(delta.tcp_ext_listen_drops(), Some(2));
    assert!(delta.regressed_counters.is_empty());

    // 3. Missing required counters MUST mark snapshot & delta incomplete (never default to 0!).
    let incomplete_snmp = "\
Tcp: InSegs OutSegs RetransSegs InErrs
Tcp: 10 10 0 0
Udp: InDatagrams OutDatagrams InErrors
Udp: 10 10 0
";
    let inc_dir = TempDir::new().unwrap();
    write_mock_proc(
        inc_dir.path(),
        Some(incomplete_snmp),
        Some(NETSTAT_BEFORE),
        None,
        Some("net:[4026531992]"),
        None,
        None,
        &[],
        None,
    );
    let inc_snap = read_transport_counters_from_sysroot(inc_dir.path());
    assert!(!inc_snap.is_complete());
    assert!(
        inc_snap
            .missing_required_counters
            .contains(&"UdpRcvbufErrors".to_owned())
    );
    assert!(
        inc_snap
            .missing_required_counters
            .contains(&"UdpSndbufErrors".to_owned())
    );
    let inc_delta = TransportCountersDelta::between(&inc_snap, &after);
    assert!(!inc_delta.is_complete());
    assert_eq!(inc_delta.total_udp_buf_errors(), None);
    assert!(
        inc_delta
            .missing_counters
            .contains(&"UdpRcvbufErrors".to_owned())
    );

    // 4. Unknown netns identity (None on BOTH sides) MUST NOT be marked complete!
    let mut no_ns_before = before.clone();
    let mut no_ns_after = after.clone();
    no_ns_before.netns_inode = None;
    no_ns_after.netns_inode = None;
    assert!(!no_ns_before.is_complete());
    let no_ns_delta = TransportCountersDelta::between(&no_ns_before, &no_ns_after);
    assert!(!no_ns_delta.netns_verified);
    assert!(!no_ns_delta.netns_mismatch);
    assert!(
        !no_ns_delta.is_complete(),
        "delta with absent netns_inode on both sides must not be complete"
    );

    // 5. Netns inode change between before and after forces incomplete delta.
    let mut moved_after = after.clone();
    moved_after.netns_inode = Some("net:[999999]".to_owned());
    let mut base_before = before.clone();
    base_before.netns_inode = Some("net:[111111]".to_owned());
    let moved_delta = TransportCountersDelta::between(&base_before, &moved_after);
    assert!(!moved_delta.netns_verified);
    assert!(moved_delta.netns_mismatch);
    assert!(!moved_delta.is_complete());

    // 6. Monotonic counter regression forces incomplete delta.
    let regressed_delta = TransportCountersDelta::between(&after, &before);
    assert!(!regressed_delta.is_complete());
    assert!(
        regressed_delta
            .regressed_counters
            .contains(&"UdpRcvbufErrors".to_owned())
    );

    // 7. Malformed /proc/net/snmp & snmp6 & nstat inputs fail parsing explicitly.
    assert!(parse_proc_net_paired("Udp: A B\n", "test").is_err());
    assert!(parse_proc_net_paired("Udp: A B\nTcp: 1 2\n", "test").is_err());
    assert!(parse_proc_net_paired("Udp: A B\nUdp: 1\n", "test").is_err());
    assert!(parse_proc_net_paired("Udp: A\nUdp: -5\n", "test").is_err());
    assert!(parse_proc_net_paired("Udp: A\nUdp: nope\n", "test").is_err());
    assert!(parse_proc_net_snmp6("Udp6InDatagrams\n").is_err());
    assert!(parse_proc_net_snmp6("Udp6InDatagrams 1 extra\n").is_err());
    assert!(parse_nstat_output("UdpInDatagrams nope 0.0\n").is_err());

    // 8. Parse `nstat -az` fixtures and verify cross_check_with_nstat passes & catches mismatches.
    let nstat_before_raw = "\
#kernel
UdpInDatagrams                  1000               0.0
UdpOutDatagrams                 950                0.0
UdpRcvbufErrors                 0                  0.0
UdpSndbufErrors                 0                  0.0
UdpInErrors                     0                  0.0
Udp6RcvbufErrors                0                  0.0
Udp6SndbufErrors                0                  0.0
TcpInSegs                       5000               0.0
TcpOutSegs                      4000               0.0
TcpRetransSegs                  3                  0.0
TcpInErrs                       0                  0.0
TcpExtListenOverflows           0                  0.0
TcpExtListenDrops               0                  0.0
TcpExtTCPSynRetrans             1                  0.0
TcpExtTCPRetransFail            0                  0.0
";
    let nstat_after_raw = "\
#kernel
UdpInDatagrams                  1805               0.0
UdpOutDatagrams                 1702               0.0
UdpRcvbufErrors                 4                  0.0
UdpSndbufErrors                 1                  0.0
UdpInErrors                     2                  0.0
Udp6RcvbufErrors                3                  0.0
Udp6SndbufErrors                1                  0.0
TcpInSegs                       5404               0.0
TcpOutSegs                      4302               0.0
TcpRetransSegs                  5                  0.0
TcpInErrs                       1                  0.0
TcpExtListenOverflows           1                  0.0
TcpExtListenDrops               2                  0.0
TcpExtTCPSynRetrans             1                  0.0
TcpExtTCPRetransFail            0                  0.0
";
    let nb = parse_nstat_output(nstat_before_raw).unwrap();
    let mut na = parse_nstat_output(nstat_after_raw).unwrap();
    let report = cross_check_with_nstat(&delta, &nb, &na, CrossCheckTolerance::default());
    if cfg!(unix) {
        assert!(
            report.is_ok(),
            "expected matching nstat cross-check: {report:?}"
        );
    }

    // Strict tolerance on TcpRetransSegs, TcpExtTCPSynRetrans, and TcpExtTCPRetransFail:
    // a 1-count discrepancy on any advertised strict counter MUST fail cross_check_with_nstat.
    for (strict_key, probe_expected, bumped_after, nstat_expected) in [
        ("TcpRetransSegs", 2u64, 6u64, 3u64),
        ("TcpExtTCPSynRetrans", 0u64, 2u64, 1u64),
        ("TcpExtTCPRetransFail", 0u64, 1u64, 1u64),
    ] {
        let mut na_bumped = parse_nstat_output(nstat_after_raw).unwrap();
        na_bumped.insert(strict_key.to_owned(), bumped_after);
        let strict_report =
            cross_check_with_nstat(&delta, &nb, &na_bumped, CrossCheckTolerance::default());
        assert!(
            !strict_report.is_ok(),
            "{strict_key} discrepancy of 1 must fail default cross-check: {strict_report:?}"
        );
        assert!(
            strict_report.mismatches.iter().any(|m| {
                m.counter == strict_key
                    && m.probe_delta == probe_expected
                    && m.nstat_delta == nstat_expected
                    && m.max_allowed_diff == 0
            }),
            "expected mismatch on {strict_key}, got: {strict_report:?}"
        );
    }

    // One-sided disappearance of an optional strict counter (e.g. TcpExtTCPSynRetrans)
    // must mark the probe delta incomplete rather than silently ignoring it.
    let mut after_missing_syn = after.clone();
    after_missing_syn.counters.remove("TcpExtTCPSynRetrans");
    let syn_vanished = TransportCountersDelta::between(&before, &after_missing_syn);
    assert!(!syn_vanished.is_complete());
    assert!(
        syn_vanished
            .missing_counters
            .contains(&"TcpExtTCPSynRetrans".to_owned())
    );

    // Any discrepancy in strict error counter (UdpRcvbufErrors) fails cross-check.
    na.insert("UdpRcvbufErrors".to_owned(), 5);
    let bad_report = cross_check_with_nstat(&delta, &nb, &na, CrossCheckTolerance::default());
    assert!(!bad_report.is_ok());
    assert!(
        bad_report
            .mismatches
            .iter()
            .any(|m| m.counter == "UdpRcvbufErrors" && m.probe_delta == 4 && m.nstat_delta == 5)
    );

    // Missing required counter in nstat fails cross-check.
    let mut na_missing = na.clone();
    na_missing.remove("TcpExtListenDrops");
    let miss_report =
        cross_check_with_nstat(&delta, &nb, &na_missing, CrossCheckTolerance::default());
    assert!(!miss_report.is_ok());
    assert!(
        miss_report
            .missing_in_nstat
            .contains(&"TcpExtListenDrops".to_owned())
    );

    // Optional strict counter present in nstat (even with 0 delta or non-zero delta)
    // but unavailable in probe must be reported via `missing_in_probe`, NOT fabricated
    // as a measured zero in `mismatches`.
    let v4_only_before = TransportCountersSnapshot::from_counters(
        Some("net:[4026531992]".to_owned()),
        before
            .counters
            .iter()
            .filter(|(k, _)| !k.starts_with("Udp6"))
            .map(|(k, &v)| (k.clone(), v))
            .collect(),
        true,
        true,
        false,
    );
    let v4_only_after = TransportCountersSnapshot::from_counters(
        Some("net:[4026531992]".to_owned()),
        after
            .counters
            .iter()
            .filter(|(k, _)| !k.starts_with("Udp6"))
            .map(|(k, &v)| (k.clone(), v))
            .collect(),
        true,
        true,
        false,
    );
    let v4_delta = TransportCountersDelta::between(&v4_only_before, &v4_only_after);
    assert!(v4_delta.is_complete());
    let mut na_v6_zero = parse_nstat_output(nstat_after_raw).unwrap();
    na_v6_zero.insert("Udp6RcvbufErrors".to_owned(), 0);
    na_v6_zero.insert("Udp6SndbufErrors".to_owned(), 0);
    let v6_zero_report =
        cross_check_with_nstat(&v4_delta, &nb, &na_v6_zero, CrossCheckTolerance::default());
    assert!(!v6_zero_report.is_ok());
    assert!(
        v6_zero_report
            .missing_in_probe
            .contains(&"Udp6RcvbufErrors".to_owned())
    );
    assert!(
        !v6_zero_report
            .mismatches
            .iter()
            .any(|m| m.counter == "Udp6RcvbufErrors"),
        "unavailable probe counter must not be reported as a fabricated probe_delta=0 mismatch"
    );

    let mut na_v6_drop = parse_nstat_output(nstat_after_raw).unwrap();
    na_v6_drop.insert("Udp6RcvbufErrors".to_owned(), 2);
    let v6_report =
        cross_check_with_nstat(&v4_delta, &nb, &na_v6_drop, CrossCheckTolerance::default());
    assert!(!v6_report.is_ok());
    assert!(
        v6_report
            .missing_in_probe
            .contains(&"Udp6RcvbufErrors".to_owned())
    );
    assert!(
        !v6_report
            .mismatches
            .iter()
            .any(|m| m.counter == "Udp6RcvbufErrors")
    );

    // Verify all REQUIRED_GUARD_COUNTERS are present on live Linux hosts.
    if cfg!(target_os = "linux") {
        let live = read_transport_counters();
        assert!(
            live.is_complete(),
            "live Linux transport snapshot: {live:?}"
        );
        assert!(live.netns_inode.is_some());
        for &req in REQUIRED_GUARD_COUNTERS {
            assert!(live.get(req).is_some(), "missing live counter `{req}`");
        }
    }
}

#[test]
fn process_cpu_parser_handles_weird_comm_per_thread_switches_and_deltas() {
    // comm containing spaces AND nested parentheses!
    // Fields after `(comm)`: state(0), ppid(1), ..., utime(11)=250, stime(12)=50,
    // cutime(13)=10, cstime(14)=5, priority(15)=20, nice(16)=0, num_threads(17)=8,
    // itrealvalue(18)=0, starttime(19)=5168496.
    let stat_before =
        "4242 (api (worker) #1) R 1 1 1 0 -1 4194304 100 0 0 0 250 50 10 5 20 0 8 0 5168496\n";
    let stat_after =
        "4242 (api (worker) #1) R 1 1 1 0 -1 4194304 120 0 0 0 350 100 10 5 20 0 8 0 5168496\n";
    // Leader thread barely switches (+1 voluntary), worker 4243 switches +100,
    // transient thread 4244 exits, new worker 4245 spawns (+20), and Linux reuses
    // TIDs 4246 (old 800 -> replacement 15) and 4247 (old 400 -> replacement 900).
    let status_before = "\
Name:\tapi
VmRSS:\t   65536 kB
voluntary_ctxt_switches:\t1000
nonvoluntary_ctxt_switches:\t25
";
    let status_after = "\
Name:\tapi
VmRSS:\t   73728 kB
voluntary_ctxt_switches:\t1001
nonvoluntary_ctxt_switches:\t26
";
    let t4242_b = "voluntary_ctxt_switches:\t1000\nnonvoluntary_ctxt_switches:\t25\n";
    let t4242_a = "voluntary_ctxt_switches:\t1001\nnonvoluntary_ctxt_switches:\t26\n";
    let t4243_b = "voluntary_ctxt_switches:\t500\nnonvoluntary_ctxt_switches:\t10\n";
    let t4243_a = "voluntary_ctxt_switches:\t600\nnonvoluntary_ctxt_switches:\t15\n";
    let t4244_b = "voluntary_ctxt_switches:\t12\nnonvoluntary_ctxt_switches:\t1\n";
    let t4245_a = "voluntary_ctxt_switches:\t20\nnonvoluntary_ctxt_switches:\t3\n";
    // TID 4246 reused with lower switch count than exited predecessor (must NOT error as regression).
    let t4246_b = "voluntary_ctxt_switches:\t800\nnonvoluntary_ctxt_switches:\t40\n";
    let t4246_a = "voluntary_ctxt_switches:\t15\nnonvoluntary_ctxt_switches:\t2\n";
    // TID 4247 reused with higher switch count than exited predecessor (must attribute full 900/30).
    let t4247_b = "voluntary_ctxt_switches:\t400\nnonvoluntary_ctxt_switches:\t10\n";
    let t4247_a = "voluntary_ctxt_switches:\t900\nnonvoluntary_ctxt_switches:\t30\n";

    let dir_b = TempDir::new().unwrap();
    let dir_a = TempDir::new().unwrap();
    write_mock_proc(
        dir_b.path(),
        None,
        None,
        None,
        None,
        Some(stat_before),
        Some(status_before),
        &[
            (4242, t4242_b, 5_168_496),
            (4243, t4243_b, 5_168_500),
            (4244, t4244_b, 5_168_505),
            (4246, t4246_b, 5_168_510),
            (4247, t4247_b, 5_168_520),
        ],
        Some(100),
    );
    write_mock_proc(
        dir_a.path(),
        None,
        None,
        None,
        None,
        Some(stat_after),
        Some(status_after),
        &[
            (4242, t4242_a, 5_168_496),
            (4243, t4243_a, 5_168_500),
            (4245, t4245_a, 5_168_900),
            (4246, t4246_a, 5_168_950),
            (4247, t4247_a, 5_168_960),
        ],
        Some(100),
    );

    let cpu_b = read_process_cpu_from_sysroot(dir_b.path());
    let cpu_a = read_process_cpu_from_sysroot(dir_a.path());
    assert!(cpu_b.available && cpu_b.clk_tck_detected);
    assert_eq!(cpu_b.clk_tck_hz, 100);
    assert_eq!(cpu_b.start_time_ticks, Some(5_168_496));
    assert_eq!(cpu_b.user_ns, 2_500_000_000);
    assert_eq!(cpu_b.system_ns, 500_000_000);
    assert_eq!(cpu_b.total_ns(), 3_000_000_000);
    assert_eq!(cpu_b.num_threads, Some(8));
    assert_eq!(cpu_b.rss_bytes, Some(65_536 * 1024));
    assert_eq!(cpu_b.thread_ctxt_switches.len(), 5);
    assert!(
        cpu_b
            .thread_ctxt_switches
            .values()
            .all(|t| t.start_time_ticks.is_some())
    );

    let delta = tokio_tune_probe::ProcessCpuDelta::between(&cpu_b, &cpu_a, 1_000_000_000).unwrap();
    assert_eq!(delta.user_ns, 1_000_000_000);
    assert_eq!(delta.system_ns, 500_000_000);
    assert_eq!(delta.total_ns, 1_500_000_000);
    assert!((delta.cpu_utilization_cores.unwrap() - 1.5).abs() < 1e-9);
    assert!((delta.cpu_seconds_per_request(1500).unwrap() - 0.001).abs() < 1e-9);
    assert_eq!(delta.cpu_seconds_per_request(0), None);
    // Process-wide per-thread deltas:
    // leader(+1) + worker4243(+100) + new4245(+20) + reused4246(+15) + reused4247(+900) = 1036!
    assert_eq!(delta.voluntary_ctxt_switches_delta, Some(1036));
    // Non-voluntary: leader(+1) + worker4243(+5) + new4245(+3) + reused4246(+2) + reused4247(+30) = 41!
    assert_eq!(delta.nonvoluntary_ctxt_switches_delta, Some(41));
    // Exited: 4244 (vanished) + 4246 (old incarnation) + 4247 (old incarnation) = 3!
    assert_eq!(delta.exited_threads_during_interval, 3);
    // Leader-thread-only counters stay clearly separated (+1 / +1).
    assert_eq!(delta.leader_voluntary_ctxt_switches_delta, Some(1));
    assert_eq!(delta.leader_nonvoluntary_ctxt_switches_delta, Some(1));

    // Unverified thread identity (`start_time_ticks == None` on a shared TID) fails closed
    // rather than blindly subtracting or fabricating reuse.
    let mut unverified_a = cpu_a.clone();
    unverified_a
        .thread_ctxt_switches
        .get_mut(&4243)
        .unwrap()
        .start_time_ticks = None;
    let unverified_delta =
        tokio_tune_probe::ProcessCpuDelta::between(&cpu_b, &unverified_a, 1_000_000_000).unwrap();
    assert_eq!(unverified_delta.voluntary_ctxt_switches_delta, None);
    assert_eq!(unverified_delta.nonvoluntary_ctxt_switches_delta, None);

    // Same thread incarnation (same TID + same starttime) regressing switches MUST still error.
    let mut same_tid_regress = cpu_a.clone();
    same_tid_regress
        .thread_ctxt_switches
        .get_mut(&4243)
        .unwrap()
        .voluntary = 499;
    assert!(matches!(
        tokio_tune_probe::ProcessCpuDelta::between(&cpu_b, &same_tid_regress, 1_000_000_000),
        Err(Error::CounterRegression { counter, .. }) if counter.contains("4243")
    ));

    // Error paths: unavailable CPU, counter regression, bad stat/clk_tck.
    let unavail = tokio_tune_probe::ProcessCpuSnapshot::unavailable();
    assert!(matches!(
        tokio_tune_probe::ProcessCpuDelta::between(&unavail, &cpu_a, 1_000),
        Err(Error::CpuMetricsUnavailable)
    ));
    assert!(matches!(
        tokio_tune_probe::ProcessCpuDelta::between(&cpu_a, &cpu_b, 1_000),
        Err(Error::CounterRegression { .. })
    ));
    assert!(parse_proc_stat("no-parens", DEFAULT_CLK_TCK_HZ).is_err());
    assert!(parse_proc_stat("1 (x) S 1 2", DEFAULT_CLK_TCK_HZ).is_err());
    assert!(parse_proc_stat(stat_before, 0).is_err());
    assert_eq!(parse_auxv_clk_tck(&[0u8; 4]), None);

    if cfg!(target_os = "linux") {
        let live = read_process_cpu();
        assert!(live.available);
        assert!(live.clk_tck_hz > 0);
        assert!(live.start_time_ticks.is_some());
        assert!(!live.thread_ctxt_switches.is_empty());
        assert!(
            live.thread_ctxt_switches
                .values()
                .all(|t| t.start_time_ticks.is_some())
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_runtime_sockets_probe_delta_and_local_ipc_tcp_and_unix() {
    let probe = Probe::current();

    // 1. Inspect and record std + tokio UDP/TCP sockets and tokio-tune SocketVerification.
    let std_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let snap_std_udp = inspect_std_udp("std_udp", &std_udp, Some(32 * 1024), Some(32 * 1024))
        .expect("inspect std udp");
    assert_eq!(snap_std_udp.kind, SocketKind::Udp);
    assert!(snap_std_udp.effective_recv_bytes.unwrap() > 0);

    let tokio_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let snap_tokio_udp = probe
        .inspect_and_record_tokio_udp("quic_public", &tokio_udp, Some(32 * 1024), Some(32 * 1024))
        .expect("inspect tokio udp");
    assert_eq!(snap_tokio_udp.section, "quic_public");
    // Exercise standalone inspect_tokio_udp & clamp detection with a huge requested size.
    let clamped_snap =
        inspect_tokio_udp("clamped_udp", &tokio_udp, Some(1024 * 1024 * 1024), None).unwrap();
    assert!(
        clamped_snap.clamped || clamped_snap.effective_recv_bytes.unwrap() >= 1024 * 1024 * 1024
    );

    let std_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let l_addr = std_listener.local_addr().unwrap();
    let std_l_snap = inspect_std_tcp_listener("std_tcp_l", &std_listener, None, None).unwrap();
    assert_eq!(std_l_snap.kind, SocketKind::TcpListener);

    let std_client = std::net::TcpStream::connect(l_addr).unwrap();
    std_client.set_nodelay(true).unwrap();
    let std_s_snap = inspect_std_tcp_stream("std_tcp_s", &std_client, None, None).unwrap();
    assert_eq!(std_s_snap.tcp_nodelay, Some(true));

    let tokio_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tl_addr = tokio_listener.local_addr().unwrap();
    let direct_tl = inspect_tokio_tcp_listener("grpc_in", &tokio_listener, None, None).unwrap();
    assert_eq!(direct_tl.kind, SocketKind::TcpListener);
    let tl_snap = probe
        .inspect_and_record_tokio_tcp_listener("grpc_in", &tokio_listener, None, None)
        .unwrap();
    assert_eq!(tl_snap.section, "grpc_in");
    let tokio_stream = TcpStream::connect(tl_addr).await.unwrap();
    tokio_stream.set_nodelay(true).unwrap();
    let ts_snap = inspect_tokio_tcp_stream("grpc_conn", &tokio_stream, None, None).unwrap();
    assert_eq!(ts_snap.tcp_nodelay, Some(true));

    // Also integrate directly with tokio-tune's SocketVerification.
    let profile = Profile::from_toml_str(
        r#"
schema_version = 2
[socket.verified_udp]
recv_buffer = "32KiB"
send_buffer = "32KiB"
"#,
    )
    .unwrap();
    let resolved = profile.resolve(&HostFingerprint::detect()).unwrap();
    let (_sock, ver) = resolved
        .udp_socket_verified("verified_udp", "127.0.0.1:0".parse().unwrap())
        .unwrap();
    probe.record_verification(SocketKind::Udp, &ver);
    let from_ver = SocketBufferSnapshot::from_verification(SocketKind::Udp, &ver);
    assert_eq!(from_ver.section, "verified_udp");

    // 2. Reject non-loopback TCP bind for safety.
    let bad_bind = ProbeServer::bind_tcp(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        probe.clone(),
    )
    .await;
    assert!(matches!(bad_bind, Err(Error::InvalidBindAddress { .. })));

    // 3. Spin up loopback TCP ProbeServer and query before/after real loopback traffic!
    let tcp_server = ProbeServer::bind_loopback(0, probe.clone())
        .await
        .expect("bind loopback");
    let tcp_addr = tcp_server.local_addr().expect("tcp local addr");
    ProbeClient::healthz_tcp(tcp_addr)
        .await
        .expect("tcp healthz");

    let before = ProbeClient::fetch_tcp(tcp_addr)
        .await
        .expect("fetch before via tcp");
    assert_eq!(before.schema_version, 1);
    assert_eq!(before.probe_instance_id, probe.instance_id());
    assert_eq!(before.runtime.num_workers, 2);
    assert_eq!(before.runtime.tokio_unstable_enabled, cfg!(tokio_unstable));
    assert!(before.sockets.iter().any(|s| s.section == "quic_public"));
    assert!(before.sockets.iter().any(|s| s.section == "verified_udp"));

    // Do real Tokio async work + loopback UDP exchange + worker-thread context switches!
    let recv_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let recv_addr = recv_udp.local_addr().unwrap();
    let send_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut handles = Vec::new();
    for _ in 0..8 {
        handles.push(tokio::spawn(async {
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_micros(200)).await;
            }
        }));
    }
    for _ in 0..10 {
        send_udp.send_to(b"ping-probe", recv_addr).await.unwrap();
        let mut buf = [0u8; 32];
        let _ = recv_udp.recv_from(&mut buf).await.unwrap();
    }
    for h in handles {
        h.await.unwrap();
    }

    let after = ProbeClient::fetch_tcp(tcp_addr)
        .await
        .expect("fetch after via tcp");
    let delta = ProbeDelta::between(&before, &after).expect("probe delta");
    assert!(delta.elapsed_ns > 0);
    assert_eq!(delta.runtime.num_workers, 2);

    if cfg!(tokio_unstable) {
        assert!(delta.runtime.tokio_unstable_enabled);
        assert!(delta.runtime.spawned_tasks_delta.unwrap() >= 8);
        assert!(delta.runtime.total_worker_poll_delta.unwrap() > 0);
        assert!(before.runtime.num_blocking_threads.is_some());
        assert!(after.runtime.io_driver_ready_count.is_some());
    } else {
        assert!(!delta.runtime.tokio_unstable_enabled);
        assert!(delta.runtime.spawned_tasks_delta.is_none());
    }

    if cfg!(target_os = "linux") {
        assert!(delta.transport.netns_verified);
        assert!(delta.transport.is_complete());
        assert!(delta.transport.get("UdpInDatagrams").unwrap() >= 10);
        assert!(delta.transport.get("UdpOutDatagrams").unwrap() >= 10);
        let cpu_delta = delta.cpu.as_ref().expect("linux cpu delta");
        // Per-thread /proc/self/task/*/status captures worker-thread switches!
        assert!(
            cpu_delta.voluntary_ctxt_switches_delta.unwrap_or(0) >= 20,
            "expected worker voluntary context switches >= 20, got {cpu_delta:?}"
        );

        // If `nstat` is installed on the Linux runner, verify `parse_nstat_output` parses
        // real `nstat -az` output cleanly and matches our live counter snapshot keys.
        if let Ok(out) = std::process::Command::new("nstat").arg("-az").output()
            && out.status.success()
        {
            let raw = String::from_utf8(out.stdout).expect("utf8 nstat");
            let parsed = parse_nstat_output(&raw).expect("parse real nstat -az");
            for &req in REQUIRED_GUARD_COUNTERS {
                assert!(parsed.contains_key(req), "real `nstat -az` missing `{req}`");
            }
        }
    }

    // 4. ProbeDelta::between MUST reject mismatched process/probe identities (restarts & PID reuse!).
    let mut wrong_pid = after.clone();
    wrong_pid.pid = before.pid.wrapping_add(1);
    assert!(matches!(
        ProbeDelta::between(&before, &wrong_pid),
        Err(Error::ProbeIdentityMismatch { .. })
    ));

    // Simulate container PID 1 restart: same PID, later monotonic_ns, different Probe instance!
    let restarted_probe = Probe::current();
    assert_ne!(restarted_probe.instance_id(), probe.instance_id());
    let mut restarted_snap = restarted_probe.snapshot();
    restarted_snap.monotonic_ns = before.monotonic_ns + 1_000_000;
    assert_eq!(restarted_snap.pid, before.pid);
    assert!(matches!(
        ProbeDelta::between(&before, &restarted_snap),
        Err(Error::ProbeIdentityMismatch { .. })
    ));

    // Changed kernel process starttime (PID reuse even if instance_id were forged).
    let mut wrong_start = after.clone();
    wrong_start.process_start_time_ticks =
        Some(before.process_start_time_ticks.unwrap_or(0).wrapping_add(1));
    assert!(matches!(
        ProbeDelta::between(&before, &wrong_start),
        Err(Error::ProbeIdentityMismatch { .. })
    ));

    // Empty probe_instance_id is rejected.
    let mut empty_id = after.clone();
    empty_id.probe_instance_id.clear();
    assert!(matches!(
        ProbeDelta::between(&before, &empty_id),
        Err(Error::ProbeIdentityMismatch { .. })
    ));

    // Exercise HTTP error codes (404, 405, 400, truncated 400, 431) on the local server.
    for (raw_req, expected_code) in [
        ("GET /unknown HTTP/1.1\r\nHost: localhost\r\n\r\n", "404"),
        ("POST /snapshot HTTP/1.1\r\nHost: localhost\r\n\r\n", "405"),
        ("BADREQUEST\r\n\r\n", "400"),
    ] {
        let mut s = TcpStream::connect(tcp_addr).await.unwrap();
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(
            resp.starts_with(&format!("HTTP/1.1 {expected_code}")),
            "expected {expected_code}, got: {resp}"
        );
    }
    // Truncated request without header terminator (write half shut down) -> 400.
    let mut trunc_s = TcpStream::connect(tcp_addr).await.unwrap();
    trunc_s
        .write_all(b"GET /snapshot HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();
    trunc_s.shutdown().await.unwrap();
    let mut trunc_resp = String::new();
    trunc_s.read_to_string(&mut trunc_resp).await.unwrap();
    assert!(
        trunc_resp.starts_with("HTTP/1.1 400"),
        "expected 400 for truncated request, got: {trunc_resp}"
    );
    // Oversized headers (> 8 KiB) -> 431.
    let mut big_s = TcpStream::connect(tcp_addr).await.unwrap();
    let big_req = format!(
        "GET /snapshot HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(9000)
    );
    let _ = big_s.write_all(big_req.as_bytes()).await;
    let mut big_resp = String::new();
    let _ = big_s.read_to_string(&mut big_resp).await;
    assert!(
        big_resp.starts_with("HTTP/1.1 431"),
        "expected 431, got: {big_resp}"
    );

    tcp_server.shutdown().await;

    // 5. Spin up Unix domain socket ProbeServer (cross-netns IPC mode) and verify cleanup on shutdown.
    #[cfg(unix)]
    {
        let uds_dir = TempDir::new().unwrap();
        let sock_path = uds_dir.path().join("probe.sock");
        let uds_server = ProbeServer::bind_unix(&sock_path, probe.clone()).expect("bind unix");
        assert_eq!(uds_server.unix_path(), Some(sock_path.as_path()));
        ProbeClient::healthz_unix(&sock_path)
            .await
            .expect("unix healthz");
        let uds_snap = ProbeClient::fetch_unix(&sock_path)
            .await
            .expect("fetch via unix");
        assert_eq!(uds_snap.pid, std::process::id());
        assert_eq!(uds_snap.probe_instance_id, probe.instance_id());
        assert!(uds_snap.sockets.iter().any(|s| s.section == "grpc_in"));

        uds_server.shutdown().await;
        assert!(
            !sock_path.exists(),
            "Unix socket file must be removed on clean shutdown"
        );
    }

    // 6. RuntimeMetricsDelta error checks (topology change & counter regression).
    let rt_a = capture_runtime_metrics(&tokio::runtime::Handle::current());
    let mut rt_diff_workers = rt_a.clone();
    rt_diff_workers.num_workers += 1;
    assert!(matches!(
        RuntimeMetricsDelta::between(&rt_a, &rt_diff_workers),
        Err(Error::RuntimeTopologyChanged { .. })
    ));
    let mut rt_regressed = rt_a.clone();
    rt_regressed.total_worker_park_count = Some(0);
    let mut rt_higher = rt_a.clone();
    rt_higher.total_worker_park_count = Some(10);
    assert!(matches!(
        RuntimeMetricsDelta::between(&rt_higher, &rt_regressed),
        Err(Error::CounterRegression { .. })
    ));

    // Also test empty BTreeMap cross-check returns not ok.
    let empty = BTreeMap::new();
    let empty_report = cross_check_with_nstat(
        &delta.transport,
        &empty,
        &empty,
        CrossCheckTolerance::default(),
    );
    assert!(!empty_report.is_ok());
}

#[test]
fn per_thread_schedstat_refines_cpu_delta_to_nanoseconds_and_falls_back_on_exit() {
    let dir_b = TempDir::new().unwrap();
    let dir_a = TempDir::new().unwrap();

    // 2 threads (`num_threads = 2`), coarse `/proc/self/stat` shows 30ms -> 40ms
    // (10ms delta), while `/proc/self/task/*/schedstat` records exact 12_345_678 ns.
    let stat_b = "100 (srv) S 1 100 100 0 -1 4194304 0 0 0 0 2 1 0 0 20 0 2 0 5000 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";
    let stat_a = "100 (srv) S 1 100 100 0 -1 4194304 0 0 0 0 3 1 0 0 20 0 2 0 5000 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";
    let status_b = "voluntary_ctxt_switches:\t10\nnonvoluntary_ctxt_switches:\t1\n";
    let status_a = "voluntary_ctxt_switches:\t25\nnonvoluntary_ctxt_switches:\t2\n";

    write_mock_proc(
        dir_b.path(),
        None,
        None,
        None,
        None,
        Some(stat_b),
        Some(status_b),
        &[(100, status_b, 5000), (101, status_b, 5001)],
        Some(100),
    );
    write_mock_proc(
        dir_a.path(),
        None,
        None,
        None,
        None,
        Some(stat_a),
        Some(status_a),
        &[(100, status_a, 5000), (101, status_a, 5001)],
        Some(100),
    );
    fs::write(
        dir_b.path().join("proc/self/task/100/schedstat"),
        "10000000 500 10\n",
    )
    .unwrap();
    fs::write(
        dir_b.path().join("proc/self/task/101/schedstat"),
        "20000000 800 20\n",
    )
    .unwrap();
    fs::write(
        dir_a.path().join("proc/self/task/100/schedstat"),
        "14000000 600 15\n",
    )
    .unwrap();
    fs::write(
        dir_a.path().join("proc/self/task/101/schedstat"),
        "28345678 900 30\n",
    )
    .unwrap();

    let cpu_b = read_process_cpu_from_sysroot(dir_b.path());
    let cpu_a = read_process_cpu_from_sysroot(dir_a.path());
    let delta = tokio_tune_probe::ProcessCpuDelta::between(&cpu_b, &cpu_a, 1_000_000_000).unwrap();
    // Exact nanosecond sum: (14_000_000 - 10_000_000) + (28_345_678 - 20_000_000) = 12_345_678 ns.
    assert_eq!(delta.total_ns, 12_345_678);
    assert_eq!(delta.user_ns, 10_000_000);
    assert_eq!(delta.system_ns, 0);

    // If any thread exited mid-interval, fall back safely to `/proc/self/stat` (`user_ns + system_ns`).
    let mut cpu_a_exited = cpu_a.clone();
    cpu_a_exited.thread_ctxt_switches.remove(&101);
    cpu_a_exited.num_threads = Some(1);
    let fallback =
        tokio_tune_probe::ProcessCpuDelta::between(&cpu_b, &cpu_a_exited, 1_000_000_000).unwrap();
    assert_eq!(fallback.exited_threads_during_interval, 1);
    assert_eq!(fallback.total_ns, 10_000_000);

    // If an ephemeral thread spawned, burned 70ms, and exited strictly between
    // `before` and `after`, `/proc/self/stat` captures the extra CPU while
    // surviving per-thread `schedstat` deltas under-report it; fall back safely.
    let mut cpu_a_ephemeral = cpu_a.clone();
    cpu_a_ephemeral.user_ns += 70_000_000;
    let ephemeral_fallback =
        tokio_tune_probe::ProcessCpuDelta::between(&cpu_b, &cpu_a_ephemeral, 1_000_000_000)
            .unwrap();
    assert_eq!(ephemeral_fallback.total_ns, 80_000_000);

    // When `sched_info_on()` is disabled, Linux prints `"0 0 0\n"` in `schedstat`.
    // Without `sched`, fall back cleanly to `/proc/self/stat` instead of zeroing `total_ns`.
    for dir in [dir_b.path(), dir_a.path()] {
        for tid in [100, 101] {
            fs::write(
                dir.join(format!("proc/self/task/{tid}/schedstat")),
                "0 0 0\n",
            )
            .unwrap();
        }
    }
    let disabled_b = read_process_cpu_from_sysroot(dir_b.path());
    let disabled_a = read_process_cpu_from_sysroot(dir_a.path());
    let disabled_delta =
        tokio_tune_probe::ProcessCpuDelta::between(&disabled_b, &disabled_a, 1_000_000_000)
            .unwrap();
    assert_eq!(disabled_delta.total_ns, 10_000_000);

    // When `schedstat` is disabled (`"0 0 0\n"`) but `/proc/self/task/<tid>/sched`
    // exposes `se.sum_exec_runtime`, parse its nanosecond total instead.
    fs::write(
        dir_b.path().join("proc/self/task/100/sched"),
        "srv (100, #threads: 2)\nse.sum_exec_runtime                          :            10.000000\n",
    )
    .unwrap();
    fs::write(
        dir_b.path().join("proc/self/task/101/sched"),
        "srv (101, #threads: 2)\nse.sum_exec_runtime                          :            20.000000\n",
    )
    .unwrap();
    fs::write(
        dir_a.path().join("proc/self/task/100/sched"),
        "srv (100, #threads: 2)\nse.sum_exec_runtime                          :            14.000000\n",
    )
    .unwrap();
    fs::write(
        dir_a.path().join("proc/self/task/101/sched"),
        "srv (101, #threads: 2)\nse.sum_exec_runtime                          :            28.345678\n",
    )
    .unwrap();
    let sched_b = read_process_cpu_from_sysroot(dir_b.path());
    let sched_a = read_process_cpu_from_sysroot(dir_a.path());
    let sched_delta =
        tokio_tune_probe::ProcessCpuDelta::between(&sched_b, &sched_a, 1_000_000_000).unwrap();
    assert_eq!(sched_delta.total_ns, 12_345_678);
}
