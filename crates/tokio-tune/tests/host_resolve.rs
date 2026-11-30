use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use semver::Version;
use tokio_tune::{
    AutoOr, ByteSize, CongestionControl, Error, HostFingerprint, HostMatch, Profile, RuntimeFlavor,
};

struct TempSysroot {
    dir: PathBuf,
}

impl TempSysroot {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "tokio-tune-sysroot-{}-{}-{id}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp sysroot");
        Self { dir }
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(path, content).expect("write fixture file");
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempSysroot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn detects_intel_xeon_sysfs_and_exact_match() {
    let root = TempSysroot::new("xeon");
    root.write(
        "proc/cpuinfo",
        "\
processor\t: 0
vendor_id\t: GenuineIntel
model name\t: Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz
cache size\t: 16384 KB
",
    );
    root.write("sys/devices/system/cpu/cpu0/cache/index0/level", "1\n");
    root.write("sys/devices/system/cpu/cpu0/cache/index0/size", "48K\n");
    root.write("sys/devices/system/cpu/cpu0/cache/index3/level", "3\n");
    root.write("sys/devices/system/cpu/cpu0/cache/index3/size", "49152K\n");
    root.write("proc/sys/kernel/osrelease", "6.8.0-1018-azure\n");
    root.write("sys/devices/system/node/online", "0-1\n");

    let host = HostFingerprint::detect_from_sysroot(root.path(), "x86_64", 8);
    assert_eq!(host.cpu_vendor.as_deref(), Some("GenuineIntel"));
    assert_eq!(
        host.cpu_model.as_deref(),
        Some("Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz")
    );
    assert_eq!(host.arch, "x86_64");
    assert_eq!(host.cpus, 8);
    // Sysfs L3 (49152K = 48 MiB) wins over /proc/cpuinfo fallback (16 MiB).
    assert_eq!(host.l3_cache, Some(ByteSize::from_bytes(49_152 * 1024)));
    assert_eq!(host.kernel, Some(Version::new(6, 8, 0)));
    assert_eq!(host.kernel_release.as_deref(), Some("6.8.0-1018-azure"));
    assert_eq!(host.numa_nodes, Some(2));
    assert_eq!(
        host.class_id(),
        "genuineintel-intel-r-xeon-r-platinum-8370c-cpu-2-80ghz-x86-64-8vcpu"
    );

    // Exact match escapes regex metacharacters like `(R)` and `.`.
    let exact = host.to_exact_match();
    assert!(exact.matches(&host).unwrap());
    let mut other = host.clone();
    other.cpu_model = Some("Intel(R) Xeon(R) Platinum 8370C CPU @ 2X80GHz".to_owned());
    assert!(!exact.matches(&other).unwrap());
}

#[test]
fn detects_amd_epyc_with_hierarchical_cgroup_v2_quota() {
    let root = TempSysroot::new("epyc-cg2");
    root.write(
        "proc/cpuinfo",
        "\
processor\t: 0
vendor_id\t: AuthenticAMD
model name\t: AMD EPYC 7763 64-Core Processor
cache size\t: 32768 KB
",
    );
    root.write("proc/sys/kernel/osrelease", "6.1.0\n");
    root.write("sys/devices/system/node/online", "0\n");
    root.write("proc/self/cgroup", "0::/kubepods/burstable/pod1/ctr1\n");
    root.write(
        "proc/self/mountinfo",
        "34 21 0:28 / /sys/fs/cgroup rw,relatime shared:8 - cgroup2 none rw\n",
    );
    // Leaf has no quota (`max`), parent slice limits to 4 CPUs.
    root.write(
        "sys/fs/cgroup/kubepods/burstable/cpu.max",
        "400000 100000\n",
    );
    root.write(
        "sys/fs/cgroup/kubepods/burstable/pod1/ctr1/cpu.max",
        "max 100000\n",
    );

    let host = HostFingerprint::detect_from_sysroot(root.path(), "x86_64", 16);
    assert_eq!(host.cpu_vendor.as_deref(), Some("AuthenticAMD"));
    assert_eq!(
        host.cpu_model.as_deref(),
        Some("AMD EPYC 7763 64-Core Processor")
    );
    assert_eq!(host.cpus, 4);
    assert_eq!(host.l3_cache, Some(ByteSize::from_bytes(32 * 1024 * 1024)));
    assert_eq!(host.kernel, Some(Version::new(6, 1, 0)));
    assert_eq!(host.numa_nodes, Some(1));
}

#[test]
fn detects_arm64_neoverse_n2_and_container_mount_root_cpuset() {
    let root = TempSysroot::new("arm64-n2");
    root.write(
        "proc/cpuinfo",
        "\
processor\t: 0
BogoMIPS\t: 200.00
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd49
CPU revision\t: 0
",
    );
    root.write("sys/devices/system/cpu/cpu0/cache/index3/level", "3\n");
    root.write("sys/devices/system/cpu/cpu0/cache/index3/size", "64M\n");
    root.write("proc/sys/kernel/osrelease", "6.8.0-1015-aws\n");
    root.write("sys/devices/system/node/online", "0\n");
    root.write("proc/self/cgroup", "0::/docker/abc123\n");
    root.write(
        "proc/self/mountinfo",
        "40 25 0:30 /docker/abc123 /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 rw\n",
    );
    root.write("sys/fs/cgroup/cpuset.cpus.effective", "0,2-3\n");

    let host = HostFingerprint::detect_from_sysroot(root.path(), "aarch64", 8);
    assert_eq!(host.cpu_vendor.as_deref(), Some("ARM"));
    assert_eq!(host.cpu_model.as_deref(), Some("Neoverse-N2"));
    assert_eq!(host.arch, "aarch64");
    assert_eq!(host.cpus, 3);
    assert_eq!(host.l3_cache, Some(ByteSize::from_bytes(64 * 1024 * 1024)));
    assert_eq!(host.kernel, Some(Version::new(6, 8, 0)));
    assert_eq!(host.class_id(), "arm-neoverse-n2-aarch64-3vcpu");

    // Also cover AmpereOne and unknown ARM implementer/part mapping.
    let root2 = TempSysroot::new("arm64-ampere");
    root2.write(
        "proc/cpuinfo",
        "CPU implementer\t: 0xc0\nCPU part\t: 0xac3\n",
    );
    let amp = HostFingerprint::detect_from_sysroot(root2.path(), "aarch64", 4);
    assert_eq!(amp.cpu_vendor.as_deref(), Some("Ampere"));
    assert_eq!(amp.cpu_model.as_deref(), Some("AmpereOne"));

    let root3 = TempSysroot::new("arm64-unknown");
    root3.write(
        "proc/cpuinfo",
        "CPU implementer\t: 0x99\nCPU part\t: 0x123\n",
    );
    let unk = HostFingerprint::detect_from_sysroot(root3.path(), "aarch64", 4);
    assert_eq!(unk.cpu_vendor.as_deref(), Some("ARM-0x99"));
    assert_eq!(unk.cpu_model.as_deref(), Some("part-0x123"));
}

#[test]
fn detects_cgroup_v1_quota_cpuset_and_affinity_subset() {
    let root = TempSysroot::new("cg1");
    root.write(
        "proc/self/cgroup",
        "\
5:cpu,cpuacct:/app/svc
6:cpuset:/app/svc
",
    );
    root.write(
        "proc/self/mountinfo",
        "\
30 20 0:25 / /sys/fs/cgroup/cpu,cpuacct rw - cgroup cgroup rw,cpu,cpuacct
31 20 0:26 / /sys/fs/cgroup/cpuset rw - cgroup cgroup rw,cpuset
",
    );
    // Quota = 2.5 CPUs -> ceil = 3 CPUs.
    root.write(
        "sys/fs/cgroup/cpu,cpuacct/app/svc/cpu.cfs_quota_us",
        "250000\n",
    );
    root.write(
        "sys/fs/cgroup/cpu,cpuacct/app/svc/cpu.cfs_period_us",
        "100000\n",
    );
    // Cpuset restricts to 2 CPUs (tighter than quota).
    root.write("sys/fs/cgroup/cpuset/app/svc/cpuset.cpus", "0-1\n");

    let host = HostFingerprint::detect_from_sysroot(root.path(), "x86_64", 8);
    assert_eq!(host.cpus, 2);

    // Affinity tighter than cgroup limits wins.
    let host_aff = HostFingerprint::detect_from_sysroot(root.path(), "x86_64", 1);
    assert_eq!(host_aff.cpus, 1);

    // Unlimited cgroup v1 quota (-1) falls back to affinity when cpuset is wider.
    root.write("sys/fs/cgroup/cpu,cpuacct/app/svc/cpu.cfs_quota_us", "-1\n");
    root.write("sys/fs/cgroup/cpuset/app/svc/cpuset.cpus", "0-7\n");
    let host_unlim = HostFingerprint::detect_from_sysroot(root.path(), "x86_64", 4);
    assert_eq!(host_unlim.cpus, 4);

    // Empty sysroot gracefully falls back to affinity and unknown class fields.
    let empty = TempSysroot::new("empty");
    let fallback = HostFingerprint::detect_from_sysroot(empty.path(), "x86_64", 0);
    assert_eq!(fallback.cpus, 1);
    assert_eq!(fallback.cpu_vendor, None);
    assert_eq!(fallback.cpu_model, None);
    assert_eq!(fallback.kernel, None);
    assert_eq!(fallback.numa_nodes, None);
    assert_eq!(fallback.class_id(), "unknown-unknown-x86-64-1vcpu");
}

#[test]
fn detects_live_host_fingerprint() {
    let host = HostFingerprint::detect();
    assert!(!host.arch.is_empty());
    assert!(host.cpus >= 1);
    assert!(!host.class_id().is_empty());

    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2
        [runtime.main]
        worker_threads = "cgroup"
        event_interval = 61
        "#,
    )
    .unwrap();
    let resolved = profile.resolve_for_current_host().unwrap();
    assert_eq!(resolved.host, host);
    assert_eq!(
        resolved.runtime["main"]
            .worker_threads
            .as_ref()
            .unwrap()
            .value
            .effective as usize,
        host.cpus.clamp(1, 1024)
    );
}

#[test]
fn resolves_when_overrides_with_provenance_and_fallback() {
    let toml_src = r#"
schema_version = 2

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
match = { cpu_vendor = "AuthenticAMD", cpu_model = "EPYC 7763", arch = "x86_64", cpus = 4, l3_cache = "32MiB", kernel = ">=6.1, <7.0", numa_nodes = 1 }
event_interval = 31
disable_lifo_slot = true

[[runtime.main.when]]
match = { arch = "x86_64", kernel = ">=6.5" }
global_queue_interval = 31
max_io_events_per_tick = 2048

[socket.quic_public]
recv_buffer = "bdp"
send_buffer = "bdp"
reuse_port  = false

[[socket.quic_public.when]]
match = { cpu_vendor = "AuthenticAMD" }
recv_buffer = "bdp * 2"
reuse_port = true

[socket.quic_alt]
recv_buffer = "16MiB"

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
ack_frequency               = { ack_eliciting_threshold = 2, max_ack_delay = "25ms" }

[[quinn.public.when]]
match = { cpu_vendor = "AuthenticAMD", arch = "x86_64" }
socket = "quic_alt"
congestion = "bbr"
ack_frequency = "off"

[[quinn.public.when]]
match = { arch = "aarch64" }
initial_mtu = 1400

[h2.grpc]
tcp_nodelay               = true
adaptive_window           = false
initial_stream_window     = "bdp"
initial_connection_window = "bdp * 4"
max_concurrent_streams    = 512
max_frame_size            = "16KiB"
keepalive_interval        = "20s"

[[h2.grpc.when]]
match = { cpu_vendor = "AuthenticAMD" }
adaptive_window = true
max_frame_size = "32KiB"

[http1.rest]
tcp_nodelay  = true
max_buf_size = "400KiB"

[[http1.rest.when]]
match = { cpu_vendor = "AuthenticAMD" }
max_buf_size = "512KiB"
"#;

    let profile = Profile::from_toml_str(toml_src).expect("valid profile");

    // 1. AMD EPYC 7763 on kernel 6.8.0-1018-azure: both runtime rules match in order.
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

    let res = profile.resolve(&amd_host).expect("resolve for AMD");
    let rt = &res.runtime["main"];
    assert_eq!(rt.flavor, RuntimeFlavor::MultiThread);
    assert_eq!(rt.worker_threads.as_ref().unwrap().value.effective, 4);
    assert_eq!(rt.event_interval, Some(31));
    assert_eq!(rt.disable_lifo_slot, Some(true));
    assert_eq!(rt.global_queue_interval, Some(AutoOr::Value(31)));
    assert_eq!(rt.max_io_events_per_tick, Some(2048));
    assert_eq!(
        rt.matched_rules.iter().map(|r| r.index).collect::<Vec<_>>(),
        vec![0, 1]
    );

    let sock = &res.socket["quic_public"];
    assert_eq!(
        sock.recv_buffer.as_ref().unwrap().value.effective,
        20_000_000
    );
    assert_eq!(
        sock.send_buffer.as_ref().unwrap().value.effective,
        10_000_000
    );
    assert_eq!(sock.reuse_port, Some(true));
    assert_eq!(sock.matched_rules.len(), 1);

    let quinn = &res.quinn["public"];
    assert_eq!(quinn.socket.as_deref(), Some("quic_alt"));
    assert_eq!(quinn.congestion, Some(CongestionControl::Bbr));
    // Explicitly disabled via `ack_frequency = "off"`.
    assert_eq!(quinn.ack_frequency, None);
    assert_eq!(quinn.matched_rules.len(), 1);

    let h2 = &res.h2["grpc"];
    assert_eq!(h2.adaptive_window, Some(true));
    assert_eq!(h2.max_frame_size, Some(ByteSize::from_bytes(32 * 1024)));
    assert_eq!(
        h2.initial_connection_window
            .as_ref()
            .unwrap()
            .value
            .effective,
        40_000_000
    );

    let http1 = &res.http1["rest"];
    assert_eq!(http1.max_buf_size, Some(ByteSize::from_bytes(512 * 1024)));

    // 2. ARM64 host: does not match AMD/x86_64 rules, inherits enabled ack_frequency,
    //    applies aarch64 quinn MTU override, and falls back to common defaults elsewhere.
    let arm_host = HostFingerprint {
        cpu_vendor: Some("ARM".to_owned()),
        cpu_model: Some("Neoverse-N2".to_owned()),
        arch: "aarch64".to_owned(),
        cpus: 4,
        l3_cache: Some(ByteSize::from_bytes(64 * 1024 * 1024)),
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-1015-aws".to_owned()),
        numa_nodes: Some(1),
    };
    let arm_res = profile.resolve(&arm_host).expect("resolve for ARM");
    assert!(arm_res.runtime["main"].matched_rules.is_empty());
    assert_eq!(arm_res.runtime["main"].event_interval, Some(61));
    assert_eq!(
        arm_res.runtime["main"].global_queue_interval,
        Some(AutoOr::Auto)
    );
    assert_eq!(arm_res.quinn["public"].initial_mtu, Some(1400));
    assert_eq!(
        arm_res.quinn["public"].congestion,
        Some(CongestionControl::Cubic)
    );
    assert_eq!(
        arm_res.quinn["public"]
            .ack_frequency
            .expect("inherited from base")
            .max_ack_delay
            .as_duration(),
        Duration::from_millis(25)
    );
    assert!(arm_res.h2["grpc"].matched_rules.is_empty());
    assert!(arm_res.http1["rest"].matched_rules.is_empty());

    // 3. Partial mismatch: every single HostMatch field is checked.
    let full_match = HostMatch {
        cpu_vendor: Some("AuthenticAMD".to_owned()),
        cpu_model: Some("EPYC 7763".to_owned()),
        arch: Some("x86_64".to_owned()),
        cpus: Some(4),
        l3_cache: Some(ByteSize::from_bytes(32 * 1024 * 1024)),
        kernel: Some(">=6.1".to_owned()),
        numa_nodes: Some(1),
    };
    assert!(full_match.matches(&amd_host).unwrap());
    let mut no_model = amd_host.clone();
    no_model.cpu_model = None;
    assert!(!full_match.matches(&no_model).unwrap());
    let mut wrong_cpus = amd_host.clone();
    wrong_cpus.cpus = 8;
    assert!(!full_match.matches(&wrong_cpus).unwrap());
    let mut wrong_l3 = amd_host.clone();
    wrong_l3.l3_cache = None;
    assert!(!full_match.matches(&wrong_l3).unwrap());
    let mut old_kernel = amd_host.clone();
    old_kernel.kernel = Some(Version::new(5, 15, 0));
    assert!(!full_match.matches(&old_kernel).unwrap());
    let mut no_kernel = amd_host.clone();
    no_kernel.kernel = None;
    assert!(!full_match.matches(&no_kernel).unwrap());
    let mut wrong_numa = amd_host.clone();
    wrong_numa.numa_nodes = Some(2);
    assert!(!full_match.matches(&wrong_numa).unwrap());

    // 4. Merged rule conflict: rule 0 sets worker_threads, rule 1 sets current_thread.
    let conflict = Profile::from_toml_str(
        r#"
        schema_version = 2
        [runtime.main]
        [[runtime.main.when]]
        match = { arch = "x86_64" }
        worker_threads = 4
        [[runtime.main.when]]
        match = { cpus = 4 }
        flavor = "current_thread"
        "#,
    )
    .expect("individually valid rules");
    assert!(matches!(
        conflict.resolve(&amd_host),
        Err(Error::Validation { .. })
    ));
}
