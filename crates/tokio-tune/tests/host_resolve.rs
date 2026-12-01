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
    let exact = host.to_exact_match().expect("complete fingerprint");
    assert!(exact.matches(&host).unwrap());
    let mut other = host.clone();
    other.cpu_model = Some("Intel(R) Xeon(R) Platinum 8370C CPU @ 2X80GHz".to_owned());
    assert!(!exact.matches(&other).unwrap());

    // Incomplete fingerprints must be rejected rather than turning missing fields into wildcards.
    let mut missing_vendor = host.clone();
    missing_vendor.cpu_vendor = None;
    assert!(matches!(
        missing_vendor.to_exact_match(),
        Err(Error::Validation { .. })
    ));
    let mut missing_model = host.clone();
    missing_model.cpu_model = Some("   ".to_owned());
    assert!(matches!(
        missing_model.to_exact_match(),
        Err(Error::Validation { .. })
    ));
    let mut missing_arch = host.clone();
    missing_arch.arch.clear();
    assert!(matches!(
        missing_arch.to_exact_match(),
        Err(Error::Validation { .. })
    ));
    let mut zero_cpus = host.clone();
    zero_cpus.cpus = 0;
    assert!(matches!(
        zero_cpus.to_exact_match(),
        Err(Error::Validation { .. })
    ));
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
fn fingerprints_only_eligible_cpus_on_heterogeneous_arm_host() {
    let make_big_little = |tag: &str| {
        let root = TempSysroot::new(tag);
        root.write(
            "proc/cpuinfo",
            "\
processor\t: 0
CPU implementer\t: 0x41
CPU part\t: 0xd05

processor\t: 1
CPU implementer\t: 0x41
CPU part\t: 0xd05

processor\t: 2
CPU implementer\t: 0x41
CPU part\t: 0xd0b

processor\t: 3
CPU implementer\t: 0x41
CPU part\t: 0xd0b
",
        );
        // Efficiency cores (0-1): L1 + L2 only, no L3.
        for cpu in 0..=1 {
            root.write(
                &format!("sys/devices/system/cpu/cpu{cpu}/cache/index0/level"),
                "1\n",
            );
            root.write(
                &format!("sys/devices/system/cpu/cpu{cpu}/cache/index0/size"),
                "32K\n",
            );
            root.write(
                &format!("sys/devices/system/cpu/cpu{cpu}/cache/index1/level"),
                "2\n",
            );
            root.write(
                &format!("sys/devices/system/cpu/cpu{cpu}/cache/index1/size"),
                "128K\n",
            );
        }
        // Performance cores (2-3): L1 + L2 + 4 MiB L3.
        for cpu in 2..=3 {
            root.write(
                &format!("sys/devices/system/cpu/cpu{cpu}/cache/index0/level"),
                "1\n",
            );
            root.write(
                &format!("sys/devices/system/cpu/cpu{cpu}/cache/index0/size"),
                "64K\n",
            );
            root.write(
                &format!("sys/devices/system/cpu/cpu{cpu}/cache/index1/level"),
                "2\n",
            );
            root.write(
                &format!("sys/devices/system/cpu/cpu{cpu}/cache/index1/size"),
                "512K\n",
            );
            root.write(
                &format!("sys/devices/system/cpu/cpu{cpu}/cache/index2/level"),
                "3\n",
            );
            root.write(
                &format!("sys/devices/system/cpu/cpu{cpu}/cache/index2/size"),
                "4M\n",
            );
        }
        root
    };

    // 1. Pinned to performance cluster (CPUs 2-3): must select Cortex-A76 + 4 MiB L3.
    let perf = make_big_little("arm-perf");
    perf.write("proc/self/status", "Name:\tsvc\nCpus_allowed_list:\t2-3\n");
    let perf_host = HostFingerprint::detect_from_sysroot(perf.path(), "aarch64", 4);
    assert_eq!(perf_host.cpu_vendor.as_deref(), Some("ARM"));
    assert_eq!(perf_host.cpu_model.as_deref(), Some("Cortex-A76"));
    assert_eq!(perf_host.cpus, 2);
    assert_eq!(
        perf_host.l3_cache,
        Some(ByteSize::from_bytes(4 * 1024 * 1024))
    );
    assert!(perf_host.to_exact_match().is_ok());

    // 2. Pinned to efficiency cluster (CPUs 0-1): selects Cortex-A55 and no L3.
    let eff = make_big_little("arm-eff");
    eff.write("proc/self/status", "Name:\tsvc\nCpus_allowed_list:\t0-1\n");
    let eff_host = HostFingerprint::detect_from_sysroot(eff.path(), "aarch64", 4);
    assert_eq!(eff_host.cpu_vendor.as_deref(), Some("ARM"));
    assert_eq!(eff_host.cpu_model.as_deref(), Some("Cortex-A55"));
    assert_eq!(eff_host.cpus, 2);
    assert_eq!(eff_host.l3_cache, None);

    // 3. Unpinned across both clusters (CPUs 0-3): model and L3 disagree -> unknown.
    let mixed = make_big_little("arm-mixed");
    mixed.write("proc/self/status", "Name:\tsvc\nCpus_allowed_list:\t0-3\n");
    let mixed_host = HostFingerprint::detect_from_sysroot(mixed.path(), "aarch64", 4);
    assert_eq!(mixed_host.cpu_vendor.as_deref(), Some("ARM"));
    assert_eq!(mixed_host.cpu_model, None);
    assert_eq!(mixed_host.l3_cache, None);
    assert_eq!(mixed_host.cpus, 4);
    assert_eq!(mixed_host.class_id(), "arm-unknown-aarch64-4vcpu");
    assert!(matches!(
        mixed_host.to_exact_match(),
        Err(Error::Validation { .. })
    ));

    // Verify tuning rule resolution selects the performance cluster override only
    // when pinned to performance cores and does not mis-select on mixed cores.
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2
        [runtime.main]
        event_interval = 61
        [[runtime.main.when]]
        match = { cpu_model = "^Cortex-A55$" }
        event_interval = 31
        [[runtime.main.when]]
        match = { cpu_model = "^Cortex-A76$" }
        event_interval = 127
        "#,
    )
    .unwrap();
    assert_eq!(
        profile.resolve(&perf_host).unwrap().runtime["main"].event_interval,
        Some(127)
    );
    assert_eq!(
        profile.resolve(&eff_host).unwrap().runtime["main"].event_interval,
        Some(31)
    );
    assert_eq!(
        profile.resolve(&mixed_host).unwrap().runtime["main"].event_interval,
        Some(61)
    );

    // 4. Cgroup cpuset narrows an unpinned status mask to the performance cluster.
    let cg_perf = make_big_little("arm-cg-perf");
    cg_perf.write("proc/self/status", "Cpus_allowed_list:\t0-3\n");
    cg_perf.write("proc/self/cgroup", "0::/app\n");
    cg_perf.write(
        "proc/self/mountinfo",
        "34 21 0:28 / /sys/fs/cgroup rw - cgroup2 none rw\n",
    );
    cg_perf.write("sys/fs/cgroup/app/cpuset.cpus.effective", "2-3\n");
    let cg_host = HostFingerprint::detect_from_sysroot(cg_perf.path(), "aarch64", 4);
    assert_eq!(cg_host.cpu_model.as_deref(), Some("Cortex-A76"));
    assert_eq!(
        cg_host.l3_cache,
        Some(ByteSize::from_bytes(4 * 1024 * 1024))
    );
    assert_eq!(cg_host.cpus, 2);

    // 5. Calling thread's `/proc/thread-self/{status,cgroup}` wins over `/proc/self/*`:
    //    main thread pinned to CPU 0 (Cortex-A55, 1 CPU) while calling thread runs on
    //    CPUs 2-3 (Cortex-A76, 2 CPUs), and threaded cgroup sets tighter cpu.max.
    let thread_self = make_big_little("arm-thread-self");
    thread_self.write("proc/self/status", "Cpus_allowed_list:\t0\n");
    thread_self.write("proc/thread-self/status", "Cpus_allowed_list:\t2-3\n");
    thread_self.write("proc/self/cgroup", "0::/app\n");
    thread_self.write("proc/thread-self/cgroup", "0::/app/worker-threaded\n");
    thread_self.write(
        "proc/thread-self/mountinfo",
        "34 21 0:28 / /sys/fs/cgroup rw - cgroup2 none rw\n",
    );
    thread_self.write("sys/fs/cgroup/app/cpu.max", "400000 100000\n");
    thread_self.write(
        "sys/fs/cgroup/app/worker-threaded/cpu.max",
        "200000 100000\n",
    );
    let ts_host = HostFingerprint::detect_from_sysroot(thread_self.path(), "aarch64", 2);
    assert_eq!(ts_host.cpu_model.as_deref(), Some("Cortex-A76"));
    assert_eq!(
        ts_host.l3_cache,
        Some(ByteSize::from_bytes(4 * 1024 * 1024))
    );
    assert_eq!(ts_host.cpus, 2);

    // Tighter threaded cgroup quota (1 CPU) overrides parent cgroup quota (4 CPUs).
    thread_self.write(
        "sys/fs/cgroup/app/worker-threaded/cpu.max",
        "100000 100000\n",
    );
    let ts_tight = HostFingerprint::detect_from_sysroot(thread_self.path(), "aarch64", 2);
    assert_eq!(ts_tight.cpu_model.as_deref(), Some("Cortex-A76"));
    assert_eq!(ts_tight.cpus, 1);
}

#[test]
fn does_not_treat_x86_l2_cache_as_l3_when_sysfs_enumerates_only_l1_and_l2() {
    let root = TempSysroot::new("x86-no-l3");
    root.write(
        "proc/cpuinfo",
        "\
processor\t: 0
vendor_id\t: GenuineIntel
model name\t: Intel(R) Atom(TM) CPU C3558 @ 2.20GHz
cache size\t: 2048 KB
",
    );
    root.write("sys/devices/system/cpu/cpu0/cache/index0/level", "1\n");
    root.write("sys/devices/system/cpu/cpu0/cache/index0/size", "24K\n");
    root.write("sys/devices/system/cpu/cpu0/cache/index1/level", "1\n");
    root.write("sys/devices/system/cpu/cpu0/cache/index1/size", "32K\n");
    root.write("sys/devices/system/cpu/cpu0/cache/index2/level", "2\n");
    root.write("sys/devices/system/cpu/cpu0/cache/index2/size", "2048K\n");

    // Sysfs enumerated L1 and L2 with no level-3 entry -> must NOT fall back to
    // /proc/cpuinfo's `cache size` (which is L2 on an L3-less processor).
    let host = HostFingerprint::detect_from_sysroot(root.path(), "x86_64", 4);
    assert_eq!(host.l3_cache, None);

    // Contrast: when sysfs cache hierarchy is completely unavailable, /proc/cpuinfo
    // `cache size` fallback is still used.
    let no_sysfs = TempSysroot::new("x86-no-sysfs");
    no_sysfs.write(
        "proc/cpuinfo",
        "\
processor\t: 0
vendor_id\t: GenuineIntel
model name\t: Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz
cache size\t: 49152 KB
",
    );
    let fallback = HostFingerprint::detect_from_sysroot(no_sysfs.path(), "x86_64", 4);
    assert_eq!(fallback.l3_cache, Some(ByteSize::from_bytes(49_152 * 1024)));
}

#[test]
fn decodes_octal_escapes_in_mountinfo_root_and_mount_point() {
    // Nonstandard cgroup2 mount point containing spaces and a literal backslash
    // (including `\134040` which must decode to `\040` without double-unescaping),
    // plus an escaped mount root matching `/proc/self/cgroup`.
    let root = TempSysroot::new("mountinfo-escapes");
    root.write("proc/self/cgroup", "0::/my pods/team\\040a/svc\n");
    root.write(
        "proc/self/mountinfo",
        "44 22 0:31 /my\\040pods/team\\134040a /mnt/my\\040cgroup/v2\\134root rw,nosuid - cgroup2 none rw\n",
    );
    root.write("mnt/my cgroup/v2\\root/svc/cpu.max", "200000 100000\n");

    let host = HostFingerprint::detect_from_sysroot(root.path(), "x86_64", 8);
    assert_eq!(host.cpus, 2);

    // Also verify cgroup v1 mount point with escaped space and tab.
    let root_v1 = TempSysroot::new("mountinfo-escapes-v1");
    root_v1.write("proc/self/cgroup", "5:cpu:/app group/worker\n");
    root_v1.write(
        "proc/self/mountinfo",
        "30 20 0:25 /app\\040group /opt/cg\\040cpu\\011v1 rw - cgroup cgroup rw,cpu\n",
    );
    root_v1.write("opt/cg cpu\tv1/worker/cpu.cfs_quota_us", "300000\n");
    root_v1.write("opt/cg cpu\tv1/worker/cpu.cfs_period_us", "100000\n");

    let host_v1 = HostFingerprint::detect_from_sysroot(root_v1.path(), "x86_64", 8);
    assert_eq!(host_v1.cpus, 3);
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

#[test]
fn detect_from_sysroot_with_allowed_cpus_matches_pinned_workload() {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;

    let dir: PathBuf = std::env::temp_dir().join(format!(
        "tokio-tune-host-pinned-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("proc/self")).unwrap();
    fs::create_dir_all(dir.join("proc/sys/kernel")).unwrap();
    fs::create_dir_all(dir.join("sys/devices/system/cpu/cpu0/cache/index3")).unwrap();
    fs::create_dir_all(dir.join("sys/devices/system/cpu/cpu1/cache/index3")).unwrap();
    fs::create_dir_all(dir.join("sys/devices/system/cpu/cpu2/cache/index1")).unwrap();
    fs::create_dir_all(dir.join("sys/devices/system/cpu/cpu3/cache/index1")).unwrap();
    fs::create_dir_all(dir.join("sys/devices/system/node")).unwrap();

    // 4-CPU heterogeneous ARM sysroot: cpu0-1 are Neoverse-N2 with 64MiB L3,
    // cpu2-3 are Cortex-A55 with only L1.
    let cpuinfo = "\
processor\t: 0\n\
CPU implementer\t: 0x41\n\
CPU part\t: 0xd49\n\n\
processor\t: 1\n\
CPU implementer\t: 0x41\n\
CPU part\t: 0xd49\n\n\
processor\t: 2\n\
CPU implementer\t: 0x41\n\
CPU part\t: 0xd05\n\n\
processor\t: 3\n\
CPU implementer\t: 0x41\n\
CPU part\t: 0xd05\n";
    fs::write(dir.join("proc/cpuinfo"), cpuinfo).unwrap();
    fs::write(dir.join("proc/sys/kernel/osrelease"), "6.8.0-1015-aws\n").unwrap();
    fs::write(dir.join("sys/devices/system/cpu/online"), "0-3\n").unwrap();
    fs::write(dir.join("sys/devices/system/node/online"), "0\n").unwrap();
    fs::write(
        dir.join("sys/devices/system/cpu/cpu0/cache/index3/level"),
        "3\n",
    )
    .unwrap();
    fs::write(
        dir.join("sys/devices/system/cpu/cpu0/cache/index3/size"),
        "65536K\n",
    )
    .unwrap();
    fs::write(
        dir.join("sys/devices/system/cpu/cpu1/cache/index3/level"),
        "3\n",
    )
    .unwrap();
    fs::write(
        dir.join("sys/devices/system/cpu/cpu1/cache/index3/size"),
        "65536K\n",
    )
    .unwrap();
    fs::write(
        dir.join("sys/devices/system/cpu/cpu2/cache/index1/level"),
        "1\n",
    )
    .unwrap();
    fs::write(
        dir.join("sys/devices/system/cpu/cpu3/cache/index1/level"),
        "1\n",
    )
    .unwrap();

    // Unpinned controller sees all 4 cores -> cpus=4, model=None (disagreement), l3=None.
    fs::write(dir.join("proc/self/status"), "Cpus_allowed_list:\t0-3\n").unwrap();
    let controller_fp = HostFingerprint::detect_from_sysroot(&dir, "aarch64", 4);
    assert_eq!(controller_fp.cpus, 4);
    assert_eq!(controller_fp.cpu_model, None);
    assert_eq!(controller_fp.l3_cache, None);

    // Fingerprinting the server node with pinned_cpus={0, 1} from the controller
    // matches what the taskset-constrained server detects via /proc/self/status.
    let pinned: BTreeSet<u32> = [0, 1].into_iter().collect();
    let server_from_controller =
        HostFingerprint::detect_from_sysroot_with_allowed_cpus(&dir, "aarch64", 2, Some(&pinned));
    fs::write(dir.join("proc/self/status"), "Cpus_allowed_list:\t0-1\n").unwrap();
    let server_self_detected = HostFingerprint::detect_from_sysroot(&dir, "aarch64", 2);

    assert_eq!(server_from_controller, server_self_detected);
    assert_eq!(server_from_controller.cpus, 2);
    assert_eq!(server_from_controller.cpu_vendor.as_deref(), Some("ARM"));
    assert_eq!(
        server_from_controller.cpu_model.as_deref(),
        Some("Neoverse-N2")
    );
    assert_eq!(
        server_from_controller.l3_cache,
        Some(ByteSize::from_bytes(64 * 1024 * 1024))
    );
    assert!(server_from_controller.class_id().ends_with("-2vcpu"));
    assert!(
        server_from_controller
            .to_exact_match()
            .unwrap()
            .matches(&server_self_detected)
            .unwrap()
    );

    // Live detect_for_cpus respects single-CPU pinning and empty fallback.
    let single = HostFingerprint::detect_for_cpus(&[0]);
    assert_eq!(single.cpus, 1);
    assert!(single.class_id().ends_with("-1vcpu"));
    assert_eq!(
        HostFingerprint::detect_for_cpus(&[]),
        HostFingerprint::detect()
    );

    let _ = fs::remove_dir_all(&dir);
}
