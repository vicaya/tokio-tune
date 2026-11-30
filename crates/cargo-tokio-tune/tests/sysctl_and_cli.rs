use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use cargo_tokio_tune::cli::{normalize_cargo_args, run_with_args};
use cargo_tokio_tune::sysctl::{
    BaselineSysctls, CoherenceError, CoherenceWarning, DerivedOverrides, Error, HostKernelCaps,
    K8sSysctlBucket, K8sVersion, SearchedSysctls, SysctlEmitOptions, VerifiedQdisc,
    classify_k8s_sysctl, emit_bundle, plan_sysctls, validate_service_name, write_bundle,
};
use semver::Version;
use serde::Deserialize;
use tempfile::TempDir;
use tokio_tune::{HostFingerprint, Profile};

const DESIGN_DOC_PROFILE: &str = r#"
schema_version = 2

[meta]
generated_by = "cargo-tokio-tune 0.2.0"
git_rev      = "abc1234"
classes      = ["intel-xeon-8370c", "amd-epyc-7763"]
scenarios    = ["lan", "cross_region"]
workflow_run = "https://github.com/acme/api/actions/runs/123456"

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

fn linux_68_host() -> HostFingerprint {
    HostFingerprint {
        cpu_vendor: Some("GenuineIntel".to_owned()),
        cpu_model: Some("Xeon 8370C".to_owned()),
        arch: "x86_64".to_owned(),
        cpus: 4,
        l3_cache: None,
        kernel: Some(Version::new(6, 8, 0)),
        kernel_release: Some("6.8.0-test".to_owned()),
        numa_nodes: Some(1),
    }
}

fn section_7_3_searched() -> SearchedSysctls {
    SearchedSysctls {
        default_qdisc: Some(VerifiedQdisc {
            qdisc: "fq".to_owned(),
            verified_active: true,
            observed_packets: Some(42_000),
        }),
        tcp_congestion_control: Some("bbr".to_owned()),
        tcp_notsent_lowat: Some(131_072),
        tcp_slow_start_after_idle: Some(0),
        tcp_autocorking: None,
        busy_poll: None,
        busy_read: None,
        cpu_guard_passed: Some(true),
        busy_poll_rejected_reason: Some("idle CPU/req +38% (guard 5%)".to_owned()),
        netdev_max_backlog: None,
        netdev_budget: None,
        evidence_comment: Some(
            "cross_region peak p99 -31% [-36, -25], lan idle equivalent (TOST p=0.01)".to_owned(),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct K8sPodPatch {
    spec: K8sPodSpec,
}

#[derive(Debug, Deserialize)]
struct K8sMeta {
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct K8sPodSpec {
    #[serde(rename = "securityContext")]
    security_context: K8sSecurityContext,
}

#[derive(Debug, Deserialize)]
struct K8sSecurityContext {
    sysctls: Vec<K8sSysctlItem>,
}

#[derive(Debug, Deserialize)]
struct K8sSysctlItem {
    name: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct K8sUnsafeDoc {
    service: String,
    #[serde(rename = "kubernetesVersion")]
    kubernetes_version: String,
    #[serde(rename = "kubeletConfiguration")]
    kubelet_configuration: K8sKubeletCfg,
    #[serde(rename = "podSecurityContext")]
    pod_security_context: K8sSecurityContext,
}

#[derive(Debug, Deserialize)]
struct K8sKubeletCfg {
    #[serde(rename = "allowedUnsafeSysctls")]
    allowed_unsafe_sysctls: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct K8sConfigMap {
    #[serde(rename = "apiVersion")]
    api_version: String,
    kind: String,
    metadata: K8sMeta,
    data: BTreeMap<String, String>,
}

#[test]
fn golden_section_7_3_bundle_and_h2_independence_from_tcp_rmem() {
    let profile = Profile::from_toml_str(DESIGN_DOC_PROFILE).expect("valid profile");
    let resolved = profile.resolve(&linux_68_host()).expect("resolve");

    let mut opts = SysctlEmitOptions::for_service("api-server");
    opts.searched = section_7_3_searched();
    opts.host_caps = HostKernelCaps {
        kernel: Some(Version::new(6, 8, 0)),
        available_congestion_controls: Some(vec![
            "reno".to_owned(),
            "cubic".to_owned(),
            "bbr".to_owned(),
        ]),
        ..HostKernelCaps::default()
    };
    opts.git_rev = Some("abc1234".to_owned());
    opts.workflow_run = Some("https://github.com/acme/api/actions/runs/123456".to_owned());
    opts.classes = vec!["intel-xeon-8370c".to_owned(), "amd-epyc-7763".to_owned()];

    let bundle = emit_bundle(&resolved, &opts).expect("emit bundle");
    assert!(bundle.plan.coherence.is_ok());
    assert!(bundle.plan.coherence.warnings.is_empty());

    // Golden content assertions matching docs/design.md §7.3.
    let conf = &bundle.sysctl_conf;
    assert!(conf.contains("# /etc/sysctl.d/99-api-server.conf"));
    assert!(conf.contains("profile api-server @ abc1234"));
    assert!(conf.contains("# Run: https://github.com/acme/api/actions/runs/123456"));
    assert!(conf.contains("classes: intel-xeon-8370c, amd-epyc-7763"));
    assert!(conf.contains("# --- derived (from profile.toml) ---"));
    assert!(conf.contains("net.core.rmem_max = 16777216"));
    assert!(conf.contains("net.core.wmem_max = 16777216"));
    assert!(conf.contains("net.ipv4.tcp_rmem = 4096 131072 20971520"));
    assert!(conf.contains("net.ipv4.tcp_wmem = 4096 16384 20971520"));
    assert!(conf.contains("net.ipv4.udp_mem = "));
    assert!(conf.contains("net.core.optmem_max = 65536"));
    assert!(conf.contains("# --- searched ---"));
    assert!(conf.contains("net.core.default_qdisc = fq"));
    assert!(conf.contains("net.ipv4.tcp_congestion_control = bbr"));
    assert!(conf.contains("net.ipv4.tcp_notsent_lowat = 131072"));
    assert!(conf.contains("net.ipv4.tcp_slow_start_after_idle = 0"));
    assert!(conf.contains("# busy_poll rejected: idle CPU/req +38% (guard 5%)"));
    assert!(conf.contains("# --- baseline ---"));
    assert!(conf.contains("net.core.somaxconn = 4096"));
    assert!(conf.contains("net.ipv4.tcp_max_syn_backlog = 8192"));
    assert!(conf.contains("net.ipv4.ip_local_port_range = 10240 65535"));
    assert!(conf.contains("net.ipv4.tcp_fastopen = 3"));
    assert!(conf.contains("net.core.netdev_max_backlog = 16384"));
    assert!(conf.contains("net.ipv4.tcp_mtu_probing = 1"));

    // Verify host-notes.md covers NIC coalescing, RPS/XPS, IRQ affinity, UDP GSO/GRO, and tc qdisc replace.
    assert!(bundle.host_notes_md.contains("ethtool -C"));
    assert!(bundle.host_notes_md.contains("RPS / XPS"));
    assert!(bundle.host_notes_md.contains("IRQ affinity"));
    assert!(bundle.host_notes_md.contains("UDP GSO"));
    assert!(
        bundle
            .host_notes_md
            .contains("tc qdisc replace dev <nic> root fq")
    );
    assert!(
        bundle
            .host_notes_md
            .contains("HTTP/2 userspace memory budget")
    );

    // Prove HTTP/2 windows NEVER drive tcp_rmem / tcp_wmem (§7.1, §7.2).
    let bigger_h2_toml = DESIGN_DOC_PROFILE.replace(
        r#"initial_connection_window = "bdp * 4""#,
        r#"initial_connection_window = "bdp * 16""#,
    );
    let bigger_profile = Profile::from_toml_str(&bigger_h2_toml).unwrap();
    let bigger_resolved = bigger_profile.resolve(&linux_68_host()).unwrap();
    let bigger_bundle = emit_bundle(&bigger_resolved, &opts).unwrap();

    let find_val = |b: &cargo_tokio_tune::sysctl::EmittedSysctlBundle, key: &str| {
        b.plan
            .entries
            .iter()
            .find(|e| e.key == key)
            .map(|e| e.value.clone())
    };
    assert_eq!(
        find_val(&bundle, "net.ipv4.tcp_rmem"),
        find_val(&bigger_bundle, "net.ipv4.tcp_rmem")
    );
    assert_eq!(
        find_val(&bundle, "net.ipv4.tcp_wmem"),
        find_val(&bigger_bundle, "net.ipv4.tcp_wmem")
    );
    assert_eq!(
        bigger_bundle.plan.coherence.h2_userspace_buffers[0].worst_case_bytes,
        bundle.plan.coherence.h2_userspace_buffers[0].worst_case_bytes * 4
    );
}

#[test]
fn k8s_three_bucket_yaml_validation_and_somaxconn_fixture() {
    let profile = Profile::from_toml_str(DESIGN_DOC_PROFILE).unwrap();
    let resolved = profile.resolve(&linux_68_host()).unwrap();

    let mut opts = SysctlEmitOptions::for_service("api-server");
    opts.k8s_version = K8sVersion::new(1, 32);
    opts.searched = section_7_3_searched();
    opts.baseline.somaxconn = Some(8192); // Explicit net.core.somaxconn fixture!

    let bundle = emit_bundle(&resolved, &opts).expect("emit");

    // 1. Parse default k8s-sysctls.yaml as an explicit PodSpec securityContext fragment
    // (must NOT emit an incomplete standalone v1/Pod without spec.containers, and must NOT
    // suggest patching immutable spec.securityContext.sysctls on a running Pod).
    assert!(
        !bundle.k8s_sysctls_yaml.contains("\nkind: Pod\n")
            && !bundle.k8s_sysctls_yaml.contains("\napiVersion: v1\n"),
        "k8s-sysctls.yaml must be a PodSpec fragment, not an incomplete standalone v1/Pod"
    );
    assert!(
        !bundle.k8s_sysctls_yaml.contains("kubectl patch pod"),
        "Pod spec.securityContext.sysctls is immutable; must not recommend `kubectl patch pod`"
    );
    assert!(
        bundle
            .k8s_sysctls_yaml
            .contains("spec.template.spec.securityContext")
    );
    assert!(
        bundle
            .k8s_sysctls_yaml
            .contains("merge `spec.securityContext` into your Pod spec before `kubectl apply`")
    );
    let pod: K8sPodPatch =
        serde_yaml_ng::from_str(&bundle.k8s_sysctls_yaml).expect("valid pod fragment YAML");

    let safe_keys: Vec<&str> = pod
        .spec
        .security_context
        .sysctls
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(
        safe_keys,
        vec![
            "net.ipv4.tcp_rmem",
            "net.ipv4.tcp_wmem",
            "net.ipv4.ip_local_port_range",
        ]
    );
    // Neither host-only nor unsafe-namespaced sysctls (including net.core.somaxconn) may appear!
    for forbidden in [
        "net.core.somaxconn",
        "net.ipv4.tcp_notsent_lowat",
        "net.ipv4.tcp_slow_start_after_idle",
        "net.ipv4.tcp_congestion_control",
        "net.core.rmem_max",
        "net.core.wmem_max",
        "net.core.default_qdisc",
        "net.core.netdev_max_backlog",
        "net.ipv4.udp_mem",
    ] {
        assert!(
            !safe_keys.contains(&forbidden),
            "forbidden sysctl `{forbidden}` leaked into default pod k8s-sysctls.yaml"
        );
    }

    // 2. Parse opt-in k8s-unsafe-sysctls.yaml and confirm net.core.somaxconn + unsafe namespaced keys are surfaced.
    let unsafe_doc: K8sUnsafeDoc = serde_yaml_ng::from_str(
        bundle
            .k8s_unsafe_sysctls_yaml
            .as_deref()
            .expect("unsafe yaml present"),
    )
    .expect("valid unsafe YAML");
    assert_eq!(unsafe_doc.service, "api-server");
    assert_eq!(unsafe_doc.kubernetes_version, "1.32");
    assert!(
        unsafe_doc
            .kubelet_configuration
            .allowed_unsafe_sysctls
            .contains(&"net.core.somaxconn".to_owned())
    );
    assert!(
        unsafe_doc
            .kubelet_configuration
            .allowed_unsafe_sysctls
            .contains(&"net.ipv4.tcp_notsent_lowat".to_owned())
    );
    assert!(
        unsafe_doc
            .kubelet_configuration
            .allowed_unsafe_sysctls
            .contains(&"net.ipv4.tcp_congestion_control".to_owned())
    );
    assert!(
        !unsafe_doc
            .kubelet_configuration
            .allowed_unsafe_sysctls
            .contains(&"net.core.rmem_max".to_owned()),
        "host-only sysctls must not appear in allowedUnsafeSysctls"
    );
    let somax_entry = unsafe_doc
        .pod_security_context
        .sysctls
        .iter()
        .find(|s| s.name == "net.core.somaxconn")
        .expect("somaxconn in opt-in podSecurityContext");
    assert_eq!(somax_entry.value, "8192");

    // 3. Parse k8s-node-sysctls.yaml as a strictly valid Kubernetes v1/ConfigMap.
    let cm: K8sConfigMap = serde_yaml_ng::from_str(
        bundle
            .k8s_node_sysctls_yaml
            .as_deref()
            .expect("node yaml present"),
    )
    .expect("valid ConfigMap YAML");
    assert_eq!(cm.api_version, "v1");
    assert_eq!(cm.kind, "ConfigMap");
    assert_eq!(cm.metadata.name, "api-server-node-sysctls");
    let host_conf = cm
        .data
        .get("99-api-server.host.conf")
        .expect("host.conf key in ConfigMap");
    assert!(host_conf.contains("net.core.rmem_max = 16777216"));
    assert!(host_conf.contains("net.core.wmem_max = 16777216"));
    assert!(host_conf.contains("net.core.default_qdisc = fq"));
    assert!(host_conf.contains("net.core.netdev_max_backlog = 16384"));
    assert!(host_conf.contains("net.ipv4.udp_mem = "));
    assert!(!host_conf.contains("net.core.somaxconn"));
    assert!(!host_conf.contains("net.ipv4.tcp_rmem"));

    // 4. Version-gating across Kubernetes versions & Linux kernel namespacing boundaries.
    let k68 = Version::new(6, 8, 0);
    let k414 = Version::new(4, 14, 0);
    let k413 = Version::new(4, 13, 0);
    let k44 = Version::new(4, 4, 0);
    let k43 = Version::new(4, 3, 0);
    let k315 = Version::new(3, 15, 0);

    // Sufficiently new kernel + older Kubernetes => UnsafeNamespaced.
    assert_eq!(
        classify_k8s_sysctl("net.ipv4.tcp_rmem", K8sVersion::new(1, 31), Some(&k68)),
        K8sSysctlBucket::UnsafeNamespaced
    );
    // Unknown kernel (e.g. off-host non-Linux generation) MUST fail closed to HostOnly
    // for every kernel-gated sysctl until --target-kernel is verified!
    for key in [
        "net.ipv4.tcp_rmem",
        "net.ipv4.tcp_wmem",
        "net.ipv4.tcp_slow_start_after_idle",
        "net.ipv4.tcp_congestion_control",
        "net.ipv4.tcp_fastopen",
        "net.ipv4.tcp_notsent_lowat",
        "net.ipv4.tcp_fin_timeout",
        "net.ipv4.tcp_keepalive_time",
        "net.ipv4.tcp_mtu_probing",
        "net.ipv4.tcp_syncookies",
        "net.ipv4.tcp_max_syn_backlog",
        "net.ipv4.ip_local_reserved_ports",
        "net.ipv4.ip_unprivileged_port_start",
    ] {
        assert_eq!(
            classify_k8s_sysctl(key, K8sVersion::new(1, 37), None),
            K8sSysctlBucket::HostOnly,
            "{key} must fail closed to HostOnly when target kernel is unknown"
        );
    }

    // Older kernel where sysctl is NOT namespaced => HostOnly (NEVER UnsafeNamespaced).
    assert_eq!(
        classify_k8s_sysctl("net.ipv4.tcp_rmem", K8sVersion::new(1, 32), Some(&k414)),
        K8sSysctlBucket::HostOnly
    );
    assert_eq!(
        classify_k8s_sysctl("net.ipv4.tcp_wmem", K8sVersion::new(1, 32), Some(&k414)),
        K8sSysctlBucket::HostOnly
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.tcp_slow_start_after_idle",
            K8sVersion::new(1, 37),
            Some(&k414)
        ),
        K8sSysctlBucket::HostOnly
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.tcp_congestion_control",
            K8sVersion::new(1, 37),
            Some(&k414)
        ),
        K8sSysctlBucket::HostOnly
    );
    assert_eq!(
        classify_k8s_sysctl("net.ipv4.tcp_fastopen", K8sVersion::new(1, 37), Some(&k413)),
        K8sSysctlBucket::HostOnly
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.tcp_notsent_lowat",
            K8sVersion::new(1, 37),
            Some(&k44)
        ),
        K8sSysctlBucket::HostOnly
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.tcp_fin_timeout",
            K8sVersion::new(1, 32),
            Some(&k44)
        ),
        K8sSysctlBucket::HostOnly
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.tcp_keepalive_time",
            K8sVersion::new(1, 32),
            Some(&k44)
        ),
        K8sSysctlBucket::HostOnly
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.tcp_mtu_probing",
            K8sVersion::new(1, 32),
            Some(&k44)
        ),
        K8sSysctlBucket::HostOnly
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.tcp_syncookies",
            K8sVersion::new(1, 32),
            Some(&k44)
        ),
        K8sSysctlBucket::HostOnly
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.tcp_max_syn_backlog",
            K8sVersion::new(1, 32),
            Some(&k43)
        ),
        K8sSysctlBucket::HostOnly
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.ip_local_reserved_ports",
            K8sVersion::new(1, 32),
            Some(&k315)
        ),
        K8sSysctlBucket::HostOnly
    );

    // End-to-end check on kernel 4.14: tcp_rmem/tcp_wmem/tcp_congestion_control/
    // tcp_slow_start_after_idle land in k8s-node-sysctls.yaml (HostOnly), NOT k8s-unsafe-sysctls.yaml.
    let mut old_opts = SysctlEmitOptions::for_service("legacy-node");
    old_opts.k8s_version = K8sVersion::new(1, 32);
    old_opts.target_kernel = Some(k414.clone());
    old_opts.searched = section_7_3_searched();
    let old_bundle = emit_bundle(&resolved, &old_opts).expect("emit on 4.14");
    let old_unsafe: K8sUnsafeDoc =
        serde_yaml_ng::from_str(old_bundle.k8s_unsafe_sysctls_yaml.as_deref().unwrap()).unwrap();
    let old_cm: K8sConfigMap =
        serde_yaml_ng::from_str(old_bundle.k8s_node_sysctls_yaml.as_deref().unwrap()).unwrap();
    let old_host_conf = old_cm.data.get("99-legacy-node.host.conf").unwrap();
    for key in [
        "net.ipv4.tcp_rmem",
        "net.ipv4.tcp_wmem",
        "net.ipv4.tcp_congestion_control",
        "net.ipv4.tcp_slow_start_after_idle",
    ] {
        assert!(
            !old_unsafe
                .kubelet_configuration
                .allowed_unsafe_sysctls
                .contains(&key.to_owned()),
            "{key} is unnamespaced on 4.14 and must NOT be in k8s-unsafe-sysctls.yaml"
        );
        assert!(
            old_host_conf.contains(key),
            "{key} must be placed in k8s-node-sysctls.yaml on kernel 4.14"
        );
    }

    // End-to-end check when host kernel is unknown (e.g. off-host non-Linux build):
    // tcp_rmem/tcp_wmem stay out of k8s-sysctls.yaml until target_kernel is specified.
    let mut unknown_host = linux_68_host();
    unknown_host.kernel = None;
    let unknown_resolved = profile.resolve(&unknown_host).unwrap();
    let mut unk_opts = SysctlEmitOptions::for_service("off-host");
    unk_opts.k8s_version = K8sVersion::new(1, 32);
    let unk_bundle = emit_bundle(&unknown_resolved, &unk_opts).unwrap();
    let unk_pod: K8sPodPatch = serde_yaml_ng::from_str(&unk_bundle.k8s_sysctls_yaml).unwrap();
    let unk_safe_keys: Vec<&str> = unk_pod
        .spec
        .security_context
        .sysctls
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(unk_safe_keys, vec!["net.ipv4.ip_local_port_range"]);
    assert!(unk_bundle.k8s_sysctls_yaml.contains("--target-kernel"));
    assert!(unk_bundle.host_notes_md.contains("--target-kernel"));
    // Supplying target_kernel = Some(6.8.0) restores tcp_rmem/tcp_wmem into SafeNamespaced!
    unk_opts.target_kernel = Some(k68.clone());
    let targeted_bundle = emit_bundle(&unknown_resolved, &unk_opts).unwrap();
    let targeted_pod: K8sPodPatch =
        serde_yaml_ng::from_str(&targeted_bundle.k8s_sysctls_yaml).unwrap();
    let targeted_safe: Vec<&str> = targeted_pod
        .spec
        .security_context
        .sysctls
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert!(targeted_safe.contains(&"net.ipv4.tcp_rmem"));
    assert!(targeted_safe.contains(&"net.ipv4.tcp_wmem"));

    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.tcp_notsent_lowat",
            K8sVersion::new(1, 37),
            Some(&k68)
        ),
        K8sSysctlBucket::SafeNamespaced
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.tcp_slow_start_after_idle",
            K8sVersion::new(1, 37),
            Some(&k68)
        ),
        K8sSysctlBucket::SafeNamespaced
    );
    // net.core.somaxconn stays unsafe even on Kubernetes 1.37+.
    assert_eq!(
        classify_k8s_sysctl("net.core.somaxconn", K8sVersion::new(1, 37), Some(&k68)),
        K8sSysctlBucket::UnsafeNamespaced
    );
    // Additional official allowlist entries.
    assert_eq!(
        classify_k8s_sysctl("net.ipv4.ping_group_range", K8sVersion::new(1, 18), None),
        K8sSysctlBucket::SafeNamespaced
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.ip_unprivileged_port_start",
            K8sVersion::new(1, 22),
            Some(&k68)
        ),
        K8sSysctlBucket::SafeNamespaced
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.ip_local_reserved_ports",
            K8sVersion::new(1, 27),
            Some(&k68)
        ),
        K8sSysctlBucket::SafeNamespaced
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.tcp_fin_timeout",
            K8sVersion::new(1, 29),
            Some(&k68)
        ),
        K8sSysctlBucket::SafeNamespaced
    );
    assert_eq!(
        classify_k8s_sysctl(
            "net.ipv4.tcp_keepalive_time",
            K8sVersion::new(1, 29),
            Some(&k68)
        ),
        K8sSysctlBucket::SafeNamespaced
    );

    // 5. Empty safe bucket still yields valid patch YAML with sysctls: [].
    let min_profile = Profile::from_toml_str("schema_version = 2\n").unwrap();
    let min_resolved = min_profile.resolve(&linux_68_host()).unwrap();
    let mut min_opts = SysctlEmitOptions::for_service("minimal");
    min_opts.baseline = BaselineSysctls {
        somaxconn: Some(4096),
        tcp_max_syn_backlog: None,
        ip_local_port_range: None,
        tcp_fastopen: None,
        tcp_mtu_probing: None,
        netdev_max_backlog: None,
    };
    let min_bundle = emit_bundle(&min_resolved, &min_opts).unwrap();
    let min_pod: K8sPodPatch = serde_yaml_ng::from_str(&min_bundle.k8s_sysctls_yaml).unwrap();
    assert!(min_pod.spec.security_context.sysctls.is_empty());
    assert!(min_bundle.k8s_node_sysctls_yaml.is_none());
}

#[test]
fn coherence_checks_cover_every_section_7_2_error_and_warning() {
    let profile = Profile::from_toml_str(DESIGN_DOC_PROFILE).unwrap();
    let resolved = profile.resolve(&linux_68_host()).unwrap();

    // 1. Socket buffer > planned rmem_max / wmem_max -> hard error.
    let mut opts = SysctlEmitOptions::for_service("api-server");
    opts.derived_overrides = DerivedOverrides {
        rmem_max: Some(4 * 1024 * 1024),
        wmem_max: Some(4 * 1024 * 1024),
        ..DerivedOverrides::default()
    };
    let err = emit_bundle(&resolved, &opts).expect_err("must fail coherence");
    match err {
        Error::CoherenceFailed { errors, .. } => {
            assert_eq!(errors.len(), 2);
            assert!(errors.iter().any(|e| matches!(
                e,
                CoherenceError::SocketBufferExceedsSysctlMax {
                    field: "recv_buffer",
                    source: "planned",
                    ..
                }
            )));
            assert!(errors.iter().any(|e| matches!(
                e,
                CoherenceError::SocketBufferExceedsSysctlMax {
                    field: "send_buffer",
                    source: "planned",
                    ..
                }
            )));
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // 2. Live host buffer limits: warning when enforce_live_buffer_limits=false, hard error when true.
    let mut live_opts = SysctlEmitOptions::for_service("api-server");
    live_opts.host_caps = HostKernelCaps {
        kernel: Some(Version::new(6, 8, 0)),
        live_rmem_max: Some(212_992),
        live_wmem_max: Some(212_992),
        enforce_live_buffer_limits: false,
        ..HostKernelCaps::default()
    };
    let live_warn_bundle = emit_bundle(&resolved, &live_opts).expect("advisory warning only");
    assert_eq!(
        live_warn_bundle
            .plan
            .coherence
            .warnings
            .iter()
            .filter(|w| matches!(w, CoherenceWarning::LiveHostBufferLimitBelowProfile { .. }))
            .count(),
        2
    );
    live_opts.host_caps.enforce_live_buffer_limits = true;
    let live_err = emit_bundle(&resolved, &live_opts).expect_err("must fail on live host check");
    assert!(matches!(live_err, Error::CoherenceFailed { .. }));

    // 3. Missing BBR module -> hard error.
    let mut bbr_opts = SysctlEmitOptions::for_service("api-server");
    bbr_opts.searched.tcp_congestion_control = Some("bbr".to_owned());
    bbr_opts.host_caps.available_congestion_controls =
        Some(vec!["reno".to_owned(), "cubic".to_owned()]);
    let bbr_plan = plan_sysctls(&resolved, &bbr_opts).unwrap();
    assert!(bbr_plan.coherence.errors.iter().any(|e| matches!(
        e,
        CoherenceError::MissingCongestionControl { algorithm, .. } if algorithm == "bbr"
    )));
    // Also warns BBR without verified fq.
    assert!(
        bbr_plan
            .coherence
            .warnings
            .iter()
            .any(|w| matches!(w, CoherenceWarning::BbrWithoutFqQdisc { .. }))
    );

    // 4. Unverified default_qdisc (not active OR zero packets OR missing packets) -> hard error.
    for vq in [
        VerifiedQdisc {
            qdisc: "fq".to_owned(),
            verified_active: false,
            observed_packets: Some(100),
        },
        VerifiedQdisc {
            qdisc: "fq".to_owned(),
            verified_active: true,
            observed_packets: Some(0),
        },
        VerifiedQdisc {
            qdisc: "fq".to_owned(),
            verified_active: true,
            observed_packets: None,
        },
    ] {
        let mut q_opts = SysctlEmitOptions::for_service("api-server");
        q_opts.searched.default_qdisc = Some(vq);
        let q_plan = plan_sysctls(&resolved, &q_opts).unwrap();
        assert!(
            q_plan
                .coherence
                .errors
                .iter()
                .any(|e| matches!(e, CoherenceError::UnverifiedDefaultQdisc { .. }))
        );
    }

    // 5. busy_poll / busy_read > 0 without passing CPU guard -> hard error; passes when guard passed.
    let mut bp_opts = SysctlEmitOptions::for_service("api-server");
    bp_opts.searched.busy_poll = Some(50);
    bp_opts.searched.busy_read = Some(50);
    bp_opts.searched.cpu_guard_passed = Some(false);
    let bp_plan = plan_sysctls(&resolved, &bp_opts).unwrap();
    assert_eq!(
        bp_plan
            .coherence
            .errors
            .iter()
            .filter(|e| matches!(e, CoherenceError::BusyPollWithoutCpuGuard { .. }))
            .count(),
        2
    );
    bp_opts.searched.cpu_guard_passed = Some(true);
    let bp_ok = emit_bundle(&resolved, &bp_opts).expect("passes with cpu guard");
    assert!(bp_ok.sysctl_conf.contains("net.core.busy_poll = 50"));
    assert!(bp_ok.sysctl_conf.contains("net.core.busy_read = 50"));

    // 6. H2 windows < BDP warning + userspace memory budget warning (and adaptive skips < BDP).
    let small_h2_profile = Profile::from_toml_str(
        r#"
        schema_version = 2
        [network]
        target_rtt = "80ms"
        target_bandwidth = "1Gbit"
        [h2.small]
        adaptive_window = false
        initial_stream_window = "1MiB"
        initial_connection_window = "2MiB"
        [h2.adapt]
        adaptive_window = true
        initial_stream_window = "1MiB"
        "#,
    )
    .unwrap();
    let small_res = small_h2_profile.resolve(&linux_68_host()).unwrap();
    let mut h2_opts = SysctlEmitOptions::for_service("grpc-svc");
    h2_opts.expected_connections = 500;
    h2_opts.h2_memory_budget_bytes = Some(512 * 1024 * 1024); // 512 MiB < 500 * 2 MiB = 1000 MiB
    let h2_bundle = emit_bundle(&small_res, &h2_opts).unwrap();
    assert_eq!(
        h2_bundle
            .plan
            .coherence
            .warnings
            .iter()
            .filter(|w| matches!(w, CoherenceWarning::H2WindowBelowBdp { section, .. } if section == "small"))
            .count(),
        2
    );
    assert!(!h2_bundle.plan.coherence.warnings.iter().any(
        |w| matches!(w, CoherenceWarning::H2WindowBelowBdp { section, .. } if section == "adapt")
    ));
    assert!(
        h2_bundle
            .plan
            .coherence
            .warnings
            .iter()
            .any(|w| matches!(w, CoherenceWarning::H2UserspaceMemoryExceedsBudget { section, .. } if section == "small"))
    );

    // 7. Kernel UDP GSO (<4.18) / GRO (<5.0) / unknown kernel warnings for Quinn profiles.
    let check_kernel_warns = |k: Option<Version>| {
        let mut h = linux_68_host();
        h.kernel = k;
        let r = profile.resolve(&h).unwrap();
        let b = emit_bundle(&r, &SysctlEmitOptions::for_service("quic-svc")).unwrap();
        b.plan.coherence.warnings
    };
    let w_414 = check_kernel_warns(Some(Version::new(4, 14, 0)));
    assert!(
        w_414
            .iter()
            .any(|w| matches!(w, CoherenceWarning::UdpGsoUnsupported { .. }))
    );
    assert!(
        w_414
            .iter()
            .any(|w| matches!(w, CoherenceWarning::UdpGroUnsupported { .. }))
    );

    let w_419 = check_kernel_warns(Some(Version::new(4, 19, 0)));
    assert!(
        !w_419
            .iter()
            .any(|w| matches!(w, CoherenceWarning::UdpGsoUnsupported { .. }))
    );
    assert!(
        w_419
            .iter()
            .any(|w| matches!(w, CoherenceWarning::UdpGroUnsupported { .. }))
    );

    let w_none = check_kernel_warns(None);
    assert!(
        w_none
            .iter()
            .any(|w| matches!(w, CoherenceWarning::UdpOffloadsKernelUnknown))
    );

    // 8. Service name validation & newline comment-injection protection.
    for bad_svc in [
        "",
        "../escape",
        "UPPER",
        "-leading",
        "trailing-",
        "a/b",
        "a b",
    ] {
        assert!(
            validate_service_name(bad_svc).is_err(),
            "{bad_svc} must fail"
        );
    }
    let mut inj_opts = SysctlEmitOptions::for_service("safe-svc");
    inj_opts.searched.evidence_comment = Some("good\nnet.ipv4.ip_forward = 1".to_owned());
    inj_opts.searched.default_qdisc = Some(VerifiedQdisc {
        qdisc: "fq\nnet.ipv4.ip_forward = 1".to_owned(),
        verified_active: true,
        observed_packets: Some(10),
    });
    let inj_plan = plan_sysctls(&resolved, &inj_opts).unwrap();
    assert!(
        inj_plan
            .coherence
            .errors
            .iter()
            .any(|e| matches!(e, CoherenceError::InvalidSysctlValue { key, .. } if key == "net.core.default_qdisc"))
    );
    inj_opts.searched.default_qdisc = None;
    let inj_bundle = emit_bundle(&resolved, &inj_opts).unwrap();
    assert!(
        !inj_bundle
            .sysctl_conf
            .lines()
            .any(|l| l.trim_start().starts_with("net.ipv4.ip_forward")),
        "comment metadata must never break out into an active sysctl directive"
    );

    // 9. Searched netdev_max_backlog deduplicates baseline netdev_max_backlog.
    let mut dedup_opts = SysctlEmitOptions::for_service("api-server");
    dedup_opts.searched.netdev_max_backlog = Some(32_768);
    dedup_opts.searched.netdev_budget = Some(600);
    dedup_opts.searched.tcp_autocorking = Some(0);
    let dedup_bundle = emit_bundle(&resolved, &dedup_opts).unwrap();
    assert_eq!(
        dedup_bundle
            .plan
            .entries
            .iter()
            .filter(|e| e.key == "net.core.netdev_max_backlog")
            .count(),
        1
    );
}

#[test]
fn host_kernel_caps_detect_from_sysroot_parses_proc_and_modules() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    fs::create_dir_all(root.join("proc/sys/net/core")).unwrap();
    fs::create_dir_all(root.join("proc/sys/net/ipv4")).unwrap();
    fs::create_dir_all(root.join("proc/sys/kernel")).unwrap();
    fs::create_dir_all(root.join("lib/modules/6.8.0-45-generic")).unwrap();

    fs::write(root.join("proc/sys/net/core/rmem_max"), "16777216\n").unwrap();
    fs::write(root.join("proc/sys/net/core/wmem_max"), "8388608\n").unwrap();
    fs::write(root.join("proc/sys/net/core/default_qdisc"), "fq_codel\n").unwrap();
    fs::write(root.join("proc/sys/kernel/osrelease"), "6.8.0-45-generic\n").unwrap();
    fs::write(
        root.join("proc/sys/net/ipv4/tcp_available_congestion_control"),
        "reno cubic\n",
    )
    .unwrap();
    fs::write(
        root.join("lib/modules/6.8.0-45-generic/modules.dep"),
        "kernel/net/ipv4/tcp_bbr.ko.zst:\nkernel/net/ipv4/tcp_diag.ko.zst:\nkernel/drivers/misc/tcp_fake.ko:\n",
    )
    .unwrap();

    let caps = HostKernelCaps::detect_from_sysroot(root);
    assert_eq!(caps.live_rmem_max, Some(16_777_216));
    assert_eq!(caps.live_wmem_max, Some(8_388_608));
    assert_eq!(caps.live_default_qdisc.as_deref(), Some("fq_codel"));
    assert_eq!(caps.kernel, Some(Version::new(6, 8, 0)));
    let avail = caps.available_congestion_controls.expect("avail");
    assert!(avail.contains(&"cubic".to_owned()));
    assert!(avail.contains(&"bbr".to_owned()));
    assert!(!avail.contains(&"diag".to_owned()));
    assert!(!avail.contains(&"fake".to_owned()));
}

#[test]
fn cli_explain_check_and_sysctl_end_to_end_and_cargo_subcommand_invocation() {
    // 1. Cargo subcommand argv normalization.
    assert_eq!(
        normalize_cargo_args(["cargo-tokio-tune", "tokio-tune", "explain", "--json"]),
        vec!["cargo-tokio-tune", "explain", "--json"]
    );
    assert_eq!(
        normalize_cargo_args(["cargo-tokio-tune", "explain", "--json"]),
        vec!["cargo-tokio-tune", "explain", "--json"]
    );

    // 2. K8sVersion parsing.
    assert_eq!(
        "1.32".parse::<K8sVersion>().unwrap(),
        K8sVersion::new(1, 32)
    );
    assert_eq!(
        "v1.37.2".parse::<K8sVersion>().unwrap(),
        K8sVersion::new(1, 37)
    );
    assert!("0.1".parse::<K8sVersion>().is_err());
    assert!("abc".parse::<K8sVersion>().is_err());

    let dir = TempDir::new().unwrap();
    let profile_path = dir.path().join("profile.toml");
    fs::write(&profile_path, DESIGN_DOC_PROFILE).unwrap();
    let out_dir = dir.path().join("bundle");

    // 3. In-process `explain` (text + JSON).
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "tokio-tune",
            "explain",
            "--profile",
            profile_path.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    )
    .expect("explain text");
    assert!(String::from_utf8(out).unwrap().contains("class_id:"));

    let mut out_json = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "explain",
            "--profile",
            profile_path.to_str().unwrap(),
            "--json",
        ],
        &mut out_json,
        &mut err,
    )
    .expect("explain json");
    let parsed_explain: serde_json::Value =
        serde_json::from_slice(&out_json).expect("valid explain JSON");
    assert!(parsed_explain.get("class_id").is_some());

    // 4. In-process `check` (pass + JSON + hard failure on unverified searched qdisc).
    let mut check_out = Vec::new();
    let mut check_err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "check",
            "--profile",
            profile_path.to_str().unwrap(),
            "--service",
            "api-server",
            "--k8s-version",
            "1.32",
        ],
        &mut check_out,
        &mut check_err,
    )
    .expect("check ok");
    assert!(
        String::from_utf8(check_out)
            .unwrap()
            .contains("OK: all coherence checks passed.")
    );

    let bad_searched_path = dir.path().join("bad-searched.json");
    fs::write(
        &bad_searched_path,
        r#"{"default_qdisc":{"qdisc":"fq","verified_active":false,"observed_packets":0}}"#,
    )
    .unwrap();
    let mut fail_out = Vec::new();
    let mut fail_err = Vec::new();
    let check_res = run_with_args(
        [
            "cargo-tokio-tune",
            "check",
            "--profile",
            profile_path.to_str().unwrap(),
            "--service",
            "api-server",
            "--searched-json",
            bad_searched_path.to_str().unwrap(),
            "--json",
        ],
        &mut fail_out,
        &mut fail_err,
    );
    assert!(check_res.is_err(), "unverified qdisc must fail check");
    let parsed_plan: serde_json::Value =
        serde_json::from_slice(&fail_out).expect("check --json still outputs plan");
    assert!(
        !parsed_plan["coherence"]["errors"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 5. In-process `sysctl` writing bundle to disk AND stdout mode.
    let good_searched_path = dir.path().join("good-searched.json");
    fs::write(
        &good_searched_path,
        serde_json::to_string_pretty(&section_7_3_searched()).unwrap(),
    )
    .unwrap();
    let mut sys_out = Vec::new();
    let mut sys_err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "tokio-tune",
            "sysctl",
            "--profile",
            profile_path.to_str().unwrap(),
            "--service",
            "api-server",
            "--searched-json",
            good_searched_path.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
        ],
        &mut sys_out,
        &mut sys_err,
    )
    .expect("sysctl emit");

    assert!(out_dir.join("sysctl/99-api-server.conf").is_file());
    assert!(out_dir.join("k8s-sysctls.yaml").is_file());
    assert!(out_dir.join("k8s-unsafe-sysctls.yaml").is_file());
    assert!(out_dir.join("k8s-node-sysctls.yaml").is_file());
    assert!(out_dir.join("host-notes.md").is_file());

    // Validate the written YAML files directly from disk.
    let disk_pod: K8sPodPatch =
        serde_yaml_ng::from_str(&fs::read_to_string(out_dir.join("k8s-sysctls.yaml")).unwrap())
            .expect("disk k8s-sysctls.yaml valid");
    assert!(
        !disk_pod
            .spec
            .security_context
            .sysctls
            .iter()
            .any(|s| s.name == "net.core.somaxconn")
    );

    let mut stdout_conf = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "sysctl",
            "--profile",
            profile_path.to_str().unwrap(),
            "--service",
            "api-server",
        ],
        &mut stdout_conf,
        &mut sys_err,
    )
    .expect("sysctl stdout");
    assert!(
        String::from_utf8(stdout_conf)
            .unwrap()
            .contains("net.core.rmem_max = 16777216")
    );

    // 6. Real binary subprocess smoke test (`cargo tokio-tune` convention + failure exit code).
    let bin = env!("CARGO_BIN_EXE_cargo-tokio-tune");
    let ok_status = Command::new(bin)
        .args([
            "tokio-tune",
            "check",
            "--profile",
            profile_path.to_str().unwrap(),
            "--service",
            "api-server",
        ])
        .output()
        .expect("run cargo-tokio-tune binary");
    assert!(
        ok_status.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_status.stderr)
    );

    let fail_status = Command::new(bin)
        .args([
            "check",
            "--profile",
            profile_path.to_str().unwrap(),
            "--service",
            "api-server",
            "--searched-json",
            bad_searched_path.to_str().unwrap(),
        ])
        .output()
        .expect("run cargo-tokio-tune binary failure case");
    assert!(!fail_status.status.success());

    // Exercise write_bundle directly as well, including stale optional file cleanup.
    let resolved = Profile::from_toml_str(DESIGN_DOC_PROFILE)
        .unwrap()
        .resolve(&linux_68_host())
        .unwrap();
    let bundle = emit_bundle(&resolved, &SysctlEmitOptions::for_service("direct-svc")).unwrap();
    let direct_dir = dir.path().join("direct");
    let written = write_bundle(&bundle, &direct_dir).unwrap();
    assert_eq!(written.len(), 5);
    assert!(direct_dir.join("k8s-node-sysctls.yaml").is_file());
    assert!(direct_dir.join("k8s-unsafe-sysctls.yaml").is_file());

    // Re-emitting a minimal bundle with zero unsafe/host-only entries removes stale optional files.
    let min_res = Profile::from_toml_str("schema_version = 2\n")
        .unwrap()
        .resolve(&linux_68_host())
        .unwrap();
    let mut min_opts = SysctlEmitOptions::for_service("direct-svc");
    min_opts.baseline = BaselineSysctls {
        somaxconn: None,
        tcp_max_syn_backlog: None,
        ip_local_port_range: Some((10_240, 65_535)),
        tcp_fastopen: None,
        tcp_mtu_probing: None,
        netdev_max_backlog: None,
    };
    let min_bundle = emit_bundle(&min_res, &min_opts).unwrap();
    let min_written = write_bundle(&min_bundle, &direct_dir).unwrap();
    assert_eq!(min_written.len(), 3);
    assert!(!direct_dir.join("k8s-node-sysctls.yaml").exists());
    assert!(!direct_dir.join("k8s-unsafe-sysctls.yaml").exists());
}

#[test]
fn h2_multiline_section_name_cannot_break_out_of_sysctl_comment_or_md_table() {
    let toml = r#"
schema_version = 2
[h2."grpc\nnet.ipv4.ip_forward = 1 | `evil`"]
adaptive_window = false
initial_connection_window = "2MiB"
"#;
    let profile = Profile::from_toml_str(toml).expect("valid TOML quoted key");
    let resolved = profile.resolve(&linux_68_host()).unwrap();
    let bundle = emit_bundle(&resolved, &SysctlEmitOptions::for_service("api-server")).unwrap();

    // Must never break out of the `#` comment into an active sysctl directive.
    assert!(
        !bundle
            .sysctl_conf
            .lines()
            .any(|l| l.trim_start().starts_with("net.ipv4.ip_forward")),
        "multiline h2 section name broke out of sysctl.conf comment:\n{}",
        bundle.sysctl_conf
    );
    let h2_lines: Vec<&str> = bundle
        .sysctl_conf
        .lines()
        .filter(|l| l.starts_with("# h2."))
        .collect();
    assert_eq!(
        h2_lines.len(),
        1,
        "expected a single comment line for the h2 section"
    );
    assert!(h2_lines[0].contains("grpc net.ipv4.ip_forward = 1"));

    // Markdown table row in host-notes.md must stay on one line with escaped pipe.
    let md_rows: Vec<&str> = bundle
        .host_notes_md
        .lines()
        .filter(|l| l.starts_with("| `h2."))
        .collect();
    assert_eq!(md_rows.len(), 1);
    assert!(md_rows[0].contains("\\|"));
}

#[test]
fn udp_mem_scales_by_native_page_size_with_ceiling_division_and_cli_override() {
    // Profile with small QUIC windows so the 256 MiB floor applies at low conns,
    // plus a non-page-aligned case to exercise ceiling division.
    let toml = r#"
schema_version = 2
[quinn.pub]
receive_window = "1MiB"
send_window = "1MiB"
"#;
    let profile = Profile::from_toml_str(toml).unwrap();
    let resolved = profile.resolve(&linux_68_host()).unwrap();

    // 1. 4 KiB pages at 10 conns -> hits 256 MiB floor -> 65,536 pages.
    let mut opts_4k = SysctlEmitOptions::for_service("quic-x86");
    opts_4k.expected_connections = 10;
    opts_4k.target_page_size_bytes = Some(4096);
    let b4k = emit_bundle(&resolved, &opts_4k).unwrap();
    assert_eq!(b4k.plan.page_size_bytes, 4096);
    let udp_4k = b4k
        .plan
        .entries
        .iter()
        .find(|e| e.key == "net.ipv4.udp_mem")
        .unwrap();
    assert_eq!(udp_4k.value, "16384 32768 65536");

    // 2. 64 KiB arm64 pages at 10 conns -> same 256 MiB byte floor -> 4,096 pages (1/16th of 4 KiB count!).
    let mut opts_64k = SysctlEmitOptions::for_service("quic-arm64");
    opts_64k.expected_connections = 10;
    opts_64k.target_page_size_bytes = Some(65_536);
    let b64k = emit_bundle(&resolved, &opts_64k).unwrap();
    assert_eq!(b64k.plan.page_size_bytes, 65_536);
    let udp_64k = b64k
        .plan
        .entries
        .iter()
        .find(|e| e.key == "net.ipv4.udp_mem")
        .unwrap();
    assert_eq!(udp_64k.value, "1024 2048 4096");
    assert!(b64k.sysctl_conf.contains("64KiB (65536-byte) pages"));
    assert!(b64k.host_notes_md.contains("64KiB"));

    // 3. Ceiling division check: 1000 conns * (256 KiB + 256 KiB + 1 B) > 512 MiB.
    let odd_toml = r#"
schema_version = 2
[quinn.pub]
receive_window = "262145B"
send_window = "262144B"
"#;
    let odd_res = Profile::from_toml_str(odd_toml)
        .unwrap()
        .resolve(&linux_68_host())
        .unwrap();
    let mut opts_ceil = SysctlEmitOptions::for_service("quic-ceil");
    opts_ceil.expected_connections = 1000;
    opts_ceil.target_page_size_bytes = Some(65_536);
    // total_bytes = 1000 * 524_289 = 524_289_000 B.
    // 524_289_000 / 65_536 = 8000.015... -> ceil = 8001 pages (NOT 8000!).
    let bceil = emit_bundle(&odd_res, &opts_ceil).unwrap();
    let udp_ceil = bceil
        .plan
        .entries
        .iter()
        .find(|e| e.key == "net.ipv4.udp_mem")
        .unwrap();
    assert_eq!(udp_ceil.value, "2001 4001 8001");

    // 4. Invalid target page sizes (non-power-of-two, too small, too large) are rejected.
    for bad_pg in [0, 1024, 6000, 32 * 1024 * 1024] {
        let mut bad = SysctlEmitOptions::for_service("quic-bad");
        bad.target_page_size_bytes = Some(bad_pg);
        assert!(
            matches!(
                plan_sysctls(&resolved, &bad),
                Err(Error::InvalidOption { ref field, .. }) if field == "target_page_size_bytes"
            ),
            "page size {bad_pg} must be rejected"
        );
    }

    // 5. Mock sysroot detection via /proc/self/auxv (AT_PAGESZ=6) and /proc/self/smaps fallback.
    let auxv_dir = TempDir::new().unwrap();
    fs::create_dir_all(auxv_dir.path().join("proc/self")).unwrap();
    let mut auxv_bytes = Vec::new();
    auxv_bytes.extend_from_slice(&6usize.to_ne_bytes()); // AT_PAGESZ
    auxv_bytes.extend_from_slice(&65_536usize.to_ne_bytes());
    auxv_bytes.extend_from_slice(&0usize.to_ne_bytes()); // AT_NULL
    auxv_bytes.extend_from_slice(&0usize.to_ne_bytes());
    fs::write(auxv_dir.path().join("proc/self/auxv"), auxv_bytes).unwrap();
    let caps_auxv = HostKernelCaps::detect_from_sysroot(auxv_dir.path());
    assert_eq!(caps_auxv.page_size_bytes, Some(65_536));

    let smaps_dir = TempDir::new().unwrap();
    fs::create_dir_all(smaps_dir.path().join("proc/self")).unwrap();
    fs::write(
        smaps_dir.path().join("proc/self/smaps"),
        "00400000-00401000 r--p 00000000 00:00 0\nKernelPageSize:       64 kB\n",
    )
    .unwrap();
    let caps_smaps = HostKernelCaps::detect_from_sysroot(smaps_dir.path());
    assert_eq!(caps_smaps.page_size_bytes, Some(65_536));

    // 6. CLI `--page-size 64KiB` override works on both `check` and `sysctl`.
    let prof_path = auxv_dir.path().join("quic.toml");
    fs::write(&prof_path, toml).unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "sysctl",
            "--profile",
            prof_path.to_str().unwrap(),
            "--service",
            "quic-arm64",
            "--expected-conns",
            "10",
            "--page-size",
            "64KiB",
        ],
        &mut out,
        &mut err,
    )
    .expect("cli sysctl --page-size 64KiB");
    let conf_out = String::from_utf8(out).unwrap();
    assert!(conf_out.contains("net.ipv4.udp_mem = 1024 2048 4096"));
}

#[test]
fn h2_omitted_connection_window_uses_conservative_client_default_and_reports_both_roles() {
    let toml = r#"
schema_version = 2
[h2.outbound]
adaptive_window = false
tcp_nodelay = true
"#;
    let profile = Profile::from_toml_str(toml).unwrap();
    let resolved = profile.resolve(&linux_68_host()).unwrap();

    // 100 conns with 200 MiB budget:
    //   - Hyper server default (1 MiB): 100 MiB <= 200 MiB
    //   - Hyper client default (5 MiB): 500 MiB > 200 MiB  <-- MUST trigger warning!
    let mut opts = SysctlEmitOptions::for_service("client-svc");
    opts.expected_connections = 100;
    opts.h2_memory_budget_bytes = Some(200 * 1024 * 1024);

    let bundle = emit_bundle(&resolved, &opts).unwrap();
    assert_eq!(bundle.plan.coherence.h2_userspace_buffers.len(), 1);
    let buf = &bundle.plan.coherence.h2_userspace_buffers[0];
    assert!(!buf.adaptive);
    assert!(!buf.explicit_window);
    assert_eq!(buf.server_connection_window_bytes, 1024 * 1024);
    assert_eq!(buf.client_connection_window_bytes, 5 * 1024 * 1024);
    assert_eq!(buf.server_worst_case_bytes, 100 * 1024 * 1024);
    assert_eq!(buf.client_worst_case_bytes, 500 * 1024 * 1024);
    assert_eq!(buf.connection_window_bytes, 5 * 1024 * 1024);
    assert_eq!(buf.worst_case_bytes, 500 * 1024 * 1024);

    assert!(
        bundle.plan.coherence.warnings.iter().any(|w| matches!(
            w,
            CoherenceWarning::H2UserspaceMemoryExceedsBudget {
                section,
                worst_case_bytes,
                ..
            } if section == "outbound" && *worst_case_bytes == 500 * 1024 * 1024
        )),
        "expected budget warning using 5 MiB client default (500 MiB > 200 MiB)"
    );

    // Both client and server role defaults appear in 99-<svc>.conf and host-notes.md.
    assert!(bundle.sysctl_conf.contains("client default"));
    assert!(bundle.sysctl_conf.contains("server default"));
    assert!(bundle.host_notes_md.contains("(client)"));
    assert!(bundle.host_notes_md.contains("(server)"));

    // Also verify CLI `check` text output prints both client and server estimates.
    let dir = TempDir::new().unwrap();
    let prof_path = dir.path().join("h2.toml");
    fs::write(&prof_path, toml).unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "check",
            "--profile",
            prof_path.to_str().unwrap(),
            "--service",
            "client-svc",
            "--expected-conns",
            "100",
            "--h2-memory-budget",
            "200MiB",
        ],
        &mut out,
        &mut err,
    )
    .expect("check succeeds with advisory budget warning");
    let stdout_str = String::from_utf8(out).unwrap();
    let stderr_str = String::from_utf8(err).unwrap();
    assert!(stdout_str.contains("client default"));
    assert!(stdout_str.contains("server default"));
    assert!(stderr_str.contains("exceeds configured budget"));
}

#[test]
fn h2_omitted_non_adaptive_windows_warn_when_below_network_bdp() {
    // 80ms * 1Gbit ~= 10 MB BDP > Hyper 1.13 defaults (1 MiB server / 2 MiB stream / 5 MiB client conn).
    let toml = r#"
schema_version = 2
[network]
target_rtt = "80ms"
target_bandwidth = "1Gbit"

[h2.default_static]
adaptive_window = false
tcp_nodelay = true

[h2.default_implicit]
tcp_nodelay = true

[h2.adaptive_ok]
adaptive_window = true
"#;
    let profile = Profile::from_toml_str(toml).unwrap();
    let resolved = profile.resolve(&linux_68_host()).unwrap();
    let bundle = emit_bundle(&resolved, &SysctlEmitOptions::for_service("wan-h2")).unwrap();

    for sec in ["default_static", "default_implicit"] {
        assert!(
            bundle.plan.coherence.warnings.iter().any(|w| matches!(
                w,
                CoherenceWarning::H2WindowBelowBdp {
                    section,
                    field: "initial_stream_window",
                    is_default: true,
                    ..
                } if section == sec
            )),
            "expected default initial_stream_window BDP warning for h2.{sec}"
        );
        assert!(
            bundle.plan.coherence.warnings.iter().any(|w| matches!(
                w,
                CoherenceWarning::H2WindowBelowBdp {
                    section,
                    field: "initial_connection_window",
                    is_default: true,
                    ..
                } if section == sec
            )),
            "expected default initial_connection_window BDP warning for h2.{sec}"
        );
    }

    // Adaptive section must NOT emit BDP window warnings.
    assert!(
        !bundle.plan.coherence.warnings.iter().any(|w| matches!(
            w,
            CoherenceWarning::H2WindowBelowBdp { section, .. } if section == "adaptive_ok"
        )),
        "adaptive H2 section should not warn about static window below BDP"
    );
    assert!(bundle.sysctl_conf.contains("Hyper defaults:"));

    // Small LAN BDP (1ms * 1Gbit = 125 KB < 1 MiB default) must NOT warn.
    let lan_toml = r#"
schema_version = 2
[network]
target_rtt = "1ms"
target_bandwidth = "1Gbit"

[h2.lan_ok]
adaptive_window = false
"#;
    let lan_res = Profile::from_toml_str(lan_toml)
        .unwrap()
        .resolve(&linux_68_host())
        .unwrap();
    let lan_bundle = emit_bundle(&lan_res, &SysctlEmitOptions::for_service("lan-h2")).unwrap();
    assert!(
        !lan_bundle
            .plan
            .coherence
            .warnings
            .iter()
            .any(|w| matches!(w, CoherenceWarning::H2WindowBelowBdp { .. })),
        "1 MiB Hyper defaults exceed 125 KB LAN BDP and should not warn"
    );
}

#[test]
fn cli_target_kernel_controls_k8s_classification_and_rejects_invalid_values() {
    let dir = TempDir::new().unwrap();
    let prof_path = dir.path().join("profile.toml");
    fs::write(&prof_path, DESIGN_DOC_PROFILE).unwrap();

    // --target-kernel 4.14 pushes tcp_rmem/tcp_wmem into HostOnly (k8s-node-sysctls.yaml).
    let out_414 = dir.path().join("out-414");
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "sysctl",
            "--profile",
            prof_path.to_str().unwrap(),
            "--service",
            "legacy-svc",
            "--k8s-version",
            "1.32",
            "--target-kernel",
            "4.14",
            "--out-dir",
            out_414.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    )
    .expect("sysctl --target-kernel 4.14");
    let pod_414: K8sPodPatch =
        serde_yaml_ng::from_str(&fs::read_to_string(out_414.join("k8s-sysctls.yaml")).unwrap())
            .unwrap();
    assert!(
        !pod_414
            .spec
            .security_context
            .sysctls
            .iter()
            .any(|s| s.name == "net.ipv4.tcp_rmem"),
        "tcp_rmem must not be in k8s-sysctls.yaml for --target-kernel 4.14"
    );

    // --target-kernel 6.8 places tcp_rmem/tcp_wmem into SafeNamespaced (k8s-sysctls.yaml).
    let out_68 = dir.path().join("out-68");
    out.clear();
    err.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "sysctl",
            "--profile",
            prof_path.to_str().unwrap(),
            "--service",
            "modern-svc",
            "--k8s-version",
            "1.32",
            "--target-kernel",
            "6.8.0-generic",
            "--out-dir",
            out_68.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    )
    .expect("sysctl --target-kernel 6.8.0-generic");
    let pod_68: K8sPodPatch =
        serde_yaml_ng::from_str(&fs::read_to_string(out_68.join("k8s-sysctls.yaml")).unwrap())
            .unwrap();
    assert!(
        pod_68
            .spec
            .security_context
            .sysctls
            .iter()
            .any(|s| s.name == "net.ipv4.tcp_rmem")
    );

    // --target-kernel supports 4-component Linux release strings such as WSL2.
    let out_wsl = dir.path().join("out-wsl");
    out.clear();
    err.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "sysctl",
            "--profile",
            prof_path.to_str().unwrap(),
            "--service",
            "wsl-svc",
            "--k8s-version",
            "1.32",
            "--target-kernel",
            "6.6.87.2-microsoft-standard-WSL2",
            "--out-dir",
            out_wsl.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    )
    .expect("sysctl --target-kernel 6.6.87.2-microsoft-standard-WSL2");
    let pod_wsl: K8sPodPatch =
        serde_yaml_ng::from_str(&fs::read_to_string(out_wsl.join("k8s-sysctls.yaml")).unwrap())
            .unwrap();
    assert!(
        pod_wsl
            .spec
            .security_context
            .sysctls
            .iter()
            .any(|s| s.name == "net.ipv4.tcp_rmem")
    );
    // Live sysroot osrelease probe also parses 4-component WSL2 releases.
    let wsl_root = dir.path().join("wsl-sysroot");
    fs::create_dir_all(wsl_root.join("proc/sys/kernel")).unwrap();
    fs::write(
        wsl_root.join("proc/sys/kernel/osrelease"),
        "6.6.87.2-microsoft-standard-WSL2\n",
    )
    .unwrap();
    assert_eq!(
        HostKernelCaps::detect_from_sysroot(&wsl_root).kernel,
        Some(Version::new(6, 6, 87))
    );

    // --target-kernel applies BEFORE profile `when` clause evaluation in both `check` and `sysctl`.
    let when_prof_path = dir.path().join("when-kernel.toml");
    fs::write(
        &when_prof_path,
        r#"
schema_version = 2

[socket.quic]
recv_buffer = "1MiB"

[[socket.quic.when]]
match = { kernel = "<5.0" }
recv_buffer = "8MiB"
"#,
    )
    .unwrap();

    let mut sysctl_414 = Vec::new();
    let mut sysctl_err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "sysctl",
            "--profile",
            when_prof_path.to_str().unwrap(),
            "--service",
            "when-svc",
            "--target-kernel",
            "4.14",
        ],
        &mut sysctl_414,
        &mut sysctl_err,
    )
    .expect("sysctl --target-kernel 4.14 with kernel when clause");
    let conf_414 = String::from_utf8(sysctl_414).unwrap();
    assert!(
        conf_414.contains("net.core.rmem_max = 8388608"),
        "expected 8 MiB rmem_max from kernel <5.0 when clause, got:\n{conf_414}"
    );

    let mut check_414 = Vec::new();
    let mut check_err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "check",
            "--profile",
            when_prof_path.to_str().unwrap(),
            "--service",
            "when-svc",
            "--target-kernel",
            "4.14",
            "--json",
        ],
        &mut check_414,
        &mut check_err,
    )
    .expect("check --target-kernel 4.14 --json");
    let plan_414: serde_json::Value = serde_json::from_slice(&check_414).unwrap();
    let rmem_val = plan_414["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["key"] == "net.core.rmem_max")
        .unwrap()["value"]
        .as_str()
        .unwrap();
    assert_eq!(rmem_val, "8388608");

    // On --target-kernel 6.8, the `<5.0` override does NOT match so rmem_max stays 1 MiB.
    let mut sysctl_68 = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "sysctl",
            "--profile",
            when_prof_path.to_str().unwrap(),
            "--service",
            "when-svc",
            "--target-kernel",
            "6.8",
        ],
        &mut sysctl_68,
        &mut sysctl_err,
    )
    .expect("sysctl --target-kernel 6.8");
    assert!(
        String::from_utf8(sysctl_68)
            .unwrap()
            .contains("net.core.rmem_max = 1048576")
    );

    // Invalid --target-kernel values fail argument parsing cleanly.
    for bad in ["abc", "0.1", "6", "6..8", "6.8foo"] {
        let mut o = Vec::new();
        let mut e = Vec::new();
        assert!(
            run_with_args(
                [
                    "cargo-tokio-tune",
                    "check",
                    "--profile",
                    prof_path.to_str().unwrap(),
                    "--target-kernel",
                    bad,
                ],
                &mut o,
                &mut e,
            )
            .is_err(),
            "invalid --target-kernel `{bad}` must fail"
        );
    }
}
