//! Three-tier companion sysctl planner, §7.2 coherence validator, and
//! three-bucket Kubernetes sysctl classifier (`docs/design.md` §7).

pub mod render;

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use semver::Version;
use serde::{Deserialize, Serialize};
use tokio_tune::{ByteSize, ResolvedProfile};

/// Default expected concurrent connections used for `udp_mem` derivation and
/// HTTP/2 worst-case userspace buffering reports.
pub const DEFAULT_EXPECTED_CONNECTIONS: u64 = 1_000;

/// Minimum derived `net.core.{r,w}mem_max` ceiling (256 KiB).
pub const MIN_DERIVED_SOCKET_MAX_BYTES: u64 = 256 * 1024;

/// Maximum auto-derived `net.ipv4.tcp_{r,w}mem` ceiling (256 MiB).
pub const MAX_DERIVED_TCP_MEM_BYTES: u64 = 256 * 1024 * 1024;

/// Minimum auto-derived `net.ipv4.tcp_rmem` max ceiling (6 MiB, Linux default).
pub const MIN_DERIVED_TCP_RMEM_MAX_BYTES: u64 = 6 * 1024 * 1024;

/// Minimum auto-derived `net.ipv4.tcp_wmem` max ceiling (4 MiB, Linux default).
pub const MIN_DERIVED_TCP_WMEM_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Default Linux base page size (4 KiB) used when no target or host page size
/// is specified/detected.
pub const DEFAULT_PAGE_SIZE_BYTES: u64 = 4096;

/// Minimum allowed target kernel page size (4 KiB).
pub const MIN_PAGE_SIZE_BYTES: u64 = 4096;

/// Maximum allowed target kernel page size (16 MiB).
pub const MAX_PAGE_SIZE_BYTES: u64 = 16 * 1024 * 1024;

/// Minimum derived `net.ipv4.udp_mem` max ceiling in bytes (256 MiB), converted
/// to native kernel pages via ceiling division.
pub const MIN_DERIVED_UDP_MEM_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Default derived `net.core.optmem_max` for QUIC / socket ancillary buffers.
pub const DEFAULT_DERIVED_OPTMEM_MAX_BYTES: u64 = 65_536;

/// Hyper 1.13 default HTTP/2 server initial connection window (1 MiB).
pub const HYPER_DEFAULT_SERVER_CONN_WINDOW_BYTES: u64 = 1024 * 1024;

/// Hyper 1.13 default HTTP/2 server initial stream window (1 MiB).
pub const HYPER_DEFAULT_SERVER_STREAM_WINDOW_BYTES: u64 = 1024 * 1024;

/// Hyper 1.13 default HTTP/2 client initial connection window (5 MiB).
pub const HYPER_DEFAULT_CLIENT_CONN_WINDOW_BYTES: u64 = 5 * 1024 * 1024;

/// Hyper 1.13 default HTTP/2 client initial stream window (2 MiB).
pub const HYPER_DEFAULT_CLIENT_STREAM_WINDOW_BYTES: u64 = 2 * 1024 * 1024;

/// Hyper 1.13 adaptive HTTP/2 BDP flow-control ceiling (`BDP_LIMIT`, 16 MiB).
pub const HYPER_ADAPTIVE_MAX_CONN_WINDOW_BYTES: u64 = 16 * 1024 * 1024;

/// Errors returned while planning, validating, or writing companion sysctl
/// artifacts.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Core `tokio-tune` error.
    #[error(transparent)]
    Tune(#[from] tokio_tune::Error),

    /// Invalid service name or emission option.
    #[error("invalid sysctl option `{field}`: {reason}")]
    InvalidOption {
        /// Option name.
        field: String,
        /// Explanation.
        reason: String,
    },

    /// One or more §7.2 hard coherence checks failed.
    #[error("sysctl coherence checks failed ({} error(s)):\n{}", errors.len(), format_coherence_errors(errors))]
    CoherenceFailed {
        /// All hard coherence errors encountered.
        errors: Vec<CoherenceError>,
        /// Any non-fatal warnings also collected.
        warnings: Vec<CoherenceWarning>,
    },

    /// Filesystem I/O error while reading or writing emitted artifacts.
    #[error("I/O error at {}: {source}", path.display())]
    Io {
        /// File or directory path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
}

fn format_coherence_errors(errors: &[CoherenceError]) -> String {
    errors
        .iter()
        .map(|e| format!("  - {e}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Three-tier classification from `docs/design.md` §7.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SysctlTier {
    /// Derived deterministically from `profile.toml` buffers and `[network]` BDP.
    Derived,
    /// Empirically selected by the harness with trial-verification metadata.
    Searched,
    /// Curated workload-agnostic defaults (overridable).
    Baseline,
}

/// Three-bucket Kubernetes classification for Linux sysctls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum K8sSysctlBucket {
    /// Network-namespaced AND included in the target Kubernetes version's safe
    /// sysctl allowlist; emitted in default `k8s-sysctls.yaml` pod
    /// `securityContext.sysctls`.
    SafeNamespaced,
    /// Network-namespaced in Linux, NOT in the target Kubernetes safe allowlist;
    /// requires kubelet `allowedUnsafeSysctls` and is NEVER mixed into the
    /// default pod manifest.
    UnsafeNamespaced,
    /// Non-namespaced node-level sysctl; cannot be set in pod
    /// `securityContext` and must be applied at the node / DaemonSet level.
    HostOnly,
}

/// Target Kubernetes `major.minor` version used to evaluate the safe sysctl
/// allowlist (`https://kubernetes.io/docs/tasks/administer-cluster/sysctl-cluster/`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct K8sVersion {
    /// Major version (typically `1`).
    pub major: u16,
    /// Minor version (e.g. `32` for Kubernetes 1.32).
    pub minor: u16,
}

impl K8sVersion {
    /// Default target Kubernetes version (`1.32`), where `tcp_rmem`/`tcp_wmem`
    /// and `ip_local_port_range` are safe while `somaxconn`,
    /// `tcp_notsent_lowat`, `tcp_slow_start_after_idle`, and
    /// `tcp_congestion_control` remain unsafe.
    pub const DEFAULT: Self = Self {
        major: 1,
        minor: 32,
    };

    /// Construct a new `K8sVersion`.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }
}

impl Default for K8sVersion {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl fmt::Display for K8sVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl FromStr for K8sVersion {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim().strip_prefix('v').unwrap_or(s.trim());
        let mut parts = trimmed.split('.');
        let major_str = parts.next().ok_or_else(|| Error::InvalidOption {
            field: "k8s_version".to_owned(),
            reason: format!("expected `<major>.<minor>`, got `{s}`"),
        })?;
        let minor_str = parts.next().ok_or_else(|| Error::InvalidOption {
            field: "k8s_version".to_owned(),
            reason: format!("expected `<major>.<minor>`, got `{s}`"),
        })?;
        // Allow an optional `.patch` suffix (e.g. "1.32.1") by ignoring only valid digits,
        // while rejecting extra garbage.
        if let Some(patch_str) = parts.next()
            && (patch_str.parse::<u16>().is_err() || parts.next().is_some())
        {
            return Err(Error::InvalidOption {
                field: "k8s_version".to_owned(),
                reason: format!(
                    "expected `<major>.<minor>` (or `<major>.<minor>.<patch>`), got `{s}`"
                ),
            });
        }
        let major: u16 = major_str.parse().map_err(|_| Error::InvalidOption {
            field: "k8s_version".to_owned(),
            reason: format!("invalid Kubernetes major version `{major_str}`"),
        })?;
        let minor: u16 = minor_str.parse().map_err(|_| Error::InvalidOption {
            field: "k8s_version".to_owned(),
            reason: format!("invalid Kubernetes minor version `{minor_str}`"),
        })?;
        if major == 0 {
            return Err(Error::InvalidOption {
                field: "k8s_version".to_owned(),
                reason: "Kubernetes major version must be >= 1".to_owned(),
            });
        }
        Ok(Self { major, minor })
    }
}

/// Classify a Linux sysctl key into one of the three Kubernetes buckets for a
/// target [`K8sVersion`] and optional Linux kernel [`Version`].
///
/// Separates **Linux kernel namespacing** from the **Kubernetes safe sysctl
/// allowlist** (<https://kubernetes.io/docs/tasks/administer-cluster/sysctl-cluster/>):
/// - If a sysctl requires a minimum Linux kernel version for namespacing and
///   the target kernel version is unknown (`None`) or older than that minimum,
///   it fails closed to [`K8sSysctlBucket::HostOnly`] because even kubelet
///   `allowedUnsafeSysctls` cannot set unnamespaced sysctls in a Pod.
/// - Once namespacing is verified on the target kernel, keys in the target
///   Kubernetes version's safe allowlist map to
///   [`K8sSysctlBucket::SafeNamespaced`], and all other namespaced keys map to
///   [`K8sSysctlBucket::UnsafeNamespaced`].
/// - Non-namespaced and unrecognized keys fail closed to
///   [`K8sSysctlBucket::HostOnly`].
#[must_use]
pub fn classify_k8s_sysctl(
    key: &str,
    k8s: K8sVersion,
    kernel: Option<&Version>,
) -> K8sSysctlBucket {
    let classify_namespaced =
        |min_kernel: Option<(u64, u64)>, min_safe_k8s: Option<K8sVersion>| -> K8sSysctlBucket {
            if let Some(min_k) = min_kernel {
                match kernel {
                    Some(k) if (k.major, k.minor) >= min_k => {}
                    _ => return K8sSysctlBucket::HostOnly,
                }
            }
            match min_safe_k8s {
                Some(min_k8s) if k8s >= min_k8s => K8sSysctlBucket::SafeNamespaced,
                _ => K8sSysctlBucket::UnsafeNamespaced,
            }
        };

    match key {
        // Always namespaced and safe across supported Kubernetes versions.
        "kernel.shm_rmid_forced" | "net.ipv4.ip_local_port_range" => {
            K8sSysctlBucket::SafeNamespaced
        }
        "net.ipv4.tcp_syncookies" => classify_namespaced(Some((4, 6)), Some(K8sVersion::new(1, 0))),

        // Safe since Kubernetes 1.18 / 1.22 (with Linux kernel namespacing gates).
        "net.ipv4.ping_group_range" => classify_namespaced(None, Some(K8sVersion::new(1, 18))),
        "net.ipv4.ip_unprivileged_port_start" => {
            classify_namespaced(Some((4, 11)), Some(K8sVersion::new(1, 22)))
        }

        // Kernel-gated namespacing + Kubernetes-version-gated safe allowlist.
        "net.ipv4.ip_local_reserved_ports" => {
            classify_namespaced(Some((3, 16)), Some(K8sVersion::new(1, 27)))
        }
        "net.ipv4.tcp_keepalive_time"
        | "net.ipv4.tcp_keepalive_intvl"
        | "net.ipv4.tcp_keepalive_probes" => {
            classify_namespaced(Some((4, 5)), Some(K8sVersion::new(1, 29)))
        }
        "net.ipv4.tcp_fin_timeout" => {
            classify_namespaced(Some((4, 6)), Some(K8sVersion::new(1, 29)))
        }
        "net.ipv4.tcp_rmem" | "net.ipv4.tcp_wmem" => {
            classify_namespaced(Some((4, 15)), Some(K8sVersion::new(1, 32)))
        }
        "net.ipv4.tcp_slow_start_after_idle" => {
            classify_namespaced(Some((4, 15)), Some(K8sVersion::new(1, 37)))
        }
        "net.ipv4.tcp_notsent_lowat" => {
            classify_namespaced(Some((4, 6)), Some(K8sVersion::new(1, 37)))
        }

        // Namespaced sysctls that are never in the Kubernetes safe allowlist.
        "net.core.somaxconn" => classify_namespaced(None, None),
        "net.ipv4.tcp_max_syn_backlog" => classify_namespaced(Some((4, 4)), None),
        "net.ipv4.tcp_mtu_probing" | "net.ipv4.tcp_autocorking" => {
            classify_namespaced(Some((4, 6)), None)
        }
        "net.ipv4.tcp_fastopen" => classify_namespaced(Some((4, 14)), None),
        "net.ipv4.tcp_congestion_control" => classify_namespaced(Some((4, 15)), None),

        // Host-only (non-namespaced) sysctls and fail-closed default for unrecognized keys.
        _ => K8sSysctlBucket::HostOnly,
    }
}

/// Host kernel capabilities probed from `/proc/sys` (or supplied by a fixture)
/// for §7.2 coherence verification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKernelCaps {
    /// Kernel version override; falls back to `resolved.host.kernel` if `None`.
    #[serde(default)]
    pub kernel: Option<Version>,
    /// Native kernel base page size in bytes (e.g. `4096` on x86_64, `65536` on
    /// 64 KiB-page arm64 nodes), used to convert `net.ipv4.udp_mem` to pages.
    #[serde(default)]
    pub page_size_bytes: Option<u64>,
    /// Live host `net.core.rmem_max` in bytes, if probed.
    #[serde(default)]
    pub live_rmem_max: Option<u64>,
    /// Live host `net.core.wmem_max` in bytes, if probed.
    #[serde(default)]
    pub live_wmem_max: Option<u64>,
    /// Congestion control algorithms listed in
    /// `/proc/sys/net/ipv4/tcp_available_congestion_control` (plus any loadable
    /// `tcp_<cc>.ko` modules discovered under `/lib/modules/<release>`).
    #[serde(default)]
    pub available_congestion_controls: Option<Vec<String>>,
    /// Live host `net.core.default_qdisc`, if probed.
    #[serde(default)]
    pub live_default_qdisc: Option<String>,
    /// When `true`, treat `socket.*.{recv,send}_buffer > live_{r,w}mem_max` as
    /// hard coherence errors (used by `cargo tokio-tune check --check-host`).
    #[serde(default)]
    pub enforce_live_buffer_limits: bool,
}

impl HostKernelCaps {
    /// Probe the current Linux host's `/proc/sys` and `/lib/modules` under `/`.
    #[must_use]
    pub fn detect() -> Self {
        Self::detect_from_sysroot(Path::new("/"))
    }

    /// Detect the running host's base kernel page size in bytes (from
    /// `/proc/self/auxv` or `/proc/self/smaps`), if available.
    #[must_use]
    pub fn detect_page_size() -> Option<u64> {
        detect_page_size_from_sysroot(Path::new("/"))
    }

    /// Probe kernel capabilities from a mock or real Linux sysroot for
    /// deterministic testing (`#![forbid(unsafe_code)]`).
    #[must_use]
    pub fn detect_from_sysroot(root: &Path) -> Self {
        let live_rmem_max = read_u64(root.join("proc/sys/net/core/rmem_max"));
        let live_wmem_max = read_u64(root.join("proc/sys/net/core/wmem_max"));
        let live_default_qdisc = read_trimmed(root.join("proc/sys/net/core/default_qdisc"));
        let osrelease = read_trimmed(root.join("proc/sys/kernel/osrelease"));
        let kernel = osrelease.as_deref().and_then(parse_kernel_version);
        let page_size_bytes = detect_page_size_from_sysroot(root);

        let mut avail = read_trimmed(
            root.join("proc/sys/net/ipv4/tcp_available_congestion_control"),
        )
        .map(|raw| {
            raw.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        });

        // Also check loadable tcp_<cc>.ko* modules in modules.dep / modules.builtin so
        // an unloaded `tcp_bbr` module that can be loaded by modprobe is recognized.
        if let (Some(list), Some(rel)) = (avail.as_mut(), osrelease.as_deref()) {
            for mod_file in ["modules.dep", "modules.builtin"] {
                let path = root.join("lib/modules").join(rel).join(mod_file);
                if let Ok(content) = fs::read_to_string(path) {
                    for cc in discover_tcp_cc_modules(&content) {
                        if !list.iter().any(|existing| existing == &cc) {
                            list.push(cc);
                        }
                    }
                }
            }
        }

        Self {
            kernel,
            page_size_bytes,
            live_rmem_max,
            live_wmem_max,
            available_congestion_controls: avail,
            live_default_qdisc,
            enforce_live_buffer_limits: false,
        }
    }
}

/// Detect the target Linux base page size in bytes safely without `unsafe` FFI:
/// checks `KernelPageSize:` in `/proc/self/smaps` and `AT_PAGESZ` (tag `6`) in
/// `/proc/self/auxv`.
fn detect_page_size_from_sysroot(root: &Path) -> Option<u64> {
    if let Ok(auxv) = fs::read(root.join("proc/self/auxv"))
        && let Some(sz) = parse_auxv_page_size(&auxv)
    {
        return Some(sz);
    }
    if let Ok(smaps) = fs::read_to_string(root.join("proc/self/smaps"))
        && let Some(sz) = parse_smaps_kernel_page_size(&smaps)
    {
        return Some(sz);
    }
    None
}

fn is_valid_page_size(bytes: u64) -> bool {
    (MIN_PAGE_SIZE_BYTES..=MAX_PAGE_SIZE_BYTES).contains(&bytes) && bytes.is_power_of_two()
}

fn parse_auxv_page_size(bytes: &[u8]) -> Option<u64> {
    const AT_PAGESZ: usize = 6;
    const WORD: usize = std::mem::size_of::<usize>();
    let pair_len = WORD * 2;
    if bytes.len() < pair_len {
        return None;
    }
    for chunk in bytes.chunks_exact(pair_len) {
        let key = usize::from_ne_bytes(chunk[..WORD].try_into().ok()?);
        let val = usize::from_ne_bytes(chunk[WORD..].try_into().ok()?);
        if key == 0 {
            break;
        }
        if key == AT_PAGESZ {
            let sz = val as u64;
            if is_valid_page_size(sz) {
                return Some(sz);
            }
        }
    }
    None
}

fn parse_smaps_kernel_page_size(smaps: &str) -> Option<u64> {
    for line in smaps.lines() {
        if let Some(rest) = line.strip_prefix("KernelPageSize:") {
            let mut parts = rest.split_whitespace();
            let num: u64 = parts.next()?.parse().ok()?;
            let unit = parts.next().unwrap_or("kB");
            let bytes = match unit {
                "kB" | "KiB" => num.checked_mul(1024)?,
                "B" => num,
                _ => continue,
            };
            if is_valid_page_size(bytes) {
                return Some(bytes);
            }
        }
    }
    None
}

fn read_trimmed(path: PathBuf) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn read_u64(path: PathBuf) -> Option<u64> {
    read_trimmed(path)?.parse::<u64>().ok()
}

/// Parse a target Linux kernel version or `/proc/sys/kernel/osrelease` string
/// (e.g. `"6.8"`, `"6.8.0"`, `"5.15.0-100-generic"`, or four-component releases
/// like `"6.6.87.2-microsoft-standard-WSL2"`), using the leading
/// `major.minor[.patch]` components for semver and kernel-version gates.
pub fn parse_target_kernel(raw: &str) -> Result<Version, Error> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let prefix: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if prefix.is_empty() {
        return Err(Error::InvalidOption {
            field: "target_kernel".to_owned(),
            reason: format!("expected `<major>.<minor>[.<patch>...]`, got `{raw}`"),
        });
    }
    let remainder = &trimmed[prefix.len()..];
    if !remainder.is_empty() && !remainder.starts_with('-') && !remainder.starts_with('+') {
        return Err(Error::InvalidOption {
            field: "target_kernel".to_owned(),
            reason: format!("unexpected trailing characters in kernel version `{raw}`"),
        });
    }
    let parts: Vec<&str> = prefix.split('.').collect();
    if parts.len() < 2 || parts.iter().any(|p| p.is_empty()) {
        return Err(Error::InvalidOption {
            field: "target_kernel".to_owned(),
            reason: format!("expected `<major>.<minor>[.<patch>...]`, got `{raw}`"),
        });
    }
    let major: u64 = parts[0].parse().map_err(|_| Error::InvalidOption {
        field: "target_kernel".to_owned(),
        reason: format!("invalid kernel major version in `{raw}`"),
    })?;
    let minor: u64 = parts[1].parse().map_err(|_| Error::InvalidOption {
        field: "target_kernel".to_owned(),
        reason: format!("invalid kernel minor version in `{raw}`"),
    })?;
    let patch: u64 = if let Some(patch_str) = parts.get(2) {
        patch_str.parse().map_err(|_| Error::InvalidOption {
            field: "target_kernel".to_owned(),
            reason: format!("invalid kernel patch version in `{raw}`"),
        })?
    } else {
        0
    };
    for extra in parts.iter().skip(3) {
        extra.parse::<u64>().map_err(|_| Error::InvalidOption {
            field: "target_kernel".to_owned(),
            reason: format!("invalid trailing numeric version component in `{raw}`"),
        })?;
    }
    if major == 0 {
        return Err(Error::InvalidOption {
            field: "target_kernel".to_owned(),
            reason: "kernel major version must be >= 1".to_owned(),
        });
    }
    Ok(Version::new(major, minor, patch))
}

fn parse_kernel_version(raw: &str) -> Option<Version> {
    parse_target_kernel(raw).ok()
}

fn discover_tcp_cc_modules(content: &str) -> Vec<String> {
    const NON_CC_MODULES: &[&str] = &["diag", "sigpool", "ao", "md5"];
    let mut found = Vec::new();
    for line in content.lines() {
        let entry = line.split(':').next().unwrap_or(line).trim();
        if !entry.contains("net/ipv4/") {
            continue;
        }
        let file_name = entry.rsplit('/').next().unwrap_or(entry);
        if let Some(rest) = file_name.strip_prefix("tcp_")
            && let Some((cc, _)) = rest.split_once(".ko")
            && !cc.is_empty()
            && !NON_CC_MODULES.contains(&cc)
            && cc.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !found.iter().any(|existing: &String| existing == cc)
        {
            found.push(cc.to_owned());
        }
    }
    found
}

/// Optional explicit overrides for derived tier sysctl values (useful for
/// operator overrides or testing §7.2 coherence violations).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedOverrides {
    /// Override `net.core.rmem_max` in bytes.
    #[serde(default)]
    pub rmem_max: Option<u64>,
    /// Override `net.core.wmem_max` in bytes.
    #[serde(default)]
    pub wmem_max: Option<u64>,
    /// Override `net.ipv4.tcp_rmem` (`min`, `default`, `max`) in bytes.
    #[serde(default)]
    pub tcp_rmem: Option<[u64; 3]>,
    /// Override `net.ipv4.tcp_wmem` (`min`, `default`, `max`) in bytes.
    #[serde(default)]
    pub tcp_wmem: Option<[u64; 3]>,
    /// Override `net.ipv4.udp_mem` (`min`, `pressure`, `max`) in native kernel
    /// pages (see [`SysctlEmitOptions::target_page_size_bytes`]).
    #[serde(default)]
    pub udp_mem: Option<[u64; 3]>,
    /// Override `net.core.optmem_max` in bytes.
    #[serde(default)]
    pub optmem_max: Option<u64>,
}

/// Trial-verified qdisc candidate for `net.core.default_qdisc` (`docs/design.md`
/// §7.2, §8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedQdisc {
    /// Candidate qdisc name (e.g. `"fq"`, `"fq_codel"`).
    pub qdisc: String,
    /// Must be `true`: confirms `tc qdisc replace` attached the candidate on the
    /// measured endpoint egress veth before the trial ran.
    pub verified_active: bool,
    /// Packet count observed by `tc -s qdisc show` after the trial; must be
    /// `Some(n)` with `n > 0` for §7.2 / §8 coherence to pass.
    #[serde(default)]
    pub observed_packets: Option<u64>,
}

/// Empirically searched kernel sysctls (`docs/design.md` §7.1, §7.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchedSysctls {
    /// Searched `net.core.default_qdisc` carrying trial verification metadata.
    #[serde(default)]
    pub default_qdisc: Option<VerifiedQdisc>,
    /// Searched `net.ipv4.tcp_congestion_control` (e.g. `"bbr"`, `"cubic"`).
    #[serde(default)]
    pub tcp_congestion_control: Option<String>,
    /// Searched `net.ipv4.tcp_notsent_lowat` in bytes.
    #[serde(default)]
    pub tcp_notsent_lowat: Option<u32>,
    /// Searched `net.ipv4.tcp_slow_start_after_idle` (`0` or `1`).
    #[serde(default)]
    pub tcp_slow_start_after_idle: Option<u8>,
    /// Searched `net.ipv4.tcp_autocorking` (`0` or `1`).
    #[serde(default)]
    pub tcp_autocorking: Option<u8>,
    /// Searched `net.core.busy_poll` in microseconds (requires `cpu_guard_passed == Some(true)` when `> 0`).
    #[serde(default)]
    pub busy_poll: Option<u32>,
    /// Searched `net.core.busy_read` in microseconds (requires `cpu_guard_passed == Some(true)` when `> 0`).
    #[serde(default)]
    pub busy_read: Option<u32>,
    /// Whether the §6.2 idle CPU/request guard (`≤ 1.05×`) passed for this
    /// searched candidate set.
    #[serde(default)]
    pub cpu_guard_passed: Option<bool>,
    /// Optional explanatory note rendered when `busy_poll` was rejected by the
    /// CPU guard (e.g. `"idle CPU/req +38% (guard 5%)"`).
    #[serde(default)]
    pub busy_poll_rejected_reason: Option<String>,
    /// Searched `net.core.netdev_max_backlog` (supersedes the baseline entry
    /// when set).
    #[serde(default)]
    pub netdev_max_backlog: Option<u32>,
    /// Searched `net.core.netdev_budget`.
    #[serde(default)]
    pub netdev_budget: Option<u32>,
    /// Optional trial evidence summary rendered above `# --- searched ---`.
    #[serde(default)]
    pub evidence_comment: Option<String>,
}

/// Curated baseline sysctls (`docs/design.md` §7.1, §7.3), all overridable or
/// disableable (`None`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineSysctls {
    /// `net.core.somaxconn` (default `4096`).
    #[serde(default = "default_somaxconn")]
    pub somaxconn: Option<u32>,
    /// `net.ipv4.tcp_max_syn_backlog` (default `8192`).
    #[serde(default = "default_tcp_max_syn_backlog")]
    pub tcp_max_syn_backlog: Option<u32>,
    /// `net.ipv4.ip_local_port_range` (default `(10240, 65535)`).
    #[serde(default = "default_ip_local_port_range")]
    pub ip_local_port_range: Option<(u16, u16)>,
    /// `net.ipv4.tcp_fastopen` (default `3`, client + server).
    #[serde(default = "default_tcp_fastopen")]
    pub tcp_fastopen: Option<u32>,
    /// `net.ipv4.tcp_mtu_probing` (default `1`, enable on black-hole detection).
    #[serde(default = "default_tcp_mtu_probing")]
    pub tcp_mtu_probing: Option<u8>,
    /// `net.core.netdev_max_backlog` (default `16384`; omitted automatically if
    /// `searched.netdev_max_backlog` is set).
    #[serde(default = "default_netdev_max_backlog")]
    pub netdev_max_backlog: Option<u32>,
}

const fn default_somaxconn() -> Option<u32> {
    Some(4096)
}
const fn default_tcp_max_syn_backlog() -> Option<u32> {
    Some(8192)
}
const fn default_ip_local_port_range() -> Option<(u16, u16)> {
    Some((10_240, 65_535))
}
const fn default_tcp_fastopen() -> Option<u32> {
    Some(3)
}
const fn default_tcp_mtu_probing() -> Option<u8> {
    Some(1)
}
const fn default_netdev_max_backlog() -> Option<u32> {
    Some(16_384)
}

impl Default for BaselineSysctls {
    fn default() -> Self {
        Self {
            somaxconn: default_somaxconn(),
            tcp_max_syn_backlog: default_tcp_max_syn_backlog(),
            ip_local_port_range: default_ip_local_port_range(),
            tcp_fastopen: default_tcp_fastopen(),
            tcp_mtu_probing: default_tcp_mtu_probing(),
            netdev_max_backlog: default_netdev_max_backlog(),
        }
    }
}

impl BaselineSysctls {
    /// Return a [`BaselineSysctls`] with every Tier-3 baseline setting omitted
    /// (preserving the host kernel's untouched OS defaults).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            somaxconn: None,
            tcp_max_syn_backlog: None,
            ip_local_port_range: None,
            tcp_fastopen: None,
            tcp_mtu_probing: None,
            netdev_max_backlog: None,
        }
    }
}

/// Options controlling sysctl derivation, coherence checks, and artifact
/// rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysctlEmitOptions {
    /// Service name used in `sysctl/99-<svc>.conf` and Kubernetes metadata.
    pub service: String,
    /// Expected concurrent connections for `udp_mem` sizing and HTTP/2
    /// worst-case userspace buffering reports.
    pub expected_connections: u64,
    /// Optional explicit target kernel base page size in bytes (e.g. `4096`
    /// or `65536` for 64 KiB-page arm64 nodes) used to convert `net.ipv4.udp_mem`
    /// byte budgets into native kernel pages when generating artifacts off-host.
    /// When `None`, falls back to `host_caps.page_size_bytes` and then
    /// [`DEFAULT_PAGE_SIZE_BYTES`] (4 KiB).
    pub target_page_size_bytes: Option<u64>,
    /// Optional memory budget for worst-case HTTP/2 userspace buffering; emits
    /// a coherence warning if exceeded.
    pub h2_memory_budget_bytes: Option<u64>,
    /// Optional explicit target Linux kernel version (e.g. `6.8.0`) for
    /// off-host artifact generation. When `None`, falls back to
    /// `host_caps.kernel` and then `resolved.host.kernel`; if still unknown,
    /// kernel-gated Kubernetes sysctls fail closed to [`K8sSysctlBucket::HostOnly`].
    pub target_kernel: Option<Version>,
    /// Target Kubernetes version for safe vs unsafe namespaced sysctl split.
    pub k8s_version: K8sVersion,
    /// Optional host kernel capabilities used for §7.2 checks.
    pub host_caps: HostKernelCaps,
    /// Optional explicit overrides for derived sysctl values.
    pub derived_overrides: DerivedOverrides,
    /// Empirically searched kernel sysctls (with trial-verification metadata).
    pub searched: SearchedSysctls,
    /// Curated baseline sysctls (overridable).
    pub baseline: BaselineSysctls,
    /// When `true`, emit zero kernel sysctl overrides (skipping Tier-1 derived,
    /// Tier-2 searched, and Tier-3 baseline entries) so non-adopting
    /// (`KeepDefaults` / `InsufficientCoverage`) host classes preserve the exact
    /// untouched OS kernel settings measured during baseline confirmation.
    pub keep_kernel_defaults: bool,
    /// Optional provenance git revision for header comments.
    pub git_rev: Option<String>,
    /// Optional CI workflow run URL for header comments.
    pub workflow_run: Option<String>,
    /// Optional validated host class IDs for header comments.
    pub classes: Vec<String>,
}

impl SysctlEmitOptions {
    /// Build default emission options for `service`.
    #[must_use]
    pub fn for_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
            target_page_size_bytes: None,
            h2_memory_budget_bytes: None,
            target_kernel: None,
            k8s_version: K8sVersion::DEFAULT,
            host_caps: HostKernelCaps::default(),
            derived_overrides: DerivedOverrides::default(),
            searched: SearchedSysctls::default(),
            baseline: BaselineSysctls::default(),
            keep_kernel_defaults: false,
            git_rev: None,
            workflow_run: None,
            classes: Vec::new(),
        }
    }
}

/// One planned Linux sysctl entry with tier, rationale, and Kubernetes bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SysctlEntry {
    /// Sysctl dotted key (e.g. `"net.core.rmem_max"`).
    pub key: String,
    /// Rendered sysctl value (e.g. `"16777216"`, `"4096 131072 20971520"`).
    pub value: String,
    /// Three-tier classification (§7.1).
    pub tier: SysctlTier,
    /// Three-bucket Kubernetes classification.
    pub k8s_bucket: K8sSysctlBucket,
    /// Optional explanatory comments rendered directly above this entry in
    /// `99-<svc>.conf`.
    pub comments: Vec<String>,
}

/// Hard §7.2 coherence check failure (blocks emission and fails `check`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CoherenceError {
    /// A `[socket.<name>]` buffer exceeds the planned (or live host)
    /// `net.core.{r,w}mem_max`, so the kernel would silently clamp it.
    SocketBufferExceedsSysctlMax {
        /// `[socket.<name>]` section name.
        section: String,
        /// `"recv_buffer"` or `"send_buffer"`.
        field: &'static str,
        /// Requested socket buffer bytes.
        requested_bytes: u64,
        /// Sysctl key (`"net.core.rmem_max"` or `"net.core.wmem_max"`).
        sysctl_key: &'static str,
        /// Effective ceiling in bytes.
        sysctl_max_bytes: u64,
        /// `"planned"` or `"live_host"`.
        source: &'static str,
    },
    /// Selected `net.ipv4.tcp_congestion_control` algorithm is not available on
    /// the target kernel.
    MissingCongestionControl {
        /// Requested algorithm (e.g. `"bbr"`).
        algorithm: String,
        /// Algorithms available on the probed host.
        available: Vec<String>,
    },
    /// Searched `net.core.default_qdisc` was not verified active with non-zero
    /// packet counters in trials (§7.2, §8).
    UnverifiedDefaultQdisc {
        /// Candidate qdisc name.
        qdisc: String,
        /// Whether `tc qdisc replace` verification was recorded as active.
        verified_active: bool,
        /// Observed packet counter from `tc -s qdisc show`, if any.
        observed_packets: Option<u64>,
    },
    /// `net.core.busy_poll` or `net.core.busy_read` > 0 without a passing §6.2
    /// idle CPU/request guard.
    BusyPollWithoutCpuGuard {
        /// `"net.core.busy_poll"` or `"net.core.busy_read"`.
        key: &'static str,
        /// Configured microseconds (> 0).
        value: u32,
        /// Recorded guard status.
        cpu_guard_passed: Option<bool>,
    },
    /// A sysctl value or token is syntactically or numerically out of range.
    InvalidSysctlValue {
        /// Sysctl key.
        key: String,
        /// Reason.
        reason: String,
    },
}

impl fmt::Display for CoherenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SocketBufferExceedsSysctlMax {
                section,
                field,
                requested_bytes,
                sysctl_key,
                sysctl_max_bytes,
                source,
            } => write!(
                f,
                "socket.{section}.{field} = {} ({requested_bytes} B) exceeds {source} {sysctl_key} = {} ({sysctl_max_bytes} B); kernel would silently clamp",
                ByteSize::from_bytes(*requested_bytes),
                ByteSize::from_bytes(*sysctl_max_bytes),
            ),
            Self::MissingCongestionControl {
                algorithm,
                available,
            } => write!(
                f,
                "net.ipv4.tcp_congestion_control = `{algorithm}` is not available on the target kernel (available: [{}])",
                available.join(", ")
            ),
            Self::UnverifiedDefaultQdisc {
                qdisc,
                verified_active,
                observed_packets,
            } => write!(
                f,
                "searched net.core.default_qdisc = `{qdisc}` cannot be emitted without trial verification showing active attachment and non-zero packet counters (verified_active={verified_active}, observed_packets={observed_packets:?})"
            ),
            Self::BusyPollWithoutCpuGuard {
                key,
                value,
                cpu_guard_passed,
            } => write!(
                f,
                "{key} = {value} requires a passing idle CPU/request guard (cpu_guard_passed={cpu_guard_passed:?})"
            ),
            Self::InvalidSysctlValue { key, reason } => {
                write!(f, "invalid sysctl `{key}`: {reason}")
            }
        }
    }
}

/// Non-fatal §7.2 coherence warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CoherenceWarning {
    /// `tcp_congestion_control = bbr` is configured without `default_qdisc = fq`.
    BbrWithoutFqQdisc {
        /// Configured qdisc, if any.
        configured_qdisc: Option<String>,
    },
    /// An `[h2.<name>]` static window (explicit or Hyper default) is smaller
    /// than `[network]` BDP, capping per-stream or per-connection throughput at
    /// the design envelope.
    H2WindowBelowBdp {
        /// `[h2.<name>]` section name.
        section: String,
        /// `"initial_stream_window"` or `"initial_connection_window"`.
        field: &'static str,
        /// Effective window size in bytes (for omitted defaults, the smallest
        /// Hyper 1.13 role default).
        window_bytes: u64,
        /// Design-envelope BDP in bytes.
        bdp_bytes: u64,
        /// `true` when the profile omitted the field and the check evaluated
        /// Hyper's built-in non-adaptive defaults.
        is_default: bool,
    },
    /// Worst-case HTTP/2 userspace buffering exceeds the configured memory
    /// budget.
    H2UserspaceMemoryExceedsBudget {
        /// `[h2.<name>]` section name.
        section: String,
        /// Expected concurrent connections.
        expected_connections: u64,
        /// Per-connection window in bytes.
        connection_window_bytes: u64,
        /// `expected_connections * connection_window_bytes`.
        worst_case_bytes: u64,
        /// Configured memory budget in bytes.
        budget_bytes: u64,
    },
    /// Profile configures `[quinn.*]` on a kernel older than 4.18 (no UDP GSO).
    UdpGsoUnsupported {
        /// Probed or target kernel version.
        kernel: Version,
    },
    /// Profile configures `[quinn.*]` on a kernel older than 5.0 (no UDP GRO).
    UdpGroUnsupported {
        /// Probed or target kernel version.
        kernel: Version,
    },
    /// Profile configures `[quinn.*]` and the target kernel version is unknown,
    /// so UDP GSO (≥ 4.18) / GRO (≥ 5.0) support could not be verified.
    UdpOffloadsKernelUnknown,
    /// Live host `rmem_max`/`wmem_max` is currently below the profile's socket
    /// requirement (informational when emitting `99-<svc>.conf`, hard error
    /// when `enforce_live_buffer_limits = true`).
    LiveHostBufferLimitBelowProfile {
        /// `[socket.<name>]` section name.
        section: String,
        /// `"recv_buffer"` or `"send_buffer"`.
        field: &'static str,
        /// Requested socket buffer bytes.
        requested_bytes: u64,
        /// Sysctl key.
        sysctl_key: &'static str,
        /// Live host value in bytes.
        live_max_bytes: u64,
    },
}

impl fmt::Display for CoherenceWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BbrWithoutFqQdisc { configured_qdisc } => write!(
                f,
                "tcp_congestion_control = bbr is configured without default_qdisc = fq (configured: {}); `fq` pacing is recommended for BBR",
                configured_qdisc.as_deref().unwrap_or("none")
            ),
            Self::H2WindowBelowBdp {
                section,
                field,
                window_bytes,
                bdp_bytes,
                is_default,
            } => {
                if *is_default {
                    let client_default = if *field == "initial_stream_window" {
                        HYPER_DEFAULT_CLIENT_STREAM_WINDOW_BYTES
                    } else {
                        HYPER_DEFAULT_CLIENT_CONN_WINDOW_BYTES
                    };
                    write!(
                        f,
                        "h2.{section}.{field} is omitted (Hyper defaults: {} server / {} client) and falls below design-envelope BDP {} ({bdp_bytes} B), capping throughput (note: h2 windows live in userspace and are intentionally not compared with tcp_rmem)",
                        ByteSize::from_bytes(*window_bytes),
                        ByteSize::from_bytes(client_default),
                        ByteSize::from_bytes(*bdp_bytes),
                    )
                } else {
                    write!(
                        f,
                        "h2.{section}.{field} = {} ({window_bytes} B) is below design-envelope BDP {} ({bdp_bytes} B) and will cap throughput (note: h2 windows live in userspace and are intentionally not compared with tcp_rmem)",
                        ByteSize::from_bytes(*window_bytes),
                        ByteSize::from_bytes(*bdp_bytes),
                    )
                }
            }
            Self::H2UserspaceMemoryExceedsBudget {
                section,
                expected_connections,
                connection_window_bytes,
                worst_case_bytes,
                budget_bytes,
            } => write!(
                f,
                "h2.{section} worst-case userspace buffering ({expected_connections} conns × {} = {}) exceeds configured budget {}",
                ByteSize::from_bytes(*connection_window_bytes),
                ByteSize::from_bytes(*worst_case_bytes),
                ByteSize::from_bytes(*budget_bytes),
            ),
            Self::UdpGsoUnsupported { kernel } => write!(
                f,
                "kernel {kernel} is older than 4.18 and does not support UDP GSO offloads used by quinn-udp"
            ),
            Self::UdpGroUnsupported { kernel } => write!(
                f,
                "kernel {kernel} is older than 5.0 and does not support UDP GRO offloads used by quinn-udp"
            ),
            Self::UdpOffloadsKernelUnknown => write!(
                f,
                "target kernel version is unknown; verify Linux >= 4.18 (UDP GSO) and >= 5.0 (UDP GRO) for quinn-udp offloads"
            ),
            Self::LiveHostBufferLimitBelowProfile {
                section,
                field,
                requested_bytes,
                sysctl_key,
                live_max_bytes,
            } => write!(
                f,
                "live host {sysctl_key} = {} ({live_max_bytes} B) is below socket.{section}.{field} = {} ({requested_bytes} B); install companion sysctl/99-<svc>.conf",
                ByteSize::from_bytes(*live_max_bytes),
                ByteSize::from_bytes(*requested_bytes),
            ),
        }
    }
}

/// Worst-case HTTP/2 userspace flow-control memory calculation (§7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct H2UserspaceBuffering {
    /// `[h2.<name>]` section name.
    pub section: String,
    /// Expected concurrent connections.
    pub expected_connections: u64,
    /// Effective worst-case per-connection window (bytes) used for budget
    /// checks. When `initial_connection_window` is omitted and `adaptive` is
    /// `false`, this uses the larger Hyper 1.13 client default (5 MiB) so
    /// outbound budget warnings cannot be missed.
    pub connection_window_bytes: u64,
    /// `expected_connections.saturating_mul(connection_window_bytes)`.
    pub worst_case_bytes: u64,
    /// Role-specific per-connection window for HTTP/2 servers (bytes).
    pub server_connection_window_bytes: u64,
    /// Role-specific per-connection window for HTTP/2 clients (bytes).
    pub client_connection_window_bytes: u64,
    /// Role-specific worst-case buffering for HTTP/2 servers (bytes).
    pub server_worst_case_bytes: u64,
    /// Role-specific worst-case buffering for HTTP/2 clients (bytes).
    pub client_worst_case_bytes: u64,
    /// `true` when `initial_connection_window` was explicitly set in the
    /// profile (not adaptive and not falling back to Hyper defaults).
    pub explicit_window: bool,
    /// `true` if `adaptive_window = true` (window grows dynamically up to
    /// hyper's adaptive cap rather than a fixed static ceiling).
    pub adaptive: bool,
}

/// Complete §7.2 coherence evaluation report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoherenceReport {
    /// Hard failures (non-empty means emit/check fails).
    pub errors: Vec<CoherenceError>,
    /// Advisory warnings.
    pub warnings: Vec<CoherenceWarning>,
    /// Worst-case HTTP/2 userspace buffering per `[h2.<name>]` section.
    pub h2_userspace_buffers: Vec<H2UserspaceBuffering>,
}

impl CoherenceReport {
    /// Return `true` when there are zero hard coherence errors.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Complete planned sysctls across all three tiers, Kubernetes buckets, and
/// coherence diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SysctlPlan {
    /// Service name.
    pub service: String,
    /// Target Kubernetes version used for bucket classification.
    pub k8s_version: K8sVersion,
    /// Target kernel version used for GSO/GRO & k8s checks, if known.
    pub target_kernel: Option<Version>,
    /// Target kernel base page size in bytes used for `net.ipv4.udp_mem`
    /// page conversion.
    pub page_size_bytes: u64,
    /// Design-envelope BDP in bytes, if `[network]` was configured.
    pub bdp_bytes: Option<u64>,
    /// Ordered planned sysctl entries across all tiers.
    pub entries: Vec<SysctlEntry>,
    /// Bucket 1: safe namespaced sysctls for default pod `securityContext`.
    pub k8s_safe_namespaced: Vec<SysctlEntry>,
    /// Bucket 2: unsafe namespaced sysctls requiring kubelet
    /// `allowedUnsafeSysctls`.
    pub k8s_unsafe_namespaced: Vec<SysctlEntry>,
    /// Bucket 3: non-namespaced host-only sysctls for node / DaemonSet config.
    pub k8s_host_only: Vec<SysctlEntry>,
    /// Optional rejected `busy_poll` note for `99-<svc>.conf` comments.
    pub busy_poll_rejected_reason: Option<String>,
    /// Optional searched-tier evidence summary comment.
    pub searched_evidence_comment: Option<String>,
    /// Coherence report (hard errors + warnings + H2 userspace buffering).
    pub coherence: CoherenceReport,
}

/// Rendered companion files produced by [`emit_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedSysctlBundle {
    /// Underlying structured plan.
    pub plan: SysctlPlan,
    /// Annotated `sysctl/99-<svc>.conf` content (`docs/design.md` §7.3).
    pub sysctl_conf: String,
    /// Default Kubernetes `k8s-sysctls.yaml` Pod `securityContext`
    /// strategic-merge patch containing ONLY Bucket 1 (`SafeNamespaced`)
    /// entries (with Bucket 2/3 clearly documented in trailing comments).
    pub k8s_sysctls_yaml: String,
    /// Opt-in Kubernetes `k8s-unsafe-sysctls.yaml` surfacing Bucket 2
    /// (`UnsafeNamespaced`) entries with kubelet `allowedUnsafeSysctls`, if any
    /// unsafe namespaced entries exist.
    pub k8s_unsafe_sysctls_yaml: Option<String>,
    /// Node-level / DaemonSet `k8s-node-sysctls.yaml` surfacing Bucket 3
    /// (`HostOnly`) entries, if any host-only entries exist.
    pub k8s_node_sysctls_yaml: Option<String>,
    /// Advisory `host-notes.md` covering NIC coalescing, RPS/XPS, IRQ affinity,
    /// UDP GSO/GRO, and live `tc qdisc replace` guidance.
    pub host_notes_md: String,
}

/// Validate a service identifier for safe use in `99-<svc>.conf` filenames and
/// Kubernetes `metadata.name` DNS-1123 labels.
pub fn validate_service_name(service: &str) -> Result<(), Error> {
    let bytes = service.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(Error::InvalidOption {
            field: "service".to_owned(),
            reason: format!(
                "service name `{service}` must be 1..=63 characters (Kubernetes DNS-1123 label)"
            ),
        });
    }
    let valid_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let valid_mid = |b: u8| valid_edge(b) || b == b'-';
    if !valid_edge(bytes[0])
        || !valid_edge(bytes[bytes.len() - 1])
        || !bytes.iter().copied().all(valid_mid)
    {
        return Err(Error::InvalidOption {
            field: "service".to_owned(),
            reason: format!(
                "service name `{service}` must match `[a-z0-9]([a-z0-9-]{{0,61}}[a-z0-9])?`"
            ),
        });
    }
    Ok(())
}

fn is_safe_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn round_up_socket_ceiling(bytes: u64) -> u64 {
    let clamped = bytes.max(MIN_DERIVED_SOCKET_MAX_BYTES);
    clamped.checked_next_power_of_two().unwrap_or(clamped)
}

fn round_up_mib(bytes: u64) -> u64 {
    const MIB: u64 = 1024 * 1024;
    let rem = bytes % MIB;
    if rem == 0 {
        bytes
    } else {
        bytes.saturating_add(MIB - rem)
    }
}

/// Build a [`SysctlPlan`] from a [`ResolvedProfile`] and [`SysctlEmitOptions`],
/// running all §7.2 coherence checks without aborting on coherence errors so
/// callers (such as `cargo tokio-tune check`) can inspect every finding.
pub fn plan_sysctls(
    resolved: &ResolvedProfile,
    options: &SysctlEmitOptions,
) -> Result<SysctlPlan, Error> {
    validate_service_name(&options.service)?;
    if options.expected_connections == 0 {
        return Err(Error::InvalidOption {
            field: "expected_connections".to_owned(),
            reason: "expected_connections must be at least 1".to_owned(),
        });
    }

    let page_size_bytes = options
        .target_page_size_bytes
        .or(options.host_caps.page_size_bytes)
        .unwrap_or(DEFAULT_PAGE_SIZE_BYTES);
    if !is_valid_page_size(page_size_bytes) {
        return Err(Error::InvalidOption {
            field: "target_page_size_bytes".to_owned(),
            reason: format!(
                "page size must be a power of two between {MIN_PAGE_SIZE_BYTES} and {MAX_PAGE_SIZE_BYTES} bytes, got {page_size_bytes}"
            ),
        });
    }

    let target_kernel = options
        .target_kernel
        .clone()
        .or_else(|| options.host_caps.kernel.clone())
        .or_else(|| resolved.host.kernel.clone());
    let bdp = resolved.network.map(|n| n.bdp_bytes());

    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut entries = Vec::new();
    let mut rmem_max: Option<u64> = None;
    let mut wmem_max: Option<u64> = None;

    if !options.keep_kernel_defaults {
        // ---------------- Tier 1: Derived ----------------
        let max_socket_recv = resolved
            .socket
            .values()
            .filter_map(|s| s.recv_buffer.as_ref().map(|e| e.value.effective))
            .max();
        let max_socket_send = resolved
            .socket
            .values()
            .filter_map(|s| s.send_buffer.as_ref().map(|e| e.value.effective))
            .max();

        rmem_max = options
            .derived_overrides
            .rmem_max
            .or_else(|| max_socket_recv.or(bdp).map(round_up_socket_ceiling));
        wmem_max = options
            .derived_overrides
            .wmem_max
            .or_else(|| max_socket_send.or(bdp).map(round_up_socket_ceiling));

        if let Some(rmem) = rmem_max {
            if rmem == 0 {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.core.rmem_max".to_owned(),
                    reason: "must be greater than zero".to_owned(),
                });
            }
            let mut comments = Vec::new();
            if let Some(req) = max_socket_recv {
                comments.push(format!(
                    "socket.*.recv_buffer max = {} ({req} B) -> needs rmem_max >= {} B",
                    ByteSize::from_bytes(req),
                    req
                ));
            } else if let Some(b) = bdp {
                comments.push(format!(
                    "derived from network BDP {} ({b} B)",
                    ByteSize::from_bytes(b)
                ));
            }
            entries.push(make_entry(
                "net.core.rmem_max",
                rmem.to_string(),
                SysctlTier::Derived,
                options.k8s_version,
                target_kernel.as_ref(),
                comments,
            ));
        }

        if let Some(wmem) = wmem_max {
            if wmem == 0 {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.core.wmem_max".to_owned(),
                    reason: "must be greater than zero".to_owned(),
                });
            }
            let mut comments = Vec::new();
            if let Some(req) = max_socket_send {
                comments.push(format!(
                    "socket.*.send_buffer max = {} ({req} B) -> needs wmem_max >= {} B",
                    ByteSize::from_bytes(req),
                    req
                ));
            }
            entries.push(make_entry(
                "net.core.wmem_max",
                wmem.to_string(),
                SysctlTier::Derived,
                options.k8s_version,
                target_kernel.as_ref(),
                comments,
            ));
        }

        // TCP autotuning ceilings ≈ 2 * bdp; explicitly NOT driven by userspace h2 windows (§7.1).
        let tcp_rmem = options.derived_overrides.tcp_rmem.or_else(|| {
            bdp.map(|b| {
                let target = round_up_mib(b.saturating_mul(2))
                    .clamp(MIN_DERIVED_TCP_RMEM_MAX_BYTES, MAX_DERIVED_TCP_MEM_BYTES);
                [4096, 131_072, target]
            })
        });
        let tcp_wmem = options.derived_overrides.tcp_wmem.or_else(|| {
            bdp.map(|b| {
                let target = round_up_mib(b.saturating_mul(2))
                    .clamp(MIN_DERIVED_TCP_WMEM_MAX_BYTES, MAX_DERIVED_TCP_MEM_BYTES);
                [4096, 16_384, target]
            })
        });

        if let Some([min, def, max]) = tcp_rmem {
            if min == 0 || !(min <= def && def <= max) {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.ipv4.tcp_rmem".to_owned(),
                    reason: format!("requires 0 < min <= default <= max, got `{min} {def} {max}`"),
                });
            }
            let mut comments = vec![
            "TCP autotuning ceiling ~= 2 * bdp (kernel buffer accounting includes skb overhead)."
                .to_owned(),
        ];
            if !resolved.h2.is_empty() {
                comments.push(
                "HTTP/2 windows live in userspace and intentionally do not raise tcp_rmem / tcp_wmem."
                    .to_owned(),
            );
            }
            entries.push(make_entry(
                "net.ipv4.tcp_rmem",
                format!("{min} {def} {max}"),
                SysctlTier::Derived,
                options.k8s_version,
                target_kernel.as_ref(),
                comments,
            ));
        }

        if let Some([min, def, max]) = tcp_wmem {
            if min == 0 || !(min <= def && def <= max) {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.ipv4.tcp_wmem".to_owned(),
                    reason: format!("requires 0 < min <= default <= max, got `{min} {def} {max}`"),
                });
            }
            entries.push(make_entry(
                "net.ipv4.tcp_wmem",
                format!("{min} {def} {max}"),
                SysctlTier::Derived,
                options.k8s_version,
                target_kernel.as_ref(),
                Vec::new(),
            ));
        }

        // UDP memory limits (in native kernel pages) when QUIC endpoints are configured.
        let udp_mem = options.derived_overrides.udp_mem.or_else(|| {
            if resolved.quinn.is_empty() {
                return None;
            }
            let per_conn_bytes = resolved
                .quinn
                .values()
                .map(|q| {
                    let rx = q
                        .receive_window
                        .as_ref()
                        .map_or(bdp.unwrap_or(1024 * 1024), |e| e.value.effective);
                    let tx = q
                        .send_window
                        .as_ref()
                        .map_or(bdp.unwrap_or(1024 * 1024), |e| e.value.effective);
                    rx.saturating_add(tx)
                })
                .max()
                .unwrap_or(2 * 1024 * 1024);
            let total_bytes = options
                .expected_connections
                .saturating_mul(per_conn_bytes)
                .max(MIN_DERIVED_UDP_MEM_MAX_BYTES);
            let max_pages = total_bytes.div_ceil(page_size_bytes);
            let pressure_pages = max_pages.div_ceil(2).max(1);
            let min_pages = max_pages.div_ceil(4).max(1);
            Some([min_pages, pressure_pages, max_pages])
        });

        if let Some([min, pressure, max]) = udp_mem {
            if min == 0 || !(min <= pressure && pressure <= max) {
                errors.push(CoherenceError::InvalidSysctlValue {
                key: "net.ipv4.udp_mem".to_owned(),
                reason: format!(
                    "requires 0 < min <= pressure <= max (in {} pages), got `{min} {pressure} {max}`",
                    ByteSize::from_bytes(page_size_bytes)
                ),
            });
            }
            entries.push(make_entry(
            "net.ipv4.udp_mem",
            format!("{min} {pressure} {max}"),
            SysctlTier::Derived,
            options.k8s_version,
            target_kernel.as_ref(),
            vec![format!(
                "UDP memory thresholds in {} ({page_size_bytes}-byte) pages for ~{} expected QUIC connections",
                ByteSize::from_bytes(page_size_bytes),
                options.expected_connections
            )],
        ));
        }

        let optmem_max = options.derived_overrides.optmem_max.or_else(|| {
            (!resolved.quinn.is_empty() || !resolved.socket.is_empty())
                .then_some(DEFAULT_DERIVED_OPTMEM_MAX_BYTES)
        });
        if let Some(optmem) = optmem_max {
            if optmem == 0 {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.core.optmem_max".to_owned(),
                    reason: "must be greater than zero".to_owned(),
                });
            }
            entries.push(make_entry(
                "net.core.optmem_max",
                optmem.to_string(),
                SysctlTier::Derived,
                options.k8s_version,
                target_kernel.as_ref(),
                vec!["ancillary cmsg/GSO buffer limit per socket".to_owned()],
            ));
        }

        // ---------------- Tier 2: Searched ----------------
        let searched = &options.searched;
        let mut verified_qdisc_name: Option<String> = None;

        if let Some(ref vq) = searched.default_qdisc {
            if !is_safe_token(&vq.qdisc) {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.core.default_qdisc".to_owned(),
                    reason: format!("unsafe qdisc token `{}`", vq.qdisc),
                });
            } else if !vq.verified_active || vq.observed_packets.is_none_or(|p| p == 0) {
                errors.push(CoherenceError::UnverifiedDefaultQdisc {
                    qdisc: vq.qdisc.clone(),
                    verified_active: vq.verified_active,
                    observed_packets: vq.observed_packets,
                });
            } else {
                let pkts = vq.observed_packets.unwrap_or(0);
                verified_qdisc_name = Some(vq.qdisc.clone());
                entries.push(make_entry(
                "net.core.default_qdisc",
                vq.qdisc.clone(),
                SysctlTier::Searched,
                options.k8s_version,
                target_kernel.as_ref(),
                vec![
                    format!(
                        "{} was attached explicitly to server egress in trials (verified active, {pkts} packets).",
                        vq.qdisc
                    ),
                    "default_qdisc only affects qdiscs created after it is set, and virtual devices (veth) ignore it."
                        .to_owned(),
                    format!(
                        "Apply before NIC init (sysctl.d + reboot) or run `tc qdisc replace dev <nic> root {}`.",
                        vq.qdisc
                    ),
                ],
            ));
            }
        }

        if let Some(ref cc) = searched.tcp_congestion_control {
            if !is_safe_token(cc) {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.ipv4.tcp_congestion_control".to_owned(),
                    reason: format!("unsafe congestion control token `{cc}`"),
                });
            } else {
                if let Some(ref avail) = options.host_caps.available_congestion_controls
                    && !avail.iter().any(|item| item == cc)
                {
                    errors.push(CoherenceError::MissingCongestionControl {
                        algorithm: cc.clone(),
                        available: avail.clone(),
                    });
                }
                if cc == "bbr" && verified_qdisc_name.as_deref() != Some("fq") {
                    warnings.push(CoherenceWarning::BbrWithoutFqQdisc {
                        configured_qdisc: verified_qdisc_name.clone(),
                    });
                }
                entries.push(make_entry(
                    "net.ipv4.tcp_congestion_control",
                    cc.clone(),
                    SysctlTier::Searched,
                    options.k8s_version,
                    target_kernel.as_ref(),
                    Vec::new(),
                ));
            }
        }

        if let Some(lowat) = searched.tcp_notsent_lowat {
            entries.push(make_entry(
            "net.ipv4.tcp_notsent_lowat",
            lowat.to_string(),
            SysctlTier::Searched,
            options.k8s_version,
            target_kernel.as_ref(),
            vec![
                "limits unsent data queued in socket -> keeps low-load latency neutral with large buffers"
                    .to_owned(),
            ],
        ));
        }

        if let Some(ssai) = searched.tcp_slow_start_after_idle {
            if ssai > 1 {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.ipv4.tcp_slow_start_after_idle".to_owned(),
                    reason: format!("expected 0 or 1, got {ssai}"),
                });
            } else {
                entries.push(make_entry(
                    "net.ipv4.tcp_slow_start_after_idle",
                    ssai.to_string(),
                    SysctlTier::Searched,
                    options.k8s_version,
                    target_kernel.as_ref(),
                    Vec::new(),
                ));
            }
        }

        if let Some(autocork) = searched.tcp_autocorking {
            if autocork > 1 {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.ipv4.tcp_autocorking".to_owned(),
                    reason: format!("expected 0 or 1, got {autocork}"),
                });
            } else {
                entries.push(make_entry(
                    "net.ipv4.tcp_autocorking",
                    autocork.to_string(),
                    SysctlTier::Searched,
                    options.k8s_version,
                    target_kernel.as_ref(),
                    Vec::new(),
                ));
            }
        }

        if let Some(bp) = searched.busy_poll {
            if bp > 0 && searched.cpu_guard_passed != Some(true) {
                errors.push(CoherenceError::BusyPollWithoutCpuGuard {
                    key: "net.core.busy_poll",
                    value: bp,
                    cpu_guard_passed: searched.cpu_guard_passed,
                });
            } else {
                entries.push(make_entry(
                    "net.core.busy_poll",
                    bp.to_string(),
                    SysctlTier::Searched,
                    options.k8s_version,
                    target_kernel.as_ref(),
                    Vec::new(),
                ));
            }
        }

        if let Some(br) = searched.busy_read {
            if br > 0 && searched.cpu_guard_passed != Some(true) {
                errors.push(CoherenceError::BusyPollWithoutCpuGuard {
                    key: "net.core.busy_read",
                    value: br,
                    cpu_guard_passed: searched.cpu_guard_passed,
                });
            } else {
                entries.push(make_entry(
                    "net.core.busy_read",
                    br.to_string(),
                    SysctlTier::Searched,
                    options.k8s_version,
                    target_kernel.as_ref(),
                    Vec::new(),
                ));
            }
        }

        if let Some(backlog) = searched.netdev_max_backlog {
            if backlog == 0 {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.core.netdev_max_backlog".to_owned(),
                    reason: "must be >= 1".to_owned(),
                });
            } else {
                entries.push(make_entry(
                    "net.core.netdev_max_backlog",
                    backlog.to_string(),
                    SysctlTier::Searched,
                    options.k8s_version,
                    target_kernel.as_ref(),
                    Vec::new(),
                ));
            }
        }

        if let Some(budget) = searched.netdev_budget {
            if budget == 0 {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.core.netdev_budget".to_owned(),
                    reason: "must be >= 1".to_owned(),
                });
            } else {
                entries.push(make_entry(
                    "net.core.netdev_budget",
                    budget.to_string(),
                    SysctlTier::Searched,
                    options.k8s_version,
                    target_kernel.as_ref(),
                    Vec::new(),
                ));
            }
        }

        // ---------------- Tier 3: Baseline ----------------
        let baseline = &options.baseline;
        if let Some(somaxconn) = baseline.somaxconn {
            if somaxconn == 0 {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.core.somaxconn".to_owned(),
                    reason: "must be >= 1".to_owned(),
                });
            } else {
                entries.push(make_entry(
                    "net.core.somaxconn",
                    somaxconn.to_string(),
                    SysctlTier::Baseline,
                    options.k8s_version,
                    target_kernel.as_ref(),
                    Vec::new(),
                ));
            }
        }

        if let Some(syn_backlog) = baseline.tcp_max_syn_backlog {
            if syn_backlog == 0 {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.ipv4.tcp_max_syn_backlog".to_owned(),
                    reason: "must be >= 1".to_owned(),
                });
            } else {
                entries.push(make_entry(
                    "net.ipv4.tcp_max_syn_backlog",
                    syn_backlog.to_string(),
                    SysctlTier::Baseline,
                    options.k8s_version,
                    target_kernel.as_ref(),
                    Vec::new(),
                ));
            }
        }

        if let Some((low, high)) = baseline.ip_local_port_range {
            if low < 1024 || low >= high {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.ipv4.ip_local_port_range".to_owned(),
                    reason: format!("requires 1024 <= low < high, got `{low} {high}`"),
                });
            } else {
                entries.push(make_entry(
                    "net.ipv4.ip_local_port_range",
                    format!("{low} {high}"),
                    SysctlTier::Baseline,
                    options.k8s_version,
                    target_kernel.as_ref(),
                    Vec::new(),
                ));
            }
        }

        if let Some(tfo) = baseline.tcp_fastopen {
            entries.push(make_entry(
                "net.ipv4.tcp_fastopen",
                tfo.to_string(),
                SysctlTier::Baseline,
                options.k8s_version,
                target_kernel.as_ref(),
                Vec::new(),
            ));
        }

        // Avoid duplicate key if searched already emitted netdev_max_backlog.
        if searched.netdev_max_backlog.is_none()
            && let Some(backlog) = baseline.netdev_max_backlog
        {
            if backlog == 0 {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.core.netdev_max_backlog".to_owned(),
                    reason: "must be >= 1".to_owned(),
                });
            } else {
                entries.push(make_entry(
                    "net.core.netdev_max_backlog",
                    backlog.to_string(),
                    SysctlTier::Baseline,
                    options.k8s_version,
                    target_kernel.as_ref(),
                    Vec::new(),
                ));
            }
        }

        if let Some(mtu_probing) = baseline.tcp_mtu_probing {
            if mtu_probing > 2 {
                errors.push(CoherenceError::InvalidSysctlValue {
                    key: "net.ipv4.tcp_mtu_probing".to_owned(),
                    reason: format!("expected 0, 1, or 2, got {mtu_probing}"),
                });
            } else {
                entries.push(make_entry(
                    "net.ipv4.tcp_mtu_probing",
                    mtu_probing.to_string(),
                    SysctlTier::Baseline,
                    options.k8s_version,
                    target_kernel.as_ref(),
                    Vec::new(),
                ));
            }
        }
    }

    // ---------------- §7.2 Cross-layer coherence checks ----------------

    // 1. Socket buffer limits vs planned and live host rmem_max / wmem_max.
    for (section, sock) in &resolved.socket {
        if let Some(ref recv) = sock.recv_buffer {
            let req = recv.value.effective;
            if let Some(planned_rmem) = rmem_max
                && req > planned_rmem
            {
                errors.push(CoherenceError::SocketBufferExceedsSysctlMax {
                    section: section.clone(),
                    field: "recv_buffer",
                    requested_bytes: req,
                    sysctl_key: "net.core.rmem_max",
                    sysctl_max_bytes: planned_rmem,
                    source: "planned",
                });
            }
            if let Some(live_rmem) = options.host_caps.live_rmem_max
                && req > live_rmem
            {
                if options.host_caps.enforce_live_buffer_limits {
                    errors.push(CoherenceError::SocketBufferExceedsSysctlMax {
                        section: section.clone(),
                        field: "recv_buffer",
                        requested_bytes: req,
                        sysctl_key: "net.core.rmem_max",
                        sysctl_max_bytes: live_rmem,
                        source: "live_host",
                    });
                } else {
                    warnings.push(CoherenceWarning::LiveHostBufferLimitBelowProfile {
                        section: section.clone(),
                        field: "recv_buffer",
                        requested_bytes: req,
                        sysctl_key: "net.core.rmem_max",
                        live_max_bytes: live_rmem,
                    });
                }
            }
        }

        if let Some(ref send) = sock.send_buffer {
            let req = send.value.effective;
            if let Some(planned_wmem) = wmem_max
                && req > planned_wmem
            {
                errors.push(CoherenceError::SocketBufferExceedsSysctlMax {
                    section: section.clone(),
                    field: "send_buffer",
                    requested_bytes: req,
                    sysctl_key: "net.core.wmem_max",
                    sysctl_max_bytes: planned_wmem,
                    source: "planned",
                });
            }
            if let Some(live_wmem) = options.host_caps.live_wmem_max
                && req > live_wmem
            {
                if options.host_caps.enforce_live_buffer_limits {
                    errors.push(CoherenceError::SocketBufferExceedsSysctlMax {
                        section: section.clone(),
                        field: "send_buffer",
                        requested_bytes: req,
                        sysctl_key: "net.core.wmem_max",
                        sysctl_max_bytes: live_wmem,
                        source: "live_host",
                    });
                } else {
                    warnings.push(CoherenceWarning::LiveHostBufferLimitBelowProfile {
                        section: section.clone(),
                        field: "send_buffer",
                        requested_bytes: req,
                        sysctl_key: "net.core.wmem_max",
                        live_max_bytes: live_wmem,
                    });
                }
            }
        }
    }

    // 2. HTTP/2 windows vs BDP warning + worst-case userspace buffering report.
    // Deliberately NEVER compare h2 windows with tcp_rmem.max (§7.2).
    let mut h2_userspace_buffers = Vec::new();
    for (section, h2) in &resolved.h2 {
        let adaptive = h2.adaptive_window == Some(true);
        if !adaptive && let Some(bdp_bytes) = bdp {
            let (stream_win, stream_is_default) = match h2.initial_stream_window {
                Some(ref sw) => (sw.value.effective, false),
                None => (HYPER_DEFAULT_SERVER_STREAM_WINDOW_BYTES, true),
            };
            if stream_win < bdp_bytes {
                warnings.push(CoherenceWarning::H2WindowBelowBdp {
                    section: section.clone(),
                    field: "initial_stream_window",
                    window_bytes: stream_win,
                    bdp_bytes,
                    is_default: stream_is_default,
                });
            }

            let (conn_win_for_bdp, conn_is_default) = match h2.initial_connection_window {
                Some(ref cw) => (cw.value.effective, false),
                None => (HYPER_DEFAULT_SERVER_CONN_WINDOW_BYTES, true),
            };
            if conn_win_for_bdp < bdp_bytes {
                warnings.push(CoherenceWarning::H2WindowBelowBdp {
                    section: section.clone(),
                    field: "initial_connection_window",
                    window_bytes: conn_win_for_bdp,
                    bdp_bytes,
                    is_default: conn_is_default,
                });
            }
        }

        // Report worst-case userspace buffering (expected_connections * connection_window).
        // When adaptive_window = true, hyper's adaptive ceiling can grow up to 16 MiB.
        // When initial_connection_window is omitted and non-adaptive, hyper 1.13 defaults
        // to 1 MiB for HTTP/2 servers and 5 MiB for HTTP/2 clients; use the larger client
        // default for the advertised worst case so outbound budget warnings are never missed,
        // while preserving both role-specific estimates.
        let (explicit_window, server_win, client_win) = if adaptive {
            (
                false,
                HYPER_ADAPTIVE_MAX_CONN_WINDOW_BYTES,
                HYPER_ADAPTIVE_MAX_CONN_WINDOW_BYTES,
            )
        } else if let Some(ref cw) = h2.initial_connection_window {
            (true, cw.value.effective, cw.value.effective)
        } else {
            (
                false,
                HYPER_DEFAULT_SERVER_CONN_WINDOW_BYTES,
                HYPER_DEFAULT_CLIENT_CONN_WINDOW_BYTES,
            )
        };
        let conn_win = server_win.max(client_win);
        let server_worst_case_bytes = options.expected_connections.saturating_mul(server_win);
        let client_worst_case_bytes = options.expected_connections.saturating_mul(client_win);
        let worst_case_bytes = options.expected_connections.saturating_mul(conn_win);
        if let Some(budget_bytes) = options.h2_memory_budget_bytes
            && worst_case_bytes > budget_bytes
        {
            warnings.push(CoherenceWarning::H2UserspaceMemoryExceedsBudget {
                section: section.clone(),
                expected_connections: options.expected_connections,
                connection_window_bytes: conn_win,
                worst_case_bytes,
                budget_bytes,
            });
        }
        h2_userspace_buffers.push(H2UserspaceBuffering {
            section: section.clone(),
            expected_connections: options.expected_connections,
            connection_window_bytes: conn_win,
            worst_case_bytes,
            server_connection_window_bytes: server_win,
            client_connection_window_bytes: client_win,
            server_worst_case_bytes,
            client_worst_case_bytes,
            explicit_window,
            adaptive,
        });
    }

    // 3. Kernel UDP GSO (>= 4.18) / GRO (>= 5.0) offload checks for Quinn profiles.
    if !resolved.quinn.is_empty() {
        match target_kernel.as_ref() {
            None => warnings.push(CoherenceWarning::UdpOffloadsKernelUnknown),
            Some(k) => {
                if (k.major, k.minor) < (4, 18) {
                    warnings.push(CoherenceWarning::UdpGsoUnsupported { kernel: k.clone() });
                }
                if (k.major, k.minor) < (5, 0) {
                    warnings.push(CoherenceWarning::UdpGroUnsupported { kernel: k.clone() });
                }
            }
        }
    }

    // Partition entries into the three Kubernetes buckets while preserving deterministic order.
    let mut k8s_safe_namespaced = Vec::new();
    let mut k8s_unsafe_namespaced = Vec::new();
    let mut k8s_host_only = Vec::new();
    for entry in &entries {
        match entry.k8s_bucket {
            K8sSysctlBucket::SafeNamespaced => k8s_safe_namespaced.push(entry.clone()),
            K8sSysctlBucket::UnsafeNamespaced => k8s_unsafe_namespaced.push(entry.clone()),
            K8sSysctlBucket::HostOnly => k8s_host_only.push(entry.clone()),
        }
    }

    // Sanity check: no duplicate sysctl keys across tiers.
    let mut seen = BTreeMap::new();
    for entry in &entries {
        if seen.insert(entry.key.clone(), entry.tier).is_some() {
            errors.push(CoherenceError::InvalidSysctlValue {
                key: entry.key.clone(),
                reason: "duplicate sysctl key generated across tiers".to_owned(),
            });
        }
    }

    Ok(SysctlPlan {
        service: options.service.clone(),
        k8s_version: options.k8s_version,
        target_kernel,
        page_size_bytes,
        bdp_bytes: bdp,
        entries,
        k8s_safe_namespaced,
        k8s_unsafe_namespaced,
        k8s_host_only,
        busy_poll_rejected_reason: options.searched.busy_poll_rejected_reason.clone(),
        searched_evidence_comment: options.searched.evidence_comment.clone(),
        coherence: CoherenceReport {
            errors,
            warnings,
            h2_userspace_buffers,
        },
    })
}

fn make_entry(
    key: &str,
    value: String,
    tier: SysctlTier,
    k8s_version: K8sVersion,
    kernel: Option<&Version>,
    comments: Vec<String>,
) -> SysctlEntry {
    SysctlEntry {
        key: key.to_owned(),
        value,
        tier,
        k8s_bucket: classify_k8s_sysctl(key, k8s_version, kernel),
        comments,
    }
}

/// Plan, enforce all §7.2 hard coherence checks (failing on any hard error),
/// and render all companion sysctl, Kubernetes, and host-notes artifacts.
pub fn emit_bundle(
    resolved: &ResolvedProfile,
    options: &SysctlEmitOptions,
) -> Result<EmittedSysctlBundle, Error> {
    let plan = plan_sysctls(resolved, options)?;
    if !plan.coherence.is_ok() {
        return Err(Error::CoherenceFailed {
            errors: plan.coherence.errors,
            warnings: plan.coherence.warnings,
        });
    }

    let sysctl_conf = render::render_sysctl_conf(resolved, &plan, options);
    let k8s_sysctls_yaml = render::render_k8s_sysctls_yaml(&plan);
    let k8s_unsafe_sysctls_yaml = render::render_k8s_unsafe_sysctls_yaml(&plan);
    let k8s_node_sysctls_yaml = render::render_k8s_node_sysctls_yaml(&plan);
    let host_notes_md = render::render_host_notes_md(resolved, &plan);

    Ok(EmittedSysctlBundle {
        plan,
        sysctl_conf,
        k8s_sysctls_yaml,
        k8s_unsafe_sysctls_yaml,
        k8s_node_sysctls_yaml,
        host_notes_md,
    })
}

/// Write an [`EmittedSysctlBundle`] into `out_dir`, creating `sysctl/` and
/// writing:
/// - `sysctl/99-<service>.conf`
/// - `k8s-sysctls.yaml`
/// - `k8s-unsafe-sysctls.yaml` (when unsafe namespaced sysctls exist)
/// - `k8s-node-sysctls.yaml` (when host-only sysctls exist)
/// - `host-notes.md`
///
/// Returns the list of written file paths.
pub fn write_bundle(bundle: &EmittedSysctlBundle, out_dir: &Path) -> Result<Vec<PathBuf>, Error> {
    let sysctl_dir = out_dir.join("sysctl");
    fs::create_dir_all(&sysctl_dir).map_err(|source| Error::Io {
        path: sysctl_dir.clone(),
        source,
    })?;

    let mut written = Vec::new();

    let conf_path = sysctl_dir.join(format!("99-{}.conf", bundle.plan.service));
    write_file(&conf_path, &bundle.sysctl_conf)?;
    written.push(conf_path);

    let k8s_path = out_dir.join("k8s-sysctls.yaml");
    write_file(&k8s_path, &bundle.k8s_sysctls_yaml)?;
    written.push(k8s_path);

    let unsafe_path = out_dir.join("k8s-unsafe-sysctls.yaml");
    if let Some(ref unsafe_yaml) = bundle.k8s_unsafe_sysctls_yaml {
        write_file(&unsafe_path, unsafe_yaml)?;
        written.push(unsafe_path);
    } else {
        remove_if_exists(&unsafe_path)?;
    }

    let node_path = out_dir.join("k8s-node-sysctls.yaml");
    if let Some(ref node_yaml) = bundle.k8s_node_sysctls_yaml {
        write_file(&node_path, node_yaml)?;
        written.push(node_path);
    } else {
        remove_if_exists(&node_path)?;
    }

    let notes_path = out_dir.join("host-notes.md");
    write_file(&notes_path, &bundle.host_notes_md)?;
    written.push(notes_path);

    Ok(written)
}

fn write_file(path: &Path, content: &str) -> Result<(), Error> {
    fs::write(path, content).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn remove_if_exists(path: &Path) -> Result<(), Error> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(Error::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}
