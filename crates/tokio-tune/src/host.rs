//! Host hardware and OS fingerprinting for `[[...when]]` rule matching and
//! host-class bucketing (`docs/design.md` §4.1, §9.2).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::{ByteSize, Error, HostMatch};

/// Detected (or fixture-constructed) host hardware and OS fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFingerprint {
    /// CPU vendor identifier (e.g. `"GenuineIntel"`, `"AuthenticAMD"`, `"ARM"`).
    pub cpu_vendor: Option<String>,
    /// CPU model name (e.g. `"AMD EPYC 7763 64-Core Processor"`, `"Neoverse-N2"`).
    pub cpu_model: Option<String>,
    /// CPU architecture (e.g. `"x86_64"`, `"aarch64"`).
    pub arch: String,
    /// Effective CPU count respecting process affinity and cgroup CPU limits (≥ 1).
    pub cpus: usize,
    /// L3 cache size, when reported by sysfs or `/proc/cpuinfo`.
    pub l3_cache: Option<ByteSize>,
    /// Normalized kernel version (`major.minor.patch`, distro suffixes stripped
    /// so semver requirements like `">=6.1"` match Ubuntu/AWS/Azure kernels).
    pub kernel: Option<Version>,
    /// Raw kernel release string (e.g. `"6.8.0-1018-azure"`), when available.
    pub kernel_release: Option<String>,
    /// Online NUMA node count, when reported by Linux sysfs.
    pub numa_nodes: Option<usize>,
}

impl HostFingerprint {
    /// Detect the current host's fingerprint.
    ///
    /// On Linux this inspects `/proc/cpuinfo`, `/proc/sys/kernel/osrelease`,
    /// `/sys/devices/system/cpu/*/cache`, `/sys/devices/system/node/online`,
    /// `/proc/thread-self/{status,cgroup,mountinfo}` (falling back to
    /// `/proc/self/*`), and `std::thread::available_parallelism`. On non-Linux
    /// platforms it returns architecture and `available_parallelism` with
    /// optional Linux-only fields left as `None`.
    #[must_use]
    pub fn detect() -> Self {
        let arch = std::env::consts::ARCH.to_owned();
        let affinity_cpus = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);

        #[cfg(target_os = "linux")]
        {
            Self::detect_from_sysroot(Path::new("/"), arch, affinity_cpus)
        }

        #[cfg(not(target_os = "linux"))]
        {
            Self {
                cpu_vendor: None,
                cpu_model: None,
                arch,
                cpus: affinity_cpus.max(1),
                l3_cache: None,
                kernel: None,
                kernel_release: None,
                numa_nodes: None,
            }
        }
    }

    /// Detect the current host's fingerprint as observed by a workload pinned to
    /// `allowed_cpus` (for example, via `taskset -c`).
    ///
    /// When `allowed_cpus` is empty this behaves identically to [`Self::detect`].
    /// On Linux, `allowed_cpus` replaces `/proc/self/status` `Cpus_allowed_list`
    /// before intersecting with cgroup cpuset/quota limits and online CPUs, so
    /// `cpus`, `cpu_vendor`, `cpu_model`, and `l3_cache` match what the pinned
    /// workload itself detects via [`Self::detect`].
    #[must_use]
    pub fn detect_for_cpus(allowed_cpus: &[usize]) -> Self {
        if allowed_cpus.is_empty() {
            return Self::detect();
        }
        let pinned: BTreeSet<u32> = allowed_cpus
            .iter()
            .filter_map(|&cpu| u32::try_from(cpu).ok())
            .collect();
        if pinned.is_empty() {
            return Self::detect();
        }
        let arch = std::env::consts::ARCH.to_owned();

        #[cfg(target_os = "linux")]
        {
            Self::detect_from_sysroot_with_allowed_cpus(
                Path::new("/"),
                arch,
                pinned.len(),
                Some(&pinned),
            )
        }

        #[cfg(not(target_os = "linux"))]
        {
            let host_cpus = std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1);
            Self {
                cpu_vendor: None,
                cpu_model: None,
                arch,
                cpus: host_cpus.min(pinned.len()).max(1),
                l3_cache: None,
                kernel: None,
                kernel_release: None,
                numa_nodes: None,
            }
        }
    }

    /// Detect a Linux host fingerprint from an arbitrary root directory
    /// containing `proc/` and `sys/` trees (used directly on Linux with `"/"`
    /// and in fixture tests on any OS).
    #[must_use]
    pub fn detect_from_sysroot(root: &Path, arch: impl Into<String>, affinity_cpus: usize) -> Self {
        Self::detect_from_sysroot_with_allowed_cpus(root, arch, affinity_cpus, None)
    }

    /// Detect a Linux host fingerprint from an arbitrary root directory,
    /// optionally overriding `/proc/self/status` `Cpus_allowed_list` with an
    /// explicit CPU affinity set `pinned_cpus` (such as `taskset -c`).
    #[must_use]
    pub fn detect_from_sysroot_with_allowed_cpus(
        root: &Path,
        arch: impl Into<String>,
        affinity_cpus: usize,
        pinned_cpus: Option<&BTreeSet<u32>>,
    ) -> Self {
        let arch = arch.into();
        let cgroup_info = detect_cgroup_cpu_info(root);
        let eligible_cpus =
            detect_eligible_cpus_with_override(root, cgroup_info.cpuset_cpus.as_ref(), pinned_cpus);

        let cpuinfo = fs::read_to_string(root.join("proc/cpuinfo")).ok();
        let parsed_cpu = cpuinfo
            .as_deref()
            .map(|raw| parse_cpuinfo(raw, eligible_cpus.as_ref()))
            .unwrap_or_default();

        let l3_cache = match read_sysfs_l3_cache(root, eligible_cpus.as_ref()) {
            SysfsL3Result::Found(sz) => Some(sz),
            SysfsL3Result::EnumeratedNoL3 => None,
            SysfsL3Result::Unavailable => parsed_cpu.cache_size_fallback,
        };

        let kernel_release = fs::read_to_string(root.join("proc/sys/kernel/osrelease"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let kernel = kernel_release.as_deref().and_then(parse_kernel_version);

        let numa_nodes = fs::read_to_string(root.join("sys/devices/system/node/online"))
            .ok()
            .and_then(|s| parse_linux_range_count(&s));

        let mut cpus = affinity_cpus.max(1);
        if let Some(ref allowed) = eligible_cpus
            && !allowed.is_empty()
        {
            cpus = cpus.min(allowed.len()).max(1);
        }
        if let Some(limit) = cgroup_info.cpu_limit {
            cpus = cpus.min(limit).max(1);
        }

        Self {
            cpu_vendor: parsed_cpu.vendor,
            cpu_model: parsed_cpu.model,
            arch,
            cpus,
            l3_cache,
            kernel,
            kernel_release,
            numa_nodes,
        }
    }

    /// Canonical lowercase kebab-case host-class identifier encoding
    /// `{vendor, model, vCPU, arch}` (`docs/design.md` §9.2), safe for
    /// filenames (e.g. `99-api-server.<class>.conf`) and JSONL bucketing.
    #[must_use]
    pub fn class_id(&self) -> String {
        let vendor = self
            .cpu_vendor
            .as_deref()
            .map(slugify)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
        let model = self
            .cpu_model
            .as_deref()
            .map(slugify)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
        let arch = slugify(&self.arch);
        let arch = if arch.is_empty() {
            "unknown".to_owned()
        } else {
            arch
        };
        format!("{vendor}-{model}-{arch}-{}vcpu", self.cpus)
    }

    /// Build a full-class [`HostMatch`] pinning `{cpu_vendor, cpu_model, arch, cpus}`
    /// (with `cpu_model` escaped as an anchored exact-match regex) for emitting
    /// confirmed per-class `[[...when]]` rules (`docs/design.md` §4.1, §9.2).
    ///
    /// Returns [`Error::Validation`] if any full-class identity field
    /// (`cpu_vendor`, `cpu_model`, `arch`, or `cpus >= 1`) is missing/empty, so
    /// an incomplete fingerprint can never silently widen a `when` rule via
    /// wildcard `None` fields.
    pub fn to_exact_match(&self) -> Result<HostMatch, Error> {
        let vendor = self
            .cpu_vendor
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Validation {
                field: "host.cpu_vendor".to_owned(),
                reason: "cannot build exact host class match without cpu_vendor".to_owned(),
            })?;
        let model = self
            .cpu_model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Validation {
                field: "host.cpu_model".to_owned(),
                reason: "cannot build exact host class match without cpu_model".to_owned(),
            })?;
        let arch = self.arch.trim();
        if arch.is_empty() {
            return Err(Error::Validation {
                field: "host.arch".to_owned(),
                reason: "cannot build exact host class match without arch".to_owned(),
            });
        }
        if self.cpus == 0 {
            return Err(Error::Validation {
                field: "host.cpus".to_owned(),
                reason: "cannot build exact host class match with cpus == 0".to_owned(),
            });
        }
        Ok(HostMatch {
            cpu_vendor: Some(vendor.to_owned()),
            cpu_model: Some(format!("^{}$", regex::escape(model))),
            arch: Some(arch.to_owned()),
            cpus: Some(self.cpus),
            l3_cache: None,
            kernel: None,
            numa_nodes: None,
        })
    }
}

/// Determine the set of logical CPU IDs the process is allowed to run on,
/// intersecting `/proc/self/status` `Cpus_allowed_list` (or an explicit
/// `pinned_cpus` override matching `taskset -c`), cgroup cpusets, and
/// `/sys/devices/system/cpu/online` when available.
fn detect_eligible_cpus_with_override(
    root: &Path,
    cgroup_cpuset: Option<&BTreeSet<u32>>,
    pinned_cpus: Option<&BTreeSet<u32>>,
) -> Option<BTreeSet<u32>> {
    let owned_status;
    let status_allowed = match pinned_cpus {
        Some(pinned) if !pinned.is_empty() => Some(pinned),
        _ => {
            owned_status = read_proc_status_allowed_cpus(root);
            owned_status.as_ref()
        }
    };
    let online_cpus = fs::read_to_string(root.join("sys/devices/system/cpu/online"))
        .ok()
        .and_then(|raw| parse_linux_range_set(&raw));

    let mut eligible: Option<BTreeSet<u32>> = None;
    for source in [status_allowed, cgroup_cpuset, online_cpus.as_ref()]
        .into_iter()
        .flatten()
    {
        eligible = Some(match eligible.take() {
            Some(existing) => existing.intersection(source).copied().collect(),
            None => source.clone(),
        });
    }
    eligible
}

/// Read a per-thread `/proc/thread-self/<leaf>` entry first (so CPU affinity,
/// threaded cgroup membership, and mount namespace match the calling thread,
/// consistent with `std::thread::available_parallelism`), falling back to
/// `/proc/self/<leaf>` when unavailable.
fn read_thread_or_self_proc(root: &Path, leaf: &str) -> Option<String> {
    fs::read_to_string(root.join("proc/thread-self").join(leaf))
        .ok()
        .or_else(|| fs::read_to_string(root.join("proc/self").join(leaf)).ok())
}

fn read_proc_status_allowed_cpus(root: &Path) -> Option<BTreeSet<u32>> {
    let status = read_thread_or_self_proc(root, "status")?;
    for line in status.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        if key.trim() == "Cpus_allowed_list" {
            return parse_linux_range_set(val);
        }
    }
    None
}

#[derive(Debug, Default)]
struct CpuInfoParsed {
    vendor: Option<String>,
    model: Option<String>,
    cache_size_fallback: Option<ByteSize>,
}

#[derive(Debug, Default)]
struct CpuRecord {
    processor: Option<u32>,
    vendor: Option<String>,
    model: Option<String>,
    cache_size: Option<ByteSize>,
    arm_implementer: Option<u64>,
    arm_part: Option<u64>,
}

impl CpuRecord {
    fn is_empty(&self) -> bool {
        self.processor.is_none()
            && self.vendor.is_none()
            && self.model.is_none()
            && self.cache_size.is_none()
            && self.arm_implementer.is_none()
            && self.arm_part.is_none()
    }

    fn resolved_vendor(&self) -> Option<String> {
        self.vendor
            .clone()
            .or_else(|| self.arm_implementer.map(arm_implementer_name))
    }

    fn resolved_model(&self) -> Option<String> {
        self.model.clone().or_else(|| {
            self.arm_implementer
                .zip(self.arm_part)
                .map(|(imp, part)| arm_part_name(imp, part))
        })
    }
}

fn parse_cpuinfo(contents: &str, eligible_cpus: Option<&BTreeSet<u32>>) -> CpuInfoParsed {
    let mut records: Vec<CpuRecord> = Vec::new();
    let mut current = CpuRecord::default();

    for line in contents.lines() {
        if line.trim().is_empty() {
            if !current.is_empty() {
                records.push(std::mem::take(&mut current));
            }
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }
        if key == "processor" {
            if !current.is_empty() {
                records.push(std::mem::take(&mut current));
            }
            current.processor = val.parse::<u32>().ok();
            continue;
        }
        match key.as_str() {
            "vendor_id" if current.vendor.is_none() => current.vendor = Some(val.to_owned()),
            "model name" if current.model.is_none() => current.model = Some(val.to_owned()),
            "cache size" if current.cache_size.is_none() => {
                current.cache_size = parse_cpuinfo_cache_size(val);
            }
            "cpu implementer" if current.arm_implementer.is_none() => {
                current.arm_implementer = parse_hex_u64(val);
            }
            "cpu part" if current.arm_part.is_none() => {
                current.arm_part = parse_hex_u64(val);
            }
            _ => {}
        }
    }
    if !current.is_empty() {
        records.push(current);
    }

    let eligible: Vec<&CpuRecord> = match eligible_cpus {
        Some(allowed) => records
            .iter()
            .filter(|rec| rec.processor.is_some_and(|id| allowed.contains(&id)))
            .collect(),
        None => records.iter().collect(),
    };

    if eligible.is_empty() {
        return CpuInfoParsed::default();
    }

    CpuInfoParsed {
        vendor: consensus(eligible.iter().map(|r| r.resolved_vendor())),
        model: consensus(eligible.iter().map(|r| r.resolved_model())),
        cache_size_fallback: consensus(eligible.iter().map(|r| r.cache_size)),
    }
}

/// Return `Some(v)` iff every eligible record reported `Some(v)` with the exact
/// same value; returns `None` if any record is missing the field or if eligible
/// cores disagree (e.g., an unpinned process spanning heterogeneous ARM cores).
fn consensus<T: Eq>(mut iter: impl Iterator<Item = Option<T>>) -> Option<T> {
    let first = iter.next()??;
    if iter.all(|item| item.as_ref() == Some(&first)) {
        Some(first)
    } else {
        None
    }
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    let stripped = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(stripped, 16).ok()
}

fn arm_implementer_name(imp: u64) -> String {
    match imp {
        0x41 => "ARM".to_owned(),
        0x42 => "Broadcom".to_owned(),
        0x43 => "Cavium".to_owned(),
        0x46 => "Fujitsu".to_owned(),
        0x4e => "NVIDIA".to_owned(),
        0x51 => "Qualcomm".to_owned(),
        0x61 => "Apple".to_owned(),
        0xc0 => "Ampere".to_owned(),
        other => format!("ARM-0x{other:02x}"),
    }
}

fn arm_part_name(imp: u64, part: u64) -> String {
    match (imp, part) {
        (0x41, 0xd03) => "Cortex-A53".to_owned(),
        (0x41, 0xd05) => "Cortex-A55".to_owned(),
        (0x41, 0xd0b) => "Cortex-A76".to_owned(),
        (0x41, 0xd0c) => "Neoverse-N1".to_owned(),
        (0x41, 0xd0d) => "Cortex-A77".to_owned(),
        (0x41, 0xd40) => "Neoverse-V1".to_owned(),
        (0x41, 0xd41) => "Cortex-A78".to_owned(),
        (0x41, 0xd44) => "Cortex-X1".to_owned(),
        (0x41, 0xd46) => "Cortex-A510".to_owned(),
        (0x41, 0xd47) => "Cortex-A710".to_owned(),
        (0x41, 0xd48) => "Cortex-X2".to_owned(),
        (0x41, 0xd49) => "Neoverse-N2".to_owned(),
        (0x41, 0xd4a) => "Neoverse-E1".to_owned(),
        (0x41, 0xd4f) => "Neoverse-V2".to_owned(),
        (0xc0, 0xac3) => "AmpereOne".to_owned(),
        (0xc0, 0xac4) => "AmpereOne-M".to_owned(),
        _ => format!("part-0x{part:03x}"),
    }
}

/// Parse `/proc/cpuinfo` `cache size` values such as `"46080 KB"` (Linux prints
/// KiB with `KB` in `/proc/cpuinfo`).
fn parse_cpuinfo_cache_size(val: &str) -> Option<ByteSize> {
    let mut parts = val.split_whitespace();
    let num: u64 = parts.next()?.parse().ok()?;
    let unit = parts.next().unwrap_or("B");
    let mult: u64 = match unit {
        "B" => 1,
        "K" | "KB" | "KiB" => 1_024,
        "M" | "MB" | "MiB" => 1_024 * 1_024,
        "G" | "GB" | "GiB" => 1_024 * 1_024 * 1_024,
        _ => return None,
    };
    num.checked_mul(mult).map(ByteSize::from_bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SysfsL3Result {
    /// Sysfs cache topology was enumerated for eligible CPUs and all agreed on
    /// this level-3 cache size.
    Found(ByteSize),
    /// Sysfs cache topology was enumerated for eligible CPUs, and either no
    /// level-3 cache exists (only L1/L2) or eligible CPUs disagreed on L3
    /// presence/size. Do not fall back to `/proc/cpuinfo` `cache size`.
    EnumeratedNoL3,
    /// Sysfs cache topology could not be enumerated for the eligible CPUs, so
    /// falling back to `/proc/cpuinfo` `cache size` is allowed.
    Unavailable,
}

/// Read L3 cache size from `/sys/devices/system/cpu/cpu*/cache/index*` across
/// the eligible CPUs.
fn read_sysfs_l3_cache(root: &Path, eligible_cpus: Option<&BTreeSet<u32>>) -> SysfsL3Result {
    let cpu_root = root.join("sys/devices/system/cpu");
    let Ok(entries) = fs::read_dir(&cpu_root) else {
        return SysfsL3Result::Unavailable;
    };
    let mut cpu_dirs: Vec<(u32, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(rest) = name_str.strip_prefix("cpu")
            && let Ok(idx) = rest.parse::<u32>()
            && eligible_cpus.is_none_or(|allowed| allowed.contains(&idx))
        {
            cpu_dirs.push((idx, entry.path()));
        }
    }
    cpu_dirs.sort_by_key(|(idx, _)| *idx);

    let mut enumerated_l3s: Vec<Option<ByteSize>> = Vec::new();

    for (_, cpu_dir) in cpu_dirs {
        let cache_dir = cpu_dir.join("cache");
        let Ok(indices) = fs::read_dir(&cache_dir) else {
            continue;
        };
        let mut index_paths: Vec<PathBuf> = indices
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("index"))
            })
            .collect();
        index_paths.sort();

        let mut saw_any_level = false;
        let mut saw_unreadable_l3 = false;
        let mut cpu_l3: Option<ByteSize> = None;

        for idx_dir in index_paths {
            let Some(level) = fs::read_to_string(idx_dir.join("level"))
                .ok()
                .and_then(|s| s.trim().parse::<u8>().ok())
            else {
                continue;
            };
            saw_any_level = true;
            if level == 3 {
                match fs::read_to_string(idx_dir.join("size"))
                    .ok()
                    .and_then(|s| parse_sysfs_cache_size(&s))
                {
                    Some(sz) => {
                        if let Some(prev) = cpu_l3
                            && prev != sz
                        {
                            saw_unreadable_l3 = true;
                        } else {
                            cpu_l3 = Some(sz);
                        }
                    }
                    None => {
                        saw_unreadable_l3 = true;
                    }
                }
            }
        }

        if saw_any_level && !saw_unreadable_l3 {
            enumerated_l3s.push(cpu_l3);
        }
    }

    if enumerated_l3s.is_empty() {
        return SysfsL3Result::Unavailable;
    }

    match consensus(enumerated_l3s.into_iter()) {
        Some(sz) => SysfsL3Result::Found(sz),
        None => SysfsL3Result::EnumeratedNoL3,
    }
}

/// Parse Linux sysfs cache size strings such as `"46080K"`, `"32M"`, `"1G"`.
fn parse_sysfs_cache_size(raw: &str) -> Option<ByteSize> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let num: u64 = s[..split].parse().ok()?;
    let mult: u64 = match s[split..].trim() {
        "" | "B" => 1,
        "K" | "KiB" => 1_024,
        "M" | "MiB" => 1_024 * 1_024,
        "G" | "GiB" => 1_024 * 1_024 * 1_024,
        _ => return None,
    };
    num.checked_mul(mult).map(ByteSize::from_bytes)
}

/// Parse a Linux kernel release string (e.g. `"6.8.0-1018-azure"`, `"6.18.57"`,
/// `"6.1"`) into a clean `semver::Version` without distro pre-release tags so
/// standard semver range requirements such as `">=6.1"` match as expected.
pub(crate) fn parse_kernel_version(release: &str) -> Option<Version> {
    let trimmed = release.trim();
    let numeric_prefix: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut parts = numeric_prefix
        .trim_end_matches('.')
        .split('.')
        .filter(|p| !p.is_empty());
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    let patch: u64 = match parts.next() {
        Some(p) => p.parse().ok()?,
        None => 0,
    };
    Some(Version::new(major, minor, patch))
}

/// Parse a Linux CPU/NUMA range-list string (e.g. `"0"`, `"0-3"`, `"0,2-3"`)
/// into the set of distinct indices, or `None` if malformed/empty.
pub(crate) fn parse_linux_range_set(raw: &str) -> Option<BTreeSet<u32>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut ids = BTreeSet::new();
    for part in trimmed.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        if let Some((a, b)) = part.split_once('-') {
            let start: u32 = a.trim().parse().ok()?;
            let end: u32 = b.trim().parse().ok()?;
            if end < start || end - start > 65_536 {
                return None;
            }
            for id in start..=end {
                ids.insert(id);
            }
        } else {
            let id: u32 = part.parse().ok()?;
            ids.insert(id);
        }
    }
    (!ids.is_empty()).then_some(ids)
}

/// Parse a Linux CPU/NUMA range-list string (e.g. `"0"`, `"0-3"`, `"0,2-3"`)
/// and return the count of distinct indices, or `None` if malformed/empty.
pub(crate) fn parse_linux_range_count(raw: &str) -> Option<usize> {
    parse_linux_range_set(raw).map(|ids| ids.len())
}

#[derive(Debug, Default)]
struct CgroupCpuInfo {
    cpu_limit: Option<usize>,
    cpuset_cpus: Option<BTreeSet<u32>>,
}

impl CgroupCpuInfo {
    fn record_limit(&mut self, candidate: usize) {
        let c = candidate.max(1);
        self.cpu_limit = Some(self.cpu_limit.map_or(c, |cur| cur.min(c)));
    }

    fn record_cpuset(&mut self, set: BTreeSet<u32>) {
        self.record_limit(set.len());
        self.cpuset_cpus = Some(match self.cpuset_cpus.take() {
            Some(existing) => existing.intersection(&set).copied().collect(),
            None => set,
        });
    }
}

/// Inspect Linux cgroup v2 (`cpu.max`, `cpuset.cpus.effective`) and cgroup v1
/// (`cpu.cfs_quota_us`/`cpu.cfs_period_us`, `cpuset.cpus`) hierarchies under
/// `root`, walking all ancestor cgroups up to the mount root and returning the
/// tightest positive CPU limit and effective cpuset found.
fn detect_cgroup_cpu_info(root: &Path) -> CgroupCpuInfo {
    let Some(cgroup_file) = read_thread_or_self_proc(root, "cgroup") else {
        return CgroupCpuInfo::default();
    };
    let mountinfo = read_thread_or_self_proc(root, "mountinfo");

    let mut info = CgroupCpuInfo::default();

    for line in cgroup_file.lines() {
        let mut fields = line.splitn(3, ':');
        let Some(hier) = fields.next() else {
            continue;
        };
        let Some(controllers) = fields.next() else {
            continue;
        };
        let Some(cg_path) = fields.next() else {
            continue;
        };

        if hier == "0" && controllers.is_empty() {
            // cgroup v2 unified hierarchy
            if let Some((mount_point, mount_root)) =
                find_cgroup2_mount(root, mountinfo.as_deref(), cg_path)
            {
                let rel = strip_mount_root(cg_path, &mount_root);
                for dir in walk_cgroup_ancestors(&mount_point, rel) {
                    if let Ok(raw) = fs::read_to_string(dir.join("cpu.max"))
                        && let Some(cpus) = parse_cgroup_v2_cpu_max(&raw)
                    {
                        info.record_limit(cpus);
                    }
                    if let Ok(raw) = fs::read_to_string(dir.join("cpuset.cpus.effective"))
                        && let Some(set) = parse_linux_range_set(&raw)
                    {
                        info.record_cpuset(set);
                    }
                }
            }
        } else {
            // cgroup v1 controllers
            let ctrl_list: Vec<&str> = controllers.split(',').collect();
            if ctrl_list.contains(&"cpu")
                && let Some((mount_point, mount_root)) =
                    find_cgroup1_mount(root, mountinfo.as_deref(), "cpu", cg_path)
            {
                let rel = strip_mount_root(cg_path, &mount_root);
                for dir in walk_cgroup_ancestors(&mount_point, rel) {
                    if let (Ok(q_raw), Ok(p_raw)) = (
                        fs::read_to_string(dir.join("cpu.cfs_quota_us")),
                        fs::read_to_string(dir.join("cpu.cfs_period_us")),
                    ) && let Some(cpus) = parse_cgroup_v1_quota(&q_raw, &p_raw)
                    {
                        info.record_limit(cpus);
                    }
                }
            }
            if ctrl_list.contains(&"cpuset")
                && let Some((mount_point, mount_root)) =
                    find_cgroup1_mount(root, mountinfo.as_deref(), "cpuset", cg_path)
            {
                let rel = strip_mount_root(cg_path, &mount_root);
                for dir in walk_cgroup_ancestors(&mount_point, rel) {
                    if let Ok(raw) = fs::read_to_string(dir.join("cpuset.cpus"))
                        && let Some(set) = parse_linux_range_set(&raw)
                    {
                        info.record_cpuset(set);
                    }
                }
            }
        }
    }

    info
}

fn find_cgroup2_mount(
    root: &Path,
    mountinfo: Option<&str>,
    cg_path: &str,
) -> Option<(PathBuf, String)> {
    if let Some(info) = mountinfo {
        for line in info.lines() {
            if let Some((mnt_root, mnt_point, fs_type, _opts)) = parse_mountinfo_line(line)
                && fs_type == "cgroup2"
                && mount_root_contains(&mnt_root, cg_path)
            {
                let full = join_under_root(root, &mnt_point);
                if full.exists() {
                    return Some((full, mnt_root));
                }
            }
        }
    }
    let default = root.join("sys/fs/cgroup");
    default.exists().then_some((default, "/".to_owned()))
}

fn find_cgroup1_mount(
    root: &Path,
    mountinfo: Option<&str>,
    controller: &str,
    cg_path: &str,
) -> Option<(PathBuf, String)> {
    if let Some(info) = mountinfo {
        for line in info.lines() {
            if let Some((mnt_root, mnt_point, fs_type, super_opts)) = parse_mountinfo_line(line)
                && fs_type == "cgroup"
                && super_opts.split(',').any(|opt| opt == controller)
                && mount_root_contains(&mnt_root, cg_path)
            {
                let full = join_under_root(root, &mnt_point);
                if full.exists() {
                    return Some((full, mnt_root));
                }
            }
        }
    }
    let default = root.join("sys/fs/cgroup").join(controller);
    default.exists().then_some((default, "/".to_owned()))
}

fn mount_root_contains(mount_root: &str, cg_path: &str) -> bool {
    let mr = mount_root.trim_end_matches('/');
    if mr.is_empty() {
        return true;
    }
    cg_path == mr
        || cg_path
            .strip_prefix(mr)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn parse_mountinfo_line(line: &str) -> Option<(String, String, String, String)> {
    let (before_sep, after_sep) = line.split_once(" - ")?;
    let pre: Vec<&str> = before_sep.split_whitespace().collect();
    if pre.len() < 5 {
        return None;
    }
    let post: Vec<&str> = after_sep.split_whitespace().collect();
    if post.len() < 3 {
        return None;
    }
    Some((
        unescape_mountinfo_field(pre[3]),
        unescape_mountinfo_field(pre[4]),
        post[0].to_owned(),
        post[2].to_owned(),
    ))
}

/// Decode Linux `proc_pid_mountinfo(5)` octal escapes (`\040`, `\011`, `\012`,
/// `\134`, etc.) emitted by kernel `mangle_path` on the root and mount-point
/// fields without double-unescaping escaped backslashes (e.g. `\134040` -> `\040`).
fn unescape_mountinfo_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && is_octal_digit(bytes[i + 1])
            && is_octal_digit(bytes[i + 2])
            && is_octal_digit(bytes[i + 3])
        {
            let val = u16::from(bytes[i + 1] - b'0') * 64
                + u16::from(bytes[i + 2] - b'0') * 8
                + u16::from(bytes[i + 3] - b'0');
            if let Ok(byte) = u8::try_from(val) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    match String::from_utf8(out) {
        Ok(s) => s,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    }
}

fn is_octal_digit(b: u8) -> bool {
    matches!(b, b'0'..=b'7')
}

fn join_under_root(root: &Path, abs_mount_point: &str) -> PathBuf {
    let stripped = abs_mount_point.trim_start_matches('/');
    if stripped.is_empty() {
        root.to_path_buf()
    } else {
        root.join(stripped)
    }
}

fn strip_mount_root<'a>(cg_path: &'a str, mount_root: &str) -> &'a str {
    let mr = mount_root.trim_end_matches('/');
    if !mr.is_empty() {
        if cg_path == mr {
            return "";
        }
        if let Some(rest) = cg_path.strip_prefix(mr)
            && rest.starts_with('/')
        {
            return rest.trim_start_matches('/');
        }
    }
    cg_path.trim_start_matches('/')
}

fn walk_cgroup_ancestors(mount_point: &Path, rel_path: &str) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut current = mount_point.to_path_buf();
    dirs.push(current.clone());
    for comp in Path::new(rel_path).components() {
        if let std::path::Component::Normal(seg) = comp {
            current.push(seg);
            dirs.push(current.clone());
        }
    }
    dirs.reverse();
    dirs
}

/// Parse cgroup v2 `cpu.max` (`"<quota> <period>"` or `"max <period>"`).
/// Rounds fractional CPU quotas up via `div_ceil`, matching Rust's
/// `std::thread::available_parallelism`.
fn parse_cgroup_v2_cpu_max(raw: &str) -> Option<usize> {
    let mut parts = raw.split_whitespace();
    let quota_str = parts.next()?;
    let period_str = parts.next()?;
    if quota_str == "max" {
        return None;
    }
    let quota: u64 = quota_str.parse().ok()?;
    let period: u64 = period_str.parse().ok()?;
    if quota == 0 || period == 0 {
        return None;
    }
    usize::try_from(quota.div_ceil(period))
        .ok()
        .map(|v| v.max(1))
}

/// Parse cgroup v1 `cpu.cfs_quota_us` and `cpu.cfs_period_us` (`-1` = unlimited).
fn parse_cgroup_v1_quota(quota_raw: &str, period_raw: &str) -> Option<usize> {
    let quota: i64 = quota_raw.trim().parse().ok()?;
    let period: i64 = period_raw.trim().parse().ok()?;
    if quota <= 0 || period <= 0 {
        return None;
    }
    let q = u64::try_from(quota).ok()?;
    let p = u64::try_from(period).ok()?;
    usize::try_from(q.div_ceil(p)).ok().map(|v| v.max(1))
}

fn slugify(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_dash = true;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}
