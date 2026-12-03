//! Multi-core topology search (`worker_threads` relative-to-host ratios,
//! separate I/O vs compute runtimes, `quinn.*.endpoints > 1`), explicit
//! `SO_REUSEPORT` connection-migration safety guards, and optional eBPF
//! `BPF_PROG_TYPE_SK_REUSEPORT` QUIC CID-steering verification & advisory
//! notes (`docs/design.md` §5, §9.5; Phase 6 / P6.2).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::Duration;

use semver::Version;
use serde::{Deserialize, Serialize};
use tokio_tune::{Bounds, CountExpr, EvalContext, Profile};

use crate::harness_config::{
    EbpfCidRoutingMode, KnobValue, TopologyConfig, WorkloadDriver, WorkloadSpec,
};
use crate::provider::{CommandRunner, ExecRequest, ProviderError};

/// Minimum Linux kernel version supporting `BPF_PROG_TYPE_SK_REUSEPORT` for
/// eBPF QUIC Connection-ID (CID) steering.
pub const MIN_EBPF_SK_REUSEPORT_KERNEL: Version = Version::new(4, 19, 0);

// ============================================================================
// Relative-to-host topology search helpers & multi-vCPU scaling evaluation
// ============================================================================

/// Paired relative-to-host `worker_threads` split between a dedicated I/O
/// Tokio runtime and a dedicated compute Tokio runtime (§5, §9.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSplitRatio {
    /// Human-readable label (e.g. `"25_io_75_compute"`).
    pub label: String,
    /// Relative `CountExpr` for the I/O runtime (e.g. `"cgroup / 4"`).
    pub io_worker_threads: String,
    /// Relative `CountExpr` for the compute runtime (e.g. `"cgroup * 3 / 4"`).
    pub compute_worker_threads: String,
}

/// Curated relative-to-host `worker_threads` ratio candidates for single-runtime
/// multi-core topology search (`[space.tokio.main].worker_threads`, §5).
#[must_use]
pub fn default_worker_thread_ratio_candidates() -> Vec<KnobValue> {
    vec![
        KnobValue::String("cgroup / 2".to_owned()),
        KnobValue::String("cgroup * 3 / 4".to_owned()),
        KnobValue::String("cgroup - 1".to_owned()),
        KnobValue::String("cgroup".to_owned()),
    ]
}

/// Curated relative-to-host I/O vs compute split candidates for multi-runtime
/// multi-core topology search (§5, §9.5).
#[must_use]
pub fn default_io_compute_split_candidates() -> Vec<RuntimeSplitRatio> {
    vec![
        RuntimeSplitRatio {
            label: "25_io_75_compute".to_owned(),
            io_worker_threads: "cgroup / 4".to_owned(),
            compute_worker_threads: "cgroup * 3 / 4".to_owned(),
        },
        RuntimeSplitRatio {
            label: "33_io_67_compute".to_owned(),
            io_worker_threads: "cgroup / 3".to_owned(),
            compute_worker_threads: "cgroup * 2 / 3".to_owned(),
        },
        RuntimeSplitRatio {
            label: "50_io_50_compute".to_owned(),
            io_worker_threads: "cgroup / 2".to_owned(),
            compute_worker_threads: "cgroup / 2".to_owned(),
        },
    ]
}

/// Evaluated worker-thread allocation for one host vCPU count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyHostScalingRow {
    /// Target host logical vCPU (`cgroup`) count.
    pub host_vcpus: usize,
    /// Effective resolved `worker_threads` per runtime section (`runtime_name -> threads`).
    pub runtime_threads: BTreeMap<String, usize>,
    /// Sum of resolved `worker_threads` across all runtime sections.
    pub total_worker_threads: usize,
    /// `true` iff `total_worker_threads > host_vcpus`.
    pub overcommitted: bool,
}

/// Relative-to-host scaling report across multiple target vCPU counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyScalingReport {
    /// Per-host vCPU count scaling evaluations.
    pub rows: Vec<TopologyHostScalingRow>,
    /// Runtime sections that used fixed absolute integers instead of relative
    /// `cgroup` expressions (portability caveat across host sizes).
    pub fixed_absolute_runtimes: Vec<String>,
    /// Warnings (e.g. overcommit across separate I/O + compute runtimes or fixed thread counts).
    pub warnings: Vec<String>,
}

/// Evaluate all `tokio.<rt>.worker_threads` knobs in `knobs` across a list of
/// target host vCPU counts (e.g. `&[4, 8, 16, 32, 64]`) to verify clean
/// relative-to-host scaling and detect multi-runtime overcommit.
pub fn evaluate_topology_scaling(
    knobs: &BTreeMap<String, KnobValue>,
    vcpu_counts: &[usize],
    allow_overcommit: bool,
) -> Result<TopologyScalingReport, ProviderError> {
    let mut parsed_exprs: BTreeMap<String, (CountExpr, bool)> = BTreeMap::new();
    let mut fixed_absolute_runtimes = Vec::new();

    for (key, val) in knobs {
        let Some(rest) = key.strip_prefix("tokio.") else {
            continue;
        };
        let Some((rt_name, leaf)) = rest.split_once('.') else {
            continue;
        };
        if leaf != "worker_threads" {
            continue;
        }
        let (expr, is_fixed_abs) = match val {
            KnobValue::Int(n) if *n >= 1 => (CountExpr::from_u64(*n as u64), true),
            KnobValue::String(s) => {
                let parsed: CountExpr = s.parse().map_err(|e| ProviderError::InvalidInput {
                    field: key.clone(),
                    reason: format!("invalid worker_threads expression `{s}`: {e}"),
                })?;
                let is_abs = !s.contains("cgroup");
                (parsed, is_abs)
            }
            other => {
                return Err(ProviderError::InvalidInput {
                    field: key.clone(),
                    reason: format!("invalid worker_threads value `{other:?}`"),
                });
            }
        };
        if is_fixed_abs {
            fixed_absolute_runtimes.push(rt_name.to_owned());
        }
        parsed_exprs.insert(rt_name.to_owned(), (expr, is_fixed_abs));
    }

    let mut rows = Vec::with_capacity(vcpu_counts.len());
    let mut warnings = Vec::new();

    for &vcpus in vcpu_counts {
        if vcpus == 0 {
            return Err(ProviderError::InvalidInput {
                field: "vcpu_counts".to_owned(),
                reason: "host vCPU count must be >= 1".to_owned(),
            });
        }
        let ctx = EvalContext {
            cgroup: vcpus,
            bdp: None,
        };
        let mut runtime_threads = BTreeMap::new();
        let mut total = 0usize;
        for (rt_name, (expr, _)) in &parsed_exprs {
            let eval = expr.evaluate(&ctx, Bounds::WORKER_THREADS).map_err(|e| {
                ProviderError::InvalidInput {
                    field: format!("tokio.{rt_name}.worker_threads"),
                    reason: e.to_string(),
                }
            })?;
            let eff = eval.effective as usize;
            runtime_threads.insert(rt_name.clone(), eff);
            total = total.saturating_add(eff);
        }
        let overcommitted = total > vcpus;
        if overcommitted && !allow_overcommit && parsed_exprs.len() > 1 {
            warnings.push(format!(
                "multi-runtime worker_threads sum to {total} on a {vcpus}-vCPU host (exceeds cgroup vCPUs; consider lowering split ratios or enabling allow_overcommit_runtimes)"
            ));
        }
        rows.push(TopologyHostScalingRow {
            host_vcpus: vcpus,
            runtime_threads,
            total_worker_threads: total,
            overcommitted,
        });
    }

    if !fixed_absolute_runtimes.is_empty() {
        warnings.push(format!(
            "runtime(s) [{}] specify fixed integer `worker_threads` rather than a relative `cgroup` expression; topology will not scale automatically across host sizes (§5)",
            fixed_absolute_runtimes.join(", ")
        ));
    }

    Ok(TopologyScalingReport {
        rows,
        fixed_absolute_runtimes,
        warnings,
    })
}

// ============================================================================
// eBPF `BPF_PROG_TYPE_SK_REUSEPORT` CID-steering probe & SO_REUSEPORT guard
// ============================================================================

/// Outcome of probing Linux for an attached `sk_reuseport` eBPF CID-steering program
/// tied to the candidate UDP listener's `SO_REUSEPORT` group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EbpfCidStatus {
    /// Confirmed BOTH a matching `BPF_PROG_TYPE_SK_REUSEPORT` program AND
    /// listener-specific evidence tying that exact program to the candidate
    /// listener's UDP `SO_REUSEPORT` socket group.
    VerifiedAttached,
    /// A matching `sk_reuseport` program is loaded host-wide (for example on
    /// another service), but no evidence ties it to the candidate listener's
    /// `SO_REUSEPORT` group. Never satisfies the multi-endpoint safety guard.
    LoadedUnbound,
    /// Inspection ran cleanly and no matching `sk_reuseport` program was found.
    NotAttached,
    /// Could not verify group-specific `SO_ATTACH_REUSEPORT_EBPF` attachment
    /// (stock Linux `ss`/`INET_DIAG` and `bpftool` do not expose
    /// `sk_reuseport_cb->prog` group attachment, missing `bpftool`/`ss`,
    /// insufficient privileges, parse error, or non-Linux).
    Unavailable,
}

/// Result of inspecting eBPF `sk_reuseport` attachment on a candidate listener
/// (or across multiple distinct multi-endpoint QUIC listeners in one trial).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfCidProbeResult {
    /// Verification status.
    pub status: EbpfCidStatus,
    /// Matched BPF program name (when found via `bpftool`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_name: Option<String>,
    /// Matched BPF program numeric ID (when found via `bpftool`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_id: Option<u64>,
    /// Candidate UDP listener bind address (`ip:port`) inspected for attachment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listener_addr: Option<String>,
    /// Reuseport group identifier carrying group-specific attachment proof tying
    /// the candidate listener sockets to `program_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuseport_group_id: Option<String>,
    /// Number of candidate UDP listener sockets observed in the verified reuseport group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listener_socket_count: Option<usize>,
    /// Optional `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` map ID observed containing
    /// the listener's socket cookies (supporting evidence only; never sufficient
    /// for [`EbpfCidStatus::VerifiedAttached`] without group-specific attachment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supporting_sockarray_map_id: Option<u64>,
    /// Per-listener probe results when a trial inspects multiple distinct QUIC
    /// listener ports (all required multi-endpoint listeners must pass).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listener_probes: Vec<EbpfCidProbeResult>,
    /// Diagnostic explanation.
    pub details: String,
}

impl EbpfCidProbeResult {
    /// Return the individual per-listener probe results carried by this record
    /// (`&self.listener_probes` when populated, or a 1-element slice of `self`).
    #[must_use]
    pub fn per_listener_results(&self) -> &[EbpfCidProbeResult] {
        if self.listener_probes.is_empty() {
            std::slice::from_ref(self)
        } else {
            &self.listener_probes
        }
    }

    /// Return `true` iff this probe carries complete listener-specific proof
    /// tying a matching `sk_reuseport` BPF program to the candidate listener's
    /// reuseport group (and, when multi-listener `listener_probes` are present,
    /// every embedded listener probe passes as well).
    #[must_use]
    pub fn has_listener_verified_proof(&self, expected_program: Option<&str>) -> bool {
        if self.status != EbpfCidStatus::VerifiedAttached {
            return false;
        }
        if !self.listener_probes.is_empty()
            && !self
                .listener_probes
                .iter()
                .all(|p| p.has_listener_verified_proof(expected_program))
        {
            return false;
        }
        if self.program_id.is_none()
            || !self
                .listener_addr
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || !self
                .reuseport_group_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || !self.listener_socket_count.is_some_and(|n| n >= 1)
        {
            return false;
        }
        if let Some(want) = expected_program_leaf(expected_program) {
            self.program_name
                .as_deref()
                .is_some_and(|name| name.contains(want))
        } else {
            true
        }
    }
}

/// One distinct multi-endpoint QUIC UDP listener requiring verified
/// listener-specific `BPF_PROG_TYPE_SK_REUSEPORT` attachment evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredQuicListener {
    /// Listener bind address / target (e.g. `"10.200.2.2:4433"` or `"0.0.0.0:4433"`).
    pub bind_addr: String,
    /// Minimum number of reuseport UDP sockets expected on this listener (`>= 1`).
    pub min_endpoints: usize,
}

/// Resolve all distinct QUIC UDP listeners from `workloads` that require eBPF
/// CID-steering evidence given per-section Quinn endpoint counts.
///
/// - Deduplicates workloads pointing at the same normalized `(host, port)`,
///   taking the maximum required `endpoints` count for that listener.
/// - When a Quinn workload's `name` matches a key in `quinn_endpoints_by_section`,
///   uses that exact section's endpoint count (so an explicitly single-endpoint
///   section `endpoints = 1` does not require multi-endpoint steering).
/// - Otherwise conservatively applies `max(quinn_endpoints_by_section)` so any
///   distinct QUIC listener port cannot bypass multi-endpoint verification.
#[must_use]
pub fn resolve_required_quic_listeners(
    workloads: &[WorkloadSpec],
    default_host: &str,
    quinn_endpoints_by_section: &BTreeMap<String, usize>,
    include_single_endpoint_when_verified: bool,
) -> Vec<RequiredQuicListener> {
    let global_max = quinn_endpoints_by_section
        .values()
        .copied()
        .max()
        .unwrap_or(1);

    let mut out: Vec<RequiredQuicListener> = Vec::new();
    let mut index_by_key: BTreeMap<String, usize> = BTreeMap::new();

    for wl in workloads
        .iter()
        .filter(|w| w.driver == WorkloadDriver::Quinn)
    {
        let wl_ep = quinn_endpoints_by_section
            .get(&wl.name)
            .copied()
            .unwrap_or(global_max);
        let required = wl_ep > 1 || (include_single_endpoint_when_verified && global_max <= 1);
        if !required {
            continue;
        }
        let bind_addr = wl
            .target
            .clone()
            .unwrap_or_else(|| format!("{default_host}:4433"));
        let canonical_key = match split_host_port(&bind_addr) {
            Some((h, p)) => format!("{h}:{p}"),
            None => bind_addr.trim().to_ascii_lowercase(),
        };
        if let Some(&idx) = index_by_key.get(&canonical_key) {
            out[idx].min_endpoints = out[idx].min_endpoints.max(wl_ep.max(1));
        } else {
            index_by_key.insert(canonical_key, out.len());
            out.push(RequiredQuicListener {
                bind_addr,
                min_endpoints: wl_ep.max(1),
            });
        }
    }

    out
}

/// Candidate UDP listener identity used to verify that a `sk_reuseport` eBPF
/// program is attached specifically to the candidate service's reuseport group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerReuseportTarget {
    /// Candidate UDP bind address (`"10.200.2.2:4433"`, `"0.0.0.0:4433"`, `"[::]:4433"`).
    pub bind_addr: String,
    /// Optional candidate server PID; when `Some`, matched sockets must belong to this PID.
    pub server_pid: Option<u32>,
}

/// Parsed `BPF_PROG_TYPE_SK_REUSEPORT` entry from `bpftool prog list --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSkReuseportProg {
    /// Kernel BPF program ID.
    pub id: u64,
    /// BPF program name.
    pub name: String,
    /// Referenced BPF map IDs (e.g. `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` maps).
    pub map_ids: Vec<u64>,
    /// Optional PIDs holding references to the program (reported by newer `bpftool`).
    pub pids: Vec<u32>,
}

/// Parsed UDP listening socket entry from stock iproute2 `ss -u -l -n -p -e`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpListenerSocket {
    /// Local address and port (`ip:port`, `[ipv6]:port`, or `*:port`).
    pub local_addr: String,
    /// Listening UDP port.
    pub port: u16,
    /// Owning process PIDs reported in `users:(("...",pid=...,fd=...))`.
    pub pids: Vec<u32>,
    /// Owning UID (`uid:...`), when reported by `udp_diag`.
    pub uid: Option<u32>,
    /// Socket inode (`ino:...`), when reported by `udp_diag`.
    pub inode: Option<u64>,
    /// Kernel socket cookie (`sk:<hex>`), when reported by `udp_diag`.
    pub socket_cookie: Option<u64>,
    /// Socket cgroup path (`cgroup:...`), when reported by `udp_diag`.
    pub cgroup: Option<String>,
}

fn expected_program_leaf(expected_program: Option<&str>) -> Option<&str> {
    expected_program
        .map(|s| s.rsplit('/').next().unwrap_or(s).trim())
        .filter(|s| !s.is_empty())
}

/// Parse `bpftool prog list --json` output into matching loaded
/// `BPF_PROG_TYPE_SK_REUSEPORT` programs.
pub fn parse_bpftool_sk_reuseport_progs(
    stdout: &str,
    expected_program: Option<&str>,
) -> Result<Vec<LoadedSkReuseportProg>, String> {
    let val: serde_json::Value = serde_json::from_str(stdout)
        .map_err(|e| format!("failed to parse `bpftool prog list --json`: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| "`bpftool prog list --json` output was not a JSON array".to_owned())?;

    let expected_leaf = expected_program_leaf(expected_program);
    let mut matches = Vec::new();
    for item in arr {
        let ptype = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !ptype.eq_ignore_ascii_case("sk_reuseport") {
            continue;
        }
        let Some(id) = item.get("id").and_then(serde_json::Value::as_u64) else {
            continue;
        };
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("sk_reuseport")
            .to_owned();
        if let Some(want) = expected_leaf
            && !name.contains(want)
        {
            continue;
        }
        let map_ids = item
            .get("map_ids")
            .and_then(serde_json::Value::as_array)
            .map(|ids| {
                ids.iter()
                    .filter_map(serde_json::Value::as_u64)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let pids = item
            .get("pids")
            .and_then(serde_json::Value::as_array)
            .map(|ps| {
                ps.iter()
                    .filter_map(|p| {
                        p.get("pid")
                            .and_then(serde_json::Value::as_u64)
                            .and_then(|v| u32::try_from(v).ok())
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        matches.push(LoadedSkReuseportProg {
            id,
            name,
            map_ids,
            pids,
        });
    }
    Ok(matches)
}

/// Parse host-wide `bpftool prog list --json` output looking for a
/// `sk_reuseport` eBPF program (optionally filtered by `expected_program`).
///
/// Because a host-wide listing cannot prove that the program is attached to the
/// candidate listener's `SO_REUSEPORT` group (another service on the host could
/// own it), a match here returns [`EbpfCidStatus::LoadedUnbound`], **never**
/// [`EbpfCidStatus::VerifiedAttached`]. Use [`verify_listener_ebpf_cid_steering`]
/// or [`probe_ebpf_cid_steering`] to establish listener-specific proof.
#[must_use]
pub fn parse_bpftool_reuseport_json(
    stdout: &str,
    expected_program: Option<&str>,
) -> EbpfCidProbeResult {
    let progs = match parse_bpftool_sk_reuseport_progs(stdout, expected_program) {
        Ok(p) => p,
        Err(details) => {
            return EbpfCidProbeResult {
                status: EbpfCidStatus::Unavailable,
                program_name: None,
                program_id: None,
                listener_addr: None,
                reuseport_group_id: None,
                listener_socket_count: None,
                supporting_sockarray_map_id: None,
                listener_probes: Vec::new(),
                details,
            };
        }
    };

    if let Some(first) = progs.first() {
        return EbpfCidProbeResult {
            status: EbpfCidStatus::LoadedUnbound,
            program_name: Some(first.name.clone()),
            program_id: Some(first.id),
            listener_addr: None,
            reuseport_group_id: None,
            listener_socket_count: None,
            supporting_sockarray_map_id: None,
            listener_probes: Vec::new(),
            details: format!(
                "found host-wide BPF_PROG_TYPE_SK_REUSEPORT program `{}` (id {}), but host-wide `bpftool prog list` alone does not tie it to the candidate listener's reuseport group",
                first.name, first.id
            ),
        };
    }

    let expected_leaf = expected_program_leaf(expected_program);
    EbpfCidProbeResult {
        status: EbpfCidStatus::NotAttached,
        program_name: None,
        program_id: None,
        listener_addr: None,
        reuseport_group_id: None,
        listener_socket_count: None,
        supporting_sockarray_map_id: None,
        listener_probes: Vec::new(),
        details: match expected_leaf {
            Some(want) => {
                format!("no loaded `sk_reuseport` eBPF program matching `{want}` found via bpftool")
            }
            None => "no loaded `sk_reuseport` eBPF program found via bpftool".to_owned(),
        },
    }
}

/// Parse socket cookies from `bpftool map dump id <map_id> --json` output for a
/// `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` map.
///
/// Supports both integer `value` / `formatted.value` representations and
/// little-endian hex byte-array values (`["0x2b", "0x1a", ...]`).
pub fn parse_bpftool_sockarray_cookies(stdout: &str) -> Result<BTreeSet<u64>, String> {
    let val: serde_json::Value = serde_json::from_str(stdout)
        .map_err(|e| format!("failed to parse `bpftool map dump --json`: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| "`bpftool map dump --json` output was not a JSON array".to_owned())?;
    let mut cookies = BTreeSet::new();
    for entry in arr {
        if let Some(v) = entry
            .get("formatted")
            .and_then(|f| f.get("value"))
            .and_then(parse_cookie_value)
            .or_else(|| entry.get("value").and_then(parse_cookie_value))
            && v != 0
        {
            cookies.insert(v);
        }
    }
    Ok(cookies)
}

fn parse_cookie_value(val: &serde_json::Value) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    if let Some(s) = val.as_str() {
        let t = s.trim();
        if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            return u64::from_str_radix(hex, 16).ok();
        }
        return t.parse::<u64>().ok();
    }
    if let Some(arr) = val.as_array()
        && (arr.len() == 4 || arr.len() == 8)
    {
        let mut bytes = [0u8; 8];
        for (idx, b) in arr.iter().enumerate() {
            let s = b.as_str()?.trim();
            let hex = s
                .strip_prefix("0x")
                .or_else(|| s.strip_prefix("0X"))
                .unwrap_or(s);
            bytes[idx] = u8::from_str_radix(hex, 16).ok()?;
        }
        return Some(u64::from_le_bytes(bytes));
    }
    None
}

/// Split an `ip:port`, `[ipv6]:port`, `*:port`, or URL (`scheme://host:port/path`)
/// socket endpoint (stripping any `%iface` scope suffix) into
/// `(normalized_host, port)`.
fn split_host_port(addr: &str) -> Option<(String, u16)> {
    let trimmed = addr.trim();
    let without_scheme = match trimmed.split_once("://") {
        Some((_, rest)) => rest,
        None => trimmed,
    };
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    if let Some(rest) = authority.strip_prefix('[') {
        let (host_raw, after) = rest.split_once(']')?;
        let port_str = after.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        let host = host_raw
            .split('%')
            .next()
            .unwrap_or(host_raw)
            .to_ascii_lowercase();
        return Some((host, port));
    }
    let (host_raw, port_str) = authority.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    let host = host_raw
        .split('%')
        .next()
        .unwrap_or(host_raw)
        .to_ascii_lowercase();
    Some((host, port))
}

fn is_wildcard_host(host: &str) -> bool {
    matches!(host, "*" | "0.0.0.0" | "::" | "")
}

/// Return `true` iff observed socket bind address matches `target_addr` on the
/// exact UDP port and a compatible IP (exact IP match or wildcard bind).
#[must_use]
pub fn listener_addr_matches(observed: &str, target_addr: &str) -> bool {
    let Some((obs_host, obs_port)) = split_host_port(observed) else {
        return false;
    };
    let Some((tgt_host, tgt_port)) = split_host_port(target_addr) else {
        return false;
    };
    if obs_port != tgt_port {
        return false;
    }
    obs_host == tgt_host || is_wildcard_host(&obs_host) || is_wildcard_host(&tgt_host)
}

/// Parse stock iproute2 `ss -u -l -n -p -e` stdout into structured UDP listener
/// socket records.
#[must_use]
pub fn parse_ss_udp_listeners(stdout: &str) -> Vec<UdpListenerSocket> {
    let mut sockets: Vec<UdpListenerSocket> = Vec::new();
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let is_continuation = line.starts_with(' ') || line.starts_with('\t');
        if is_continuation {
            if let Some(cur) = sockets.last_mut() {
                parse_ss_metadata_tokens(line, cur);
            }
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        if cols[0].eq_ignore_ascii_case("State") || cols[0].eq_ignore_ascii_case("Netid") {
            continue;
        }
        // `ss -u -l -n -p -e` starts with `UNCONN`; `ss -a` may prepend `udp`/`udp6`.
        let local_col_idx =
            if cols[0].eq_ignore_ascii_case("udp") || cols[0].eq_ignore_ascii_case("udp6") {
                4
            } else {
                3
            };
        let Some(&local_raw) = cols.get(local_col_idx) else {
            continue;
        };
        let Some((_, port)) = split_host_port(local_raw) else {
            continue;
        };
        let mut sock = UdpListenerSocket {
            local_addr: local_raw.to_owned(),
            port,
            pids: Vec::new(),
            uid: None,
            inode: None,
            socket_cookie: None,
            cgroup: None,
        };
        parse_ss_metadata_tokens(line, &mut sock);
        sockets.push(sock);
    }
    sockets
}

fn parse_ss_metadata_tokens(line: &str, sock: &mut UdpListenerSocket) {
    // Extract every `pid=<u32>` inside `users:(("...",pid=4242,fd=12),...)`.
    let mut rest = line;
    while let Some(pos) = rest.find("pid=") {
        let after = &rest[pos + 4..];
        let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
        if let Ok(pid) = digits.parse::<u32>()
            && !sock.pids.contains(&pid)
        {
            sock.pids.push(pid);
        }
        rest = &after[digits.len()..];
    }

    for tok in line.split_whitespace() {
        let clean = tok.trim_matches(|c| matches!(c, '(' | ')' | ',' | ';'));
        if let Some(v) = clean.strip_prefix("uid:")
            && let Ok(uid) = v.parse::<u32>()
        {
            sock.uid = Some(uid);
        } else if let Some(v) = clean.strip_prefix("ino:")
            && let Ok(ino) = v.parse::<u64>()
        {
            sock.inode = Some(ino);
        } else if let Some(v) = clean.strip_prefix("sk:") {
            let hex = v
                .strip_prefix("0x")
                .or_else(|| v.strip_prefix("0X"))
                .unwrap_or(v);
            if let Ok(cookie) = u64::from_str_radix(hex, 16) {
                sock.socket_cookie = Some(cookie);
            }
        } else if let Some(v) = clean.strip_prefix("cgroup:")
            && !v.is_empty()
        {
            sock.cgroup = Some(v.to_owned());
        }
    }
}

/// Cross-check loaded `sk_reuseport` programs against candidate UDP listener
/// sockets from stock `ss -u -l -n -p -e` and optional
/// `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` socket-cookie dumps.
///
/// Stock Linux `INET_DIAG` / `iproute2` `ss` and `bpftool` do **not** expose
/// per-group `sk->sk_reuseport_cb->prog` (`SO_ATTACH_REUSEPORT_EBPF`)
/// attachment directly, so this function:
/// - returns [`EbpfCidStatus::NotAttached`] when no matching `sk_reuseport`
///   program is loaded host-wide;
/// - returns [`EbpfCidStatus::LoadedUnbound`] when a matching program is
///   loaded, but either no candidate UDP listener sockets exist on
///   `target.bind_addr` (and optional `server_pid`), or every matched socket
///   carries a kernel `sk:` cookie and every loaded matching program's dumped
///   `reuseport_sockarray` map(s) exclude at least one candidate socket cookie;
/// - returns [`EbpfCidStatus::Unavailable`] otherwise (including when a
///   supporting `reuseport_sockarray` map contains all candidate cookies,
///   recording `supporting_sockarray_map_id` as supporting evidence only),
///   failing closed until an attachment-capable verifier supplies verified
///   group proof or `[topology].allow_unsafe_reuseport_migration = true` is
///   explicitly configured.
#[must_use]
pub fn verify_listener_ebpf_cid_steering(
    progs: &[LoadedSkReuseportProg],
    listeners: &[UdpListenerSocket],
    sockarray_cookies: &BTreeMap<u64, BTreeSet<u64>>,
    target: &ListenerReuseportTarget,
    expected_program: Option<&str>,
) -> EbpfCidProbeResult {
    let expected_leaf = expected_program_leaf(expected_program);
    let filtered_progs: Vec<&LoadedSkReuseportProg> = progs
        .iter()
        .filter(|p| expected_leaf.is_none_or(|want| p.name.contains(want)))
        .collect();

    if filtered_progs.is_empty() {
        return EbpfCidProbeResult {
            status: EbpfCidStatus::NotAttached,
            program_name: None,
            program_id: None,
            listener_addr: Some(target.bind_addr.clone()),
            reuseport_group_id: None,
            listener_socket_count: None,
            supporting_sockarray_map_id: None,
            listener_probes: Vec::new(),
            details: match expected_leaf {
                Some(want) => format!(
                    "no loaded `sk_reuseport` eBPF program matching `{want}` found for candidate listener `{}`",
                    target.bind_addr
                ),
                None => format!(
                    "no loaded `sk_reuseport` eBPF program found for candidate listener `{}`",
                    target.bind_addr
                ),
            },
        };
    }

    let matched_listeners: Vec<&UdpListenerSocket> = listeners
        .iter()
        .filter(|s| {
            listener_addr_matches(&s.local_addr, &target.bind_addr)
                && target.server_pid.is_none_or(|pid| s.pids.contains(&pid))
        })
        .collect();

    if matched_listeners.is_empty() {
        let first = filtered_progs[0];
        return EbpfCidProbeResult {
            status: EbpfCidStatus::LoadedUnbound,
            program_name: Some(first.name.clone()),
            program_id: Some(first.id),
            listener_addr: Some(target.bind_addr.clone()),
            reuseport_group_id: None,
            listener_socket_count: Some(0),
            supporting_sockarray_map_id: None,
            listener_probes: Vec::new(),
            details: format!(
                "loaded host-wide `sk_reuseport` program `{}` (id {}) is not tied to candidate listener `{}`{}: no matching UDP listener sockets found",
                first.name,
                first.id,
                target.bind_addr,
                target
                    .server_pid
                    .map(|p| format!(" (pid {p})"))
                    .unwrap_or_default()
            ),
        };
    }

    let find_supporting_sockarray = |prog: &LoadedSkReuseportProg| -> Option<u64> {
        prog.map_ids.iter().copied().find(|map_id| {
            sockarray_cookies.get(map_id).is_some_and(|cookies| {
                matched_listeners.iter().all(|s| {
                    s.socket_cookie
                        .is_some_and(|cookie| cookies.contains(&cookie))
                })
            })
        })
    };

    // 1. If a loaded program's `reuseport_sockarray` map contains every matched
    //    candidate socket cookie, retain that map ID as supporting evidence but
    //    report `Unavailable`: stock Linux `ss`/`INET_DIAG` and `bpftool` do
    //    not expose `sk->sk_reuseport_cb->prog` group attachment, and sockarray
    //    membership alone does not prove `SO_ATTACH_REUSEPORT_EBPF` is attached.
    for prog in &filtered_progs {
        if let Some(map_id) = find_supporting_sockarray(prog) {
            return EbpfCidProbeResult {
                status: EbpfCidStatus::Unavailable,
                program_name: Some(prog.name.clone()),
                program_id: Some(prog.id),
                listener_addr: Some(target.bind_addr.clone()),
                reuseport_group_id: None,
                listener_socket_count: Some(matched_listeners.len()),
                supporting_sockarray_map_id: Some(map_id),
                listener_probes: Vec::new(),
                details: format!(
                    "automated `SO_ATTACH_REUSEPORT_EBPF` group-attachment verification is unavailable via stock Linux `bpftool` + `ss` on this platform: loaded `sk_reuseport` program `{}` (id {}) references `reuseport_sockarray` map {map_id} containing candidate listener `{}` ({} socket(s)), which is supporting evidence only because stock iproute2 `ss`/`INET_DIAG` and `bpftool` do not expose `sk_reuseport_cb->prog` attachment",
                    prog.name,
                    prog.id,
                    target.bind_addr,
                    matched_listeners.len()
                ),
            };
        }
    }

    // 2. If every matched socket carries a kernel `sk:` cookie and every loaded
    //    matching `sk_reuseport` program has at least one dumped
    //    `reuseport_sockarray` map — none of which contain all candidate
    //    listener cookies — report `LoadedUnbound` (the loaded program(s) do
    //    not steer all sockets of this candidate listener).
    let all_listeners_have_cookies = matched_listeners.iter().all(|s| s.socket_cookie.is_some());
    let all_progs_have_dumped_sockarray = filtered_progs.iter().all(|p| {
        p.map_ids
            .iter()
            .any(|mid| sockarray_cookies.contains_key(mid))
    });

    let first = filtered_progs[0];
    if all_listeners_have_cookies && all_progs_have_dumped_sockarray {
        let dumped_ids: Vec<String> = filtered_progs
            .iter()
            .flat_map(|p| p.map_ids.iter().copied())
            .filter(|mid| sockarray_cookies.contains_key(mid))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|id| id.to_string())
            .collect();
        return EbpfCidProbeResult {
            status: EbpfCidStatus::LoadedUnbound,
            program_name: Some(first.name.clone()),
            program_id: Some(first.id),
            listener_addr: Some(target.bind_addr.clone()),
            reuseport_group_id: None,
            listener_socket_count: Some(matched_listeners.len()),
            supporting_sockarray_map_id: None,
            listener_probes: Vec::new(),
            details: format!(
                "loaded host-wide `sk_reuseport` program `{}` (id {}) is NOT tied to candidate listener `{}` ({} UDP socket(s)): referenced `reuseport_sockarray` map(s) [{}] do not contain all candidate listener socket cookies",
                first.name,
                first.id,
                target.bind_addr,
                matched_listeners.len(),
                dumped_ids.join(", ")
            ),
        };
    }

    // 3. Otherwise (for example `ss` fell back to `/proc/net/udp` without `sk:`
    //    cookies, or a loaded program has no dumped `reuseport_sockarray` map),
    //    stock Linux tooling cannot confirm or rule out attachment on this
    //    platform -> fail closed as `Unavailable`.
    EbpfCidProbeResult {
        status: EbpfCidStatus::Unavailable,
        program_name: Some(first.name.clone()),
        program_id: Some(first.id),
        listener_addr: Some(target.bind_addr.clone()),
        reuseport_group_id: None,
        listener_socket_count: Some(matched_listeners.len()),
        supporting_sockarray_map_id: None,
        listener_probes: Vec::new(),
        details: format!(
            "automated `SO_ATTACH_REUSEPORT_EBPF` group-attachment verification is unavailable via stock Linux `bpftool` + `ss` on this platform: found loaded `sk_reuseport` program `{}` (id {}) and {} candidate UDP listener socket(s) on `{}`, but stock iproute2 `ss`/`INET_DIAG` and `bpftool` do not expose `sk_reuseport_cb->prog` attachment",
            first.name,
            first.id,
            matched_listeners.len(),
            target.bind_addr
        ),
    }
}

/// Probe Linux once via `bpftool prog list --json`, `ss -u -l -n -p -e`, and
/// supporting `bpftool map show`/`dump` calls on referenced `reuseport_sockarray`
/// maps, cross-checking every candidate listener in `targets` independently.
///
/// Because stock iproute2 `ss` and `bpftool` do not expose
/// `sk->sk_reuseport_cb->prog` group attachment on Linux, this stock probe
/// reports definitive negative outcomes (`NotAttached` / `LoadedUnbound`) when
/// provable and [`EbpfCidStatus::Unavailable`] when a matching program and
/// candidate listener sockets are present.
#[must_use]
pub fn probe_ebpf_cid_steering_listeners<R: CommandRunner + ?Sized>(
    runner: &R,
    targets: &[ListenerReuseportTarget],
    expected_program: Option<&str>,
) -> Vec<EbpfCidProbeResult> {
    if targets.is_empty() {
        return Vec::new();
    }

    let unavailable_all = |prog_name: Option<String>,
                           prog_id: Option<u64>,
                           make_details: &dyn Fn(&str) -> String|
     -> Vec<EbpfCidProbeResult> {
        targets
            .iter()
            .map(|t| EbpfCidProbeResult {
                status: EbpfCidStatus::Unavailable,
                program_name: prog_name.clone(),
                program_id: prog_id,
                listener_addr: Some(t.bind_addr.clone()),
                reuseport_group_id: None,
                listener_socket_count: None,
                supporting_sockarray_map_id: None,
                listener_probes: Vec::new(),
                details: make_details(&t.bind_addr),
            })
            .collect()
    };

    let prog_req = ExecRequest::new("bpftool")
        .args(["prog", "list", "--json"])
        .timeout(Duration::from_secs(10));
    let progs = match runner.run(&prog_req) {
        Ok(out) if out.is_success() => {
            match parse_bpftool_sk_reuseport_progs(&out.stdout, expected_program) {
                Ok(p) => p,
                Err(details) => {
                    return unavailable_all(None, None, &|_| details.clone());
                }
            }
        }
        Ok(out) => {
            let msg = format!(
                "`bpftool prog list --json` exited with status {}: {}",
                out.exit_code,
                out.stderr.trim()
            );
            return unavailable_all(None, None, &|_| msg.clone());
        }
        Err(err) => {
            let msg = format!("bpftool unavailable: {err}");
            return unavailable_all(None, None, &|_| msg.clone());
        }
    };

    if progs.is_empty() {
        return targets
            .iter()
            .map(|t| {
                verify_listener_ebpf_cid_steering(
                    &progs,
                    &[],
                    &BTreeMap::new(),
                    t,
                    expected_program,
                )
            })
            .collect();
    }

    let ss_req = ExecRequest::new("ss")
        .args(["-u", "-l", "-n", "-p", "-e"])
        .timeout(Duration::from_secs(10));
    let listeners = match runner.run(&ss_req) {
        Ok(out) if out.is_success() => parse_ss_udp_listeners(&out.stdout),
        Ok(out) => {
            let code = out.exit_code;
            let stderr = out.stderr.trim().to_owned();
            return unavailable_all(Some(progs[0].name.clone()), Some(progs[0].id), &|addr| {
                format!(
                    "`ss -u -l -n -p -e` exited with status {code} while verifying listener `{addr}`: {stderr}"
                )
            });
        }
        Err(err) => {
            let err_s = err.to_string();
            return unavailable_all(Some(progs[0].name.clone()), Some(progs[0].id), &|addr| {
                format!("`ss` unavailable while verifying candidate listener `{addr}`: {err_s}")
            });
        }
    };

    // Inspect referenced `reuseport_sockarray` maps as supporting evidence when
    // at least one target has matched UDP listener sockets.
    let mut sockarray_cookies: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let any_matched_listener = targets.iter().any(|t| {
        listeners.iter().any(|s| {
            listener_addr_matches(&s.local_addr, &t.bind_addr)
                && t.server_pid.is_none_or(|pid| s.pids.contains(&pid))
        })
    });

    if any_matched_listener {
        let mut unique_map_ids = BTreeSet::new();
        for p in &progs {
            unique_map_ids.extend(p.map_ids.iter().copied());
        }
        for map_id in unique_map_ids {
            let id_str = map_id.to_string();
            let show_req = ExecRequest::new("bpftool")
                .args(["map", "show", "id", &id_str, "--json"])
                .timeout(Duration::from_secs(10));
            let is_sockarray = runner
                .run(&show_req)
                .ok()
                .filter(|o| o.is_success())
                .and_then(|o| serde_json::from_str::<serde_json::Value>(&o.stdout).ok())
                .and_then(|v| {
                    v.get("type")
                        .and_then(serde_json::Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .is_some_and(|t| t.eq_ignore_ascii_case("reuseport_sockarray"));
            if !is_sockarray {
                continue;
            }
            let dump_req = ExecRequest::new("bpftool")
                .args(["map", "dump", "id", &id_str, "--json"])
                .timeout(Duration::from_secs(10));
            if let Ok(out) = runner.run(&dump_req)
                && out.is_success()
                && let Ok(cookies) = parse_bpftool_sockarray_cookies(&out.stdout)
            {
                sockarray_cookies.insert(map_id, cookies);
            }
        }
    }

    targets
        .iter()
        .map(|t| {
            verify_listener_ebpf_cid_steering(
                &progs,
                &listeners,
                &sockarray_cookies,
                t,
                expected_program,
            )
        })
        .collect()
}

/// Probe Linux for a `BPF_PROG_TYPE_SK_REUSEPORT` program on `target`'s UDP
/// listener via `bpftool prog list --json`, `ss -u -l -n -p -e`, and supporting
/// `bpftool map show`/`dump` calls on `reuseport_sockarray` maps.
#[must_use]
pub fn probe_ebpf_cid_steering<R: CommandRunner + ?Sized>(
    runner: &R,
    target: &ListenerReuseportTarget,
    expected_program: Option<&str>,
) -> EbpfCidProbeResult {
    probe_ebpf_cid_steering_listeners(runner, std::slice::from_ref(target), expected_program)
        .into_iter()
        .next()
        .expect("single-target probe always returns one result")
}

/// Aggregate per-listener [`EbpfCidProbeResult`] probes captured during a single
/// trial into one fail-closed trial record preserving all individual results in
/// [`EbpfCidProbeResult::listener_probes`] when multiple listeners are present.
#[must_use]
pub fn aggregate_trial_ebpf_cid_listeners(
    probes: &[EbpfCidProbeResult],
    expected_program: Option<&str>,
    required: &[RequiredQuicListener],
) -> Option<EbpfCidProbeResult> {
    if probes.is_empty() {
        return None;
    }
    if probes.len() == 1 && required.len() <= 1 {
        let single = &probes[0];
        if let Some(req) = required.first() {
            if !single
                .listener_addr
                .as_deref()
                .is_some_and(|a| listener_addr_matches(a, &req.bind_addr))
            {
                return Some(EbpfCidProbeResult {
                    status: EbpfCidStatus::LoadedUnbound,
                    program_name: single.program_name.clone(),
                    program_id: single.program_id,
                    listener_addr: Some(req.bind_addr.clone()),
                    reuseport_group_id: None,
                    listener_socket_count: Some(0),
                    supporting_sockarray_map_id: single.supporting_sockarray_map_id,
                    listener_probes: probes.to_vec(),
                    details: format!(
                        "missing listener-specific eBPF CID-steering evidence for multi-endpoint QUIC listener `{}` (observed only `{}`)",
                        req.bind_addr,
                        single.listener_addr.as_deref().unwrap_or("<unknown>")
                    ),
                });
            }
            if single.has_listener_verified_proof(expected_program)
                && req.min_endpoints > 1
                && single.listener_socket_count.unwrap_or(0) < req.min_endpoints
            {
                return Some(EbpfCidProbeResult {
                    status: EbpfCidStatus::LoadedUnbound,
                    program_name: single.program_name.clone(),
                    program_id: single.program_id,
                    listener_addr: single.listener_addr.clone(),
                    reuseport_group_id: single.reuseport_group_id.clone(),
                    listener_socket_count: single.listener_socket_count,
                    supporting_sockarray_map_id: single.supporting_sockarray_map_id,
                    listener_probes: Vec::new(),
                    details: format!(
                        "eBPF CID evidence on listener `{}` observed only {} reuseport socket(s), fewer than required `endpoints = {}`",
                        single.listener_addr.as_deref().unwrap_or("<unknown>"),
                        single.listener_socket_count.unwrap_or(0),
                        req.min_endpoints
                    ),
                });
            }
        }
        return Some(single.clone());
    }

    let mut verified_addrs = Vec::new();
    let mut verified_groups = Vec::new();
    let mut max_verified_sockets = 0usize;
    let mut first_verified: Option<&EbpfCidProbeResult> = None;
    let mut first_unavailable: Option<EbpfCidProbeResult> = None;

    let check_list: Vec<(&str, usize)> = if required.is_empty() {
        probes
            .iter()
            .map(|p| (p.listener_addr.as_deref().unwrap_or("<unknown>"), 1usize))
            .collect()
    } else {
        required
            .iter()
            .map(|r| (r.bind_addr.as_str(), r.min_endpoints))
            .collect()
    };

    for (req_addr, min_ep) in check_list {
        let matched = probes.iter().find(|p| {
            p.listener_addr
                .as_deref()
                .is_some_and(|a| listener_addr_matches(a, req_addr))
        });
        let Some(probe) = matched else {
            return Some(EbpfCidProbeResult {
                status: EbpfCidStatus::LoadedUnbound,
                program_name: first_verified.and_then(|p| p.program_name.clone()),
                program_id: first_verified.and_then(|p| p.program_id),
                listener_addr: Some(req_addr.to_owned()),
                reuseport_group_id: None,
                listener_socket_count: Some(0),
                supporting_sockarray_map_id: None,
                listener_probes: probes.to_vec(),
                details: format!(
                    "missing listener-specific eBPF CID-steering evidence for multi-endpoint QUIC listener `{req_addr}`"
                ),
            });
        };
        if !probe.has_listener_verified_proof(expected_program) {
            let mut failed = probe.clone();
            failed.listener_probes = probes.to_vec();
            if failed.status == EbpfCidStatus::Unavailable {
                if first_unavailable.is_none() {
                    first_unavailable = Some(failed);
                }
                continue;
            }
            return Some(failed);
        }
        let sock_count = probe.listener_socket_count.unwrap_or(0);
        if min_ep > 1 && sock_count < min_ep {
            return Some(EbpfCidProbeResult {
                status: EbpfCidStatus::LoadedUnbound,
                program_name: probe.program_name.clone(),
                program_id: probe.program_id,
                listener_addr: probe.listener_addr.clone(),
                reuseport_group_id: probe.reuseport_group_id.clone(),
                listener_socket_count: probe.listener_socket_count,
                supporting_sockarray_map_id: probe.supporting_sockarray_map_id,
                listener_probes: probes.to_vec(),
                details: format!(
                    "eBPF CID evidence on listener `{req_addr}` observed only {sock_count} reuseport socket(s), fewer than required `endpoints = {min_ep}`"
                ),
            });
        }
        if first_verified.is_none() {
            first_verified = Some(probe);
        }
        verified_addrs.push(
            probe
                .listener_addr
                .clone()
                .unwrap_or_else(|| req_addr.to_owned()),
        );
        if let Some(ref g) = probe.reuseport_group_id {
            verified_groups.push(g.clone());
        }
        max_verified_sockets = max_verified_sockets.max(sock_count);
    }

    if let Some(unavail) = first_unavailable {
        return Some(unavail);
    }

    let first = first_verified?;
    Some(EbpfCidProbeResult {
        status: EbpfCidStatus::VerifiedAttached,
        program_name: first.program_name.clone(),
        program_id: first.program_id,
        listener_addr: Some(verified_addrs.join(", ")),
        reuseport_group_id: Some(verified_groups.join(", ")),
        listener_socket_count: Some(max_verified_sockets),
        supporting_sockarray_map_id: first.supporting_sockarray_map_id,
        listener_probes: probes.to_vec(),
        details: format!(
            "verified BPF_PROG_TYPE_SK_REUSEPORT attachment across all {} distinct multi-endpoint QUIC listener(s): {}",
            verified_addrs.len(),
            verified_addrs.join(", ")
        ),
    })
}

/// Aggregate listener-specific [`EbpfCidProbeResult`] samples recorded across
/// valid confirmation trials into a single fail-closed summary for
/// [`evaluate_profile_topology_safety`].
///
/// - Returns `None` when no confirmation trial carried any eBPF CID evidence
///   (allowing the caller to either take the explicit `allow_unsafe_reuseport_migration`
///   opt-in path or reject the multi-endpoint profile).
/// - Fails closed on any non-verified sample (`NotAttached`, `LoadedUnbound`,
///   `Unavailable`, program mismatch, insufficient listener socket count, or
///   partial missing evidence across trials).
#[must_use]
pub fn summarize_ebpf_cid_evidence_samples(
    samples: &[Option<&EbpfCidProbeResult>],
    expected_program: Option<&str>,
    min_expected_endpoints: usize,
) -> Option<EbpfCidProbeResult> {
    if samples.is_empty() || samples.iter().all(Option::is_none) {
        return None;
    }

    let mut missing = 0usize;
    let mut first_verified: Option<&EbpfCidProbeResult> = None;
    let mut first_unavailable: Option<&EbpfCidProbeResult> = None;

    for sample in samples {
        let Some(probe) = sample else {
            missing += 1;
            continue;
        };
        if !probe.has_listener_verified_proof(expected_program) {
            if probe.status == EbpfCidStatus::Unavailable {
                if first_unavailable.is_none() {
                    first_unavailable = Some(probe);
                }
                continue;
            }
            return Some((*probe).clone());
        }
        if min_expected_endpoints > 1
            && probe.listener_socket_count.unwrap_or(0) < min_expected_endpoints
        {
            return Some(EbpfCidProbeResult {
                status: EbpfCidStatus::LoadedUnbound,
                program_name: probe.program_name.clone(),
                program_id: probe.program_id,
                listener_addr: probe.listener_addr.clone(),
                reuseport_group_id: probe.reuseport_group_id.clone(),
                listener_socket_count: probe.listener_socket_count,
                supporting_sockarray_map_id: probe.supporting_sockarray_map_id,
                listener_probes: probe.listener_probes.clone(),
                details: format!(
                    "eBPF CID evidence on listener `{}` observed only {} reuseport socket(s), fewer than required `endpoints = {min_expected_endpoints}`",
                    probe.listener_addr.as_deref().unwrap_or("<unknown>"),
                    probe.listener_socket_count.unwrap_or(0)
                ),
            });
        }
        if first_verified.is_none() {
            first_verified = Some(probe);
        }
    }

    if let Some(unavail) = first_unavailable {
        return Some(unavail.clone());
    }

    if missing > 0 {
        return Some(EbpfCidProbeResult {
            status: EbpfCidStatus::Unavailable,
            program_name: first_verified.and_then(|p| p.program_name.clone()),
            program_id: first_verified.and_then(|p| p.program_id),
            listener_addr: first_verified.and_then(|p| p.listener_addr.clone()),
            reuseport_group_id: first_verified.and_then(|p| p.reuseport_group_id.clone()),
            listener_socket_count: first_verified.and_then(|p| p.listener_socket_count),
            supporting_sockarray_map_id: first_verified.and_then(|p| p.supporting_sockarray_map_id),
            listener_probes: Vec::new(),
            details: format!(
                "listener-specific eBPF CID evidence missing on {missing}/{} valid confirmation trial(s)",
                samples.len()
            ),
        });
    }

    first_verified.cloned()
}

/// Multi-listener variant of [`summarize_ebpf_cid_evidence_samples`] that
/// requires **every** distinct multi-endpoint QUIC listener in
/// `required_listeners` to carry verified group-specific eBPF CID-steering
/// evidence on every valid confirmation trial.
///
/// When `required_listeners` is empty, delegates to
/// [`summarize_ebpf_cid_evidence_samples`].
#[must_use]
pub fn summarize_ebpf_cid_evidence_for_listeners(
    samples: &[Option<&EbpfCidProbeResult>],
    expected_program: Option<&str>,
    required_listeners: &[RequiredQuicListener],
    fallback_min_endpoints: usize,
) -> Option<EbpfCidProbeResult> {
    if required_listeners.is_empty() {
        return summarize_ebpf_cid_evidence_samples(
            samples,
            expected_program,
            fallback_min_endpoints,
        );
    }
    if samples.is_empty() || samples.iter().all(Option::is_none) {
        return None;
    }

    let mut missing_trials = 0usize;
    let mut first_verified: Option<EbpfCidProbeResult> = None;
    let mut first_unavailable: Option<EbpfCidProbeResult> = None;

    for sample in samples {
        let Some(probe) = sample else {
            missing_trials += 1;
            continue;
        };
        let leaf_probes = probe.per_listener_results();
        let Some(agg) =
            aggregate_trial_ebpf_cid_listeners(leaf_probes, expected_program, required_listeners)
        else {
            missing_trials += 1;
            continue;
        };
        if !agg.has_listener_verified_proof(expected_program) {
            if agg.status == EbpfCidStatus::Unavailable {
                if first_unavailable.is_none() {
                    first_unavailable = Some(agg);
                }
                continue;
            }
            return Some(agg);
        }
        if first_verified.is_none() {
            first_verified = Some(agg);
        }
    }

    if let Some(unavail) = first_unavailable {
        return Some(unavail);
    }

    if missing_trials > 0 {
        return Some(EbpfCidProbeResult {
            status: EbpfCidStatus::Unavailable,
            program_name: first_verified.as_ref().and_then(|p| p.program_name.clone()),
            program_id: first_verified.as_ref().and_then(|p| p.program_id),
            listener_addr: first_verified
                .as_ref()
                .and_then(|p| p.listener_addr.clone()),
            reuseport_group_id: first_verified
                .as_ref()
                .and_then(|p| p.reuseport_group_id.clone()),
            listener_socket_count: first_verified
                .as_ref()
                .and_then(|p| p.listener_socket_count),
            supporting_sockarray_map_id: first_verified
                .as_ref()
                .and_then(|p| p.supporting_sockarray_map_id),
            listener_probes: Vec::new(),
            details: format!(
                "listener-specific eBPF CID evidence missing on {missing_trials}/{} valid confirmation trial(s)",
                samples.len()
            ),
        });
    }

    first_verified
}

/// Safety evaluation result for multi-core topology knobs and `SO_REUSEPORT`
/// QUIC connection-migration protection (§5, §9.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReusePortGuardReport {
    /// `true` iff any `[quinn.<sec>]` (base or `when` override) sets `endpoints > 1`.
    pub has_multi_endpoint: bool,
    /// Maximum configured `endpoints` value observed across all `[quinn.*]` sections.
    pub max_endpoints: usize,
    /// All `(quinn_section, endpoints)` pairs with `endpoints > 1`.
    pub multi_endpoint_sections: Vec<(String, usize)>,
    /// `true` iff the profile has topology knobs (`worker_threads` or multiple runtimes or `endpoints > 1`).
    pub has_topology_knobs: bool,
    /// `true` iff all hard safety guards passed (`errors.is_empty()`).
    pub passed: bool,
    /// Hard safety violations (causes fail-closed rejection in `emit` / `verify`).
    pub errors: Vec<String>,
    /// Non-fatal operational advisories (rendered in `report.md` and `summary`).
    pub warnings: Vec<String>,
    /// Markdown advisory section rendered into `host-notes.md` whenever multi-endpoint
    /// `SO_REUSEPORT` or eBPF CID-steering is configured.
    pub advisory_notes_md: String,
}

/// Evaluate `SO_REUSEPORT` connection-migration safety, companion socket
/// `reuse_port = true` coherence, listener-specific eBPF CID-steering evidence,
/// and multi-core confirmation vCPU sufficiency for `profile` (`docs/design.md` §5, §9.5).
///
/// A configured `[topology].ebpf_cid_routing = "verified"` + `ebpf_cid_program`
/// setting alone is **never** sufficient on a fresh host: `ebpf_probe` must
/// carry listener-specific [`EbpfCidStatus::VerifiedAttached`] confirmation
/// evidence tying the program to the candidate listener's reuseport group. When
/// confirmation evidence is missing, the guard falls back strictly to explicit
/// `[topology].allow_unsafe_reuseport_migration = true` (with a warning) or
/// rejects the multi-endpoint profile.
#[must_use]
pub fn evaluate_profile_topology_safety(
    profile: &Profile,
    topology_cfg: &TopologyConfig,
    observed_vcpus: &[usize],
    ebpf_probe: Option<&EbpfCidProbeResult>,
) -> ReusePortGuardReport {
    evaluate_profile_topology_safety_with_required_sockets(
        profile,
        topology_cfg,
        observed_vcpus,
        ebpf_probe,
        None,
    )
}

/// Variant of [`evaluate_profile_topology_safety`] accepting an explicit
/// `required_endpoints` count for the host class currently being verified.
///
/// When `Some(n)` is supplied (for example, per-class Verify evaluating a
/// 4-vCPU class whose resolved `endpoints = 2` inside a multi-class profile
/// whose 16-vCPU `when` arm uses `endpoints = 4`), structural `reuse_port = true`
/// coherence is still verified across the whole profile, while the listener
/// eBPF CID-steering check requires `n` verified reuseport sockets (or is
/// skipped for this class if `n <= 1`).
#[must_use]
pub fn evaluate_profile_topology_safety_with_required_sockets(
    profile: &Profile,
    topology_cfg: &TopologyConfig,
    observed_vcpus: &[usize],
    ebpf_probe: Option<&EbpfCidProbeResult>,
    required_endpoints: Option<usize>,
) -> ReusePortGuardReport {
    let mut multi_endpoint_sections = Vec::new();
    let mut max_endpoints = 1usize;
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    for (sec, qcfg) in &profile.quinn {
        let base_ep = qcfg.endpoints.unwrap_or(1);
        let mut sec_max = base_ep;
        for ov in &qcfg.when {
            if let Some(ep) = ov.endpoints {
                sec_max = sec_max.max(ep);
            }
        }
        if sec_max > 1 {
            multi_endpoint_sections.push((sec.clone(), sec_max));
            max_endpoints = max_endpoints.max(sec_max);

            // Verify companion `[socket.<sock>]` enables `reuse_port = true`
            // wherever `endpoints > 1` applies (base and/or matching `when`).
            match qcfg.socket.as_deref() {
                None => {
                    errors.push(format!(
                        "quinn.{sec}.endpoints = {sec_max} requires a referenced `[socket.<name>]` section with `reuse_port = true`"
                    ));
                }
                Some(sock_name) => match profile.socket.get(sock_name) {
                    None => {
                        errors.push(format!(
                            "quinn.{sec}.endpoints = {sec_max} references missing `[socket.{sock_name}]`"
                        ));
                    }
                    Some(sock) => {
                        let mut missing_rp = false;
                        if base_ep > 1 {
                            if sock.reuse_port != Some(true) {
                                missing_rp = true;
                            } else {
                                // Ensure no `[[socket.<sock>.when]]` turns off `reuse_port`
                                // unless a matching `[[quinn.<sec>.when]]` drops `endpoints` to 1.
                                for sov in &sock.when {
                                    if sov.reuse_port == Some(false) {
                                        let q_drops_to_one = qcfg.when.iter().any(|qov| {
                                            qov.host_match == sov.host_match
                                                && qov.endpoints == Some(1)
                                        });
                                        if !q_drops_to_one {
                                            missing_rp = true;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        if !missing_rp {
                            for qov in &qcfg.when {
                                if qov.endpoints.is_some_and(|e| e > 1) {
                                    let mut eff_rp = sock.reuse_port.unwrap_or(false);
                                    for sov in &sock.when {
                                        if sov.host_match == qov.host_match
                                            && let Some(rp) = sov.reuse_port
                                        {
                                            eff_rp = rp;
                                        }
                                    }
                                    if !eff_rp {
                                        missing_rp = true;
                                        break;
                                    }
                                }
                            }
                        }
                        if missing_rp {
                            errors.push(format!(
                                "quinn.{sec}.endpoints = {sec_max} requires `[socket.{sock_name}].reuse_port = true`"
                            ));
                        }
                    }
                },
            }
        }
    }

    let has_multi_endpoint = !multi_endpoint_sections.is_empty();
    let effective_required_endpoints = required_endpoints.unwrap_or(max_endpoints);
    let check_ebpf_for_scope = has_multi_endpoint && effective_required_endpoints > 1;
    let has_worker_threads_knob = profile.runtime.values().any(|rt| {
        rt.worker_threads.is_some() || rt.when.iter().any(|ov| ov.worker_threads.is_some())
    });
    let has_split_runtimes = profile.runtime.len() > 1;
    let has_topology_knobs = has_multi_endpoint || has_worker_threads_knob || has_split_runtimes;

    let expected_prog = topology_cfg.ebpf_cid_program.as_deref();
    let ebpf_verified = ebpf_probe.is_some_and(|p| {
        p.has_listener_verified_proof(expected_prog)
            && p.listener_socket_count.unwrap_or(0) >= effective_required_endpoints.max(1)
    });

    if check_ebpf_for_scope && !ebpf_verified {
        let desc: Vec<String> = multi_endpoint_sections
            .iter()
            .map(|(s, n)| format!("quinn.{s}.endpoints={n}"))
            .collect();
        match ebpf_probe {
            None => {
                if topology_cfg.allow_unsafe_reuseport_migration {
                    let prefix = if topology_cfg.ebpf_cid_routing == EbpfCidRoutingMode::Verified {
                        "listener-specific eBPF CID-steering confirmation evidence is missing (falling back to explicit `allow_unsafe_reuseport_migration = true`): "
                    } else {
                        ""
                    };
                    warnings.push(format!(
                        "{prefix}SO_REUSEPORT multi-endpoint QUIC sharding enabled via explicit `allow_unsafe_reuseport_migration = true` WITHOUT verified eBPF CID-steering: NAT rebinding / client IP migration may route packets to the wrong Quinn endpoint (§5)"
                    ));
                } else if topology_cfg.ebpf_cid_routing == EbpfCidRoutingMode::Verified {
                    errors.push(format!(
                        "refusing multi-endpoint SO_REUSEPORT profile ({}) because `[topology].ebpf_cid_routing = \"verified\"` requires listener-specific `BPF_PROG_TYPE_SK_REUSEPORT` attachment evidence captured during confirmation, but no confirmation evidence was recorded; attach the program to the candidate listener's reuseport group during confirmation or explicitly opt in with `[topology].allow_unsafe_reuseport_migration = true` (§5)",
                        desc.join(", ")
                    ));
                } else {
                    errors.push(format!(
                        "refusing multi-endpoint SO_REUSEPORT profile ({}) without verified listener-specific eBPF CID-steering or explicit opt-in (§5): SO_REUSEPORT breaks QUIC connection migration unless incoming UDP packets are routed by CID (`BPF_PROG_TYPE_SK_REUSEPORT`); capture listener-specific eBPF evidence during confirmation or set `[topology].allow_unsafe_reuseport_migration = true`",
                        desc.join(", ")
                    ));
                }
            }
            Some(probe) => {
                let probe_reason = if probe.status == EbpfCidStatus::VerifiedAttached {
                    if !probe.has_listener_verified_proof(expected_prog) {
                        format!(
                            "eBPF probe `{}` lacks required listener-specific reuseport proof or does not match configured `ebpf_cid_program` ({})",
                            probe.details,
                            expected_prog.unwrap_or("<any>")
                        )
                    } else {
                        format!(
                            "eBPF probe on `{}` observed only {} reuseport socket(s), fewer than required `endpoints = {effective_required_endpoints}`",
                            probe.listener_addr.as_deref().unwrap_or("<unknown>"),
                            probe.listener_socket_count.unwrap_or(0)
                        )
                    }
                } else {
                    probe.details.clone()
                };

                if topology_cfg.allow_unsafe_reuseport_migration
                    && (topology_cfg.ebpf_cid_routing != EbpfCidRoutingMode::Verified
                        || probe.status == EbpfCidStatus::Unavailable)
                {
                    let prefix = if topology_cfg.ebpf_cid_routing == EbpfCidRoutingMode::Verified {
                        "listener-specific eBPF CID-steering verification is unavailable (falling back to explicit `allow_unsafe_reuseport_migration = true`): "
                    } else {
                        ""
                    };
                    warnings.push(format!(
                        "{prefix}SO_REUSEPORT multi-endpoint QUIC sharding enabled via explicit `allow_unsafe_reuseport_migration = true` WITHOUT verified listener eBPF CID-steering ({probe_reason}): NAT rebinding / client IP migration may route packets to the wrong Quinn endpoint (§5)"
                    ));
                } else {
                    errors.push(format!(
                        "refusing multi-endpoint SO_REUSEPORT profile ({}) because listener-specific `BPF_PROG_TYPE_SK_REUSEPORT` verification failed ({:?}): {probe_reason}",
                        desc.join(", "),
                        probe.status
                    ));
                }
            }
        }
    }

    // §9.5 Transferability warning when topology knobs are confirmed only on small hosts.
    if has_topology_knobs
        && !observed_vcpus.is_empty()
        && observed_vcpus
            .iter()
            .all(|&c| c < topology_cfg.min_confirm_vcpus)
    {
        let max_seen = observed_vcpus.iter().copied().max().unwrap_or(0);
        warnings.push(format!(
            "topology knobs confirmed only on ≤{max_seen}-vCPU runner(s) (< {} recommended `min_confirm_vcpus`): re-confirm `worker_threads` ratios, runtime splits, and `endpoints` on production-shaped multi-core hosts via `.github/workflows/tokio-tune-prod-confirm.yml` (§9.5)",
            topology_cfg.min_confirm_vcpus
        ));
    }

    let advisory_notes_md = if has_multi_endpoint
        || topology_cfg.ebpf_cid_routing != EbpfCidRoutingMode::None
        || has_split_runtimes
    {
        render_reuseport_advisory_md(
            &multi_endpoint_sections,
            topology_cfg,
            ebpf_probe,
            ebpf_verified,
            has_split_runtimes,
        )
    } else {
        String::new()
    };

    let passed = errors.is_empty();
    ReusePortGuardReport {
        has_multi_endpoint,
        max_endpoints,
        multi_endpoint_sections,
        has_topology_knobs,
        passed,
        errors,
        warnings,
        advisory_notes_md,
    }
}

/// Render Markdown advisory notes for `host-notes.md` covering QUIC
/// `SO_REUSEPORT` connection migration, `BPF_PROG_TYPE_SK_REUSEPORT` CID
/// steering, and multi-runtime core partitioning (§5, §9.5).
#[must_use]
pub fn render_reuseport_advisory_md(
    multi_endpoint_sections: &[(String, usize)],
    topology_cfg: &TopologyConfig,
    ebpf_probe: Option<&EbpfCidProbeResult>,
    ebpf_verified: bool,
    has_split_runtimes: bool,
) -> String {
    let mut out = String::new();
    out.push_str(
        "\n## QUIC `SO_REUSEPORT` & Multi-Core Topology Notes (`docs/design.md` §5, §9.5)\n\n",
    );

    if !multi_endpoint_sections.is_empty() {
        let sec_list: Vec<String> = multi_endpoint_sections
            .iter()
            .map(|(s, n)| format!("`quinn.{s}.endpoints = {n}`"))
            .collect();
        let _ = writeln!(
            out,
            "- **Active multi-endpoint sharding:** {} (requires `[socket.*].reuse_port = true`).",
            sec_list.join(", ")
        );
        out.push_str(
            "- **Connection-migration caveat (§5):** Standard Linux `SO_REUSEPORT` hashes packets by 4-tuple `(src_ip, src_port, dst_ip, dst_port)`. When a QUIC client changes IP or NAT port (connection migration), packets can land on a different Quinn endpoint socket and drop the connection unless steered by QUIC Destination Connection ID (DCID) via eBPF.\n",
        );
        let status_line = if ebpf_verified {
            let p = ebpf_probe.expect("ebpf_verified implies Some(ebpf_probe)");
            let prog_note = topology_cfg
                .ebpf_cid_program
                .as_deref()
                .map(|cfg_p| format!(" (configured `{cfg_p}`)"))
                .unwrap_or_default();
            format!(
                "✅ Verified on candidate listener `{}` (reuseport group `{}`): {}{prog_note}",
                p.listener_addr.as_deref().unwrap_or("<unknown>"),
                p.reuseport_group_id.as_deref().unwrap_or("<unknown>"),
                p.details
            )
        } else {
            match topology_cfg.ebpf_cid_routing {
                EbpfCidRoutingMode::Verified => {
                    if ebpf_probe.is_some_and(|p| p.status == EbpfCidStatus::Unavailable) {
                        "⚠️ Unverified — automated `sk_reuseport` group-attachment verification was unavailable on the confirmation host (authorized only via explicit `allow_unsafe_reuseport_migration = true`)".to_owned()
                    } else {
                        "⚠️ Unverified — missing listener-specific `sk_reuseport` confirmation evidence (authorized only via explicit `allow_unsafe_reuseport_migration = true`)".to_owned()
                    }
                }
                EbpfCidRoutingMode::AdvisoryOnly => {
                    "⚠️ Advisory-only mode — attach a `BPF_PROG_TYPE_SK_REUSEPORT` CID-steering program to the listener's reuseport group before enabling QUIC connection migration in production".to_owned()
                }
                EbpfCidRoutingMode::None => {
                    "⚠️ Unverified (`allow_unsafe_reuseport_migration = true`) — disable QUIC connection migration or attach eBPF CID steering".to_owned()
                }
            }
        };
        let _ = writeln!(out, "- **eBPF CID-steering status:** {status_line}");
        let _ = writeln!(
            out,
            "- **eBPF deployment hint:** Requires Linux ≥ `{MIN_EBPF_SK_REUSEPORT_KERNEL}` with `BPF_PROG_TYPE_SK_REUSEPORT` attached via `SO_ATTACH_REUSEPORT_EBPF` routing short-header QUIC packets using the DCID server-ID bits to the corresponding socket in a `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`. Stock Linux `ss -u -l -n -p -e` (`INET_DIAG`) and `bpftool prog list --json` / `bpftool map dump` can inspect loaded programs, candidate UDP sockets, and supporting sockarray cookie membership, but do not expose `sk_reuseport_cb->prog` group attachment directly; verify attachment with a `bpf_iter/udp` or service-side `SO_ATTACH_REUSEPORT_EBPF` verifier (or opt in explicitly with `[topology].allow_unsafe_reuseport_migration = true`)."
        );
    }

    if has_split_runtimes {
        out.push_str(
            "- **Separate I/O & compute runtimes:** Express `worker_threads` relative to `cgroup` (for example `cgroup / 4` I/O + `cgroup * 3 / 4` compute) so worker pools scale cleanly across host vCPU counts without oversubscription, and re-confirm on production-shaped multi-core hosts via `.github/workflows/tokio-tune-prod-confirm.yml`.\n",
        );
    }

    out
}
