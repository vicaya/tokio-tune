//! Multi-core topology search (`worker_threads` relative-to-host ratios,
//! separate I/O vs compute runtimes, `quinn.*.endpoints > 1`), explicit
//! `SO_REUSEPORT` connection-migration safety guards, and optional eBPF
//! `BPF_PROG_TYPE_SK_REUSEPORT` QUIC CID-steering verification & advisory
//! notes (`docs/design.md` §5, §9.5; Phase 6 / P6.2).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use semver::Version;
use serde::{Deserialize, Serialize};
use tokio_tune::{Bounds, CountExpr, EvalContext, Profile};

use crate::harness_config::{EbpfCidRoutingMode, KnobValue, TopologyConfig};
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

/// Outcome of probing Linux for an attached `sk_reuseport` eBPF CID-steering program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EbpfCidStatus {
    /// Confirmed an attached `sk_reuseport` BPF program matching the expected filter.
    VerifiedAttached,
    /// `bpftool` ran cleanly but no matching `sk_reuseport` program was attached.
    NotAttached,
    /// Could not inspect BPF programs (missing `bpftool`, insufficient privileges, or non-Linux).
    Unavailable,
}

/// Result of inspecting host eBPF `sk_reuseport` programs via `bpftool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfCidProbeResult {
    /// Verification status.
    pub status: EbpfCidStatus,
    /// Matched BPF program name (when `VerifiedAttached`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_name: Option<String>,
    /// Matched BPF program numeric ID (when `VerifiedAttached`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_id: Option<u64>,
    /// Diagnostic explanation.
    pub details: String,
}

/// Parse `bpftool prog list --json` output looking for a `sk_reuseport` eBPF
/// program (optionally filtered by `expected_program` substring/name).
#[must_use]
pub fn parse_bpftool_reuseport_json(
    stdout: &str,
    expected_program: Option<&str>,
) -> EbpfCidProbeResult {
    let val: serde_json::Value = match serde_json::from_str(stdout) {
        Ok(v) => v,
        Err(e) => {
            return EbpfCidProbeResult {
                status: EbpfCidStatus::Unavailable,
                program_name: None,
                program_id: None,
                details: format!("failed to parse `bpftool prog list --json`: {e}"),
            };
        }
    };
    let Some(arr) = val.as_array() else {
        return EbpfCidProbeResult {
            status: EbpfCidStatus::Unavailable,
            program_name: None,
            program_id: None,
            details: "`bpftool prog list --json` output was not a JSON array".to_owned(),
        };
    };

    let expected_leaf = expected_program
        .map(|s| s.rsplit('/').next().unwrap_or(s).trim())
        .filter(|s| !s.is_empty());

    for item in arr {
        let ptype = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !ptype.eq_ignore_ascii_case("sk_reuseport") {
            continue;
        }
        let pname = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("sk_reuseport")
            .to_owned();
        let pid = item.get("id").and_then(serde_json::Value::as_u64);
        if let Some(want) = expected_leaf
            && !pname.contains(want)
        {
            continue;
        }
        return EbpfCidProbeResult {
            status: EbpfCidStatus::VerifiedAttached,
            program_name: Some(pname.clone()),
            program_id: pid,
            details: format!(
                "verified attached BPF_PROG_TYPE_SK_REUSEPORT program `{pname}`{}",
                pid.map(|i| format!(" (id {i})")).unwrap_or_default()
            ),
        };
    }

    EbpfCidProbeResult {
        status: EbpfCidStatus::NotAttached,
        program_name: None,
        program_id: None,
        details: match expected_leaf {
            Some(want) => format!(
                "no attached `sk_reuseport` eBPF program matching `{want}` found via bpftool"
            ),
            None => "no attached `sk_reuseport` eBPF program found via bpftool".to_owned(),
        },
    }
}

/// Probe the host for an attached `BPF_PROG_TYPE_SK_REUSEPORT` program via
/// `bpftool prog list --json` using `runner`.
#[must_use]
pub fn probe_ebpf_cid_steering<R: CommandRunner + ?Sized>(
    runner: &R,
    expected_program: Option<&str>,
) -> EbpfCidProbeResult {
    let req = ExecRequest::new("bpftool")
        .args(["prog", "list", "--json"])
        .timeout(Duration::from_secs(10));
    match runner.run(&req) {
        Ok(out) if out.is_success() => parse_bpftool_reuseport_json(&out.stdout, expected_program),
        Ok(out) => EbpfCidProbeResult {
            status: EbpfCidStatus::Unavailable,
            program_name: None,
            program_id: None,
            details: format!(
                "`bpftool prog list --json` exited with status {}: {}",
                out.exit_code,
                out.stderr.trim()
            ),
        },
        Err(err) => EbpfCidProbeResult {
            status: EbpfCidStatus::Unavailable,
            program_name: None,
            program_id: None,
            details: format!("bpftool unavailable: {err}"),
        },
    }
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
/// `reuse_port = true` coherence, eBPF CID-steering verification, and multi-core
/// confirmation vCPU sufficiency for `profile` (`docs/design.md` §5, §9.5).
#[must_use]
pub fn evaluate_profile_topology_safety(
    profile: &Profile,
    topology_cfg: &TopologyConfig,
    observed_vcpus: &[usize],
    ebpf_probe: Option<&EbpfCidProbeResult>,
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
    let has_worker_threads_knob = profile.runtime.values().any(|rt| {
        rt.worker_threads.is_some() || rt.when.iter().any(|ov| ov.worker_threads.is_some())
    });
    let has_split_runtimes = profile.runtime.len() > 1;
    let has_topology_knobs = has_multi_endpoint || has_worker_threads_knob || has_split_runtimes;

    let live_ebpf_verified =
        ebpf_probe.is_some_and(|p| p.status == EbpfCidStatus::VerifiedAttached);
    let config_ebpf_verified = topology_cfg.ebpf_cid_routing == EbpfCidRoutingMode::Verified
        && topology_cfg
            .ebpf_cid_program
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    let ebpf_verified = config_ebpf_verified || live_ebpf_verified;

    if has_multi_endpoint {
        if !ebpf_verified && !topology_cfg.allow_unsafe_reuseport_migration {
            let desc: Vec<String> = multi_endpoint_sections
                .iter()
                .map(|(s, n)| format!("quinn.{s}.endpoints={n}"))
                .collect();
            errors.push(format!(
                "refusing multi-endpoint SO_REUSEPORT profile ({}) without verified eBPF CID-steering or explicit opt-in (§5): SO_REUSEPORT breaks QUIC connection migration unless incoming UDP packets are routed by CID (`BPF_PROG_TYPE_SK_REUSEPORT`); set `[topology].ebpf_cid_routing = \"verified\"` with `ebpf_cid_program` or `[topology].allow_unsafe_reuseport_migration = true`",
                desc.join(", ")
            ));
        } else if !ebpf_verified && topology_cfg.allow_unsafe_reuseport_migration {
            warnings.push(
                "SO_REUSEPORT multi-endpoint QUIC sharding enabled via explicit `allow_unsafe_reuseport_migration = true` WITHOUT verified eBPF CID-steering: NAT rebinding / client IP migration may route packets to the wrong Quinn endpoint (§5)".to_owned(),
            );
        }

        if let Some(probe) = ebpf_probe
            && topology_cfg.ebpf_cid_routing == EbpfCidRoutingMode::Verified
            && probe.status == EbpfCidStatus::NotAttached
        {
            errors.push(format!(
                "config claims `[topology].ebpf_cid_routing = \"verified\"` but live bpftool probe found no matching sk_reuseport program: {}",
                probe.details
            ));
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
        let status_line = match (topology_cfg.ebpf_cid_routing, ebpf_probe) {
            (_, Some(p)) if p.status == EbpfCidStatus::VerifiedAttached => {
                format!("✅ Verified live via bpftool: {}", p.details)
            }
            (EbpfCidRoutingMode::Verified, _) => {
                let prog = topology_cfg
                    .ebpf_cid_program
                    .as_deref()
                    .unwrap_or("<unspecified>");
                format!("✅ Declared verified (`ebpf_cid_program = \"{prog}\"`)")
            }
            (EbpfCidRoutingMode::AdvisoryOnly, _) => {
                "⚠️ Advisory-only mode — attach a `BPF_PROG_TYPE_SK_REUSEPORT` CID-steering program before enabling QUIC connection migration in production".to_owned()
            }
            (EbpfCidRoutingMode::None, _) => {
                "⚠️ Unverified (`allow_unsafe_reuseport_migration = true`) — disable QUIC connection migration or attach eBPF CID steering".to_owned()
            }
        };
        let _ = writeln!(out, "- **eBPF CID-steering status:** {status_line}");
        let _ = writeln!(
            out,
            "- **eBPF deployment hint:** Requires Linux ≥ `{MIN_EBPF_SK_REUSEPORT_KERNEL}` with `BPF_PROG_TYPE_SK_REUSEPORT` attached via `SO_ATTACH_REUSEPORT_EBPF` routing short-header QUIC packets using the DCID server-ID bits to the corresponding socket in a `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`. Verify live attachment with `sudo bpftool prog list --json | jq '.[] | select(.type==\"sk_reuseport\")'`."
        );
    }

    if has_split_runtimes {
        out.push_str(
            "- **Separate I/O & compute runtimes:** Express `worker_threads` relative to `cgroup` (for example `cgroup / 4` I/O + `cgroup * 3 / 4` compute) so worker pools scale cleanly across host vCPU counts without oversubscription, and re-confirm on production-shaped multi-core hosts via `.github/workflows/tokio-tune-prod-confirm.yml`.\n",
        );
    }

    out
}
