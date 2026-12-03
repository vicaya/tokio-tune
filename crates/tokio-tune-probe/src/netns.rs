//! In-namespace Linux `/proc/net/snmp`, `/proc/net/netstat`, `/proc/net/snmp6`
//! parsers, strict missing-counter delta tracking, and `nstat -az` cross-check
//! (`docs/design.md` §6.2, §8).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::Error;

/// Canonical `nstat`-compatible counter keys required by the §6.2 / §8 network
/// health guard. Missing any of these in a trial snapshot forces the harness
/// to discard the trial rather than scoring missing data as zero drops.
pub const REQUIRED_GUARD_COUNTERS: &[&str] = &[
    "UdpInDatagrams",
    "UdpOutDatagrams",
    "UdpRcvbufErrors",
    "UdpSndbufErrors",
    "UdpInErrors",
    "TcpInSegs",
    "TcpOutSegs",
    "TcpRetransSegs",
    "TcpInErrs",
    "TcpExtListenOverflows",
    "TcpExtListenDrops",
];

/// Error and retransmission counters that must match tightly (default `0`
/// tolerance) when cross-checking the in-process probe against
/// `ip netns exec <ns> nstat -az`, including `TcpRetransSegs` required by the
/// §6.2 LAN zero-retransmit-increase guard.
pub const STRICT_ERROR_COUNTERS: &[&str] = &[
    "UdpRcvbufErrors",
    "UdpSndbufErrors",
    "UdpInErrors",
    "Udp6RcvbufErrors",
    "Udp6SndbufErrors",
    "TcpRetransSegs",
    "TcpInErrs",
    "TcpExtListenOverflows",
    "TcpExtListenDrops",
    "TcpExtTCPSynRetrans",
    "TcpExtTCPRetransFail",
];

/// Non-monotonic gauge or static configuration fields present in `/proc/net/snmp`
/// that may legitimately decrease between snapshots and must not trigger
/// counter-regression failures.
const NON_MONOTONIC_GAUGE_KEYS: &[&str] = &[
    "IpForwarding",
    "IpDefaultTTL",
    "TcpRtoAlgorithm",
    "TcpRtoMin",
    "TcpRtoMax",
    "TcpMaxConn",
    "TcpCurrEstab",
];

/// Point-in-time snapshot of network-namespace transport counters read from
/// `/proc/net/snmp`, `/proc/net/netstat`, and optionally `/proc/net/snmp6`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportCountersSnapshot {
    /// Network namespace inode symlink target from `/proc/self/ns/net`
    /// (e.g. `"net:[4026531833]"`), if readable.
    pub netns_inode: Option<String>,
    /// `true` when `/proc/net/snmp` was read and parsed cleanly.
    pub snmp_available: bool,
    /// `true` when `/proc/net/netstat` was read and parsed cleanly.
    pub netstat_available: bool,
    /// `true` when `/proc/net/snmp6` was read and parsed cleanly.
    pub snmp6_available: bool,
    /// Canonical `nstat`-compatible counter name → value map.
    pub counters: BTreeMap<String, u64>,
    /// Any keys from [`REQUIRED_GUARD_COUNTERS`] missing in this snapshot.
    pub missing_required_counters: Vec<String>,
    /// Non-fatal parse error notes if a `/proc/net/*` file existed but failed
    /// validation (causes `snmp_available`/`netstat_available` to be `false`).
    pub parse_errors: Vec<String>,
}

impl TransportCountersSnapshot {
    /// Construct a [`TransportCountersSnapshot`] directly from a counter map
    /// (for example parsed from fixtures or `nstat -az`).
    #[must_use]
    pub fn from_counters(
        netns_inode: Option<String>,
        counters: BTreeMap<String, u64>,
        snmp_available: bool,
        netstat_available: bool,
        snmp6_available: bool,
    ) -> Self {
        let missing_required_counters = find_missing_required(&counters);
        Self {
            netns_inode,
            snmp_available,
            netstat_available,
            snmp6_available,
            counters,
            missing_required_counters,
            parse_errors: Vec::new(),
        }
    }

    /// Return `true` if the network namespace identity and all
    /// [`REQUIRED_GUARD_COUNTERS`] were captured cleanly.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.netns_inode.as_deref().is_some_and(|s| !s.is_empty())
            && self.snmp_available
            && self.netstat_available
            && self.missing_required_counters.is_empty()
            && self.parse_errors.is_empty()
    }

    /// Look up a counter by canonical `nstat` name.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<u64> {
        self.counters.get(key).copied()
    }

    /// `UdpRcvbufErrors` counter, if present.
    #[must_use]
    pub fn udp_rcvbuf_errors(&self) -> Option<u64> {
        self.get("UdpRcvbufErrors")
    }

    /// `UdpSndbufErrors` counter, if present.
    #[must_use]
    pub fn udp_sndbuf_errors(&self) -> Option<u64> {
        self.get("UdpSndbufErrors")
    }

    /// `Udp6RcvbufErrors` counter, if present.
    #[must_use]
    pub fn udp6_rcvbuf_errors(&self) -> Option<u64> {
        self.get("Udp6RcvbufErrors")
    }

    /// `Udp6SndbufErrors` counter, if present.
    #[must_use]
    pub fn udp6_sndbuf_errors(&self) -> Option<u64> {
        self.get("Udp6SndbufErrors")
    }

    /// `TcpRetransSegs` counter, if present.
    #[must_use]
    pub fn tcp_retrans_segs(&self) -> Option<u64> {
        self.get("TcpRetransSegs")
    }

    /// `TcpExtListenOverflows` counter, if present.
    #[must_use]
    pub fn tcp_ext_listen_overflows(&self) -> Option<u64> {
        self.get("TcpExtListenOverflows")
    }

    /// `TcpExtListenDrops` counter, if present.
    #[must_use]
    pub fn tcp_ext_listen_drops(&self) -> Option<u64> {
        self.get("TcpExtListenDrops")
    }
}

/// Transport counter deltas between two [`TransportCountersSnapshot`]s, with
/// explicit missing-counter, counter-regression, and verified netns-identity
/// detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportCountersDelta {
    /// Network namespace inode of `before` snapshot.
    pub before_netns_inode: Option<String>,
    /// Network namespace inode of `after` snapshot.
    pub after_netns_inode: Option<String>,
    /// `true` iff BOTH `before` and `after` recorded a non-empty, identical
    /// network namespace identity. Required for [`Self::complete`] to be `true`.
    pub netns_verified: bool,
    /// `true` when `before` and `after` observed differing network namespace
    /// identities (or only one side was readable).
    pub netns_mismatch: bool,
    /// Per-counter deltas (`after - before`) for monotonic counters present in
    /// both snapshots.
    pub deltas: BTreeMap<String, u64>,
    /// Any [`REQUIRED_GUARD_COUNTERS`] missing in either `before` or `after`.
    pub missing_counters: Vec<String>,
    /// Any monotonic counters where `after < before`.
    pub regressed_counters: Vec<String>,
    /// Any parse errors carried over from `before` or `after`.
    pub parse_errors: Vec<String>,
    /// `true` iff both snapshots verified the same network namespace and all
    /// required counters were present without regression or parse errors. A
    /// trial with `complete == false` MUST be discarded rather than scored as
    /// zero drops (§8).
    pub complete: bool,
}

impl TransportCountersDelta {
    /// Compute transport counter deltas between `before` and `after`.
    #[must_use]
    pub fn between(before: &TransportCountersSnapshot, after: &TransportCountersSnapshot) -> Self {
        let netns_verified = matches!(
            (&before.netns_inode, &after.netns_inode),
            (Some(a), Some(b)) if !a.is_empty() && a == b
        );
        let netns_mismatch = before.netns_inode != after.netns_inode;

        let mut missing_counters = Vec::new();
        for &req in REQUIRED_GUARD_COUNTERS {
            if !before.counters.contains_key(req) || !after.counters.contains_key(req) {
                missing_counters.push(req.to_owned());
            }
        }
        // If any optional strict error/retransmission counter was present in one
        // snapshot and vanished in the other, flag it missing rather than silently
        // dropping it.
        for &strict_key in STRICT_ERROR_COUNTERS {
            if !REQUIRED_GUARD_COUNTERS.contains(&strict_key)
                && before.counters.contains_key(strict_key)
                    != after.counters.contains_key(strict_key)
            {
                missing_counters.push(strict_key.to_owned());
            }
        }

        let mut deltas = BTreeMap::new();
        let mut regressed_counters = Vec::new();
        for (key, &b_val) in &before.counters {
            if NON_MONOTONIC_GAUGE_KEYS.contains(&key.as_str()) {
                continue;
            }
            if let Some(&a_val) = after.counters.get(key) {
                match a_val.checked_sub(b_val) {
                    Some(diff) => {
                        deltas.insert(key.clone(), diff);
                    }
                    None => {
                        regressed_counters.push(key.clone());
                    }
                }
            }
        }

        let mut parse_errors = before.parse_errors.clone();
        parse_errors.extend(after.parse_errors.iter().cloned());

        let complete = netns_verified
            && before.snmp_available
            && before.netstat_available
            && after.snmp_available
            && after.netstat_available
            && !netns_mismatch
            && missing_counters.is_empty()
            && regressed_counters.is_empty()
            && parse_errors.is_empty();

        Self {
            before_netns_inode: before.netns_inode.clone(),
            after_netns_inode: after.netns_inode.clone(),
            netns_verified,
            netns_mismatch,
            deltas,
            missing_counters,
            regressed_counters,
            parse_errors,
            complete,
        }
    }

    /// Return `true` when all required guard counters are present and valid.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    /// Look up a counter delta by canonical `nstat` name.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<u64> {
        self.deltas.get(key).copied()
    }

    /// Delta `UdpRcvbufErrors`.
    #[must_use]
    pub fn udp_rcvbuf_errors(&self) -> Option<u64> {
        self.get("UdpRcvbufErrors")
    }

    /// Delta `UdpSndbufErrors`.
    #[must_use]
    pub fn udp_sndbuf_errors(&self) -> Option<u64> {
        self.get("UdpSndbufErrors")
    }

    /// Combined UDP receive + send buffer errors across IPv4 (required) and
    /// IPv6 (when captured). Returns `None` if IPv4 UDP buffer error counters
    /// are missing (never defaults missing counters to 0).
    #[must_use]
    pub fn total_udp_buf_errors(&self) -> Option<u64> {
        let mut total = self
            .udp_rcvbuf_errors()?
            .saturating_add(self.udp_sndbuf_errors()?);
        if let Some(v6_rx) = self.get("Udp6RcvbufErrors") {
            total = total.saturating_add(v6_rx);
        }
        if let Some(v6_tx) = self.get("Udp6SndbufErrors") {
            total = total.saturating_add(v6_tx);
        }
        Some(total)
    }

    /// Delta `TcpRetransSegs`.
    #[must_use]
    pub fn tcp_retrans_segs(&self) -> Option<u64> {
        self.get("TcpRetransSegs")
    }

    /// Delta `TcpExtListenOverflows`.
    #[must_use]
    pub fn tcp_ext_listen_overflows(&self) -> Option<u64> {
        self.get("TcpExtListenOverflows")
    }

    /// Delta `TcpExtListenDrops`.
    #[must_use]
    pub fn tcp_ext_listen_drops(&self) -> Option<u64> {
        self.get("TcpExtListenDrops")
    }
}

/// Read the current network namespace's transport counters from `/proc/net/*`
/// and `/proc/self/ns/net`.
#[must_use]
pub fn read_transport_counters() -> TransportCountersSnapshot {
    read_transport_counters_from_sysroot(Path::new("/"))
}

/// Read transport counters from a real or mock Linux sysroot.
#[must_use]
pub fn read_transport_counters_from_sysroot(root: &Path) -> TransportCountersSnapshot {
    let netns_inode = fs::read_link(root.join("proc/self/ns/net"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());

    let mut counters = BTreeMap::new();
    let mut parse_errors = Vec::new();

    let snmp_available = match fs::read_to_string(root.join("proc/net/snmp")) {
        Ok(raw) => match parse_proc_net_paired(&raw, "/proc/net/snmp") {
            Ok(parsed) => {
                counters.extend(parsed);
                true
            }
            Err(err) => {
                parse_errors.push(err.to_string());
                false
            }
        },
        Err(_) => false,
    };

    let netstat_available = match fs::read_to_string(root.join("proc/net/netstat")) {
        Ok(raw) => match parse_proc_net_paired(&raw, "/proc/net/netstat") {
            Ok(parsed) => {
                counters.extend(parsed);
                true
            }
            Err(err) => {
                parse_errors.push(err.to_string());
                false
            }
        },
        Err(_) => false,
    };

    let snmp6_available = match fs::read_to_string(root.join("proc/net/snmp6")) {
        Ok(raw) => match parse_proc_net_snmp6(&raw) {
            Ok(parsed) => {
                counters.extend(parsed);
                true
            }
            Err(err) => {
                parse_errors.push(err.to_string());
                false
            }
        },
        Err(_) => false,
    };

    let missing_required_counters = find_missing_required(&counters);

    TransportCountersSnapshot {
        netns_inode,
        snmp_available,
        netstat_available,
        snmp6_available,
        counters,
        missing_required_counters,
        parse_errors,
    }
}

fn find_missing_required(counters: &BTreeMap<String, u64>) -> Vec<String> {
    REQUIRED_GUARD_COUNTERS
        .iter()
        .filter(|&&key| !counters.contains_key(key))
        .map(|&key| key.to_owned())
        .collect()
}

/// Parse Linux `/proc/net/snmp` or `/proc/net/netstat` paired header/value
/// lines into canonical `nstat`-compatible counter names (e.g. `Udp:` +
/// `RcvbufErrors` → `UdpRcvbufErrors`).
pub fn parse_proc_net_paired(raw: &str, source_name: &str) -> Result<BTreeMap<String, u64>, Error> {
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if !lines.len().is_multiple_of(2) {
        return Err(Error::ParseProc {
            source_name: source_name.to_owned(),
            reason: format!(
                "expected even number of header/value lines, got {}",
                lines.len()
            ),
        });
    }

    let mut out = BTreeMap::new();
    for &[header_line, value_line] in lines.as_chunks::<2>().0 {
        let (hdr_prefix, hdr_rest) =
            header_line
                .split_once(':')
                .ok_or_else(|| Error::ParseProc {
                    source_name: source_name.to_owned(),
                    reason: format!("missing `:` in header line `{header_line}`"),
                })?;
        let (val_prefix, val_rest) =
            value_line.split_once(':').ok_or_else(|| Error::ParseProc {
                source_name: source_name.to_owned(),
                reason: format!("missing `:` in value line `{value_line}`"),
            })?;

        let hdr_prefix = hdr_prefix.trim();
        let val_prefix = val_prefix.trim();
        if hdr_prefix.is_empty() || hdr_prefix != val_prefix {
            return Err(Error::ParseProc {
                source_name: source_name.to_owned(),
                reason: format!(
                    "mismatched protocol prefix: header `{hdr_prefix}` vs values `{val_prefix}`"
                ),
            });
        }

        let cols: Vec<&str> = hdr_rest.split_whitespace().collect();
        let vals: Vec<&str> = val_rest.split_whitespace().collect();
        if cols.len() != vals.len() {
            return Err(Error::ParseProc {
                source_name: source_name.to_owned(),
                reason: format!(
                    "column count mismatch for `{hdr_prefix}`: {} headers vs {} values",
                    cols.len(),
                    vals.len()
                ),
            });
        }

        for (col, val_str) in cols.into_iter().zip(vals) {
            let full_key = format!("{hdr_prefix}{col}");
            if let Ok(v) = val_str.parse::<u64>() {
                out.insert(full_key, v);
            } else if let Ok(signed) = val_str.parse::<i64>() {
                if signed < 0 && full_key == "TcpMaxConn" {
                    // Linux sets Tcp: MaxConn = -1 to mean dynamic connection limit.
                    continue;
                }
                return Err(Error::ParseProc {
                    source_name: source_name.to_owned(),
                    reason: format!("unexpected negative value `{val_str}` for `{full_key}`"),
                });
            } else {
                return Err(Error::ParseProc {
                    source_name: source_name.to_owned(),
                    reason: format!("non-integer value `{val_str}` for `{full_key}`"),
                });
            }
        }
    }

    Ok(out)
}

/// Parse Linux `/proc/net/snmp6` key-value lines (e.g. `Udp6RcvbufErrors 0`).
pub fn parse_proc_net_snmp6(raw: &str) -> Result<BTreeMap<String, u64>, Error> {
    let mut out = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val_str) = parts.next() else {
            return Err(Error::ParseProc {
                source_name: "/proc/net/snmp6".to_owned(),
                reason: format!("missing value for `{key}`"),
            });
        };
        if parts.next().is_some() {
            return Err(Error::ParseProc {
                source_name: "/proc/net/snmp6".to_owned(),
                reason: format!("unexpected extra token on line `{trimmed}`"),
            });
        }
        let val = val_str.parse::<u64>().map_err(|_| Error::ParseProc {
            source_name: "/proc/net/snmp6".to_owned(),
            reason: format!("non-integer value `{val_str}` for `{key}`"),
        })?;
        out.insert(key.to_owned(), val);
    }
    Ok(out)
}

/// Parse the stdout of `ip netns exec <ns> nstat -az` into a canonical counter
/// map for §8 cross-checking against the in-process probe.
pub fn parse_nstat_output(raw: &str) -> Result<BTreeMap<String, u64>, Error> {
    let mut out = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val_str) = parts.next() else {
            return Err(Error::ParseProc {
                source_name: "nstat -az".to_owned(),
                reason: format!("missing value for `{key}`"),
            });
        };
        let val = val_str.parse::<u64>().map_err(|_| Error::ParseProc {
            source_name: "nstat -az".to_owned(),
            reason: format!("non-integer counter value `{val_str}` for `{key}`"),
        })?;
        out.insert(key.to_owned(), val);
    }
    Ok(out)
}

/// Tolerance policy for cross-checking in-process probe transport counter
/// deltas against external `ip netns exec <ns> nstat -az` snapshots (§8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossCheckTolerance {
    /// Maximum allowed absolute difference for strict error and retransmission
    /// counters (`UdpRcvbufErrors`, `UdpSndbufErrors`, `TcpRetransSegs`,
    /// `TcpInErrs`, `ListenOverflows`, `ListenDrops`, etc.). Defaults to `0`
    /// (exact match).
    pub max_error_counter_diff: u64,
    /// Maximum allowed absolute difference for ordinary traffic/volume counters
    /// (`UdpInDatagrams`, `UdpOutDatagrams`, `TcpInSegs`, `TcpOutSegs`) to
    /// accommodate minor capture skew between the IPC fetch and `nstat`.
    pub max_traffic_counter_diff: u64,
}

impl Default for CrossCheckTolerance {
    fn default() -> Self {
        Self {
            max_error_counter_diff: 0,
            max_traffic_counter_diff: 64,
        }
    }
}

/// Single counter discrepancy found while cross-checking probe vs `nstat -az`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterMismatch {
    /// Canonical counter key.
    pub counter: String,
    /// Delta observed by the in-process probe.
    pub probe_delta: u64,
    /// Delta observed by `ip netns exec <ns> nstat -az`.
    pub nstat_delta: u64,
    /// Allowed maximum absolute difference for this counter.
    pub max_allowed_diff: u64,
}

/// Result of cross-checking a [`TransportCountersDelta`] against `nstat -az`
/// snapshots (`docs/design.md` §8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NstatCrossCheckReport {
    /// `true` if the probe delta itself was complete.
    pub probe_complete: bool,
    /// Counters present in `nstat` (or required) that were unavailable in the
    /// in-process probe delta (distinguished from a measured zero).
    pub missing_in_probe: Vec<String>,
    /// Required or probe-reported strict counters missing from `nstat_before`
    /// or `nstat_after`.
    pub missing_in_nstat: Vec<String>,
    /// Counters that regressed (`after < before`) in `nstat`.
    pub nstat_regressed: Vec<String>,
    /// Counters whose `|probe_delta - nstat_delta|` exceeded tolerance.
    pub mismatches: Vec<CounterMismatch>,
}

impl NstatCrossCheckReport {
    /// Return `true` iff both sources are complete and agree within tolerance.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.probe_complete
            && self.missing_in_probe.is_empty()
            && self.missing_in_nstat.is_empty()
            && self.nstat_regressed.is_empty()
            && self.mismatches.is_empty()
    }
}

/// Cross-check an in-process [`TransportCountersDelta`] against external
/// before/after `ip netns exec <ns> nstat -az` counter maps (`docs/design.md` §8).
#[must_use]
pub fn cross_check_with_nstat(
    probe: &TransportCountersDelta,
    nstat_before: &BTreeMap<String, u64>,
    nstat_after: &BTreeMap<String, u64>,
    tolerance: CrossCheckTolerance,
) -> NstatCrossCheckReport {
    let mut missing_in_probe = Vec::new();
    let mut missing_in_nstat = Vec::new();
    let mut nstat_regressed = Vec::new();
    let mut mismatches = Vec::new();

    let mut keys_to_check: Vec<&str> = REQUIRED_GUARD_COUNTERS.to_vec();
    for &strict_key in STRICT_ERROR_COUNTERS {
        if REQUIRED_GUARD_COUNTERS.contains(&strict_key) {
            continue;
        }
        let probe_has = probe.deltas.contains_key(strict_key);
        let nstat_has =
            nstat_before.contains_key(strict_key) || nstat_after.contains_key(strict_key);
        if probe_has || nstat_has {
            keys_to_check.push(strict_key);
        }
    }

    for key in keys_to_check {
        let probe_delta = probe.get(key);
        let nstat_pair = (
            nstat_before.get(key).copied(),
            nstat_after.get(key).copied(),
        );

        let Some(probe_delta) = probe_delta else {
            missing_in_probe.push(key.to_owned());
            if let (Some(nb), Some(na)) = nstat_pair {
                if na < nb {
                    nstat_regressed.push(key.to_owned());
                }
            } else {
                missing_in_nstat.push(key.to_owned());
            }
            continue;
        };

        let (Some(nb), Some(na)) = nstat_pair else {
            missing_in_nstat.push(key.to_owned());
            continue;
        };
        let Some(nstat_delta) = na.checked_sub(nb) else {
            nstat_regressed.push(key.to_owned());
            continue;
        };
        let max_allowed_diff = if STRICT_ERROR_COUNTERS.contains(&key) {
            tolerance.max_error_counter_diff
        } else {
            tolerance.max_traffic_counter_diff
        };
        if probe_delta.abs_diff(nstat_delta) > max_allowed_diff {
            mismatches.push(CounterMismatch {
                counter: key.to_owned(),
                probe_delta,
                nstat_delta,
                max_allowed_diff,
            });
        }
    }

    NstatCrossCheckReport {
        probe_complete: probe.is_complete(),
        missing_in_probe,
        missing_in_nstat,
        nstat_regressed,
        mismatches,
    }
}
