//! Safe (`#![forbid(unsafe_code)]`) Linux process CPU usage reader from
//! `/proc/self/stat`, `/proc/self/auxv` (`AT_CLKTCK`), and `/proc/self/status`.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::Error;

/// Default Linux `USER_HZ` (`CLK_TCK = 100`) used when `/proc/self/auxv` does
/// not advertise `AT_CLKTCK`.
pub const DEFAULT_CLK_TCK_HZ: u64 = 100;

/// Point-in-time process CPU and scheduling statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessCpuSnapshot {
    /// `true` when `/proc/self/stat` was successfully read and parsed.
    pub available: bool,
    /// Clock ticks per second (`AT_CLKTCK`) used to convert ticks to nanoseconds.
    pub clk_tck_hz: u64,
    /// `true` when `clk_tck_hz` was read directly from `/proc/self/auxv`.
    pub clk_tck_detected: bool,
    /// Cumulative user-mode CPU time in nanoseconds (`utime`).
    pub user_ns: u64,
    /// Cumulative kernel-mode CPU time in nanoseconds (`stime`).
    pub system_ns: u64,
    /// Cumulative waited-for children user CPU time in nanoseconds (`cutime`).
    pub children_user_ns: u64,
    /// Cumulative waited-for children kernel CPU time in nanoseconds (`cstime`).
    pub children_system_ns: u64,
    /// Current number of threads in this process (`num_threads`).
    pub num_threads: Option<u64>,
    /// Cumulative voluntary context switches from `/proc/self/status`, if present.
    pub voluntary_ctxt_switches: Option<u64>,
    /// Cumulative involuntary context switches from `/proc/self/status`, if present.
    pub nonvoluntary_ctxt_switches: Option<u64>,
    /// Resident set size (`VmRSS`) in bytes from `/proc/self/status`, if present.
    pub rss_bytes: Option<u64>,
}

impl ProcessCpuSnapshot {
    /// Total process CPU time (`user_ns + system_ns`) in nanoseconds.
    #[must_use]
    pub const fn total_ns(&self) -> u64 {
        self.user_ns.saturating_add(self.system_ns)
    }

    /// Unavailable placeholder snapshot (e.g. non-Linux host or unreadable `/proc`).
    #[must_use]
    pub const fn unavailable() -> Self {
        Self {
            available: false,
            clk_tck_hz: DEFAULT_CLK_TCK_HZ,
            clk_tck_detected: false,
            user_ns: 0,
            system_ns: 0,
            children_user_ns: 0,
            children_system_ns: 0,
            num_threads: None,
            voluntary_ctxt_switches: None,
            nonvoluntary_ctxt_switches: None,
            rss_bytes: None,
        }
    }
}

/// Process CPU usage delta across a measurement interval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessCpuDelta {
    /// User-mode CPU time consumed during the interval (nanoseconds).
    pub user_ns: u64,
    /// Kernel-mode CPU time consumed during the interval (nanoseconds).
    pub system_ns: u64,
    /// Total process CPU time (`user_ns + system_ns`, nanoseconds).
    pub total_ns: u64,
    /// Wall-clock duration of the interval (nanoseconds).
    pub wall_elapsed_ns: u64,
    /// Mean CPU cores utilized (`total_ns / wall_elapsed_ns`), if `wall_elapsed_ns > 0`.
    pub cpu_utilization_cores: Option<f64>,
    /// Voluntary context switches during the interval, if available.
    pub voluntary_ctxt_switches_delta: Option<u64>,
    /// Involuntary context switches during the interval, if available.
    pub nonvoluntary_ctxt_switches_delta: Option<u64>,
}

impl ProcessCpuDelta {
    /// Compute CPU consumption delta between `before` and `after` over
    /// `wall_elapsed_ns`.
    pub fn between(
        before: &ProcessCpuSnapshot,
        after: &ProcessCpuSnapshot,
        wall_elapsed_ns: u64,
    ) -> Result<Self, Error> {
        if !before.available || !after.available {
            return Err(Error::CpuMetricsUnavailable);
        }
        let user_ns =
            after
                .user_ns
                .checked_sub(before.user_ns)
                .ok_or_else(|| Error::CounterRegression {
                    counter: "cpu.user_ns".to_owned(),
                    before: before.user_ns,
                    after: after.user_ns,
                })?;
        let system_ns = after
            .system_ns
            .checked_sub(before.system_ns)
            .ok_or_else(|| Error::CounterRegression {
                counter: "cpu.system_ns".to_owned(),
                before: before.system_ns,
                after: after.system_ns,
            })?;
        let total_ns = user_ns.saturating_add(system_ns);
        let cpu_utilization_cores =
            (wall_elapsed_ns > 0).then(|| total_ns as f64 / wall_elapsed_ns as f64);

        let voluntary_ctxt_switches_delta = match (
            before.voluntary_ctxt_switches,
            after.voluntary_ctxt_switches,
        ) {
            (Some(b), Some(a)) => a.checked_sub(b),
            _ => None,
        };
        let nonvoluntary_ctxt_switches_delta = match (
            before.nonvoluntary_ctxt_switches,
            after.nonvoluntary_ctxt_switches,
        ) {
            (Some(b), Some(a)) => a.checked_sub(b),
            _ => None,
        };

        Ok(Self {
            user_ns,
            system_ns,
            total_ns,
            wall_elapsed_ns,
            cpu_utilization_cores,
            voluntary_ctxt_switches_delta,
            nonvoluntary_ctxt_switches_delta,
        })
    }

    /// Compute CPU-seconds per completed request (`docs/design.md` §6.2 idle
    /// CPU/request guard), returning `None` when `requests == 0`.
    #[must_use]
    pub fn cpu_seconds_per_request(&self, requests: u64) -> Option<f64> {
        if requests == 0 {
            return None;
        }
        Some((self.total_ns as f64 / 1_000_000_000.0) / requests as f64)
    }
}

/// Read the current process's CPU snapshot from `/proc/self/*`.
#[must_use]
pub fn read_process_cpu() -> ProcessCpuSnapshot {
    read_process_cpu_from_sysroot(Path::new("/"))
}

/// Read process CPU stats from a real or mock Linux sysroot.
#[must_use]
pub fn read_process_cpu_from_sysroot(root: &Path) -> ProcessCpuSnapshot {
    let auxv_tck = fs::read(root.join("proc/self/auxv"))
        .ok()
        .and_then(|bytes| parse_auxv_clk_tck(&bytes));
    let (clk_tck_hz, clk_tck_detected) = match auxv_tck {
        Some(hz) => (hz, true),
        None => (DEFAULT_CLK_TCK_HZ, false),
    };

    let Ok(stat_raw) = fs::read_to_string(root.join("proc/self/stat")) else {
        return ProcessCpuSnapshot::unavailable();
    };
    let Ok(mut snap) = parse_proc_stat(&stat_raw, clk_tck_hz) else {
        return ProcessCpuSnapshot::unavailable();
    };
    snap.clk_tck_detected = clk_tck_detected;

    if let Ok(status_raw) = fs::read_to_string(root.join("proc/self/status")) {
        let (vol, nonvol, rss) = parse_proc_status(&status_raw);
        snap.voluntary_ctxt_switches = vol;
        snap.nonvoluntary_ctxt_switches = nonvol;
        snap.rss_bytes = rss;
    }

    snap
}

/// Parse `AT_CLKTCK` (tag `17`) from `/proc/self/auxv` bytes without `unsafe`.
#[must_use]
pub fn parse_auxv_clk_tck(bytes: &[u8]) -> Option<u64> {
    const AT_CLKTCK: usize = 17;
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
        if key == AT_CLKTCK && val > 0 {
            return Some(val as u64);
        }
    }
    None
}

fn ticks_to_ns(ticks: u64, clk_tck_hz: u64) -> u64 {
    let nanos = (u128::from(ticks) * 1_000_000_000u128) / u128::from(clk_tck_hz);
    u64::try_from(nanos).unwrap_or(u64::MAX)
}

/// Parse a `/proc/<pid>/stat` line using `clk_tck_hz`.
///
/// Correctly handles arbitrary `comm` process names containing whitespace or
/// nested parentheses by locating the **last** `')'` delimiter per `proc(5)`.
pub fn parse_proc_stat(raw: &str, clk_tck_hz: u64) -> Result<ProcessCpuSnapshot, Error> {
    if clk_tck_hz == 0 {
        return Err(Error::ParseProc {
            source_name: "/proc/self/stat".to_owned(),
            reason: "clk_tck_hz must be > 0".to_owned(),
        });
    }

    let close_paren = raw.rfind(')').ok_or_else(|| Error::ParseProc {
        source_name: "/proc/self/stat".to_owned(),
        reason: "missing closing `)` after comm field".to_owned(),
    })?;
    let after_comm = &raw[close_paren + 1..];
    let fields: Vec<&str> = after_comm.split_whitespace().collect();

    // After `(comm)`, index 0 is field 3 (state):
    //   11 -> utime (field 14)
    //   12 -> stime (field 15)
    //   13 -> cutime (field 16)
    //   14 -> cstime (field 17)
    //   17 -> num_threads (field 20)
    if fields.len() <= 17 {
        return Err(Error::ParseProc {
            source_name: "/proc/self/stat".to_owned(),
            reason: format!(
                "expected at least 18 fields after `(comm)`, got {}",
                fields.len()
            ),
        });
    }

    let parse_u64 = |idx: usize, name: &str| -> Result<u64, Error> {
        fields[idx].parse::<u64>().map_err(|_| Error::ParseProc {
            source_name: "/proc/self/stat".to_owned(),
            reason: format!("invalid `{name}` field `{}`", fields[idx]),
        })
    };

    let utime = parse_u64(11, "utime")?;
    let stime = parse_u64(12, "stime")?;
    let cutime = parse_u64(13, "cutime")?;
    let cstime = parse_u64(14, "cstime")?;
    let num_threads = parse_u64(17, "num_threads")?;

    Ok(ProcessCpuSnapshot {
        available: true,
        clk_tck_hz,
        clk_tck_detected: false,
        user_ns: ticks_to_ns(utime, clk_tck_hz),
        system_ns: ticks_to_ns(stime, clk_tck_hz),
        children_user_ns: ticks_to_ns(cutime, clk_tck_hz),
        children_system_ns: ticks_to_ns(cstime, clk_tck_hz),
        num_threads: Some(num_threads),
        voluntary_ctxt_switches: None,
        nonvoluntary_ctxt_switches: None,
        rss_bytes: None,
    })
}

fn parse_proc_status(raw: &str) -> (Option<u64>, Option<u64>, Option<u64>) {
    let mut voluntary = None;
    let mut nonvoluntary = None;
    let mut rss_bytes = None;

    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("voluntary_ctxt_switches:") {
            voluntary = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("nonvoluntary_ctxt_switches:") {
            nonvoluntary = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("VmRSS:") {
            let mut parts = rest.split_whitespace();
            if let Some(num_str) = parts.next()
                && let Ok(num) = num_str.parse::<u64>()
            {
                let unit = parts.next().unwrap_or("kB");
                rss_bytes = match unit {
                    "kB" | "KiB" => num.checked_mul(1024),
                    "B" => Some(num),
                    _ => None,
                };
            }
        }
    }

    (voluntary, nonvoluntary, rss_bytes)
}
