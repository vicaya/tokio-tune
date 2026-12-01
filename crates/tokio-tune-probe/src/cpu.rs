//! Safe (`#![forbid(unsafe_code)]`) Linux process CPU usage and per-thread
//! context-switch reader from `/proc/self/stat`, `/proc/self/auxv`
//! (`AT_CLKTCK`), `/proc/self/status`, and `/proc/self/task/*/status`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::Error;

/// Default Linux `USER_HZ` (`CLK_TCK = 100`) used when `/proc/self/auxv` does
/// not advertise `AT_CLKTCK`.
pub const DEFAULT_CLK_TCK_HZ: u64 = 100;

/// Per-thread cumulative context-switch and scheduler runtime counters read
/// from `/proc/self/task/<tid>/{status,schedstat}` and thread identity
/// (`starttime`) from `/proc/self/task/<tid>/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadContextSwitches {
    /// Kernel thread start time in clock ticks after boot (`starttime`, field
    /// 22 of `/proc/self/task/<tid>/stat`), used to detect Linux TID reuse
    /// when a transient thread exits and a new thread inherits the same TID.
    #[serde(default)]
    pub start_time_ticks: Option<u64>,
    /// Cumulative voluntary context switches for this OS thread.
    pub voluntary: u64,
    /// Cumulative involuntary context switches for this OS thread.
    pub nonvoluntary: u64,
    /// Cumulative CPU execution time for this OS thread in nanoseconds (field 1
    /// of `/proc/self/task/<tid>/schedstat`, `se.sum_exec_runtime`), when
    /// exposed by the kernel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_runtime_ns: Option<u64>,
}

/// Point-in-time process CPU and scheduling statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessCpuSnapshot {
    /// `true` when `/proc/self/stat` was successfully read and parsed.
    pub available: bool,
    /// Clock ticks per second (`AT_CLKTCK`) used to convert ticks to nanoseconds.
    pub clk_tck_hz: u64,
    /// `true` when `clk_tck_hz` was read directly from `/proc/self/auxv`.
    pub clk_tck_detected: bool,
    /// Process start time after system boot in clock ticks (`starttime`, field
    /// 22 of `/proc/self/stat`), used to distinguish process incarnations even
    /// when a container reuses the same PID.
    pub start_time_ticks: Option<u64>,
    /// Cumulative process-wide user-mode CPU time in nanoseconds (`utime`).
    pub user_ns: u64,
    /// Cumulative process-wide kernel-mode CPU time in nanoseconds (`stime`).
    pub system_ns: u64,
    /// Cumulative waited-for children user CPU time in nanoseconds (`cutime`).
    pub children_user_ns: u64,
    /// Cumulative waited-for children kernel CPU time in nanoseconds (`cstime`).
    pub children_system_ns: u64,
    /// Current number of threads in this process (`num_threads`).
    pub num_threads: Option<u64>,
    /// Per-thread cumulative context-switch counters keyed by Linux TID from
    /// `/proc/self/task/<tid>/status` (covers all Tokio worker and blocking
    /// threads, unlike `/proc/self/status` which only reports the thread-group
    /// leader).
    #[serde(default)]
    pub thread_ctxt_switches: BTreeMap<u64, ThreadContextSwitches>,
    /// Cumulative voluntary context switches for the **thread-group leader
    /// thread only** (read from `/proc/self/status`; does NOT include worker
    /// threads).
    pub leader_voluntary_ctxt_switches: Option<u64>,
    /// Cumulative involuntary context switches for the **thread-group leader
    /// thread only** (read from `/proc/self/status`; does NOT include worker
    /// threads).
    pub leader_nonvoluntary_ctxt_switches: Option<u64>,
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
            start_time_ticks: None,
            user_ns: 0,
            system_ns: 0,
            children_user_ns: 0,
            children_system_ns: 0,
            num_threads: None,
            thread_ctxt_switches: BTreeMap::new(),
            leader_voluntary_ctxt_switches: None,
            leader_nonvoluntary_ctxt_switches: None,
            rss_bytes: None,
        }
    }
}

/// Process CPU usage delta across a measurement interval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessCpuDelta {
    /// Process-wide user-mode CPU time consumed during the interval (nanoseconds).
    pub user_ns: u64,
    /// Process-wide kernel-mode CPU time consumed during the interval (nanoseconds).
    pub system_ns: u64,
    /// Total process-wide CPU time in nanoseconds. Uses nanosecond-resolution
    /// per-thread `/proc/self/task/<tid>/schedstat` deltas when every thread is
    /// identity-verified and no thread exited mid-interval, falling back to
    /// `user_ns + system_ns` from `/proc/self/stat`.
    pub total_ns: u64,
    /// Wall-clock duration of the interval (nanoseconds).
    pub wall_elapsed_ns: u64,
    /// Mean CPU cores utilized (`total_ns / wall_elapsed_ns`), if `wall_elapsed_ns > 0`.
    pub cpu_utilization_cores: Option<f64>,
    /// Process-wide voluntary context-switch delta summed across all OS threads
    /// observed in `/proc/self/task/<tid>/status` (surviving threads' deltas
    /// plus newly spawned threads' totals). `None` when per-thread task stats
    /// were unavailable in either snapshot.
    pub voluntary_ctxt_switches_delta: Option<u64>,
    /// Process-wide involuntary context-switch delta summed across all OS
    /// threads observed in `/proc/self/task/<tid>/status`. `None` when
    /// per-thread task stats were unavailable in either snapshot.
    pub nonvoluntary_ctxt_switches_delta: Option<u64>,
    /// Number of OS threads present in `before` that exited before `after`
    /// (their final switches after `before` are no longer visible in `/proc/self/task`).
    pub exited_threads_during_interval: usize,
    /// Thread-group leader-only voluntary context-switch delta from
    /// `/proc/self/status` (does NOT include Tokio worker threads).
    pub leader_voluntary_ctxt_switches_delta: Option<u64>,
    /// Thread-group leader-only involuntary context-switch delta from
    /// `/proc/self/status` (does NOT include Tokio worker threads).
    pub leader_nonvoluntary_ctxt_switches_delta: Option<u64>,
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
        let mut total_ns = user_ns.saturating_add(system_ns);

        let (
            voluntary_ctxt_switches_delta,
            nonvoluntary_ctxt_switches_delta,
            exited_threads_during_interval,
            schedstat_total_ns,
        ) = if !before.thread_ctxt_switches.is_empty() && !after.thread_ctxt_switches.is_empty() {
            let mut vol_sum = 0u64;
            let mut nonvol_sum = 0u64;
            let mut exited = 0usize;
            let mut identity_verified = true;
            let mut schedstat_ok = before.num_threads
                == Some(before.thread_ctxt_switches.len() as u64)
                && after.num_threads == Some(after.thread_ctxt_switches.len() as u64);
            let mut schedstat_sum = 0u64;
            for (tid, after_sw) in &after.thread_ctxt_switches {
                if let Some(before_sw) = before.thread_ctxt_switches.get(tid) {
                    match (before_sw.start_time_ticks, after_sw.start_time_ticks) {
                        (Some(b_start), Some(a_start)) if b_start == a_start => {
                            let dv = after_sw
                                .voluntary
                                .checked_sub(before_sw.voluntary)
                                .ok_or_else(|| Error::CounterRegression {
                                    counter: format!("cpu.task.{tid}.voluntary_ctxt_switches"),
                                    before: before_sw.voluntary,
                                    after: after_sw.voluntary,
                                })?;
                            let dnv = after_sw
                                .nonvoluntary
                                .checked_sub(before_sw.nonvoluntary)
                                .ok_or_else(|| Error::CounterRegression {
                                    counter: format!("cpu.task.{tid}.nonvoluntary_ctxt_switches"),
                                    before: before_sw.nonvoluntary,
                                    after: after_sw.nonvoluntary,
                                })?;
                            vol_sum = vol_sum.saturating_add(dv);
                            nonvol_sum = nonvol_sum.saturating_add(dnv);
                            if schedstat_ok {
                                if let (Some(b_ns), Some(a_ns)) =
                                    (before_sw.exec_runtime_ns, after_sw.exec_runtime_ns)
                                    && let Some(d_ns) = a_ns.checked_sub(b_ns)
                                {
                                    schedstat_sum = schedstat_sum.saturating_add(d_ns);
                                } else {
                                    schedstat_ok = false;
                                }
                            }
                        }
                        (Some(_), Some(_)) => {
                            // Linux reused `tid` for a different thread incarnation: treat the
                            // earlier thread as exited and attribute all of the replacement
                            // thread's switches to this interval without subtracting the dead
                            // thread's totals.
                            exited = exited.saturating_add(1);
                            schedstat_ok = false;
                            vol_sum = vol_sum.saturating_add(after_sw.voluntary);
                            nonvol_sum = nonvol_sum.saturating_add(after_sw.nonvoluntary);
                        }
                        _ => {
                            // Cannot verify whether `tid` is the same thread incarnation or a
                            // reused TID without `starttime` on both snapshots; fail closed.
                            identity_verified = false;
                            schedstat_ok = false;
                            break;
                        }
                    }
                } else {
                    // Thread spawned during the interval: all of its switches occurred in-window.
                    vol_sum = vol_sum.saturating_add(after_sw.voluntary);
                    nonvol_sum = nonvol_sum.saturating_add(after_sw.nonvoluntary);
                    if schedstat_ok {
                        if let Some(a_ns) = after_sw.exec_runtime_ns {
                            schedstat_sum = schedstat_sum.saturating_add(a_ns);
                        } else {
                            schedstat_ok = false;
                        }
                    }
                }
            }
            if identity_verified {
                exited = exited.saturating_add(
                    before
                        .thread_ctxt_switches
                        .keys()
                        .filter(|tid| !after.thread_ctxt_switches.contains_key(*tid))
                        .count(),
                );
                let high_res = (exited == 0 && schedstat_ok).then_some(schedstat_sum);
                (Some(vol_sum), Some(nonvol_sum), exited, high_res)
            } else {
                (None, None, 0, None)
            }
        } else {
            (None, None, 0, None)
        };

        if let Some(ns) = schedstat_total_ns {
            let clk_tck = before.clk_tck_hz.min(after.clk_tck_hz).max(1);
            let tick_ns = 1_000_000_000u64 / clk_tck;
            // Reject per-thread runtime totals that either collapse a non-zero
            // `/proc/self/stat` delta to zero or trail `/proc/self/stat` by more
            // than 3 clock ticks (indicating ephemeral threads spawned, consumed
            // CPU, and exited strictly between `before` and `after`).
            let consistent_with_stat = (ns > 0 || total_ns == 0)
                && ns.saturating_add(3u64.saturating_mul(tick_ns)) >= total_ns;
            if consistent_with_stat {
                total_ns = ns;
            }
        }
        let cpu_utilization_cores =
            (wall_elapsed_ns > 0).then(|| total_ns as f64 / wall_elapsed_ns as f64);

        let leader_voluntary_ctxt_switches_delta = match (
            before.leader_voluntary_ctxt_switches,
            after.leader_voluntary_ctxt_switches,
        ) {
            (Some(b), Some(a)) => a.checked_sub(b),
            _ => None,
        };
        let leader_nonvoluntary_ctxt_switches_delta = match (
            before.leader_nonvoluntary_ctxt_switches,
            after.leader_nonvoluntary_ctxt_switches,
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
            exited_threads_during_interval,
            leader_voluntary_ctxt_switches_delta,
            leader_nonvoluntary_ctxt_switches_delta,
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
        snap.leader_voluntary_ctxt_switches = vol;
        snap.leader_nonvoluntary_ctxt_switches = nonvol;
        snap.rss_bytes = rss;
    }

    snap.thread_ctxt_switches = read_thread_ctxt_switches(root);

    snap
}

fn parse_stat_start_time_ticks(raw: &str) -> Option<u64> {
    let close_paren = raw.rfind(')')?;
    let after_comm = &raw[close_paren + 1..];
    // Field 22 (`starttime`) is index 19 after `(comm)`.
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

fn parse_proc_schedstat_exec_ns(raw: &str) -> Option<u64> {
    let mut parts = raw.split_whitespace();
    let exec_ns = parts.next()?.parse::<u64>().ok()?;
    let wait_ns = parts.next()?.parse::<u64>().ok()?;
    let pcount = parts.next()?.parse::<u64>().ok()?;
    // Linux `proc_pid_schedstat` prints `"0 0 0\n"` when `sched_info_on()` is
    // disabled (`kernel.sched_schedstats = 0` and `task_delayacct = 0`).
    if exec_ns == 0 && wait_ns == 0 && pcount == 0 {
        return None;
    }
    Some(exec_ns)
}

fn parse_proc_sched_exec_ns(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        if key.trim() != "se.sum_exec_runtime" {
            continue;
        }
        let trimmed = val.trim();
        if let Some((ms_str, frac_str)) = trimmed.split_once('.') {
            if frac_str.is_empty() || !frac_str.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let ms = ms_str.parse::<u64>().ok()?;
            let mut frac_ns = 0u64;
            let mut digits = 0u32;
            for ch in frac_str.chars().take(6) {
                let d = ch.to_digit(10)?;
                frac_ns = frac_ns * 10 + u64::from(d);
                digits += 1;
            }
            for _ in digits..6 {
                frac_ns *= 10;
            }
            return ms.checked_mul(1_000_000)?.checked_add(frac_ns);
        }
        return trimmed.parse::<u64>().ok()?.checked_mul(1_000_000);
    }
    None
}

fn read_thread_ctxt_switches(root: &Path) -> BTreeMap<u64, ThreadContextSwitches> {
    let mut out = BTreeMap::new();
    let Ok(entries) = fs::read_dir(root.join("proc/self/task")) else {
        return out;
    };
    for entry in entries.flatten() {
        let Some(tid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        let Ok(stat_before) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(start_before) = parse_stat_start_time_ticks(&stat_before) else {
            continue;
        };
        let Ok(raw) = fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let exec_runtime_ns = fs::read_to_string(entry.path().join("schedstat"))
            .ok()
            .and_then(|s| parse_proc_schedstat_exec_ns(&s))
            .or_else(|| {
                fs::read_to_string(entry.path().join("sched"))
                    .ok()
                    .and_then(|s| parse_proc_sched_exec_ns(&s))
            });
        let Ok(stat_after) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        if parse_stat_start_time_ticks(&stat_after) != Some(start_before) {
            continue;
        }
        let (vol, nonvol, _) = parse_proc_status(&raw);
        if let (Some(voluntary), Some(nonvoluntary)) = (vol, nonvol) {
            out.insert(
                tid,
                ThreadContextSwitches {
                    start_time_ticks: Some(start_before),
                    voluntary,
                    nonvoluntary,
                    exec_runtime_ns,
                },
            );
        }
    }
    out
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
    //   19 -> starttime (field 22)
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
    let start_time_ticks = if fields.len() > 19 {
        Some(parse_u64(19, "starttime")?)
    } else {
        None
    };

    Ok(ProcessCpuSnapshot {
        available: true,
        clk_tck_hz,
        clk_tck_detected: false,
        start_time_ticks,
        user_ns: ticks_to_ns(utime, clk_tck_hz),
        system_ns: ticks_to_ns(stime, clk_tck_hz),
        children_user_ns: ticks_to_ns(cutime, clk_tck_hz),
        children_system_ns: ticks_to_ns(cstime, clk_tck_hz),
        num_threads: Some(num_threads),
        thread_ctxt_switches: BTreeMap::new(),
        leader_voluntary_ctxt_switches: None,
        leader_nonvoluntary_ctxt_switches: None,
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
