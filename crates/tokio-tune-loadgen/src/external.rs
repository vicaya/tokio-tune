//! Optional external load generator wrapper hooks (`oha`, `ghz`, `h2load`).
//!
//! Builds argv-safe command invocations (zero shell interpolation) and parses
//! standard output summaries into a unified [`ExternalSummary`] so services
//! that already benchmark with `oha`, `ghz`, or `h2load` can plug into the
//! same reporting pipeline.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Error;

/// Supported external load generator tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExternalTool {
    /// HTTP/1.1 & HTTP/2 load generator (`oha --output-format json`).
    Oha,
    /// gRPC load generator (`ghz --format json`).
    Ghz,
    /// HTTP/2 / HTTP/3 load generator (`h2load`).
    H2load,
}

impl ExternalTool {
    /// Binary executable name.
    #[must_use]
    pub const fn program_name(self) -> &'static str {
        match self {
            Self::Oha => "oha",
            Self::Ghz => "ghz",
            Self::H2load => "h2load",
        }
    }
}

/// Specification for constructing an external load generator invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalRunSpec {
    /// External binary to invoke.
    pub tool: ExternalTool,
    /// Target URL (`oha`/`h2load`) or `host:port` (`ghz`).
    pub target: String,
    /// Target arrival rate in requests/sec (`qps` / `rps`).
    pub rate_rps: f64,
    /// Test duration.
    pub duration: Duration,
    /// Concurrency / client connection count.
    pub concurrency: usize,
    /// gRPC `.proto` path (optional, for `ghz`).
    pub proto: Option<String>,
    /// gRPC fully qualified method (required for `ghz`, e.g. `"api.V1/Get"`).
    pub method: Option<String>,
    /// Use plaintext HTTP/2 (`--insecure` for `ghz`).
    pub insecure: bool,
    /// Additional vetted CLI arguments appended after standard flags.
    pub extra_args: Vec<String>,
}

/// Argv-safe command ready for [`tokio::process::Command`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalCommand {
    /// Tool kind.
    pub tool: ExternalTool,
    /// Executable program name.
    pub program: String,
    /// Explicit argument list (never passed through a shell).
    pub args: Vec<String>,
}

/// Parsed summary returned by an external load generator (`oha`, `ghz`, `h2load`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalSummary {
    /// Tool that produced this summary.
    pub tool: ExternalTool,
    /// Total completed requests reported by the tool.
    pub total_requests: u64,
    /// Successful requests reported by the tool.
    pub succeeded: u64,
    /// Failed requests reported by the tool.
    pub failed: u64,
    /// Achieved requests per second.
    pub requests_per_sec: f64,
    /// Mean latency in nanoseconds, if reported.
    pub mean_ns: Option<u64>,
    /// Minimum latency in nanoseconds, if reported.
    pub min_ns: Option<u64>,
    /// Maximum latency in nanoseconds, if reported.
    pub max_ns: Option<u64>,
    /// p50 latency in nanoseconds, if reported.
    pub p50_ns: Option<u64>,
    /// p90 latency in nanoseconds, if reported.
    pub p90_ns: Option<u64>,
    /// p95 latency in nanoseconds, if reported.
    pub p95_ns: Option<u64>,
    /// p99 latency in nanoseconds, if reported.
    pub p99_ns: Option<u64>,
    /// p99.9 latency in nanoseconds, if reported.
    pub p999_ns: Option<u64>,
    /// Status code or gRPC code counts, if reported.
    pub status_codes: BTreeMap<String, u64>,
}

fn validate_no_control_chars(field: &str, value: &str) -> Result<(), Error> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(Error::InvalidConfig {
            field: field.to_owned(),
            reason: format!("must be non-empty and contain no control characters: `{value:?}`"),
        });
    }
    Ok(())
}

/// Build an argv-safe [`ExternalCommand`] for `oha`, `ghz`, or `h2load`.
pub fn build_command(spec: &ExternalRunSpec) -> Result<ExternalCommand, Error> {
    validate_no_control_chars("external.target", &spec.target)?;
    if !spec.rate_rps.is_finite() || spec.rate_rps <= 0.0 {
        return Err(Error::InvalidConfig {
            field: "external.rate_rps".to_owned(),
            reason: format!("must be finite and > 0, got {}", spec.rate_rps),
        });
    }
    if spec.duration.is_zero() {
        return Err(Error::InvalidConfig {
            field: "external.duration".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }
    if spec.concurrency == 0 {
        return Err(Error::InvalidConfig {
            field: "external.concurrency".to_owned(),
            reason: "must be >= 1".to_owned(),
        });
    }
    for (idx, arg) in spec.extra_args.iter().enumerate() {
        validate_no_control_chars(&format!("external.extra_args[{idx}]"), arg)?;
    }

    let dur_secs = spec.duration.as_secs().max(1);
    let qps_rounded = spec.rate_rps.round().max(1.0) as u64;
    let mut args = Vec::new();

    match spec.tool {
        ExternalTool::Oha => {
            args.push("--no-tui".to_owned());
            args.push("--output-format".to_owned());
            args.push("json".to_owned());
            args.push("-z".to_owned());
            args.push(format!("{dur_secs}s"));
            args.push("-c".to_owned());
            args.push(spec.concurrency.to_string());
            args.push("-q".to_owned());
            args.push(qps_rounded.to_string());
            args.extend(spec.extra_args.iter().cloned());
            args.push(spec.target.clone());
        }
        ExternalTool::Ghz => {
            let Some(ref method) = spec.method else {
                return Err(Error::InvalidConfig {
                    field: "external.method".to_owned(),
                    reason: "ghz requires `method` (e.g. `api.V1/Get`)".to_owned(),
                });
            };
            validate_no_control_chars("external.method", method)?;
            args.push("--format".to_owned());
            args.push("json".to_owned());
            args.push("--call".to_owned());
            args.push(method.clone());
            if let Some(ref proto) = spec.proto {
                validate_no_control_chars("external.proto", proto)?;
                args.push("--proto".to_owned());
                args.push(proto.clone());
            }
            if spec.insecure {
                args.push("--insecure".to_owned());
            }
            args.push("-z".to_owned());
            args.push(format!("{dur_secs}s"));
            args.push("-c".to_owned());
            args.push(spec.concurrency.to_string());
            args.push("--rps".to_owned());
            args.push(qps_rounded.to_string());
            args.extend(spec.extra_args.iter().cloned());
            args.push(spec.target.clone());
        }
        ExternalTool::H2load => {
            // h2load's `--rps` is per client (`-c`), whereas `ExternalRunSpec::rate_rps`
            // is the aggregate target rate across all clients.
            let per_client_rps = spec.rate_rps / (spec.concurrency as f64);
            if !per_client_rps.is_finite() || per_client_rps < 1e-6 {
                return Err(Error::InvalidConfig {
                    field: "external.rate_rps".to_owned(),
                    reason: format!(
                        "h2load per-client rate ({} / {} = {per_client_rps}) is below minimum representable positive --rps (0 means unlimited in h2load)",
                        spec.rate_rps, spec.concurrency
                    ),
                });
            }
            let rps_arg = format_h2load_rps(per_client_rps);
            args.push("-D".to_owned());
            args.push(dur_secs.to_string());
            args.push("-c".to_owned());
            args.push(spec.concurrency.to_string());
            args.push("--rps".to_owned());
            args.push(rps_arg);
            args.extend(spec.extra_args.iter().cloned());
            args.push(spec.target.clone());
        }
    }

    Ok(ExternalCommand {
        tool: spec.tool,
        program: spec.tool.program_name().to_owned(),
        args,
    })
}

fn format_h2load_rps(per_client_rps: f64) -> String {
    let rounded = per_client_rps.round();
    if (per_client_rps - rounded).abs() < 1e-9 && rounded >= 1.0 && rounded <= u64::MAX as f64 {
        (rounded as u64).to_string()
    } else {
        let s = format!("{per_client_rps:.6}");
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    }
}

/// Execute an [`ExternalCommand`] directly without a shell and parse its
/// output into [`ExternalSummary`].
pub async fn run_external_command(cmd: &ExternalCommand) -> Result<ExternalSummary, Error> {
    let output = tokio::process::Command::new(&cmd.program)
        .args(&cmd.args)
        .output()
        .await
        .map_err(|source| Error::Io {
            op: "spawn external load generator",
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::External {
            tool: cmd.tool.program_name(),
            reason: format!("exited with {}: {}", output.status, stderr.trim()),
        });
    }
    let stdout = String::from_utf8(output.stdout).map_err(|e| Error::External {
        tool: cmd.tool.program_name(),
        reason: format!("non-UTF-8 stdout: {e}"),
    })?;
    match cmd.tool {
        ExternalTool::Oha => parse_oha_json(&stdout),
        ExternalTool::Ghz => parse_ghz_json(&stdout),
        ExternalTool::H2load => parse_h2load_output(&stdout),
    }
}

/// Parse JSON output from `oha --output-format json`.
pub fn parse_oha_json(raw: &str) -> Result<ExternalSummary, Error> {
    let root: Value = serde_json::from_str(raw).map_err(|e| Error::External {
        tool: "oha",
        reason: format!("invalid JSON: {e}"),
    })?;
    let summary = root.get("summary").ok_or_else(|| Error::External {
        tool: "oha",
        reason: "missing `summary` object".to_owned(),
    })?;
    let requests_per_sec = summary
        .get("requestsPerSec")
        .and_then(Value::as_f64)
        .ok_or_else(|| Error::External {
            tool: "oha",
            reason: "missing `summary.requestsPerSec`".to_owned(),
        })?;
    let success_rate = summary
        .get("successRate")
        .and_then(Value::as_f64)
        .unwrap_or(1.0)
        .clamp(0.0, 1.0);

    let mut status_codes = BTreeMap::new();
    let mut total_from_dist = 0u64;
    if let Some(dist) = root
        .get("statusCodeDistribution")
        .and_then(Value::as_object)
    {
        for (code, val) in dist {
            if let Some(n) = val.as_u64() {
                status_codes.insert(code.clone(), n);
                total_from_dist = total_from_dist.saturating_add(n);
            }
        }
    }
    let error_count: u64 = root
        .get("errorDistribution")
        .and_then(Value::as_object)
        .map(|m| m.values().filter_map(Value::as_u64).sum())
        .unwrap_or(0);
    let total_requests = total_from_dist.saturating_add(error_count);
    let succeeded = if total_requests > 0 {
        total_from_dist.min(((total_requests as f64) * success_rate).round() as u64)
    } else {
        0
    };
    let failed = total_requests.saturating_sub(succeeded);

    let pct = root.get("latencyPercentiles");
    Ok(ExternalSummary {
        tool: ExternalTool::Oha,
        total_requests,
        succeeded,
        failed,
        requests_per_sec,
        mean_ns: summary
            .get("average")
            .and_then(Value::as_f64)
            .and_then(secs_to_ns),
        min_ns: summary
            .get("fastest")
            .and_then(Value::as_f64)
            .and_then(secs_to_ns),
        max_ns: summary
            .get("slowest")
            .and_then(Value::as_f64)
            .and_then(secs_to_ns),
        p50_ns: pct
            .and_then(|p| p.get("p50"))
            .and_then(Value::as_f64)
            .and_then(secs_to_ns),
        p90_ns: pct
            .and_then(|p| p.get("p90"))
            .and_then(Value::as_f64)
            .and_then(secs_to_ns),
        p95_ns: pct
            .and_then(|p| p.get("p95"))
            .and_then(Value::as_f64)
            .and_then(secs_to_ns),
        p99_ns: pct
            .and_then(|p| p.get("p99"))
            .and_then(Value::as_f64)
            .and_then(secs_to_ns),
        p999_ns: pct
            .and_then(|p| p.get("p99.9"))
            .and_then(Value::as_f64)
            .and_then(secs_to_ns),
        status_codes,
    })
}

/// Parse JSON output from `ghz --format json`.
pub fn parse_ghz_json(raw: &str) -> Result<ExternalSummary, Error> {
    let root: Value = serde_json::from_str(raw).map_err(|e| Error::External {
        tool: "ghz",
        reason: format!("invalid JSON: {e}"),
    })?;
    let total_requests =
        root.get("count")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::External {
                tool: "ghz",
                reason: "missing `count`".to_owned(),
            })?;
    let requests_per_sec =
        root.get("rps")
            .and_then(Value::as_f64)
            .ok_or_else(|| Error::External {
                tool: "ghz",
                reason: "missing `rps`".to_owned(),
            })?;

    let mut status_codes = BTreeMap::new();
    let mut succeeded = 0u64;
    if let Some(dist) = root
        .get("statusCodeDistribution")
        .and_then(Value::as_object)
    {
        for (code, val) in dist {
            if let Some(n) = val.as_u64() {
                if code.eq_ignore_ascii_case("OK") || code == "0" {
                    succeeded = succeeded.saturating_add(n);
                }
                status_codes.insert(code.clone(), n);
            }
        }
    }
    let failed = total_requests.saturating_sub(succeeded);

    let mut p50_ns = None;
    let mut p90_ns = None;
    let mut p95_ns = None;
    let mut p99_ns = None;
    let mut p999_ns = None;
    if let Some(arr) = root.get("latencyDistribution").and_then(Value::as_array) {
        for item in arr {
            let Some(pct) = item.get("percentage").and_then(Value::as_f64) else {
                continue;
            };
            let Some(lat) = item.get("latency").and_then(Value::as_u64) else {
                continue;
            };
            if (pct - 50.0).abs() < 0.05 {
                p50_ns = Some(lat);
            } else if (pct - 90.0).abs() < 0.05 {
                p90_ns = Some(lat);
            } else if (pct - 95.0).abs() < 0.05 {
                p95_ns = Some(lat);
            } else if (pct - 99.0).abs() < 0.05 {
                p99_ns = Some(lat);
            } else if (pct - 99.9).abs() < 0.05 {
                p999_ns = Some(lat);
            }
        }
    }

    Ok(ExternalSummary {
        tool: ExternalTool::Ghz,
        total_requests,
        succeeded,
        failed,
        requests_per_sec,
        mean_ns: root.get("average").and_then(Value::as_u64),
        min_ns: root.get("fastest").and_then(Value::as_u64),
        max_ns: root.get("slowest").and_then(Value::as_u64),
        p50_ns,
        p90_ns,
        p95_ns,
        p99_ns,
        p999_ns,
        status_codes,
    })
}

/// Parse standard text summary output from `h2load`.
pub fn parse_h2load_output(raw: &str) -> Result<ExternalSummary, Error> {
    let mut requests_per_sec = None;
    let mut total_requests = None;
    let mut succeeded = None;
    let mut failed = None;
    let mut min_ns = None;
    let mut max_ns = None;
    let mut mean_ns = None;
    let mut status_codes = BTreeMap::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("finished in ") {
            // e.g. `finished in 10.00s, 12345.67 req/s, 15.20MB/s`
            for part in trimmed.split(',') {
                let p = part.trim();
                if let Some(num_s) = p.strip_suffix("req/s") {
                    requests_per_sec = num_s.trim().parse::<f64>().ok();
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("requests:") {
            // e.g. `requests: 100000 total, 100000 started, 100000 done, 99990 succeeded, 10 failed, ...`
            for part in rest.split(',') {
                let tokens: Vec<&str> = part.split_whitespace().collect();
                if tokens.len() >= 2
                    && let Ok(val) = tokens[0].parse::<u64>()
                {
                    match tokens[1] {
                        "total" => total_requests = Some(val),
                        "succeeded" => succeeded = Some(val),
                        "failed" => failed = Some(val),
                        _ => {}
                    }
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("status codes:") {
            // e.g. `status codes: 99990 2xx, 0 3xx, 0 4xx, 10 5xx`
            for part in rest.split(',') {
                let tokens: Vec<&str> = part.split_whitespace().collect();
                if tokens.len() >= 2
                    && let Ok(val) = tokens[0].parse::<u64>()
                {
                    status_codes.insert(tokens[1].to_owned(), val);
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("time for request:") {
            // e.g. `time for request:      120us     18.42ms      1.45ms       890us    91.20%`
            let cols: Vec<&str> = rest.split_whitespace().collect();
            if cols.len() >= 3 {
                min_ns = parse_h2load_duration_ns(cols[0]);
                max_ns = parse_h2load_duration_ns(cols[1]);
                mean_ns = parse_h2load_duration_ns(cols[2]);
            }
        }
    }

    let requests_per_sec = requests_per_sec.ok_or_else(|| Error::External {
        tool: "h2load",
        reason: "missing `finished in ..., <N> req/s` line".to_owned(),
    })?;
    let total_requests = total_requests.ok_or_else(|| Error::External {
        tool: "h2load",
        reason: "missing `requests: <N> total, ...` line".to_owned(),
    })?;
    let succeeded = succeeded.unwrap_or(0);
    let failed = failed.unwrap_or_else(|| total_requests.saturating_sub(succeeded));

    Ok(ExternalSummary {
        tool: ExternalTool::H2load,
        total_requests,
        succeeded,
        failed,
        requests_per_sec,
        mean_ns,
        min_ns,
        max_ns,
        p50_ns: None,
        p90_ns: None,
        p95_ns: None,
        p99_ns: None,
        p999_ns: None,
        status_codes,
    })
}

fn secs_to_ns(secs: f64) -> Option<u64> {
    if secs.is_finite() && secs >= 0.0 {
        let ns = (secs * 1_000_000_000.0).round();
        if ns <= u64::MAX as f64 {
            return Some(ns as u64);
        }
    }
    None
}

fn parse_h2load_duration_ns(token: &str) -> Option<u64> {
    if let Some(v) = token.strip_suffix("ns") {
        v.parse::<f64>().ok().map(|n| n.max(0.0).round() as u64)
    } else if let Some(v) = token
        .strip_suffix("us")
        .or_else(|| token.strip_suffix("µs"))
    {
        v.parse::<f64>()
            .ok()
            .map(|n| (n.max(0.0) * 1_000.0).round() as u64)
    } else if let Some(v) = token.strip_suffix("ms") {
        v.parse::<f64>()
            .ok()
            .map(|n| (n.max(0.0) * 1_000_000.0).round() as u64)
    } else if let Some(v) = token.strip_suffix('s') {
        v.parse::<f64>().ok().and_then(secs_to_ns)
    } else {
        None
    }
}
