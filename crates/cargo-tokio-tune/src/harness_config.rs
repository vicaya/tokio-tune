//! Harness configuration (`tokio-tune.toml`) parser and validator
//! (`docs/design.md` §8, §10.3, §11).
//!
//! Covers `[target]`, `[[workload]]`, `[[scenario]]`, `[slo]`, `[objective]`,
//! `[space.{tokio,quinn,h2,http1,socket,sysctl}]`, and `[lightsail]`
//! (`[[lightsail.topology]]`). Derived sysctl keys (§7.1) are explicitly
//! rejected from `[space.sysctl]`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use tokio_tune::{Bandwidth, ByteSize, DurationSpec, Percent};

/// Default Ethernet MTU used when computing BDP-safe `tc netem` packet queue
/// `limit` values (§8).
pub const DEFAULT_NETEM_MTU_BYTES: u64 = 1500;

/// Minimum `tc netem` packet queue limit (matches Linux `tc netem` default).
pub const MIN_NETEM_LIMIT_PACKETS: u32 = 1000;

/// Minimum allowed AWS Lightsail orphan-cleanup TTL (1 hour, §10.3 / §10.5).
pub const MIN_LIGHTSAIL_TTL: Duration = Duration::from_secs(3600);

/// Derived sysctl keys computed deterministically from `profile.toml` buffers
/// and `[network]` BDP (§7.1). These MUST NEVER appear in `[space.sysctl]`.
pub const DERIVED_SYSCTL_KEYS: &[&str] = &[
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
    "net.ipv4.udp_mem",
    "net.core.optmem_max",
];

/// Empirical kernel networking sysctls permitted under `[space.sysctl]` (§7.1).
pub const SEARCHED_SYSCTL_KEYS: &[&str] = &[
    "net.core.default_qdisc",
    "net.ipv4.tcp_congestion_control",
    "net.ipv4.tcp_notsent_lowat",
    "net.ipv4.tcp_slow_start_after_idle",
    "net.ipv4.tcp_autocorking",
    "net.core.busy_poll",
    "net.core.busy_read",
    "net.core.netdev_max_backlog",
    "net.core.netdev_budget",
];

const KNOWN_TOKIO_KNOBS: &[&str] = &[
    "worker_threads",
    "max_blocking_threads",
    "event_interval",
    "global_queue_interval",
    "max_io_events_per_tick",
    "disable_lifo_slot",
];

const KNOWN_QUINN_KNOBS: &[&str] = &[
    "congestion",
    "initial_rtt",
    "receive_window",
    "stream_receive_window",
    "send_window",
    "max_concurrent_bidi_streams",
    "initial_mtu",
    "mtu_discovery",
    "keep_alive_interval",
    "max_idle_timeout",
    "ack_frequency",
    "endpoints",
];

const KNOWN_H2_KNOBS: &[&str] = &[
    "tcp_nodelay",
    "adaptive_window",
    "initial_stream_window",
    "initial_connection_window",
    "max_concurrent_streams",
    "max_frame_size",
    "keepalive_interval",
];

const KNOWN_HTTP1_KNOBS: &[&str] = &["tcp_nodelay", "max_buf_size"];

const KNOWN_SOCKET_KNOBS: &[&str] = &["recv_buffer", "send_buffer", "reuse_port", "tcp_nodelay"];

/// Errors returned while loading or validating `tokio-tune.toml`.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Failed to read configuration file from disk.
    #[error("failed to read harness config {}: {source}", path.display())]
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// TOML syntax or schema deserialization error.
    #[error("failed to parse harness config TOML: {0}")]
    Toml(#[from] toml::de::Error),

    /// Semantic validation error on a specific configuration field.
    #[error("invalid harness config `{field}`: {reason}")]
    Validation {
        /// Dotted TOML field path (e.g. `space.sysctl.net.core.rmem_max`).
        field: String,
        /// Human-readable explanation.
        reason: String,
    },
}

fn validation_err(field: impl Into<String>, reason: impl Into<String>) -> ConfigError {
    ConfigError::Validation {
        field: field.into(),
        reason: reason.into(),
    }
}

fn has_forbidden_control(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn validate_identifier(field: &str, value: &str) -> Result<(), ConfigError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed != value {
        return Err(validation_err(
            field,
            "identifier must be non-empty without leading or trailing whitespace",
        ));
    }
    if value
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        || value.contains("..")
    {
        return Err(validation_err(
            field,
            format!(
                "identifier `{value}` may only contain ASCII alphanumerics, `-`, `_`, `.` (no `..`)"
            ),
        ));
    }
    Ok(())
}

/// Top-level `tokio-tune.toml` harness configuration (§8, §10.3, §11).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessConfig {
    /// Target service invocation, readiness probe, and CPU isolation (`[target]`).
    pub target: TargetConfig,
    /// Weighted mixed-traffic workloads (`[[workload]]`, at least one required).
    #[serde(rename = "workload")]
    pub workloads: Vec<WorkloadSpec>,
    /// Network scenarios (`[[scenario]]`; defaults to §8 `lan` + `cross_region`
    /// when omitted).
    #[serde(rename = "scenario", default = "default_scenarios")]
    pub scenarios: Vec<ScenarioConfig>,
    /// SLO thresholds used for baseline knee calibration and overload guards (`[slo]`).
    pub slo: SloConfig,
    /// Statistical objective, TOST equivalence margin, and CPU guard (`[objective]`).
    #[serde(default)]
    pub objective: ObjectiveConfig,
    /// Search space for runtime, transport, socket, and empirical sysctl knobs (`[space]`).
    #[serde(default)]
    pub space: SearchSpaceConfig,
    /// Optional AWS Lightsail multi-region real-path configuration (`[lightsail]`, §10.3).
    #[serde(default)]
    pub lightsail: Option<LightsailConfig>,
    /// Multi-core topology search and `SO_REUSEPORT` / eBPF CID-steering safety
    /// policy (`[topology]`, §5, §9.5).
    #[serde(default)]
    pub topology: TopologyConfig,
}

impl HarnessConfig {
    /// Parse and validate a `tokio-tune.toml` configuration from a TOML string.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Read, parse, and validate a `tokio-tune.toml` file from disk.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }

    /// Validate all sections, cross-references, ranges, and safety invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.target.validate()?;

        if self.workloads.is_empty() {
            return Err(validation_err(
                "workload",
                "at least one `[[workload]]` entry is required",
            ));
        }
        let mut seen_workloads = BTreeSet::new();
        let mut total_weight = 0.0f64;
        for (idx, w) in self.workloads.iter().enumerate() {
            w.validate(idx)?;
            if !seen_workloads.insert(w.name.as_str()) {
                return Err(validation_err(
                    format!("workload[{idx}].name"),
                    format!("duplicate workload name `{}`", w.name),
                ));
            }
            total_weight += w.weight;
        }
        if !total_weight.is_finite() || total_weight <= 0.0 {
            return Err(validation_err(
                "workload",
                "sum of workload weights must be finite and > 0",
            ));
        }

        if self.scenarios.is_empty() {
            return Err(validation_err(
                "scenario",
                "at least one `[[scenario]]` entry is required",
            ));
        }
        let mut seen_scenarios = BTreeSet::new();
        for (idx, s) in self.scenarios.iter().enumerate() {
            s.validate(idx)?;
            if !seen_scenarios.insert(s.name.as_str()) {
                return Err(validation_err(
                    format!("scenario[{idx}].name"),
                    format!("duplicate scenario name `{}`", s.name),
                ));
            }
        }

        self.slo.validate()?;
        self.objective.validate()?;
        self.space.validate()?;
        if let Some(ref ls) = self.lightsail {
            ls.validate()?;
        }
        self.topology.validate()?;

        // §5 fail-closed SO_REUSEPORT connection-migration guard: searching
        // `quinn.<sec>.endpoints > 1` is refused by default unless the operator
        // configures verified eBPF CID-steering OR explicitly acknowledges
        // connection-migration risk via `[topology].allow_unsafe_reuseport_migration = true`.
        for (sec, knobs) in &self.space.quinn {
            if let Some(dom) = knobs.get("endpoints")
                && domain_allows_value_above_one(dom)
                && !self.topology.permits_multi_endpoint_reuseport()
            {
                return Err(validation_err(
                    format!("space.quinn.{sec}.endpoints"),
                    "searching `quinn.*.endpoints > 1` enables SO_REUSEPORT sharding, which breaks QUIC connection migration unless packets are steered by CID via eBPF (§5); configure `[topology].ebpf_cid_routing = \"verified\"` (with `ebpf_cid_program`) or explicitly opt in with `[topology].allow_unsafe_reuseport_migration = true`",
                ));
            }
        }
        Ok(())
    }

    /// Return normalized workload shares summing to `1.0`.
    #[must_use]
    pub fn normalized_workload_weights(&self) -> Vec<(&str, f64)> {
        let sum: f64 = self.workloads.iter().map(|w| w.weight).sum();
        if sum <= 0.0 || !sum.is_finite() {
            return Vec::new();
        }
        self.workloads
            .iter()
            .map(|w| (w.name.as_str(), w.weight / sum))
            .collect()
    }

    /// Return all configured scenario names in declaration order.
    #[must_use]
    pub fn scenario_names(&self) -> Vec<String> {
        self.scenarios.iter().map(|s| s.name.clone()).collect()
    }
}

/// Target service command, readiness probe, and CPU isolation (`[target]`, §11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    /// Command line executed inside the server namespace (typically from `bin.tar`).
    pub run: String,
    /// Readiness probe executed inside the server namespace before starting load.
    pub ready: ReadyProbe,
    /// CPU allocation for the server process (remaining CPUs go to the load generator).
    #[serde(default)]
    pub server_cpus: CpuAllocation,
    /// Optional path for the `tokio-tune-probe` Unix domain socket.
    #[serde(default)]
    pub probe_socket: Option<PathBuf>,
    /// Maximum duration to wait for readiness (default `15s`).
    #[serde(default = "default_ready_timeout")]
    pub ready_timeout: DurationSpec,
    /// Optional extra environment variables passed to the target service.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

fn default_ready_timeout() -> DurationSpec {
    DurationSpec::new(Duration::from_secs(15))
}

impl TargetConfig {
    /// Validate `[target]` fields.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.run.trim().is_empty() || has_forbidden_control(&self.run) {
            return Err(validation_err(
                "target.run",
                "command must be non-empty and contain no control characters",
            ));
        }
        self.ready.validate()?;
        self.server_cpus.validate()?;
        if self.ready_timeout.is_zero() {
            return Err(validation_err(
                "target.ready_timeout",
                "ready_timeout must be > 0",
            ));
        }
        if let Some(ref sock) = self.probe_socket {
            let s = sock.to_string_lossy();
            if s.trim().is_empty() || has_forbidden_control(&s) {
                return Err(validation_err(
                    "target.probe_socket",
                    "probe_socket path must be non-empty and contain no control characters",
                ));
            }
        }
        for (k, v) in &self.env {
            if k.trim().is_empty()
                || k.contains('=')
                || has_forbidden_control(k)
                || has_forbidden_control(v)
            {
                return Err(validation_err(
                    format!("target.env.{k}"),
                    "environment variable key/value must not contain `=` or control characters",
                ));
            }
        }
        Ok(())
    }
}

/// Readiness probe target checked inside the server namespace (§11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReadyProbe {
    /// TCP connect probe (`ready = { tcp = "127.0.0.1:8080" }`).
    Tcp(String),
    /// HTTP GET 2xx probe (`ready = { http = "http://127.0.0.1:8080/healthz" }`).
    Http(String),
    /// Unix domain socket connect probe (`ready = { unix = "/run/api/probe.sock" }`).
    Unix(PathBuf),
}

impl ReadyProbe {
    /// Validate probe target syntax.
    pub fn validate(&self) -> Result<(), ConfigError> {
        match self {
            Self::Tcp(addr) => {
                addr.parse::<SocketAddr>().map_err(|e| {
                    validation_err(
                        "target.ready.tcp",
                        format!("invalid socket address `{addr}`: {e}"),
                    )
                })?;
                Ok(())
            }
            Self::Http(url) => {
                let rest = url
                    .strip_prefix("http://")
                    .or_else(|| url.strip_prefix("https://"));
                let authority = rest.map(|r| r.split(['/', '?', '#']).next().unwrap_or(""));
                let has_host = authority.is_some_and(|a| !a.is_empty() && !a.starts_with(':'));
                if has_forbidden_control(url) || url.chars().any(char::is_whitespace) || !has_host {
                    return Err(validation_err(
                        "target.ready.http",
                        format!("invalid HTTP readiness URL `{url}`"),
                    ));
                }
                Ok(())
            }
            Self::Unix(path) => {
                let s = path.to_string_lossy();
                if s.trim().is_empty() || has_forbidden_control(&s) {
                    return Err(validation_err(
                        "target.ready.unix",
                        "Unix socket readiness path must be non-empty without control characters",
                    ));
                }
                Ok(())
            }
        }
    }
}

/// CPU partitioning specification for `[target].server_cpus` (§8, §11).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CpuAllocation {
    /// Give half of host CPUs (`floor(total / 2)`) to the server and the rest
    /// to the load generator (`server_cpus = "half"`).
    #[default]
    Half,
    /// Give an exact count of CPUs (`0..count`) to the server (`server_cpus = 2`).
    Count(usize),
    /// Explicit sorted, deduplicated Linux CPU index list (`server_cpus = "0-1"`
    /// or `"0,2"`).
    List(Vec<usize>),
}

impl CpuAllocation {
    /// Validate the CPU allocation specification itself.
    pub fn validate(&self) -> Result<(), ConfigError> {
        match self {
            Self::Half => Ok(()),
            Self::Count(0) => Err(validation_err(
                "target.server_cpus",
                "CPU count must be >= 1",
            )),
            Self::Count(_) => Ok(()),
            Self::List(cpus) if cpus.is_empty() => Err(validation_err(
                "target.server_cpus",
                "CPU list must not be empty",
            )),
            Self::List(cpus) => {
                let mut seen = BTreeSet::new();
                for &cpu in cpus {
                    if !seen.insert(cpu) {
                        return Err(validation_err(
                            "target.server_cpus",
                            format!("duplicate CPU index {cpu} in CPU list"),
                        ));
                    }
                }
                Ok(())
            }
        }
    }

    /// Resolve disjoint `(server_cpus, client_cpus)` sets from the host's
    /// allowed logical CPU IDs (for example from Linux `Cpus_allowed_list` /
    /// `sched_getaffinity`, such as `&[4, 5, 6, 7]` on a cgroup-pinned runner).
    pub fn partition_for_allowed_cpus(
        &self,
        allowed_cpus: &[usize],
    ) -> Result<(Vec<usize>, Vec<usize>), ConfigError> {
        self.validate()?;
        let mut allowed_set = BTreeSet::new();
        for &cpu in allowed_cpus {
            if !allowed_set.insert(cpu) {
                return Err(validation_err(
                    "target.server_cpus",
                    format!("duplicate CPU index {cpu} in host allowed CPU set"),
                ));
            }
        }
        let allowed: Vec<usize> = allowed_set.iter().copied().collect();
        if allowed.len() < 2 {
            return Err(validation_err(
                "target.server_cpus",
                format!(
                    "need at least 2 allowed host CPUs to isolate server and loadgen, got {}",
                    allowed.len()
                ),
            ));
        }

        let server: Vec<usize> = match self {
            Self::Half => allowed[..(allowed.len() / 2)].to_vec(),
            Self::Count(n) => {
                if *n == 0 || *n >= allowed.len() {
                    return Err(validation_err(
                        "target.server_cpus",
                        format!(
                            "server_cpus count {n} must leave at least 1 CPU for loadgen among {} allowed CPUs ({allowed:?})",
                            allowed.len()
                        ),
                    ));
                }
                allowed[..*n].to_vec()
            }
            Self::List(list) => {
                for &cpu in list {
                    if !allowed_set.contains(&cpu) {
                        return Err(validation_err(
                            "target.server_cpus",
                            format!("CPU index {cpu} is not in allowed host CPUs {allowed:?}"),
                        ));
                    }
                }
                if list.len() >= allowed.len() {
                    return Err(validation_err(
                        "target.server_cpus",
                        format!(
                            "server_cpus list uses all {} allowed CPUs ({allowed:?}), leaving none for loadgen",
                            allowed.len()
                        ),
                    ));
                }
                let mut sorted = list.clone();
                sorted.sort_unstable();
                sorted
            }
        };
        let server_set: BTreeSet<usize> = server.iter().copied().collect();
        let client: Vec<usize> = allowed
            .into_iter()
            .filter(|c| !server_set.contains(c))
            .collect();
        Ok((server, client))
    }

    /// Convenience wrapper over [`Self::partition_for_allowed_cpus`] for an
    /// unrestricted host whose allowed CPUs are `0..total_cpus`.
    pub fn partition_for_host(
        &self,
        total_cpus: usize,
    ) -> Result<(Vec<usize>, Vec<usize>), ConfigError> {
        let allowed: Vec<usize> = (0..total_cpus).collect();
        self.partition_for_allowed_cpus(&allowed)
    }
}

/// Parse a Linux CPU list string (such as `"4-7"` or `"0-1,4,6-7"`, matching
/// `/proc/self/status` `Cpus_allowed_list` and `taskset -c`) into a sorted,
/// deduplicated vector of logical CPU IDs.
pub fn parse_linux_cpu_list(raw: &str) -> Result<Vec<usize>, ConfigError> {
    parse_cpu_list(raw).map_err(|reason| validation_err("target.server_cpus", reason))
}

fn parse_cpu_list(raw: &str) -> Result<Vec<usize>, String> {
    let mut set = BTreeSet::new();
    for part in raw.split(',') {
        let token = part.trim();
        if token.is_empty() {
            return Err(format!("empty token in CPU list `{raw}`"));
        }
        if let Some((a, b)) = token.split_once('-') {
            let start: usize = a
                .trim()
                .parse()
                .map_err(|_| format!("invalid CPU index `{a}` in `{raw}`"))?;
            let end: usize = b
                .trim()
                .parse()
                .map_err(|_| format!("invalid CPU index `{b}` in `{raw}`"))?;
            if start > end {
                return Err(format!("inverted CPU range `{token}` in `{raw}`"));
            }
            if end - start > 4096 {
                return Err(format!("CPU range `{token}` is unreasonably wide"));
            }
            for cpu in start..=end {
                if !set.insert(cpu) {
                    return Err(format!("duplicate CPU index {cpu} in `{raw}`"));
                }
            }
        } else {
            let cpu: usize = token
                .parse()
                .map_err(|_| format!("invalid CPU index `{token}` in `{raw}`"))?;
            if !set.insert(cpu) {
                return Err(format!("duplicate CPU index {cpu} in `{raw}`"));
            }
        }
    }
    if set.is_empty() {
        return Err("CPU list cannot be empty".to_owned());
    }
    Ok(set.into_iter().collect())
}

impl Serialize for CpuAllocation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Half => serializer.serialize_str("half"),
            Self::Count(n) => serializer.serialize_u64(*n as u64),
            Self::List(cpus) => {
                let s = cpus
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                serializer.serialize_str(&s)
            }
        }
    }
}

impl<'de> Deserialize<'de> for CpuAllocation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CpuAllocVisitor;
        impl de::Visitor<'_> for CpuAllocVisitor {
            type Value = CpuAllocation;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "`\"half\"`, a positive integer CPU count, or a CPU list like `\"0-1\"`",
                )
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                usize::try_from(v)
                    .map(CpuAllocation::Count)
                    .map_err(|_| E::custom(format!("CPU count {v} exceeds usize::MAX")))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                usize::try_from(v)
                    .map(CpuAllocation::Count)
                    .map_err(|_| E::custom(format!("CPU count must be non-negative, got {v}")))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let trimmed = v.trim();
                if trimmed.eq_ignore_ascii_case("half") {
                    Ok(CpuAllocation::Half)
                } else {
                    parse_cpu_list(trimmed)
                        .map(CpuAllocation::List)
                        .map_err(E::custom)
                }
            }
        }
        deserializer.deserialize_any(CpuAllocVisitor)
    }
}

/// Supported workload driver kinds (`[[workload]].driver`, §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadDriver {
    /// Built-in Quinn QUIC bidirectional-stream RPC driver.
    Quinn,
    /// Built-in Tonic HTTP/2 unary gRPC driver.
    Grpc,
    /// Built-in Hyper HTTP/1.1 persistent keep-alive driver.
    Http1,
    /// External `oha` HTTP load generator wrapper.
    Oha,
    /// External `ghz` gRPC load generator wrapper.
    Ghz,
    /// External `h2load` HTTP/2 load generator wrapper.
    H2load,
}

/// Inclusive payload byte-size range (`"1KiB..64KiB"`, `"4KiB"`, or `"1KiB..=8KiB"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadSpec {
    /// Minimum payload size in bytes.
    pub min_bytes: u64,
    /// Maximum payload size in bytes (`>= min_bytes`).
    pub max_bytes: u64,
}

impl PayloadSpec {
    /// Construct a validated inclusive payload range.
    pub fn new(min_bytes: u64, max_bytes: u64) -> Result<Self, ConfigError> {
        if min_bytes > max_bytes {
            return Err(validation_err(
                "workload.payload",
                format!("min_bytes ({min_bytes}) must be <= max_bytes ({max_bytes})"),
            ));
        }
        Ok(Self {
            min_bytes,
            max_bytes,
        })
    }

    /// Construct a fixed-size payload specification.
    #[must_use]
    pub const fn fixed(bytes: u64) -> Self {
        Self {
            min_bytes: bytes,
            max_bytes: bytes,
        }
    }
}

impl FromStr for PayloadSpec {
    type Err = ConfigError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(validation_err(
                "workload.payload",
                "payload specification cannot be empty",
            ));
        }
        if let Some((min_s, max_s)) = trimmed
            .split_once("..=")
            .or_else(|| trimmed.split_once(".."))
        {
            let min: ByteSize = min_s.trim().parse().map_err(|e| {
                validation_err("workload.payload", format!("invalid min `{min_s}`: {e}"))
            })?;
            let max: ByteSize = max_s.trim().parse().map_err(|e| {
                validation_err("workload.payload", format!("invalid max `{max_s}`: {e}"))
            })?;
            Self::new(min.as_bytes(), max.as_bytes())
        } else {
            let exact: ByteSize = trimmed.parse().map_err(|e| {
                validation_err("workload.payload", format!("invalid size `{trimmed}`: {e}"))
            })?;
            Ok(Self::fixed(exact.as_bytes()))
        }
    }
}

impl fmt::Display for PayloadSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.min_bytes == self.max_bytes {
            write!(f, "{}", ByteSize::from_bytes(self.min_bytes))
        } else {
            write!(
                f,
                "{}..{}",
                ByteSize::from_bytes(self.min_bytes),
                ByteSize::from_bytes(self.max_bytes)
            )
        }
    }
}

impl Serialize for PayloadSpec {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PayloadSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(de::Error::custom)
    }
}

/// Single workload entry inside `[[workload]]` (§11).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadSpec {
    /// Unique workload name (e.g. `"quic-rpc"`, `"grpc-unary"`, `"rest-get"`).
    pub name: String,
    /// Protocol driver.
    pub driver: WorkloadDriver,
    /// Relative traffic share (positive finite float; default `1.0`).
    #[serde(default = "default_weight")]
    pub weight: f64,
    /// Optional explicit target address/URI override.
    #[serde(default)]
    pub target: Option<String>,
    /// Optional TLS server name / IP SAN used for QUIC certificate verification
    /// (`tokio-tune-loadgen --server-name`). Defaults to the target host/IP when
    /// omitted for `quinn` workloads.
    #[serde(default)]
    pub server_name: Option<String>,
    /// Optional payload size range (e.g. `"1KiB..64KiB"`).
    #[serde(default)]
    pub payload: Option<PayloadSpec>,
    /// Optional connection pool size (`>= 1`).
    #[serde(default)]
    pub connections: Option<usize>,
    /// Optional QUIC concurrent streams per connection (`>= 1`).
    #[serde(default)]
    pub streams_per_conn: Option<usize>,
    /// Optional protobuf file path for `grpc` / `ghz`.
    #[serde(default)]
    pub proto: Option<String>,
    /// Optional RPC method (`"api.V1/Get"`) or HTTP verb (`"GET"`/`"POST"`).
    #[serde(default)]
    pub method: Option<String>,
    /// Optional HTTP request path template (e.g. `"/items/{rand}"`).
    #[serde(default)]
    pub path: Option<String>,
    /// Optional enforced response payload ceiling.
    #[serde(default)]
    pub max_response_bytes: Option<ByteSize>,
    /// Optional extra arguments forwarded to external load generators.
    #[serde(default)]
    pub extra_args: Vec<String>,
}

fn default_weight() -> f64 {
    1.0
}

impl WorkloadSpec {
    /// Validate one `[[workload]]` entry.
    pub fn validate(&self, idx: usize) -> Result<(), ConfigError> {
        let prefix = format!("workload[{idx}]");
        validate_identifier(&format!("{prefix}.name"), &self.name)?;
        if !self.weight.is_finite() || self.weight <= 0.0 {
            return Err(validation_err(
                format!("{prefix}.weight"),
                format!("weight must be finite and > 0, got {}", self.weight),
            ));
        }
        if matches!(self.connections, Some(0)) {
            return Err(validation_err(
                format!("{prefix}.connections"),
                "connections must be >= 1",
            ));
        }
        if matches!(self.streams_per_conn, Some(0)) {
            return Err(validation_err(
                format!("{prefix}.streams_per_conn"),
                "streams_per_conn must be >= 1",
            ));
        }
        if let Some(payload) = self.payload
            && payload.min_bytes > payload.max_bytes
        {
            return Err(validation_err(
                format!("{prefix}.payload"),
                format!(
                    "min_bytes ({}) must be <= max_bytes ({})",
                    payload.min_bytes, payload.max_bytes
                ),
            ));
        }
        if let Some(ref target) = self.target
            && target.chars().any(char::is_whitespace)
        {
            return Err(validation_err(
                format!("{prefix}.target"),
                format!("target `{target}` must not contain whitespace"),
            ));
        }
        if let Some(ref server_name) = self.server_name
            && server_name.chars().any(char::is_whitespace)
        {
            return Err(validation_err(
                format!("{prefix}.server_name"),
                format!("server_name `{server_name}` must not contain whitespace"),
            ));
        }
        for (sub, opt) in [
            ("target", self.target.as_deref()),
            ("server_name", self.server_name.as_deref()),
            ("proto", self.proto.as_deref()),
            ("method", self.method.as_deref()),
            ("path", self.path.as_deref()),
        ] {
            if let Some(val) = opt
                && (val.trim().is_empty() || has_forbidden_control(val))
            {
                return Err(validation_err(
                    format!("{prefix}.{sub}"),
                    "value must be non-empty and contain no control characters",
                ));
            }
        }
        for (arg_idx, arg) in self.extra_args.iter().enumerate() {
            if has_forbidden_control(arg) {
                return Err(validation_err(
                    format!("{prefix}.extra_args[{arg_idx}]"),
                    "extra_args must not contain control characters",
                ));
            }
        }

        match self.driver {
            WorkloadDriver::Grpc | WorkloadDriver::Ghz => {
                let method = self.method.as_deref().ok_or_else(|| {
                    validation_err(
                        format!("{prefix}.method"),
                        format!(
                            "driver `{:?}` requires `method` (e.g. `\"api.V1/Get\"`)",
                            self.driver
                        ),
                    )
                })?;
                let trimmed = method.strip_prefix('/').unwrap_or(method);
                let parts: Vec<&str> = trimmed.split('/').collect();
                if parts.len() != 2
                    || parts[0].is_empty()
                    || parts[1].is_empty()
                    || trimmed.chars().any(char::is_whitespace)
                {
                    return Err(validation_err(
                        format!("{prefix}.method"),
                        format!("expected `<Service>/<Method>`, got `{method}`"),
                    ));
                }
            }
            WorkloadDriver::Http1 => {
                if let Some(ref p) = self.path
                    && (!p.starts_with('/') || p.chars().any(char::is_whitespace))
                {
                    return Err(validation_err(
                        format!("{prefix}.path"),
                        format!("HTTP/1.1 path `{p}` must start with `/` without whitespace"),
                    ));
                }
                if let Some(ref m) = self.method
                    && !matches!(m.to_ascii_uppercase().as_str(), "GET" | "POST")
                {
                    return Err(validation_err(
                        format!("{prefix}.method"),
                        format!("HTTP/1.1 driver supports `GET` or `POST`, got `{m}`"),
                    ));
                }
            }
            WorkloadDriver::Quinn | WorkloadDriver::Oha | WorkloadDriver::H2load => {}
        }
        Ok(())
    }
}

/// Network scenario definition (`[[scenario]]`, §8).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioConfig {
    /// Unique scenario identifier (e.g. `"lan"`, `"cross_region"`).
    pub name: String,
    /// `tc netem` parameters applied on both egress interfaces of the router
    /// namespace (`netem = {}` for zero-added-latency LAN).
    #[serde(default)]
    pub netem: NetemConfig,
}

impl ScenarioConfig {
    /// Validate scenario configuration.
    pub fn validate(&self, idx: usize) -> Result<(), ConfigError> {
        let prefix = format!("scenario[{idx}]");
        validate_identifier(&format!("{prefix}.name"), &self.name)?;
        self.netem.validate(&format!("{prefix}.netem"))?;
        Ok(())
    }

    /// Nominal round-trip delay added by symmetric router-egress `netem`
    /// (`2 * netem.delay`, or `0` for `lan`).
    #[must_use]
    pub fn nominal_rtt(&self) -> Duration {
        self.netem.nominal_rtt()
    }

    /// Return `true` when this scenario represents a zero-loss LAN path
    /// (subject to the §6.2 zero-TCP-retransmit-increase guard).
    #[must_use]
    pub fn is_lan(&self) -> bool {
        self.netem.is_unimpaired()
            || (self.name.eq_ignore_ascii_case("lan")
                && self.netem.loss.is_none_or(|l| l.as_f64() == 0.0))
    }
}

/// Default scenarios from `docs/design.md` §8 (`lan` + `cross_region`).
#[must_use]
pub fn default_scenarios() -> Vec<ScenarioConfig> {
    vec![
        ScenarioConfig {
            name: "lan".to_owned(),
            netem: NetemConfig::default(),
        },
        ScenarioConfig {
            name: "cross_region".to_owned(),
            netem: NetemConfig {
                delay: Some(DurationSpec::new(Duration::from_millis(40))),
                jitter: Some(DurationSpec::new(Duration::from_millis(2))),
                loss: Some(Percent::new(0.05).expect("valid default loss")),
                rate: Some(Bandwidth::from_bits_per_sec(1_000_000_000)),
                limit: Some(20_000),
            },
        },
    ]
}

/// `tc netem` impairment parameters applied symmetrically on both egress
/// interfaces of the `path` router namespace (§8).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetemConfig {
    /// One-way delay per direction (total RTT added = `2 * delay`).
    #[serde(default)]
    pub delay: Option<DurationSpec>,
    /// One-way jitter (requires non-zero `delay`).
    #[serde(default)]
    pub jitter: Option<DurationSpec>,
    /// Random packet loss percentage per direction (e.g. `"0.05%"`).
    #[serde(default)]
    pub loss: Option<Percent>,
    /// Bottleneck link rate (e.g. `"1gbit"`).
    #[serde(default)]
    pub rate: Option<Bandwidth>,
    /// Explicit `netem` packet queue limit. When omitted, [`Self::effective_limit`]
    /// auto-computes a BDP-safe limit (`max(ceil(2 * BDP / MTU), 1000)`).
    #[serde(default)]
    pub limit: Option<u32>,
}

impl NetemConfig {
    /// Validate netem parameter combinations.
    pub fn validate(&self, prefix: &str) -> Result<(), ConfigError> {
        if let Some(j) = self.jitter
            && !j.is_zero()
            && self.delay.is_none_or(DurationSpec::is_zero)
        {
            return Err(validation_err(
                format!("{prefix}.jitter"),
                "non-zero `jitter` requires non-zero `delay` in `tc netem`",
            ));
        }
        if let Some(rate) = self.rate
            && rate.bits_per_sec() == 0
        {
            return Err(validation_err(
                format!("{prefix}.rate"),
                "netem `rate` must be > 0",
            ));
        }
        if matches!(self.limit, Some(0)) {
            return Err(validation_err(
                format!("{prefix}.limit"),
                "netem `limit` must be >= 1 packet",
            ));
        }
        Ok(())
    }

    /// Return `true` when no delay, jitter, loss, or rate shaping is configured.
    #[must_use]
    pub fn is_unimpaired(&self) -> bool {
        self.delay.is_none_or(DurationSpec::is_zero)
            && self.jitter.is_none_or(DurationSpec::is_zero)
            && self.loss.is_none_or(|l| l.as_f64() == 0.0)
            && self.rate.is_none()
    }

    /// Round-trip delay added by symmetric router egress (`2 * delay`).
    #[must_use]
    pub fn nominal_rtt(&self) -> Duration {
        self.delay
            .map(|d| d.as_duration().saturating_mul(2))
            .unwrap_or(Duration::ZERO)
    }

    /// Compute the effective `tc netem limit` in packets (§8).
    ///
    /// When `limit` is explicitly configured, returns that value. Otherwise,
    /// computes `max(ceil(2 * BDP_bytes / mtu_bytes), 1000)` so netem's default
    /// 1000-packet queue never prematurely drops packets on high-BDP WAN links
    /// (for example, `1 Gbit × 80 ms RTT` has BDP ≈ 6,667 packets → 2× BDP =
    /// 13,334 packets).
    #[must_use]
    pub fn effective_limit(&self, mtu_bytes: u64) -> u32 {
        if let Some(explicit) = self.limit {
            return explicit;
        }
        let mtu = mtu_bytes.max(64);
        let (Some(rate), Some(delay)) = (self.rate, self.delay) else {
            return MIN_NETEM_LIMIT_PACKETS;
        };
        if delay.is_zero() {
            return MIN_NETEM_LIMIT_PACKETS;
        }
        let rtt_ns = delay.as_duration().as_nanos().saturating_mul(2);
        // 2 * BDP_bytes = 2 * (rate_bps * rtt_ns) / (8 * 10^9)
        // packets = ceil((2 * rate_bps * rtt_ns) / (8 * 10^9 * mtu))
        let numer = 2u128
            .saturating_mul(u128::from(rate.bits_per_sec()))
            .saturating_mul(rtt_ns);
        let denom = 8_000_000_000u128.saturating_mul(u128::from(mtu));
        let pkts = numer.div_ceil(denom);
        let clamped = pkts.clamp(u128::from(MIN_NETEM_LIMIT_PACKETS), u128::from(u32::MAX));
        u32::try_from(clamped).unwrap_or(u32::MAX)
    }
}

/// Service-level objectives for knee calibration and overload guards (`[slo]`, §11).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SloConfig {
    /// Target p99 latency SLO on LAN (e.g. `"50ms"`).
    pub p99: DurationSpec,
    /// Maximum acceptable error rate during knee calibration (default `"0.1%"`).
    #[serde(default = "default_max_error_rate")]
    pub max_error_rate: Percent,
    /// Maximum acceptable error rate in the 110% `overload` regime (default `"1%"`).
    #[serde(default = "default_overload_max_error_rate")]
    pub overload_max_error_rate: Percent,
    /// When `true` (default, §11), add `scenario.nominal_rtt()` to `p99` for
    /// non-LAN scenarios during knee calibration.
    #[serde(default = "default_true")]
    pub add_scenario_rtt: bool,
}

fn default_max_error_rate() -> Percent {
    Percent::new(0.1).expect("valid default max_error_rate")
}

fn default_overload_max_error_rate() -> Percent {
    Percent::new(1.0).expect("valid default overload_max_error_rate")
}

fn default_true() -> bool {
    true
}

impl SloConfig {
    /// Validate `[slo]` fields.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.p99.is_zero() {
            return Err(validation_err("slo.p99", "SLO p99 must be > 0"));
        }
        Ok(())
    }

    /// Effective p99 SLO for `scenario`, adding `scenario.nominal_rtt()` when
    /// `add_scenario_rtt` is enabled (§11).
    #[must_use]
    pub fn effective_p99_for(&self, scenario: &ScenarioConfig) -> Duration {
        if self.add_scenario_rtt {
            self.p99
                .as_duration()
                .saturating_add(scenario.nominal_rtt())
        } else {
            self.p99.as_duration()
        }
    }

    /// Maximum error rate as a fraction in `[0.0, 1.0]`.
    #[must_use]
    pub fn max_error_fraction(&self) -> f64 {
        self.max_error_rate.as_f64() / 100.0
    }

    /// Overload maximum error rate as a fraction in `[0.0, 1.0]`.
    #[must_use]
    pub fn overload_max_error_fraction(&self) -> f64 {
        self.overload_max_error_rate.as_f64() / 100.0
    }
}

/// TOST equivalence margin specification (`{ rel = "3%", abs = "50us" }`, §6.2 / §11).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EquivalenceMarginConfig {
    /// Relative equivalence margin (default `"3%"`).
    #[serde(default = "default_rel_margin")]
    pub rel: Percent,
    /// Absolute latency equivalence margin floor (default `"50us"`).
    #[serde(default = "default_abs_margin")]
    pub abs: DurationSpec,
}

fn default_rel_margin() -> Percent {
    Percent::new(3.0).expect("valid default 3% margin")
}

fn default_abs_margin() -> DurationSpec {
    DurationSpec::new(Duration::from_micros(50))
}

impl Default for EquivalenceMarginConfig {
    fn default() -> Self {
        Self {
            rel: default_rel_margin(),
            abs: default_abs_margin(),
        }
    }
}

impl EquivalenceMarginConfig {
    /// Validate that at least one margin component is strictly positive.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.rel.as_f64() == 0.0 && self.abs.is_zero() {
            return Err(validation_err(
                "objective.equivalence_margin",
                "at least one of `rel` or `abs` must be > 0",
            ));
        }
        Ok(())
    }

    /// Compute the effective equivalence margin in nanoseconds for a given
    /// baseline latency: `max(rel_fraction * baseline_ns, abs_ns)`.
    #[must_use]
    pub fn margin_ns(&self, baseline_ns: f64) -> f64 {
        let rel_ns = (self.rel.as_f64() / 100.0) * baseline_ns;
        let abs_ns = self.abs.as_duration().as_nanos() as f64;
        rel_ns.max(abs_ns)
    }
}

/// Cross-scenario candidate ranking aggregation rule (`[objective].aggregate`, §6.2 / §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregateMethod {
    /// Minimize the maximum regret across all required scenarios (§6.2 default).
    #[default]
    MinimaxRegret,
    /// Minimize arithmetic mean normalized loss across scenarios.
    MeanLoss,
}

/// Objective and statistical guard parameters (`[objective]`, §6.2 / §11).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectiveConfig {
    /// TOST equivalence margin for `idle` and `moderate` regimes.
    #[serde(default)]
    pub equivalence_margin: EquivalenceMarginConfig,
    /// Maximum allowed candidate/baseline CPU-seconds-per-request ratio at `idle`
    /// (default `1.05`).
    #[serde(default = "default_cpu_guard_idle")]
    pub cpu_guard_idle: f64,
    /// Cross-scenario aggregation method (default `minimax_regret`).
    #[serde(default)]
    pub aggregate: AggregateMethod,
    /// Significance level `alpha` for TOST and confidence intervals (default `0.05`).
    #[serde(default = "default_alpha")]
    pub alpha: f64,
    /// Minimum paired A/B replicates required for statistical confirmation (default `4`).
    #[serde(default = "default_min_pairs")]
    pub min_pairs: usize,
}

fn default_cpu_guard_idle() -> f64 {
    1.05
}

fn default_alpha() -> f64 {
    0.05
}

fn default_min_pairs() -> usize {
    4
}

impl Default for ObjectiveConfig {
    fn default() -> Self {
        Self {
            equivalence_margin: EquivalenceMarginConfig::default(),
            cpu_guard_idle: default_cpu_guard_idle(),
            aggregate: AggregateMethod::MinimaxRegret,
            alpha: default_alpha(),
            min_pairs: default_min_pairs(),
        }
    }
}

impl ObjectiveConfig {
    /// Validate `[objective]` fields.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.equivalence_margin.validate()?;
        if !self.cpu_guard_idle.is_finite() || self.cpu_guard_idle < 1.0 {
            return Err(validation_err(
                "objective.cpu_guard_idle",
                format!(
                    "cpu_guard_idle must be finite and >= 1.0, got {}",
                    self.cpu_guard_idle
                ),
            ));
        }
        if !self.alpha.is_finite() || self.alpha <= 0.0 || self.alpha >= 0.5 {
            return Err(validation_err(
                "objective.alpha",
                format!("alpha must be finite and in (0, 0.5), got {}", self.alpha),
            ));
        }
        if self.min_pairs < 2 {
            return Err(validation_err(
                "objective.min_pairs",
                format!("min_pairs must be >= 2, got {}", self.min_pairs),
            ));
        }
        Ok(())
    }
}

/// Scalar or structured knob value inside a search space or `trials-*.jsonl` record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum KnobValue {
    /// Boolean knob value (e.g. `true`, `false`).
    Bool(bool),
    /// Signed 64-bit integer value (e.g. `15`, `4294967295`).
    Int(i64),
    /// Floating-point value.
    Float(f64),
    /// String value (e.g. `"auto"`, `"bdp * 2"`, `"bbr"`, `"off"`).
    String(String),
    /// Inline structured table value (e.g. `{ ack_eliciting_threshold = 2, max_ack_delay = "25ms" }`).
    Table(BTreeMap<String, KnobValue>),
}

impl KnobValue {
    fn validate(&self, field: &str) -> Result<(), ConfigError> {
        match self {
            Self::Bool(_) | Self::Int(_) => Ok(()),
            Self::Float(f) if f.is_finite() => Ok(()),
            Self::Float(f) => Err(validation_err(
                field,
                format!("float knob value must be finite, got {f}"),
            )),
            Self::String(s) => {
                if s.trim().is_empty() || has_forbidden_control(s) {
                    return Err(validation_err(
                        field,
                        "string knob value must be non-empty without control characters",
                    ));
                }
                Ok(())
            }
            Self::Table(map) => {
                if map.is_empty() {
                    return Err(validation_err(
                        field,
                        "table knob value must contain at least one field",
                    ));
                }
                for (k, v) in map {
                    validate_identifier(&format!("{field}.{k}"), k)?;
                    v.validate(&format!("{field}.{k}"))?;
                }
                Ok(())
            }
        }
    }
}

/// Numeric range search domain (`{ range = [7, 255], log = true }`, §11).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RangeDomain {
    /// Inclusive `[min, max]` endpoints (`min < max`).
    pub range: [f64; 2],
    /// Sample uniformly in log-space when `true` (requires `min > 0`).
    #[serde(default)]
    pub log: bool,
    /// Optional quantization step (`> 0`).
    #[serde(default)]
    pub step: Option<f64>,
}

impl RangeDomain {
    /// Validate range endpoints and sampling flags.
    pub fn validate(&self, field: &str) -> Result<(), ConfigError> {
        let [lo, hi] = self.range;
        if !lo.is_finite() || !hi.is_finite() || lo >= hi {
            return Err(validation_err(
                field,
                format!("range [{lo}, {hi}] must have finite bounds with min < max"),
            ));
        }
        if self.log && lo <= 0.0 {
            return Err(validation_err(
                field,
                format!("log-scale range requires min > 0, got {lo}"),
            ));
        }
        if let Some(step) = self.step
            && (!step.is_finite() || step <= 0.0)
        {
            return Err(validation_err(
                field,
                format!("range step must be finite and > 0, got {step}"),
            ));
        }
        Ok(())
    }
}

/// Domain for a single searchable knob in `[space.*]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum KnobDomain {
    /// Explicit discrete choices (`["auto", 15, 31, 61, 127]`).
    Categorical(Vec<KnobValue>),
    /// Continuous or log-scaled range (`{ range = [7, 255], log = true }`).
    Range(RangeDomain),
}

impl KnobDomain {
    /// Validate the domain contents.
    pub fn validate(&self, field: &str) -> Result<(), ConfigError> {
        match self {
            Self::Categorical(values) => {
                if values.is_empty() {
                    return Err(validation_err(
                        field,
                        "categorical knob domain must contain at least one choice",
                    ));
                }
                for (idx, v) in values.iter().enumerate() {
                    v.validate(&format!("{field}[{idx}]"))?;
                }
                Ok(())
            }
            Self::Range(r) => r.validate(field),
        }
    }
}

/// Parameter search space (`[space]`, §11).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchSpaceConfig {
    /// Tokio runtime sections (`[space.tokio.<name>]`).
    #[serde(default)]
    pub tokio: BTreeMap<String, BTreeMap<String, KnobDomain>>,
    /// Quinn QUIC sections (`[space.quinn.<name>]`).
    #[serde(default)]
    pub quinn: BTreeMap<String, BTreeMap<String, KnobDomain>>,
    /// HTTP/2 sections (`[space.h2.<name>]`).
    #[serde(default)]
    pub h2: BTreeMap<String, BTreeMap<String, KnobDomain>>,
    /// HTTP/1.1 sections (`[space.http1.<name>]`).
    #[serde(default)]
    pub http1: BTreeMap<String, BTreeMap<String, KnobDomain>>,
    /// Socket sections (`[space.socket.<name>]`).
    #[serde(default)]
    pub socket: BTreeMap<String, BTreeMap<String, KnobDomain>>,
    /// Empirical searched sysctls (`[space.sysctl]`; derived sysctls rejected!).
    #[serde(default)]
    pub sysctl: BTreeMap<String, KnobDomain>,
}

impl SearchSpaceConfig {
    /// Validate all sections, knob names, domains, and derived-sysctl exclusion.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_sectioned_space("space.tokio", &self.tokio, KNOWN_TOKIO_KNOBS)?;
        validate_sectioned_space("space.quinn", &self.quinn, KNOWN_QUINN_KNOBS)?;
        validate_sectioned_space("space.h2", &self.h2, KNOWN_H2_KNOBS)?;
        validate_sectioned_space("space.http1", &self.http1, KNOWN_HTTP1_KNOBS)?;
        validate_sectioned_space("space.socket", &self.socket, KNOWN_SOCKET_KNOBS)?;

        for (key, domain) in &self.sysctl {
            let field = format!("space.sysctl.{key}");
            validate_sysctl_key(&field, key)?;
            if DERIVED_SYSCTL_KEYS.contains(&key.as_str()) {
                return Err(validation_err(
                    field,
                    format!(
                        "derived sysctl `{key}` must not be searched in `[space.sysctl]` (§7.1: derived deterministically from profile buffers and BDP)"
                    ),
                ));
            }
            domain.validate(&field)?;
        }
        Ok(())
    }

    /// Return the total number of searchable knob dimensions across all sections.
    #[must_use]
    pub fn dimension_count(&self) -> usize {
        let count_sections = |m: &BTreeMap<String, BTreeMap<String, KnobDomain>>| -> usize {
            m.values().map(BTreeMap::len).sum()
        };
        count_sections(&self.tokio)
            + count_sections(&self.quinn)
            + count_sections(&self.h2)
            + count_sections(&self.http1)
            + count_sections(&self.socket)
            + self.sysctl.len()
    }
}

fn validate_sectioned_space(
    prefix: &str,
    sections: &BTreeMap<String, BTreeMap<String, KnobDomain>>,
    known_knobs: &[&str],
) -> Result<(), ConfigError> {
    for (section, knobs) in sections {
        validate_identifier(&format!("{prefix}.{section}"), section)?;
        if knobs.is_empty() {
            return Err(validation_err(
                format!("{prefix}.{section}"),
                "search space section must contain at least one knob",
            ));
        }
        for (knob, domain) in knobs {
            let field = format!("{prefix}.{section}.{knob}");
            if !known_knobs.contains(&knob.as_str()) {
                return Err(validation_err(
                    field,
                    format!(
                        "unknown tunable knob `{knob}` (expected one of: {})",
                        known_knobs.join(", ")
                    ),
                ));
            }
            domain.validate(&field)?;
        }
    }
    Ok(())
}

fn validate_sysctl_key(field: &str, key: &str) -> Result<(), ConfigError> {
    let segments: Vec<&str> = key.split('.').collect();
    if segments.len() < 2
        || segments.iter().any(|seg| {
            seg.is_empty()
                || !seg
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
    {
        return Err(validation_err(
            field,
            format!(
                "invalid sysctl key `{key}` (expected lowercase dotted path like `net.ipv4.tcp_notsent_lowat`)"
            ),
        ));
    }
    Ok(())
}

/// Optional AWS Lightsail real-path tier configuration (`[lightsail]`, §10.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightsailConfig {
    /// Enable AWS Lightsail real-path validation tier (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// IAM role ARN assumed via GitHub OIDC (`sts:AssumeRoleWithWebIdentity`).
    #[serde(default)]
    pub role_arn: Option<String>,
    /// Preflight cap on total estimated run spend summed across all topologies (USD).
    #[serde(default = "default_lightsail_budget_usd")]
    pub budget_usd: f64,
    /// Instance age threshold (by Lightsail `createdAt`) for janitor cleanup (≥ 1h).
    #[serde(default = "default_lightsail_ttl")]
    pub ttl: DurationSpec,
    /// Hard aggregate egress cap (GB) across the entire matrix, split per job by `lightsail-plan`.
    #[serde(default = "default_lightsail_max_egress_gb")]
    pub max_egress_gb: f64,
    /// Opt-in 12-digit AWS account ID enabling age-only janitor sweep after STS check (§10.5).
    #[serde(default)]
    pub dedicated_account_id: Option<String>,
    /// Lightsail OS blueprint ID (default `"ubuntu_24_04"`).
    #[serde(default = "default_lightsail_blueprint")]
    pub blueprint: String,
    /// Lightsail IP address type (`"dualstack"`, `"ipv4"`, or `"ipv6"`).
    #[serde(default = "default_lightsail_ip_type")]
    pub ip_address_type: String,
    /// Hub-and-spoke multi-region topologies (`[[lightsail.topology]]`).
    #[serde(rename = "topology", default)]
    pub topologies: Vec<LightsailTopology>,
}

fn default_lightsail_budget_usd() -> f64 {
    25.0
}

fn default_lightsail_ttl() -> DurationSpec {
    DurationSpec::new(Duration::from_secs(4 * 3600))
}

fn default_lightsail_max_egress_gb() -> f64 {
    200.0
}

fn default_lightsail_blueprint() -> String {
    "ubuntu_24_04".to_owned()
}

fn default_lightsail_ip_type() -> String {
    "dualstack".to_owned()
}

impl LightsailConfig {
    /// Validate `[lightsail]` settings and all declared topologies.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.budget_usd.is_finite() || self.budget_usd <= 0.0 {
            return Err(validation_err(
                "lightsail.budget_usd",
                format!("budget_usd must be finite and > 0, got {}", self.budget_usd),
            ));
        }
        if self.ttl.as_duration() < MIN_LIGHTSAIL_TTL {
            return Err(validation_err(
                "lightsail.ttl",
                format!(
                    "ttl ({}) must be >= 1h to avoid racing active runs against janitor cron",
                    self.ttl
                ),
            ));
        }
        if !self.max_egress_gb.is_finite() || self.max_egress_gb <= 0.0 {
            return Err(validation_err(
                "lightsail.max_egress_gb",
                format!(
                    "max_egress_gb must be finite and > 0, got {}",
                    self.max_egress_gb
                ),
            ));
        }
        if let Some(ref arn) = self.role_arn {
            let after_iam = arn
                .strip_prefix("arn:aws:iam::")
                .or_else(|| arn.strip_prefix("arn:aws-us-gov:iam::"))
                .or_else(|| arn.strip_prefix("arn:aws-cn:iam::"));
            let valid_arn = after_iam
                .and_then(|rest| rest.split_once(":role/"))
                .is_some_and(|(acct, role)| {
                    acct.len() == 12
                        && acct.bytes().all(|b| b.is_ascii_digit())
                        && !role.is_empty()
                        && !role.ends_with('/')
                })
                && !arn.chars().any(|c| c.is_whitespace() || c.is_control());
            if !valid_arn {
                return Err(validation_err(
                    "lightsail.role_arn",
                    format!(
                        "invalid AWS IAM role ARN `{arn}` (expected `arn:aws:iam::<12-digit-account>:role/<name>`)"
                    ),
                ));
            }
        }
        if let Some(ref acct) = self.dedicated_account_id
            && (acct.len() != 12 || !acct.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(validation_err(
                "lightsail.dedicated_account_id",
                format!("dedicated_account_id `{acct}` must be exactly 12 ASCII digits"),
            ));
        }
        validate_identifier("lightsail.blueprint", &self.blueprint)?;
        if !matches!(self.ip_address_type.as_str(), "dualstack" | "ipv4" | "ipv6") {
            return Err(validation_err(
                "lightsail.ip_address_type",
                format!(
                    "ip_address_type must be `dualstack`, `ipv4`, or `ipv6`, got `{}`",
                    self.ip_address_type
                ),
            ));
        }

        if self.enabled {
            if self.role_arn.is_none() {
                return Err(validation_err(
                    "lightsail.role_arn",
                    "lightsail.enabled = true requires `role_arn`",
                ));
            }
            if self.topologies.is_empty() {
                return Err(validation_err(
                    "lightsail.topology",
                    "lightsail.enabled = true requires at least one `[[lightsail.topology]]`",
                ));
            }
        }

        let mut seen_topologies = BTreeSet::new();
        for (idx, topo) in self.topologies.iter().enumerate() {
            topo.validate(idx)?;
            if !seen_topologies.insert(topo.name.as_str()) {
                return Err(validation_err(
                    format!("lightsail.topology[{idx}].name"),
                    format!("duplicate Lightsail topology name `{}`", topo.name),
                ));
            }
        }
        Ok(())
    }
}

/// Hub-server + multi-region client topology (`[[lightsail.topology]]`, §10.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightsailTopology {
    /// Unique topology name (e.g. `"use1-hub"`).
    pub name: String,
    /// Server node placement and Lightsail bundle ID.
    pub server: LightsailNodeSpec,
    /// Client nodes generating traffic against the hub server.
    pub clients: Vec<LightsailClientSpec>,
}

impl LightsailTopology {
    /// Validate one Lightsail topology definition.
    pub fn validate(&self, idx: usize) -> Result<(), ConfigError> {
        let prefix = format!("lightsail.topology[{idx}]");
        validate_identifier(&format!("{prefix}.name"), &self.name)?;
        self.server.validate(&format!("{prefix}.server"))?;
        if self.clients.is_empty() {
            return Err(validation_err(
                format!("{prefix}.clients"),
                "each Lightsail topology requires at least one client node",
            ));
        }
        let mut seen_scenarios = BTreeSet::new();
        for (c_idx, client) in self.clients.iter().enumerate() {
            client.validate(&format!("{prefix}.clients[{c_idx}]"))?;
            if !seen_scenarios.insert(client.scenario.as_str()) {
                return Err(validation_err(
                    format!("{prefix}.clients[{c_idx}].scenario"),
                    format!(
                        "duplicate client scenario `{}` in topology `{}`",
                        client.scenario, self.name
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// Lightsail instance region + bundle pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightsailNodeSpec {
    /// AWS region (e.g. `"us-east-1"`).
    pub region: String,
    /// Lightsail bundle ID from `aws lightsail get-bundles` (e.g. `"large_3_0"`).
    pub bundle: String,
}

impl LightsailNodeSpec {
    /// Validate region and bundle identifiers.
    pub fn validate(&self, prefix: &str) -> Result<(), ConfigError> {
        validate_identifier(&format!("{prefix}.region"), &self.region)?;
        validate_identifier(&format!("{prefix}.bundle"), &self.bundle)?;
        Ok(())
    }
}

/// Lightsail client node specification with attached scenario label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightsailClientSpec {
    /// AWS region (e.g. `"eu-west-1"`).
    pub region: String,
    /// Lightsail bundle ID (e.g. `"medium_3_0"`).
    pub bundle: String,
    /// Logical scenario name (e.g. `"same_region"`, `"cross_region_far"`).
    pub scenario: String,
}

impl LightsailClientSpec {
    /// Validate client node region, bundle, and scenario identifiers.
    pub fn validate(&self, prefix: &str) -> Result<(), ConfigError> {
        validate_identifier(&format!("{prefix}.region"), &self.region)?;
        validate_identifier(&format!("{prefix}.bundle"), &self.bundle)?;
        validate_identifier(&format!("{prefix}.scenario"), &self.scenario)?;
        Ok(())
    }
}

/// eBPF `BPF_PROG_TYPE_SK_REUSEPORT` QUIC Connection-ID (CID) steering posture
/// (`[topology].ebpf_cid_routing`, §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EbpfCidRoutingMode {
    /// No eBPF CID-steering configured (default; `quinn.*.endpoints > 1` is unsafe
    /// for QUIC connection migration and refused unless explicitly opted in).
    #[default]
    None,
    /// Emit eBPF CID-steering advisory notes in `host-notes.md` and `report.md`;
    /// still requires `allow_unsafe_reuseport_migration = true` to permit `endpoints > 1`.
    AdvisoryOnly,
    /// Operator verified a `BPF_PROG_TYPE_SK_REUSEPORT` CID-routing program is
    /// attached on target hosts (`ebpf_cid_program` must be specified).
    Verified,
}

/// Multi-core topology search & `SO_REUSEPORT` connection-migration safety
/// configuration (`[topology]`, `docs/design.md` §5, §9.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopologyConfig {
    /// Explicit opt-in acknowledging that `quinn.*.endpoints > 1` (`SO_REUSEPORT`)
    /// breaks QUIC connection migration without eBPF CID steering (default `false`).
    #[serde(default)]
    pub allow_unsafe_reuseport_migration: bool,
    /// eBPF CID-steering verification posture (default `none`).
    #[serde(default)]
    pub ebpf_cid_routing: EbpfCidRoutingMode,
    /// Optional eBPF program name or bpffs pin path (required when
    /// `ebpf_cid_routing = "verified"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ebpf_cid_program: Option<String>,
    /// Minimum host vCPU count recommended before confirming multi-core topology
    /// knobs (`worker_threads` ratios, separate I/O+compute runtimes, `endpoints > 1`;
    /// default `8` per §9.5).
    #[serde(default = "default_min_confirm_vcpus")]
    pub min_confirm_vcpus: usize,
    /// Whether separate Tokio runtimes (e.g. `io` + `compute`) may sum to more
    /// than `cgroup` vCPUs without triggering an overcommit warning (default `false`).
    #[serde(default)]
    pub allow_overcommit_runtimes: bool,
}

const fn default_min_confirm_vcpus() -> usize {
    8
}

impl Default for TopologyConfig {
    fn default() -> Self {
        Self {
            allow_unsafe_reuseport_migration: false,
            ebpf_cid_routing: EbpfCidRoutingMode::None,
            ebpf_cid_program: None,
            min_confirm_vcpus: default_min_confirm_vcpus(),
            allow_overcommit_runtimes: false,
        }
    }
}

impl TopologyConfig {
    /// Validate `[topology]` fields and eBPF CID-routing metadata.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.min_confirm_vcpus == 0 {
            return Err(validation_err(
                "topology.min_confirm_vcpus",
                "min_confirm_vcpus must be >= 1",
            ));
        }
        if let Some(ref prog) = self.ebpf_cid_program
            && (prog.trim().is_empty() || has_forbidden_control(prog))
        {
            return Err(validation_err(
                "topology.ebpf_cid_program",
                "ebpf_cid_program must be non-empty without control characters",
            ));
        }
        if self.ebpf_cid_routing == EbpfCidRoutingMode::Verified
            && self
                .ebpf_cid_program
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            return Err(validation_err(
                "topology.ebpf_cid_program",
                "`ebpf_cid_routing = \"verified\"` requires a non-empty `ebpf_cid_program` name or bpffs pin path",
            ));
        }
        Ok(())
    }

    /// Return `true` iff `[topology]` explicitly authorizes `quinn.*.endpoints > 1`
    /// (either via verified eBPF CID-steering with a non-empty `ebpf_cid_program`
    /// or explicit migration-risk opt-in).
    #[must_use]
    pub fn permits_multi_endpoint_reuseport(&self) -> bool {
        self.allow_unsafe_reuseport_migration
            || (matches!(self.ebpf_cid_routing, EbpfCidRoutingMode::Verified)
                && self
                    .ebpf_cid_program
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty()))
    }
}

fn domain_allows_value_above_one(dom: &KnobDomain) -> bool {
    match dom {
        KnobDomain::Range(r) => r.range[1] > 1.0,
        KnobDomain::Categorical(vals) => vals.iter().any(|v| match v {
            KnobValue::Int(i) => *i > 1,
            KnobValue::Float(f) => *f > 1.0,
            _ => false,
        }),
    }
}
