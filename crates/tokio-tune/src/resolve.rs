//! Deterministic `[[...when]]` host matching, override merging, and profile
//! resolution (`docs/design.md` §4.1, §9.2).

use std::collections::BTreeMap;

use regex::RegexBuilder;
use semver::VersionReq;
use serde::Serialize;

use crate::{
    AckFrequencyConfig, AckFrequencySetting, AutoOr, Bounds, ByteExpr, ByteSize, CongestionControl,
    CountExpr, DurationSpec, Error, EvalContext, EvaluatedValue, HostFingerprint, HostMatch,
    NetworkEnvelope, Profile, RuntimeFlavor,
};

/// Regex compilation size limit (64 KiB), matching schema validation.
const HOST_MODEL_REGEX_SIZE_LIMIT: usize = 64 * 1024;

impl HostMatch {
    /// Return `true` when every specified predicate in this matcher holds for
    /// `host`. Unspecified (`None`) predicates are unconstrained.
    pub fn matches(&self, host: &HostFingerprint) -> Result<bool, Error> {
        if let Some(vendor) = &self.cpu_vendor
            && host.cpu_vendor.as_deref() != Some(vendor.as_str())
        {
            return Ok(false);
        }
        if let Some(pattern) = &self.cpu_model {
            let re = RegexBuilder::new(pattern)
                .size_limit(HOST_MODEL_REGEX_SIZE_LIMIT)
                .build()
                .map_err(|source| Error::InvalidRegex {
                    context: "host_match.cpu_model".to_owned(),
                    pattern: pattern.clone(),
                    source,
                })?;
            let Some(model) = host.cpu_model.as_deref() else {
                return Ok(false);
            };
            if !re.is_match(model) {
                return Ok(false);
            }
        }
        if let Some(arch) = &self.arch
            && host.arch != *arch
        {
            return Ok(false);
        }
        if let Some(cpus) = self.cpus
            && host.cpus != cpus
        {
            return Ok(false);
        }
        if let Some(l3) = self.l3_cache
            && host.l3_cache != Some(l3)
        {
            return Ok(false);
        }
        if let Some(req_str) = &self.kernel {
            let req = VersionReq::parse(req_str).map_err(|source| Error::InvalidKernelRange {
                context: "host_match.kernel".to_owned(),
                req: req_str.clone(),
                source,
            })?;
            let Some(kernel) = host.kernel.as_ref() else {
                return Ok(false);
            };
            if !req.matches(kernel) {
                return Ok(false);
            }
        }
        if let Some(numa) = self.numa_nodes
            && host.numa_nodes != Some(numa)
        {
            return Ok(false);
        }
        Ok(true)
    }
}

/// Records a `[[<section>.when]]` rule that matched the target host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MatchedRule {
    /// Zero-based index into the section's `when` array.
    pub index: usize,
    /// Host matcher that matched.
    pub host_match: HostMatch,
}

/// An evaluated profile expression with its source expression text preserved
/// for `explain()` provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedExpr {
    /// Original expression string (e.g. `"cgroup"`, `"bdp * 2"`).
    pub expr: String,
    /// Raw and clamped numeric evaluation result.
    pub value: EvaluatedValue,
}

/// Resolved Tokio runtime settings for one `[runtime.<name>]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedRuntime {
    /// Effective scheduler flavor (defaults to [`RuntimeFlavor::MultiThread`]).
    pub flavor: RuntimeFlavor,
    /// Effective worker thread count expression evaluation, if configured.
    pub worker_threads: Option<ResolvedExpr>,
    /// Maximum blocking threads, if configured.
    pub max_blocking_threads: Option<usize>,
    /// Event interval, if configured.
    pub event_interval: Option<u32>,
    /// Global queue interval (`Auto` leaves Tokio's adaptive tuning unset).
    pub global_queue_interval: Option<AutoOr<u32>>,
    /// Maximum I/O events per tick, if configured.
    pub max_io_events_per_tick: Option<usize>,
    /// Whether to disable the worker LIFO slot (requires `#[cfg(tokio_unstable)]`).
    pub disable_lifo_slot: Option<bool>,
    /// `[[runtime.<name>.when]]` rules that matched, in application order.
    pub matched_rules: Vec<MatchedRule>,
}

/// Resolved socket settings for one `[socket.<name>]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedSocket {
    /// Evaluated `SO_RCVBUF` size, if configured.
    pub recv_buffer: Option<ResolvedExpr>,
    /// Evaluated `SO_SNDBUF` size, if configured.
    pub send_buffer: Option<ResolvedExpr>,
    /// Whether to set `SO_REUSEPORT`.
    pub reuse_port: Option<bool>,
    /// Whether to set `TCP_NODELAY`.
    pub tcp_nodelay: Option<bool>,
    /// `[[socket.<name>.when]]` rules that matched, in application order.
    pub matched_rules: Vec<MatchedRule>,
}

/// Resolved Quinn QUIC settings for one `[quinn.<name>]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedQuinn {
    /// Referenced `[socket.<name>]` section name, if configured.
    pub socket: Option<String>,
    /// Number of endpoint shards, if configured.
    pub endpoints: Option<usize>,
    /// Congestion control algorithm, if configured.
    pub congestion: Option<CongestionControl>,
    /// Initial RTT estimate, if configured.
    pub initial_rtt: Option<DurationSpec>,
    /// Evaluated connection receive window, if configured.
    pub receive_window: Option<ResolvedExpr>,
    /// Evaluated stream receive window, if configured.
    pub stream_receive_window: Option<ResolvedExpr>,
    /// Evaluated send window, if configured.
    pub send_window: Option<ResolvedExpr>,
    /// Maximum concurrent bidirectional streams, if configured.
    pub max_concurrent_bidi_streams: Option<u32>,
    /// Initial MTU in bytes, if configured.
    pub initial_mtu: Option<u16>,
    /// Path MTU discovery toggle, if configured.
    pub mtu_discovery: Option<bool>,
    /// Keep-alive interval, if configured.
    pub keep_alive_interval: Option<DurationSpec>,
    /// Maximum idle timeout, if configured.
    pub max_idle_timeout: Option<DurationSpec>,
    /// Effective ACK frequency config (`None` when omitted or disabled via `"off"`).
    pub ack_frequency: Option<AckFrequencyConfig>,
    /// `[[quinn.<name>.when]]` rules that matched, in application order.
    pub matched_rules: Vec<MatchedRule>,
}

/// Resolved HTTP/2 / gRPC settings for one `[h2.<name>]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedH2 {
    /// `TCP_NODELAY` toggle, if configured.
    pub tcp_nodelay: Option<bool>,
    /// Adaptive window toggle, if configured.
    pub adaptive_window: Option<bool>,
    /// Evaluated initial stream window, if configured.
    pub initial_stream_window: Option<ResolvedExpr>,
    /// Evaluated initial connection window, if configured.
    pub initial_connection_window: Option<ResolvedExpr>,
    /// Maximum concurrent streams, if configured.
    pub max_concurrent_streams: Option<u32>,
    /// Maximum HTTP/2 frame size, if configured.
    pub max_frame_size: Option<ByteSize>,
    /// Keepalive interval, if configured.
    pub keepalive_interval: Option<DurationSpec>,
    /// `[[h2.<name>.when]]` rules that matched, in application order.
    pub matched_rules: Vec<MatchedRule>,
}

/// Resolved HTTP/1 settings for one `[http1.<name>]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedHttp1 {
    /// `TCP_NODELAY` toggle, if configured.
    pub tcp_nodelay: Option<bool>,
    /// Maximum HTTP/1 read buffer size, if configured.
    pub max_buf_size: Option<ByteSize>,
    /// `[[http1.<name>.when]]` rules that matched, in application order.
    pub matched_rules: Vec<MatchedRule>,
}

/// A [`Profile`] fully resolved for a specific [`HostFingerprint`], with all
/// matching `[[...when]]` overrides merged in declaration order and all
/// expressions evaluated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedProfile {
    /// Target host fingerprint used for matching and expression evaluation.
    pub host: HostFingerprint,
    /// Network envelope from `[network]`, if present.
    pub network: Option<NetworkEnvelope>,
    /// Expression evaluation context derived from `host` and `network`.
    pub eval_context: EvalContext,
    /// Resolved `[runtime.*]` sections.
    pub runtime: BTreeMap<String, ResolvedRuntime>,
    /// Resolved `[socket.*]` sections.
    pub socket: BTreeMap<String, ResolvedSocket>,
    /// Resolved `[quinn.*]` sections.
    pub quinn: BTreeMap<String, ResolvedQuinn>,
    /// Resolved `[h2.*]` sections.
    pub h2: BTreeMap<String, ResolvedH2>,
    /// Resolved `[http1.*]` sections.
    pub http1: BTreeMap<String, ResolvedHttp1>,
}

impl Profile {
    /// Resolve this profile against the current host's detected fingerprint.
    pub fn resolve_for_current_host(&self) -> Result<ResolvedProfile, Error> {
        let host = HostFingerprint::detect();
        self.resolve(&host)
    }

    /// Resolve this profile deterministically for `host`:
    ///
    /// 1. Validates the profile (defensive against in-memory mutations).
    /// 2. Evaluates `[[...when]]` matchers in declaration order; each matching
    ///    rule overlays its present fields onto the section and is recorded in
    ///    `matched_rules`.
    /// 3. Evaluates all count and byte expressions against `{ cgroup: host.cpus,
    ///    bdp: network.map(|n| n.bdp_bytes()) }` and validates merged invariants.
    pub fn resolve(&self, host: &HostFingerprint) -> Result<ResolvedProfile, Error> {
        self.validate()?;

        let eval_context = EvalContext {
            cgroup: host.cpus.max(1),
            bdp: self.network.map(|n| n.bdp_bytes()),
        };

        let mut runtime = BTreeMap::new();
        for (name, rt) in &self.runtime {
            let mut flavor = rt.flavor;
            let mut worker_threads_expr: Option<&CountExpr> = rt.worker_threads.as_ref();
            let mut max_blocking_threads = rt.max_blocking_threads;
            let mut event_interval = rt.event_interval;
            let mut global_queue_interval = rt.global_queue_interval;
            let mut max_io_events_per_tick = rt.max_io_events_per_tick;
            let mut disable_lifo_slot = rt.disable_lifo_slot;
            let mut matched_rules = Vec::new();

            for (index, ov) in rt.when.iter().enumerate() {
                if ov.host_match.matches(host)? {
                    matched_rules.push(MatchedRule {
                        index,
                        host_match: ov.host_match.clone(),
                    });
                    if let Some(v) = ov.flavor {
                        flavor = Some(v);
                    }
                    if let Some(ref v) = ov.worker_threads {
                        worker_threads_expr = Some(v);
                    }
                    if let Some(v) = ov.max_blocking_threads {
                        max_blocking_threads = Some(v);
                    }
                    if let Some(v) = ov.event_interval {
                        event_interval = Some(v);
                    }
                    if let Some(v) = ov.global_queue_interval {
                        global_queue_interval = Some(v);
                    }
                    if let Some(v) = ov.max_io_events_per_tick {
                        max_io_events_per_tick = Some(v);
                    }
                    if let Some(v) = ov.disable_lifo_slot {
                        disable_lifo_slot = Some(v);
                    }
                }
            }

            let effective_flavor = flavor.unwrap_or(RuntimeFlavor::MultiThread);
            if effective_flavor == RuntimeFlavor::CurrentThread && worker_threads_expr.is_some() {
                return Err(Error::Validation {
                    field: format!("runtime.{name}.worker_threads"),
                    reason: "merged `when` rules produced `worker_threads` on a `current_thread` runtime".to_owned(),
                });
            }

            let worker_threads = worker_threads_expr
                .map(|e| eval_count_expr(e, &eval_context, Bounds::WORKER_THREADS))
                .transpose()?;

            runtime.insert(
                name.clone(),
                ResolvedRuntime {
                    flavor: effective_flavor,
                    worker_threads,
                    max_blocking_threads,
                    event_interval,
                    global_queue_interval,
                    max_io_events_per_tick,
                    disable_lifo_slot,
                    matched_rules,
                },
            );
        }

        let mut socket = BTreeMap::new();
        for (name, sock) in &self.socket {
            let mut recv_expr = sock.recv_buffer.as_ref();
            let mut send_expr = sock.send_buffer.as_ref();
            let mut reuse_port = sock.reuse_port;
            let mut tcp_nodelay = sock.tcp_nodelay;
            let mut matched_rules = Vec::new();

            for (index, ov) in sock.when.iter().enumerate() {
                if ov.host_match.matches(host)? {
                    matched_rules.push(MatchedRule {
                        index,
                        host_match: ov.host_match.clone(),
                    });
                    if let Some(ref v) = ov.recv_buffer {
                        recv_expr = Some(v);
                    }
                    if let Some(ref v) = ov.send_buffer {
                        send_expr = Some(v);
                    }
                    if let Some(v) = ov.reuse_port {
                        reuse_port = Some(v);
                    }
                    if let Some(v) = ov.tcp_nodelay {
                        tcp_nodelay = Some(v);
                    }
                }
            }

            socket.insert(
                name.clone(),
                ResolvedSocket {
                    recv_buffer: recv_expr
                        .map(|e| eval_byte_expr(e, &eval_context, Bounds::BUFFER_BYTES))
                        .transpose()?,
                    send_buffer: send_expr
                        .map(|e| eval_byte_expr(e, &eval_context, Bounds::BUFFER_BYTES))
                        .transpose()?,
                    reuse_port,
                    tcp_nodelay,
                    matched_rules,
                },
            );
        }

        let mut quinn = BTreeMap::new();
        for (name, q) in &self.quinn {
            let mut sock_ref = q.socket.clone();
            let mut endpoints = q.endpoints;
            let mut congestion = q.congestion;
            let mut initial_rtt = q.initial_rtt;
            let mut receive_window_expr = q.receive_window.as_ref();
            let mut stream_receive_window_expr = q.stream_receive_window.as_ref();
            let mut send_window_expr = q.send_window.as_ref();
            let mut max_concurrent_bidi_streams = q.max_concurrent_bidi_streams;
            let mut initial_mtu = q.initial_mtu;
            let mut mtu_discovery = q.mtu_discovery;
            let mut keep_alive_interval = q.keep_alive_interval;
            let mut max_idle_timeout = q.max_idle_timeout;
            let mut ack_frequency = match q.ack_frequency {
                Some(AckFrequencySetting::Enabled(cfg)) => Some(cfg),
                Some(AckFrequencySetting::Off) | None => None,
            };
            let mut matched_rules = Vec::new();

            for (index, ov) in q.when.iter().enumerate() {
                if ov.host_match.matches(host)? {
                    matched_rules.push(MatchedRule {
                        index,
                        host_match: ov.host_match.clone(),
                    });
                    if let Some(ref v) = ov.socket {
                        sock_ref = Some(v.clone());
                    }
                    if let Some(v) = ov.endpoints {
                        endpoints = Some(v);
                    }
                    if let Some(v) = ov.congestion {
                        congestion = Some(v);
                    }
                    if let Some(v) = ov.initial_rtt {
                        initial_rtt = Some(v);
                    }
                    if let Some(ref v) = ov.receive_window {
                        receive_window_expr = Some(v);
                    }
                    if let Some(ref v) = ov.stream_receive_window {
                        stream_receive_window_expr = Some(v);
                    }
                    if let Some(ref v) = ov.send_window {
                        send_window_expr = Some(v);
                    }
                    if let Some(v) = ov.max_concurrent_bidi_streams {
                        max_concurrent_bidi_streams = Some(v);
                    }
                    if let Some(v) = ov.initial_mtu {
                        initial_mtu = Some(v);
                    }
                    if let Some(v) = ov.mtu_discovery {
                        mtu_discovery = Some(v);
                    }
                    if let Some(v) = ov.keep_alive_interval {
                        keep_alive_interval = Some(v);
                    }
                    if let Some(v) = ov.max_idle_timeout {
                        max_idle_timeout = Some(v);
                    }
                    if let Some(setting) = ov.ack_frequency {
                        ack_frequency = match setting {
                            AckFrequencySetting::Off => None,
                            AckFrequencySetting::Enabled(cfg) => Some(cfg),
                        };
                    }
                }
            }

            quinn.insert(
                name.clone(),
                ResolvedQuinn {
                    socket: sock_ref,
                    endpoints,
                    congestion,
                    initial_rtt,
                    receive_window: receive_window_expr
                        .map(|e| eval_byte_expr(e, &eval_context, Bounds::BUFFER_BYTES))
                        .transpose()?,
                    stream_receive_window: stream_receive_window_expr
                        .map(|e| eval_byte_expr(e, &eval_context, Bounds::BUFFER_BYTES))
                        .transpose()?,
                    send_window: send_window_expr
                        .map(|e| eval_byte_expr(e, &eval_context, Bounds::BUFFER_BYTES))
                        .transpose()?,
                    max_concurrent_bidi_streams,
                    initial_mtu,
                    mtu_discovery,
                    keep_alive_interval,
                    max_idle_timeout,
                    ack_frequency,
                    matched_rules,
                },
            );
        }

        let mut h2 = BTreeMap::new();
        for (name, cfg) in &self.h2 {
            let mut tcp_nodelay = cfg.tcp_nodelay;
            let mut adaptive_window = cfg.adaptive_window;
            let mut stream_win_expr = cfg.initial_stream_window.as_ref();
            let mut conn_win_expr = cfg.initial_connection_window.as_ref();
            let mut max_concurrent_streams = cfg.max_concurrent_streams;
            let mut max_frame_size = cfg.max_frame_size;
            let mut keepalive_interval = cfg.keepalive_interval;
            let mut matched_rules = Vec::new();

            for (index, ov) in cfg.when.iter().enumerate() {
                if ov.host_match.matches(host)? {
                    matched_rules.push(MatchedRule {
                        index,
                        host_match: ov.host_match.clone(),
                    });
                    if let Some(v) = ov.tcp_nodelay {
                        tcp_nodelay = Some(v);
                    }
                    if let Some(v) = ov.adaptive_window {
                        adaptive_window = Some(v);
                    }
                    if let Some(ref v) = ov.initial_stream_window {
                        stream_win_expr = Some(v);
                    }
                    if let Some(ref v) = ov.initial_connection_window {
                        conn_win_expr = Some(v);
                    }
                    if let Some(v) = ov.max_concurrent_streams {
                        max_concurrent_streams = Some(v);
                    }
                    if let Some(v) = ov.max_frame_size {
                        max_frame_size = Some(v);
                    }
                    if let Some(v) = ov.keepalive_interval {
                        keepalive_interval = Some(v);
                    }
                }
            }

            h2.insert(
                name.clone(),
                ResolvedH2 {
                    tcp_nodelay,
                    adaptive_window,
                    initial_stream_window: stream_win_expr
                        .map(|e| eval_byte_expr(e, &eval_context, Bounds::BUFFER_BYTES))
                        .transpose()?,
                    initial_connection_window: conn_win_expr
                        .map(|e| eval_byte_expr(e, &eval_context, Bounds::BUFFER_BYTES))
                        .transpose()?,
                    max_concurrent_streams,
                    max_frame_size,
                    keepalive_interval,
                    matched_rules,
                },
            );
        }

        let mut http1 = BTreeMap::new();
        for (name, cfg) in &self.http1 {
            let mut tcp_nodelay = cfg.tcp_nodelay;
            let mut max_buf_size = cfg.max_buf_size;
            let mut matched_rules = Vec::new();

            for (index, ov) in cfg.when.iter().enumerate() {
                if ov.host_match.matches(host)? {
                    matched_rules.push(MatchedRule {
                        index,
                        host_match: ov.host_match.clone(),
                    });
                    if let Some(v) = ov.tcp_nodelay {
                        tcp_nodelay = Some(v);
                    }
                    if let Some(v) = ov.max_buf_size {
                        max_buf_size = Some(v);
                    }
                }
            }

            http1.insert(
                name.clone(),
                ResolvedHttp1 {
                    tcp_nodelay,
                    max_buf_size,
                    matched_rules,
                },
            );
        }

        Ok(ResolvedProfile {
            host: host.clone(),
            network: self.network,
            eval_context,
            runtime,
            socket,
            quinn,
            h2,
            http1,
        })
    }
}

fn eval_count_expr(
    expr: &CountExpr,
    ctx: &EvalContext,
    bounds: Bounds,
) -> Result<ResolvedExpr, Error> {
    let value = expr.evaluate(ctx, bounds)?;
    Ok(ResolvedExpr {
        expr: expr.as_str().to_owned(),
        value,
    })
}

fn eval_byte_expr(
    expr: &ByteExpr,
    ctx: &EvalContext,
    bounds: Bounds,
) -> Result<ResolvedExpr, Error> {
    let value = expr.evaluate(ctx, bounds)?;
    Ok(ResolvedExpr {
        expr: expr.as_str().to_owned(),
        value,
    })
}
