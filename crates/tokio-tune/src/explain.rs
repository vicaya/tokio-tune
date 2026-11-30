//! Structured and human-readable profile explanation reports
//! (`docs/design.md` §4.2, §12).

use std::fmt;

use serde::Serialize;

use crate::{
    AutoOr, Bandwidth, ByteSize, DurationSpec, Error, HostFingerprint, HostMatch, MAX_BDP_BYTES,
    MIN_BDP_BYTES, MatchedRule, Profile, ResolvedExpr, ResolvedProfile, RuntimeFlavor,
};

/// Derived network BDP details included in [`ProfileExplain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct NetworkExplain {
    /// Configured `[network].target_rtt`.
    pub target_rtt: DurationSpec,
    /// Configured `[network].target_bandwidth`.
    pub target_bandwidth: Bandwidth,
    /// Raw unclamped BDP in bytes (`target_bandwidth / 8 * target_rtt`).
    pub raw_bdp_bytes: u64,
    /// Clamped BDP in bytes (`MIN_BDP_BYTES..=MAX_BDP_BYTES`) used as `bdp`.
    pub effective_bdp_bytes: u64,
    /// Whether `raw_bdp_bytes` was clamped into `[MIN_BDP_BYTES, MAX_BDP_BYTES]`.
    pub clamped: bool,
}

/// Complete, serializable explanation of how a [`Profile`] resolves on a
/// specific [`HostFingerprint`]: host identity, canonical `class_id`, network
/// BDP derivation, matched `[[...when]]` clauses, evaluated expressions,
/// effective settings, and advisory warnings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileExplain {
    /// Canonical host-class identifier (`{vendor}-{model}-{arch}-{cpus}vcpu`).
    pub class_id: String,
    /// Derived `[network]` BDP summary, if `[network]` is configured.
    pub network: Option<NetworkExplain>,
    /// Fully resolved profile (host fingerprint, eval context, all sections,
    /// matched `when` rules, and evaluated expressions).
    pub resolved: ResolvedProfile,
    /// Advisory warnings collected while explaining the resolved profile.
    pub warnings: Vec<String>,
}

impl ResolvedProfile {
    /// Build a structured [`ProfileExplain`] report for this resolved profile.
    #[must_use]
    pub fn explain(&self) -> ProfileExplain {
        let mut warnings = Vec::new();

        let network = self.network.map(|env| {
            let raw = env.raw_bdp_bytes();
            let effective = env.bdp_bytes();
            let clamped = raw != effective;
            if clamped {
                warnings.push(format!(
                    "network BDP {} B was clamped to {} ({} B; bounds {}..={})",
                    raw,
                    ByteSize::from_bytes(effective),
                    effective,
                    ByteSize::from_bytes(MIN_BDP_BYTES),
                    ByteSize::from_bytes(MAX_BDP_BYTES),
                ));
            }
            NetworkExplain {
                target_rtt: env.target_rtt,
                target_bandwidth: env.target_bandwidth,
                raw_bdp_bytes: raw,
                effective_bdp_bytes: effective,
                clamped,
            }
        });

        for (name, rt) in &self.runtime {
            if let Some(ref wt) = rt.worker_threads {
                record_clamp_warning(&mut warnings, &format!("runtime.{name}.worker_threads"), wt);
            }
            if rt.disable_lifo_slot == Some(true) && !cfg!(tokio_unstable) {
                warnings.push(format!(
                    "runtime.{name}.disable_lifo_slot = true will be ignored without RUSTFLAGS=\"--cfg tokio_unstable\""
                ));
            }
        }

        for (name, sock) in &self.socket {
            if let Some(ref rb) = sock.recv_buffer {
                record_clamp_warning(&mut warnings, &format!("socket.{name}.recv_buffer"), rb);
            }
            if let Some(ref sb) = sock.send_buffer {
                record_clamp_warning(&mut warnings, &format!("socket.{name}.send_buffer"), sb);
            }
        }

        for (name, q) in &self.quinn {
            if let Some(ref rw) = q.receive_window {
                record_clamp_warning(&mut warnings, &format!("quinn.{name}.receive_window"), rw);
            }
            if let Some(ref srw) = q.stream_receive_window {
                record_clamp_warning(
                    &mut warnings,
                    &format!("quinn.{name}.stream_receive_window"),
                    srw,
                );
            }
            if let Some(ref sw) = q.send_window {
                record_clamp_warning(&mut warnings, &format!("quinn.{name}.send_window"), sw);
            }
            if let Some(endpoints) = q.endpoints
                && endpoints > 1
            {
                warnings.push(format!(
                    "quinn.{name}.endpoints = {endpoints} enables SO_REUSEPORT sharding, which breaks QUIC connection migration unless packets are routed by CID"
                ));
            }
        }

        for (name, h2) in &self.h2 {
            if let Some(ref sw) = h2.initial_stream_window {
                record_clamp_warning(
                    &mut warnings,
                    &format!("h2.{name}.initial_stream_window"),
                    sw,
                );
            }
            if let Some(ref cw) = h2.initial_connection_window {
                record_clamp_warning(
                    &mut warnings,
                    &format!("h2.{name}.initial_connection_window"),
                    cw,
                );
            }
        }

        ProfileExplain {
            class_id: self.host.class_id(),
            network,
            resolved: self.clone(),
            warnings,
        }
    }
}

impl Profile {
    /// Resolve this profile for the current host and build a structured
    /// [`ProfileExplain`] report.
    pub fn explain(&self) -> Result<ProfileExplain, Error> {
        Ok(self.resolve_for_current_host()?.explain())
    }

    /// Resolve this profile for an explicit [`HostFingerprint`] and build a
    /// structured [`ProfileExplain`] report.
    pub fn explain_for_host(&self, host: &HostFingerprint) -> Result<ProfileExplain, Error> {
        Ok(self.resolve(host)?.explain())
    }
}

fn record_clamp_warning(warnings: &mut Vec<String>, field: &str, expr: &ResolvedExpr) {
    if expr.value.clamped {
        warnings.push(format!(
            "{field} expression `{}` evaluated to {} and was clamped to {}",
            expr.expr, expr.value.raw, expr.value.effective
        ));
    }
}

fn fmt_count_expr(expr: &ResolvedExpr) -> String {
    if expr.value.clamped {
        format!(
            "{} (from `{}`; clamped from {})",
            expr.value.effective, expr.expr, expr.value.raw
        )
    } else if expr.expr == expr.value.effective.to_string() {
        expr.value.effective.to_string()
    } else {
        format!("{} (from `{}`)", expr.value.effective, expr.expr)
    }
}

fn fmt_byte_expr(expr: &ResolvedExpr) -> String {
    let eff = ByteSize::from_bytes(expr.value.effective);
    if expr.value.clamped {
        format!(
            "{} ({} B; from `{}`; clamped from {} B)",
            eff, expr.value.effective, expr.expr, expr.value.raw
        )
    } else {
        format!("{} ({} B; from `{}`)", eff, expr.value.effective, expr.expr)
    }
}

fn fmt_host_match(m: &HostMatch) -> String {
    let mut parts = Vec::new();
    if let Some(ref v) = m.cpu_vendor {
        parts.push(format!("cpu_vendor={v:?}"));
    }
    if let Some(ref v) = m.cpu_model {
        parts.push(format!("cpu_model={v:?}"));
    }
    if let Some(ref v) = m.arch {
        parts.push(format!("arch={v:?}"));
    }
    if let Some(v) = m.cpus {
        parts.push(format!("cpus={v}"));
    }
    if let Some(v) = m.l3_cache {
        parts.push(format!("l3_cache={v}"));
    }
    if let Some(ref v) = m.kernel {
        parts.push(format!("kernel={v:?}"));
    }
    if let Some(v) = m.numa_nodes {
        parts.push(format!("numa_nodes={v}"));
    }
    format!("{{ {} }}", parts.join(", "))
}

fn fmt_matched_rules(f: &mut fmt::Formatter<'_>, rules: &[MatchedRule]) -> fmt::Result {
    if rules.is_empty() {
        writeln!(f, "  matched_when: (none; common defaults)")
    } else {
        writeln!(f, "  matched_when:")?;
        for rule in rules {
            writeln!(
                f,
                "    - [{}] {}",
                rule.index,
                fmt_host_match(&rule.host_match)
            )?;
        }
        Ok(())
    }
}

impl fmt::Display for ProfileExplain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = &self.resolved.host;
        writeln!(f, "Host:")?;
        writeln!(f, "  class_id: {}", self.class_id)?;
        writeln!(
            f,
            "  cpu: {} / {} ({}, {} effective CPUs)",
            host.cpu_vendor.as_deref().unwrap_or("unknown"),
            host.cpu_model.as_deref().unwrap_or("unknown"),
            host.arch,
            host.cpus
        )?;
        if let Some(l3) = host.l3_cache {
            writeln!(f, "  l3_cache: {l3} ({} B)", l3.as_bytes())?;
        }
        if let Some(ref kernel) = host.kernel {
            match host.kernel_release.as_deref() {
                Some(raw) => writeln!(f, "  kernel: {kernel} (release {raw})")?,
                None => writeln!(f, "  kernel: {kernel}")?,
            }
        }
        if let Some(numa) = host.numa_nodes {
            writeln!(f, "  numa_nodes: {numa}")?;
        }

        if let Some(net) = self.network {
            writeln!(f, "Network:")?;
            writeln!(f, "  target_rtt: {}", net.target_rtt)?;
            writeln!(f, "  target_bandwidth: {}", net.target_bandwidth)?;
            let eff = ByteSize::from_bytes(net.effective_bdp_bytes);
            if net.clamped {
                writeln!(
                    f,
                    "  bdp: {eff} ({} B; clamped from {} B)",
                    net.effective_bdp_bytes, net.raw_bdp_bytes
                )?;
            } else {
                writeln!(f, "  bdp: {eff} ({} B)", net.effective_bdp_bytes)?;
            }
        }

        for (name, rt) in &self.resolved.runtime {
            writeln!(f, "[runtime.{name}]")?;
            fmt_matched_rules(f, &rt.matched_rules)?;
            let flavor_str = match rt.flavor {
                RuntimeFlavor::MultiThread => "multi_thread",
                RuntimeFlavor::CurrentThread => "current_thread",
            };
            writeln!(f, "  flavor = {flavor_str}")?;
            if let Some(ref wt) = rt.worker_threads {
                writeln!(f, "  worker_threads = {}", fmt_count_expr(wt))?;
            }
            if let Some(v) = rt.max_blocking_threads {
                writeln!(f, "  max_blocking_threads = {v}")?;
            }
            if let Some(v) = rt.event_interval {
                writeln!(f, "  event_interval = {v}")?;
            }
            if let Some(v) = rt.global_queue_interval {
                match (rt.flavor, v) {
                    (RuntimeFlavor::MultiThread, AutoOr::Auto) => {
                        writeln!(
                            f,
                            "  global_queue_interval = auto (Tokio multi-thread adaptive default)"
                        )?;
                    }
                    (RuntimeFlavor::CurrentThread, AutoOr::Auto) => {
                        writeln!(
                            f,
                            "  global_queue_interval = auto (Tokio current-thread default)"
                        )?;
                    }
                    (_, AutoOr::Value(n)) => writeln!(f, "  global_queue_interval = {n}")?,
                }
            }
            if let Some(v) = rt.max_io_events_per_tick {
                writeln!(f, "  max_io_events_per_tick = {v}")?;
            }
            if let Some(v) = rt.disable_lifo_slot {
                writeln!(f, "  disable_lifo_slot = {v}")?;
            }
        }

        for (name, sock) in &self.resolved.socket {
            writeln!(f, "[socket.{name}]")?;
            fmt_matched_rules(f, &sock.matched_rules)?;
            if let Some(ref rb) = sock.recv_buffer {
                writeln!(f, "  recv_buffer = {}", fmt_byte_expr(rb))?;
            }
            if let Some(ref sb) = sock.send_buffer {
                writeln!(f, "  send_buffer = {}", fmt_byte_expr(sb))?;
            }
            if let Some(v) = sock.reuse_port {
                writeln!(f, "  reuse_port = {v}")?;
            }
            if let Some(v) = sock.tcp_nodelay {
                writeln!(f, "  tcp_nodelay = {v}")?;
            }
        }

        for (name, q) in &self.resolved.quinn {
            writeln!(f, "[quinn.{name}]")?;
            fmt_matched_rules(f, &q.matched_rules)?;
            if let Some(ref s) = q.socket {
                writeln!(f, "  socket = {s}")?;
            }
            if let Some(v) = q.endpoints {
                writeln!(f, "  endpoints = {v}")?;
            }
            if let Some(v) = q.congestion {
                writeln!(f, "  congestion = {v:?}")?;
            }
            if let Some(v) = q.initial_rtt {
                writeln!(f, "  initial_rtt = {v}")?;
            }
            if let Some(ref rw) = q.receive_window {
                writeln!(f, "  receive_window = {}", fmt_byte_expr(rw))?;
            }
            if let Some(ref srw) = q.stream_receive_window {
                writeln!(f, "  stream_receive_window = {}", fmt_byte_expr(srw))?;
            }
            if let Some(ref sw) = q.send_window {
                writeln!(f, "  send_window = {}", fmt_byte_expr(sw))?;
            }
            if let Some(v) = q.max_concurrent_bidi_streams {
                writeln!(f, "  max_concurrent_bidi_streams = {v}")?;
            }
            if let Some(v) = q.initial_mtu {
                writeln!(f, "  initial_mtu = {v}")?;
            }
            if let Some(v) = q.mtu_discovery {
                writeln!(f, "  mtu_discovery = {v}")?;
            }
            if let Some(v) = q.keep_alive_interval {
                writeln!(f, "  keep_alive_interval = {v}")?;
            }
            if let Some(v) = q.max_idle_timeout {
                writeln!(f, "  max_idle_timeout = {v}")?;
            }
            if let Some(ack) = q.ack_frequency {
                writeln!(
                    f,
                    "  ack_frequency = {{ ack_eliciting_threshold = {}, max_ack_delay = {} }}",
                    ack.ack_eliciting_threshold, ack.max_ack_delay
                )?;
            }
        }

        for (name, h2) in &self.resolved.h2 {
            writeln!(f, "[h2.{name}]")?;
            fmt_matched_rules(f, &h2.matched_rules)?;
            if let Some(v) = h2.tcp_nodelay {
                writeln!(f, "  tcp_nodelay = {v}")?;
            }
            if let Some(v) = h2.adaptive_window {
                writeln!(f, "  adaptive_window = {v}")?;
            }
            if let Some(ref sw) = h2.initial_stream_window {
                writeln!(f, "  initial_stream_window = {}", fmt_byte_expr(sw))?;
            }
            if let Some(ref cw) = h2.initial_connection_window {
                writeln!(f, "  initial_connection_window = {}", fmt_byte_expr(cw))?;
            }
            if let Some(v) = h2.max_concurrent_streams {
                writeln!(f, "  max_concurrent_streams = {v}")?;
            }
            if let Some(v) = h2.max_frame_size {
                writeln!(f, "  max_frame_size = {v}")?;
            }
            if let Some(v) = h2.keepalive_interval {
                writeln!(f, "  keepalive_interval = {v}")?;
            }
        }

        for (name, http1) in &self.resolved.http1 {
            writeln!(f, "[http1.{name}]")?;
            fmt_matched_rules(f, &http1.matched_rules)?;
            if let Some(v) = http1.tcp_nodelay {
                writeln!(f, "  tcp_nodelay = {v}")?;
            }
            if let Some(v) = http1.max_buf_size {
                writeln!(f, "  max_buf_size = {v}")?;
            }
        }

        if !self.warnings.is_empty() {
            writeln!(f, "Warnings:")?;
            for warning in &self.warnings {
                writeln!(f, "  - {warning}")?;
            }
        }

        Ok(())
    }
}
