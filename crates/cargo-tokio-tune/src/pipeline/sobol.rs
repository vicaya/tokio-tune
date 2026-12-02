//! Deterministic Sobol quasi-random experimental design, flat `[space.*]`
//! knob mapping, candidate `profile.toml` materialization, per-class
//! `[[...when]]` synthesis, and pure-Rust SHA-256 hashing (`docs/design.md`
//! §4.1, §9, §11).

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use tokio_tune::{
    AckFrequencyConfig, AckFrequencySetting, AutoOr, ByteExpr, ByteSize, CongestionControl,
    CountExpr, DurationSpec, H2Config, H2Override, HostFingerprint, HostMatch, Http1Config,
    Http1Override, Meta, Profile, QuinnConfig, QuinnOverride, RuntimeConfig, RuntimeFlavor,
    RuntimeOverride, SUPPORTED_SCHEMA_VERSION, SocketConfig, SocketOverride,
};

use crate::harness_config::{KnobDomain, KnobValue, RangeDomain, SearchSpaceConfig};
use crate::netns_runner::{split_qdisc_and_sysctls, validate_qdisc_name};
use crate::pipeline::PipelineError;

/// Maximum Sobol dimensions supported by the built-in Joe & Kuo (2008) table.
/// Dimensions beyond this limit generate deterministic GF(2) primitive
/// polynomials on demand.
const JOE_KUO_ROWS: &[(u32, u32, &[u32])] = &[
    // d = 2..=48 from Joe & Kuo (2008) `new-joe-kuo-6.21201`.
    (1, 0, &[1]),
    (2, 1, &[1, 3]),
    (3, 1, &[1, 3, 1]),
    (3, 2, &[1, 1, 1]),
    (4, 1, &[1, 1, 3, 3]),
    (4, 4, &[1, 3, 5, 13]),
    (5, 2, &[1, 1, 5, 5, 17]),
    (5, 4, &[1, 1, 5, 5, 5]),
    (5, 7, &[1, 1, 7, 11, 19]),
    (5, 11, &[1, 1, 5, 1, 1]),
    (5, 13, &[1, 1, 1, 3, 11]),
    (5, 14, &[1, 3, 5, 5, 31]),
    (6, 1, &[1, 3, 3, 9, 7, 49]),
    (6, 13, &[1, 1, 1, 15, 21, 21]),
    (6, 16, &[1, 3, 1, 13, 27, 49]),
    (6, 19, &[1, 1, 1, 15, 7, 5]),
    (6, 22, &[1, 3, 1, 15, 13, 25]),
    (6, 25, &[1, 1, 5, 5, 19, 61]),
    (7, 1, &[1, 3, 7, 11, 23, 15, 103]),
    (7, 4, &[1, 3, 7, 13, 13, 15, 69]),
    (7, 7, &[1, 1, 3, 13, 7, 35, 63]),
    (7, 8, &[1, 3, 5, 9, 1, 25, 53]),
    (7, 14, &[1, 3, 1, 13, 9, 35, 107]),
    (7, 19, &[1, 3, 1, 5, 27, 61, 31]),
    (7, 21, &[1, 1, 5, 11, 19, 41, 61]),
    (7, 28, &[1, 3, 5, 3, 3, 13, 69]),
    (7, 31, &[1, 1, 7, 13, 1, 19, 1]),
    (7, 32, &[1, 3, 7, 5, 13, 41, 59]),
    (7, 37, &[1, 1, 3, 9, 25, 29, 41]),
    (7, 41, &[1, 3, 5, 13, 23, 1, 55]),
    (7, 42, &[1, 3, 7, 3, 13, 59, 17]),
    (7, 50, &[1, 1, 5, 13, 17, 15, 127]),
    (7, 55, &[1, 3, 1, 9, 27, 45, 59]),
    (7, 56, &[1, 1, 7, 5, 19, 19, 95]),
    (7, 59, &[1, 1, 5, 1, 15, 25, 103]),
    (7, 62, &[1, 3, 5, 15, 23, 53, 83]),
    (8, 14, &[1, 1, 1, 9, 23, 37, 97, 97]),
    (8, 21, &[1, 3, 7, 9, 31, 29, 17, 135]),
    (8, 22, &[1, 1, 7, 3, 29, 51, 47, 165]),
    (8, 38, &[1, 3, 1, 9, 5, 21, 119, 255]),
    (8, 47, &[1, 1, 3, 15, 15, 19, 55, 191]),
    (8, 49, &[1, 3, 5, 15, 21, 17, 43, 145]),
    (8, 50, &[1, 3, 5, 15, 15, 13, 113, 117]),
    (8, 52, &[1, 1, 5, 9, 29, 39, 123, 213]),
    (8, 56, &[1, 3, 3, 11, 27, 53, 99, 129]),
    (8, 67, &[1, 3, 7, 9, 21, 59, 63, 11]),
    (8, 70, &[1, 1, 3, 1, 17, 55, 107, 199]),
];

/// Deterministic 32-bit Sobol quasi-random sequence generator (Gray-code order
/// with optional XOR digital shift seeded by `seed`).
#[derive(Debug, Clone)]
pub struct SobolGenerator {
    directions: Vec<[u32; 32]>,
    shifts: Vec<u32>,
    state: Vec<u32>,
    index: u32,
}

impl SobolGenerator {
    /// Construct a new Sobol generator for `dims` dimensions (`dims >= 1`).
    ///
    /// `seed == 0` yields the canonical unshifted Sobol sequence; non-zero
    /// `seed` applies a deterministic SplitMix64 XOR digital shift per
    /// dimension while preserving net stratification properties.
    pub fn new(dims: usize, seed: u64) -> Result<Self, PipelineError> {
        if dims == 0 {
            return Err(PipelineError::InvalidInput {
                field: "space".to_owned(),
                reason: "Sobol generator requires at least 1 search dimension".to_owned(),
            });
        }
        let mut directions = Vec::with_capacity(dims);
        // Dimension 0: van der Corput radical inverse in base 2.
        let mut v0 = [0u32; 32];
        for (bit, slot) in v0.iter_mut().enumerate() {
            *slot = 1u32 << (31 - bit);
        }
        directions.push(v0);

        let mut extra_poly_iter = ExtraPrimitivePolys::new();
        for dim in 1..dims {
            let mut v = [0u32; 32];
            let (s, a, m_init): (usize, u32, Vec<u32>) = if dim - 1 < JOE_KUO_ROWS.len() {
                let (s, a, m) = JOE_KUO_ROWS[dim - 1];
                (s as usize, a, m.to_vec())
            } else {
                let (s, a) = extra_poly_iter.next_poly();
                let m = vec![1u32; s];
                (s, a, m)
            };
            for i in 0..s {
                v[i] = m_init[i] << (31 - i);
            }
            for i in s..32 {
                let mut val = v[i - s] ^ (v[i - s] >> s);
                for k in 1..s {
                    if ((a >> (s - 1 - k)) & 1) != 0 {
                        val ^= v[i - k];
                    }
                }
                v[i] = val;
            }
            directions.push(v);
        }

        let mut shifts = vec![0u32; dims];
        if seed != 0 {
            let mut rng = seed;
            for shift in &mut shifts {
                *shift = (splitmix64(&mut rng) >> 32) as u32;
            }
        }

        Ok(Self {
            directions,
            shifts,
            state: vec![0u32; dims],
            index: 0,
        })
    }

    /// Emit the next `dims`-dimensional point with coordinates in `[0.0, 1.0)`.
    pub fn next_point(&mut self) -> Vec<f64> {
        let mut point = Vec::with_capacity(self.directions.len());
        if self.index == 0 {
            for &shift in &self.shifts {
                point.push(f64::from(shift) / 4_294_967_296.0);
            }
        } else {
            let c = (self.index - 1).trailing_ones() as usize;
            let bit = c.min(31);
            for d in 0..self.directions.len() {
                self.state[d] ^= self.directions[d][bit];
                let shifted = self.state[d] ^ self.shifts[d];
                point.push(f64::from(shifted) / 4_294_967_296.0);
            }
        }
        self.index = self.index.saturating_add(1);
        point
    }
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Generates primitive polynomials over GF(2) of degree >= 9 when a search
/// space has more than 48 simultaneous dimensions.
struct ExtraPrimitivePolys {
    degree: usize,
    a: u32,
}

impl ExtraPrimitivePolys {
    const fn new() -> Self {
        Self { degree: 9, a: 1 }
    }

    fn next_poly(&mut self) -> (usize, u32) {
        loop {
            let max_a = 1u32 << (self.degree - 1);
            while self.a < max_a {
                let candidate_a = self.a;
                self.a += 1;
                if is_primitive_gf2(self.degree, candidate_a) {
                    return (self.degree, candidate_a);
                }
            }
            self.degree += 1;
            self.a = 1;
        }
    }
}

fn is_primitive_gf2(degree: usize, a: u32) -> bool {
    let poly = (1u32 << degree) | (a << 1) | 1;
    let period = (1u32 << degree) - 1;
    let mut x = 1u32;
    for k in 1..=period {
        x <<= 1;
        if (x & (1u32 << degree)) != 0 {
            x ^= poly;
        }
        if k < period && x == 1 {
            return false;
        }
    }
    x == 1
}

/// One flattened searchable knob dimension in canonical order.
#[derive(Debug, Clone)]
pub struct SearchDimension {
    /// Canonical flat key (e.g. `"tokio.main.event_interval"` or `"sysctl.net.ipv4.tcp_notsent_lowat"`).
    pub key: String,
    /// Configured domain (categorical choices or numeric range).
    pub domain: KnobDomain,
}

/// Flatten `[space.*]` into a deterministic ordered list of searchable
/// dimensions across `tokio`, `quinn`, `h2`, `http1`, `socket`, and `sysctl`.
#[must_use]
pub fn flatten_search_space(space: &SearchSpaceConfig) -> Vec<SearchDimension> {
    let mut dims = Vec::new();
    let mut push_sectioned =
        |prefix: &str, sections: &BTreeMap<String, BTreeMap<String, KnobDomain>>| {
            for (section, knobs) in sections {
                for (knob, domain) in knobs {
                    dims.push(SearchDimension {
                        key: format!("{prefix}.{section}.{knob}"),
                        domain: domain.clone(),
                    });
                }
            }
        };
    push_sectioned("tokio", &space.tokio);
    push_sectioned("quinn", &space.quinn);
    push_sectioned("h2", &space.h2);
    push_sectioned("http1", &space.http1);
    push_sectioned("socket", &space.socket);
    for (key, domain) in &space.sysctl {
        dims.push(SearchDimension {
            key: format!("sysctl.{key}"),
            domain: domain.clone(),
        });
    }
    dims
}

/// Map a Sobol coordinate `u in [0.0, 1.0)` onto a concrete [`KnobValue`] for
/// `dim`.
#[must_use]
pub fn map_unit_to_knob(dim: &SearchDimension, u: f64) -> KnobValue {
    let u = u.clamp(0.0, 1.0 - f64::EPSILON);
    match &dim.domain {
        KnobDomain::Categorical(choices) => {
            let idx = ((u * (choices.len() as f64)).floor() as usize).min(choices.len() - 1);
            choices[idx].clone()
        }
        KnobDomain::Range(range) => map_unit_to_range(&dim.key, range, u),
    }
}

fn map_unit_to_range(key: &str, range: &RangeDomain, u: f64) -> KnobValue {
    let [lo, hi] = range.range;
    let raw = if range.log {
        (lo.ln() + u * (hi.ln() - lo.ln())).exp()
    } else {
        lo + u * (hi - lo)
    };
    let quantized = if let Some(step) = range.step {
        let steps = ((raw - lo) / step).round();
        (lo + steps * step).clamp(lo, hi)
    } else {
        raw.clamp(lo, hi)
    };

    if is_integer_knob(key, range) {
        let lo_i = lo.ceil() as i64;
        let hi_i = hi.floor() as i64;
        let rounded = quantized.round() as i64;
        KnobValue::Int(if lo_i <= hi_i {
            rounded.clamp(lo_i, hi_i)
        } else {
            rounded
        })
    } else {
        // Keep clean finite decimal precision without float representation noise.
        KnobValue::Float((quantized * 1_000_000.0).round() / 1_000_000.0)
    }
}

fn is_integer_knob(key: &str, range: &RangeDomain) -> bool {
    let is_int_bounds = range.range[0].fract() == 0.0
        && range.range[1].fract() == 0.0
        && range.step.is_none_or(|s| s.fract() == 0.0);
    if key.starts_with("sysctl.") {
        return true;
    }
    let leaf = key.rsplit('.').next().unwrap_or(key);
    let known_int_leaf = matches!(
        leaf,
        "worker_threads"
            | "max_blocking_threads"
            | "event_interval"
            | "global_queue_interval"
            | "max_io_events_per_tick"
            | "endpoints"
            | "max_concurrent_bidi_streams"
            | "initial_mtu"
            | "max_concurrent_streams"
            | "max_frame_size"
            | "max_buf_size"
            | "recv_buffer"
            | "send_buffer"
            | "receive_window"
            | "stream_receive_window"
            | "send_window"
            | "initial_stream_window"
            | "initial_connection_window"
    );
    known_int_leaf || is_int_bounds
}

/// Generate up to `num_points` distinct deterministic Sobol candidate knob
/// assignments across `[space.*]`.
///
/// Deduplicates colliding points when discrete categorical spaces have fewer
/// unique combinations than `num_points`, capping draw attempts cleanly so
/// finite discrete spaces terminate deterministically.
pub fn sample_sobol_design(
    space: &SearchSpaceConfig,
    num_points: usize,
    seed: u64,
) -> Result<Vec<BTreeMap<String, KnobValue>>, PipelineError> {
    if num_points == 0 {
        return Err(PipelineError::InvalidInput {
            field: "points".to_owned(),
            reason: "number of Sobol design points must be >= 1".to_owned(),
        });
    }
    let dims = flatten_search_space(space);
    if dims.is_empty() {
        return Err(PipelineError::InvalidInput {
            field: "space".to_owned(),
            reason: "tune mode requires at least one searchable knob under `[space.*]`".to_owned(),
        });
    }

    let mut sobol = SobolGenerator::new(dims.len(), seed)?;
    let mut results = Vec::with_capacity(num_points);
    let mut seen = BTreeSet::new();
    // Skip index 0 (the all-zero origin) when unshifted only if desired?
    // Keeping index 0 includes the exact lower corner while preserving full
    // power-of-two dyadic stratification; draw up to max_draws to deduplicate
    // finite categorical spaces cleanly.
    let max_draws = (num_points.saturating_mul(8)).max(64);
    for _ in 0..max_draws {
        if results.len() >= num_points {
            break;
        }
        let pt = sobol.next_point();
        let mut assignment = BTreeMap::new();
        for (dim, &u) in dims.iter().zip(pt.iter()) {
            assignment.insert(dim.key.clone(), map_unit_to_knob(dim, u));
        }
        let fingerprint =
            serde_json::to_string(&assignment).map_err(|e| PipelineError::InvalidInput {
                field: "knobs".to_owned(),
                reason: e.to_string(),
            })?;
        if seen.insert(fingerprint) {
            results.push(assignment);
        }
    }
    Ok(results)
}

/// Materialized candidate ready for trial execution (validated `profile.toml`,
/// separated candidate sysctls, and optional explicit endpoint qdisc).
#[derive(Debug, Clone)]
pub struct MaterializedCandidate {
    /// Validated Schema v2 profile with all non-sysctl candidate knobs applied.
    pub profile: Profile,
    /// Candidate sysctls excluding `net.core.default_qdisc`.
    pub sysctls: BTreeMap<String, String>,
    /// Optional explicit endpoint qdisc extracted from `sysctl.net.core.default_qdisc`.
    pub qdisc: Option<String>,
}

/// Networking sysctls permitted under `[space.sysctl]` (`docs/design.md` §7.1).
///
/// Restricting searched sysctls to this explicit allowlist before `plan`,
/// `explore`, and `confirm` prevents attacker-influenced `tokio-tune.toml`
/// files from writing arbitrary host-wide kernel sysctls (such as
/// `kernel.modprobe` or `kernel.core_pattern`) under privileged `--sudo`/root
/// execution.
pub const ALLOWED_SEARCHED_SYSCTLS: &[&str] = crate::harness_config::SEARCHED_SYSCTL_KEYS;

/// Apply a flat map of candidate knobs (`tokio.<sec>.<knob>`, `quinn.<sec>.<knob>`,
/// `h2.<sec>.<knob>`, `http1.<sec>.<knob>`, `socket.<sec>.<knob>`, `sysctl.<key>`)
/// onto a clone of `base`, validating the resulting [`Profile`], enforcing the
/// [`ALLOWED_SEARCHED_SYSCTLS`] allowlist, clearing any pre-existing `when`
/// override for each applied knob so trial precedence matches `emit`, and
/// splitting `net.core.default_qdisc` out of sysctls.
pub fn apply_knobs_to_profile(
    base: &Profile,
    knobs: &BTreeMap<String, KnobValue>,
) -> Result<MaterializedCandidate, PipelineError> {
    let mut profile = base.clone();
    profile.schema_version = SUPPORTED_SCHEMA_VERSION;
    let mut raw_sysctls = BTreeMap::new();

    for (flat_key, value) in knobs {
        if let Some(sys_key) = flat_key.strip_prefix("sysctl.") {
            raw_sysctls.insert(
                sys_key.to_owned(),
                validate_searched_sysctl_knob(sys_key, flat_key, value)?,
            );
            continue;
        }
        let parts: Vec<&str> = flat_key.splitn(3, '.').collect();
        if parts.len() != 3 {
            return Err(PipelineError::InvalidInput {
                field: flat_key.clone(),
                reason: "expected `<family>.<section>.<knob>` or `sysctl.<key>`".to_owned(),
            });
        }
        let (family, section, knob) = (parts[0], parts[1], parts[2]);
        match family {
            "tokio" => {
                let rt = profile.runtime.entry(section.to_owned()).or_default();
                apply_tokio_knob(rt, flat_key, knob, value)?;
            }
            "quinn" => {
                let q = profile.quinn.entry(section.to_owned()).or_default();
                apply_quinn_knob(q, flat_key, knob, value)?;
            }
            "h2" => {
                let h = profile.h2.entry(section.to_owned()).or_default();
                apply_h2_knob(h, flat_key, knob, value)?;
            }
            "http1" => {
                let h1 = profile.http1.entry(section.to_owned()).or_default();
                apply_http1_knob(h1, flat_key, knob, value)?;
            }
            "socket" => {
                let sock = profile.socket.entry(section.to_owned()).or_default();
                apply_socket_knob(sock, flat_key, knob, value)?;
            }
            other => {
                return Err(PipelineError::InvalidInput {
                    field: flat_key.clone(),
                    reason: format!("unknown knob family `{other}`"),
                });
            }
        }
    }

    // §5 auto-coherence: when a searched candidate sets `quinn.<sec>.endpoints > 1`
    // without explicitly specifying `socket.<sock>.reuse_port`, automatically
    // enable `reuse_port = true` on the referenced socket so multi-endpoint QUIC
    // sharding materializes cleanly.
    let sockets_needing_reuseport: Vec<String> = profile
        .quinn
        .iter()
        .filter(|(sec, q)| {
            knobs.contains_key(&format!("quinn.{sec}.endpoints"))
                && q.endpoints.is_some_and(|e| e > 1)
        })
        .filter_map(|(_, q)| q.socket.clone())
        .filter(|sock| !knobs.contains_key(&format!("socket.{sock}.reuse_port")))
        .collect();
    for sock_name in sockets_needing_reuseport {
        if let Some(sock) = profile.socket.get_mut(&sock_name) {
            sock.reuse_port = Some(true);
            for ov in &mut sock.when {
                ov.reuse_port = None;
            }
            sock.when.retain(|ov| !is_socket_override_empty(ov));
        }
    }

    profile.validate()?;
    let (qdisc, sysctls) = split_qdisc_and_sysctls(&raw_sysctls)?;
    Ok(MaterializedCandidate {
        profile,
        sysctls,
        qdisc,
    })
}

fn validate_searched_sysctl_knob(
    sys_key: &str,
    field: &str,
    value: &KnobValue,
) -> Result<String, PipelineError> {
    match sys_key {
        "net.core.default_qdisc" => match value {
            KnobValue::String(s) => {
                let trimmed = s.trim();
                validate_qdisc_name(trimmed)?;
                Ok(trimmed.to_owned())
            }
            _ => Err(PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: format!("expected qdisc string for `{sys_key}`, got {value:?}"),
            }),
        },
        "net.ipv4.tcp_congestion_control" => match value {
            KnobValue::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty()
                    || trimmed.len() > 32
                    || !trimmed
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                {
                    return Err(PipelineError::InvalidInput {
                        field: field.to_owned(),
                        reason: format!(
                            "invalid TCP congestion control name `{trimmed}` (expected lowercase ASCII `[a-z0-9_]`)"
                        ),
                    });
                }
                Ok(trimmed.to_owned())
            }
            _ => Err(PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: format!(
                    "expected congestion-control string for `{sys_key}`, got {value:?}"
                ),
            }),
        },
        "net.ipv4.tcp_notsent_lowat" | "net.core.busy_poll" | "net.core.busy_read" => {
            Ok(knob_as_u32(field, value)?.to_string())
        }
        "net.core.netdev_max_backlog" | "net.core.netdev_budget" => {
            let parsed = knob_as_u32(field, value)?;
            if parsed == 0 {
                return Err(PipelineError::InvalidInput {
                    field: field.to_owned(),
                    reason: format!("`{sys_key}` must be >= 1"),
                });
            }
            Ok(parsed.to_string())
        }
        "net.ipv4.tcp_slow_start_after_idle" | "net.ipv4.tcp_autocorking" => match value {
            KnobValue::Bool(b) => Ok(if *b { "1" } else { "0" }.to_owned()),
            KnobValue::Int(0) => Ok("0".to_owned()),
            KnobValue::Int(1) => Ok("1".to_owned()),
            _ => Err(PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: format!("expected boolean or 0/1 integer for `{sys_key}`, got {value:?}"),
            }),
        },
        _ => Err(PipelineError::InvalidInput {
            field: field.to_owned(),
            reason: format!(
                "sysctl `{sys_key}` is not in the searchable networking sysctl allowlist ({})",
                ALLOWED_SEARCHED_SYSCTLS.join(", ")
            ),
        }),
    }
}

fn knob_as_bool(field: &str, v: &KnobValue) -> Result<bool, PipelineError> {
    match v {
        KnobValue::Bool(b) => Ok(*b),
        _ => Err(PipelineError::InvalidInput {
            field: field.to_owned(),
            reason: format!("expected boolean value, got {v:?}"),
        }),
    }
}

fn knob_as_u64(field: &str, v: &KnobValue) -> Result<u64, PipelineError> {
    match v {
        KnobValue::Int(i) if *i >= 0 => Ok(*i as u64),
        _ => Err(PipelineError::InvalidInput {
            field: field.to_owned(),
            reason: format!("expected non-negative integer, got {v:?}"),
        }),
    }
}

fn knob_as_u32(field: &str, v: &KnobValue) -> Result<u32, PipelineError> {
    let val = knob_as_u64(field, v)?;
    u32::try_from(val).map_err(|_| PipelineError::InvalidInput {
        field: field.to_owned(),
        reason: format!("integer {val} overflows u32"),
    })
}

fn knob_as_u16(field: &str, v: &KnobValue) -> Result<u16, PipelineError> {
    let val = knob_as_u64(field, v)?;
    u16::try_from(val).map_err(|_| PipelineError::InvalidInput {
        field: field.to_owned(),
        reason: format!("integer {val} overflows u16"),
    })
}

fn knob_as_usize(field: &str, v: &KnobValue) -> Result<usize, PipelineError> {
    let val = knob_as_u64(field, v)?;
    usize::try_from(val).map_err(|_| PipelineError::InvalidInput {
        field: field.to_owned(),
        reason: format!("integer {val} overflows usize"),
    })
}

fn knob_as_count_expr(field: &str, v: &KnobValue) -> Result<CountExpr, PipelineError> {
    match v {
        KnobValue::Int(i) if *i > 0 => CountExpr::from_str(&i.to_string()),
        KnobValue::String(s) => CountExpr::from_str(s),
        _ => {
            return Err(PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: format!("expected count expression string or positive int, got {v:?}"),
            });
        }
    }
    .map_err(|e| PipelineError::InvalidInput {
        field: field.to_owned(),
        reason: e.to_string(),
    })
}

fn knob_as_byte_expr(field: &str, v: &KnobValue) -> Result<ByteExpr, PipelineError> {
    match v {
        KnobValue::Int(i) if *i >= 0 => ByteExpr::from_str(&i.to_string()),
        KnobValue::String(s) => ByteExpr::from_str(s),
        _ => {
            return Err(PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: format!("expected byte expression string or integer, got {v:?}"),
            });
        }
    }
    .map_err(|e| PipelineError::InvalidInput {
        field: field.to_owned(),
        reason: e.to_string(),
    })
}

fn knob_as_byte_size(field: &str, v: &KnobValue) -> Result<ByteSize, PipelineError> {
    match v {
        KnobValue::Int(i) if *i >= 0 => Ok(ByteSize::from_bytes(*i as u64)),
        KnobValue::String(s) => ByteSize::from_str(s).map_err(|e| PipelineError::InvalidInput {
            field: field.to_owned(),
            reason: e.to_string(),
        }),
        _ => Err(PipelineError::InvalidInput {
            field: field.to_owned(),
            reason: format!("expected byte size string or non-negative int, got {v:?}"),
        }),
    }
}

fn knob_as_duration(field: &str, v: &KnobValue) -> Result<DurationSpec, PipelineError> {
    match v {
        KnobValue::String(s) => {
            DurationSpec::from_str(s).map_err(|e| PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: e.to_string(),
            })
        }
        _ => Err(PipelineError::InvalidInput {
            field: field.to_owned(),
            reason: format!("expected duration string (e.g. \"25ms\"), got {v:?}"),
        }),
    }
}

fn knob_as_auto_u32(field: &str, v: &KnobValue) -> Result<AutoOr<u32>, PipelineError> {
    match v {
        KnobValue::String(s) if s.trim().eq_ignore_ascii_case("auto") => Ok(AutoOr::Auto),
        KnobValue::Int(_) => Ok(AutoOr::Value(knob_as_u32(field, v)?)),
        _ => Err(PipelineError::InvalidInput {
            field: field.to_owned(),
            reason: format!("expected `\"auto\"` or u32 integer, got {v:?}"),
        }),
    }
}

fn knob_as_congestion(field: &str, v: &KnobValue) -> Result<CongestionControl, PipelineError> {
    match v {
        KnobValue::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "cubic" => Ok(CongestionControl::Cubic),
            "new_reno" | "newreno" => Ok(CongestionControl::NewReno),
            "bbr" => Ok(CongestionControl::Bbr),
            other => Err(PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: format!("unknown QUIC congestion controller `{other}`"),
            }),
        },
        _ => Err(PipelineError::InvalidInput {
            field: field.to_owned(),
            reason: format!("expected congestion control string, got {v:?}"),
        }),
    }
}

fn knob_as_ack_frequency(field: &str, v: &KnobValue) -> Result<AckFrequencySetting, PipelineError> {
    match v {
        KnobValue::String(s) if s.trim().eq_ignore_ascii_case("off") => {
            Ok(AckFrequencySetting::Off)
        }
        KnobValue::Table(map) => {
            let threshold_val =
                map.get("ack_eliciting_threshold")
                    .ok_or_else(|| PipelineError::InvalidInput {
                        field: format!("{field}.ack_eliciting_threshold"),
                        reason: "missing `ack_eliciting_threshold`".to_owned(),
                    })?;
            let delay_val =
                map.get("max_ack_delay")
                    .ok_or_else(|| PipelineError::InvalidInput {
                        field: format!("{field}.max_ack_delay"),
                        reason: "missing `max_ack_delay`".to_owned(),
                    })?;
            Ok(AckFrequencySetting::Enabled(AckFrequencyConfig {
                ack_eliciting_threshold: knob_as_u32(
                    &format!("{field}.ack_eliciting_threshold"),
                    threshold_val,
                )?,
                max_ack_delay: knob_as_duration(&format!("{field}.max_ack_delay"), delay_val)?,
            }))
        }
        _ => Err(PipelineError::InvalidInput {
            field: field.to_owned(),
            reason: format!(
                "expected `\"off\"` or `{{ ack_eliciting_threshold, max_ack_delay }}`, got {v:?}"
            ),
        }),
    }
}

fn is_runtime_override_empty(ov: &RuntimeOverride) -> bool {
    ov.flavor.is_none()
        && ov.worker_threads.is_none()
        && ov.max_blocking_threads.is_none()
        && ov.event_interval.is_none()
        && ov.global_queue_interval.is_none()
        && ov.max_io_events_per_tick.is_none()
        && ov.disable_lifo_slot.is_none()
}

fn is_quinn_override_empty(ov: &QuinnOverride) -> bool {
    ov.socket.is_none()
        && ov.endpoints.is_none()
        && ov.congestion.is_none()
        && ov.initial_rtt.is_none()
        && ov.receive_window.is_none()
        && ov.stream_receive_window.is_none()
        && ov.send_window.is_none()
        && ov.max_concurrent_bidi_streams.is_none()
        && ov.initial_mtu.is_none()
        && ov.mtu_discovery.is_none()
        && ov.keep_alive_interval.is_none()
        && ov.max_idle_timeout.is_none()
        && ov.ack_frequency.is_none()
}

fn is_h2_override_empty(ov: &H2Override) -> bool {
    ov.tcp_nodelay.is_none()
        && ov.adaptive_window.is_none()
        && ov.initial_stream_window.is_none()
        && ov.initial_connection_window.is_none()
        && ov.max_concurrent_streams.is_none()
        && ov.max_frame_size.is_none()
        && ov.keepalive_interval.is_none()
}

fn is_http1_override_empty(ov: &Http1Override) -> bool {
    ov.tcp_nodelay.is_none() && ov.max_buf_size.is_none()
}

fn is_socket_override_empty(ov: &SocketOverride) -> bool {
    ov.recv_buffer.is_none()
        && ov.send_buffer.is_none()
        && ov.reuse_port.is_none()
        && ov.tcp_nodelay.is_none()
}

fn apply_tokio_knob(
    rt: &mut RuntimeConfig,
    field: &str,
    knob: &str,
    value: &KnobValue,
) -> Result<(), PipelineError> {
    match knob {
        "worker_threads" => {
            rt.worker_threads = Some(knob_as_count_expr(field, value)?);
            for ov in &mut rt.when {
                ov.worker_threads = None;
            }
        }
        "max_blocking_threads" => {
            rt.max_blocking_threads = Some(knob_as_usize(field, value)?);
            for ov in &mut rt.when {
                ov.max_blocking_threads = None;
            }
        }
        "event_interval" => {
            rt.event_interval = Some(knob_as_u32(field, value)?);
            for ov in &mut rt.when {
                ov.event_interval = None;
            }
        }
        "global_queue_interval" => {
            rt.global_queue_interval = Some(knob_as_auto_u32(field, value)?);
            for ov in &mut rt.when {
                ov.global_queue_interval = None;
            }
        }
        "max_io_events_per_tick" => {
            rt.max_io_events_per_tick = Some(knob_as_usize(field, value)?);
            for ov in &mut rt.when {
                ov.max_io_events_per_tick = None;
            }
        }
        "disable_lifo_slot" => {
            rt.disable_lifo_slot = Some(knob_as_bool(field, value)?);
            for ov in &mut rt.when {
                ov.disable_lifo_slot = None;
            }
        }
        other => {
            return Err(PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: format!("unknown tokio runtime knob `{other}`"),
            });
        }
    }
    rt.when.retain(|ov| !is_runtime_override_empty(ov));
    Ok(())
}

fn apply_quinn_knob(
    q: &mut QuinnConfig,
    field: &str,
    knob: &str,
    value: &KnobValue,
) -> Result<(), PipelineError> {
    match knob {
        "congestion" => {
            q.congestion = Some(knob_as_congestion(field, value)?);
            for ov in &mut q.when {
                ov.congestion = None;
            }
        }
        "initial_rtt" => {
            q.initial_rtt = Some(knob_as_duration(field, value)?);
            for ov in &mut q.when {
                ov.initial_rtt = None;
            }
        }
        "receive_window" => {
            q.receive_window = Some(knob_as_byte_expr(field, value)?);
            for ov in &mut q.when {
                ov.receive_window = None;
            }
        }
        "stream_receive_window" => {
            q.stream_receive_window = Some(knob_as_byte_expr(field, value)?);
            for ov in &mut q.when {
                ov.stream_receive_window = None;
            }
        }
        "send_window" => {
            q.send_window = Some(knob_as_byte_expr(field, value)?);
            for ov in &mut q.when {
                ov.send_window = None;
            }
        }
        "max_concurrent_bidi_streams" => {
            q.max_concurrent_bidi_streams = Some(knob_as_u32(field, value)?);
            for ov in &mut q.when {
                ov.max_concurrent_bidi_streams = None;
            }
        }
        "initial_mtu" => {
            q.initial_mtu = Some(knob_as_u16(field, value)?);
            for ov in &mut q.when {
                ov.initial_mtu = None;
            }
        }
        "mtu_discovery" => {
            q.mtu_discovery = Some(knob_as_bool(field, value)?);
            for ov in &mut q.when {
                ov.mtu_discovery = None;
            }
        }
        "keep_alive_interval" => {
            q.keep_alive_interval = Some(knob_as_duration(field, value)?);
            for ov in &mut q.when {
                ov.keep_alive_interval = None;
            }
        }
        "max_idle_timeout" => {
            q.max_idle_timeout = Some(knob_as_duration(field, value)?);
            for ov in &mut q.when {
                ov.max_idle_timeout = None;
            }
        }
        "ack_frequency" => {
            q.ack_frequency = Some(knob_as_ack_frequency(field, value)?);
            for ov in &mut q.when {
                ov.ack_frequency = None;
            }
        }
        "endpoints" => {
            q.endpoints = Some(knob_as_usize(field, value)?);
            for ov in &mut q.when {
                ov.endpoints = None;
            }
        }
        other => {
            return Err(PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: format!("unknown quinn knob `{other}`"),
            });
        }
    }
    q.when.retain(|ov| !is_quinn_override_empty(ov));
    Ok(())
}

fn apply_h2_knob(
    h: &mut H2Config,
    field: &str,
    knob: &str,
    value: &KnobValue,
) -> Result<(), PipelineError> {
    match knob {
        "tcp_nodelay" => {
            h.tcp_nodelay = Some(knob_as_bool(field, value)?);
            for ov in &mut h.when {
                ov.tcp_nodelay = None;
            }
        }
        "adaptive_window" => {
            h.adaptive_window = Some(knob_as_bool(field, value)?);
            for ov in &mut h.when {
                ov.adaptive_window = None;
            }
        }
        "initial_stream_window" => {
            h.initial_stream_window = Some(knob_as_byte_expr(field, value)?);
            for ov in &mut h.when {
                ov.initial_stream_window = None;
            }
        }
        "initial_connection_window" => {
            h.initial_connection_window = Some(knob_as_byte_expr(field, value)?);
            for ov in &mut h.when {
                ov.initial_connection_window = None;
            }
        }
        "max_concurrent_streams" => {
            h.max_concurrent_streams = Some(knob_as_u32(field, value)?);
            for ov in &mut h.when {
                ov.max_concurrent_streams = None;
            }
        }
        "max_frame_size" => {
            h.max_frame_size = Some(knob_as_byte_size(field, value)?);
            for ov in &mut h.when {
                ov.max_frame_size = None;
            }
        }
        "keepalive_interval" => {
            h.keepalive_interval = Some(knob_as_duration(field, value)?);
            for ov in &mut h.when {
                ov.keepalive_interval = None;
            }
        }
        other => {
            return Err(PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: format!("unknown h2 knob `{other}`"),
            });
        }
    }
    h.when.retain(|ov| !is_h2_override_empty(ov));
    Ok(())
}

fn apply_http1_knob(
    h1: &mut Http1Config,
    field: &str,
    knob: &str,
    value: &KnobValue,
) -> Result<(), PipelineError> {
    match knob {
        "tcp_nodelay" => {
            h1.tcp_nodelay = Some(knob_as_bool(field, value)?);
            for ov in &mut h1.when {
                ov.tcp_nodelay = None;
            }
        }
        "max_buf_size" => {
            h1.max_buf_size = Some(knob_as_byte_size(field, value)?);
            for ov in &mut h1.when {
                ov.max_buf_size = None;
            }
        }
        other => {
            return Err(PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: format!("unknown http1 knob `{other}`"),
            });
        }
    }
    h1.when.retain(|ov| !is_http1_override_empty(ov));
    Ok(())
}

fn apply_socket_knob(
    sock: &mut SocketConfig,
    field: &str,
    knob: &str,
    value: &KnobValue,
) -> Result<(), PipelineError> {
    match knob {
        "recv_buffer" => {
            sock.recv_buffer = Some(knob_as_byte_expr(field, value)?);
            for ov in &mut sock.when {
                ov.recv_buffer = None;
            }
        }
        "send_buffer" => {
            sock.send_buffer = Some(knob_as_byte_expr(field, value)?);
            for ov in &mut sock.when {
                ov.send_buffer = None;
            }
        }
        "reuse_port" => {
            sock.reuse_port = Some(knob_as_bool(field, value)?);
            for ov in &mut sock.when {
                ov.reuse_port = None;
            }
        }
        "tcp_nodelay" => {
            sock.tcp_nodelay = Some(knob_as_bool(field, value)?);
            for ov in &mut sock.when {
                ov.tcp_nodelay = None;
            }
        }
        other => {
            return Err(PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: format!("unknown socket knob `{other}`"),
            });
        }
    }
    sock.when.retain(|ov| !is_socket_override_empty(ov));
    Ok(())
}

/// Build an exact full-class [`HostMatch`] predicate (`{vendor, model, vCPU, arch}`)
/// from a measured [`HostFingerprint`] so `[[...when]]` overrides never silently
/// extrapolate across distinct CPU models or vCPU counts (§9.2).
///
/// Fails closed via [`HostFingerprint::to_exact_match`] if any full-class
/// identity field (`cpu_vendor`, `cpu_model`, `arch`, or `cpus >= 1`) is
/// missing or empty.
pub fn exact_host_match_for_fingerprint(fp: &HostFingerprint) -> Result<HostMatch, PipelineError> {
    fp.to_exact_match().map_err(PipelineError::Tune)
}

/// Extract every effective non-`None` tuning knob from `profile` as resolved
/// for `host` (applying matching `[[...when]]` overrides in declaration order
/// while preserving symbolic expressions such as `"cgroup"`, `"bdp * 2"`, and
/// `"auto"`, and omitting non-tunable structural fields `runtime.<n>.flavor`
/// and `quinn.<n>.socket`).
///
/// Used by `emit` so every adopting host class's `[[...when]]` override (or
/// shared base promotion) reproduces the exact confirmed candidate profile
/// while non-adopting classes fall back cleanly to the measured untuned
/// defaults profile.
pub fn extract_profile_knobs_for_host(
    profile: &Profile,
    host: &HostFingerprint,
) -> Result<BTreeMap<String, KnobValue>, PipelineError> {
    let mut knobs = BTreeMap::new();
    let to_i64 = |field: &str, v: usize| -> Result<i64, PipelineError> {
        i64::try_from(v).map_err(|_| PipelineError::InvalidInput {
            field: field.to_owned(),
            reason: format!("integer {v} exceeds i64::MAX"),
        })
    };

    for (sec, rt) in &profile.runtime {
        let mut worker_threads = rt.worker_threads.clone();
        let mut max_blocking_threads = rt.max_blocking_threads;
        let mut event_interval = rt.event_interval;
        let mut global_queue_interval = rt.global_queue_interval;
        let mut max_io_events_per_tick = rt.max_io_events_per_tick;
        let mut disable_lifo_slot = rt.disable_lifo_slot;
        for ov in &rt.when {
            if ov.host_match.matches(host)? {
                if let Some(ref v) = ov.worker_threads {
                    worker_threads = Some(v.clone());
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
        if let Some(v) = worker_threads {
            knobs.insert(
                format!("tokio.{sec}.worker_threads"),
                KnobValue::String(v.as_str().to_owned()),
            );
        }
        if let Some(v) = max_blocking_threads {
            let k = format!("tokio.{sec}.max_blocking_threads");
            let iv = to_i64(&k, v)?;
            knobs.insert(k, KnobValue::Int(iv));
        }
        if let Some(v) = event_interval {
            knobs.insert(
                format!("tokio.{sec}.event_interval"),
                KnobValue::Int(i64::from(v)),
            );
        }
        if let Some(v) = global_queue_interval {
            let val = match v {
                AutoOr::Auto => KnobValue::String("auto".to_owned()),
                AutoOr::Value(n) => KnobValue::Int(i64::from(n)),
            };
            knobs.insert(format!("tokio.{sec}.global_queue_interval"), val);
        }
        if let Some(v) = max_io_events_per_tick {
            let k = format!("tokio.{sec}.max_io_events_per_tick");
            let iv = to_i64(&k, v)?;
            knobs.insert(k, KnobValue::Int(iv));
        }
        if let Some(v) = disable_lifo_slot {
            knobs.insert(format!("tokio.{sec}.disable_lifo_slot"), KnobValue::Bool(v));
        }
    }

    for (sec, sock) in &profile.socket {
        let mut recv_buffer = sock.recv_buffer.clone();
        let mut send_buffer = sock.send_buffer.clone();
        let mut reuse_port = sock.reuse_port;
        let mut tcp_nodelay = sock.tcp_nodelay;
        for ov in &sock.when {
            if ov.host_match.matches(host)? {
                if let Some(ref v) = ov.recv_buffer {
                    recv_buffer = Some(v.clone());
                }
                if let Some(ref v) = ov.send_buffer {
                    send_buffer = Some(v.clone());
                }
                if let Some(v) = ov.reuse_port {
                    reuse_port = Some(v);
                }
                if let Some(v) = ov.tcp_nodelay {
                    tcp_nodelay = Some(v);
                }
            }
        }
        if let Some(v) = recv_buffer {
            knobs.insert(
                format!("socket.{sec}.recv_buffer"),
                KnobValue::String(v.as_str().to_owned()),
            );
        }
        if let Some(v) = send_buffer {
            knobs.insert(
                format!("socket.{sec}.send_buffer"),
                KnobValue::String(v.as_str().to_owned()),
            );
        }
        if let Some(v) = reuse_port {
            knobs.insert(format!("socket.{sec}.reuse_port"), KnobValue::Bool(v));
        }
        if let Some(v) = tcp_nodelay {
            knobs.insert(format!("socket.{sec}.tcp_nodelay"), KnobValue::Bool(v));
        }
    }

    for (sec, q) in &profile.quinn {
        let mut endpoints = q.endpoints;
        let mut congestion = q.congestion;
        let mut initial_rtt = q.initial_rtt;
        let mut receive_window = q.receive_window.clone();
        let mut stream_receive_window = q.stream_receive_window.clone();
        let mut send_window = q.send_window.clone();
        let mut max_concurrent_bidi_streams = q.max_concurrent_bidi_streams;
        let mut initial_mtu = q.initial_mtu;
        let mut mtu_discovery = q.mtu_discovery;
        let mut keep_alive_interval = q.keep_alive_interval;
        let mut max_idle_timeout = q.max_idle_timeout;
        let mut ack_frequency = q.ack_frequency;
        for ov in &q.when {
            if ov.host_match.matches(host)? {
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
                    receive_window = Some(v.clone());
                }
                if let Some(ref v) = ov.stream_receive_window {
                    stream_receive_window = Some(v.clone());
                }
                if let Some(ref v) = ov.send_window {
                    send_window = Some(v.clone());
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
                if let Some(v) = ov.ack_frequency {
                    ack_frequency = Some(v);
                }
            }
        }
        if let Some(v) = endpoints {
            let k = format!("quinn.{sec}.endpoints");
            let iv = to_i64(&k, v)?;
            knobs.insert(k, KnobValue::Int(iv));
        }
        if let Some(v) = congestion {
            let s = match v {
                CongestionControl::Cubic => "cubic",
                CongestionControl::NewReno => "new_reno",
                CongestionControl::Bbr => "bbr",
            };
            knobs.insert(
                format!("quinn.{sec}.congestion"),
                KnobValue::String(s.to_owned()),
            );
        }
        if let Some(v) = initial_rtt {
            knobs.insert(
                format!("quinn.{sec}.initial_rtt"),
                KnobValue::String(v.to_string()),
            );
        }
        if let Some(v) = receive_window {
            knobs.insert(
                format!("quinn.{sec}.receive_window"),
                KnobValue::String(v.as_str().to_owned()),
            );
        }
        if let Some(v) = stream_receive_window {
            knobs.insert(
                format!("quinn.{sec}.stream_receive_window"),
                KnobValue::String(v.as_str().to_owned()),
            );
        }
        if let Some(v) = send_window {
            knobs.insert(
                format!("quinn.{sec}.send_window"),
                KnobValue::String(v.as_str().to_owned()),
            );
        }
        if let Some(v) = max_concurrent_bidi_streams {
            knobs.insert(
                format!("quinn.{sec}.max_concurrent_bidi_streams"),
                KnobValue::Int(i64::from(v)),
            );
        }
        if let Some(v) = initial_mtu {
            knobs.insert(
                format!("quinn.{sec}.initial_mtu"),
                KnobValue::Int(i64::from(v)),
            );
        }
        if let Some(v) = mtu_discovery {
            knobs.insert(format!("quinn.{sec}.mtu_discovery"), KnobValue::Bool(v));
        }
        if let Some(v) = keep_alive_interval {
            knobs.insert(
                format!("quinn.{sec}.keep_alive_interval"),
                KnobValue::String(v.to_string()),
            );
        }
        if let Some(v) = max_idle_timeout {
            knobs.insert(
                format!("quinn.{sec}.max_idle_timeout"),
                KnobValue::String(v.to_string()),
            );
        }
        if let Some(af) = ack_frequency {
            let val = match af {
                AckFrequencySetting::Off => KnobValue::String("off".to_owned()),
                AckFrequencySetting::Enabled(cfg) => KnobValue::Table(BTreeMap::from([
                    (
                        "ack_eliciting_threshold".to_owned(),
                        KnobValue::Int(i64::from(cfg.ack_eliciting_threshold)),
                    ),
                    (
                        "max_ack_delay".to_owned(),
                        KnobValue::String(cfg.max_ack_delay.to_string()),
                    ),
                ])),
            };
            knobs.insert(format!("quinn.{sec}.ack_frequency"), val);
        }
    }

    for (sec, h) in &profile.h2 {
        let mut tcp_nodelay = h.tcp_nodelay;
        let mut adaptive_window = h.adaptive_window;
        let mut initial_stream_window = h.initial_stream_window.clone();
        let mut initial_connection_window = h.initial_connection_window.clone();
        let mut max_concurrent_streams = h.max_concurrent_streams;
        let mut max_frame_size = h.max_frame_size;
        let mut keepalive_interval = h.keepalive_interval;
        for ov in &h.when {
            if ov.host_match.matches(host)? {
                if let Some(v) = ov.tcp_nodelay {
                    tcp_nodelay = Some(v);
                }
                if let Some(v) = ov.adaptive_window {
                    adaptive_window = Some(v);
                }
                if let Some(ref v) = ov.initial_stream_window {
                    initial_stream_window = Some(v.clone());
                }
                if let Some(ref v) = ov.initial_connection_window {
                    initial_connection_window = Some(v.clone());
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
        if let Some(v) = tcp_nodelay {
            knobs.insert(format!("h2.{sec}.tcp_nodelay"), KnobValue::Bool(v));
        }
        if let Some(v) = adaptive_window {
            knobs.insert(format!("h2.{sec}.adaptive_window"), KnobValue::Bool(v));
        }
        if let Some(v) = initial_stream_window {
            knobs.insert(
                format!("h2.{sec}.initial_stream_window"),
                KnobValue::String(v.as_str().to_owned()),
            );
        }
        if let Some(v) = initial_connection_window {
            knobs.insert(
                format!("h2.{sec}.initial_connection_window"),
                KnobValue::String(v.as_str().to_owned()),
            );
        }
        if let Some(v) = max_concurrent_streams {
            knobs.insert(
                format!("h2.{sec}.max_concurrent_streams"),
                KnobValue::Int(i64::from(v)),
            );
        }
        if let Some(v) = max_frame_size {
            knobs.insert(
                format!("h2.{sec}.max_frame_size"),
                KnobValue::String(v.to_string()),
            );
        }
        if let Some(v) = keepalive_interval {
            knobs.insert(
                format!("h2.{sec}.keepalive_interval"),
                KnobValue::String(v.to_string()),
            );
        }
    }

    for (sec, h1) in &profile.http1 {
        let mut tcp_nodelay = h1.tcp_nodelay;
        let mut max_buf_size = h1.max_buf_size;
        for ov in &h1.when {
            if ov.host_match.matches(host)? {
                if let Some(v) = ov.tcp_nodelay {
                    tcp_nodelay = Some(v);
                }
                if let Some(v) = ov.max_buf_size {
                    max_buf_size = Some(v);
                }
            }
        }
        if let Some(v) = tcp_nodelay {
            knobs.insert(format!("http1.{sec}.tcp_nodelay"), KnobValue::Bool(v));
        }
        if let Some(v) = max_buf_size {
            knobs.insert(
                format!("http1.{sec}.max_buf_size"),
                KnobValue::String(v.to_string()),
            );
        }
    }

    Ok(knobs)
}

fn runtime_override_has_tuning(ov: &RuntimeOverride) -> bool {
    ov.worker_threads.is_some()
        || ov.max_blocking_threads.is_some()
        || ov.event_interval.is_some()
        || ov.global_queue_interval.is_some()
        || ov.max_io_events_per_tick.is_some()
        || ov.disable_lifo_slot.is_some()
}

fn quinn_override_has_tuning(ov: &QuinnOverride) -> bool {
    ov.endpoints.is_some()
        || ov.congestion.is_some()
        || ov.initial_rtt.is_some()
        || ov.receive_window.is_some()
        || ov.stream_receive_window.is_some()
        || ov.send_window.is_some()
        || ov.max_concurrent_bidi_streams.is_some()
        || ov.initial_mtu.is_some()
        || ov.mtu_discovery.is_some()
        || ov.keep_alive_interval.is_some()
        || ov.max_idle_timeout.is_some()
        || ov.ack_frequency.is_some()
}

fn cpu_class_portion_matches(hm: &HostMatch, fp: &HostFingerprint) -> Result<bool, PipelineError> {
    let cpu_only = HostMatch {
        cpu_vendor: hm.cpu_vendor.clone(),
        cpu_model: hm.cpu_model.clone(),
        arch: hm.arch.clone(),
        cpus: hm.cpus,
        l3_cache: None,
        kernel: None,
        numa_nodes: None,
    };
    if cpu_only.is_empty() {
        return Ok(true);
    }
    Ok(cpu_only.matches(fp)?)
}

/// Inspect a materialized confirmed `profile` across all `observed_fps` in one
/// host class and compute the [`HostMatch`] required to preserve any untouched
/// non-CPU-class predicates (`kernel`, `l3_cache`, `numa_nodes`) declared on
/// base-profile `[[...when]]` overrides.
///
/// Returns `(host_match, has_extra_predicates)`. When `has_extra_predicates` is
/// `true`, `emit` must not promote adopted knobs into the unconditional base
/// section and must attach `host_match` to the class's emitted `[[...when]]`
/// overrides so hosts outside the confirmed predicate fall back cleanly to
/// measured defaults. Fails closed if observed shards span incompatible
/// `kernel`, `l3_cache`, or `numa_nodes` values in the presence of such rules.
pub fn effective_host_match_for_confirmed_profile(
    profile: &Profile,
    observed_fps: &[HostFingerprint],
    rep_fp: &HostFingerprint,
) -> Result<(HostMatch, bool), PipelineError> {
    let fps: Vec<&HostFingerprint> = if observed_fps.is_empty() {
        vec![rep_fp]
    } else {
        observed_fps.iter().collect()
    };

    let mut relevant_matches: Vec<&HostMatch> = Vec::new();
    for rt in profile.runtime.values() {
        for ov in &rt.when {
            if runtime_override_has_tuning(ov) {
                relevant_matches.push(&ov.host_match);
            }
        }
    }
    for sock in profile.socket.values() {
        for ov in &sock.when {
            if !is_socket_override_empty(ov) {
                relevant_matches.push(&ov.host_match);
            }
        }
    }
    for q in profile.quinn.values() {
        for ov in &q.when {
            if quinn_override_has_tuning(ov) {
                relevant_matches.push(&ov.host_match);
            }
        }
    }
    for h in profile.h2.values() {
        for ov in &h.when {
            if !is_h2_override_empty(ov) {
                relevant_matches.push(&ov.host_match);
            }
        }
    }
    for h1 in profile.http1.values() {
        for ov in &h1.when {
            if !is_http1_override_empty(ov) {
                relevant_matches.push(&ov.host_match);
            }
        }
    }

    let mut saw_kernel_pred = false;
    let mut saw_unmatched_kernel_pred = false;
    let mut matching_kernel_reqs: Vec<String> = Vec::new();
    let mut saw_l3_pred = false;
    let mut saw_numa_pred = false;

    for hm in relevant_matches {
        if !cpu_class_portion_matches(hm, rep_fp)? {
            continue;
        }
        if let Some(ref kreq) = hm.kernel {
            saw_kernel_pred = true;
            if hm.matches(rep_fp)? {
                if !matching_kernel_reqs.contains(kreq) {
                    matching_kernel_reqs.push(kreq.clone());
                }
            } else {
                saw_unmatched_kernel_pred = true;
            }
        }
        if hm.l3_cache.is_some() {
            saw_l3_pred = true;
        }
        if hm.numa_nodes.is_some() {
            saw_numa_pred = true;
        }
    }

    let mut host_match = exact_host_match_for_fingerprint(rep_fp)?;
    let mut has_extra = false;

    if saw_kernel_pred {
        has_extra = true;
        if !saw_unmatched_kernel_pred && !matching_kernel_reqs.is_empty() {
            let combined = matching_kernel_reqs.join(", ");
            let parsed =
                semver::VersionReq::parse(&combined).map_err(|e| PipelineError::InvalidInput {
                    field: "profile.when.match.kernel".to_owned(),
                    reason: format!("cannot combine kernel predicates `{combined}`: {e}"),
                })?;
            for fp in &fps {
                let Some(ref ver) = fp.kernel else {
                    return Err(PipelineError::InvalidInput {
                        field: "profile.when.match.kernel".to_owned(),
                        reason: format!(
                            "host class `{}` is missing kernel version required by kernel-conditioned base override `{combined}`",
                            rep_fp.class_id()
                        ),
                    });
                };
                if !parsed.matches(ver) {
                    return Err(PipelineError::InvalidInput {
                        field: "profile.when.match.kernel".to_owned(),
                        reason: format!(
                            "observed shard kernel `{ver}` in host class `{}` does not match preserved kernel predicate `{combined}`",
                            rep_fp.class_id()
                        ),
                    });
                }
            }
            host_match.kernel = Some(combined);
        } else {
            let kernels: BTreeSet<Option<&semver::Version>> =
                fps.iter().map(|fp| fp.kernel.as_ref()).collect();
            if kernels.len() == 1
                && let Some(Some(ver)) = kernels.into_iter().next()
            {
                host_match.kernel = Some(format!("={ver}"));
            } else {
                return Err(PipelineError::InvalidInput {
                    field: "profile.when.match.kernel".to_owned(),
                    reason: format!(
                        "host class `{}` has kernel-conditioned base overrides but observed shards span distinct or missing kernel versions; cannot safely collapse into a single class override",
                        rep_fp.class_id()
                    ),
                });
            }
        }
    }

    if saw_l3_pred {
        has_extra = true;
        let l3s: BTreeSet<Option<ByteSize>> = fps.iter().map(|fp| fp.l3_cache).collect();
        if l3s.len() == 1
            && let Some(Some(l3)) = l3s.into_iter().next()
        {
            host_match.l3_cache = Some(l3);
        } else {
            return Err(PipelineError::InvalidInput {
                field: "profile.when.match.l3_cache".to_owned(),
                reason: format!(
                    "host class `{}` has l3_cache-conditioned base overrides but observed shards span distinct or missing L3 cache sizes",
                    rep_fp.class_id()
                ),
            });
        }
    }

    if saw_numa_pred {
        has_extra = true;
        let numas: BTreeSet<Option<usize>> = fps.iter().map(|fp| fp.numa_nodes).collect();
        if numas.len() == 1
            && let Some(Some(n)) = numas.into_iter().next()
        {
            host_match.numa_nodes = Some(n);
        } else {
            return Err(PipelineError::InvalidInput {
                field: "profile.when.match.numa_nodes".to_owned(),
                reason: format!(
                    "host class `{}` has numa_nodes-conditioned base overrides but observed shards span distinct or missing NUMA node counts",
                    rep_fp.class_id()
                ),
            });
        }
    }

    Ok((host_match, has_extra))
}

/// Synthesize a validated Schema v2 [`Profile`] from a base profile and
/// per-host-class adopted knob maps.
///
/// When `promote_shared_to_base` is `true` (every observed host class adopted
/// and no planned confirm shards are missing), knobs identical across all
/// adopting classes are emitted into the base section while class-specific
/// differences go into exact full-class `[[<family>.<section>.when]]` blocks
/// matching `{cpu_vendor, cpu_model, arch, cpus}`.
///
/// When `promote_shared_to_base` is `false` (for example, when any observed
/// class received [`crate::pipeline::ClassVerdict::KeepDefaults`] or
/// [`crate::pipeline::ClassVerdict::InsufficientCoverage`], or a planned shard
/// is missing), **no** adopted knobs are promoted into the unconditional base
/// section; every adopting class's knobs are emitted exclusively inside exact
/// full-class `[[...when]]` overrides so non-adopting classes retain the
/// untouched base profile.
pub fn synthesize_emitted_profile(
    base: &Profile,
    adopted_by_class: &BTreeMap<String, (HostFingerprint, BTreeMap<String, KnobValue>)>,
    promote_shared_to_base: bool,
    meta: Meta,
) -> Result<Profile, PipelineError> {
    let mut with_matches = BTreeMap::new();
    for (class_id, (fp, knobs)) in adopted_by_class {
        let host_match = exact_host_match_for_fingerprint(fp)?;
        with_matches.insert(class_id.clone(), (fp.clone(), host_match, knobs.clone()));
    }
    synthesize_emitted_profile_with_matches(base, &with_matches, promote_shared_to_base, meta)
}

/// Variant of [`synthesize_emitted_profile`] accepting an explicit [`HostMatch`]
/// per adopting host class (used by `emit` to preserve extra predicates such as
/// `kernel`, `l3_cache`, or `numa_nodes` from untouched base-profile `when`
/// rules alongside the exact full CPU-class fields).
pub fn synthesize_emitted_profile_with_matches(
    base: &Profile,
    adopted_by_class: &BTreeMap<String, (HostFingerprint, HostMatch, BTreeMap<String, KnobValue>)>,
    promote_shared_to_base: bool,
    meta: Meta,
) -> Result<Profile, PipelineError> {
    let mut profile = base.clone();
    profile.schema_version = SUPPORTED_SCHEMA_VERSION;
    profile.meta = Some(meta);

    if adopted_by_class.is_empty() {
        profile.validate()?;
        return Ok(profile);
    }

    // Extract non-sysctl knobs per adopted class.
    type ClassEntry<'a> = (
        &'a HostFingerprint,
        &'a HostMatch,
        BTreeMap<String, KnobValue>,
    );
    let mut class_profile_knobs: BTreeMap<&str, ClassEntry<'_>> = BTreeMap::new();
    let mut all_keys = BTreeSet::new();
    for (class_id, (fp, host_match, knobs)) in adopted_by_class {
        let filtered: BTreeMap<String, KnobValue> = knobs
            .iter()
            .filter(|(k, _)| !k.starts_with("sysctl."))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for k in filtered.keys() {
            all_keys.insert(k.clone());
        }
        class_profile_knobs.insert(class_id.as_str(), (fp, host_match, filtered));
    }

    // Only promote identical knobs into the unconditional base profile when
    // `promote_shared_to_base` is true (confirmed across every affected class).
    // Otherwise emit all adopted knobs inside exact full-class `[[...when]]`
    // blocks so non-adopting classes keep their untouched baseline.
    let mut shared_knobs = BTreeMap::new();
    let mut when_keys = BTreeSet::new();
    for key in &all_keys {
        if promote_shared_to_base && can_promote_knob_to_base(&profile, key) {
            let mut unique_json = BTreeSet::new();
            let mut sample_val: Option<&KnobValue> = None;
            let mut present_in_all = true;
            for (_, _, knobs) in class_profile_knobs.values() {
                if let Some(v) = knobs.get(key) {
                    let encoded = serde_json::to_string(v).unwrap_or_default();
                    unique_json.insert(encoded);
                    sample_val = Some(v);
                } else {
                    present_in_all = false;
                }
            }
            if present_in_all
                && unique_json.len() == 1
                && let Some(val) = sample_val
            {
                shared_knobs.insert(key.clone(), val.clone());
                continue;
            }
        }
        when_keys.insert(key.clone());
    }

    // Apply shared knobs onto base profile.
    if !shared_knobs.is_empty() {
        let mat = apply_knobs_to_profile(&profile, &shared_knobs)?;
        profile = mat.profile;
    }

    // Emit per-class `[[...when]]` overrides for all class-scoped knobs.
    if !when_keys.is_empty() {
        for (fp, host_match, knobs) in class_profile_knobs.values() {
            let class_diff: BTreeMap<String, KnobValue> = knobs
                .iter()
                .filter(|(k, _)| when_keys.contains(k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            if class_diff.is_empty() {
                continue;
            }
            append_when_overrides(&mut profile, fp, host_match, &class_diff)?;
        }
    }

    profile.validate()?;
    Ok(profile)
}

/// Returns `false` if promoting `key` into the unconditional base section would
/// conflict with a `current_thread` runtime flavor declared on the base section
/// or any of its structural `[[runtime.<sec>.when]]` rules.
fn can_promote_knob_to_base(profile: &Profile, key: &str) -> bool {
    let mut parts = key.splitn(3, '.');
    if let (Some("tokio"), Some(sec), Some("worker_threads")) =
        (parts.next(), parts.next(), parts.next())
        && let Some(rt) = profile.runtime.get(sec)
        && (rt.flavor == Some(RuntimeFlavor::CurrentThread)
            || rt
                .when
                .iter()
                .any(|ov| ov.flavor == Some(RuntimeFlavor::CurrentThread)))
    {
        return false;
    }
    true
}

fn append_when_overrides(
    profile: &mut Profile,
    host_fp: &HostFingerprint,
    host_match: &HostMatch,
    knobs: &BTreeMap<String, KnobValue>,
) -> Result<(), PipelineError> {
    // Group divergent knobs by (family, section) so each section gets at most
    // one `[[<family>.<section>.when]]` entry per host class.
    type SectionKnobs<'a> = BTreeMap<(&'a str, &'a str), Vec<(&'a str, &'a str, &'a KnobValue)>>;
    let mut by_section: SectionKnobs<'_> = BTreeMap::new();
    for (flat_key, val) in knobs {
        let parts: Vec<&str> = flat_key.splitn(3, '.').collect();
        if parts.len() != 3 {
            continue;
        }
        by_section.entry((parts[0], parts[1])).or_default().push((
            flat_key.as_str(),
            parts[2],
            val,
        ));
    }

    let mut auto_reuseport_sockets: Vec<String> = Vec::new();
    for ((family, section), items) in by_section {
        match family {
            "tokio" => {
                let mut tmp = RuntimeConfig::default();
                for (flat, knob, val) in items {
                    apply_tokio_knob(&mut tmp, flat, knob, val)?;
                }
                let rt = profile.runtime.entry(section.to_owned()).or_default();
                let mut override_flavor = tmp.flavor;
                if override_flavor.is_none()
                    && tmp.worker_threads.is_some()
                    && rt.flavor == Some(RuntimeFlavor::CurrentThread)
                {
                    let mut effective_flavor = rt.flavor;
                    for ov in &rt.when {
                        if ov.host_match.matches(host_fp)?
                            && let Some(fl) = ov.flavor
                        {
                            effective_flavor = Some(fl);
                        }
                    }
                    if effective_flavor == Some(RuntimeFlavor::MultiThread) {
                        override_flavor = Some(RuntimeFlavor::MultiThread);
                    }
                }
                rt.when.push(RuntimeOverride {
                    host_match: host_match.clone(),
                    flavor: override_flavor,
                    worker_threads: tmp.worker_threads,
                    max_blocking_threads: tmp.max_blocking_threads,
                    event_interval: tmp.event_interval,
                    global_queue_interval: tmp.global_queue_interval,
                    max_io_events_per_tick: tmp.max_io_events_per_tick,
                    disable_lifo_slot: tmp.disable_lifo_slot,
                });
            }
            "quinn" => {
                let mut tmp = QuinnConfig::default();
                for (flat, knob, val) in items {
                    apply_quinn_knob(&mut tmp, flat, knob, val)?;
                }
                let q = profile.quinn.entry(section.to_owned()).or_default();
                if tmp.endpoints.is_some_and(|e| e > 1)
                    && let Some(sock_name) = tmp.socket.as_deref().or(q.socket.as_deref())
                    && !knobs.contains_key(&format!("socket.{sock_name}.reuse_port"))
                {
                    auto_reuseport_sockets.push(sock_name.to_owned());
                }
                q.when.push(QuinnOverride {
                    host_match: host_match.clone(),
                    socket: tmp.socket,
                    endpoints: tmp.endpoints,
                    congestion: tmp.congestion,
                    initial_rtt: tmp.initial_rtt,
                    receive_window: tmp.receive_window,
                    stream_receive_window: tmp.stream_receive_window,
                    send_window: tmp.send_window,
                    max_concurrent_bidi_streams: tmp.max_concurrent_bidi_streams,
                    initial_mtu: tmp.initial_mtu,
                    mtu_discovery: tmp.mtu_discovery,
                    keep_alive_interval: tmp.keep_alive_interval,
                    max_idle_timeout: tmp.max_idle_timeout,
                    ack_frequency: tmp.ack_frequency,
                });
            }
            "h2" => {
                let mut tmp = H2Config::default();
                for (flat, knob, val) in items {
                    apply_h2_knob(&mut tmp, flat, knob, val)?;
                }
                let h = profile.h2.entry(section.to_owned()).or_default();
                h.when.push(H2Override {
                    host_match: host_match.clone(),
                    tcp_nodelay: tmp.tcp_nodelay,
                    adaptive_window: tmp.adaptive_window,
                    initial_stream_window: tmp.initial_stream_window,
                    initial_connection_window: tmp.initial_connection_window,
                    max_concurrent_streams: tmp.max_concurrent_streams,
                    max_frame_size: tmp.max_frame_size,
                    keepalive_interval: tmp.keepalive_interval,
                });
            }
            "http1" => {
                let mut tmp = Http1Config::default();
                for (flat, knob, val) in items {
                    apply_http1_knob(&mut tmp, flat, knob, val)?;
                }
                let h1 = profile.http1.entry(section.to_owned()).or_default();
                h1.when.push(Http1Override {
                    host_match: host_match.clone(),
                    tcp_nodelay: tmp.tcp_nodelay,
                    max_buf_size: tmp.max_buf_size,
                });
            }
            "socket" => {
                let mut tmp = SocketConfig::default();
                for (flat, knob, val) in items {
                    apply_socket_knob(&mut tmp, flat, knob, val)?;
                }
                let sock = profile.socket.entry(section.to_owned()).or_default();
                sock.when.push(SocketOverride {
                    host_match: host_match.clone(),
                    recv_buffer: tmp.recv_buffer,
                    send_buffer: tmp.send_buffer,
                    reuse_port: tmp.reuse_port,
                    tcp_nodelay: tmp.tcp_nodelay,
                });
            }
            _ => {}
        }
    }

    for sock_name in auto_reuseport_sockets {
        if let Some(sock) = profile.socket.get_mut(&sock_name) {
            let mut eff_rp = sock.reuse_port.unwrap_or(false);
            for ov in &sock.when {
                if ov.host_match.matches(host_fp)?
                    && let Some(rp) = ov.reuse_port
                {
                    eff_rp = rp;
                }
            }
            if !eff_rp {
                if let Some(existing) = sock
                    .when
                    .iter_mut()
                    .rev()
                    .find(|ov| ov.host_match == *host_match)
                {
                    existing.reuse_port = Some(true);
                } else {
                    sock.when.push(SocketOverride {
                        host_match: host_match.clone(),
                        recv_buffer: None,
                        send_buffer: None,
                        reuse_port: Some(true),
                        tcp_nodelay: None,
                    });
                }
            }
        }
    }
    Ok(())
}

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-256 (zero dependencies, `#![forbid(unsafe_code)]`)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Compute the lowercase hex FIPS 180-4 SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let base = i * 4;
            *word = u32::from_be_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(hex, "{word:08x}");
    }
    hex
}
