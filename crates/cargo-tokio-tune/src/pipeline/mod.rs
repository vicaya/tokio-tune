//! GitHub Actions fan-out tuning and verification pipeline (`docs/design.md` §9, §10.2).
//!
//! Implements the five pipeline stages:
//! - [`build_plan`] (`plan`): deterministic Sobol quasi-random experimental design
//!   and shard matrix in `tune` mode, or a confirm-only manifest targeting the
//!   committed `profile.toml` vs baseline defaults in `verify` mode.
//! - [`run_explore`] (`explore`, `tune` mode only): `GhaRunner` wrapper over
//!   `LocalNetns`, host fingerprinting, baseline knee calibration, and trial
//!   execution writing unique `trials-<shard>-<arch>.jsonl`.
//! - [`run_fit`] (`fit`, `tune` mode only): ingest `trials-*.jsonl`, cross-check
//!   against `plan.json` (reporting missing shards explicitly, never silently
//!   dropping), bucket by full host class `{vendor, model, vCPU, arch}`, and
//!   select top-K candidates per class + global.
//! - [`run_confirm`] (`confirm`): paired A/B/A/B trials (`confirm-<shard>-<arch>.jsonl`)
//!   across all regimes × scenarios — top-K vs defaults in `tune` mode, or ONLY
//!   the committed `profile.toml` vs defaults in `verify` mode.
//! - [`run_emit`] (`emit`): apply §6.2 statistical guards and §7.2 sysctl
//!   coherence checks; emit `tuning/<svc>/` bundle in `tune` mode, or verify
//!   the committed profile without selecting/emitting any replacement in
//!   `verify` mode (failing closed on any class regression or coherence error).

pub mod sobol;
pub mod stages;
pub mod summary;
pub mod surrogate;

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio_tune::{HostFingerprint, Profile};

use crate::harness_config::{ConfigError, HarnessConfig, KnobValue};
use crate::netns_runner::{
    ContaminationThresholds, DEFAULT_ENDPOINT_QDISC, LocalNetns, LocalNetnsConfig,
    TrialExecutionSpec, run_local_netns_trial,
};
use crate::provider::{
    CommandRunner, CostEstimate, ExecOutput, ExecRequest, FileTransfer, NodeHandle, Provider,
    ProviderError, ProvisionedNodes, SystemCommandRunner, TopologySpec,
};
use crate::stats::{AbOrder, Regime, StatsError, TrialRecord, open_regular_file_nofollow};
use crate::sysctl::{DEFAULT_EXPECTED_CONNECTIONS, Error as SysctlError, validate_service_name};

pub use sobol::{
    ALLOWED_SEARCHED_SYSCTLS, MaterializedCandidate, SearchDimension, SobolGenerator,
    apply_knobs_to_profile, effective_host_match_for_confirmed_profile,
    exact_host_match_for_fingerprint, extract_profile_knobs_for_host, flatten_search_space,
    map_unit_to_knob, sample_sobol_design, sha256_hex, synthesize_emitted_profile,
    synthesize_emitted_profile_with_matches,
};
pub use stages::{
    CommittedSearchedSysctls, ConfirmOptions, ConfirmOutcome, EmitOptions, EmitOutcome,
    ExploreOptions, ExploreOutcome, FitOptions, PlanOptions, PrunedCandidate,
    SuccessiveHalvingConfig, baseline_defaults_profile, baseline_defaults_profile_for_host,
    build_plan, build_plan_with_surrogate, default_base_profile_for_harness,
    derive_trial_sysctls_for_profile, load_committed_searched_sysctls, render_emit_report_md,
    run_confirm, run_emit, run_explore, run_explore_with_pruning, run_fit, run_fit_with_surrogate,
    validate_shard_output_path,
};
pub use summary::{
    KnobEffect, ReportSummaryOptions, ShardSummaryOptions, compute_knob_effects, escape_html_text,
    format_pr_ref, render_missing_shard_summary_md, render_realpath_validation_md,
    render_report_summary_md, render_shard_summary_md, sanitize_https_url, sanitize_md_cell,
    sanitize_md_inline,
};
pub use surrogate::{
    FittedSurrogate, KnobImportance, SpaceCodec, SurrogateConfig, SurrogateKind,
    SurrogateObservation, SurrogateProposal, SurrogateSearchSummary, canonical_knobs_key,
    compute_knob_importance, run_surrogate_search_loop, validate_knobs_in_space,
};

/// Schema version stamped on `plan.json`, `fit.json`, and `emit-report.json`.
pub const PIPELINE_SCHEMA_VERSION: u32 = 1;

/// Canonical candidate ID for the un-tuned baseline configuration.
pub const BASELINE_CANDIDATE_ID: &str = "baseline";

/// Canonical candidate ID for the committed `profile.toml` evaluated in
/// `verify` mode (§9.6).
pub const COMMITTED_CANDIDATE_ID: &str = "committed";

/// Default ephemeral GitHub-hosted runners used by `plan` (§9.4, §9.5).
pub const DEFAULT_GHA_RUNNERS: &[&str] = &["ubuntu-24.04", "ubuntu-24.04-arm"];

/// Default minimum confirmed shards / runs expected per host class before a
/// coverage gap is flagged (§9.2).
pub const DEFAULT_MIN_SHARDS_PER_CLASS: usize = 3;

/// Default number of top candidates retained per host class by `fit`.
pub const DEFAULT_TOP_K: usize = 4;

/// Default maximum paired A/B/B/A confirmation replicates per
/// `(candidate, scenario, regime)` in each confirm shard.
pub const DEFAULT_CONFIRM_REPLICATES: usize = 4;

/// Pipeline operating mode (`tune` vs `verify`, §9.4 / §9.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineMode {
    /// Full search (`plan` → `explore` → `fit` → `confirm` → `emit` bundle).
    Tune,
    /// Regression gate (`plan` → `confirm` committed `profile.toml` vs baseline
    /// → `emit` verification report; skips `explore`/`fit`, never selects or
    /// emits a replacement profile).
    Verify,
}

impl fmt::Display for PipelineMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tune => f.write_str("tune"),
            Self::Verify => f.write_str("verify"),
        }
    }
}

impl FromStr for PipelineMode {
    type Err = PipelineError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tune" => Ok(Self::Tune),
            "verify" => Ok(Self::Verify),
            other => Err(PipelineError::InvalidInput {
                field: "mode".to_owned(),
                reason: format!("expected `tune` or `verify`, got `{other}`"),
            }),
        }
    }
}

/// Errors returned by CI pipeline planning, exploration, fitting, confirmation,
/// or emission.
#[derive(Debug, thiserror::Error)]
pub enum PipelineError {
    /// Invalid input parameter, schema mismatch, or mode violation.
    #[error("invalid pipeline argument `{field}`: {reason}")]
    InvalidInput {
        /// Argument or field name.
        field: String,
        /// Explanation.
        reason: String,
    },

    /// Attempted to run a stage disallowed in the plan's [`PipelineMode`]
    /// (for example `explore` or `fit` on a `verify` plan, or mismatched mode).
    #[error("pipeline mode violation: {reason}")]
    ModeViolation {
        /// Explanation.
        reason: String,
    },

    /// Integrity check failed (e.g., committed `profile.toml` hash mismatch,
    /// `run_id` mismatch, or spoofed `host_class` in JSONL records).
    #[error("pipeline integrity error: {reason}")]
    Integrity {
        /// Explanation.
        reason: String,
    },

    /// Strict shard completeness check failed because one or more planned
    /// shards were missing.
    #[error("missing {} planned shard(s): {}", missing.len(), format_missing_shards(missing))]
    MissingShards {
        /// All missing expected shards.
        missing: Vec<MissingShard>,
    },

    /// Core `tokio-tune` error.
    #[error(transparent)]
    Tune(#[from] tokio_tune::Error),

    /// Harness config error.
    #[error(transparent)]
    Config(#[from] ConfigError),

    /// Sysctl planning or §7.2 coherence error.
    #[error(transparent)]
    Sysctl(#[from] SysctlError),

    /// Statistical engine or trial JSONL error.
    #[error(transparent)]
    Stats(#[from] StatsError),

    /// Provider / local netns execution error.
    #[error(transparent)]
    Provider(#[from] ProviderError),

    /// JSON serialization/deserialization error.
    #[error("JSON error at {context}: {source}")]
    Json {
        /// File or field context.
        context: String,
        /// Underlying serde_json error.
        #[source]
        source: serde_json::Error,
    },

    /// Filesystem I/O error.
    #[error("I/O error at {}: {source}", path.display())]
    Io {
        /// File or directory path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
}

fn format_missing_shards(missing: &[MissingShard]) -> String {
    missing
        .iter()
        .map(|m| format!("{} ({})", m.shard_id, m.expected_file))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Validate a safe single-segment ASCII identifier (`[A-Za-z0-9._-]`, no `..`,
/// no slashes or control chars) suitable for filenames and shard/run IDs.
pub fn validate_safe_identifier(field: &str, value: &str) -> Result<(), PipelineError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed != value {
        return Err(PipelineError::InvalidInput {
            field: field.to_owned(),
            reason: "identifier must be non-empty without leading or trailing whitespace"
                .to_owned(),
        });
    }
    if value.contains("..")
        || value
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
    {
        return Err(PipelineError::InvalidInput {
            field: field.to_owned(),
            reason: format!(
                "identifier `{value}` may only contain ASCII alphanumerics, `-`, `_`, `.` (no `..`)"
            ),
        });
    }
    Ok(())
}

/// Normalize an architecture or GitHub Actions `runner.arch` string into the
/// canonical GHA artifact token (`"X64"` or `"ARM64"`, falling back to
/// uppercase ASCII identifier for other architectures).
#[must_use]
pub fn normalize_runner_arch(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x64" | "x86_64" | "amd64" => "X64".to_owned(),
        "arm64" | "aarch64" => "ARM64".to_owned(),
        other => other.to_ascii_uppercase(),
    }
}

/// Infer the canonical GitHub Actions `runner.arch` token from a GitHub-hosted
/// runner label (e.g. `"ubuntu-24.04"` → `"X64"`, `"ubuntu-24.04-arm"` → `"ARM64"`).
#[must_use]
pub fn infer_runner_arch(runner_label: &str) -> String {
    let lower = runner_label.trim().to_ascii_lowercase();
    if lower.contains("arm") || lower.contains("aarch64") {
        "ARM64".to_owned()
    } else {
        "X64".to_owned()
    }
}

/// Build the canonical shard identifier `shard-<index>-<ARCH>` matching
/// `trials-<index>-<ARCH>.jsonl` / `confirm-<index>-<ARCH>.jsonl`.
#[must_use]
pub fn canonical_shard_id(shard_index: usize, runner_arch: &str) -> String {
    format!("shard-{shard_index}-{}", normalize_runner_arch(runner_arch))
}

/// Write `bytes` atomically/safely to `path` without traversing symlinks in
/// any path component (ancestor directories or final filename), using the
/// crate's pinned no-follow regular-file opener.
pub fn write_regular_file_nofollow(path: &Path, bytes: &[u8]) -> Result<(), PipelineError> {
    let mut file = open_regular_file_nofollow(path, false)?;
    file.write_all(bytes).map_err(|source| PipelineError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.flush().map_err(|source| PipelineError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

// ============================================================================
// Plan, Fit, and Emit manifest schemas (§9)
// ============================================================================

/// GitHub Actions strategy matrix emitted by `plan --gha-output` (§9.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhaMatrix {
    /// 0-indexed shard numbers (`[0, 1, ..., shards - 1]`).
    pub shard: Vec<usize>,
    /// Ephemeral GitHub-hosted runner labels (e.g. `["ubuntu-24.04", "ubuntu-24.04-arm"]`).
    pub runner: Vec<String>,
}

/// One expected `(shard, runner, arch)` job slot tracked in `plan.json` for
/// missing-shard cross-checking in `fit` and `emit` (§9.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedShard {
    /// 0-indexed shard number.
    pub shard: usize,
    /// Runner label (e.g. `"ubuntu-24.04"`).
    pub runner: String,
    /// Normalized runner arch token (e.g. `"X64"`, `"ARM64"`).
    pub arch: String,
    /// Canonical `TrialRecord::shard_id` (`"shard-<shard>-<arch>"`).
    pub shard_id: String,
    /// Expected JSONL artifact filename (`trials-<shard>-<arch>.jsonl` or
    /// `confirm-<shard>-<arch>.jsonl`).
    pub expected_file: String,
}

/// One concrete candidate configuration (Sobol point, top-K winner, or committed profile).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateSpec {
    /// Unique candidate identifier (e.g. `"cand-000"`, `"committed"`).
    pub candidate_id: String,
    /// Flat knob assignments (`"<family>.<section>.<knob>"` or `"sysctl.<key>"`).
    #[serde(default)]
    pub knobs: BTreeMap<String, KnobValue>,
}

/// Work assignment for one explore shard (`0..shards`).
///
/// Every shard carries the exact same work for **all** host classes; whichever
/// runner VM model GitHub Actions assigns executes this shard's candidates and
/// tags its records with its fingerprinted `host_class` (§9.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShardAssignment {
    /// 0-indexed shard identifier.
    pub shard: usize,
    /// Candidates assigned to this shard (each run on whichever host class the VM lands on).
    pub candidates: Vec<CandidateSpec>,
}

/// Complete `plan.json` manifest written by `cargo tokio-tune plan` (§9.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanManifest {
    /// Manifest schema version ([`PIPELINE_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Unique tuning/verification run identifier.
    pub run_id: String,
    /// Pipeline operating mode (`tune` or `verify`).
    pub mode: PipelineMode,
    /// Optional pinned service identity (Kubernetes DNS-1123 label, e.g.
    /// `"api-server"`), ensuring `confirm` and `emit` evaluate the exact same
    /// companion sysctl bundle in `verify` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Deterministic Sobol seed used to generate design points (`0` in `verify` mode).
    pub seed: u64,
    /// Required scenario names copied from `tokio-tune.toml`.
    pub scenarios: Vec<String>,
    /// Runner labels included in the fan-out matrix.
    pub runners: Vec<String>,
    /// Matrix emitted to `--gha-output` (`explore` matrix in `tune`, `confirm` matrix in `verify`).
    pub matrix: GhaMatrix,
    /// Number of explore shards (`0` in `verify` mode).
    pub explore_shard_count: usize,
    /// Number of confirm shards (`>= 1`).
    pub confirm_shard_count: usize,
    /// Explore shard work assignments (empty in `verify` mode).
    #[serde(default)]
    pub explore_shards: Vec<ShardAssignment>,
    /// Expected `(shard, runner, arch)` artifact slots for `explore` (empty in `verify` mode).
    #[serde(default)]
    pub expected_explore_shards: Vec<ExpectedShard>,
    /// Expected `(shard, runner, arch)` artifact slots for `confirm`.
    #[serde(default)]
    pub expected_confirm_shards: Vec<ExpectedShard>,
    /// Optional base or committed `profile.toml` path recorded at plan time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_profile_path: Option<PathBuf>,
    /// SHA-256 hex digest of the base (`tune`) or committed (`verify`) `profile.toml`
    /// bytes pinned at plan time (required in `verify` mode and whenever
    /// `committed_profile_path` is set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_profile_sha256: Option<String>,
    /// SHA-256 hex digest of the canonical TOML of the generated base profile
    /// ([`default_base_profile_for_harness`]) when `tune` mode is planned
    /// without `--profile`. Verified in `explore`, `confirm`, and `emit` so
    /// harness scenario RTT/bandwidth drift between stages fails closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_base_profile_sha256: Option<String>,
    /// SHA-256 hex digests of committed companion `sysctl/99-*.conf` files
    /// alongside `committed_profile_path` (keyed by filename, `verify` mode).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub committed_sysctl_sha256: BTreeMap<String, String>,
    /// Expected concurrent connections used consistently across `explore`,
    /// `confirm`, and `emit` for `net.ipv4.udp_mem` derivation and HTTP/2 memory
    /// checks (§7.1, §7.2).
    #[serde(default = "default_expected_connections")]
    pub expected_connections: u64,
    /// Minimum distinct shards/runs per host class before flagging a coverage gap (§9.2).
    #[serde(default = "default_min_shards_per_class")]
    pub min_shards_per_class: usize,
    /// Top-K candidates per class to promote from `fit` to `confirm` (`tune` mode).
    #[serde(default = "default_top_k")]
    pub top_k: usize,
    /// Planned maximum paired A/B/B/A replicates per `(candidate, scenario, regime)`
    /// executed by each confirm shard (default `4`). Enforced in `confirm` and `emit`
    /// so a single confirm shard cannot inject unbounded extra pairs.
    #[serde(default = "default_confirm_replicates")]
    pub confirm_replicates: usize,
}

const fn default_expected_connections() -> u64 {
    DEFAULT_EXPECTED_CONNECTIONS
}

const fn default_min_shards_per_class() -> usize {
    DEFAULT_MIN_SHARDS_PER_CLASS
}

const fn default_top_k() -> usize {
    DEFAULT_TOP_K
}

const fn default_confirm_replicates() -> usize {
    DEFAULT_CONFIRM_REPLICATES
}

impl PlanManifest {
    /// Validate basic manifest invariants.
    pub fn validate(&self) -> Result<(), PipelineError> {
        if self.schema_version != PIPELINE_SCHEMA_VERSION {
            return Err(PipelineError::InvalidInput {
                field: "plan.schema_version".to_owned(),
                reason: format!(
                    "unsupported plan schema_version {} (expected {PIPELINE_SCHEMA_VERSION})",
                    self.schema_version
                ),
            });
        }
        validate_safe_identifier("plan.run_id", &self.run_id)?;
        if let Some(ref svc) = self.service {
            validate_service_name(svc)?;
        }
        if self.scenarios.is_empty() {
            return Err(PipelineError::InvalidInput {
                field: "plan.scenarios".to_owned(),
                reason: "plan must specify at least one scenario".to_owned(),
            });
        }
        if self.runners.is_empty() {
            return Err(PipelineError::InvalidInput {
                field: "plan.runners".to_owned(),
                reason: "plan must specify at least one runner".to_owned(),
            });
        }
        if self.expected_connections == 0 {
            return Err(PipelineError::InvalidInput {
                field: "plan.expected_connections".to_owned(),
                reason: "expected_connections must be >= 1".to_owned(),
            });
        }
        if self.confirm_replicates == 0 {
            return Err(PipelineError::InvalidInput {
                field: "plan.confirm_replicates".to_owned(),
                reason: "confirm_replicates must be >= 1".to_owned(),
            });
        }
        if self.committed_profile_path.is_some() && self.committed_profile_sha256.is_none() {
            return Err(PipelineError::InvalidInput {
                field: "plan.committed_profile_sha256".to_owned(),
                reason:
                    "plan recording committed_profile_path must also pin committed_profile_sha256"
                        .to_owned(),
            });
        }
        if let Some(ref sha) = self.committed_profile_sha256
            && sha.trim().is_empty()
        {
            return Err(PipelineError::InvalidInput {
                field: "plan.committed_profile_sha256".to_owned(),
                reason: "committed_profile_sha256 must not be empty".to_owned(),
            });
        }
        if let Some(ref sha) = self.generated_base_profile_sha256 {
            if sha.trim().is_empty() {
                return Err(PipelineError::InvalidInput {
                    field: "plan.generated_base_profile_sha256".to_owned(),
                    reason: "generated_base_profile_sha256 must not be empty".to_owned(),
                });
            }
            if self.committed_profile_sha256.is_some() {
                return Err(PipelineError::InvalidInput {
                    field: "plan.generated_base_profile_sha256".to_owned(),
                    reason: "plan cannot pin both committed_profile_sha256 and generated_base_profile_sha256"
                        .to_owned(),
                });
            }
        }
        match self.mode {
            PipelineMode::Tune => {
                if self.explore_shard_count == 0 || self.explore_shards.is_empty() {
                    return Err(PipelineError::InvalidInput {
                        field: "plan.explore_shards".to_owned(),
                        reason: "tune plan must contain at least one explore shard".to_owned(),
                    });
                }
                if self.committed_profile_sha256.is_none()
                    && self.generated_base_profile_sha256.is_none()
                {
                    return Err(PipelineError::InvalidInput {
                        field: "plan.generated_base_profile_sha256".to_owned(),
                        reason: "tune plan must pin either committed_profile_sha256 or generated_base_profile_sha256"
                            .to_owned(),
                    });
                }
            }
            PipelineMode::Verify => {
                if !self.explore_shards.is_empty() || self.explore_shard_count != 0 {
                    return Err(PipelineError::ModeViolation {
                        reason: "verify plan must be confirm-only (explore_shards must be empty)"
                            .to_owned(),
                    });
                }
                if self.committed_profile_sha256.is_none() {
                    return Err(PipelineError::InvalidInput {
                        field: "plan.committed_profile_sha256".to_owned(),
                        reason: "verify plan must pin committed profile.toml SHA-256".to_owned(),
                    });
                }
                if self.generated_base_profile_sha256.is_some() {
                    return Err(PipelineError::ModeViolation {
                        reason: "verify plan must not set generated_base_profile_sha256".to_owned(),
                    });
                }
            }
        }
        if self.confirm_shard_count == 0 || self.expected_confirm_shards.is_empty() {
            return Err(PipelineError::InvalidInput {
                field: "plan.confirm_shard_count".to_owned(),
                reason: "plan must contain at least one confirm shard".to_owned(),
            });
        }
        validate_unique_expected_shards(
            "plan.expected_explore_shards",
            &self.expected_explore_shards,
        )?;
        validate_unique_expected_shards(
            "plan.expected_confirm_shards",
            &self.expected_confirm_shards,
        )?;
        Ok(())
    }

    /// Save `plan.json` to `path` safely without following symlinks.
    pub fn write_to_file(&self, path: &Path) -> Result<(), PipelineError> {
        self.validate()?;
        let json = serde_json::to_string_pretty(self).map_err(|source| PipelineError::Json {
            context: path.display().to_string(),
            source,
        })?;
        write_regular_file_nofollow(path, format!("{json}\n").as_bytes())
    }

    /// Load and validate `plan.json` from `path`.
    pub fn from_file(path: &Path) -> Result<Self, PipelineError> {
        let raw = fs::read_to_string(path).map_err(|source| PipelineError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let plan: Self = serde_json::from_str(&raw).map_err(|source| PipelineError::Json {
            context: path.display().to_string(),
            source,
        })?;
        plan.validate()?;
        Ok(plan)
    }
}

fn validate_unique_expected_shards(
    field: &str,
    shards: &[ExpectedShard],
) -> Result<(), PipelineError> {
    let mut seen_ids = std::collections::BTreeSet::new();
    let mut seen_files = std::collections::BTreeSet::new();
    for s in shards {
        if !seen_ids.insert(s.shard_id.as_str()) {
            return Err(PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: format!(
                    "colliding shard_id `{}` across planned matrix jobs (each runner label must map to a unique arch)",
                    s.shard_id
                ),
            });
        }
        if !seen_files.insert(s.expected_file.as_str()) {
            return Err(PipelineError::InvalidInput {
                field: field.to_owned(),
                reason: format!(
                    "colliding expected artifact filename `{}` across planned matrix jobs",
                    s.expected_file
                ),
            });
        }
    }
    Ok(())
}

/// Record of an expected shard missing from ingested `trials-*.jsonl` or
/// `confirm-*.jsonl` files (never silently dropped, §9.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingShard {
    /// 0-indexed shard number.
    pub shard: usize,
    /// Runner label.
    pub runner: String,
    /// Normalized arch token (`X64` / `ARM64`).
    pub arch: String,
    /// Canonical `shard_id`.
    pub shard_id: String,
    /// Expected filename that was absent or had zero records.
    pub expected_file: String,
}

/// Explicit coverage gap reported when a host class receives fewer shards/runs
/// than required (§9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageGap {
    /// Canonical host class ID.
    pub host_class: String,
    /// Observed count (shards or valid paired replicates).
    pub observed: usize,
    /// Required minimum count.
    pub required: usize,
    /// Human-readable diagnostic (e.g. `"amd-epyc-7763-4vcpu-x86_64: only 2 confirm runs (< 3 required)"`).
    pub message: String,
}

/// Scored candidate retained by `fit` for a host class or global ranking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateFitScore {
    /// Candidate specification (ID + flat knob map).
    pub candidate: CandidateSpec,
    /// Worst-case minimax regret across required scenarios.
    pub max_regret: f64,
    /// Mean normalized loss across required scenarios (`< 1.0` beats baseline).
    pub mean_loss: f64,
    /// Per-scenario normalized loss.
    pub scenario_loss: BTreeMap<String, f64>,
    /// Number of valid trial records supporting this candidate in this class.
    pub valid_trials: usize,
}

/// Ineligible candidate recorded during `fit` or `emit` with explicit rejection reasons.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RejectedCandidateSummary {
    /// Candidate identifier.
    pub candidate_id: String,
    /// Candidate knobs (for reporting rejected knob settings like `busy_poll=50`).
    #[serde(default)]
    pub knobs: BTreeMap<String, KnobValue>,
    /// Explicit guard / missing-scenario / regression reasons.
    pub reasons: Vec<String>,
}

/// Per-host-class aggregation produced by `cargo tokio-tune fit` (§9.2, §9.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassFitSummary {
    /// Canonical full host-class key `{vendor, model, vCPU, arch}`.
    pub host_class: String,
    /// Representative host fingerprint for this class.
    pub host_fingerprint: HostFingerprint,
    /// Distinct shard IDs observed for this host class.
    pub shards_observed: Vec<String>,
    /// Total valid trials ingested for this class.
    pub valid_trials: usize,
    /// Total discarded trials ingested for this class.
    pub discarded_trials: usize,
    /// Top-K eligible candidates ordered best-first for paired confirmation.
    pub top_k: Vec<CandidateFitScore>,
    /// Candidates rejected during `fit` with explicit reasons.
    #[serde(default)]
    pub rejected: Vec<RejectedCandidateSummary>,
    /// Variance-based (fANOVA / Sobol) knob importance attribution for this class.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub knob_importance: Vec<KnobImportance>,
    /// Novel candidate refinements proposed by the fitted surrogate model
    /// (strictly bounded within `[space.*]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub surrogate_proposals: Vec<SurrogateProposal>,
}

/// Complete `fit.json` artifact emitted by `cargo tokio-tune fit` (`tune` mode only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FitResult {
    /// Schema version ([`PIPELINE_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Run identifier matching `plan.json`.
    pub run_id: String,
    /// Pipeline mode (always [`PipelineMode::Tune`]).
    pub mode: PipelineMode,
    /// Ingested `trials-*.jsonl` file paths (sorted).
    pub ingested_files: Vec<String>,
    /// Planned explore shards missing from the ingested dataset (never silently dropped).
    pub missing_shards: Vec<MissingShard>,
    /// Host classes with fewer shards than `plan.min_shards_per_class`.
    pub coverage_gaps: Vec<CoverageGap>,
    /// Total valid trial records across all classes.
    pub total_valid_trials: usize,
    /// Total discarded trial records across all classes.
    pub total_discarded_trials: usize,
    /// Per-host-class buckets keyed by canonical `host_class`.
    pub per_class: BTreeMap<String, ClassFitSummary>,
    /// Global top-K candidates ranked across all observed classes + scenarios
    /// (used as fallback if a confirm shard lands on a previously unseen class).
    pub global_top_k: Vec<CandidateSpec>,
    /// Surrogate modeling strategy used during `fit`.
    #[serde(default)]
    pub surrogate_model: SurrogateKind,
    /// Global variance-based knob importance attribution across observed classes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub knob_importance: Vec<KnobImportance>,
    /// Global surrogate-proposed candidate refinements across observed classes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub surrogate_global_proposals: Vec<SurrogateProposal>,
}

impl FitResult {
    /// Save `fit.json` to `path` safely without following symlinks.
    pub fn write_to_file(&self, path: &Path) -> Result<(), PipelineError> {
        let json = serde_json::to_string_pretty(self).map_err(|source| PipelineError::Json {
            context: path.display().to_string(),
            source,
        })?;
        write_regular_file_nofollow(path, format!("{json}\n").as_bytes())
    }

    /// Load and validate `fit.json` from `path`.
    pub fn from_file(path: &Path) -> Result<Self, PipelineError> {
        let raw = fs::read_to_string(path).map_err(|source| PipelineError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let fit: Self = serde_json::from_str(&raw).map_err(|source| PipelineError::Json {
            context: path.display().to_string(),
            source,
        })?;
        if fit.schema_version != PIPELINE_SCHEMA_VERSION {
            return Err(PipelineError::InvalidInput {
                field: "fit.schema_version".to_owned(),
                reason: format!(
                    "unsupported fit schema_version {} (expected {PIPELINE_SCHEMA_VERSION})",
                    fit.schema_version
                ),
            });
        }
        if fit.mode != PipelineMode::Tune {
            return Err(PipelineError::ModeViolation {
                reason: "fit.json is only valid in tune mode".to_owned(),
            });
        }
        Ok(fit)
    }
}

/// Per-class adoption / verification verdict emitted by `cargo tokio-tune emit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassVerdict {
    /// (`tune` mode) A candidate passed all §6.2 guards and significantly beat baseline.
    Adopt,
    /// (`tune` mode) No candidate beat baseline significantly while passing all guards;
    /// keep Tokio/protocol defaults for this host class.
    KeepDefaults,
    /// (`verify` mode) Committed `profile.toml` passed all §6.2 guards, showed no
    /// significant regression, and passed §7.2 coherence checks.
    Verified,
    /// (`verify` mode) Committed `profile.toml` regressed or failed a §6.2 guard.
    Regressed,
    /// Too few valid paired replicates to prove equivalence or evaluate guards.
    InsufficientCoverage,
    /// §7.2 sysctl coherence check failed for this class.
    CoherenceFailed,
}

impl ClassVerdict {
    /// Return `true` if this verdict passes `verify` mode.
    #[must_use]
    pub const fn passes_verify(self) -> bool {
        matches!(self, Self::Verified)
    }
}

/// Per-regime paired baseline-vs-candidate metric summary for reporting (§9.6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegimeEmitSummary {
    /// Load regime.
    pub regime: Regime,
    /// Number of valid paired replicates.
    pub n_pairs: usize,
    /// Mean baseline p50 latency in nanoseconds.
    pub baseline_p50_ns: f64,
    /// Mean candidate p50 latency in nanoseconds.
    pub candidate_p50_ns: f64,
    /// Mean baseline p99 latency in nanoseconds.
    pub baseline_p99_ns: f64,
    /// Mean candidate p99 latency in nanoseconds.
    pub candidate_p99_ns: f64,
    /// Candidate-to-baseline CPU/request ratio (`None` if CPU telemetry absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_per_req_ratio: Option<f64>,
    /// Total baseline UDP buffer errors across server + client netns.
    pub baseline_udp_buf_errors: u64,
    /// Total candidate UDP buffer errors across server + client netns.
    pub candidate_udp_buf_errors: u64,
    /// TOST equivalence p-value when evaluated (`idle`/`moderate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tost_p_value: Option<f64>,
    /// Whether this regime's guard passed.
    pub guard_passed: bool,
    /// Optional failure explanation when `!guard_passed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// Per-scenario paired confirmation summary for the selected (or committed) candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScenarioEmitSummary {
    /// Scenario name (e.g. `"lan"`, `"cross_region"`).
    pub scenario: String,
    /// `true` iff all §6.2 guards passed in this scenario.
    pub guards_passed: bool,
    /// Baseline mean peak p99 latency (ns).
    pub baseline_peak_p99_ns: Option<f64>,
    /// Candidate mean peak p99 latency (ns).
    pub candidate_peak_p99_ns: Option<f64>,
    /// Relative change in peak p99 (`(cand - base) / base`, negative = faster).
    pub peak_p99_rel_change: Option<f64>,
    /// Whether peak p99 was statistically significantly lower (`ci_upper < 0`).
    pub peak_p99_significantly_better: bool,
    /// Whether peak p99 was statistically significantly higher (`ci_lower > 0`).
    pub peak_p99_significantly_worse: bool,
    /// Optional baseline knee rate (req/s).
    pub baseline_knee_rps: Option<f64>,
    /// Optional candidate knee rate (req/s).
    pub candidate_knee_rps: Option<f64>,
    /// Relative change in knee rate (positive = higher throughput).
    pub knee_rel_change: Option<f64>,
    /// Whether knee rate was statistically significantly higher (`ci_lower > 0`).
    pub knee_significantly_better: bool,
    /// Whether knee rate was statistically significantly lower (`ci_upper < 0`).
    pub knee_significantly_worse: bool,
    /// Low-load (`idle` + `moderate`) latency equivalence passed via TOST.
    pub low_load_equivalent: bool,
    /// Per-regime breakdown for `<details>` tables (§9.6).
    pub regimes: Vec<RegimeEmitSummary>,
    /// All guard/regression failure reasons in this scenario.
    #[serde(default)]
    pub failure_reasons: Vec<String>,
}

/// Per-host-class report produced by `cargo tokio-tune emit`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassEmitReport {
    /// Canonical host class ID `{vendor, model, vCPU, arch}`.
    pub host_class: String,
    /// Representative host fingerprint.
    pub host_fingerprint: HostFingerprint,
    /// Distinct confirm shards with any artifact records present for this class.
    pub shards_observed: Vec<String>,
    /// Distinct confirm shards that supplied at least one valid matched
    /// candidate-vs-baseline pair for every required `(scenario, regime)`.
    #[serde(default)]
    pub shards_with_complete_pairs: Vec<String>,
    /// Total valid paired replicates observed (minimum across required scenarios/regimes).
    pub valid_pairs: usize,
    /// Total discarded confirm trials in this class.
    pub discarded_trials: usize,
    /// Final verdict for this class.
    pub verdict: ClassVerdict,
    /// Evaluated/selected candidate ID (`"committed"` in `verify` mode; winner or `"baseline"` in `tune` mode).
    pub selected_candidate_id: String,
    /// Selected candidate knobs (empty when keeping defaults or in `verify` mode).
    #[serde(default)]
    pub selected_knobs: BTreeMap<String, KnobValue>,
    /// Per-scenario confirmation summaries.
    pub scenarios: Vec<ScenarioEmitSummary>,
    /// Rejected candidates with explicit reasons (`tune` mode) or failure notes (`verify` mode).
    #[serde(default)]
    pub rejected: Vec<RejectedCandidateSummary>,
    /// §7.2 coherence warnings for this host class.
    #[serde(default)]
    pub coherence_warnings: Vec<String>,
    /// §7.2 coherence hard errors for this host class.
    #[serde(default)]
    pub coherence_errors: Vec<String>,
}

/// Manifest of relative paths generated by the most recent `tune` emit in an
/// output directory, preserved verbatim across intervening `verify` emits so
/// subsequent `tune` runs can still retire obsolete generated files without
/// deleting untracked repository-owned files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuneBundleInventory {
    /// Service name that owned the generated `sysctl/99-<service>*.conf` files.
    pub service: String,
    /// Relative paths inside `out_dir` generated by the last `tune` emit.
    pub files: Vec<PathBuf>,
}

/// Complete structured report produced by `cargo tokio-tune emit` (`emit-report.json`),
/// consumed by `report.md` and `cargo tokio-tune summary --report` (§9.6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmitReport {
    /// Schema version ([`PIPELINE_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Service name (e.g. `"api-server"`).
    pub service: String,
    /// Run identifier matching `plan.json`.
    pub run_id: String,
    /// Pipeline mode (`tune` or `verify`).
    pub mode: PipelineMode,
    /// Optional git revision stamped into provenance and report header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_rev: Option<String>,
    /// Optional CI workflow run URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_run: Option<String>,
    /// `true` iff the run passed all checks (in `verify` mode: every class verified
    /// with zero regressions and zero §7.2 coherence failures; in `tune` mode:
    /// §7.2 coherence passed for emitted artifacts).
    pub overall_passed: bool,
    /// Ingested `confirm-*.jsonl` files (sorted).
    pub ingested_files: Vec<String>,
    /// Planned confirm shards missing from ingested files (never silently dropped).
    pub missing_shards: Vec<MissingShard>,
    /// Coverage gaps across observed host classes.
    pub coverage_gaps: Vec<CoverageGap>,
    /// Per-host-class confirmation results keyed by canonical `host_class`.
    pub per_class: BTreeMap<String, ClassEmitReport>,
    /// Paths written to disk by `emit` (never contains `profile.toml` or `sysctl/` in `verify` mode).
    #[serde(default)]
    pub written_files: Vec<PathBuf>,
    /// Inventory of generated files from the most recent `tune` bundle written
    /// to `out_dir` (carried forward unchanged across `verify` runs in the same
    /// directory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tune_bundle: Option<TuneBundleInventory>,
    /// Optional real-path validation summary (§10.8) populated when
    /// `realpath-*.json` artifacts were ingested by `emit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realpath_validation: Option<crate::realpath::RealpathValidationSummary>,
    /// Top-level diagnostic notes or warnings.
    #[serde(default)]
    pub notes: Vec<String>,
}

impl EmitReport {
    /// Save `emit-report.json` safely without following symlinks.
    pub fn write_to_file(&self, path: &Path) -> Result<(), PipelineError> {
        let json = serde_json::to_string_pretty(self).map_err(|source| PipelineError::Json {
            context: path.display().to_string(),
            source,
        })?;
        write_regular_file_nofollow(path, format!("{json}\n").as_bytes())
    }

    /// Load `emit-report.json` from `path`.
    pub fn from_file(path: &Path) -> Result<Self, PipelineError> {
        let raw = fs::read_to_string(path).map_err(|source| PipelineError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_str(&raw).map_err(|source| PipelineError::Json {
            context: path.display().to_string(),
            source,
        })
    }
}

// ============================================================================
// `GhaRunner` Provider wrapper over `LocalNetns` (§10.2) & `TrialExecutor`
// ============================================================================

/// Ephemeral GitHub Actions hosted-runner metadata captured from environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhaRunnerMetadata {
    /// Normalized runner architecture (`"X64"` or `"ARM64"`).
    pub runner_arch: String,
    /// Optional `GITHUB_RUN_ID`.
    pub github_run_id: Option<String>,
    /// Optional `RUNNER_NAME`.
    pub runner_name: Option<String>,
    /// Optional `GITHUB_SHA`.
    pub github_sha: Option<String>,
}

impl GhaRunnerMetadata {
    /// Detect GitHub Actions metadata from environment variables with clean
    /// local fallbacks when invoked outside GitHub Actions.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    #[must_use]
    fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |k: &str| lookup(k).filter(|s| !s.trim().is_empty());
        let runner_arch = non_empty("RUNNER_ARCH")
            .map(|s| normalize_runner_arch(&s))
            .unwrap_or_else(|| normalize_runner_arch(std::env::consts::ARCH));
        Self {
            runner_arch,
            github_run_id: non_empty("GITHUB_RUN_ID"),
            runner_name: non_empty("RUNNER_NAME"),
            github_sha: non_empty("GITHUB_SHA"),
        }
    }
}

/// Provider wrapper implementing `GhaRunner` (`docs/design.md` §10.2) over
/// [`LocalNetns`] on an ephemeral GitHub-hosted runner VM.
#[derive(Debug)]
pub struct GhaRunner<R: CommandRunner = SystemCommandRunner> {
    inner: LocalNetns<R>,
    metadata: GhaRunnerMetadata,
}

impl GhaRunner<SystemCommandRunner> {
    /// Construct a [`GhaRunner`] wrapping [`LocalNetns`] with `config` and
    /// environment-detected GitHub Actions metadata.
    pub fn new(config: LocalNetnsConfig) -> Result<Self, ProviderError> {
        let inner = LocalNetns::new(config)?;
        Ok(Self {
            inner,
            metadata: GhaRunnerMetadata::from_env(),
        })
    }
}

impl<R: CommandRunner> GhaRunner<R> {
    /// Construct a [`GhaRunner`] with explicit [`CommandRunner`] and metadata
    /// (for offline unit and integration tests).
    pub fn with_runner(
        config: LocalNetnsConfig,
        runner: R,
        metadata: GhaRunnerMetadata,
    ) -> Result<Self, ProviderError> {
        let inner = LocalNetns::with_runner(config, runner)?;
        Ok(Self { inner, metadata })
    }

    /// Borrow the underlying [`LocalNetns`] provider.
    #[must_use]
    pub const fn inner(&self) -> &LocalNetns<R> {
        &self.inner
    }

    /// Borrow detected GitHub Actions runner metadata.
    #[must_use]
    pub const fn metadata(&self) -> &GhaRunnerMetadata {
        &self.metadata
    }

    /// Build the canonical `shard_id` (`"shard-<index>-<ARCH>"`) for this runner.
    #[must_use]
    pub fn shard_id(&self, shard_index: usize) -> String {
        canonical_shard_id(shard_index, &self.metadata.runner_arch)
    }
}

impl<R: CommandRunner> Provider for GhaRunner<R> {
    fn name(&self) -> &'static str {
        "gha_runner"
    }

    fn provision(&self, topology: &TopologySpec) -> Result<ProvisionedNodes, ProviderError> {
        self.inner.provision(topology)
    }

    fn fingerprint(&self, node: &NodeHandle) -> Result<HostFingerprint, ProviderError> {
        self.inner.fingerprint(node)
    }

    fn exec(&self, node: &NodeHandle, cmd: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        self.inner.exec(node, cmd)
    }

    fn push(&self, node: &NodeHandle, files: &[FileTransfer]) -> Result<(), ProviderError> {
        self.inner.push(node, files)
    }

    fn teardown(&self, run_id: &str) -> Result<(), ProviderError> {
        self.inner.teardown(run_id)
    }

    fn estimate_cost(
        &self,
        _topology: &TopologySpec,
        _duration: Duration,
    ) -> Result<CostEstimate, ProviderError> {
        Ok(CostEstimate::free(
            "GitHub-hosted runner (free on public repositories; plan minutes on private repos)",
        ))
    }
}

/// Request passed to a [`TrialExecutor`] for a single trial measurement inside
/// `explore` or `confirm`.
#[derive(Debug, Clone)]
pub struct TrialRequest {
    /// Run identifier from `plan.json`.
    pub run_id: String,
    /// Canonical shard identifier (`"shard-<index>-<ARCH>"`).
    pub shard_id: String,
    /// Candidate identifier (`"baseline"`, `"committed"`, or `"cand-NNN"`).
    pub candidate_id: String,
    /// `true` when executing the un-tuned baseline.
    pub is_baseline: bool,
    /// Scenario name declared in `tokio-tune.toml`.
    pub scenario_name: String,
    /// Load regime under test.
    pub regime: Regime,
    /// Offered open-loop arrival rate (req/s).
    pub offered_rps: f64,
    /// Measurement duration.
    pub duration: Duration,
    /// Warmup duration.
    pub warmup: Duration,
    /// Optional paired replicate index (`Some` in `confirm`).
    pub pair_index: Option<usize>,
    /// Optional paired A/B order (`Some` in `confirm`).
    pub ab_order: Option<AbOrder>,
    /// Materialized Schema v2 `Profile` to export via `TOKIO_TUNE_PROFILE`.
    ///
    /// Both `explore` and `confirm` populate an explicit defaults-only profile
    /// ([`baseline_defaults_profile`]) on every baseline trial so services using
    /// `#[tokio_tune::main]` neither panic on missing `TOKIO_TUNE_PROFILE` nor
    /// fall back to an embedded tuned profile.
    pub profile: Option<Profile>,
    /// Candidate sysctls (excluding `net.core.default_qdisc`).
    pub sysctls: BTreeMap<String, String>,
    /// Candidate endpoint qdisc (defaults to `"fq"`).
    pub qdisc: String,
    /// Expected concurrent connections from `plan.json` used to derive Tier-1
    /// `net.ipv4.udp_mem` ceilings consistently with `emit`.
    pub expected_connections: u64,
    /// When `true`, `sysctls` already contains the complete derived, baseline,
    /// and searched kernel settings prepared by `explore` or `confirm`, so
    /// [`LocalNetnsExecutor`] applies them verbatim without re-deriving default
    /// baseline entries.
    pub sysctls_materialized: bool,
    /// Flat knob values recorded into `TrialRecord::knobs`.
    pub knobs: BTreeMap<String, KnobValue>,
}

/// Provider-agnostic trial execution backend injected into [`run_explore`] and
/// [`run_confirm`], enabling both live [`GhaRunner`]/[`LocalNetns`] execution
/// and deterministic offline E2E pipeline simulations.
pub trait TrialExecutor {
    /// Return the host fingerprint of the server node executing trials.
    fn fingerprint(&self) -> Result<HostFingerprint, PipelineError>;

    /// Base kernel page size in bytes on the server node executing trials
    /// (defaults to probing the local host via
    /// [`crate::sysctl::HostKernelCaps::detect_page_size`]).
    fn page_size_bytes(&self) -> Option<u64> {
        crate::sysctl::HostKernelCaps::detect_page_size()
    }

    /// Execute one trial and return the resulting [`TrialRecord`].
    fn execute_trial(
        &mut self,
        harness: &HarnessConfig,
        req: &TrialRequest,
    ) -> Result<TrialRecord, PipelineError>;
}

/// Live [`TrialExecutor`] backed by [`GhaRunner`] / [`LocalNetns`].
#[derive(Debug)]
pub struct LocalNetnsExecutor<'a, R: CommandRunner = SystemCommandRunner> {
    runner: &'a GhaRunner<R>,
    nodes: ProvisionedNodes,
    loadgen_bin: Option<PathBuf>,
    quinn_ca_cert: Option<PathBuf>,
    max_bytes: Option<u64>,
    contamination: ContaminationThresholds,
    max_retries: usize,
}

impl<'a, R: CommandRunner> LocalNetnsExecutor<'a, R> {
    /// Construct a [`LocalNetnsExecutor`] attached to provisioned 3-netns `nodes`.
    #[must_use]
    pub fn new(
        runner: &'a GhaRunner<R>,
        nodes: ProvisionedNodes,
        loadgen_bin: Option<PathBuf>,
        quinn_ca_cert: Option<PathBuf>,
        max_bytes: Option<u64>,
        contamination: ContaminationThresholds,
        max_retries: usize,
    ) -> Self {
        Self {
            runner,
            nodes,
            loadgen_bin,
            quinn_ca_cert,
            max_bytes,
            contamination,
            max_retries,
        }
    }
}

static TEMP_PROFILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory holding a materialized `candidate.toml` readable by
/// dropped-privilege target workloads (`0755` dir, `0644` file, controller-owned).
struct TempProfileFile {
    dir: PathBuf,
    path: PathBuf,
}

impl TempProfileFile {
    fn write(profile: &Profile) -> Result<Self, PipelineError> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let mut dir = PathBuf::new();
        let mut created = false;
        for _ in 0..64 {
            let seq = TEMP_PROFILE_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate =
                std::env::temp_dir().join(format!("tokio-tune-cand-{pid}-{nanos:x}-{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => {
                    dir = candidate;
                    created = true;
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(PipelineError::Io {
                        path: candidate,
                        source,
                    });
                }
            }
        }
        if !created {
            return Err(PipelineError::InvalidInput {
                field: "profile".to_owned(),
                reason: "failed to allocate unique temporary directory for candidate profile"
                    .to_owned(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).map_err(|source| {
                PipelineError::Io {
                    path: dir.clone(),
                    source,
                }
            })?;
        }
        let path = dir.join("candidate.toml");
        let toml_str =
            toml::to_string_pretty(profile).map_err(|e| PipelineError::InvalidInput {
                field: "profile".to_owned(),
                reason: format!("failed to serialize candidate profile.toml: {e}"),
            })?;
        write_regular_file_nofollow(&path, toml_str.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).map_err(|source| {
                PipelineError::Io {
                    path: path.clone(),
                    source,
                }
            })?;
        }
        Ok(Self { dir, path })
    }
}

impl Drop for TempProfileFile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl TrialExecutor for LocalNetnsExecutor<'_, SystemCommandRunner> {
    fn fingerprint(&self) -> Result<HostFingerprint, PipelineError> {
        Ok(self.runner.fingerprint(&self.nodes.server)?)
    }

    fn execute_trial(
        &mut self,
        harness: &HarnessConfig,
        req: &TrialRequest,
    ) -> Result<TrialRecord, PipelineError> {
        let temp_profile = match req.profile.as_ref() {
            Some(p) => Some(TempProfileFile::write(p)?),
            None if req.is_baseline => {
                let host_fp = self.fingerprint()?;
                let base = default_base_profile_for_harness(harness);
                let defaults = baseline_defaults_profile_for_host(&base, harness, &host_fp)?;
                Some(TempProfileFile::write(&defaults)?)
            }
            None => None,
        };
        let effective_sysctls = if !req.is_baseline
            && !req.sysctls_materialized
            && let Some(ref profile) = req.profile
        {
            let host_fp = self.fingerprint()?;
            derive_trial_sysctls_for_profile(
                profile,
                &host_fp,
                self.page_size_bytes(),
                req.expected_connections,
                &req.sysctls,
            )?
        } else {
            req.sysctls.clone()
        };
        let spec = TrialExecutionSpec {
            run_id: req.run_id.clone(),
            shard_id: req.shard_id.clone(),
            candidate_id: req.candidate_id.clone(),
            is_baseline: req.is_baseline,
            profile_path: temp_profile.as_ref().map(|t| t.path.clone()),
            scenario_name: req.scenario_name.clone(),
            regime: req.regime,
            offered_rps: req.offered_rps,
            duration: req.duration,
            warmup: req.warmup,
            pair_index: req.pair_index,
            ab_order: req.ab_order,
            qdisc: if req.qdisc.is_empty() {
                DEFAULT_ENDPOINT_QDISC.to_owned()
            } else {
                req.qdisc.clone()
            },
            sysctls: effective_sysctls,
            knobs: req.knobs.clone(),
            loadgen_bin: self.loadgen_bin.clone(),
            quinn_ca_cert: self.quinn_ca_cert.clone(),
            max_bytes: self.max_bytes,
            probe_ready_helper: None,
            contamination: self.contamination,
            max_retries: self.max_retries,
        };
        let outcome = run_local_netns_trial(self.runner.inner(), harness, &self.nodes, &spec)?;
        drop(temp_profile);
        Ok(outcome.record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness_config::default_scenarios;
    use crate::provider::NodeRole;

    fn sample_valid_tune_plan() -> PlanManifest {
        PlanManifest {
            schema_version: PIPELINE_SCHEMA_VERSION,
            run_id: "unit-run-1".to_owned(),
            mode: PipelineMode::Tune,
            service: None,
            seed: 0,
            scenarios: vec!["lan".to_owned()],
            runners: vec!["ubuntu-24.04".to_owned()],
            matrix: GhaMatrix {
                shard: vec![0],
                runner: vec!["ubuntu-24.04".to_owned()],
            },
            explore_shard_count: 1,
            confirm_shard_count: 1,
            explore_shards: vec![ShardAssignment {
                shard: 0,
                candidates: vec![CandidateSpec {
                    candidate_id: "cand-000".to_owned(),
                    knobs: BTreeMap::new(),
                }],
            }],
            expected_explore_shards: vec![ExpectedShard {
                shard: 0,
                runner: "ubuntu-24.04".to_owned(),
                arch: "X64".to_owned(),
                shard_id: "shard-0-X64".to_owned(),
                expected_file: "trials-0-X64.jsonl".to_owned(),
            }],
            expected_confirm_shards: vec![ExpectedShard {
                shard: 0,
                runner: "ubuntu-24.04".to_owned(),
                arch: "X64".to_owned(),
                shard_id: "shard-0-X64".to_owned(),
                expected_file: "confirm-0-X64.jsonl".to_owned(),
            }],
            committed_profile_path: None,
            committed_profile_sha256: None,
            generated_base_profile_sha256: Some("def".to_owned()),
            committed_sysctl_sha256: BTreeMap::new(),
            expected_connections: DEFAULT_EXPECTED_CONNECTIONS,
            min_shards_per_class: DEFAULT_MIN_SHARDS_PER_CLASS,
            top_k: DEFAULT_TOP_K,
            confirm_replicates: DEFAULT_CONFIRM_REPLICATES,
        }
    }

    #[test]
    fn pipeline_mode_parse_display_and_error_formatting() {
        assert_eq!("tune".parse::<PipelineMode>().unwrap(), PipelineMode::Tune);
        assert_eq!(
            "  VERIFY ".parse::<PipelineMode>().unwrap(),
            PipelineMode::Verify
        );
        assert_eq!(PipelineMode::Tune.to_string(), "tune");
        assert_eq!(PipelineMode::Verify.to_string(), "verify");
        assert!("bogus".parse::<PipelineMode>().is_err());

        assert_eq!(normalize_runner_arch("amd64"), "X64");
        assert_eq!(normalize_runner_arch("arm64"), "ARM64");
        assert_eq!(normalize_runner_arch("riscv64"), "RISCV64");
        assert_eq!(infer_runner_arch("ubuntu-24.04-aarch64"), "ARM64");
        assert_eq!(infer_runner_arch("ubuntu-24.04"), "X64");

        assert!(validate_safe_identifier("id", "").is_err());
        assert!(validate_safe_identifier("id", " leading").is_err());
        assert!(validate_safe_identifier("id", "a..b").is_err());

        let err = PipelineError::MissingShards {
            missing: vec![MissingShard {
                shard: 1,
                runner: "ubuntu-24.04-arm".to_owned(),
                arch: "ARM64".to_owned(),
                shard_id: "shard-1-ARM64".to_owned(),
                expected_file: "trials-1-ARM64.jsonl".to_owned(),
            }],
        };
        assert!(err.to_string().contains("shard-1-ARM64"));
        assert!(err.to_string().contains("trials-1-ARM64.jsonl"));
    }

    #[test]
    fn plan_fit_and_emit_report_validation_error_paths() {
        let mut bad_ver = sample_valid_tune_plan();
        bad_ver.schema_version = 99;
        assert!(bad_ver.validate().is_err());

        let mut no_scen = sample_valid_tune_plan();
        no_scen.scenarios.clear();
        assert!(no_scen.validate().is_err());

        let mut no_runner = sample_valid_tune_plan();
        no_runner.runners.clear();
        assert!(no_runner.validate().is_err());

        let mut zero_conns = sample_valid_tune_plan();
        zero_conns.expected_connections = 0;
        assert!(zero_conns.validate().is_err());

        let mut zero_reps = sample_valid_tune_plan();
        zero_reps.confirm_replicates = 0;
        assert!(zero_reps.validate().is_err());

        // Legacy schema-v1 plan.json omitting `confirm_replicates` defaults cleanly.
        let mut legacy_val = serde_json::to_value(sample_valid_tune_plan()).unwrap();
        legacy_val
            .as_object_mut()
            .unwrap()
            .remove("confirm_replicates");
        let parsed_legacy: PlanManifest = serde_json::from_value(legacy_val).unwrap();
        assert_eq!(parsed_legacy.confirm_replicates, DEFAULT_CONFIRM_REPLICATES);
        parsed_legacy.validate().unwrap();

        let mut unpinned_profile = sample_valid_tune_plan();
        unpinned_profile.committed_profile_path = Some(PathBuf::from("profile.toml"));
        unpinned_profile.committed_profile_sha256 = None;
        assert!(unpinned_profile.validate().is_err());

        let mut neither_sha = sample_valid_tune_plan();
        neither_sha.generated_base_profile_sha256 = None;
        assert!(neither_sha.validate().is_err());

        let mut both_sha = sample_valid_tune_plan();
        both_sha.committed_profile_sha256 = Some("abc".to_owned());
        assert!(both_sha.validate().is_err());

        let mut empty_gen_sha = sample_valid_tune_plan();
        empty_gen_sha.generated_base_profile_sha256 = Some("   ".to_owned());
        assert!(empty_gen_sha.validate().is_err());

        let mut no_explore = sample_valid_tune_plan();
        no_explore.explore_shard_count = 0;
        assert!(no_explore.validate().is_err());

        let mut no_confirm = sample_valid_tune_plan();
        no_confirm.confirm_shard_count = 0;
        assert!(no_confirm.validate().is_err());

        let mut verify_with_explore = sample_valid_tune_plan();
        verify_with_explore.mode = PipelineMode::Verify;
        assert!(matches!(
            verify_with_explore.validate(),
            Err(PipelineError::ModeViolation { .. })
        ));

        let mut verify_missing_sha = sample_valid_tune_plan();
        verify_missing_sha.mode = PipelineMode::Verify;
        verify_missing_sha.explore_shard_count = 0;
        verify_missing_sha.explore_shards.clear();
        verify_missing_sha.expected_explore_shards.clear();
        verify_missing_sha.generated_base_profile_sha256 = None;
        assert!(verify_missing_sha.validate().is_err());

        verify_missing_sha.committed_profile_sha256 = Some("abc".to_owned());
        assert!(verify_missing_sha.validate().is_ok());

        verify_missing_sha.generated_base_profile_sha256 = Some("def".to_owned());
        assert!(verify_missing_sha.validate().is_err());

        // File error paths for PlanManifest, FitResult, and EmitReport.
        let dir = std::env::temp_dir().join(format!("tokio-tune-mod-unit-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let missing = dir.join("does-not-exist.json");
        assert!(PlanManifest::from_file(&missing).is_err());
        assert!(FitResult::from_file(&missing).is_err());
        assert!(EmitReport::from_file(&missing).is_err());

        let bad_json = dir.join("bad.json");
        fs::write(&bad_json, "{not-json").unwrap();
        assert!(PlanManifest::from_file(&bad_json).is_err());
        assert!(FitResult::from_file(&bad_json).is_err());
        assert!(EmitReport::from_file(&bad_json).is_err());

        // FitResult wrong schema version and wrong mode.
        let bad_fit = FitResult {
            schema_version: 99,
            run_id: "r1".to_owned(),
            mode: PipelineMode::Tune,
            ingested_files: Vec::new(),
            missing_shards: Vec::new(),
            coverage_gaps: Vec::new(),
            total_valid_trials: 0,
            total_discarded_trials: 0,
            per_class: BTreeMap::new(),
            global_top_k: Vec::new(),
            surrogate_model: SurrogateKind::default(),
            knob_importance: Vec::new(),
            surrogate_global_proposals: Vec::new(),
        };
        let bad_fit_path = dir.join("bad-fit-ver.json");
        bad_fit.write_to_file(&bad_fit_path).unwrap();
        assert!(FitResult::from_file(&bad_fit_path).is_err());

        let verify_fit = FitResult {
            schema_version: PIPELINE_SCHEMA_VERSION,
            mode: PipelineMode::Verify,
            ..bad_fit
        };
        let verify_fit_path = dir.join("bad-fit-mode.json");
        verify_fit.write_to_file(&verify_fit_path).unwrap();
        assert!(matches!(
            FitResult::from_file(&verify_fit_path),
            Err(PipelineError::ModeViolation { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn temp_profile_file_writes_readable_toml_and_cleans_up_on_drop() {
        let profile = Profile::from_toml_str("schema_version = 2\n").unwrap();
        let tmp = TempProfileFile::write(&profile).unwrap();
        let dir_path = tmp.dir.clone();
        let file_path = tmp.path.clone();
        assert!(file_path.exists());
        let parsed = Profile::from_file(&file_path).unwrap();
        assert_eq!(parsed.schema_version, 2);
        drop(tmp);
        assert!(!dir_path.exists());
    }

    #[test]
    fn gha_runner_metadata_provision_teardown_and_local_executor_fingerprint() {
        let meta = GhaRunnerMetadata::from_lookup(|k| match k {
            "RUNNER_ARCH" => Some("arm64".to_owned()),
            "GITHUB_RUN_ID" => Some("555".to_owned()),
            "RUNNER_NAME" => Some("Hosted Agent".to_owned()),
            "GITHUB_SHA" => Some("deadbeef".to_owned()),
            _ => None,
        });
        assert_eq!(meta.runner_arch, "ARM64");
        assert_eq!(meta.github_run_id.as_deref(), Some("555"));
        assert_eq!(meta.runner_name.as_deref(), Some("Hosted Agent"));
        assert_eq!(meta.github_sha.as_deref(), Some("deadbeef"));

        let fallback_meta = GhaRunnerMetadata::from_lookup(|_| Some("   ".to_owned()));
        assert_eq!(
            fallback_meta.runner_arch,
            normalize_runner_arch(std::env::consts::ARCH)
        );
        assert!(fallback_meta.github_run_id.is_none());

        // Exercise GhaRunner::new + LocalNetnsExecutor::new + fingerprint().
        let sys_runner = GhaRunner::new(LocalNetnsConfig::default()).unwrap();
        let nodes = ProvisionedNodes {
            run_id: "r1".to_owned(),
            server: NodeHandle {
                id: "tt-server".to_owned(),
                role: NodeRole::Server,
                address: "10.200.2.2".to_owned(),
                namespace: None,
                interface: None,
                allowed_cpus: vec![0],
                metadata: BTreeMap::new(),
            },
            clients: vec![NodeHandle {
                id: "tt-client".to_owned(),
                role: NodeRole::Client,
                address: "10.200.1.2".to_owned(),
                namespace: None,
                interface: None,
                allowed_cpus: vec![1],
                metadata: BTreeMap::new(),
            }],
            router: None,
        };
        let exec = LocalNetnsExecutor::new(
            &sys_runner,
            nodes,
            None,
            None,
            None,
            ContaminationThresholds::default(),
            1,
        );
        let fp = exec.fingerprint().unwrap();
        assert!(!fp.arch.is_empty());

        // Exercise GhaRunner::provision and teardown delegation with a mock runner.
        struct OkRunner;
        impl CommandRunner for OkRunner {
            fn run(&self, _req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
                Ok(ExecOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }
        let lock_dir =
            std::env::temp_dir().join(format!("tokio-tune-gha-prov-{}", std::process::id()));
        let _ = fs::create_dir_all(&lock_dir);
        let mock_gha = GhaRunner::with_runner(
            LocalNetnsConfig {
                prefix: "tu".to_owned(),
                lock_dir: lock_dir.clone(),
                ..LocalNetnsConfig::default()
            },
            OkRunner,
            meta,
        )
        .unwrap();
        let mut topo =
            TopologySpec::new("gha-test", vec![0], vec![1], default_scenarios()[0].clone());
        topo.prefix = "tu".to_owned();
        let provisioned = mock_gha.provision(&topo).unwrap();
        assert_eq!(provisioned.run_id, "gha-test");
        assert!(mock_gha.teardown("gha-test").is_ok());
        let _ = fs::remove_dir_all(&lock_dir);
    }
}
