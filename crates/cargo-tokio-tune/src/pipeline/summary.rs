//! Markdown workflow summary renderers (`docs/design.md` §9.5, §9.6).
//!
//! Renders both:
//! - Per-shard summaries for `explore` and `confirm` jobs (`cargo tokio-tune
//!   summary --shard <jsonl>`), showing host class, CPU steal %, trials
//!   completed/discarded, and best-so-far candidate deltas.
//! - Full `emit` reports (`cargo tokio-tune summary --report <emit-report.json>`
//!   and `report.md`), showing the per-class verdict table with Peak p99 and
//!   Knee rps deltas, collapsible `<details>` per-regime tables, top knob
//!   effects (`▇` bars), rejected knobs/candidates, missing shards, coverage
//!   gaps, coherence diagnostics, §9.5 transferability caveats, and artifact/PR
//!   references.
//!
//! All untrusted or semi-trusted strings are sanitized before emission into
//! Markdown tables, inline code spans, HTML `<details><summary>` elements, or
//! Markdown links (`https://` only).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use tokio_tune::HostFingerprint;

use crate::harness_config::KnobValue;
use crate::pipeline::{
    ClassEmitReport, ClassVerdict, EmitReport, FitResult, RejectedCandidateSummary,
    ScenarioEmitSummary,
};
use crate::stats::{Regime, TrialRecord, TrialStatus};

/// Options controlling per-shard Markdown summary rendering
/// (`cargo tokio-tune summary --shard`).
#[derive(Debug, Clone, Default)]
pub struct ShardSummaryOptions {
    /// Optional filename or artifact label shown in the heading/diagnostics.
    pub source_label: Option<String>,
}

/// Options controlling full report Markdown summary rendering
/// (`cargo tokio-tune summary --report`).
#[derive(Debug, Clone, Default)]
pub struct ReportSummaryOptions<'a> {
    /// Optional `fit.json` artifact for empirical knob effect bars and
    /// explore-stage rejected candidates.
    pub fit: Option<&'a FitResult>,
    /// Optional pull request reference (`"482"`, `"#482"`, or an `https://`
    /// pull request URL) rendered in the footer.
    pub pr_ref: Option<&'a str>,
    /// Optional explicit artifact names rendered in the footer (defaults to
    /// emitted relative paths from `report.written_files` when empty).
    pub artifacts: &'a [String],
}

/// Computed relative effect size for one tuned knob (§9.6).
#[derive(Debug, Clone, PartialEq)]
pub struct KnobEffect {
    /// Flat knob key (e.g. `"quinn.public.receive_window"`).
    pub knob: String,
    /// Non-negative empirical effect magnitude used for ranking and scaling.
    pub magnitude: f64,
    /// Normalized bar length in `1..=5` (`▇`..`▇▇▇▇▇`).
    pub bars: usize,
    /// Optional scope tag when the knob only applies/varies in a single class
    /// out of multiple observed classes (e.g. `"AMD only"`).
    pub scope_note: Option<String>,
}

/// Render a graceful shard summary when `--allow-missing` is enabled and a
/// shard job failed before writing its JSONL artifact.
#[must_use]
pub fn render_missing_shard_summary_md(path: &Path) -> String {
    let label = format_code_span(&path.display().to_string());
    format!(
        "### 🎛️ tokio-tune shard · missing artifact\n\n\
         - **Shard file:** {label} (not found)\n\
         - **Trials completed:** 0 valid · 0 discarded (shard did not produce trial records)\n"
    )
}

/// Render a compact per-shard Markdown summary for `explore` or `confirm` jobs
/// (`docs/design.md` §9.6).
#[must_use]
pub fn render_shard_summary_md(records: &[TrialRecord], opts: &ShardSummaryOptions) -> String {
    let mut out = String::new();
    if records.is_empty() {
        let src = opts
            .source_label
            .as_deref()
            .map(format_code_span)
            .unwrap_or_else(|| "`shard`".to_owned());
        let _ = writeln!(out, "### 🎛️ tokio-tune shard · {src}\n");
        out.push_str("- **Trials completed:** 0 valid · 0 discarded\n");
        return out;
    }

    let first = &records[0];
    let stage = if records.iter().any(|r| r.pair_index.is_some()) {
        "confirm"
    } else {
        "explore"
    };
    let shard_id = format_code_span(&first.shard_id);
    let run_id = format_code_span(&first.run_id);
    let _ = writeln!(out, "### 🎛️ tokio-tune shard · {shard_id} · `{stage}`\n");
    let _ = writeln!(out, "- **Run ID:** {run_id}");

    // Host classes observed in this shard (normally 1).
    let mut classes: BTreeMap<&str, &HostFingerprint> = BTreeMap::new();
    for rec in records {
        classes
            .entry(rec.host_class.as_str())
            .or_insert(&rec.host_fingerprint);
    }
    let class_labels: Vec<String> = classes
        .iter()
        .map(|(cid, fp)| {
            format!(
                "{} ({})",
                sanitize_md_inline(&format_host_human(fp)),
                format_code_span(cid)
            )
        })
        .collect();
    let _ = writeln!(out, "- **Host class:** {}", class_labels.join(", "));

    // Steal % telemetry (measured + steal-discard count).
    let steal_samples: Vec<f64> = records
        .iter()
        .filter_map(|r| r.host_steal_pct)
        .filter(|v| v.is_finite() && (0.0..=100.0).contains(v))
        .collect();
    let steal_discards = records
        .iter()
        .filter(|r| match &r.status {
            TrialStatus::Discarded { reason } => reason.to_ascii_lowercase().contains("steal"),
            TrialStatus::Valid => false,
        })
        .count();
    let steal_line = if !steal_samples.is_empty() {
        let mean = steal_samples.iter().sum::<f64>() / (steal_samples.len() as f64);
        let max = steal_samples.iter().copied().fold(0.0_f64, f64::max);
        if steal_discards > 0 {
            format!(
                "mean {mean:.2}% · max {max:.2}% ({steal_discards} trial(s) discarded for steal)"
            )
        } else {
            format!("mean {mean:.2}% · max {max:.2}%")
        }
    } else if steal_discards > 0 {
        format!("n/a ({steal_discards} trial(s) discarded for steal)")
    } else {
        "n/a".to_owned()
    };
    let _ = writeln!(out, "- **Host CPU steal:** {steal_line}");

    // Completion counts & unique candidates/scenarios.
    let mut valid_count = 0usize;
    let mut discarded_reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut candidates: BTreeSet<&str> = BTreeSet::new();
    let mut scenarios: BTreeSet<&str> = BTreeSet::new();
    for rec in records {
        scenarios.insert(rec.scenario.as_str());
        if !rec.is_baseline {
            candidates.insert(rec.candidate_id.as_str());
        }
        match &rec.status {
            TrialStatus::Valid => valid_count += 1,
            TrialStatus::Discarded { reason } => {
                *discarded_reasons
                    .entry(sanitize_md_inline(reason))
                    .or_insert(0) += 1;
            }
        }
    }
    let discarded_count = records.len().saturating_sub(valid_count);
    let _ = writeln!(
        out,
        "- **Trials completed:** {valid_count} valid · {discarded_count} discarded ({} total across {} candidate(s), {} scenario(s))",
        records.len(),
        candidates.len(),
        scenarios.len()
    );

    // Best-so-far per scenario on Peak p99 (and Knee rps when present).
    let best_rows = compute_shard_best_so_far(records);
    if best_rows.is_empty() {
        out.push_str("- **Best-so-far:** no valid peak candidate measurements yet\n");
    } else {
        out.push_str("\n| Scenario | Best candidate | Peak p99 | Knee rps |\n");
        out.push_str("|---|---|---|---|\n");
        for row in best_rows {
            let scen = format_table_code_span(&row.scenario);
            let cand = format_table_code_span(&row.candidate_id);
            let peak_cell = match row.baseline_peak_p99_ns {
                Some(base_ns) if base_ns > 0.0 => {
                    let rel = (row.cand_peak_p99_ns - base_ns) / base_ns;
                    format!(
                        "{} → {} ms ({})",
                        format_ms(base_ns),
                        format_ms(row.cand_peak_p99_ns),
                        format_rel_pct(rel)
                    )
                }
                _ => format!("{} ms", format_ms(row.cand_peak_p99_ns)),
            };
            let knee_cell = match (row.baseline_knee_rps, row.cand_knee_rps) {
                (Some(b), Some(c)) if b > 0.0 => {
                    let rel = (c - b) / b;
                    format!(
                        "{} → {} ({})",
                        format_rps(b),
                        format_rps(c),
                        format_rel_pct(rel)
                    )
                }
                (_, Some(c)) => format_rps(c),
                _ => "—".to_owned(),
            };
            let _ = writeln!(out, "| {scen} | {cand} | {peak_cell} | {knee_cell} |");
        }
    }

    if !discarded_reasons.is_empty() {
        let _ = writeln!(
            out,
            "\n<details><summary>Discarded trials ({discarded_count})</summary>\n"
        );
        for (reason, count) in discarded_reasons {
            let _ = writeln!(out, "- {count}× {reason}");
        }
        out.push_str("\n</details>\n");
    }

    out
}

struct ShardBestRow {
    scenario: String,
    candidate_id: String,
    baseline_peak_p99_ns: Option<f64>,
    cand_peak_p99_ns: f64,
    baseline_knee_rps: Option<f64>,
    cand_knee_rps: Option<f64>,
}

fn compute_shard_best_so_far(records: &[TrialRecord]) -> Vec<ShardBestRow> {
    // Group valid Peak p99 and Knee offered_rps by (scenario, is_baseline, candidate_id).
    let mut base_peak: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    let mut cand_peak: BTreeMap<&str, BTreeMap<&str, Vec<f64>>> = BTreeMap::new();
    let mut base_knee: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    let mut cand_knee: BTreeMap<&str, BTreeMap<&str, Vec<f64>>> = BTreeMap::new();

    for rec in records {
        if !matches!(rec.status, TrialStatus::Valid) {
            continue;
        }
        match rec.regime {
            Regime::Peak => {
                let p99 = rec.latency.p99_ns as f64;
                if rec.is_baseline {
                    base_peak
                        .entry(rec.scenario.as_str())
                        .or_default()
                        .push(p99);
                } else {
                    cand_peak
                        .entry(rec.scenario.as_str())
                        .or_default()
                        .entry(rec.candidate_id.as_str())
                        .or_default()
                        .push(p99);
                }
            }
            Regime::Knee => {
                if rec.is_baseline {
                    base_knee
                        .entry(rec.scenario.as_str())
                        .or_default()
                        .push(rec.offered_rps);
                } else {
                    cand_knee
                        .entry(rec.scenario.as_str())
                        .or_default()
                        .entry(rec.candidate_id.as_str())
                        .or_default()
                        .push(rec.offered_rps);
                }
            }
            Regime::Idle | Regime::Moderate | Regime::Overload => {}
        }
    }

    let mut rows = Vec::new();
    for (scen, by_cand) in cand_peak {
        let mut best: Option<(&str, f64)> = None;
        for (cid, vals) in by_cand {
            let mean = mean_f64(&vals);
            if best.is_none_or(|(best_id, best_val)| {
                mean < best_val || ((mean - best_val).abs() <= f64::EPSILON && cid < best_id)
            }) {
                best = Some((cid, mean));
            }
        }
        if let Some((best_cid, best_p99)) = best {
            let b_peak = base_peak.get(scen).map(|v| mean_f64(v));
            let b_knee = base_knee.get(scen).map(|v| mean_f64(v));
            let c_knee = cand_knee
                .get(scen)
                .and_then(|m| m.get(best_cid))
                .map(|v| mean_f64(v));
            rows.push(ShardBestRow {
                scenario: scen.to_owned(),
                candidate_id: best_cid.to_owned(),
                baseline_peak_p99_ns: b_peak,
                cand_peak_p99_ns: best_p99,
                baseline_knee_rps: b_knee,
                cand_knee_rps: c_knee,
            });
        }
    }
    rows
}

/// Compute top knob effect magnitudes across host classes for §9.6 reporting.
///
/// When `fit` is provided, computes the empirical main-effect spread of each
/// knob across `fit.per_class[*].top_k` candidates and augments with any
/// adopted knobs from `report.per_class` (so converged winners still appear).
/// When `fit` is absent, derives effects from adopted knobs across
/// `report.per_class` scaled by each adopting class's peak/knee improvement.
#[must_use]
pub fn compute_knob_effects(report: &EmitReport, fit: Option<&FitResult>) -> Vec<KnobEffect> {
    // Map knob -> per-class effect magnitude.
    let mut knob_class_effects: BTreeMap<String, BTreeMap<String, f64>> = BTreeMap::new();
    let mut all_classes: BTreeMap<String, &HostFingerprint> = BTreeMap::new();
    let mut classes_with_variance_importance: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();

    for (cls_id, cls) in &report.per_class {
        all_classes.insert(cls_id.clone(), &cls.host_fingerprint);
    }

    if let Some(fit_res) = fit {
        for (cls_id, cls_fit) in &fit_res.per_class {
            all_classes
                .entry(cls_id.clone())
                .or_insert(&cls_fit.host_fingerprint);

            // Prefer variance-based fANOVA / Sobol knob importance attribution
            // computed during `fit` (P4.1), ignoring negligible noise dimensions
            // (< 1% variance share) so single-class scope notes stay accurate.
            if !cls_fit.knob_importance.is_empty() {
                let mut any_significant = false;
                for imp in &cls_fit.knob_importance {
                    if imp.variance_fraction.is_finite() && imp.variance_fraction >= 0.01 {
                        knob_class_effects
                            .entry(imp.knob.clone())
                            .or_default()
                            .insert(cls_id.clone(), imp.variance_fraction);
                        any_significant = true;
                    }
                }
                if any_significant {
                    classes_with_variance_importance.insert(cls_id.clone());
                    continue;
                }
            }

            // Fallback for older `fit.json` files without `knob_importance`:
            // marginal loss spread across retained `top_k` candidates.
            let mut knob_val_losses: BTreeMap<&str, BTreeMap<String, Vec<f64>>> = BTreeMap::new();
            for cand in &cls_fit.top_k {
                if !cand.mean_loss.is_finite() {
                    continue;
                }
                for (k, v) in &cand.candidate.knobs {
                    let val_key = format_knob_value(v);
                    knob_val_losses
                        .entry(k.as_str())
                        .or_default()
                        .entry(val_key)
                        .or_default()
                        .push(cand.mean_loss);
                }
            }
            for (knob, by_val) in knob_val_losses {
                if by_val.len() < 2 {
                    continue;
                }
                let mut lo = f64::INFINITY;
                let mut hi = f64::NEG_INFINITY;
                for losses in by_val.values() {
                    let avg = mean_f64(losses);
                    lo = lo.min(avg);
                    hi = hi.max(avg);
                }
                let spread = (hi - lo).max(0.0);
                if spread > 1e-9 {
                    knob_class_effects
                        .entry(knob.to_owned())
                        .or_default()
                        .insert(cls_id.clone(), spread);
                }
            }
        }
    }

    // Augment with adopted knobs from `report.per_class` for classes that do
    // not already carry variance-based sensitivity attribution from `fit`.
    for (cls_id, cls) in &report.per_class {
        if classes_with_variance_importance.contains(cls_id) {
            continue;
        }
        if cls.verdict != ClassVerdict::Adopt || cls.selected_knobs.is_empty() {
            continue;
        }
        let class_gain = best_class_improvement_magnitude(cls).max(0.01);
        let per_knob_floor = class_gain / (cls.selected_knobs.len() as f64);
        for knob in cls.selected_knobs.keys() {
            let entry = knob_class_effects
                .entry(knob.clone())
                .or_default()
                .entry(cls_id.clone())
                .or_insert(0.0);
            if *entry < per_knob_floor {
                *entry = per_knob_floor;
            }
        }
    }

    if knob_class_effects.is_empty() {
        return Vec::new();
    }

    let total_classes = all_classes.len();
    let vendor_counts = count_short_vendors(&all_classes);

    let mut raw_effects: Vec<(String, f64, Option<String>)> = knob_class_effects
        .into_iter()
        .map(|(knob, by_cls)| {
            let mag = by_cls.values().copied().fold(0.0_f64, f64::max);
            let scope_note = if total_classes >= 2 && by_cls.len() == 1 {
                by_cls.keys().next().map(|only_cls| {
                    let label = all_classes
                        .get(only_cls)
                        .and_then(|fp| unique_vendor_label(fp, &vendor_counts))
                        .unwrap_or_else(|| only_cls.clone());
                    format!("{label} only")
                })
            } else {
                None
            };
            (knob, mag, scope_note)
        })
        .collect();

    raw_effects.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    raw_effects.truncate(8);

    let max_mag = raw_effects
        .first()
        .map(|(_, m, _)| *m)
        .unwrap_or(0.0)
        .max(1e-9);

    raw_effects
        .into_iter()
        .map(|(knob, magnitude, scope_note)| {
            let scaled = ((magnitude / max_mag) * 5.0).round().clamp(1.0, 5.0);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let bars = scaled as usize;
            KnobEffect {
                knob,
                magnitude,
                bars,
                scope_note,
            }
        })
        .collect()
}

fn best_class_improvement_magnitude(cls: &ClassEmitReport) -> f64 {
    let mut best = 0.0_f64;
    for scen in &cls.scenarios {
        if let Some(rel) = scen.peak_p99_rel_change
            && rel.is_finite()
            && rel < 0.0
        {
            best = best.max(-rel);
        }
        if let Some(rel) = scen.knee_rel_change
            && rel.is_finite()
            && rel > 0.0
        {
            best = best.max(rel);
        }
    }
    best
}

fn count_short_vendors(classes: &BTreeMap<String, &HostFingerprint>) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for fp in classes.values() {
        let label = short_vendor_label(fp);
        *counts.entry(label).or_insert(0) += 1;
    }
    counts
}

fn short_vendor_label(fp: &HostFingerprint) -> String {
    let raw_vendor = fp.cpu_vendor.as_deref().unwrap_or("");
    let v = raw_vendor.to_ascii_lowercase();
    if v.contains("amd") {
        "AMD".to_owned()
    } else if v.contains("intel") {
        "Intel".to_owned()
    } else if fp.arch.eq_ignore_ascii_case("aarch64") || v.contains("arm") {
        "ARM64".to_owned()
    } else if !raw_vendor.trim().is_empty() {
        sanitize_md_inline(raw_vendor)
    } else {
        sanitize_md_inline(&fp.arch)
    }
}

fn unique_vendor_label(
    fp: &HostFingerprint,
    vendor_counts: &BTreeMap<String, usize>,
) -> Option<String> {
    let label = short_vendor_label(fp);
    (vendor_counts.get(&label).copied().unwrap_or(0) == 1).then_some(label)
}

/// Render a full §9.6 Markdown report / `GITHUB_STEP_SUMMARY` from an
/// [`EmitReport`] and optional [`ReportSummaryOptions`].
#[must_use]
pub fn render_report_summary_md(report: &EmitReport, opts: &ReportSummaryOptions<'_>) -> String {
    let mut out = String::new();
    let service = sanitize_md_inline(&report.service);
    let rev_suffix = report
        .git_rev
        .as_deref()
        .map(|r| format!(" @ {}", format_code_span(r)))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "## 🎛️ tokio-tune · {service} · `{}`{rev_suffix}\n",
        report.mode
    );
    let _ = writeln!(
        out,
        "- **Run ID:** {}\n- **Overall status:** {}",
        format_code_span(&report.run_id),
        if report.overall_passed {
            "✅ PASS"
        } else {
            "❌ FAIL"
        }
    );
    if let Some(ref raw_url) = report.workflow_run {
        if let Some(safe_url) = sanitize_https_url(raw_url) {
            let _ = writeln!(out, "- **Workflow run:** [Actions run]({safe_url})");
        } else {
            let _ = writeln!(out, "- **Workflow run:** {}", format_code_span(raw_url));
        }
    }
    out.push('\n');

    // Per-class verdict table (§9.6).
    let _ = writeln!(
        out,
        "| Host class | Runs | Pairs | Verdict | Peak p99 | Knee rps | Low-load latency |"
    );
    let _ = writeln!(out, "|---|---:|---:|---|---|---|---|");
    for cls in report.per_class.values() {
        let class_cell = format_table_code_span(&cls.host_class);
        let shards_str = if cls.shards_with_complete_pairs.len() == cls.shards_observed.len() {
            cls.shards_with_complete_pairs.len().to_string()
        } else {
            format!(
                "{}/{}",
                cls.shards_with_complete_pairs.len(),
                cls.shards_observed.len()
            )
        };
        let verdict_str = match cls.verdict {
            ClassVerdict::Adopt => format!(
                "✅ adopt ({})",
                format_table_code_span(&cls.selected_candidate_id)
            ),
            ClassVerdict::KeepDefaults => "➖ keep defaults".to_owned(),
            ClassVerdict::Verified => "✅ verified".to_owned(),
            ClassVerdict::Regressed => "❌ REGRESSED".to_owned(),
            ClassVerdict::InsufficientCoverage => "⚠️ insufficient coverage".to_owned(),
            ClassVerdict::CoherenceFailed => "❌ coherence failed".to_owned(),
        };
        let peak_cell = format_class_peak_cell(&cls.scenarios);
        let knee_cell = format_class_knee_cell(&cls.scenarios);
        let low_load =
            if !cls.scenarios.is_empty() && cls.scenarios.iter().all(|s| s.low_load_equivalent) {
                "➖ equivalent"
            } else {
                "❌ not equivalent"
            };
        let _ = writeln!(
            out,
            "| {class_cell} | {shards_str} | {} | {verdict_str} | {peak_cell} | {knee_cell} | {low_load} |",
            cls.valid_pairs
        );
    }
    out.push('\n');

    // Per-regime collapsible `<details>` tables (§9.6).
    for cls in report.per_class.values() {
        for scen in &cls.scenarios {
            let _ = writeln!(
                out,
                "<details><summary>Per-regime detail ({}, {})</summary>\n",
                escape_html_text(&cls.host_class),
                escape_html_text(&scen.scenario)
            );
            let _ = writeln!(
                out,
                "| Regime | Pairs | p50 (ms) | p99 (ms) | CPU/req | UDP buf errors | Guard |"
            );
            let _ = writeln!(out, "|---|---:|---|---|---|---:|---|");
            for reg in &scen.regimes {
                let cpu_str = reg
                    .cpu_per_req_ratio
                    .filter(|r| r.is_finite())
                    .map(|r| format!("{r:.2}×"))
                    .unwrap_or_else(|| "n/a".to_owned());
                let guard_str = if reg.guard_passed {
                    "✅ pass".to_owned()
                } else {
                    format!(
                        "❌ fail ({})",
                        sanitize_md_cell(reg.failure_reason.as_deref().unwrap_or("guard failed"))
                    )
                };
                let _ = writeln!(
                    out,
                    "| {} | {} | {} → {} | {} → {} | {} | {} → {} | {} |",
                    format_regime_label(reg.regime),
                    reg.n_pairs,
                    format_ms(reg.baseline_p50_ns),
                    format_ms(reg.candidate_p50_ns),
                    format_ms(reg.baseline_p99_ns),
                    format_ms(reg.candidate_p99_ns),
                    cpu_str,
                    format_u64_commas(reg.baseline_udp_buf_errors),
                    format_u64_commas(reg.candidate_udp_buf_errors),
                    guard_str
                );
            }
            let _ = writeln!(out, "\n</details>\n");
        }
    }

    // Top knob effects (`▇` bars, §9.6).
    let knob_effects = compute_knob_effects(report, opts.fit);
    if !knob_effects.is_empty() {
        let parts: Vec<String> = knob_effects
            .iter()
            .map(|e| {
                let bars = "▇".repeat(e.bars);
                let knob = format_code_span(&e.knob);
                match e.scope_note {
                    Some(ref note) => format!("{knob} {bars} ({})", sanitize_md_inline(note)),
                    None => format!("{knob} {bars}"),
                }
            })
            .collect();
        let _ = writeln!(out, "**Top knob effects:** {}\n", parts.join(" · "));
    }

    // Variance-based knob sensitivity detail table (P4.1, §9.6).
    if let Some(fit_res) = opts.fit {
        let mut rows: Vec<(String, &crate::pipeline::KnobImportance)> = Vec::new();
        for (cls_id, cls_fit) in &fit_res.per_class {
            for imp in &cls_fit.knob_importance {
                if imp.variance_fraction.is_finite() && imp.variance_fraction >= 0.005 {
                    rows.push((cls_id.clone(), imp));
                }
            }
        }
        if rows.is_empty() {
            for imp in &fit_res.knob_importance {
                if imp.variance_fraction.is_finite() && imp.variance_fraction >= 0.005 {
                    rows.push(("global".to_owned(), imp));
                }
            }
        }
        if !rows.is_empty() {
            let _ = writeln!(
                out,
                "<details><summary>Knob sensitivity (variance importance · {})</summary>\n",
                escape_html_text(&fit_res.surrogate_model.to_string())
            );
            let _ = writeln!(
                out,
                "| Scope | Knob | Variance share | Marginal span | Best value |"
            );
            let _ = writeln!(out, "|---|---|---:|---:|---|");
            for (scope, imp) in rows.into_iter().take(24) {
                let best_cell = imp
                    .best_value
                    .as_ref()
                    .map(|v| format_table_code_span(&format_knob_value(v)))
                    .unwrap_or_else(|| "—".to_owned());
                let span_cell = if imp.effect_span.is_finite() {
                    format!("{:.3}", imp.effect_span.max(0.0))
                } else {
                    "—".to_owned()
                };
                let _ = writeln!(
                    out,
                    "| {} | {} | {:.1}% | {} | {} |",
                    format_table_code_span(&scope),
                    format_table_code_span(&imp.knob),
                    imp.variance_fraction.clamp(0.0, 1.0) * 100.0,
                    span_cell,
                    best_cell
                );
            }
            let _ = writeln!(out, "\n</details>\n");
        }
    }

    // Rejected knobs / failed candidates (§9.6).
    let rejected = collect_rejected_entries(report, opts.fit);
    if !rejected.is_empty() {
        let highlights: Vec<String> = rejected
            .iter()
            .take(6)
            .map(|(cls_id, rej)| format_rejected_highlight(cls_id, rej))
            .collect();
        let _ = writeln!(out, "**Rejected:** {}\n", highlights.join(", "));

        let _ = writeln!(out, "### Rejected / failed candidates\n");
        for (cls_id, rej) in &rejected {
            let reasons: Vec<String> = rej.reasons.iter().map(|r| sanitize_md_inline(r)).collect();
            let _ = writeln!(
                out,
                "- {} ({}): {}",
                format_code_span(&rej.candidate_id),
                format_code_span(cls_id),
                reasons.join("; ")
            );
        }
        out.push('\n');
    }

    // Missing shards (§9.4).
    if !report.missing_shards.is_empty() {
        let _ = writeln!(out, "### Missing shards\n");
        for m in &report.missing_shards {
            let _ = writeln!(
                out,
                "- {} ({} on {})",
                format_code_span(&m.shard_id),
                format_code_span(&m.expected_file),
                format_code_span(&m.runner)
            );
        }
        out.push('\n');
    }

    // Coverage gaps (§9.2).
    if !report.coverage_gaps.is_empty() {
        let _ = writeln!(out, "### Coverage gaps\n");
        for g in &report.coverage_gaps {
            let _ = writeln!(out, "- {}", sanitize_md_inline(&g.message));
        }
        out.push('\n');
    }

    // Coherence errors & warnings (§7.2).
    let any_coherence_errors = report
        .per_class
        .values()
        .any(|c| !c.coherence_errors.is_empty());
    if any_coherence_errors {
        let _ = writeln!(out, "### Coherence errors\n");
        for cls in report.per_class.values() {
            for err in &cls.coherence_errors {
                let _ = writeln!(
                    out,
                    "- {}: {}",
                    format_code_span(&cls.host_class),
                    sanitize_md_inline(err)
                );
            }
        }
        out.push('\n');
    }
    let any_coherence_warnings = report
        .per_class
        .values()
        .any(|c| !c.coherence_warnings.is_empty());
    if any_coherence_warnings {
        let _ = writeln!(out, "### Coherence warnings\n");
        for cls in report.per_class.values() {
            for warn in &cls.coherence_warnings {
                let _ = writeln!(
                    out,
                    "- {}: {}",
                    format_code_span(&cls.host_class),
                    sanitize_md_inline(warn)
                );
            }
        }
        out.push('\n');
    }

    if !report.notes.is_empty() {
        let _ = writeln!(out, "### Notes\n");
        for note in &report.notes {
            let _ = writeln!(out, "- {}", sanitize_md_inline(note));
        }
        out.push('\n');
    }

    if let Some(ref rp) = report.realpath_validation {
        out.push_str(&render_realpath_validation_md(rp));
        out.push('\n');
    }

    // §9.5 Transferability caveats table.
    out.push_str(
        "### Transferability caveats (`docs/design.md` §9.5)\n\n\
         | Learned on GH runners | Transfers to prod? |\n\
         |---|---|\n\
         | Kernel/network knobs, buffer coherence, CC choice, WAN scenarios | ✅ mostly |\n\
         | Micro scheduler knobs (`event_interval`, LIFO, `max_io_events_per_tick`) | 🟡 direction usually holds; magnitude varies |\n\
         | CPU-vendor deltas (Intel vs AMD vs ARM) | 🟡 same micro-arch family only |\n\
         | Topology (`worker_threads`, `endpoints`, separate runtimes) at small runner core counts | ❌ re-confirm on prod-shaped hardware (or default-branch-only self-hosted workflow) |\n",
    );

    // Artifacts & PR footer (§9.6).
    let artifact_labels = collect_artifact_labels(report, opts.artifacts);
    let pr_label = opts.pr_ref.and_then(format_pr_ref);
    if !artifact_labels.is_empty() || pr_label.is_some() {
        out.push('\n');
        let mut footer_parts = Vec::new();
        if !artifact_labels.is_empty() {
            let formatted: Vec<String> = artifact_labels
                .iter()
                .map(|a| format_code_span(a))
                .collect();
            footer_parts.push(format!("📦 Artifacts: {}", formatted.join(" · ")));
        }
        if let Some(pr) = pr_label {
            footer_parts.push(format!("🔀 {pr}"));
        }
        let _ = writeln!(out, "{}", footer_parts.join(" · "));
    }

    out
}

/// Render the §10.8 **Real-path validation** Markdown section for
/// `GITHUB_STEP_SUMMARY` and `report.md`.
#[must_use]
pub fn render_realpath_validation_md(rp: &crate::realpath::RealpathValidationSummary) -> String {
    use crate::realpath::{RealpathVerdict, format_ms_compact, format_pct_compact};

    let mut out = String::new();
    for topo in &rp.topologies {
        let provider_label = if topo.provider.eq_ignore_ascii_case("lightsail") {
            "Lightsail".to_owned()
        } else {
            sanitize_md_inline(&topo.provider)
        };
        let topo_label = sanitize_md_inline(&topo.topology);
        let cost_suffix = topo
            .cost_usd
            .filter(|c| c.is_finite() && *c >= 0.0)
            .map(|c| format!(" · ${c:.2}"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "### 🌍 Real-path validation ({provider_label} · {topo_label}{cost_suffix})\n"
        );
        let _ = writeln!(
            out,
            "| Path | RTT p50 / loss | Peak p99 baseline → tuned | Low-load | Verdict |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|");
        for path in &topo.paths {
            let path_label = if path.same_region {
                format!("{} (same region)", sanitize_md_inline(&path.to_region))
            } else {
                format!("→ {}", sanitize_md_inline(&path.to_region))
            };
            let rtt_loss = format!(
                "{} / {}",
                format_ms_compact(path.rtt_p50_ms),
                format_pct_compact(path.loss_pct)
            );
            let peak_cell = match (path.baseline_peak_p99_ns, path.candidate_peak_p99_ns) {
                (Some(base_ns), Some(cand_ns)) if base_ns > 0.0 => {
                    let rel = path
                        .peak_p99_rel_change
                        .unwrap_or((cand_ns - base_ns) / base_ns);
                    let pct_suffix = if rel.abs() >= 0.01 {
                        format!(" ({})", format_rel_pct(rel))
                    } else {
                        String::new()
                    };
                    format!(
                        "{} → {} ms{pct_suffix}",
                        format_ms(base_ns),
                        format_ms(cand_ns)
                    )
                }
                _ => "—".to_owned(),
            };
            let low_load = if path.low_load_equivalent {
                "➖ equivalent"
            } else {
                "❌ not equivalent"
            };
            let verdict = match path.verdict {
                RealpathVerdict::Adopt => "✅",
                RealpathVerdict::KeepDefaults => "➖",
                RealpathVerdict::VetoedRegression => "❌ vetoed",
                RealpathVerdict::InsufficientData => "⚠️ insufficient",
            };
            let _ = writeln!(
                out,
                "| {path_label} | {rtt_loss} | {peak_cell} | {low_load} | {verdict} |"
            );
        }
        out.push('\n');
    }

    if let Some(ref kt) = rp.kendall_tau {
        let low_note = if kt.low_agreement {
            " ⚠️ low agreement — free-tier emulation needs calibration"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "**Sim-to-real agreement:** Kendall τ = {:.2} across top-{} candidates (free-tier rank vs real-path rank){low_note}",
            kt.tau, kt.common_candidates
        );
    }

    if !rp.calibration_lines.is_empty() {
        let joined: Vec<String> = rp
            .calibration_lines
            .iter()
            .map(|l| sanitize_md_inline(l))
            .collect();
        let _ = writeln!(out, "**Netem calibration drift:** {}", joined.join("; "));
    }

    if rp.total_blocks > 0 {
        if rp.voided_blocks > 0 && !rp.voided_breakdown.is_empty() {
            let parts: Vec<String> = rp
                .voided_breakdown
                .iter()
                .map(|(bucket, count)| format!("{count} {}", sanitize_md_inline(bucket)))
                .collect();
            let _ = writeln!(
                out,
                "**Voided blocks:** {} / {} ({})",
                rp.voided_blocks,
                rp.total_blocks,
                parts.join(", ")
            );
        } else {
            let _ = writeln!(
                out,
                "**Voided blocks:** {} / {}",
                rp.voided_blocks, rp.total_blocks
            );
        }
    }

    if !rp.vetoed_candidates.is_empty() {
        let _ = writeln!(out, "\n**Real-path vetoes (downgraded):**");
        for v in &rp.vetoed_candidates {
            let reasons: Vec<String> = v.reasons.iter().map(|r| sanitize_md_inline(r)).collect();
            let _ = writeln!(
                out,
                "- {} ({}): {} — {}",
                format_code_span(&v.candidate_id),
                format_code_span(&v.host_class),
                sanitize_md_inline(&v.resolution),
                reasons.join("; ")
            );
        }
    }

    out
}

fn collect_artifact_labels(report: &EmitReport, explicit: &[String]) -> Vec<String> {
    if !explicit.is_empty() {
        return explicit
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
    }
    if let Some(ref inv) = report.tune_bundle
        && !inv.files.is_empty()
    {
        return inv.files.iter().map(|p| p.display().to_string()).collect();
    }
    report
        .written_files
        .iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()))
        .map(ToOwned::to_owned)
        .collect()
}

fn collect_rejected_entries<'a>(
    report: &'a EmitReport,
    fit: Option<&'a FitResult>,
) -> Vec<(&'a str, &'a RejectedCandidateSummary)> {
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut out = Vec::new();
    for (cls_id, cls) in &report.per_class {
        for rej in &cls.rejected {
            if seen.insert((cls_id.as_str(), rej.candidate_id.as_str())) {
                out.push((cls_id.as_str(), rej));
            }
        }
    }
    if let Some(fit_res) = fit {
        for (cls_id, cls_fit) in &fit_res.per_class {
            for rej in &cls_fit.rejected {
                if seen.insert((cls_id.as_str(), rej.candidate_id.as_str())) {
                    out.push((cls_id.as_str(), rej));
                }
            }
        }
    }
    out
}

fn format_rejected_highlight(cls_id: &str, rej: &RejectedCandidateSummary) -> String {
    let reason = rej
        .reasons
        .first()
        .map(|r| sanitize_md_inline(r))
        .unwrap_or_else(|| "guard failed".to_owned());
    if rej.knobs.is_empty() {
        format!(
            "{} ({}, {reason})",
            format_code_span(&rej.candidate_id),
            sanitize_md_inline(cls_id)
        )
    } else {
        let knob_pairs: Vec<String> = rej
            .knobs
            .iter()
            .take(2)
            .map(|(k, v)| {
                let short_k = k.rsplit('.').next().unwrap_or(k);
                format!("{short_k}={}", format_knob_value(v))
            })
            .collect();
        let label = knob_pairs.join(", ");
        format!("{} ({reason})", format_code_span(&label))
    }
}

fn format_class_peak_cell(scenarios: &[ScenarioEmitSummary]) -> String {
    let mut parts = Vec::new();
    for scen in scenarios {
        if let (Some(base), Some(cand)) = (scen.baseline_peak_p99_ns, scen.candidate_peak_p99_ns)
            && base.is_finite()
            && cand.is_finite()
        {
            let delta = scen
                .peak_p99_rel_change
                .filter(|r| r.is_finite())
                .map(|r| {
                    let ns_tag = if !scen.peak_p99_significantly_better
                        && !scen.peak_p99_significantly_worse
                    {
                        " n.s."
                    } else {
                        ""
                    };
                    format!(" ({}{ns_tag})", format_rel_pct(r))
                })
                .unwrap_or_default();
            let prefix = if scenarios.len() > 1 {
                format!("{}: ", sanitize_md_cell(&scen.scenario))
            } else {
                String::new()
            };
            parts.push(format!(
                "{prefix}{} → {} ms{delta}",
                format_ms(base),
                format_ms(cand)
            ));
        }
    }
    if parts.is_empty() {
        "—".to_owned()
    } else {
        parts.join("; ")
    }
}

fn format_class_knee_cell(scenarios: &[ScenarioEmitSummary]) -> String {
    let mut parts = Vec::new();
    for scen in scenarios {
        if let (Some(base), Some(cand)) = (scen.baseline_knee_rps, scen.candidate_knee_rps)
            && base.is_finite()
            && cand.is_finite()
        {
            let delta = scen
                .knee_rel_change
                .filter(|r| r.is_finite())
                .map(|r| {
                    let ns_tag =
                        if !scen.knee_significantly_better && !scen.knee_significantly_worse {
                            " n.s."
                        } else {
                            ""
                        };
                    format!(" ({}{ns_tag})", format_rel_pct(r))
                })
                .unwrap_or_default();
            let prefix = if scenarios.len() > 1 {
                format!("{}: ", sanitize_md_cell(&scen.scenario))
            } else {
                String::new()
            };
            parts.push(format!(
                "{prefix}{} → {}{delta}",
                format_rps(base),
                format_rps(cand)
            ));
        }
    }
    if parts.is_empty() {
        "—".to_owned()
    } else {
        parts.join("; ")
    }
}

fn format_regime_label(regime: Regime) -> &'static str {
    match regime {
        Regime::Idle => "idle 5%",
        Regime::Moderate => "moderate 50%",
        Regime::Peak => "peak 90%",
        Regime::Overload => "overload 110%",
        Regime::Knee => "knee",
    }
}

fn format_host_human(fp: &HostFingerprint) -> String {
    let model = fp
        .cpu_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            fp.cpu_vendor
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("unknown-cpu");
    format!("{model} · {} vCPU · {}", fp.cpus, fp.arch.trim())
}

fn format_knob_value(v: &KnobValue) -> String {
    match v {
        KnobValue::Bool(b) => b.to_string(),
        KnobValue::Int(i) => i.to_string(),
        KnobValue::Float(f) => format!("{f}"),
        KnobValue::String(s) => s.clone(),
        KnobValue::Table(map) => {
            let inner: Vec<String> = map
                .iter()
                .map(|(k, val)| format!("{k}={}", format_knob_value(val)))
                .collect();
            format!("{{{}}}", inner.join(", "))
        }
    }
}

fn format_ms(ns: f64) -> String {
    if !ns.is_finite() || ns < 0.0 {
        return "n/a".to_owned();
    }
    let ms = ns / 1_000_000.0;
    if ms < 10.0 {
        format!("{ms:.2}")
    } else {
        format!("{ms:.1}")
    }
}

fn format_rps(rps: f64) -> String {
    if !rps.is_finite() || rps < 0.0 {
        return "n/a".to_owned();
    }
    if rps >= 1_000_000.0 {
        format!("{:.2}M", rps / 1_000_000.0)
    } else if rps >= 1_000.0 {
        format!("{:.1}k", rps / 1_000.0)
    } else {
        format!("{rps:.0}")
    }
}

fn format_rel_pct(rel: f64) -> String {
    let pct = rel * 100.0;
    if !pct.is_finite() {
        return "n/a".to_owned();
    }
    if pct.abs() < 0.05 {
        "+0.0%".to_owned()
    } else {
        format!("{pct:+.1}%")
    }
}

fn format_u64_commas(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (bytes.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

fn mean_f64(values: &[f64]) -> f64 {
    if values.is_empty() {
        0.0
    } else {
        values.iter().sum::<f64>() / (values.len() as f64)
    }
}

/// Sanitize a string for safe inline Markdown prose (collapsing control chars
/// and newlines and escaping HTML angle brackets).
#[must_use]
pub fn sanitize_md_inline(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.chars() {
        if ch.is_control() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        prev_space = ch == ' ';
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out.trim().to_owned()
}

/// Sanitize a string for safe inclusion in a GitHub-Flavored Markdown table
/// cell (escaping `|`, `<`, `>`, and collapsing control characters/newlines).
#[must_use]
pub fn sanitize_md_cell(raw: &str) -> String {
    sanitize_md_inline(raw).replace('|', "\\|")
}

/// Escape text placed inside raw HTML elements such as `<details><summary>`.
#[must_use]
pub fn escape_html_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.chars() {
        if ch.is_control() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        prev_space = ch == ' ';
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out.trim().to_owned()
}

fn format_code_span(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned();
    if cleaned.is_empty() {
        return "`\"\"`".to_owned();
    }
    let max_run = max_backtick_run(&cleaned);
    let fence = "`".repeat(max_run + 1);
    if cleaned.starts_with('`') || cleaned.ends_with('`') {
        format!("{fence} {cleaned} {fence}")
    } else {
        format!("{fence}{cleaned}{fence}")
    }
}

fn format_table_code_span(raw: &str) -> String {
    // GitHub-Flavored Markdown splits table cells on unescaped `|` even inside
    // inline code spans, so escape `|` before wrapping in backticks.
    let escaped = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .replace('|', "\\|");
    format_code_span(&escaped)
}

fn max_backtick_run(s: &str) -> usize {
    let mut best = 0usize;
    let mut cur = 0usize;
    for ch in s.chars() {
        if ch == '`' {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    best
}

/// Validate that `raw` is a clean `https://` URL safe to embed in a Markdown
/// link `[label](url)` without scheme injection or delimiter breakout.
#[must_use]
pub fn sanitize_https_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("https://")?;
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty()
        || !host.bytes().any(|b| b.is_ascii_alphanumeric())
        || host.starts_with(['.', '-', ':'])
        || host.ends_with(['.', '-', ':'])
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return None;
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                '<' | '>' | '(' | ')' | '[' | ']' | '"' | '\'' | '`' | '\\'
            )
    }) {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Format a pull request reference (`"482"`, `"#482"`, or
/// `"https://<host>/<owner>/<repo>/pull/482"`) safely for Markdown output.
///
/// Returns `None` for malformed or non-`https://` / non-PR URLs so untrusted
/// CLI arguments cannot inject arbitrary links.
#[must_use]
pub fn format_pr_ref(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digits = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if !digits.is_empty()
        && digits.len() <= 10
        && digits.bytes().all(|b| b.is_ascii_digit())
        && let Ok(num) = digits.parse::<u64>()
        && num > 0
    {
        return Some(format!("PR #{num}"));
    }
    let safe_url = sanitize_https_url(trimmed)?;
    let path = safe_url.strip_prefix("https://")?.split_once('/')?.1;
    let segs: Vec<&str> = path.split('/').collect();
    if segs.len() == 4
        && !segs[0].is_empty()
        && !segs[1].is_empty()
        && segs[2] == "pull"
        && !segs[3].is_empty()
        && segs[3].len() <= 10
        && segs[3].bytes().all(|b| b.is_ascii_digit())
        && let Ok(num) = segs[3].parse::<u64>()
        && num > 0
    {
        return Some(format!("[PR #{num}]({safe_url})"));
    }
    None
}
