//! JSON endpoints for the `gain --web` dashboard (#162).
//!
//! Each handler opens its own short-lived `Tracker` so a long-running server
//! never holds the SQLite connection open between requests. The DB is on
//! local disk and queries are sub-millisecond, so the per-request open cost
//! is irrelevant.

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::analytics::cc_economics::{dollars_saved, price_for_tier, TierPrice};
use crate::core::tracking::{
    DayStats, InstallAttemptRecord, InstallProjectSummary, Tracker, WeakFilter,
};

const RECENT_SECURITY_EVENTS: usize = 100;
const SUPPLY_CHAIN_TAIL_BYTES: u64 = 256 * 1024;
const SUPPLY_CHAIN_BACKFILL_BYTES: u64 = 32 * 1024 * 1024;
const MAX_INSTALL_ROWS: usize = 500;

/// `/api/summary` — overall savings rollup (lifetime + last 30d).
///
/// Mapped through a narrow DTO: `GainSummary` is a core type without a
/// serde contract by design (the pivot decoupled serialization from the
/// tracker). The dashboard gets exactly the fields it renders.
pub fn summary() -> Result<String> {
    let tracker = Tracker::new().context("Failed to open tracking DB")?;
    let s = tracker
        .get_summary_filtered(None)
        .context("Failed to load gain summary")?;
    let view = SummaryView {
        total_commands: s.total_commands,
        total_input: s.total_input,
        total_output: s.total_output,
        total_saved: s.total_saved,
        total_inflation: s.total_inflation,
        avg_savings_pct: s.avg_savings_pct,
        effective_input: s.effective_input,
        effective_saved: s.effective_saved,
        effective_savings_pct: s.effective_savings_pct,
        total_time_ms: s.total_time_ms,
        avg_time_ms: s.avg_time_ms,
        by_command: s.by_command,
        by_day: s.by_day,
    };
    serde_json::to_string(&view).context("Failed to serialise summary JSON")
}

#[derive(Serialize)]
struct SummaryView {
    total_commands: usize,
    total_input: usize,
    total_output: usize,
    total_saved: usize,
    total_inflation: usize,
    avg_savings_pct: f64,
    effective_input: usize,
    effective_saved: usize,
    effective_savings_pct: f64,
    total_time_ms: u64,
    avg_time_ms: u64,
    by_command: Vec<(String, usize, usize, f64, u64)>,
    by_day: Vec<(String, usize)>,
}

/// `/api/economics` — dollar estimates for tracked token savings.
///
/// The selected rate applies to input tokens only; saved command-output
/// tokens would otherwise have been part of model input.
pub fn economics(tier: &str, custom_prices: Option<(f64, f64)>) -> Result<String> {
    let price = if tier == "custom" {
        let (input_price_per_mtok, output_price_per_mtok) =
            custom_prices.context("Custom tier requires both input and output prices")?;
        TierPrice {
            tier: "custom",
            input_price_per_mtok,
            output_price_per_mtok,
        }
    } else {
        if custom_prices.is_some() {
            anyhow::bail!("Custom prices are only valid for the custom tier");
        }
        price_for_tier(tier).with_context(|| format!("Unknown economics tier: {tier}"))?
    };

    let tracker = Tracker::new().context("Failed to open tracking DB")?;
    let summary = tracker
        .get_summary_filtered(None)
        .context("Failed to load gain summary")?;
    let commands = tracker
        .get_command_stats_filtered_last_days(None, 30)
        .context("Failed to load 30-day command stats")?;
    let since = (chrono::Utc::now().date_naive() - chrono::Duration::days(29))
        .format("%Y-%m-%d")
        .to_string();
    let recent_days: Vec<_> = tracker
        .get_all_days()
        .context("Failed to load 30-day daily stats")?
        .into_iter()
        .filter(|day| day.date >= since)
        .collect();
    let tokens_saved: usize = recent_days.iter().map(|day| day.saved_tokens).sum();
    let by_day: Vec<_> = recent_days
        .into_iter()
        .map(|day| EconomicsDay {
            date: day.date,
            dollars: dollars_saved(day.saved_tokens, price.input_price_per_mtok),
        })
        .collect();
    let total_dollars_saved = dollars_saved(tokens_saved, price.input_price_per_mtok);
    let by_command = commands
        .into_iter()
        .map(|(cmd, _runs, saved, _pct, _avg_ms)| EconomicsCommand {
            dollars: dollars_saved(saved, price.input_price_per_mtok),
            cmd,
            saved,
        })
        .collect();
    serde_json::to_string(&EconomicsView {
        tier: price.tier,
        period: "30d",
        input_price_per_mtok: price.input_price_per_mtok,
        output_price_per_mtok: price.output_price_per_mtok,
        tokens_saved,
        dollars_saved: total_dollars_saved,
        lifetime_tokens_saved: summary.total_saved,
        lifetime_dollars_saved: dollars_saved(summary.total_saved, price.input_price_per_mtok),
        average_daily_dollars_saved: total_dollars_saved / 30.0,
        by_command,
        by_day,
    })
    .context("Failed to serialise economics JSON")
}

#[derive(Serialize)]
struct EconomicsView {
    tier: &'static str,
    period: &'static str,
    input_price_per_mtok: f64,
    output_price_per_mtok: f64,
    tokens_saved: usize,
    dollars_saved: f64,
    lifetime_tokens_saved: usize,
    lifetime_dollars_saved: f64,
    average_daily_dollars_saved: f64,
    by_command: Vec<EconomicsCommand>,
    by_day: Vec<EconomicsDay>,
}

#[derive(Serialize)]
struct EconomicsCommand {
    cmd: String,
    saved: usize,
    dollars: f64,
}

#[derive(Serialize)]
struct EconomicsDay {
    date: String,
    dollars: f64,
}

/// `/api/by-day` — last 30 days of savings, ready for sparkline rendering.
///
/// We expose the full `DayStats` shape (not just `(date, saved)`) so the
/// frontend can render alternate views without another endpoint.
pub fn by_day() -> Result<String> {
    let tracker = Tracker::new().context("Failed to open tracking DB")?;
    let days: Vec<DayStats> = tracker
        .get_all_days()
        .context("Failed to load by-day stats")?;

    let envelope = ByDayEnvelope { days };
    serde_json::to_string(&envelope).context("Failed to serialise by-day JSON")
}

/// Envelope wrapper so future fields (e.g. release boundary markers) can be
/// added without breaking the v1 response shape.
#[derive(Serialize)]
struct ByDayEnvelope {
    days: Vec<DayStats>,
}

/// `/api/weak-filters` — tools leaking the most tokens. Sliced from the
/// latest release boundary by default (mirrors `gain --weak-filters`).
pub fn weak_filters() -> Result<String> {
    let tracker = Tracker::new().context("Failed to open tracking DB")?;
    let since = tracker
        .latest_boundary_timestamp()
        .context("Failed to read latest release boundary")?;
    let filters: Vec<WeakFilter> = tracker
        .get_weak_filters(None, since.as_deref())
        .context("Failed to load weak filters")?;
    let envelope = WeakFiltersEnvelope {
        since,
        weak_filters: filters,
    };
    serde_json::to_string(&envelope).context("Failed to serialise weak-filters JSON")
}

#[derive(Serialize)]
struct WeakFiltersEnvelope {
    /// Boundary timestamp the slice starts from (`None` ⇒ lifetime).
    since: Option<String>,
    weak_filters: Vec<WeakFilter>,
}

/// `/api/failures` — parse-failure rollup (recovery rate, top failing
/// commands, recent failures).
pub fn failures() -> Result<String> {
    let tracker = Tracker::new().context("Failed to open tracking DB")?;
    let f = tracker
        .get_parse_failure_summary()
        .context("Failed to load parse-failure summary")?;
    let view = FailuresView {
        total: f.total,
        recovery_rate: f.recovery_rate,
        top_commands: f.top_commands,
        recent: f
            .recent
            .into_iter()
            .map(|r| FailureRecordView {
                timestamp: r.timestamp,
                raw_command: r.raw_command,
                error_message: r.error_message,
                fallback_succeeded: r.fallback_succeeded,
            })
            .collect(),
    };
    serde_json::to_string(&view).context("Failed to serialise failures JSON")
}

#[derive(Serialize)]
struct FailuresView {
    total: usize,
    recovery_rate: f64,
    top_commands: Vec<(String, usize)>,
    recent: Vec<FailureRecordView>,
}

#[derive(Serialize)]
struct FailureRecordView {
    timestamp: String,
    raw_command: String,
    error_message: String,
    fallback_succeeded: bool,
}

/// `/api/boundaries` — full release-install history + the latest pointer.
pub fn boundaries() -> Result<String> {
    let tracker = Tracker::new().context("Failed to open tracking DB")?;
    let boundaries: Vec<BoundaryView> = tracker
        .all_release_boundaries()
        .context("Failed to load release boundaries")?
        .into_iter()
        .map(|(version, installed_at)| BoundaryView {
            version,
            installed_at,
        })
        .collect();
    let latest = boundaries.first().map(|b| b.installed_at.clone());
    let envelope = BoundariesEnvelope { latest, boundaries };
    serde_json::to_string(&envelope).context("Failed to serialise boundaries JSON")
}

#[derive(Serialize)]
struct BoundariesEnvelope {
    latest: Option<String>,
    boundaries: Vec<BoundaryView>,
}

#[derive(Serialize)]
struct BoundaryView {
    version: String,
    installed_at: String,
}

/// `/api/insights` — stub endpoint. Real logic ships with #158
/// (`gain --insights`). We return a stable empty envelope so the
/// dashboard frontend can render its "awaiting #158" placeholder
/// without special-casing a 404.
///
/// When #158 lands, replace the stub body with the real call —
/// the wire shape is already locked: `{insights: [...], status, message}`.
pub fn insights() -> Result<String> {
    let envelope = InsightsEnvelope {
        status: "pending",
        message: "Insights endpoint live; backing logic ships with #158 (gain --insights).",
        insights: Vec::new(),
    };
    serde_json::to_string(&envelope).context("Failed to serialise insights JSON")
}

#[derive(Serialize)]
struct InsightsEnvelope {
    status: &'static str,
    message: &'static str,
    insights: Vec<Insight>,
}

#[derive(Serialize)]
#[allow(dead_code)] // populated once #158 lands — kept here so the wire shape is the contract
struct Insight {
    kind: String,
    title: String,
    detail: String,
}

/// `/api/security/gate` — bounded Tirith downgrade summary.
pub fn security_gate() -> Result<String> {
    let records = crate::hooks::tirith_gate::read_recent_downgrades(RECENT_SECURITY_EVENTS)
        .into_iter()
        .filter_map(|line| serde_json::from_str::<Value>(&line).ok())
        .collect::<Vec<_>>();
    serde_json::to_string(&build_gate_security_view(&records))
        .context("Failed to serialise gate security JSON")
}

/// `/api/security/trust` — current Tirith grants and recent dashboard audit actions.
pub fn security_trust() -> Result<String> {
    let audit = super::trust::recent_audit()?;
    let (available, error, grants) = match super::trust::list_grants() {
        Ok(grants) => (true, None, grants),
        Err(error) => (false, Some(error.to_string()), Vec::new()),
    };
    serde_json::to_string(&serde_json::json!({
        "available": available,
        "error": error,
        "grants": grants,
        "recent_actions": audit,
    }))
    .context("Failed to serialise trust-manager JSON")
}

/// Add a rule-scoped Tirith trust grant after the caller's explicit confirmation.
pub fn add_security_trust(host: &str, scope: &str, rule_id: &str, confirmed: bool) -> Result<()> {
    if !confirmed {
        anyhow::bail!("explicit confirmation is required");
    }
    super::trust::add_grant(host, scope, rule_id)
}

/// Revoke one stable Tirith trust grant.
pub fn revoke_security_trust(id: &str) -> Result<()> {
    super::trust::revoke_grant(id)
}

pub fn supply_chain_config() -> Result<String> {
    super::supply_chain::get_config()
}

pub fn supply_chain_defaults() -> Result<String> {
    super::supply_chain::get_defaults()
}

pub fn supply_chain_preview(request: super::supply_chain::ConfigWriteRequest) -> Result<String> {
    super::supply_chain::preview_config(request)
}

pub fn supply_chain_update(request: super::supply_chain::ConfigWriteRequest) -> Result<()> {
    super::supply_chain::put_config(request)
}

pub fn supply_chain_suggestions() -> Result<String> {
    super::supply_chain::get_suggestions()
}

pub fn supply_chain_add_override(request: super::supply_chain::OverrideRequest) -> Result<()> {
    super::supply_chain::add_override(request)
}

pub fn supply_chain_delete_override(id: &str, confirmed: bool) -> Result<()> {
    super::supply_chain::delete_override(id, confirmed)
}

pub fn supply_chain_actions() -> Result<String> {
    super::supply_chain::get_actions()
}

/// `/api/security/supply-chain` — bounded supply-chain event summary.
pub fn security_supply_chain() -> Result<String> {
    let records = read_supply_chain_events(RECENT_SECURITY_EVENTS)?;
    serde_json::to_string(&build_supply_chain_view(&records))
        .context("Failed to serialise supply-chain security JSON")
}

/// `/api/installs` — bounded, project-scoped pre-install decision history.
pub fn installs(project: Option<&str>, limit: usize) -> Result<String> {
    let tracker = Tracker::new().context("Failed to open tracking DB")?;
    backfill_install_ledger(&tracker)?;
    let limit = limit.min(MAX_INSTALL_ROWS);
    let (total_attempts, blocked_attempts) = tracker
        .get_install_attempt_counts(project)
        .context("Failed to count install attempts")?;
    let attempts = tracker
        .get_install_attempts(project, limit)
        .context("Failed to load install attempts")?;
    let projects = tracker
        .get_install_projects()
        .context("Failed to load install projects")?;
    let view = build_installs_view(
        project,
        total_attempts,
        blocked_attempts,
        limit,
        projects,
        attempts,
    );
    serde_json::to_string(&view).context("Failed to serialise install ledger JSON")
}

fn backfill_install_ledger(tracker: &Tracker) -> Result<()> {
    if tracker
        .install_ledger_backfilled()
        .context("Failed to inspect install ledger backfill state")?
    {
        return Ok(());
    }

    let records = read_supply_chain_backfill()?;
    let attempts = records
        .iter()
        .flat_map(crate::hooks::supply_chain_gate::install_attempt_records_from_log)
        .collect::<Vec<_>>();
    tracker
        .record_install_attempts(&attempts)
        .context("Failed to import supply-chain history into install ledger")?;
    tracker
        .mark_install_ledger_backfilled()
        .context("Failed to mark install ledger backfill complete")?;
    Ok(())
}

fn read_supply_chain_backfill() -> Result<Vec<Value>> {
    let data_dir = dirs::data_local_dir().context("Cannot determine local data directory")?;
    let path = data_dir
        .join(crate::core::constants::RTK_DATA_DIR)
        .join("supply_chain.jsonl");
    match read_jsonl_tail(&path, usize::MAX, SUPPLY_CHAIN_BACKFILL_BYTES) {
        Ok(records) => Ok(records),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error).with_context(|| "Failed to backfill supply-chain event log"),
    }
}

#[derive(Serialize)]
struct InstallsView {
    selected_project: Option<String>,
    total_attempts: usize,
    blocked_attempts: usize,
    block_rate_pct: Option<f64>,
    limit: usize,
    projects: Vec<InstallProjectSummary>,
    attempts: Vec<InstallAttemptView>,
}

#[derive(Serialize)]
struct InstallAttemptView {
    ts: String,
    project_path: Option<String>,
    ecosystem: &'static str,
    package: String,
    version_spec: Option<String>,
    resolved_version: Option<String>,
    verdict: &'static str,
    finding_ids: Vec<String>,
}

fn build_installs_view(
    project: Option<&str>,
    total_attempts: usize,
    blocked_attempts: usize,
    limit: usize,
    projects: Vec<InstallProjectSummary>,
    attempts: Vec<InstallAttemptRecord>,
) -> InstallsView {
    let attempts = attempts
        .into_iter()
        .map(|attempt| InstallAttemptView {
            ts: safe_timestamp(Some(&attempt.ts)),
            project_path: (!attempt.project_path.is_empty()).then_some(attempt.project_path),
            ecosystem: safe_ecosystem(&attempt.ecosystem),
            package: safe_package(&attempt.package).unwrap_or_else(|| "<filtered>".to_string()),
            version_spec: safe_version_spec(attempt.version_spec),
            resolved_version: safe_version_spec(attempt.resolved_version),
            verdict: match attempt.verdict.as_str() {
                "allow" => "allow",
                "block" => "block",
                "skip" => "skip",
                "ask" => "ask",
                "unavailable" => "unavailable",
                _ => "other",
            },
            finding_ids: safe_finding_ids(&attempt.finding_ids),
        })
        .collect();
    InstallsView {
        selected_project: project.map(str::to_string),
        total_attempts,
        blocked_attempts,
        block_rate_pct: (total_attempts > 0)
            .then_some(blocked_attempts as f64 * 100.0 / total_attempts as f64),
        limit,
        projects,
        attempts,
    }
}

fn safe_version_spec(value: Option<String>) -> Option<String> {
    value
        .filter(|value| {
            value.len() <= 128
                && !value.chars().any(char::is_control)
                && !value.contains("://")
                && !value.contains('/')
                && !value.contains('\\')
        })
        .map(|value| crate::core::secret_redact::redact(&value).into_owned())
}

fn safe_finding_ids(value: &str) -> Vec<String> {
    value
        .split(',')
        .filter(|id| {
            (id.starts_with("GHSA-") || id.starts_with("PYSEC-"))
                && id.len() <= 80
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'-')
        })
        .map(str::to_string)
        .collect()
}

#[derive(Serialize)]
struct SecurityCount {
    name: String,
    count: usize,
}

#[derive(Serialize)]
struct GateEventView {
    timestamp: String,
    reason: &'static str,
    action: &'static str,
    rule_ids: Vec<String>,
    trust_suggestions: Vec<TrustSuggestion>,
}

#[derive(Serialize)]
struct TrustSuggestion {
    host: String,
    rule_id: String,
}

#[derive(Serialize)]
struct GateSecurityView {
    total_events: usize,
    block_count: usize,
    block_rate_pct: Option<f64>,
    by_action: Vec<SecurityCount>,
    by_rule_id: Vec<SecurityCount>,
    recent: Vec<GateEventView>,
}

fn build_gate_security_view(records: &[Value]) -> GateSecurityView {
    let mut actions = BTreeMap::<String, usize>::new();
    let mut rules = BTreeMap::<String, usize>::new();
    let mut recent = Vec::with_capacity(records.len());
    let mut block_count = 0usize;

    for record in records {
        let tirith = record.get("tirith").unwrap_or(&Value::Null);
        let action = safe_action(tirith.get("action").and_then(Value::as_str));
        *actions.entry(action.to_string()).or_default() += 1;
        if action == "block" {
            block_count += 1;
        }

        let rule_ids = tirith
            .get("findings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|finding| finding.get("rule_id").and_then(Value::as_str))
            .map(safe_identifier)
            .collect::<BTreeSet<_>>();
        for rule_id in &rule_ids {
            *rules.entry(rule_id.clone()).or_default() += 1;
        }
        recent.push(GateEventView {
            timestamp: safe_timestamp(record.get("ts").and_then(Value::as_str)),
            reason: match record.get("reason").and_then(Value::as_str) {
                Some("tirith_block") => "tirith_block",
                _ => "other",
            },
            action,
            rule_ids: rule_ids.into_iter().collect(),
            trust_suggestions: if action == "block"
                && record.get("reason").and_then(Value::as_str) == Some("tirith_block")
            {
                record
                    .get("tirith")
                    .and_then(|value| serde_json::to_string(value).ok())
                    .map(|json| crate::hooks::tirith_gate::trust_targets(&json))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(host, rule_id)| TrustSuggestion { host, rule_id })
                    .collect()
            } else {
                Vec::new()
            },
        });
    }

    let total_events = records.len();
    recent.reverse();
    GateSecurityView {
        total_events,
        block_count,
        block_rate_pct: (total_events > 0)
            .then_some(block_count as f64 * 100.0 / total_events as f64),
        by_action: counts_to_vec(actions),
        by_rule_id: counts_to_vec(rules),
        recent,
    }
}

#[derive(Serialize)]
struct VerdictCounts {
    allow: usize,
    block: usize,
    skip: usize,
    ask: usize,
    unavailable: usize,
}

#[derive(Serialize)]
struct PackageCount {
    package: String,
    ecosystem: &'static str,
    count: usize,
}

#[derive(Serialize)]
struct BlockedPackage {
    package: String,
    ecosystem: &'static str,
}

#[derive(Serialize)]
struct SupplyBlockView {
    timestamp: String,
    packages: Vec<BlockedPackage>,
}

#[derive(Serialize)]
struct SupplyChainView {
    total_events: usize,
    block_rate_pct: Option<f64>,
    routine_skips_logged: bool,
    counts: VerdictCounts,
    top_blocked_packages: Vec<PackageCount>,
    recent_blocks: Vec<SupplyBlockView>,
}

fn build_supply_chain_view(records: &[Value]) -> SupplyChainView {
    let mut counts = VerdictCounts {
        allow: 0,
        block: 0,
        skip: 0,
        ask: 0,
        unavailable: 0,
    };
    let mut packages = BTreeMap::<(&'static str, String), usize>::new();
    let mut recent_blocks = Vec::new();

    for record in records {
        let verdict = record.get("verdict").and_then(Value::as_str).unwrap_or("");
        match verdict {
            "allow" => counts.allow += 1,
            "block" => counts.block += 1,
            "skip" => counts.skip += 1,
            "ask" => counts.ask += 1,
            "unavailable" => counts.unavailable += 1,
            _ => continue,
        }
        if verdict != "block" {
            continue;
        }

        let blocked = record
            .get("findings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|finding| {
                let package = safe_package(finding.get("package")?.as_str()?)?;
                let ecosystem = safe_ecosystem(
                    finding
                        .get("ecosystem")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown"),
                );
                Some((ecosystem, package))
            })
            .collect::<BTreeSet<_>>();
        for item in &blocked {
            *packages.entry((item.0, item.1.clone())).or_default() += 1;
        }
        recent_blocks.push(SupplyBlockView {
            timestamp: safe_timestamp(record.get("ts").and_then(Value::as_str)),
            packages: blocked
                .into_iter()
                .map(|(ecosystem, package)| BlockedPackage { package, ecosystem })
                .collect(),
        });
    }

    let total_events = counts.allow + counts.block + counts.skip + counts.ask + counts.unavailable;
    recent_blocks.reverse();
    let mut top_blocked_packages = packages
        .into_iter()
        .map(|((ecosystem, package), count)| PackageCount {
            package,
            ecosystem,
            count,
        })
        .collect::<Vec<_>>();
    top_blocked_packages.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.ecosystem.cmp(b.ecosystem))
            .then_with(|| a.package.cmp(&b.package))
    });
    top_blocked_packages.truncate(10);

    SupplyChainView {
        total_events,
        block_rate_pct: (total_events > 0)
            .then_some(counts.block as f64 * 100.0 / total_events as f64),
        routine_skips_logged: false,
        counts,
        top_blocked_packages,
        recent_blocks,
    }
}

fn counts_to_vec(counts: BTreeMap<String, usize>) -> Vec<SecurityCount> {
    let mut values = counts
        .into_iter()
        .map(|(name, count)| SecurityCount { name, count })
        .collect::<Vec<_>>();
    values.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    values
}

fn safe_action(value: Option<&str>) -> &'static str {
    match value {
        Some("allow") => "allow",
        Some("block") => "block",
        Some("ask") => "ask",
        _ => "other",
    }
}

fn safe_identifier(value: &str) -> String {
    if !value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        value.to_string()
    } else {
        "other".to_string()
    }
}

fn safe_timestamp(value: Option<&str>) -> String {
    value
        .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
        .map(|timestamp| timestamp.to_rfc3339())
        .unwrap_or_else(|| "unknown".to_string())
}

fn safe_package(value: &str) -> Option<String> {
    if value.is_empty()
        || value.len() > 128
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
        || value.starts_with('/')
        || value.contains('\\')
        || value.contains("://")
        || value
            .split('/')
            .any(|segment| segment == "." || segment == "..")
        || (value.contains('/') && !value.starts_with('@'))
    {
        return None;
    }
    Some(crate::core::secret_redact::redact(value).into_owned())
}

fn safe_ecosystem(value: &str) -> &'static str {
    match value.to_ascii_lowercase().as_str() {
        "npm" => "npm",
        "pypi" => "pypi",
        "cargo" => "cargo",
        "gem" | "rubygems" => "rubygems",
        _ => "other",
    }
}

fn read_supply_chain_events(limit: usize) -> Result<Vec<Value>> {
    let data_dir = dirs::data_local_dir().context("Cannot determine local data directory")?;
    let path = data_dir
        .join(crate::core::constants::RTK_DATA_DIR)
        .join("supply_chain.jsonl");
    match read_jsonl_tail(&path, limit, SUPPLY_CHAIN_TAIL_BYTES) {
        Ok(records) => Ok(records),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error).with_context(|| "Failed to read supply-chain event log"),
    }
}

fn read_jsonl_tail(path: &Path, limit: usize, max_bytes: u64) -> std::io::Result<Vec<Value>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "supply-chain event log is not a regular file",
        ));
    }
    let size = file.metadata()?.len();
    let start = size.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::with_capacity(max_bytes as usize);
    file.take(max_bytes).read_to_end(&mut bytes)?;
    if start > 0 {
        if let Some(first_newline) = bytes.iter().position(|byte| *byte == b'\n') {
            bytes.drain(..=first_newline);
        } else {
            return Ok(Vec::new());
        }
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut records = text
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
        .collect::<Vec<_>>();
    let start = records.len().saturating_sub(limit);
    Ok(records.drain(start..).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_returns_valid_json_even_with_empty_db() {
        // Don't crash on a fresh install with zero recorded commands.
        // (Real DB read — assumes the tracker can be constructed in test env.)
        let result = summary();
        if let Ok(body) = result {
            let parsed: serde_json::Value =
                serde_json::from_str(&body).expect("summary must be valid JSON");
            assert!(parsed.is_object(), "summary must be a JSON object");
            assert!(
                parsed.get("total_commands").is_some(),
                "summary must include total_commands"
            );
        }
        // If `Tracker::new()` failed (no $HOME, sandboxed CI), that's fine —
        // the production path returns a proper anyhow error and the server
        // surfaces it as a 500 with a JSON error body.
    }

    #[test]
    fn by_day_envelope_shape() {
        let result = by_day();
        if let Ok(body) = result {
            let parsed: serde_json::Value =
                serde_json::from_str(&body).expect("by-day must be valid JSON");
            assert!(parsed.get("days").is_some(), "envelope must expose 'days'");
            assert!(parsed["days"].is_array(), "'days' must be a JSON array");
        }
    }

    #[test]
    fn weak_filters_envelope_shape() {
        if let Ok(body) = weak_filters() {
            let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
            assert!(parsed["weak_filters"].is_array());
            // `since` may be null on a fresh DB — both shapes are valid.
            assert!(parsed.get("since").is_some());
        }
    }

    #[test]
    fn failures_envelope_shape() {
        if let Ok(body) = failures() {
            let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
            assert!(parsed.get("total").is_some());
            assert!(parsed.get("recovery_rate").is_some());
            assert!(parsed["top_commands"].is_array());
            assert!(parsed["recent"].is_array());
        }
    }

    #[test]
    fn boundaries_envelope_shape() {
        if let Ok(body) = boundaries() {
            let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
            assert!(parsed["boundaries"].is_array());
            // `latest` mirrors boundaries[0].installed_at — assert that
            // when both exist they agree.
            if let Some(first) = parsed["boundaries"].get(0) {
                assert_eq!(parsed["latest"], first["installed_at"]);
            }
        }
    }

    #[test]
    fn insights_stub_shape_is_locked() {
        // The wire contract must stay stable until #158 wires real data
        // through. The frontend reads {status, message, insights[]}.
        let body = insights().expect("stub must always succeed");
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
        assert_eq!(parsed["status"], "pending");
        assert!(parsed["message"].is_string());
        assert!(parsed["insights"].is_array());
        assert_eq!(parsed["insights"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn gate_security_summary_counts_actions_and_safe_rule_ids_only() {
        let records = vec![
            serde_json::json!({
                "ts": "2026-11-16T00:00:00Z",
                "reason": "tirith_block",
                "cmd": "SECRET_COMMAND",
                "tirith": {
                    "action": "block",
                    "findings": [
                        {"rule_id": "pipe_to_interpreter", "evidence": [{"raw": "SECRET_URL"}]},
                        {"rule_id": "injected\nvalue", "evidence": [{"raw": "SECRET_URL"}]}
                    ]
                }
            }),
            serde_json::json!({
                "ts": "2026-11-16T00:01:00Z",
                "reason": "unexpected",
                "cmd": "OTHER_SECRET",
                "tirith": {"action": "allow", "findings": []}
            }),
        ];
        let view = build_gate_security_view(&records);
        let json = serde_json::to_string(&view).unwrap();
        assert_eq!(view.total_events, 2);
        assert_eq!(view.block_count, 1);
        assert_eq!(view.block_rate_pct, Some(50.0));
        assert_eq!(view.by_action[0].name, "allow");
        assert_eq!(view.by_rule_id[0].name, "other");
        assert_eq!(view.recent[0].timestamp, "2026-11-16T00:01:00+00:00");
        assert!(!json.contains("SECRET"));
        assert!(!json.contains("injected"));
    }

    #[test]
    fn supply_chain_summary_counts_verdicts_and_deduplicates_blocked_packages() {
        let records = vec![
            serde_json::json!({
                "ts": "2026-11-16T00:00:00Z",
                "verdict": "block",
                "cmd": "SECRET_COMMAND",
                "findings": [
                    {"package": "@scope/pkg", "ecosystem": "npm", "reason": {"summary": "SECRET"}},
                    {"package": "@scope/pkg", "ecosystem": "npm", "reason": {"summary": "SECRET"}},
                    {"package": "/private/path", "ecosystem": "pypi"}
                ]
            }),
            serde_json::json!({
                "ts": "2026-11-16T00:01:00Z",
                "verdict": "allow",
                "cmd": "OTHER_SECRET",
                "findings": []
            }),
            serde_json::json!({
                "ts": "2026-11-16T00:02:00Z",
                "verdict": "skip",
                "findings": []
            }),
        ];
        let view = build_supply_chain_view(&records);
        let json = serde_json::to_string(&view).unwrap();
        assert_eq!(view.total_events, 3);
        assert_eq!(view.counts.block, 1);
        assert_eq!(view.counts.allow, 1);
        assert_eq!(view.counts.skip, 1);
        assert_eq!(view.block_rate_pct, Some(100.0 / 3.0));
        assert!(!view.routine_skips_logged);
        assert_eq!(view.top_blocked_packages.len(), 1);
        assert_eq!(view.top_blocked_packages[0].package, "@scope/pkg");
        assert_eq!(view.top_blocked_packages[0].count, 1);
        assert_eq!(view.recent_blocks[0].timestamp, "2026-11-16T00:00:00+00:00");
        assert!(!json.contains("SECRET"));
        assert!(!json.contains("/private/path"));
    }

    #[test]
    fn supply_chain_log_reader_caps_tail_and_skips_partial_or_malformed_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("supply_chain.jsonl");
        std::fs::write(&path, "{\"id\":1}\nmalformed\n{\"id\":2}\n{\"id\":3}\n").unwrap();

        let records = read_jsonl_tail(&path, 2, 1024).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["id"], 2);
        assert_eq!(records[1]["id"], 3);

        let records = read_jsonl_tail(&path, 10, 16).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["id"], 3);
    }

    #[test]
    fn install_view_exposes_decision_metadata_but_not_raw_commands() {
        let view = build_installs_view(
            Some("/repo/project"),
            2,
            1,
            100,
            vec![InstallProjectSummary {
                project_path: "/repo/project".into(),
                total_attempts: 2,
                blocked_attempts: 1,
            }],
            vec![InstallAttemptRecord {
                ts: "2026-11-16T00:00:00Z".into(),
                project_path: "/repo/project".into(),
                ecosystem: "npm".into(),
                package: "@scope/pkg".into(),
                version_spec: Some("^1.2.0".into()),
                resolved_version: None,
                verdict: "block".into(),
                finding_ids: "GHSA-1234-5678-90AB".into(),
                raw_command: "DO_NOT_RETURN_THIS_COMMAND".into(),
            }],
        );
        let json = serde_json::to_string(&view).unwrap();
        assert_eq!(view.total_attempts, 2);
        assert_eq!(view.block_rate_pct, Some(50.0));
        assert_eq!(view.attempts[0].finding_ids, ["GHSA-1234-5678-90AB"]);
        assert!(!json.contains("DO_NOT_RETURN_THIS_COMMAND"));
    }
}
