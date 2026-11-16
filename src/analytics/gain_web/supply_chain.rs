//! Validated, audited dashboard operations for the supply-chain gate.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};

const ACTIONS_FILE: &str = "supply_chain_actions.jsonl";
const ACTIONS_MAX_BYTES: u64 = 1024 * 1024;
const SUGGESTION_DAYS: i64 = 7;
const MAX_SUGGESTIONS: usize = 100;

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct ActionEntry {
    timestamp: String,
    action: String,
    payload: Value,
    who: String,
    result: String,
    #[serde(default)]
    after_revision: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfigWriteRequest {
    pub config: crate::hooks::supply_chain_gate::DashboardConfig,
    pub expected_revision: String,
    #[serde(default)]
    pub confirmed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OverrideRequest {
    pub kind: String,
    pub glob: String,
    #[serde(default)]
    pub confirmed: bool,
}

pub(super) fn get_config() -> Result<String> {
    let (config, raw_toml, revision) = crate::hooks::supply_chain_gate::dashboard_config()?;
    let actions = observe_external_edit(&revision)?;
    let overrides = override_rows(&config, &actions)?;
    serde_json::to_string(&json!({
        "config": config,
        "raw_toml": raw_toml,
        "revision": revision,
        "overrides": overrides,
    }))
    .context("Failed to serialise supply-chain config")
}

pub(super) fn get_defaults() -> Result<String> {
    serde_json::to_string(&crate::hooks::supply_chain_gate::DashboardConfig::defaults())
        .context("Failed to serialise supply-chain defaults")
}

pub(super) fn preview_config(request: ConfigWriteRequest) -> Result<String> {
    let (current, raw_toml, revision) = crate::hooks::supply_chain_gate::dashboard_config()?;
    ensure_revision(&revision, &request.expected_revision)?;
    let mut next = request.config;
    next.validate()
        .map_err(|error| anyhow::anyhow!("client-invalid: {error}"))?;
    let next_toml = toml::to_string_pretty(&next)?;
    let blast_radius = confirmation_reasons(&current, &next);
    serde_json::to_string(&json!({
        "diff": config_diff(&raw_toml, &next_toml),
        "raw_toml": next_toml,
        "revision": revision,
        "requires_confirmation": !blast_radius.is_empty(),
        "blast_radius": blast_radius,
    }))
    .context("Failed to serialise supply-chain config preview")
}

pub(super) fn put_config(request: ConfigWriteRequest) -> Result<()> {
    let (current, old_toml, revision) = crate::hooks::supply_chain_gate::dashboard_config()?;
    ensure_revision(&revision, &request.expected_revision)?;
    let mut next = request.config;
    next.validate()
        .map_err(|error| anyhow::anyhow!("client-invalid: {error}"))?;
    let weakens = requires_confirmation(&current, &next);
    if weakens && !request.confirmed {
        bail!("client-invalid: explicit confirmation is required for changes that weaken the gate");
    }
    let next_toml = toml::to_string_pretty(&next)?;
    let next_revision = revision_for(&next_toml);
    let payload = json!({
        "before": current,
        "after": next,
        "before_revision": revision,
        "after_revision": next_revision,
        "diff": config_diff(&old_toml, &next_toml),
    });
    save_config("config_changed", next, &revision, payload, next_revision)
}

pub(super) fn get_suggestions() -> Result<String> {
    let since = (chrono::Utc::now() - chrono::Duration::days(SUGGESTION_DAYS))
        .format("%Y-%m-%dT%H:%M:%S")
        .to_string();
    let tracker =
        crate::core::tracking::Tracker::new().context("Failed to open install-attempt ledger")?;
    let packages = tracker
        .get_recent_blocked_packages(&since, MAX_SUGGESTIONS)
        .context("Failed to load recent blocked packages")?;
    let (config, _, _) = crate::hooks::supply_chain_gate::dashboard_config()?;
    let actions = read_actions()?;
    let suggestions = packages
        .into_iter()
        .map(|package| {
            let already_allowed = crate::hooks::supply_chain_gate::matches_override_pattern(
                &package.package,
                &config.overrides.always_allow,
            );
            let already_denied = crate::hooks::supply_chain_gate::matches_override_pattern(
                &package.package,
                &config.overrides.always_deny,
            );
            json!({
                "ecosystem": package.ecosystem,
                "package": package.package,
                "blocked_attempts": package.blocked_attempts,
                "last_blocked_at": package.last_blocked_at,
                "already_allowed": already_allowed,
                "already_denied": already_denied,
            })
        })
        .collect::<Vec<_>>();
    let actions = actions.into_iter().rev().take(50).collect::<Vec<_>>();
    serde_json::to_string(&json!({
        "days": SUGGESTION_DAYS,
        "suggestions": suggestions,
        "recent_actions": actions,
    }))
    .context("Failed to serialise supply-chain suggestions")
}

pub(super) fn add_override(request: OverrideRequest) -> Result<()> {
    if !matches!(request.kind.as_str(), "allow" | "deny") {
        bail!("client-invalid: override kind must be allow or deny");
    }
    if !crate::hooks::supply_chain_gate::valid_override_pattern(&request.glob) {
        bail!("client-invalid: invalid override glob");
    }
    if request.kind == "allow" && !request.confirmed {
        bail!("client-invalid: explicit confirmation is required to add an always_allow pattern");
    }

    let (mut config, old_toml, revision) = crate::hooks::supply_chain_gate::dashboard_config()?;
    let before = config.clone();
    let patterns = if request.kind == "allow" {
        &mut config.overrides.always_allow
    } else {
        &mut config.overrides.always_deny
    };
    if patterns.contains(&request.glob) {
        bail!("client-invalid: override already exists");
    }
    patterns.push(request.glob.clone());
    config
        .validate()
        .map_err(|error| anyhow::anyhow!("client-invalid: {error}"))?;

    let new_toml = toml::to_string_pretty(&config)?;
    let after_revision = revision_for(&new_toml);
    let payload = json!({
        "kind": request.kind,
        "glob": request.glob,
        "before": before,
        "after": config,
        "before_toml": old_toml,
        "after_toml": new_toml,
        "before_revision": revision,
        "after_revision": after_revision,
    });
    save_config("override_added", config, &revision, payload, after_revision)
}

pub(super) fn delete_override(id: &str, confirmed: bool) -> Result<()> {
    let (kind, pattern) =
        decode_override_id(id).map_err(|error| anyhow::anyhow!("client-invalid: {error}"))?;
    let (mut config, old_toml, revision) = crate::hooks::supply_chain_gate::dashboard_config()?;
    let before = config.clone();
    let patterns = if kind == "allow" {
        &mut config.overrides.always_allow
    } else {
        &mut config.overrides.always_deny
    };
    let Some(index) = patterns.iter().position(|existing| existing == &pattern) else {
        bail!("client-conflict: override no longer exists; refresh and try again");
    };
    if kind == "deny" && !confirmed {
        bail!("client-invalid: explicit confirmation is required to remove an always_deny pattern");
    }
    patterns.remove(index);
    config
        .validate()
        .map_err(|error| anyhow::anyhow!("client-invalid: {error}"))?;
    let new_toml = toml::to_string_pretty(&config)?;
    let after_revision = revision_for(&new_toml);
    let payload = json!({
        "kind": kind,
        "glob": pattern,
        "before": before,
        "after": config,
        "before_toml": old_toml,
        "after_toml": new_toml,
        "before_revision": revision,
        "after_revision": after_revision,
    });
    save_config(
        "override_removed",
        config,
        &revision,
        payload,
        after_revision,
    )
}

pub(super) fn get_actions() -> Result<String> {
    let actions = observe_external_edit(&crate::hooks::supply_chain_gate::dashboard_config()?.2)?;
    serde_json::to_string(&json!({ "actions": actions.into_iter().rev().collect::<Vec<_>>() }))
        .context("Failed to serialise supply-chain audit log")
}

fn save_config(
    action: &str,
    config: crate::hooks::supply_chain_gate::DashboardConfig,
    expected_revision: &str,
    payload: Value,
    after_revision: String,
) -> Result<()> {
    append_action(
        action,
        payload.clone(),
        "requested",
        Some(after_revision.clone()),
    )?;
    match crate::hooks::supply_chain_gate::write_dashboard_config(config, expected_revision) {
        Ok(_) => append_action(action, payload, "succeeded", Some(after_revision)),
        Err(error) => {
            append_action(action, payload, "failed", Some(after_revision))?;
            Err(error)
        }
    }
}

fn ensure_revision(actual: &str, expected: &str) -> Result<()> {
    if actual != expected {
        bail!("client-conflict: supply-chain config changed since it was loaded; refresh and review again");
    }
    Ok(())
}

pub(super) fn client_error_status(error: &anyhow::Error) -> Option<u16> {
    let message = error.to_string();
    if message.starts_with("client-invalid: ") {
        Some(400)
    } else if message.starts_with("client-conflict: ") {
        Some(409)
    } else {
        None
    }
}

fn requires_confirmation(
    old: &crate::hooks::supply_chain_gate::DashboardConfig,
    new: &crate::hooks::supply_chain_gate::DashboardConfig,
) -> bool {
    !confirmation_reasons(old, new).is_empty()
}

fn confirmation_reasons(
    old: &crate::hooks::supply_chain_gate::DashboardConfig,
    new: &crate::hooks::supply_chain_gate::DashboardConfig,
) -> Vec<String> {
    let severity_rank = |value: &str| match value {
        "LOW" => 0,
        "MEDIUM" => 1,
        "HIGH" => 2,
        "CRITICAL" => 3,
        _ => 2,
    };
    let mut reasons = Vec::new();
    if old.supply_chain.enabled && !new.supply_chain.enabled {
        reasons.push("This disables supply-chain checks for installs.".into());
    }
    for (name, before, after) in [("npm", &old.npm, &new.npm), ("PyPI", &old.pypi, &new.pypi)] {
        if after.cooldown_days < before.cooldown_days {
            reasons.push(format!(
                "{name} cooldown decreases from {} to {} days, allowing newer releases sooner.",
                before.cooldown_days, after.cooldown_days
            ));
        }
        if severity_rank(&after.block_severity) > severity_rank(&before.block_severity) {
            reasons.push(format!(
                "{name} minimum blocking severity increases from {} to {}, so fewer vulnerabilities block.",
                before.block_severity, after.block_severity
            ));
        }
        if !before.allow_editable && after.allow_editable {
            reasons.push(format!(
                "{name} editable/path installs will bypass the registry release checks."
            ));
        }
    }
    for pattern in &new.overrides.always_allow {
        if !old.overrides.always_allow.contains(pattern) {
            reasons.push(format!(
                "Every version of {pattern} will be allowed, regardless of release age or vulnerability findings."
            ));
        }
    }
    for pattern in &old.overrides.always_deny {
        if !new.overrides.always_deny.contains(pattern) {
            reasons.push(format!(
                "The always-deny rule for {pattern} will be removed."
            ));
        }
    }
    reasons
}

fn override_rows(
    config: &crate::hooks::supply_chain_gate::DashboardConfig,
    actions: &[ActionEntry],
) -> Result<Vec<Value>> {
    let since = (chrono::Utc::now() - chrono::Duration::days(SUGGESTION_DAYS))
        .format("%Y-%m-%dT%H:%M:%S")
        .to_string();
    let tracker =
        crate::core::tracking::Tracker::new().context("Failed to open install-attempt ledger")?;
    let mut rows = Vec::new();
    for (kind, patterns) in [
        ("allow", &config.overrides.always_allow),
        ("deny", &config.overrides.always_deny),
    ] {
        for pattern in patterns {
            let blocked_attempts = tracker.get_recent_blocked_count_for_pattern(pattern, &since)?;
            let added_at = actions
                .iter()
                .filter(|action| {
                    action.action == "override_added"
                        && action.payload.get("kind").and_then(Value::as_str) == Some(kind)
                        && action.payload.get("glob").and_then(Value::as_str)
                            == Some(pattern.as_str())
                        && action.result == "succeeded"
                })
                .map(|action| action.timestamp.clone())
                .last();
            rows.push(json!({
                "id": encode_override_id(kind, pattern),
                "kind": kind,
                "pattern": pattern,
                "added_at": added_at,
                "blocked_attempts_7d": blocked_attempts,
            }));
        }
    }
    Ok(rows)
}

fn encode_override_id(kind: &str, pattern: &str) -> String {
    let prefix = if kind == "allow" { "a" } else { "d" };
    let mut id = String::with_capacity(pattern.len() * 2 + 1);
    id.push_str(prefix);
    for byte in pattern.as_bytes() {
        id.push_str(&format!("{byte:02x}"));
    }
    id
}

fn decode_override_id(id: &str) -> Result<(&'static str, String)> {
    let (kind, encoded) = match id.split_at_checked(1) {
        Some(("a", encoded)) => ("allow", encoded),
        Some(("d", encoded)) => ("deny", encoded),
        _ => bail!("invalid override id"),
    };
    if encoded.is_empty() || encoded.len() % 2 != 0 || encoded.len() > 512 {
        bail!("invalid override id");
    }
    let mut bytes = Vec::with_capacity(encoded.len() / 2);
    for pair in encoded.as_bytes().chunks_exact(2) {
        let hex = std::str::from_utf8(pair)?;
        bytes.push(u8::from_str_radix(hex, 16).context("invalid override id")?);
    }
    let pattern = String::from_utf8(bytes).context("invalid override id")?;
    if !crate::hooks::supply_chain_gate::valid_override_pattern(&pattern) {
        bail!("invalid override id");
    }
    Ok((kind, pattern))
}

fn config_diff(old: &str, new: &str) -> String {
    let old_lines = old.lines().collect::<Vec<_>>();
    let new_lines = new.lines().collect::<Vec<_>>();
    let prefix = old_lines
        .iter()
        .zip(&new_lines)
        .take_while(|(left, right)| left == right)
        .count();
    let suffix = old_lines[prefix..]
        .iter()
        .rev()
        .zip(new_lines[prefix..].iter().rev())
        .take_while(|(left, right)| left == right)
        .count();
    let start = prefix.saturating_sub(3);
    let old_end = old_lines.len().saturating_sub(suffix);
    let new_end = new_lines.len().saturating_sub(suffix);
    let mut diff = String::from("--- supply-chain.toml\n+++ supply-chain.toml\n");
    for line in &old_lines[start..prefix] {
        diff.push_str(" ");
        diff.push_str(line);
        diff.push('\n');
    }
    for line in &old_lines[prefix..old_end] {
        diff.push('-');
        diff.push_str(line);
        diff.push('\n');
    }
    for line in &new_lines[prefix..new_end] {
        diff.push('+');
        diff.push_str(line);
        diff.push('\n');
    }
    for line in new_lines.iter().skip(new_end).take(3.min(suffix)) {
        diff.push(' ');
        diff.push_str(line);
        diff.push('\n');
    }
    if prefix == old_lines.len() && prefix == new_lines.len() {
        diff.push_str(" (no changes)\n");
    }
    diff
}

fn revision_for(raw: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    raw.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

fn observe_external_edit(revision: &str) -> Result<Vec<ActionEntry>> {
    let mut actions = read_actions()?;
    if let Some(last_revision) = actions
        .iter()
        .rev()
        .find(|action| matches!(action.result.as_str(), "succeeded" | "observed"))
        .and_then(|action| action.after_revision.as_deref())
    {
        if last_revision != revision {
            append_action_as(
                "external_config_change",
                json!({ "observed_revision": revision }),
                "observed",
                Some(revision.to_owned()),
                "external (source unknown)",
            )?;
            actions = read_actions()?;
        }
    }
    Ok(actions)
}

fn read_actions() -> Result<Vec<ActionEntry>> {
    let path = actions_path()?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("Failed to read supply-chain action log"),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("supply-chain action log is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.uid() != unsafe { libc::geteuid() } {
            bail!("supply-chain action log is not owned by the current user");
        }
        if metadata.mode() & 0o777 != 0o600 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    let len = metadata.len();
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(len.saturating_sub(ACTIONS_MAX_BYTES)))?;
    let mut bytes = Vec::new();
    file.take(ACTIONS_MAX_BYTES).read_to_end(&mut bytes)?;
    if len > ACTIONS_MAX_BYTES {
        if let Some(newline) = bytes.iter().position(|byte| *byte == b'\n') {
            bytes.drain(..=newline);
        }
    }
    let mut actions = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .filter_map(|line| serde_json::from_slice::<ActionEntry>(line).ok())
        .collect::<Vec<_>>();
    let start = actions.len().saturating_sub(50);
    Ok(actions.drain(start..).collect())
}

fn append_action(
    action: &str,
    payload: Value,
    result: &str,
    after_revision: Option<String>,
) -> Result<()> {
    append_action_as(action, payload, result, after_revision, "dashboard")
}

fn append_action_as(
    action: &str,
    payload: Value,
    result: &str,
    after_revision: Option<String>,
    who: &str,
) -> Result<()> {
    let path = actions_path()?;
    let parent = path
        .parent()
        .context("Supply-chain action log has no parent")?;
    std::fs::create_dir_all(parent).context("Failed to create supply-chain action directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .context("Failed to secure supply-chain action directory")?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options
        .open(&path)
        .context("Failed to open supply-chain action log")?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("supply-chain action log is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.uid() != unsafe { libc::geteuid() } {
            bail!("supply-chain action log is not owned by the current user");
        }
        if metadata.mode() & 0o777 != 0o600 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    let entry = ActionEntry {
        timestamp: chrono::Utc::now().to_rfc3339(),
        action: action.to_owned(),
        payload,
        who: who.to_owned(),
        result: result.to_owned(),
        after_revision,
    };
    serde_json::to_writer(&mut file, &entry)?;
    file.write_all(b"\n")?;
    file.flush()?;
    Ok(())
}

fn actions_path() -> Result<std::path::PathBuf> {
    let dir = dirs::data_local_dir().context("Could not resolve local data directory")?;
    Ok(dir.join("contextcrawler").join(ACTIONS_FILE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_ids_round_trip_without_path_or_url_decoding() {
        for (kind, pattern) in [("allow", "@types/*"), ("deny", "left-pad")] {
            let id = encode_override_id(kind, pattern);
            assert_eq!(decode_override_id(&id).unwrap(), (kind, pattern.to_owned()));
        }
        assert!(decode_override_id("a2f").is_err());
    }

    #[test]
    fn weakening_config_requires_confirmation() {
        let old = crate::hooks::supply_chain_gate::DashboardConfig::defaults();
        let mut next = old.clone();
        next.overrides.always_allow.push("left-pad".into());
        assert!(requires_confirmation(&old, &next));
        next = old.clone();
        next.overrides.always_deny.push("left-pad".into());
        assert!(!requires_confirmation(&old, &next));
        next.npm.cooldown_days = 0;
        assert!(requires_confirmation(&old, &next));
    }

    #[test]
    fn client_errors_map_to_bad_request_or_conflict() {
        assert_eq!(
            client_error_status(&anyhow::anyhow!("client-invalid: invalid glob")),
            Some(400)
        );
        assert_eq!(
            client_error_status(&anyhow::anyhow!("client-conflict: stale revision")),
            Some(409)
        );
        assert_eq!(
            client_error_status(&anyhow::anyhow!("Failed to write config")),
            None
        );
    }

    #[test]
    fn preview_diff_keeps_three_context_lines() {
        let old = "a\nb\nc\nd\ne\nf\ng\n";
        let new = "a\nb\nc\nchanged\ne\nf\ng\n";
        let diff = config_diff(old, new);
        assert!(diff.contains(" c\n-d\n+changed\n e\n"));
    }
}
