//! Tirith trust-manager operations for the local dashboard.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use wait_timeout::ChildExt;

const TIRITH_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_TIRITH_STDOUT: u64 = 1024 * 1024;
const MAX_TIRITH_STDERR: u64 = 16 * 1024;
const MAX_AUDIT_BYTES: u64 = 256 * 1024;

#[derive(Debug, Serialize)]
pub(super) struct TrustGrant {
    pub id: String,
    pub pattern: String,
    pub scope: String,
    pub rule_id: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Serialize, serde::Deserialize)]
pub(super) struct AuditEntry {
    timestamp: String,
    action: String,
    payload: Value,
    result: String,
}

pub(super) fn list_grants() -> Result<Vec<TrustGrant>> {
    let output = run_tirith(&[
        "trust".into(),
        "list".into(),
        "--scope".into(),
        "all".into(),
        "--format".into(),
        "json".into(),
    ])?;
    parse_grants(&output)
}

pub(super) fn add_grant(host: &str, scope: &str, rule_id: &str) -> Result<()> {
    validate_add(host, scope, rule_id)?;
    let payload = serde_json::json!({
        "host": host,
        "scope": scope,
        "rule_id": rule_id,
    });
    append_audit("add", payload.clone(), "requested")?;

    let result = run_tirith(&[
        "trust".into(),
        "add".into(),
        host.into(),
        "--broad".into(),
        "--scope".into(),
        scope.into(),
        "--rule".into(),
        rule_id.into(),
        "--reason".into(),
        "Approved in ContextCrawler dashboard".into(),
        "--format".into(),
        "json".into(),
    ]);
    match result {
        Ok(_) => append_audit("add", payload, "succeeded"),
        Err(error) => {
            append_audit("add", payload, "failed")?;
            Err(error)
        }
    }
}

pub(super) fn revoke_grant(id: &str) -> Result<()> {
    validate_grant_id(id)?;
    let payload = serde_json::json!({ "id": id });
    append_audit("revoke", payload.clone(), "requested")?;

    let result = run_tirith(&[
        "trust".into(),
        "revoke".into(),
        id.into(),
        "--format".into(),
        "json".into(),
    ]);
    match result {
        Ok(_) => append_audit("revoke", payload, "succeeded"),
        Err(error) => {
            append_audit("revoke", payload, "failed")?;
            Err(error)
        }
    }
}

pub(super) fn recent_audit() -> Result<Vec<AuditEntry>> {
    let path = audit_path()?;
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
        Err(error) => return Err(error).with_context(|| "Failed to read trust audit log"),
    };
    if !file.metadata()?.is_file() {
        bail!("trust audit log is not a regular file");
    }
    let len = file.metadata()?.len();
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(len.saturating_sub(MAX_AUDIT_BYTES)))?;
    let mut bytes = Vec::with_capacity(MAX_AUDIT_BYTES as usize);
    file.take(MAX_AUDIT_BYTES).read_to_end(&mut bytes)?;
    if len > MAX_AUDIT_BYTES {
        if let Some(newline) = bytes.iter().position(|byte| *byte == b'\n') {
            bytes.drain(..=newline);
        }
    }
    let mut entries = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .filter_map(|line| serde_json::from_slice::<AuditEntry>(line).ok())
        .collect::<Vec<_>>();
    let start = entries.len().saturating_sub(10);
    Ok(entries.drain(start..).collect())
}

pub(super) fn parse_grants(output: &[u8]) -> Result<Vec<TrustGrant>> {
    let value: Value =
        serde_json::from_slice(output).context("Tirith trust list returned invalid JSON")?;
    let grants = value
        .get("trust_list")
        .and_then(|list| list.get("grants"))
        .or_else(|| value.get("grants"))
        .and_then(Value::as_array)
        .context("Tirith trust list JSON is missing its grants array")?;

    grants
        .iter()
        .map(|grant| {
            let id = string_field(grant, &["id", "grant_id"])
                .context("Tirith trust grant is missing its stable id")?;
            let pattern = string_field(grant, &["pattern", "target"])
                .context("Tirith trust grant is missing its pattern")?;
            let scope = string_field(grant, &["scope"])
                .context("Tirith trust grant is missing its scope")?;
            Ok(TrustGrant {
                id,
                pattern,
                scope,
                rule_id: string_field(grant, &["rule_id", "rule"]),
                expires_at: string_field(grant, &["expires_at", "expires"]),
            })
        })
        .collect()
}

fn string_field(value: &Value, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| value.get(key).and_then(Value::as_str))
        .map(str::to_owned)
}

pub(super) fn validate_add(host: &str, scope: &str, rule_id: &str) -> Result<()> {
    if !valid_host(host) {
        bail!("invalid trust host");
    }
    if !matches!(scope, "user" | "project") {
        bail!("trust scope must be user or project");
    }
    if rule_id.is_empty()
        || rule_id.len() > 128
        || !rule_id
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        || !rule_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        bail!("invalid Tirith rule id");
    }
    Ok(())
}

fn valid_host(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.starts_with(|c: char| c.is_ascii_alphanumeric())
            && label.ends_with(|c: char| c.is_ascii_alphanumeric())
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

fn validate_grant_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        bail!("invalid Tirith grant id");
    }
    Ok(())
}

fn append_audit(action: &str, payload: Value, result: &str) -> Result<()> {
    use std::io::Write;

    let path = audit_path()?;
    let parent = path.parent().context("Trust audit path has no parent")?;
    std::fs::create_dir_all(parent).context("Failed to create trust audit directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .context("Failed to secure trust audit directory")?;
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
        .with_context(|| format!("Failed to open trust audit log {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("trust audit log is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.uid() != unsafe { libc::geteuid() } {
            bail!("trust audit log is not owned by the current user");
        }
        if metadata.mode() & 0o777 != 0o600 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .context("Failed to secure trust audit log")?;
        }
    }

    let entry = AuditEntry {
        timestamp: chrono::Utc::now().to_rfc3339(),
        action: action.to_owned(),
        payload,
        result: result.to_owned(),
    };
    serde_json::to_writer(&mut file, &entry)?;
    file.write_all(b"\n")?;
    file.flush()?;
    Ok(())
}

fn audit_path() -> Result<std::path::PathBuf> {
    let dir = dirs::data_local_dir().context("Could not resolve local data directory")?;
    Ok(dir.join("contextcrawler").join("trust_actions.jsonl"))
}

fn run_tirith(args: &[String]) -> Result<Vec<u8>> {
    let binary = crate::hooks::tirith_gate::tirith_binary_path()
        .context("Tirith executable was not found; trust operations are unavailable")?;
    run_tirith_with(&binary, args)
}

fn run_tirith_with(binary: &Path, args: &[String]) -> Result<Vec<u8>> {
    let mut child = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("Failed to start Tirith executable {}", binary.display()))?;
    let stdout = child
        .stdout
        .take()
        .context("Tirith stdout was not captured")?;
    let stderr = child
        .stderr
        .take()
        .context("Tirith stderr was not captured")?;
    let out_reader = std::thread::spawn(move || read_capped(stdout, MAX_TIRITH_STDOUT as usize));
    let err_reader = std::thread::spawn(move || read_capped(stderr, MAX_TIRITH_STDERR as usize));

    let status = match child.wait_timeout(TIRITH_TIMEOUT) {
        Ok(Some(status)) => status,
        Ok(None) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_reader.join();
            let _ = err_reader.join();
            bail!("Tirith trust operation timed out");
        }
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_reader.join();
            let _ = err_reader.join();
            return Err(error).context("Failed waiting for Tirith trust operation");
        }
    };
    let stdout = out_reader
        .join()
        .map_err(|_| anyhow::anyhow!("Tirith stdout reader failed"))??;
    let stderr = err_reader
        .join()
        .map_err(|_| anyhow::anyhow!("Tirith stderr reader failed"))??;
    if stdout.len() as u64 > MAX_TIRITH_STDOUT || stderr.len() as u64 > MAX_TIRITH_STDERR {
        bail!("Tirith trust operation exceeded the output size limit");
    }
    if !status.success() {
        let message = String::from_utf8_lossy(&stderr);
        let safe_message = crate::core::secret_redact::redact(message.trim());
        bail!(
            "Tirith trust operation failed ({}): {}",
            status,
            if safe_message.is_empty() {
                "no error details"
            } else {
                &safe_message
            }
        );
    }
    Ok(stdout)
}

fn read_capped(mut reader: impl Read, cap: usize) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(cap.min(16 * 1024));
    let mut chunk = [0; 8192];
    loop {
        let count = reader.read(&mut chunk)?;
        if count == 0 {
            return Ok(bytes);
        }
        let remaining = (cap + 1).saturating_sub(bytes.len());
        bytes.extend_from_slice(&chunk[..count.min(remaining)]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_current_trust_list_envelope() {
        let grants = parse_grants(
            br#"{"trust_list":{"grants":[{"id":"grant_1","pattern":"example.com","scope":"project","rule_id":"curl_pipe_shell","expires_at":"2030-01-01T00:00:00Z"}]}}"#,
        )
        .expect("valid trust list");
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].id, "grant_1");
        assert_eq!(grants[0].pattern, "example.com");
        assert_eq!(grants[0].rule_id.as_deref(), Some("curl_pipe_shell"));
    }

    #[test]
    fn grant_schema_changes_are_reported() {
        assert!(parse_grants(br#"{"trust_list":{"grants":[{"pattern":"example.com"}]}}"#).is_err());
        assert!(parse_grants(br#"{"unexpected":[]}"#).is_err());
    }

    #[test]
    fn validates_mutation_inputs_before_invoking_tirith() {
        assert!(validate_add("example.com", "project", "curl_pipe_shell").is_ok());
        assert!(validate_add("example.com", "repo", "curl_pipe_shell").is_err());
        assert!(validate_add("example.com", "project", "--help").is_err());
        assert!(validate_add("https://example.com/path", "project", "curl_pipe_shell").is_err());
        assert!(validate_grant_id("grant_1").is_ok());
        assert!(validate_grant_id("../trust.json").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn invokes_tirith_without_a_shell_and_captures_json() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let binary = dir.path().join("tirith-mock");
        std::fs::write(
            &binary,
            "#!/bin/sh\nprintf '%s' '{\"trust_list\":{\"grants\":[]}}'\n",
        )
        .expect("write mock executable");
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700))
            .expect("make mock executable");

        let output = run_tirith_with(&binary, &[]).expect("mock Tirith succeeds");
        assert!(parse_grants(&output).expect("valid list").is_empty());
    }
}
