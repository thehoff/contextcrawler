//! Opt-in, content-free diagnostics for Observe filtering.

use chrono::Utc;
use serde::Serialize;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::core::constants::RTK_DATA_DIR;

const ENABLE_ENV: &str = "CONTEXTCRAWLER_OBSERVE_DIAGNOSTICS";
const FILE_NAME: &str = "observe_diagnostics.jsonl";
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const MAX_SAMPLED_LINES: usize = 10_000;

#[derive(Serialize)]
struct DiagnosticRecord {
    timestamp: String,
    tool: &'static str,
    filter: &'static str,
    outcome: &'static str,
    input_bytes: usize,
    output_bytes: usize,
    input_lines: usize,
    output_lines: usize,
    input_grep_matches: Option<usize>,
    input_grep_groups: Option<usize>,
    output_grep_matches: Option<usize>,
    output_grep_groups: Option<usize>,
    input_repeated_nonempty_lines: usize,
    output_repeated_nonempty_lines: usize,
    input_sampled: bool,
    output_sampled: bool,
}

#[derive(Clone, Copy)]
struct Sample {
    repeated_lines: usize,
    sampled: bool,
}

pub(super) fn enabled() -> bool {
    std::env::var(ENABLE_ENV).as_deref() == Ok("1")
}

pub(super) fn record(
    tool: &str,
    input: &str,
    output: &str,
    is_error: bool,
    input_grep: Option<(usize, usize)>,
    output_grep: Option<(usize, usize)>,
) {
    if !enabled() {
        return;
    }

    let record = build_record(tool, input, output, is_error, input_grep, output_grep);
    let mut line = match serde_json::to_vec(&record) {
        Ok(line) => line,
        Err(error) => {
            eprintln!("contextcrawler observe: diagnostics serialization failed: {error}");
            return;
        }
    };
    line.push(b'\n');

    let result = diagnostics_path().and_then(|path| append_bounded(&path, &line, MAX_LOG_BYTES));
    if let Err(error) = result {
        eprintln!("contextcrawler observe: diagnostics write failed: {error}");
    }
}

fn build_record(
    tool: &str,
    input: &str,
    output: &str,
    is_error: bool,
    input_grep: Option<(usize, usize)>,
    output_grep: Option<(usize, usize)>,
) -> DiagnosticRecord {
    let input_sample = repeated_nonempty_lines(input);
    let output_sample = repeated_nonempty_lines(output);
    DiagnosticRecord {
        timestamp: Utc::now().to_rfc3339(),
        tool: tool_label(tool),
        filter: filter_label(tool),
        outcome: outcome(input, output, is_error),
        input_bytes: input.len(),
        output_bytes: output.len(),
        input_lines: input.lines().count(),
        output_lines: output.lines().count(),
        input_grep_matches: input_grep.map(|counts| counts.0),
        input_grep_groups: input_grep.map(|counts| counts.1),
        output_grep_matches: output_grep.map(|counts| counts.0),
        output_grep_groups: output_grep.map(|counts| counts.1),
        input_repeated_nonempty_lines: input_sample.repeated_lines,
        output_repeated_nonempty_lines: output_sample.repeated_lines,
        input_sampled: input_sample.sampled,
        output_sampled: output_sample.sampled,
    }
}

fn tool_label(tool: &str) -> &'static str {
    match tool.trim().to_ascii_lowercase().as_str() {
        "grep" => "grep",
        "glob" => "glob",
        "read" => "read",
        "find" => "find",
        "bash" => "bash",
        "shell" => "shell",
        _ => "other",
    }
}

fn filter_label(tool: &str) -> &'static str {
    match tool.trim().to_ascii_lowercase().as_str() {
        "grep" => "grep",
        "glob" => "glob",
        "bash" | "shell" => "captured",
        _ => "passthrough",
    }
}

fn outcome(input: &str, output: &str, is_error: bool) -> &'static str {
    if is_error {
        "tool_error_passthrough"
    } else if input.is_empty() {
        "empty_passthrough"
    } else if output.len() < input.len() {
        "compacted"
    } else {
        "unchanged"
    }
}

fn repeated_nonempty_lines(text: &str) -> Sample {
    let mut seen = HashSet::with_capacity(MAX_SAMPLED_LINES);
    let mut sampled_lines = 0usize;
    let mut repeated_lines = 0usize;
    let mut sampled = false;

    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        if sampled_lines == MAX_SAMPLED_LINES {
            sampled = true;
            break;
        }
        sampled_lines += 1;
        if !seen.insert(line) {
            repeated_lines += 1;
        }
    }

    Sample {
        repeated_lines,
        sampled,
    }
}

fn diagnostics_path() -> io::Result<PathBuf> {
    let data_dir = dirs::data_local_dir().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "platform-local data directory is unavailable",
        )
    })?;
    Ok(data_dir.join(RTK_DATA_DIR).join(FILE_NAME))
}

fn append_bounded(path: &Path, line: &[u8], max_bytes: u64) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "diagnostics path has no parent directory",
        )
    })?;
    ensure_private_directory(parent)?;

    let active = open_log(path)?;
    let size = active.metadata()?.len();
    if size.saturating_add(line.len() as u64) > max_bytes {
        drop(active);
        let rotated = path.with_file_name(format!(
            "{}.1",
            path.file_name().unwrap_or_default().to_string_lossy()
        ));
        match fs::symlink_metadata(&rotated) {
            Ok(_) => fs::remove_file(&rotated)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        fs::rename(path, rotated)?;
    } else {
        drop(active);
    }

    open_log(path)?.write_all(line)
}

fn ensure_private_directory(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "diagnostics directory is not a real directory",
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(path)?;
            }
            #[cfg(not(unix))]
            fs::create_dir_all(path)?;
        }
        Err(error) => return Err(error),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        directory.set_permissions(fs::Permissions::from_mode(0o700))?;
    }

    Ok(())
}

fn open_log(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "diagnostics log is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_record_contains_only_fixed_schema_and_aggregates() {
        let secret = "PRIVATE-COMMAND-AND-CONTENT-/Users/person/repo";
        let record = build_record(
            "grep /Users/person/repo",
            secret,
            secret,
            false,
            Some((12, 2)),
            Some((5, 2)),
        );
        let json = serde_json::to_string(&record).expect("serialize diagnostics");
        assert!(!json.contains(secret));
        assert!(!json.contains("/Users/person"));
        assert_eq!(record.tool, "other");
        assert_eq!(record.filter, "passthrough");
        assert_eq!(record.input_bytes, secret.len());
        assert_eq!(record.input_grep_matches, Some(12));
        assert_eq!(record.output_grep_matches, Some(5));
    }

    #[test]
    fn repeated_line_analysis_is_bounded_and_marks_sampling() {
        let input = std::iter::repeat("same line")
            .take(MAX_SAMPLED_LINES + 1)
            .collect::<Vec<_>>()
            .join("\n");
        let sample = repeated_nonempty_lines(&input);
        assert_eq!(sample.repeated_lines, MAX_SAMPLED_LINES - 1);
        assert!(sample.sampled);
    }

    #[test]
    fn log_rotates_and_keeps_only_the_previous_generation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(FILE_NAME);
        append_bounded(&path, b"first\n", 8).expect("first record");
        append_bounded(&path, b"second\n", 8).expect("second record");
        assert_eq!(fs::read_to_string(&path).unwrap(), "second\n");
        assert_eq!(
            fs::read_to_string(path.with_file_name("observe_diagnostics.jsonl.1")).unwrap(),
            "first\n"
        );

        append_bounded(&path, b"third\n", 8).expect("third record");
        assert_eq!(fs::read_to_string(&path).unwrap(), "third\n");
        assert_eq!(
            fs::read_to_string(path.with_file_name("observe_diagnostics.jsonl.1")).unwrap(),
            "second\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn diagnostics_directory_and_file_are_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("contextcrawler");
        let path = data_dir.join(FILE_NAME);
        append_bounded(&path, b"{}\n", MAX_LOG_BYTES).expect("write record");

        assert_eq!(
            fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn diagnostics_write_failure_is_returned_to_the_non_failing_caller() {
        let dir = tempfile::tempdir().expect("tempdir");
        let parent = dir.path().join("not-a-directory");
        fs::write(&parent, "block").expect("create blocker");
        let path = parent.join(FILE_NAME);
        assert!(append_bounded(&path, b"{}\n", MAX_LOG_BYTES).is_err());
    }
}
