use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn data_home(home: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        home.join("Library/Application Support")
    }
    #[cfg(target_os = "windows")]
    {
        home.join("AppData/Local")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        home.join("xdg-data")
    }
}

fn grep_output() -> String {
    let mut input = String::from("# src/\n## hooks/\n### private.rs#C143\n");
    for line in 1..=12 {
        input.push_str(&format!("*{line}: PRIVATE_MATCH_{line}\n"));
        input.push_str(&format!(" {line}: PRIVATE_CONTEXT_{line}\n"));
    }
    input
}

fn run_observe(home: &Path, diagnostics: Option<&str>, input: &str) -> Output {
    let xdg_data_home = home.join("xdg-data");
    let local_app_data = home.join("AppData/Local");
    let app_data = home.join("AppData/Roaming");
    let mut command = Command::new(env!("CARGO_BIN_EXE_contextcrawler"));
    command
        .args([
            "observe",
            "--tool",
            "grep",
            "--command",
            "grep PRIVATE_MATCH /private/path",
        ])
        .env("HOME", home)
        .env("XDG_DATA_HOME", xdg_data_home)
        .env("LOCALAPPDATA", local_app_data)
        .env("APPDATA", app_data)
        .env("CONTEXTCRAWLER_TEST_MODE", "1")
        .env_remove("CTXCRL_DB_PATH")
        .env_remove("RTK_DB_PATH")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(value) = diagnostics {
        command.env("CONTEXTCRAWLER_OBSERVE_DIAGNOSTICS", value);
    } else {
        command.env_remove("CONTEXTCRAWLER_OBSERVE_DIAGNOSTICS");
    }

    let mut child = command.spawn().expect("spawn contextcrawler observe");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(input.as_bytes())
        .expect("write grep output");
    child.wait_with_output().expect("wait for contextcrawler")
}

#[test]
fn diagnostics_are_content_free_and_do_not_change_real_binary_output() {
    let root = tempfile::tempdir().expect("tempdir");
    let baseline_home = root.path().join("baseline");
    let diagnostic_home = root.path().join("diagnostic");
    std::fs::create_dir_all(&baseline_home).expect("create baseline home");
    std::fs::create_dir_all(&diagnostic_home).expect("create diagnostic home");
    let input = grep_output();

    let baseline = run_observe(&baseline_home, None, &input);
    let enabled = run_observe(&diagnostic_home, Some("1"), &input);
    assert!(baseline.status.success(), "baseline observe succeeded");
    assert!(
        enabled.status.success(),
        "diagnostics-enabled observe succeeded"
    );
    assert_eq!(enabled.stdout, baseline.stdout);
    assert!(
        !data_home(&baseline_home)
            .join("contextcrawler")
            .join("observe_diagnostics.jsonl")
            .exists(),
        "diagnostics must be disabled by default"
    );

    let log_path = data_home(&diagnostic_home)
        .join("contextcrawler")
        .join("observe_diagnostics.jsonl");
    let log = std::fs::read_to_string(log_path).expect("read diagnostics");
    let record: serde_json::Value =
        serde_json::from_str(log.trim()).expect("diagnostics are one JSON record");
    assert_eq!(record["tool"], "grep");
    assert_eq!(record["filter"], "grep");
    assert_eq!(record["outcome"], "compacted");
    assert_eq!(record["input_grep_matches"], 12);
    for private_value in [
        "PRIVATE_MATCH",
        "PRIVATE_CONTEXT",
        "private.rs",
        "PRIVATE_MATCH /private/path",
    ] {
        assert!(
            !log.contains(private_value),
            "diagnostics must not serialize {private_value}"
        );
    }
}

#[test]
fn diagnostics_write_failure_warns_but_real_binary_still_emits() {
    let root = tempfile::tempdir().expect("tempdir");
    let blocked_home = root.path().join("blocked");
    let blocked_data_home = data_home(&blocked_home);
    std::fs::create_dir_all(blocked_data_home.parent().unwrap()).expect("create temp parent");
    std::fs::write(&blocked_data_home, "not a directory").expect("block diagnostics directory");
    let input = grep_output();

    let output = run_observe(&blocked_home, Some("1"), &input);
    assert!(
        output.status.success(),
        "write failure must not fail observe"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("diagnostics write failed"));
    assert_eq!(output.stdout, {
        let control_home = root.path().join("control");
        std::fs::create_dir_all(&control_home).expect("create control home");
        run_observe(&control_home, None, &input).stdout
    });
}
