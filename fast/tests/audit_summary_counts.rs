//! Regression tests for issue #118: the incident reader's counts must
//! describe the set they are printed beside.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU32, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::Value;

static NEXT_TEMP: AtomicU32 = AtomicU32::new(0);

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rand-fast-audit-summary-{}-{nanos}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn now_unix_s() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}

fn write_bundle(
    root: &Path,
    name: &str,
    recorded_at_unix_s: Option<f64>,
    readable: bool,
    complete: bool,
) {
    let dir = root.join(name);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join(".rand-fast-incident"),
        "rand-fast incident bundle v1\n",
    )
    .unwrap();
    if readable {
        let recorded = recorded_at_unix_s.expect("a readable bundle needs a recorded time");
        let manifest = serde_json::json!({
            "schema": "rand-fast/v2",
            "command": "daemon.incident",
            "recorded_at_s": 123.0,
            "recorded_at_unix_s": recorded,
            "recording_started_unix_s": recorded - 123.0,
            "process": { "pid": 4321 },
            "triggered_by": [],
            "thresholds": [],
            "history": {
                "intervals_carried": 0,
                "interval_limit": 60,
                "ring_window_s": 60.0,
            },
            "interval": {
                "at_s": 123.0,
                "measurement_semantics": "test semantics",
            },
        });
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
    } else {
        fs::write(dir.join("manifest.json"), "{ not json").unwrap();
    }
    if complete {
        fs::write(dir.join("complete.json"), r#"{"schema":"rand-fast/v2"}"#).unwrap();
    }
}

fn fast(args: &[&str], dir: &Path, format: Option<&str>) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fast"));
    command.args(args);
    command.arg("--dir").arg(dir);
    if let Some(format) = format {
        command.args(["--format", format]);
    }
    let output = command.output().expect("run fast");
    assert!(
        output.status.success(),
        "fast {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

#[test]
fn audit_summary_counts_add_up_with_since() {
    let temp = Temp::new();
    write_bundle(
        &temp.0,
        "incident-000000001000s",
        Some(now_unix_s() - 3_600.0),
        true,
        true,
    );
    write_bundle(
        &temp.0,
        "incident-000000002000s",
        Some(now_unix_s() - 60.0),
        true,
        true,
    );
    write_bundle(&temp.0, "incident-000000003000s", None, false, false);

    let text = fast(&["incidents", "summary", "--since", "5m"], &temp.0, None);
    let line = text
        .lines()
        .find(|line| line.starts_with("Bundles: "))
        .unwrap_or_else(|| panic!("no bundle count in summary:\n{text}"));
    assert!(line.contains("2 in window"), "{line}");
    assert!(line.contains("1 readable"), "{line}");
    assert!(line.contains("1 unreadable"), "{line}");
    assert!(line.contains("3 in directory"), "{line}");

    let json = fast(
        &["incidents", "summary", "--since", "5m"],
        &temp.0,
        Some("json"),
    );
    let document: Value = serde_json::from_str(&json).unwrap();
    let counts = &document["counts"];
    let bundles = counts["bundles"].as_u64().unwrap();
    let window_bundles = counts["window_bundles"].as_u64().unwrap();
    let readable = counts["readable"].as_u64().unwrap();
    let unreadable = counts["unreadable"].as_u64().unwrap();
    let complete = counts["complete"].as_u64().unwrap();
    let incomplete = counts["incomplete"].as_u64().unwrap();
    assert_eq!(bundles, 3, "{counts}");
    assert_eq!(window_bundles, 2, "{counts}");
    assert_eq!(readable + unreadable, window_bundles, "{counts}");
    assert_eq!(complete + incomplete, readable, "{counts}");
    assert_eq!(readable, 1, "{counts}");
    assert_eq!(unreadable, 1, "{counts}");
}
