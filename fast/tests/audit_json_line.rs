//! Regression tests for issue #117: every command's JSON report is one line.
//!
//! The incident reader used to pretty-print its v3 documents, so a consumer
//! reading one JSON document per line worked for every command except
//! `fast incidents`.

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
            "rand-fast-audit-json-line-{}-{nanos}-{}",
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

fn write_bundle(root: &Path) {
    let dir = root.join("incident-000000002000s");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join(".rand-fast-incident"),
        "rand-fast incident bundle v1\n",
    )
    .unwrap();
    let recorded = now_unix_s() - 60.0;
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
            "intervals_carried": 1,
            "interval_limit": 60,
            "ring_window_s": 60.0,
        },
        "interval": {
            "at_s": 123.0,
            "tcp_available": false,
            "tcp_reason": "no sockets attributable to the target",
            "measurement_semantics": "test semantics",
        },
    });
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("diagnosis.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "schema": "rand-fast/v2",
            "command": "daemon.incident.diagnosis",
            "pid": 4321,
            "causes": [],
            "not_collected": [],
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(dir.join("intervals.json"), "[{\"at_s\":123.0}]").unwrap();
    fs::write(
        dir.join("slow-samples.json"),
        "{\"sched_us\":[],\"io_us\":[]}",
    )
    .unwrap();
    fs::write(
        dir.join("summary.txt"),
        "Incident at 123s into the recording\nsecond line\n",
    )
    .unwrap();
    fs::write(dir.join("complete.json"), r#"{"schema":"rand-fast/v2"}"#).unwrap();
}

fn fast(args: &[&str], dir: &Path) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fast"));
    command.args(args).arg("--dir").arg(dir);
    let output = command.output().expect("run fast");
    assert!(
        output.status.success(),
        "fast {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

fn assert_one_line(command: &str, stdout: &str) -> Value {
    assert_eq!(
        stdout.lines().count(),
        1,
        "{command} JSON spans lines:\n{stdout}"
    );
    let document: Value = serde_json::from_str(stdout).expect("valid JSON document");
    assert_eq!(document["schema"], "rand-fast/v3", "{command}");
    assert_eq!(document["command"], command, "{command}");
    document
}

#[test]
fn audit_incidents_json_output_is_a_single_line() {
    let temp = Temp::new();
    write_bundle(&temp.0);

    let list = fast(&["incidents", "list", "--format", "json"], &temp.0);
    assert_one_line("incidents.list", &list);

    let show = fast(
        &["incidents", "show", "latest", "--format", "json"],
        &temp.0,
    );
    let document = assert_one_line("incidents.show", &show);
    assert_eq!(
        document["summary_text"], "Incident at 123s into the recording\nsecond line\n",
        "the embedded summary text is unchanged"
    );
    assert_eq!(document["manifest"]["schema"], "rand-fast/v2");

    let summary = fast(&["incidents", "summary", "--format", "json"], &temp.0);
    let document = assert_one_line("incidents.summary", &summary);
    assert_eq!(document["counts"]["bundles"], 1);

    let export = fast(
        &[
            "incidents",
            "export",
            "latest",
            "--format",
            "json",
            "--output",
            "-",
        ],
        &temp.0,
    );
    let document = assert_one_line("incidents.export", &export);
    assert_eq!(
        document["bundle"]["summary_text"], "Incident at 123s into the recording\nsecond line\n",
        "the embedded bundle documents are unchanged"
    );
    assert_eq!(document["bundle"]["manifest"]["schema"], "rand-fast/v2");
}
