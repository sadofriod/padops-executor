use std::{fs, process::Command};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use uuid::Uuid;

#[test]
fn run_schedule_prints_one_json_line() {
    let root = std::env::temp_dir().join(format!("ipad-schedule-{}", Uuid::new_v4()));
    fs::create_dir_all(root.join("state")).unwrap();
    fs::create_dir(root.join("schedules")).unwrap();
    fs::write(root.join("config.toml"), "device_id='test'\n").unwrap();
    fs::write(root.join("authorized_clients.toml"), "").unwrap();
    let id = "sc-deadbeef";
    let script = b"printf scheduled; printf diagnostic >&2";
    let record = json!({
        "id":id,"name":"test","script_b64":STANDARD.encode(script),
        "script_sha256":ipad_proto::script_sha256(script),"cwd":"/tmp","escalation":[],
        "schedule":{"kind":"hourly"},"enabled":true,"created_at":0,
        "created_by":{"device_id":"test","key_id":"k"},
        "approval":{"approval_id":"a","key_id":"k","nonce":1,"expires_at":1,"sig_b64":"","shown":true},
        "registration":{"kind":"mock","unit":"test"}
    });
    fs::write(
        root.join(format!("schedules/{id}.json")),
        record.to_string(),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ipad-execd"))
        .args(["run-schedule", "--id", id, "--home"])
        .arg(&root)
        .output()
        .unwrap();
    fs::remove_dir_all(root).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.stdout.contains(&0x02));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1);
    assert!(stdout.ends_with('\n'));
    let summary = serde_json::from_str::<Value>(stdout.trim()).unwrap();
    assert_eq!(summary["ok"], true);
    assert_eq!(summary["schedule_id"], id);
    assert_eq!(summary["exit_code"], 0);
    assert!(summary["duration_ms"].is_u64());
}
