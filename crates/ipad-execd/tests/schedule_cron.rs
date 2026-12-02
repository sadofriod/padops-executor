use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use uuid::Uuid;

mod common;

const ID: &str = "sc-deadbeef";
const VERSIONED: &str = "bin/0.1.1/ipad-execd";

struct CronHome(PathBuf);

impl CronHome {
    fn new() -> Option<Self> {
        // The real registrar writes to /etc/systemd/system before invoking systemctl.
        if Path::new("/run/systemd/system").try_exists().unwrap() {
            eprintln!("skipping cron integration test on systemd host");
            return None;
        }
        let root = std::env::temp_dir().join(format!("ipad-cron-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let home = Self(root.canonicalize().unwrap());
        for dir in ["bin/0.1.1", "tools", "schedules", "state"] {
            fs::create_dir_all(home.0.join(dir)).unwrap();
        }
        fs::copy(env!("CARGO_BIN_EXE_ipad-execd"), home.0.join(VERSIONED)).unwrap();
        symlink("0.1.1", home.0.join("bin/current")).unwrap();
        fs::write(home.0.join("config.toml"), "device_id='test'\n").unwrap();
        fs::write(home.0.join("authorized_clients.toml"), "").unwrap();
        fs::write(home.0.join("crontab"), "").unwrap();
        let tool = home.0.join("tools/crontab");
        fs::write(
            &tool,
            r#"#!/bin/sh
case "$*" in
  '-u root -l') exec /bin/cat "$FAKE_CRONTAB" ;;
  '-u root -')
    if [ -n "$REJECT_WRITE" ]; then /bin/cat >/dev/null; exit 1; fi
    exec /bin/cat > "$FAKE_CRONTAB" ;;
  *) exit 2 ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(tool, fs::Permissions::from_mode(0o755)).unwrap();
        Some(home)
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(self.0.join(VERSIONED));
        cmd.env("HOME", &self.0)
            .env("PATH", self.0.join("tools"))
            .env("FAKE_CRONTAB", self.0.join("crontab"))
            .env_remove("REJECT_WRITE");
        cmd
    }

    fn record_path(&self, id: &str) -> PathBuf {
        self.0.join("schedules").join(format!("{id}.json"))
    }

    fn seed(&self, id: &str, enabled: bool, registration: Value) {
        let script = b"true";
        let record = json!({
            "id":id,"name":"test","script_b64":STANDARD.encode(script),
            "script_sha256":ipad_proto::script_sha256(script),"cwd":"/tmp","escalation":[],
            "schedule":{"kind":"hourly"},"enabled":enabled,"created_at":0,
            "created_by":{"device_id":"test","key_id":"k"},
            "approval":{"approval_id":"a","key_id":"k","nonce":1,"expires_at":1,"sig_b64":"","shown":true},
            "registration":registration
        });
        fs::write(self.record_path(id), record.to_string()).unwrap();
    }

    fn assert_current_entry(&self) {
        let table = fs::read_to_string(self.0.join("crontab")).unwrap();
        let marker = format!("# ipad-execd-schedule:{ID}");
        let entries: Vec<_> = table
            .lines()
            .filter(|line| line.ends_with(&marker))
            .collect();
        assert_eq!(entries.len(), 1, "{table}");
        let line = entries[0];
        let current = self.0.join("bin/current/ipad-execd");
        assert!(line.contains(current.to_str().unwrap()), "{line}");
        assert!(line.contains(&format!("run-schedule --id {ID} ")), "{line}");
        assert!(!line.contains("/bin/0.1.1/"), "{line}");
    }

    fn repair(&self, reject_write: bool) -> Output {
        let mut cmd = self.command();
        if reject_write {
            cmd.env("REJECT_WRITE", "1");
        }
        cmd.args(["schedule", "repair", "--home"])
            .arg(&self.0)
            .output()
            .unwrap()
    }
}

impl Drop for CronHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn enabling_schedule_from_versioned_binary_pins_current() {
    let Some(home) = CronHome::new() else { return };
    home.seed(ID, false, json!({"kind":"pending","unit":""}));
    let mut child = home
        .command()
        .args(["--stdio", "--config"])
        .arg(home.0.join("config.toml"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    common::send_control(
        &mut child.stdin.take().unwrap(),
        1,
        "schedule.set_enabled",
        json!({"schedule_id":ID,"enabled":true}),
    );
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let reply = common::read_control(&mut output.stdout.as_slice());
    assert_eq!(reply["result"]["enabled"], true, "{reply}");
    home.assert_current_entry();
}

#[test]
fn repair_replaces_legacy_cron_entry_and_persists_registration() {
    let Some(home) = CronHome::new() else { return };
    // A stale unit makes persisting the registrar's return value observable.
    home.seed(ID, true, json!({"kind":"cron","unit":"stale-unit"}));
    home.seed("sc-d1", false, json!({"kind":"pending","unit":""}));
    let legacy = format!(
        "0 * * * * '{}' run-schedule --id {ID} --home '{}' # ipad-execd-schedule:stale-unit\n",
        home.0.join(VERSIONED).display(),
        home.0.display()
    );
    fs::write(home.0.join("crontab"), &legacy).unwrap();

    let output = home.repair(false);
    assert!(output.status.success(), "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["ok"], true);
    assert_eq!(summary["repaired"], 1);
    assert_eq!(summary["failed"], 0);
    home.assert_current_entry();
    let table = fs::read_to_string(home.0.join("crontab")).unwrap();
    assert!(!table.contains("stale-unit"), "{table}");
    let record: Value = serde_json::from_slice(&fs::read(home.record_path(ID)).unwrap()).unwrap();
    assert_eq!(record["registration"]["kind"], "cron");
    assert_eq!(
        record["registration"]["unit"],
        format!("ipad-agent-schedule-{ID}")
    );

    fs::write(home.0.join("crontab"), legacy).unwrap();
    home.seed(ID, true, json!({"kind":"cron","unit":"stale-unit"}));
    let before = fs::read(home.record_path(ID)).unwrap();
    let output = home.repair(true);
    assert_ne!(output.status.code().unwrap(), 0, "{output:?}");
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["repaired"], 0);
    assert_eq!(summary["failed"], 1);
    assert_eq!(fs::read(home.record_path(ID)).unwrap(), before);
}
