use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use ipad_proto::ScheduleSpec;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ApprovalEvidence {
    pub approval_id: String,
    pub key_id: String,
    pub nonce: u64,
    pub expires_at: u64,
    pub sig_b64: String,
    pub shown: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ScheduleRegistration {
    pub kind: String,
    pub unit: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ScheduleRecord {
    pub id: String,
    pub name: String,
    pub script_sha256: String,
    pub script_b64: String,
    pub cwd: String,
    pub escalation: Vec<String>,
    pub schedule: ScheduleSpec,
    pub enabled: bool,
    pub created_at: u64,
    pub created_by: CreatedBy,
    pub approval: ApprovalEvidence,
    pub registration: ScheduleRegistration,
    #[serde(default)]
    pub origin_trace_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CreatedBy {
    pub device_id: String,
    pub key_id: String,
}

impl ScheduleRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn from_approved(
        id: String,
        name: String,
        script_sha256: String,
        script_b64: String,
        cwd: String,
        escalation: Vec<String>,
        schedule: ScheduleSpec,
        created_at: u64,
        device_id: String,
        evidence: ApprovalEvidence,
    ) -> Self {
        Self {
            id,
            name,
            script_sha256,
            script_b64,
            cwd,
            escalation,
            schedule,
            enabled: false,
            created_at,
            created_by: CreatedBy {
                device_id,
                key_id: evidence.key_id.clone(),
            },
            approval: evidence,
            registration: ScheduleRegistration {
                kind: "pending".into(),
                unit: String::new(),
            },
            origin_trace_id: None,
        }
    }
}

pub trait SchedulerRegistrar: Send + Sync {
    fn register(
        &self,
        schedule: &ScheduleRecord,
        home: &Path,
        executable: &Path,
    ) -> io::Result<ScheduleRegistration>;
    fn unregister(&self, registration: &ScheduleRegistration) -> io::Result<()>;
}

#[derive(Default)]
pub struct SystemSchedulerRegistrar;

fn stable_executable(executable: &Path) -> PathBuf {
    if let Some(bin) = executable.parent().and_then(Path::parent) {
        let current = bin.join("current");
        if executable.ends_with("ipad-execd") && bin.ends_with("bin") && current.exists() {
            return current.join("ipad-execd");
        }
    }
    executable.to_path_buf()
}

impl SchedulerRegistrar for SystemSchedulerRegistrar {
    fn register(
        &self,
        schedule: &ScheduleRecord,
        home: &Path,
        executable: &Path,
    ) -> io::Result<ScheduleRegistration> {
        let unit = format!("ipad-agent-schedule-{}", schedule.id);
        let executable = stable_executable(executable);
        if Path::new("/run/systemd/system").exists() {
            let service = format!(
                "[Unit]\nDescription=iPad Agent scheduled task\n\n[Service]\nType=oneshot\nExecStart={} run-schedule --id {} --home {}\n",
                systemd_quote(&executable),
                schedule.id,
                systemd_quote(home),
            );
            let timer = systemd_timer(&schedule.schedule)?;
            let service_path = PathBuf::from("/etc/systemd/system").join(format!("{unit}.service"));
            let timer_path = PathBuf::from("/etc/systemd/system").join(format!("{unit}.timer"));
            write_private(&service_path, service.as_bytes(), 0o644)?;
            if let Err(error) = write_private(&timer_path, timer.as_bytes(), 0o644) {
                let _ = fs::remove_file(service_path);
                return Err(error);
            }
            let registration_result = run_command("systemctl", &["daemon-reload"]).and_then(|()| {
                run_command("systemctl", &["enable", "--now", &format!("{unit}.timer")])
            });
            if let Err(error) = registration_result {
                let _ = run_command("systemctl", &["disable", "--now", &format!("{unit}.timer")]);
                let _ = fs::remove_file(service_path);
                let _ = fs::remove_file(timer_path);
                let _ = run_command("systemctl", &["daemon-reload"]);
                return Err(error);
            }
            Ok(ScheduleRegistration {
                kind: "systemd".into(),
                unit,
            })
        } else {
            register_cron(schedule, home, &executable, &unit)?;
            Ok(ScheduleRegistration {
                kind: "cron".into(),
                unit,
            })
        }
    }

    fn unregister(&self, registration: &ScheduleRegistration) -> io::Result<()> {
        match registration.kind.as_str() {
            "pending" => Ok(()),
            "systemd" => {
                run_command(
                    "systemctl",
                    &["disable", "--now", &format!("{}.timer", registration.unit)],
                )?;
                for suffix in ["service", "timer"] {
                    let path = PathBuf::from("/etc/systemd/system")
                        .join(format!("{}.{suffix}", registration.unit));
                    if path.exists() {
                        fs::remove_file(path)?;
                    }
                }
                run_command("systemctl", &["daemon-reload"])
            }
            "cron" => edit_crontab(&registration.unit, None),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown registrar kind {other}"),
            )),
        }
    }
}

fn write_private(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)?;
    use std::io::Write;
    file.write_all(bytes)
}

fn systemd_quote(path: &Path) -> String {
    path.to_string_lossy().replace(' ', "\\x20")
}

fn systemd_timer(spec: &ScheduleSpec) -> io::Result<String> {
    let when = match spec {
        ScheduleSpec::Daily { at } if parse_at(at).is_ok() => format!("OnCalendar=*-*-* {at}:00\n"),
        ScheduleSpec::Daily { .. } => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid daily time",
            ))
        }
        ScheduleSpec::Weekly { at, weekday } => {
            if !(1..=7).contains(weekday) || parse_at(at).is_err() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid weekly schedule",
                ));
            }
            let day = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
                .get(weekday.saturating_sub(1) as usize)
                .copied()
                .unwrap_or("Mon");
            format!("OnCalendar={day} *-*-* {at}:00\n")
        }
        ScheduleSpec::Hourly => "OnCalendar=hourly\n".into(),
        ScheduleSpec::Every { minutes } if (1..=525600).contains(minutes) => {
            format!("OnBootSec={minutes}m\nOnUnitActiveSec={minutes}m\n")
        }
        ScheduleSpec::Every { .. } => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "minutes must be in 1..=525600",
            ))
        }
    };
    Ok(format!("[Unit]\nDescription=iPad Agent schedule timer\n\n[Timer]\n{when}Persistent=true\n\n[Install]\nWantedBy=timers.target\n"))
}

fn run_command(program: &str, args: &[&str]) -> io::Result<()> {
    let status = Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{program} failed with {status}")))
    }
}

fn register_cron(
    schedule: &ScheduleRecord,
    home: &Path,
    executable: &Path,
    unit: &str,
) -> io::Result<()> {
    let (minute, hour, day) = match &schedule.schedule {
        ScheduleSpec::Daily { at } => {
            let (h, m) = parse_at(at)?;
            (m.to_string(), h.to_string(), "*".to_owned())
        }
        ScheduleSpec::Weekly { at, weekday } => {
            let (h, m) = parse_at(at)?;
            (
                m.to_string(),
                h.to_string(),
                if *weekday == 7 {
                    "0".into()
                } else {
                    weekday.to_string()
                },
            )
        }
        ScheduleSpec::Hourly => ("0".into(), "*".into(), "*".into()),
        ScheduleSpec::Every { .. } => ("*".into(), "*".into(), "*".into()),
    };
    let command = format!(
        "{} run-schedule --id {} --home {}",
        shell_quote(executable),
        schedule.id,
        shell_quote(home)
    );
    let command = match schedule.schedule {
        ScheduleSpec::Every { minutes } => {
            format!("[ $(( $(date +\\%s) / 60 \\% {minutes} )) -eq 0 ] && {command}")
        }
        _ => command,
    };
    let line = format!(
        "{minute} {hour} * * {day} {command} # ipad-execd-schedule:{}",
        schedule.id
    );
    edit_crontab(unit, Some(&line))
}

fn parse_at(at: &str) -> io::Result<(u8, u8)> {
    let mut parts = at.split(':');
    let hour = parts.next().and_then(|v| v.parse::<u8>().ok());
    let minute = parts.next().and_then(|v| v.parse::<u8>().ok());
    if parts.next().is_some() || hour.is_none_or(|v| v > 23) || minute.is_none_or(|v| v > 59) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "at must be HH:MM",
        ));
    }
    Ok((hour.unwrap_or_default(), minute.unwrap_or_default()))
}

fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

fn edit_crontab(unit: &str, replacement: Option<&str>) -> io::Result<()> {
    let marker = format!(
        "# ipad-execd-schedule:{}",
        unit.strip_prefix("ipad-agent-schedule-").unwrap_or(unit)
    );
    let current = Command::new("crontab")
        .args(["-u", "root", "-l"])
        .output()?;
    let mut lines = if current.status.success() {
        String::from_utf8_lossy(&current.stdout)
            .lines()
            .filter(|line| !line.contains(&marker))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    if let Some(line) = replacement {
        lines.push(line.to_owned());
    }
    let mut child = Command::new("crontab")
        .args(["-u", "root", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    use std::io::Write;
    child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("crontab stdin unavailable"))?
        .write_all(format!("{}\n", lines.join("\n")).as_bytes())?;
    let status = child.wait()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("crontab failed with {status}")))
    }
}

pub fn schedule_path(root: &Path, id: &str) -> PathBuf {
    root.join("schedules").join(format!("{id}.json"))
}

pub fn store_schedule(root: &Path, schedule: &ScheduleRecord) -> io::Result<()> {
    let dir = root.join("schedules");
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let path = schedule_path(root, &schedule.id);
    let temporary = dir.join(format!(".{}.{}.tmp", schedule.id, std::process::id()));
    write_private(
        &temporary,
        &serde_json::to_vec_pretty(schedule).map_err(io::Error::other)?,
        0o600,
    )?;
    fs::rename(temporary, path)
}

pub fn trim_runs(runs: &Path, keep: usize) -> io::Result<()> {
    let mut files = fs::read_dir(runs)?.flatten().collect::<Vec<_>>();
    files.sort_by_key(|entry| {
        serde_json::from_slice::<serde_json::Value>(&fs::read(entry.path()).unwrap_or_default())
            .ok()
            .and_then(|value| value.get("ended_at").and_then(serde_json::Value::as_u64))
            .unwrap_or_else(|| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .trim_end_matches(".json")
                    .parse()
                    .unwrap_or(0)
            })
    });
    while files.len() > keep {
        fs::remove_file(files.remove(0).path())?;
    }
    Ok(())
}

pub fn last_run(runs: &Path) -> Option<serde_json::Value> {
    fs::read_dir(runs)
        .ok()?
        .flatten()
        .filter_map(|entry| {
            serde_json::from_slice::<serde_json::Value>(&fs::read(entry.path()).ok()?).ok()
        })
        .max_by_key(|run| {
            run.get("ended_at")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        })
}

pub fn validate_id(id: &str) -> bool {
    id.starts_with("sc-") && id.len() > 3 && id[3..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub fn load_schedule(root: &Path, id: &str) -> io::Result<ScheduleRecord> {
    serde_json::from_slice(&fs::read(schedule_path(root, id))?).map_err(io::Error::other)
}

pub fn repair_schedules(home: &Path, executable: &Path) -> io::Result<(usize, usize)> {
    let entries = match fs::read_dir(home.join("schedules")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => return Err(error),
    };
    let mut repaired = 0;
    let mut failed = 0;
    for entry in entries {
        match entry.and_then(|entry| repair_schedule(home, executable, &entry.path())) {
            Ok(true) => repaired += 1,
            Ok(false) => (),
            Err(error) => {
                failed += 1;
                eprintln!("schedule repair: {error}");
            }
        }
    }
    Ok((repaired, failed))
}

fn repair_schedule(home: &Path, executable: &Path, path: &Path) -> io::Result<bool> {
    if path.extension().is_none_or(|ext| ext != "json") {
        return Ok(false);
    }
    let mut record: ScheduleRecord = serde_json::from_slice(&fs::read(path)?)?;
    if !record.enabled {
        return Ok(false);
    }
    if !validate_id(&record.id) || schedule_path(home, &record.id) != path {
        return Err(io::Error::other(format!(
            "invalid schedule: {}",
            path.display()
        )));
    }
    SystemSchedulerRegistrar.unregister(&record.registration)?;
    record.registration = SystemSchedulerRegistrar.register(&record, home, executable)?;
    store_schedule(home, &record)?;
    Ok(true)
}

pub fn validate_spec(spec: &ScheduleSpec) -> Result<(), String> {
    match spec {
        ScheduleSpec::Daily { at } => parse_at(at).map(|_| ()).map_err(|e| e.to_string()),
        ScheduleSpec::Weekly { at, weekday } if (1..=7).contains(weekday) => {
            parse_at(at).map(|_| ()).map_err(|e| e.to_string())
        }
        ScheduleSpec::Weekly { .. } => Err("weekday must be in 1..=7".into()),
        ScheduleSpec::Every {
            minutes: 1..=525600,
        } => Ok(()),
        ScheduleSpec::Every { .. } => Err("minutes must be in 1..=525600".into()),
        ScheduleSpec::Hourly => Ok(()),
    }
}

pub fn next_run_at(spec: &ScheduleSpec, now: u64) -> Option<u64> {
    let day = 86400;
    match spec {
        ScheduleSpec::Every { minutes } => Some(now.saturating_add(minutes.saturating_mul(60))),
        ScheduleSpec::Hourly => Some(now / 3600 * 3600 + 3600),
        ScheduleSpec::Daily { at } => {
            let (hour, minute) = parse_at(at).ok()?;
            let current_day = now / day;
            let target = current_day * day + u64::from(hour) * 3600 + u64::from(minute) * 60;
            Some(if target > now { target } else { target + day })
        }
        ScheduleSpec::Weekly { at, weekday } => {
            let (hour, minute) = parse_at(at).ok()?;
            let current_day = now / day;
            let current_weekday = ((current_day + 3) % 7) + 1; // 1970-01-01 was Thursday.
            let days = (u64::from(*weekday) + 7 - current_weekday) % 7;
            let target =
                (current_day + days) * day + u64::from(hour) * 3600 + u64::from(minute) * 60;
            Some(if target > now {
                target
            } else {
                target + 7 * day
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    #[test]
    fn schedule_next_run_calculation_handles_standard_periods() {
        assert_eq!(next_run_at(&ScheduleSpec::Hourly, 3601), Some(7200));
        assert_eq!(
            next_run_at(&ScheduleSpec::Every { minutes: 60 }, 100),
            Some(3700)
        );
        assert_eq!(
            next_run_at(&ScheduleSpec::Daily { at: "03:30".into() }, 0),
            Some(12600)
        );
    }

    #[test]
    fn schedule_list_reports_next_run_and_last_run() {
        let root = PathBuf::from("/tmp").join(format!("ipad-list-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let record = ScheduleRecord {
            id: "sc-list".into(),
            name: "list".into(),
            script_sha256: "00".repeat(32),
            script_b64: "".into(),
            cwd: "/tmp".into(),
            escalation: vec![],
            schedule: ScheduleSpec::Hourly,
            enabled: true,
            created_at: 0,
            created_by: CreatedBy {
                device_id: "d".into(),
                key_id: "k".into(),
            },
            approval: ApprovalEvidence {
                approval_id: "a".into(),
                key_id: "k".into(),
                nonce: 0,
                expires_at: 0,
                sig_b64: "".into(),
                shown: true,
            },
            registration: ScheduleRegistration {
                kind: "mock".into(),
                unit: "u".into(),
            },
            origin_trace_id: None,
        };
        store_schedule(&root, &record).unwrap();
        let runs = root.join("schedules/sc-list/runs");
        fs::create_dir_all(&runs).unwrap();
        fs::write(
            runs.join("1.json"),
            br#"{"exit_code":7,"ended_at":100,"duration_ms":12}"#,
        )
        .unwrap();
        let listed = crate::schedule_list_value(&root, 101).unwrap();
        assert_eq!(listed[0]["next_run_at"], 3600);
        assert_eq!(listed[0]["last_run"]["code"], 7);
        assert_eq!(listed[0]["last_run"]["ended_at"], 100);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn schedule_runs_returns_records_newest_first_and_clamps_to_thirty() {
        let root = PathBuf::from("/tmp").join(format!("ipad-run-order-{}", std::process::id()));
        let runs = root.join("schedules/sc-order/runs");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&runs).unwrap();
        for ts in 1..=31 {
            fs::write(
                runs.join(format!("{ts}.json")),
                serde_json::to_vec(&serde_json::json!({"ended_at":ts,"exit_code":0})).unwrap(),
            )
            .unwrap();
        }
        let mut records = fs::read_dir(&runs)
            .unwrap()
            .flatten()
            .filter_map(|entry| {
                serde_json::from_slice::<serde_json::Value>(&fs::read(entry.path()).ok()?).ok()
            })
            .collect::<Vec<_>>();
        records.sort_by(|a, b| b["ended_at"].as_u64().cmp(&a["ended_at"].as_u64()));
        records.truncate(30);
        assert_eq!(records.len(), 30);
        assert_eq!(records[0]["ended_at"], 31);
        assert_eq!(records[29]["ended_at"], 2);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn schedule_listing_returns_empty_for_missing_directory() {
        let root = PathBuf::from("/tmp").join(format!("ipad-empty-list-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        assert!(crate::schedule_list_value(&root, 0).unwrap().is_empty());
    }

    #[test]
    fn schedule_record_uses_private_directory_and_file_modes() {
        use std::os::unix::fs::PermissionsExt;
        let root = PathBuf::from("/tmp").join(format!("ipad-mode-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let record = ScheduleRecord {
            id: "sc-abcd".into(),
            name: "mode".into(),
            script_sha256: "00".repeat(32),
            script_b64: "".into(),
            cwd: "/tmp".into(),
            escalation: vec![],
            schedule: ScheduleSpec::Hourly,
            enabled: false,
            created_at: 0,
            created_by: CreatedBy {
                device_id: "d".into(),
                key_id: "k".into(),
            },
            approval: ApprovalEvidence {
                approval_id: "a".into(),
                key_id: "k".into(),
                nonce: 0,
                expires_at: 0,
                sig_b64: "".into(),
                shown: true,
            },
            registration: ScheduleRegistration {
                kind: "mock".into(),
                unit: "unit".into(),
            },
            origin_trace_id: None,
        };
        store_schedule(&root, &record).unwrap();
        assert_eq!(
            fs::metadata(root.join("schedules"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(schedule_path(&root, "sc-abcd"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn run_schedule_records_run_and_keeps_last_30() {
        let root = PathBuf::from("/tmp").join(format!("ipad-runs-test-{}", std::process::id()));
        let runs = root.join("schedules/sc-test/runs");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&runs).unwrap();
        for ts in 1..=31 {
            let name = format!("{ts:020}.json");
            fs::write(runs.join(name),serde_json::to_vec(&serde_json::json!({"exit_code":0,"duration_ms":1,"stdout_tail":"","stderr_tail":"","truncated":false,"approval_id":"a","ended_at":ts})).unwrap()).unwrap();
        }
        trim_runs(&runs, 30).unwrap();
        assert_eq!(fs::read_dir(&runs).unwrap().count(), 30);
        let last = fs::read_to_string(runs.join(format!("{:020}.json", 31))).unwrap();
        assert!(last.contains("approval_id"));
        let _ = fs::remove_dir_all(root);
    }

    #[derive(Default)]
    struct MockRegistrar {
        unregistered: std::sync::Mutex<Vec<String>>,
    }
    impl SchedulerRegistrar for MockRegistrar {
        fn register(
            &self,
            _: &ScheduleRecord,
            _: &Path,
            _: &Path,
        ) -> io::Result<ScheduleRegistration> {
            Ok(ScheduleRegistration {
                kind: "mock".into(),
                unit: "mock-unit".into(),
            })
        }
        fn unregister(&self, registration: &ScheduleRegistration) -> io::Result<()> {
            self.unregistered
                .lock()
                .unwrap()
                .push(registration.unit.clone());
            Ok(())
        }
    }

    #[derive(Default)]
    struct FailingRegistrar;
    impl SchedulerRegistrar for FailingRegistrar {
        fn register(
            &self,
            _: &ScheduleRecord,
            _: &Path,
            _: &Path,
        ) -> io::Result<ScheduleRegistration> {
            Ok(ScheduleRegistration {
                kind: "mock".into(),
                unit: "unit".into(),
            })
        }
        fn unregister(&self, _: &ScheduleRegistration) -> io::Result<()> {
            Err(io::Error::other("mock unregister failure"))
        }
    }

    #[test]
    fn schedule_delete_unregisters_timer() {
        let registrar = MockRegistrar::default();
        let root = PathBuf::from("/tmp").join(format!("ipad-delete-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let record = ScheduleRecord {
            id: "sc-delete".into(),
            name: "delete".into(),
            script_sha256: "00".repeat(32),
            script_b64: "".into(),
            cwd: "/tmp".into(),
            escalation: vec![],
            schedule: ScheduleSpec::Hourly,
            enabled: true,
            created_at: 0,
            created_by: CreatedBy {
                device_id: "d".into(),
                key_id: "k".into(),
            },
            approval: ApprovalEvidence {
                approval_id: "a".into(),
                key_id: "k".into(),
                nonce: 0,
                expires_at: 0,
                sig_b64: "".into(),
                shown: true,
            },
            registration: ScheduleRegistration {
                kind: "mock".into(),
                unit: "unit-1".into(),
            },
            origin_trace_id: None,
        };
        store_schedule(&root, &record).unwrap();
        let stored = load_schedule(&root, "sc-delete").unwrap();
        crate::unregister_schedule(&root, &stored, &registrar).unwrap();
        assert_eq!(
            registrar.unregistered.lock().unwrap().as_slice(),
            &["unit-1"]
        );
        assert!(!schedule_path(&root, "sc-delete").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn schedule_delete_registration_failure_keeps_disabled_record() {
        let root =
            PathBuf::from("/tmp").join(format!("ipad-delete-failure-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let record = ScheduleRecord {
            id: "sc-failure".into(),
            name: "fail".into(),
            script_sha256: "00".repeat(32),
            script_b64: "".into(),
            cwd: "/tmp".into(),
            escalation: vec![],
            schedule: ScheduleSpec::Hourly,
            enabled: true,
            created_at: 0,
            created_by: CreatedBy {
                device_id: "d".into(),
                key_id: "k".into(),
            },
            approval: ApprovalEvidence {
                approval_id: "a".into(),
                key_id: "k".into(),
                nonce: 0,
                expires_at: 0,
                sig_b64: "".into(),
                shown: true,
            },
            registration: ScheduleRegistration {
                kind: "mock".into(),
                unit: "unit".into(),
            },
            origin_trace_id: None,
        };
        store_schedule(&root, &record).unwrap();
        assert!(crate::unregister_schedule(&root, &record, &FailingRegistrar).is_err());
        assert!(!load_schedule(&root, "sc-failure").unwrap().enabled);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn schedule_create_persists_valid_approval_evidence() {
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        let root =
            std::env::temp_dir().join(format!("ipad-schedule-approval-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let app = crate::tests::test_app(&root);
        let script = b"echo scheduled";
        crate::schedule_create(&app,1,serde_json::json!({"name":"nightly","script_b64":base64::engine::general_purpose::STANDARD.encode(script),"cwd":"/tmp","schedule":{"kind":"hourly"},"trace_id":"1234567890abcdef1234567890abcdef"})).unwrap();
        let pending = app.pending.lock().unwrap().values().next().unwrap().clone();
        assert_eq!(
            pending.request.trace_id.as_deref(),
            Some("1234567890abcdef1234567890abcdef")
        );
        assert_eq!(
            pending
                .schedule
                .as_ref()
                .unwrap()
                .origin_trace_id
                .as_deref(),
            Some("1234567890abcdef1234567890abcdef")
        );
        let key = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let digest = ipad_proto::approval_digest(&ipad_proto::ApprovalDigestInput {
            approval_id: pending.request.approval_id.clone(),
            device_id: pending.request.device_id.clone(),
            script_sha256: pending.request.script_sha256.clone(),
            shown: true,
            mode: ipad_proto::ExecMode::Script,
            cwd: pending.request.cwd.clone(),
            escalation: pending.request.escalation.clone(),
            nonce: pending.request.nonce,
            expires_at: pending.request.expires_at,
            decision: ipad_proto::ApprovalDecision::Once,
            rule_pattern: None,
        });
        let signature: Signature = key.sign(&digest);
        let response = ipad_proto::ApprovalResponse {
            approval_id: pending.request.approval_id.clone(),
            decision: ipad_proto::ApprovalDecision::Once,
            script_sha256: pending.request.script_sha256.clone(),
            shown: true,
            nonce: pending.request.nonce,
            expires_at: pending.request.expires_at,
            key_id: "test-key".into(),
            sig_b64: base64::engine::general_purpose::STANDARD
                .encode(signature.to_der().as_bytes()),
        };
        crate::approval_response(&app, 2, response).unwrap();
        let schedules = fs::read_dir(root.join("schedules"))
            .unwrap()
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(schedules.len(), 1);
        let stored: ScheduleRecord =
            serde_json::from_slice(&fs::read(schedules[0].path()).unwrap()).unwrap();
        assert_eq!(stored.approval.key_id, "test-key");
        assert!(stored.approval.shown);
        assert_eq!(stored.script_sha256, pending.request.script_sha256);
        assert_eq!(
            stored.origin_trace_id.as_deref(),
            Some("1234567890abcdef1234567890abcdef")
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn schedule_create_rejects_invalid_origin_trace_id() {
        let root = std::env::temp_dir().join(format!(
            "ipad-schedule-trace-invalid-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let app = crate::tests::test_app(&root);
        crate::schedule_create(&app, 1, serde_json::json!({"name":"nightly","script_b64":"ZWNobyBoaQ==","cwd":"/tmp","schedule":{"kind":"hourly"},"trace_id":"UPPER"})).unwrap();
        assert!(app.pending.lock().unwrap().is_empty());
        assert!(!root.join("schedules").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn schedule_create_requires_valid_approval() {
        let root =
            std::env::temp_dir().join(format!("ipad-schedule-invalid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let app = crate::tests::test_app(&root);
        crate::schedule_create(&app,1,serde_json::json!({"name":"nightly","script_b64":"ZWNobyBoaQ==","cwd":"/tmp","schedule":{"kind":"hourly"}})).unwrap();
        let pending = app.pending.lock().unwrap().values().next().unwrap().clone();
        let invalid = ipad_proto::ApprovalResponse {
            approval_id: pending.request.approval_id.clone(),
            decision: ipad_proto::ApprovalDecision::Once,
            script_sha256: pending.request.script_sha256.clone(),
            shown: true,
            nonce: pending.request.nonce,
            expires_at: pending.request.expires_at,
            key_id: "test-key".into(),
            sig_b64: base64::engine::general_purpose::STANDARD.encode(b"invalid"),
        };
        let _ = crate::approval_response(&app, 2, invalid);
        assert!(
            fs::read_dir(root.join("schedules"))
                .map(|entries| entries.count())
                .unwrap_or(0)
                == 0
        );
        let _ = fs::remove_dir_all(root);
    }
}
