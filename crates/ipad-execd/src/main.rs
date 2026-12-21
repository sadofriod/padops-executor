use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ipad_policy::{AuditChain, Decision as PolicyDecision, PolicyConfig};
use ipad_proto::{
    decode_frame_body, encode_frame, ApprovalDecision, ApprovalRequest as ProtoApprovalRequest,
    ApprovalResponse, Capabilities, Decision, ExecMode, ExecStartResult, Frame, HelloOk, RpcError,
    RpcRequest, RpcResponse, SessionAttach, Stream, E_APPROVAL_TIMEOUT, E_BUSY, E_INTERNAL,
    E_POLICY_DENIED, E_SESSION_NOT_FOUND, E_SIG, E_TRACE_CONFLICT, E_TRACE_INVALID, E_VERSION,
};
use ipad_sandbox::{NetworkPolicy, SandboxConfig};
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use p256::ecdsa::VerifyingKey;
use portable_pty::{native_pty_system, MasterPty, PtySize, SlavePty};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use uuid::Uuid;

mod schedule;
use ipad_proto::ScheduleSpec;
use schedule::{ApprovalEvidence, ScheduleRecord, SchedulerRegistrar, SystemSchedulerRegistrar};

const MAX_ACTIVE: usize = 3;
const OUTPUT_CHUNK: usize = 4096;
const OUTPUT_DRAIN_BUDGET: usize = 256 * 1024;
const OUTPUT_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const OUTPUT_DRAIN_POLL: std::time::Duration = std::time::Duration::from_millis(15);
const DEFAULT_RING_KIB: usize = 64;
type SessionBuffers = Arc<Mutex<HashMap<(Uuid, u8), ReplayBuffer>>>;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OutputRecord {
    seq: u64,
    stream: u8,
    payload: Vec<u8>,
}

#[derive(Default)]
struct ReplayBuffer {
    records: VecDeque<OutputRecord>,
    bytes: usize,
    next_seq: u64,
    truncated: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
struct PtyRequest {
    cols: u16,
    rows: u16,
}

#[derive(Debug, Deserialize)]
struct ExecStartRequest {
    session_id: Uuid,
    script_b64: String,
    cwd: String,
    timeout_ms: u64,
    mode: ExecMode,
    #[serde(default)]
    pty: Option<PtyRequest>,
    #[serde(default)]
    escalation: Vec<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    trace_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuditListRequest {
    #[serde(default = "default_audit_limit")]
    limit: usize,
    #[serde(default)]
    before_seq: Option<u64>,
    #[serde(default)]
    trace_id: Option<String>,
}

fn default_audit_limit() -> usize {
    50
}

#[derive(Serialize)]
struct AuditVerifyResult {
    ok: bool,
    lines: usize,
    first_bad_line: Option<usize>,
    reason: Option<String>,
    head_sha256: String,
    tail_sha256: String,
}

struct PtyHandles {
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    _slave: Box<dyn SlavePty + Send>,
}

#[derive(Debug, thiserror::Error)]
enum ExecdError {
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    #[error("frame encoding: {0}")]
    Frame(#[from] ipad_proto::FrameError),
    #[error("configuration: {0}")]
    Config(String),
}

#[derive(Debug, thiserror::Error)]
enum ExecError {
    #[error("pipefail requires bash; tried: {attempted}")]
    BashUnavailable { attempted: String },
}

fn prefer_verify_error(
    current: Result<(), ipad_policy::VerifyError>,
    candidate: Result<(), ipad_policy::VerifyError>,
) -> Result<(), ipad_policy::VerifyError> {
    match candidate {
        Err(ipad_policy::VerifyError::BadSignature)
            if !matches!(current, Err(ipad_policy::VerifyError::BadSignature)) =>
        {
            current
        }
        other => other,
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct Config {
    #[serde(default)]
    device_id: String,
    #[serde(default)]
    ro_tools: Vec<String>,
    #[serde(default)]
    policy: PolicyConfigSerde,
    #[serde(skip)]
    authorized_clients: Vec<ClientKey>,
    #[serde(default)]
    sandbox: SandboxConfigSerde,
    #[serde(default = "default_max_concurrent")]
    max_concurrent: usize,
    #[serde(default = "default_ring_kib")]
    ring_kib: usize,
    #[serde(default = "default_log_level")]
    log_level: String,
    #[serde(default)]
    log_max_kib: usize,
    #[serde(default = "default_reap_hours")]
    reap_after_hours: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct PolicyConfigSerde {
    #[serde(default)]
    ro_allow: Vec<String>,
    #[serde(default)]
    forbid_prefixes: Vec<Vec<String>>,
    #[serde(default)]
    sensitive_paths: Vec<String>,
    #[serde(default = "default_ttl")]
    approval_ttl_secs: u64,
}

impl Default for PolicyConfigSerde {
    fn default() -> Self {
        Self {
            ro_allow: Vec::new(),
            forbid_prefixes: Vec::new(),
            sensitive_paths: Vec::new(),
            approval_ttl_secs: default_ttl(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum SandboxNetwork {
    #[default]
    Deny,
    Allow,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct SandboxConfigSerde {
    #[serde(default)]
    network: SandboxNetwork,
    #[serde(default)]
    writable: Vec<PathBuf>,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
}

impl Default for SandboxConfigSerde {
    fn default() -> Self {
        Self {
            writable: Vec::new(),
            network: SandboxNetwork::default(),
            timeout_ms: default_timeout(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ClientKey {
    key_id: String,
    public_key: String,
    #[serde(default)]
    device_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Pending {
    #[serde(default)]
    timeout_ms: u64,
    request: ProtoApprovalRequest,
    script: Vec<u8>,
    cwd: String,
    mode: ExecMode,
    session_id: Uuid,
    #[serde(default)]
    created_at: u64,
    #[serde(default = "default_pending_status")]
    status: String,
    #[serde(default)]
    consumed_at: Option<u64>,
    #[serde(default)]
    pty: Option<PtyRequest>,
    #[serde(default)]
    schedule: Option<PendingSchedule>,
    #[serde(default)]
    trace_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct PendingSchedule {
    id: String,
    name: String,
    script_b64: String,
    schedule: ScheduleSpec,
    #[serde(default)]
    origin_trace_id: Option<String>,
}

fn default_pending_status() -> String {
    "pending".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SessionMeta {
    session_id: Uuid,
    argv: Vec<String>,
    cwd: String,
    started_at: u64,
    started_at_ms: u128,
    decision: String,
    approval_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    mode: ExecMode,
    detachable: bool,
    pty: bool,
    pgid: Option<i32>,
    #[serde(default)]
    stdout_base: u64,
    #[serde(default)]
    stderr_base: u64,
    #[serde(default)]
    trace_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct TraceShow {
    trace_id: String,
    audit: Vec<Value>,
    sessions: Vec<Value>,
    schedule_runs: Vec<Value>,
}

fn trace_show_value(home: &Path, trace_id: &str) -> Result<TraceShow, ExecdError> {
    if !valid_trace_id(trace_id) {
        return Err(ExecdError::Config(
            "trace_id must be 32 lowercase hexadecimal characters".into(),
        ));
    }
    let _bindings = trace_bindings(&home.join("state/traces.jsonl"))?;
    let mut audit = audit_lines(&home.join("state/audit.jsonl"))?
        .into_iter()
        .filter_map(|line| serde_json::from_str::<Value>(&line).ok())
        .filter(|record| record.get("trace_id").and_then(Value::as_str) == Some(trace_id))
        .collect::<Vec<_>>();
    let mut sessions = Vec::new();
    let sessions_root = home.join("state/sessions");
    if let Ok(entries) = fs::read_dir(sessions_root) {
        for entry in entries.flatten() {
            let path = entry.path().join("meta.json");
            if let Ok(meta) = fs::read(path) {
                if let Ok(value) = serde_json::from_slice::<Value>(&meta) {
                    if value.get("trace_id").and_then(Value::as_str) == Some(trace_id) {
                        sessions.push(value);
                    }
                }
            }
        }
    }
    let mut schedule_runs = Vec::new();
    let schedules_root = home.join("schedules");
    if let Ok(schedules) = fs::read_dir(schedules_root) {
        for schedule in schedules.flatten().filter(|entry| entry.path().is_dir()) {
            if let Ok(runs) = fs::read_dir(schedule.path().join("runs")) {
                for run in runs.flatten() {
                    if let Ok(bytes) = fs::read(run.path()) {
                        if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
                            if value.get("trace_id").and_then(Value::as_str) == Some(trace_id) {
                                schedule_runs.push(value);
                            }
                        }
                    }
                }
            }
        }
    }
    audit.sort_by_key(|value| value.get("seq").and_then(Value::as_u64).unwrap_or(0));
    sessions.sort_by_key(|value| value.get("started_at").and_then(Value::as_u64).unwrap_or(0));
    schedule_runs.sort_by_key(|value| value.get("started_at").and_then(Value::as_u64).unwrap_or(0));
    Ok(TraceShow {
        trace_id: trace_id.to_owned(),
        audit,
        sessions,
        schedule_runs,
    })
}

#[derive(Clone)]
struct App {
    config: Config,
    policy: PolicyConfig,
    state: PathBuf,
    sandbox_level: u8,
    pending: Arc<Mutex<HashMap<String, Pending>>>,
    used_nonces: Arc<Mutex<HashSet<u64>>>,
    audit: Arc<Mutex<AuditChain>>,
    active: Arc<Mutex<HashSet<Uuid>>>,
    buffers: SessionBuffers,
    output_seq: Arc<Mutex<HashMap<(Uuid, u8), u64>>>,
    exits: Arc<Mutex<HashMap<Uuid, Value>>>,
    ptys: Arc<Mutex<HashMap<Uuid, PtyHandles>>>,
    sessions_root: PathBuf,
    output: Arc<Mutex<Box<dyn Write + Send>>>,
    registrar: Arc<dyn SchedulerRegistrar>,
    silent: bool,
}

fn write_session_meta(app: &App, meta: &SessionMeta) -> Result<(), ExecdError> {
    let dir = session_dir(app, meta.session_id);
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("meta.json"),
        serde_json::to_vec_pretty(meta).map_err(|error| ExecdError::Config(error.to_string()))?,
    )?;
    Ok(())
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

#[allow(clippy::too_many_arguments)]
fn make_meta(
    _app: &App,
    bash: &Path,
    session_id: Uuid,
    _script: &[u8],
    cwd: &str,
    mode: ExecMode,
    decision: &str,
    approval_id: Option<String>,
    reason: Option<String>,
    pty: bool,
    trace_id: Option<String>,
) -> SessionMeta {
    SessionMeta {
        session_id,
        argv: vec![bash.to_string_lossy().into_owned(), "-s".into()],
        cwd: cwd.into(),
        started_at: now(),
        started_at_ms: now_ms(),
        decision: decision.into(),
        approval_id,
        reason,
        mode,
        detachable: !pty,
        pty,
        pgid: None,
        stdout_base: 0,
        stderr_base: 0,
        trace_id,
    }
}

fn read_meta(app: &App, session_id: Uuid) -> Option<SessionMeta> {
    serde_json::from_slice(&fs::read(session_dir(app, session_id).join("meta.json")).ok()?).ok()
}

fn set_session_pgid(app: &App, session_id: Uuid, pgid: i32, stdout_base: u64, stderr_base: u64) {
    if let Some(mut meta) = read_meta(app, session_id) {
        meta.pgid = Some(pgid);
        meta.stdout_base = stdout_base;
        meta.stderr_base = stderr_base;
        let _ = write_session_meta(app, &meta);
    }
}

fn pgid_alive(pgid: i32) -> bool {
    kill(Pid::from_raw(pgid), None).is_ok()
}

fn scan_sessions(app: &App) -> Result<Vec<Value>, ExecdError> {
    let mut entries = fs::read_dir(&app.sessions_root)?
        .flatten()
        .filter(|entry| entry.path().is_dir())
        .collect::<Vec<_>>();
    entries.sort_by_key(|entry| {
        fs::metadata(entry.path())
            .and_then(|meta| meta.modified())
            .unwrap_or(UNIX_EPOCH)
    });
    let reap_after = app.config.reap_after_hours.saturating_mul(3600);
    for entry in &entries {
        let meta_path = entry.path().join("meta.json");
        let exit_path = entry.path().join("exit.json");
        if exit_path.exists() {
            let created = fs::metadata(&exit_path)
                .and_then(|meta| meta.modified())
                .unwrap_or(SystemTime::now());
            if SystemTime::now()
                .duration_since(created)
                .unwrap_or_default()
                .as_secs()
                > reap_after
            {
                let _ = fs::remove_dir_all(entry.path());
            }
            continue;
        }
        if let Ok(bytes) = fs::read(&meta_path) {
            if let Ok(meta) = serde_json::from_slice::<SessionMeta>(&bytes) {
                let active = app
                    .active
                    .lock()
                    .ok()
                    .is_some_and(|active| active.contains(&meta.session_id));
                let alive = active || meta.pgid.is_some_and(pgid_alive);
                if !alive {
                    let _ = fs::write(exit_path, serde_json::to_vec(&json!({"exit":"unknown","reason":"reaped","session_id":meta.session_id,"detachable":meta.detachable})).unwrap_or_default());
                } else if meta.pty {
                    if let Some(pid) = meta.pgid {
                        let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
                    }
                    let _ = fs::write(exit_path, serde_json::to_vec(&json!({"exit":"unknown","reason":"pty_not_detachable","session_id":meta.session_id,"detachable":false})).unwrap_or_default());
                }
            }
        }
    }
    entries = fs::read_dir(&app.sessions_root)?
        .flatten()
        .filter(|entry| entry.path().is_dir())
        .collect();
    entries.sort_by_key(|entry| {
        fs::metadata(entry.path())
            .and_then(|meta| meta.modified())
            .unwrap_or(UNIX_EPOCH)
    });
    while entries.len() > 20 {
        let Some(oldest) = entries.first() else { break };
        let meta = fs::read(oldest.path().join("meta.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<SessionMeta>(&bytes).ok());
        if meta
            .as_ref()
            .is_some_and(|meta| meta.pgid.is_some_and(pgid_alive))
        {
            let candidate = entries.iter().position(|entry| {
                let meta = fs::read(entry.path().join("meta.json"))
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<SessionMeta>(&bytes).ok());
                !meta
                    .as_ref()
                    .is_some_and(|meta| meta.pgid.is_some_and(pgid_alive))
            });
            if let Some(index) = candidate {
                let entry = entries.remove(index);
                let _ = fs::remove_dir_all(entry.path());
            } else {
                break;
            }
        } else {
            let entry = entries.remove(0);
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    let mut sessions = Vec::new();
    for entry in entries {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(session_id) = Uuid::parse_str(&name) else {
            continue;
        };
        let meta = read_meta(app, session_id);
        let exit = fs::read(entry.path().join("exit.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        let is_active = app
            .active
            .lock()
            .ok()
            .is_some_and(|active| active.contains(&session_id));
        let running = exit.is_none()
            && (is_active
                || meta
                    .as_ref()
                    .is_some_and(|meta| meta.pgid.is_some_and(pgid_alive)));
        let stdout_bytes = if meta.as_ref().is_some_and(|meta| meta.pty) {
            app.output_seq
                .lock()
                .ok()
                .and_then(|offsets| offsets.get(&(session_id, Stream::Pty as u8)).copied())
                .unwrap_or(0)
        } else {
            fs::metadata(stream_log_path(app, session_id, Stream::Stdout as u8))
                .map(|metadata| metadata.len())
                .unwrap_or(0)
                .saturating_add(meta.as_ref().map(|meta| meta.stdout_base).unwrap_or(0))
        };
        let ended_at = if running {
            None
        } else {
            exit.as_ref()
                .and_then(|value| value.get("ended_at"))
                .and_then(Value::as_u64)
                .or_else(|| {
                    fs::metadata(entry.path().join("exit.json"))
                        .ok()
                        .and_then(|metadata| metadata.modified().ok())
                        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                        .map(|duration| duration.as_secs())
                })
        };
        let mode = meta.as_ref().map(|meta| match meta.mode {
            ExecMode::Script => "script",
            ExecMode::Step => "step",
        });
        sessions.push(json!({
            "session_id":session_id,
            "status":if running {"running"} else {"exited"},
            "detachable":meta.as_ref().is_some_and(|meta| meta.detachable),
            "exit":exit,
            "exit_code":exit.as_ref().and_then(|value| value.get("code")).and_then(Value::as_i64),
            "started_at":meta.as_ref().map(|meta| meta.started_at).unwrap_or(0),
            "ended_at":ended_at,
            "stdout_bytes":stdout_bytes,
            "mode":mode,
            "approval_id":meta.as_ref().and_then(|meta| meta.approval_id.clone()),
            "reason":meta.as_ref().and_then(|meta| meta.reason.clone()),
        }));
    }
    Ok(sessions)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

struct Logger {
    level: LogLevel,
    file: Mutex<fs::File>,
}
static LOGGER: OnceLock<Logger> = OnceLock::new();

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn default_ttl() -> u64 {
    120
}
fn default_timeout() -> u64 {
    30_000
}
fn default_max_concurrent() -> usize {
    MAX_ACTIVE
}
fn default_ring_kib() -> usize {
    DEFAULT_RING_KIB
}
fn default_log_level() -> String {
    "info".into()
}
fn default_reap_hours() -> u64 {
    24
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn init_logging(root: &Path, level: &str) -> Result<(), ExecdError> {
    let path = root.join("log/execd.log");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let level = match level.to_ascii_lowercase().as_str() {
        "error" => LogLevel::Error,
        "warn" => LogLevel::Warn,
        "info" => LogLevel::Info,
        "debug" => LogLevel::Debug,
        _ => {
            return Err(ExecdError::Config(
                "log_level must be error|warn|info|debug".into(),
            ))
        }
    };
    let _ = LOGGER.set(Logger {
        level,
        file: Mutex::new(file),
    });
    Ok(())
}

fn log(level: LogLevel, module: &str, message: impl AsRef<str>) {
    let Some(logger) = LOGGER.get() else { return };
    if level > logger.level {
        return;
    }
    let level_name = match level {
        LogLevel::Error => "ERROR",
        LogLevel::Warn => "WARN",
        LogLevel::Info => "INFO",
        LogLevel::Debug => "DEBUG",
    };
    let line = format!(
        "{} {level_name} {module}: {}\n",
        iso8601_now(),
        message.as_ref()
    );
    let _ = io::stderr().lock().write_all(line.as_bytes());
    if let Ok(mut file) = logger.file.lock() {
        let _ = file.write_all(line.as_bytes());
        let _ = file.flush();
    }
}

macro_rules! log_warn { ($($arg:tt)*) => { log(LogLevel::Warn, module_path!(), format!($($arg)*)) }; }
macro_rules! log_info { ($($arg:tt)*) => { log(LogLevel::Info, module_path!(), format!($($arg)*)) }; }
macro_rules! log_debug { ($($arg:tt)*) => { log(LogLevel::Debug, module_path!(), format!($($arg)*)) }; }

fn iso8601_now() -> String {
    let seconds = now() as i64;
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 }.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096).div_euclid(365);
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2).div_euclid(153);
    let day = doy - (153 * mp + 2).div_euclid(5) + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        day_seconds / 3600,
        (day_seconds % 3600) / 60,
        day_seconds % 60
    )
}

fn parse_config(path: &Path) -> Result<Config, ExecdError> {
    let text = fs::read_to_string(path)?;
    let mut config: Config =
        toml::from_str(&text).map_err(|error| ExecdError::Config(error.to_string()))?;
    let auth_path = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("authorized_clients.toml");
    if !auth_path.exists() {
        return Err(ExecdError::Config(format!(
            "missing {}",
            auth_path.display()
        )));
    }
    {
        #[derive(Deserialize)]
        struct AuthorizedClients {
            #[serde(default)]
            authorized_clients: Vec<ClientKey>,
        }
        config.authorized_clients =
            toml::from_str::<AuthorizedClients>(&fs::read_to_string(auth_path)?)
                .map_err(|error| ExecdError::Config(error.to_string()))?
                .authorized_clients;
    }
    Ok(config)
}

fn to_policy(cfg: &PolicyConfigSerde) -> Result<PolicyConfig, ExecdError> {
    let ro_allow = cfg
        .ro_allow
        .iter()
        .map(|hex| {
            if hex.len() != 64 {
                return Err(ExecdError::Config(format!("invalid SHA-256 hash: {hex}")));
            }
            let mut digest = [0_u8; 32];
            let (pairs, _) = hex.as_bytes().as_chunks::<2>();
            for (index, pair) in pairs.iter().enumerate() {
                let value = std::str::from_utf8(pair)
                    .ok()
                    .and_then(|part| u8::from_str_radix(part, 16).ok())
                    .ok_or_else(|| ExecdError::Config(format!("invalid SHA-256 hash: {hex}")))?;
                digest[index] = value;
            }
            Ok(digest)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PolicyConfig {
        ro_allow,
        forbid_prefixes: cfg.forbid_prefixes.clone(),
        sensitive_paths: cfg.sensitive_paths.clone(),
        approval_ttl_secs: cfg.approval_ttl_secs,
    })
}

fn audit_write(app: &App, event: &str, fields: Value) -> Result<(), ExecdError> {
    let mut record = fields.as_object().cloned().unwrap_or_default();
    if !record.contains_key("trace_id") {
        let session_id = record
            .get("session_id")
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok());
        let trace_id = session_id
            .and_then(|session_id| read_meta(app, session_id))
            .and_then(|meta| meta.trace_id)
            .or_else(|| {
                let approval_id = record.get("approval_id")?.as_str()?;
                app.pending
                    .lock()
                    .ok()?
                    .get(approval_id)
                    .and_then(|pending| pending.request.trace_id.clone())
            });
        if let Some(trace_id) = trace_id {
            record.insert("trace_id".into(), Value::String(trace_id));
        }
    }
    record.insert("event".into(), Value::String(event.to_owned()));
    record.insert("ts".into(), Value::from(now()));
    record.insert("uid".into(), Value::from(nix::unistd::getuid().as_raw()));
    let mut audit = app
        .audit
        .lock()
        .map_err(|_| ExecdError::Config("audit lock poisoned".into()))?;
    let line = audit.append(&Value::Object(record));
    let path = app.state.join("audit.jsonl");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{line}")?;
    Ok(())
}

fn valid_trace_id(trace_id: &str) -> bool {
    trace_id.len() == 32
        && trace_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct TraceBinding {
    trace_id: String,
    script_sha256: String,
    session_id: Uuid,
    ts: u64,
}

fn trace_bindings(path: &Path) -> Result<Vec<TraceBinding>, ExecdError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    text.lines()
        .map(|line| {
            serde_json::from_str(line).map_err(|error| ExecdError::Config(error.to_string()))
        })
        .collect()
}

fn trace_binding(app: &App, trace_id: &str) -> Result<Option<TraceBinding>, ExecdError> {
    Ok(trace_bindings(&app.state.join("traces.jsonl"))?
        .into_iter()
        .find(|binding| binding.trace_id == trace_id))
}

fn append_trace_binding(
    app: &App,
    trace_id: &str,
    script_sha256: &str,
    session_id: Uuid,
) -> Result<(), ExecdError> {
    let path = app.state.join("traces.jsonl");
    fs::create_dir_all(&app.state)?;
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::fs::PermissionsExt;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        file
    };
    #[cfg(not(unix))]
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    serde_json::to_writer(
        &mut file,
        &TraceBinding {
            trace_id: trace_id.to_owned(),
            script_sha256: script_sha256.to_owned(),
            session_id,
            ts: now(),
        },
    )
    .map_err(|error| ExecdError::Config(error.to_string()))?;
    writeln!(file)?;
    Ok(())
}

fn fresh_trace_id(app: &App) -> Result<String, ExecdError> {
    loop {
        let trace_id = Uuid::new_v4().simple().to_string();
        if !trace_id_known(app, &trace_id)? {
            return Ok(trace_id);
        }
    }
}

fn trace_id_known(app: &App, trace_id: &str) -> Result<bool, ExecdError> {
    if trace_binding(app, trace_id)?.is_some() {
        return Ok(true);
    }
    let has_trace = |value: &Value| value.get("trace_id").and_then(Value::as_str) == Some(trace_id);
    for line in audit_lines(&app.state.join("audit.jsonl"))? {
        if serde_json::from_str::<Value>(&line).is_ok_and(|value| has_trace(&value)) {
            return Ok(true);
        }
    }
    if let Ok(entries) = fs::read_dir(&app.sessions_root) {
        for entry in entries.flatten() {
            if fs::read(entry.path().join("meta.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .is_some_and(|value| has_trace(&value))
            {
                return Ok(true);
            }
        }
    }
    let home = app.state.parent().unwrap_or_else(|| Path::new("."));
    if let Ok(schedules) = fs::read_dir(home.join("schedules")) {
        for schedule in schedules.flatten() {
            if schedule.path().extension().is_some_and(|ext| ext == "json")
                && fs::read(schedule.path())
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                    .is_some_and(|value| {
                        value.get("origin_trace_id").and_then(Value::as_str) == Some(trace_id)
                    })
            {
                return Ok(true);
            }
            if let Ok(runs) = fs::read_dir(schedule.path().join("runs")) {
                if runs.flatten().any(|entry| {
                    fs::read(entry.path())
                        .ok()
                        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                        .is_some_and(|value| has_trace(&value))
                }) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn audit_lines(path: &Path) -> Result<Vec<String>, ExecdError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    Ok(text.lines().map(str::to_owned).collect())
}

fn audit_verify_result(path: &Path) -> Result<AuditVerifyResult, ExecdError> {
    let lines = audit_lines(path)?;
    let tail_sha256 = lines
        .first()
        .and_then(|line| serde_json::from_str::<Value>(line).ok())
        .and_then(|record| {
            record
                .get("hash")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "0".repeat(64));
    match AuditChain::verify_detailed(&lines) {
        Ok((_, head_sha256)) => Ok(AuditVerifyResult {
            ok: true,
            lines: lines.len(),
            first_bad_line: None,
            reason: None,
            head_sha256,
            tail_sha256,
        }),
        Err((first_bad_line, reason)) => {
            let head_sha256 = lines
                .get(first_bad_line.saturating_sub(2))
                .and_then(|line| serde_json::from_str::<Value>(line).ok())
                .and_then(|record| {
                    record
                        .get("hash")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "0".repeat(64));
            Ok(AuditVerifyResult {
                ok: false,
                lines: lines.len(),
                first_bad_line: Some(first_bad_line),
                reason: Some(reason.to_owned()),
                head_sha256,
                tail_sha256,
            })
        }
    }
}

fn audit_list(app: &App, id: u64, params: AuditListRequest) -> Result<(), ExecdError> {
    let limit = params.limit.clamp(1, 200);
    let lines = audit_lines(&app.state.join("audit.jsonl"))?;
    let mut records = lines
        .into_iter()
        .map(|line| {
            let record: Value = serde_json::from_str(&line)
                .map_err(|error| ExecdError::Config(error.to_string()))?;
            let seq = record
                .get("seq")
                .and_then(Value::as_u64)
                .ok_or_else(|| ExecdError::Config("audit record missing seq".into()))?;
            Ok((seq, record))
        })
        .collect::<Result<Vec<_>, ExecdError>>()?;
    let filtered_trace = params.trace_id.clone();
    if let Some(trace_id) = filtered_trace.as_deref() {
        records
            .retain(|(_, record)| record.get("trace_id").and_then(Value::as_str) == Some(trace_id));
    }
    let total = records.len();
    records.sort_by_key(|record| std::cmp::Reverse(record.0));
    if let Some(before_seq) = params.before_seq {
        records.retain(|(seq, _)| *seq < before_seq);
    }
    let has_more = records.len() > limit;
    records.truncate(limit);
    let next_before_seq = has_more
        .then(|| records.last().map(|(seq, _)| *seq))
        .flatten();
    let entries = records
        .into_iter()
        .map(|(_, record)| record)
        .collect::<Vec<_>>();
    response(
        app,
        id,
        Some(json!({"entries":entries,"next_before_seq":next_before_seq,"total":total})),
        None,
    )
}

fn write_frame(app: &App, frame: &Frame) -> Result<(), ExecdError> {
    let mut out = app
        .output
        .lock()
        .map_err(|_| ExecdError::Config("stdout lock poisoned".into()))?;
    out.write_all(&encode_frame(frame)?)?;
    out.flush()?;
    Ok(())
}

fn response(
    app: &App,
    id: u64,
    result: Option<Value>,
    error: Option<RpcError>,
) -> Result<(), ExecdError> {
    let envelope = RpcResponse {
        jsonrpc: "2.0".into(),
        id,
        result,
        error,
    };
    let text =
        serde_json::to_string(&envelope).map_err(|error| ExecdError::Config(error.to_string()))?;
    write_frame(app, &Frame::Control { text })
}

fn result_value<T: Serialize>(value: T) -> Result<Value, ExecdError> {
    serde_json::to_value(value).map_err(|error| ExecdError::Config(error.to_string()))
}

fn error(app: &App, id: u64, code: i32, message: &str) -> Result<(), ExecdError> {
    response(
        app,
        id,
        None,
        Some(RpcError {
            code,
            message: message.to_owned(),
        }),
    )
}

fn append_pending(app: &App) -> Result<(), ExecdError> {
    let mut pending = app
        .pending
        .lock()
        .map_err(|_| ExecdError::Config("pending lock poisoned".into()))?;
    let current_time = now();
    let ttl = app.policy.approval_ttl_secs;
    let before = pending.len();
    pending.retain(|_, entry| {
        let terminal = matches!(entry.status.as_str(), "approved" | "denied" | "executed");
        if terminal {
            let consumed_at = entry.consumed_at.unwrap_or(entry.created_at);
            current_time.saturating_sub(consumed_at) <= ttl
        } else {
            true
        }
    });

    let serialize = |entries: &HashMap<String, Pending>| {
        serde_json::to_vec_pretty(entries).map_err(|error| ExecdError::Config(error.to_string()))
    };
    let mut bytes = serialize(&pending)?;
    while bytes.len() > 256 * 1024 && !pending.is_empty() {
        let oldest = pending
            .iter()
            .filter(|(_, entry)| entry.status != "pending")
            .min_by_key(|(_, entry)| entry.created_at)
            .map(|(id, _)| id.clone());
        let Some(oldest) = oldest else {
            return Err(ExecdError::Config(
                "pending approvals exceed 256 KiB while preserving waiting approvals".into(),
            ));
        };
        pending.remove(&oldest);
        bytes = serialize(&pending)?;
    }
    log_info!(
        "pending_pruned removed={} kept={}",
        before - pending.len(),
        pending.len()
    );
    let tmp = app.state.join("pending.json.tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(tmp, app.state.join("pending.json"))?;
    Ok(())
}

fn expire_pending(app: &App, current_time: u64) -> Result<(), ExecdError> {
    let expired = {
        let mut pending = app
            .pending
            .lock()
            .map_err(|_| ExecdError::Config("pending lock poisoned".into()))?;
        let ids = pending
            .iter()
            .filter(|(_, entry)| {
                entry.status == "pending" && current_time >= entry.request.expires_at
            })
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        ids.into_iter()
            .filter_map(|id| pending.remove(&id).map(|entry| (id, entry)))
            .collect::<Vec<_>>()
    };
    if expired.is_empty() {
        return Ok(());
    }
    append_pending(app)?;
    for (approval_id, entry) in expired {
        audit_write(
            app,
            "approval",
            json!({"trace_id":entry.request.trace_id,"approval_id":approval_id,"result":"expired","reason":"expired"}),
        )?;
        write_notification(
            app,
            "approval.expired",
            json!({"approval_id":approval_id,"session_id":entry.session_id,"code":E_APPROVAL_TIMEOUT}),
        )?;
    }
    Ok(())
}

fn script_digest(script: &[u8]) -> String {
    let digest = Sha256::digest(script);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn resolve_bash() -> Result<PathBuf, ExecError> {
    let override_path = std::env::var_os("IPAD_EXECD_BASH");
    let candidates: Vec<PathBuf> = match override_path {
        Some(path) if path.is_empty() => {
            return Err(ExecError::BashUnavailable {
                attempted: "IPAD_EXECD_BASH=\"\" (bash lookup disabled)".into(),
            });
        }
        Some(path) => vec![PathBuf::from(path)],
        None => vec![PathBuf::from("/bin/bash"), PathBuf::from("/usr/bin/bash")],
    };
    let mut attempted = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        attempted.push(candidate.display().to_string());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(&candidate).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            }) {
                return Ok(candidate);
            }
        }
        #[cfg(not(unix))]
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(ExecError::BashUnavailable {
        attempted: attempted.join(", "),
    })
}

fn exec_start(app: &App, id: u64, req: ExecStartRequest) -> Result<(), ExecdError> {
    if req
        .trace_id
        .as_deref()
        .is_some_and(|trace_id| !valid_trace_id(trace_id))
    {
        return error(
            app,
            id,
            E_TRACE_INVALID,
            "trace_id must be 32 lowercase hexadecimal characters",
        );
    }
    let trace_id = match req.trace_id.clone() {
        Some(trace_id) => trace_id,
        None => fresh_trace_id(app)?,
    };
    expire_pending(app, now())?;
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(200).collect::<String>());
    if let Some(pty) = req.pty.filter(|_| !req.escalation.is_empty()) {
        audit_write(
            app,
            "decision",
            json!({"trace_id":trace_id,"session_id":req.session_id,"decision":"denied","escalation":req.escalation,"reason":"pty_escalation_not_allowed","session_reason":reason,"pty":{"cols":pty.cols,"rows":pty.rows}}),
        )?;
        return error(
            app,
            id,
            E_POLICY_DENIED,
            "PTY sessions cannot use escalation",
        );
    }
    if let Some(value) = req.escalation.iter().find(|value| value.as_str() != "root") {
        audit_write(
            app,
            "decision",
            json!({"trace_id":trace_id,"session_id":req.session_id,"decision":"denied","escalation":req.escalation,"reason":"unknown_escalation","session_reason":reason}),
        )?;
        return error(
            app,
            id,
            E_POLICY_DENIED,
            &format!("unknown escalation value: {value}"),
        );
    }
    let bash = match resolve_bash() {
        Ok(path) => path,
        Err(ExecError::BashUnavailable { attempted }) => {
            return error(
                app,
                id,
                E_INTERNAL,
                &format!("pipefail requires bash; tried: {attempted}"),
            );
        }
    };
    let script = match STANDARD.decode(&req.script_b64) {
        Ok(script) => script,
        Err(_) => return error(app, id, E_POLICY_DENIED, "invalid script encoding"),
    };
    let digest_hex = script_digest(&script);
    if let Some(binding) = trace_binding(app, &trace_id)? {
        if binding.script_sha256 != digest_hex {
            audit_write(
                app,
                "decision",
                json!({"trace_id":trace_id,"session_id":req.session_id,"decision":"denied","reason":"trace_conflict","script_sha256":digest_hex,"bound_script_sha256":binding.script_sha256}),
            )?;
            return error(
                app,
                id,
                E_TRACE_CONFLICT,
                "trace_id is already bound to a different script",
            );
        }
    } else {
        append_trace_binding(app, &trace_id, &digest_hex, req.session_id)?;
    }
    let digest: [u8; 32] = Sha256::digest(&script).into();
    let args = vec![bash.to_string_lossy().into_owned(), "-s".to_owned()];
    let mut nonce_source = || Uuid::new_v4().as_u64_pair().0;
    let mut policy = app.policy.clone();
    if !req.escalation.is_empty() {
        policy.ro_allow.retain(|allowlisted| allowlisted != &digest);
    }
    let script_denial = ipad_policy::evaluate_script(&policy, &script);
    let decision = script_denial.clone().unwrap_or_else(|| {
        ipad_policy::evaluate(&policy, &digest, &args, now(), &mut nonce_source)
    });
    let session_id = req.session_id;

    if let PolicyDecision::Denied { rule } = &decision {
        audit_write(
            app,
            "decision",
            json!({"trace_id":trace_id,"session_id":session_id,"decision":"denied","rule":rule,"reason":if script_denial.is_some() { "script_pattern" } else { "policy_pattern" },"escalation":req.escalation.clone()}),
        )?;
        let value = result_value(ExecStartResult {
            decision: Decision::Denied,
            session_id,
            sandbox_level: app.sandbox_level,
            approval_id: None,
            trace_id: Some(trace_id),
        })?;
        return response(app, id, Some(value), None);
    }

    match decision {
        PolicyDecision::RunAllowlisted => {
            let run_id = Uuid::new_v4();
            write_run_audit_copy(app, run_id, &script).map_err(|error| {
                ExecdError::Config(format!(
                    "session_id={session_id}: failed to persist audit script: {error}"
                ))
            })?;
            {
                let mut active = app
                    .active
                    .lock()
                    .map_err(|_| ExecdError::Config("active lock poisoned".into()))?;
                if active.len() >= app.config.max_concurrent {
                    drop(active);
                    audit_write(
                        app,
                        "decision",
                        json!({"trace_id":trace_id,"session_id":session_id,"decision":"busy","escalation":req.escalation.clone()}),
                    )?;
                    return error(app, id, E_BUSY, "maximum concurrent sessions reached");
                }
                active.insert(session_id);
            }
            let meta = make_meta(
                app,
                &bash,
                session_id,
                &script,
                &req.cwd,
                req.mode,
                "run",
                None,
                reason.clone(),
                req.pty.is_some(),
                Some(trace_id.clone()),
            );
            let session_directory = session_dir(app, session_id);
            fs::create_dir_all(&session_directory)?;
            write_session_meta(app, &meta)?;
            audit_write(
                app,
                "decision",
                json!({"trace_id":trace_id,"session_id":session_id,"decision":"run","escalation":req.escalation.clone(),"reason":reason}),
            )?;
            audit_write(
                app,
                "execution",
                json!({"trace_id":trace_id,"session_id":session_id,"run_id":run_id,"script_sha256":digest_hex,"result":"started","escalation":req.escalation.clone(),"reason":reason}),
            )?;
            let value = result_value(ExecStartResult {
                decision: Decision::Run,
                session_id,
                sandbox_level: app.sandbox_level,
                approval_id: None,
                trace_id: Some(trace_id.clone()),
            })?;
            response(app, id, Some(value), None)?;
            run_session(
                app.clone(),
                session_id,
                run_id,
                script,
                req.cwd,
                req.timeout_ms,
                req.pty,
                None,
                req.escalation,
                Some(trace_id),
            );
        }
        PolicyDecision::NeedsApproval {
            approval_id,
            nonce,
            expires_at,
        } => {
            let request = ProtoApprovalRequest {
                approval_id: approval_id.clone(),
                device_id: app.config.device_id.clone(),
                script_sha256: digest_hex,
                mode: req.mode,
                cwd: req.cwd.clone(),
                escalation: req.escalation.clone(),
                nonce,
                expires_at,
                trace_id: Some(trace_id.clone()),
            };
            let pending = Pending {
                timeout_ms: req.timeout_ms,
                request,
                script,
                cwd: req.cwd,
                mode: req.mode,
                session_id,
                created_at: now(),
                status: "pending".into(),
                consumed_at: None,
                pty: req.pty,
                schedule: None,
                trace_id: Some(trace_id.clone()),
            };
            let meta = make_meta(
                app,
                &bash,
                session_id,
                &pending.script,
                &pending.cwd,
                pending.mode,
                "needs_approval",
                Some(approval_id.clone()),
                reason.clone(),
                pending.pty.is_some(),
                Some(trace_id.clone()),
            );
            write_session_meta(app, &meta)?;
            let pty_audit = pending
                .pty
                .map(|pty| json!({"cols":pty.cols,"rows":pty.rows}));
            app.pending
                .lock()
                .map_err(|_| ExecdError::Config("pending lock poisoned".into()))?
                .insert(approval_id.clone(), pending);
            append_pending(app)?;
            audit_write(
                app,
                "decision",
                json!({"trace_id":trace_id,"session_id":session_id,"decision":"needs_approval","approval_id":approval_id,"nonce":nonce,"escalation":req.escalation.clone(),"reason":reason,"pty":pty_audit.clone()}),
            )?;
            audit_write(
                app,
                "approval",
                json!({"trace_id":trace_id,"session_id":session_id,"approval_id":approval_id,"result":"requested","pty":pty_audit}),
            )?;
            let value = result_value(ExecStartResult {
                decision: Decision::NeedsApproval,
                session_id,
                sandbox_level: app.sandbox_level,
                approval_id: Some(approval_id.clone()),
                trace_id: Some(trace_id.clone()),
            })?;
            response(app, id, Some(value), None)?;
            let pending = app
                .pending
                .lock()
                .map_err(|_| ExecdError::Config("pending lock poisoned".into()))?
                .get(&approval_id)
                .cloned()
                .ok_or_else(|| ExecdError::Config("pending approval disappeared".into()))?;
            let request = pending.request;
            write_notification(
                app,
                "approval.request",
                json!({
                    "approval_id": request.approval_id,
                    "session_id": pending.session_id,
                    "device_id": request.device_id,
                    "script_sha256": request.script_sha256,
                    "mode": request.mode,
                    "cwd": request.cwd,
                    "escalation": request.escalation,
                    "nonce": request.nonce,
                    "expires_at": request.expires_at,
                    "trace_id": request.trace_id,
                }),
            )?;
        }
        PolicyDecision::Denied { .. } => unreachable!(),
    }
    Ok(())
}

fn approval_response(app: &App, id: u64, resp: ApprovalResponse) -> Result<(), ExecdError> {
    // 授权按「密钥材料」判定，key_id 只是标签：客户端在 UI 与 e2e 下用的是不同
    // Secure Enclave key，硬按 id 匹配会把合法签名判成 unknown_key（-32021）。
    let decode = |b64: &str| {
        STANDARD
            .decode(b64)
            .ok()
            .and_then(|bytes| VerifyingKey::from_sec1_bytes(&bytes).ok())
    };
    let mut keys: Vec<(p256::ecdsa::VerifyingKey, Option<String>)> = Vec::new();
    if let Some(matched) = app
        .config
        .authorized_clients
        .iter()
        .find(|client| client.key_id == resp.key_id)
        .and_then(|client| decode(&client.public_key).map(|key| (key, client.device_id.clone())))
    {
        keys.push(matched);
    }
    for client in &app.config.authorized_clients {
        if client.key_id == resp.key_id {
            continue;
        }
        if let Some(key) = decode(&client.public_key) {
            keys.push((key, client.device_id.clone()));
        }
    }
    let Some(_) = keys.first() else {
        audit_write(
            app,
            "approval",
            json!({"approval_id":resp.approval_id,"result":"rejected","reason":"unknown_key"}),
        )?;
        return error(app, id, E_SIG, "unknown approval key");
    };
    let persisted: HashMap<String, Pending> = fs::read(app.state.join("pending.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    let pending = app
        .pending
        .lock()
        .map_err(|_| ExecdError::Config("pending lock poisoned".into()))?
        .get(&resp.approval_id)
        .cloned()
        .or_else(|| persisted.get(&resp.approval_id).cloned());
    let Some(pending) = pending else {
        audit_write(
            app,
            "approval",
            json!({"approval_id":resp.approval_id,"result":"rejected","reason":"unknown_id"}),
        )?;
        return error(app, id, E_SIG, "unknown approval id");
    };
    let trace_id = pending.request.trace_id.clone();
    app.pending
        .lock()
        .map_err(|_| ExecdError::Config("pending lock poisoned".into()))?
        .entry(resp.approval_id.clone())
        .or_insert_with(|| pending.clone());
    let request = ipad_policy::ApprovalRequest {
        approval_id: pending.request.approval_id.clone(),
        device_id: pending.request.device_id.clone(),
        script_sha256: pending.request.script_sha256.clone(),
        mode: match pending.request.mode {
            ExecMode::Script => "script",
            ExecMode::Step => "step",
        }
        .into(),
        cwd: pending.request.cwd.clone(),
        escalation: pending.request.escalation.clone(),
        nonce: pending.request.nonce,
        expires_at: pending.request.expires_at,
        // trace_id is intentionally excluded from ApprovalRequest/digest inputs.
    };
    let verification = {
        let mut used = app
            .used_nonces
            .lock()
            .map_err(|_| ExecdError::Config("nonce lock poisoned".into()))?;
        // 只在签名验证通过时才提交 nonce，避免试错污染的 key 消耗掉重放保护。
        let mut outcome = Err(ipad_policy::VerifyError::BadSignature);
        let mut verified_device = None;
        let mut device_mismatch = false;
        for (key, device_id) in &keys {
            let mut trial = used.clone();
            let result = ipad_policy::verify_approval(&request, &resp, key, now(), &mut trial);
            if result.is_ok() {
                verified_device = device_id.clone();
                if device_id
                    .as_deref()
                    .is_some_and(|device_id| device_id != request.device_id)
                {
                    device_mismatch = true;
                    outcome = Err(ipad_policy::VerifyError::BadId);
                } else {
                    *used = trial;
                    outcome = result;
                }
                break;
            }
            if matches!(result, Err(ipad_policy::VerifyError::BadSignature)) {
                outcome = prefer_verify_error(outcome, result);
            } else {
                outcome = result;
                break;
            }
        }
        (outcome.map(|()| verified_device), device_mismatch)
    };
    if let (Err(reason), device_mismatch) = &verification {
        if *reason == ipad_policy::VerifyError::NotMember && resp.decision == ApprovalDecision::Deny
        {
            if let Ok(mut pending_entries) = app.pending.lock() {
                if let Some(entry) = pending_entries.get_mut(&resp.approval_id) {
                    entry.status = "denied".into();
                    entry.consumed_at = Some(now());
                }
            }
            append_pending(app)?;
        }
        audit_write(
            app,
            "approval",
            json!({"trace_id":trace_id,"approval_id":resp.approval_id,"result":"rejected","reason":if *device_mismatch { "device_mismatch".to_owned() } else { reason.to_string() }}),
        )?;
        if *device_mismatch {
            return error(
                app,
                id,
                E_SIG,
                "approval key is not authorized for this device",
            );
        }
        return error(app, id, E_SIG, &reason.to_string());
    }
    if let Ok(mut pending_entries) = app.pending.lock() {
        if let Some(entry) = pending_entries.get_mut(&resp.approval_id) {
            entry.status = "approved".into();
            entry.consumed_at = Some(now());
        }
    }
    append_pending(app)?;
    if persisted
        .get(&resp.approval_id)
        .is_some_and(|entry| script_digest(&entry.script) != pending.request.script_sha256)
    {
        audit_write(
            app,
            "approval",
            json!({"trace_id":trace_id,"approval_id":resp.approval_id,"result":"rejected","reason":"DigestMismatch"}),
        )?;
        return error(app, id, E_SIG, "DigestMismatch");
    }
    audit_write(
        app,
        "approval",
        json!({"trace_id":trace_id,"approval_id":resp.approval_id,"result":"approved","key_id":resp.key_id,"nonce":resp.nonce}),
    )?;
    if let Some(schedule_req) = pending.schedule.clone() {
        return approve_schedule(app, id, pending, schedule_req, resp);
    }
    let session_id = pending.session_id;
    {
        let mut active = app
            .active
            .lock()
            .map_err(|_| ExecdError::Config("active lock poisoned".into()))?;
        if active.len() >= app.config.max_concurrent {
            drop(active);
            audit_write(
                app,
                "decision",
                json!({"trace_id":trace_id,"session_id":session_id,"decision":"busy","escalation":pending.request.escalation.clone()}),
            )?;
            return error(app, id, E_BUSY, "maximum concurrent sessions reached");
        }
        active.insert(session_id);
    }
    audit_write(
        app,
        "execution",
        json!({"trace_id":trace_id,"session_id":session_id,"result":"started","escalation":pending.request.escalation.clone()}),
    )?;
    let run_id = Uuid::new_v4();
    if script_digest(&pending.script) != pending.request.script_sha256 {
        app.active
            .lock()
            .ok()
            .map(|mut active| active.remove(&session_id));
        audit_write(
            app,
            "execution",
            json!({"trace_id":trace_id,"session_id":session_id,"result":"rejected","reason":"digest_mismatch"}),
        )?;
        return error(app, id, E_SIG, "DigestMismatch");
    }
    write_run_audit_copy(app, run_id, &pending.script).map_err(|error| {
        ExecdError::Config(format!(
            "session_id={session_id}: failed to persist audit script: {error}"
        ))
    })?;
    audit_write(
        app,
        "execution",
        json!({"trace_id":trace_id,"session_id":session_id,"run_id":run_id,"script_sha256":pending.request.script_sha256,"result":"started","escalation":pending.request.escalation.clone()}),
    )?;
    response(
        app,
        id,
        Some(
            json!({"decision":"run","session_id":session_id,"sandbox_level":app.sandbox_level,"approval_id":resp.approval_id,"trace_id":pending.request.trace_id}),
        ),
        None,
    )?;
    run_session(
        app.clone(),
        session_id,
        run_id,
        pending.script,
        pending.cwd,
        pending.timeout_ms,
        pending.pty,
        Some(resp.approval_id.clone()),
        pending.request.escalation,
        pending.request.trace_id,
    );
    Ok(())
}

fn schedule_create(app: &App, id: u64, params: Value) -> Result<(), ExecdError> {
    #[derive(Deserialize)]
    struct Request {
        name: String,
        script_b64: String,
        cwd: String,
        #[serde(default)]
        escalation: Vec<String>,
        schedule: ScheduleSpec,
        #[serde(default)]
        trace_id: Option<String>,
    }
    let req: Request = match serde_json::from_value(params) {
        Ok(req) => req,
        Err(parse_error) => {
            return error(app, id, E_INTERNAL, &format!("bad_params: {parse_error}"))
        }
    };
    if req
        .trace_id
        .as_deref()
        .is_some_and(|trace_id| !valid_trace_id(trace_id))
    {
        return error(
            app,
            id,
            E_TRACE_INVALID,
            "trace_id must be 32 lowercase hexadecimal characters",
        );
    }
    if let Err(message) = schedule::validate_spec(&req.schedule) {
        return error(app, id, E_POLICY_DENIED, &message);
    }
    if req.name.trim().is_empty() || req.name.len() > 200 {
        return error(app, id, E_POLICY_DENIED, "name must contain 1..=200 bytes");
    }
    if req.escalation.iter().any(|value| value != "root") {
        return error(app, id, E_POLICY_DENIED, "unknown escalation value");
    }
    let script = match STANDARD.decode(&req.script_b64) {
        Ok(script) => script,
        Err(_) => return error(app, id, E_POLICY_DENIED, "invalid script encoding"),
    };
    if let Some(PolicyDecision::Denied { rule }) =
        ipad_policy::evaluate_script(&app.policy, &script)
    {
        audit_write(
            app,
            "decision",
            json!({"decision":"denied","rule":rule,"method":"schedule.create"}),
        )?;
        return error(app, id, E_POLICY_DENIED, &rule);
    }
    let digest = script_digest(&script);
    let hash: [u8; 32] = Sha256::digest(&script).into();
    let mut nonce_source = || Uuid::new_v4().as_u64_pair().0;
    let mut policy_config = app.policy.clone();
    policy_config.ro_allow.retain(|allowed| allowed != &hash);
    let policy = ipad_policy::evaluate(
        &policy_config,
        &hash,
        &["bash".into(), "-s".into()],
        now(),
        &mut nonce_source,
    );
    let PolicyDecision::NeedsApproval {
        approval_id,
        nonce,
        expires_at,
    } = policy
    else {
        return error(
            app,
            id,
            E_SIG,
            "schedule creation requires explicit approval",
        );
    };
    let approval = ProtoApprovalRequest {
        approval_id: approval_id.clone(),
        device_id: app.config.device_id.clone(),
        script_sha256: digest,
        mode: ExecMode::Script,
        cwd: req.cwd.clone(),
        escalation: req.escalation.clone(),
        nonce,
        expires_at,
        trace_id: req.trace_id.clone(),
    };
    let sched = PendingSchedule {
        id: format!("sc-{}", Uuid::new_v4().simple()),
        name: req.name,
        script_b64: req.script_b64,
        schedule: req.schedule,
        origin_trace_id: req.trace_id.clone(),
    };
    let pending = Pending {
        request: approval.clone(),
        timeout_ms: 0,
        script,
        cwd: req.cwd,
        mode: ExecMode::Script,
        session_id: Uuid::new_v4(),
        created_at: now(),
        status: "pending".into(),
        consumed_at: None,
        pty: None,
        schedule: Some(sched),
        trace_id: req.trace_id.clone(),
    };
    app.pending
        .lock()
        .map_err(|_| ExecdError::Config("pending lock poisoned".into()))?
        .insert(approval_id.clone(), pending.clone());
    append_pending(app)?;
    audit_write(
        app,
        "approval",
        json!({"approval_id":approval_id,"result":"requested","method":"schedule.create"}),
    )?;
    response(
        app,
        id,
        Some(json!({"decision":"needs_approval","approval_id":approval_id})),
        None,
    )?;
    write_notification(
        app,
        "approval.request",
        json!({
            "approval_id":approval.approval_id,"session_id":pending.session_id,"device_id":approval.device_id,
            "script_sha256":approval.script_sha256,"mode":"script","cwd":approval.cwd,
            "escalation":approval.escalation,"nonce":approval.nonce,"expires_at":approval.expires_at,
            "trace_id":approval.trace_id,
            "schedule_name":pending.schedule.as_ref().map(|value|&value.name),"schedule":pending.schedule.as_ref().map(|value|&value.schedule)
        }),
    )
}

fn approve_schedule(
    app: &App,
    id: u64,
    pending: Pending,
    schedule_req: PendingSchedule,
    resp: ApprovalResponse,
) -> Result<(), ExecdError> {
    if script_digest(&pending.script) != pending.request.script_sha256 {
        audit_write(
            app,
            "approval",
            json!({"approval_id":resp.approval_id,"result":"rejected","reason":"DigestMismatch"}),
        )?;
        return error(app, id, E_SIG, "DigestMismatch");
    }
    let key_id = resp.key_id.clone();
    let evidence = ApprovalEvidence {
        approval_id: resp.approval_id.clone(),
        key_id,
        nonce: resp.nonce,
        expires_at: resp.expires_at,
        sig_b64: resp.sig_b64,
        shown: resp.shown,
    };
    let mut record = ScheduleRecord::from_approved(
        schedule_req.id,
        schedule_req.name,
        pending.request.script_sha256.clone(),
        schedule_req.script_b64,
        pending.cwd,
        pending.request.escalation.clone(),
        schedule_req.schedule,
        now(),
        pending.request.device_id.clone(),
        evidence,
    );
    record.origin_trace_id = schedule_req.origin_trace_id.clone();
    let home = app
        .state
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let executable = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("ipad-execd"));
    record.enabled = false;
    schedule::store_schedule(&home, &record)?;
    match app.registrar.register(&record, &home, &executable) {
        Ok(registration) => {
            record.registration = registration;
            record.enabled = true;
            schedule::store_schedule(&home, &record)?;
        }
        Err(registration_error) => {
            record.enabled = false;
            let _ = schedule::store_schedule(&home, &record);
            audit_write(
                app,
                "schedule_registration_failed",
                json!({"trace_id":record.origin_trace_id,"schedule_id":record.id,"approval_id":record.approval.approval_id,"error":registration_error.to_string()}),
            )?;
            return error(
                app,
                id,
                E_INTERNAL,
                &format!("schedule registration failed: {registration_error}"),
            );
        }
    }
    schedule::store_schedule(&home, &record)?;
    audit_write(
        app,
        "schedule_created",
        json!({"trace_id":record.origin_trace_id,"schedule_id":record.id,"approval_id":record.approval.approval_id,"script_sha256":record.script_sha256,"registration":record.registration.kind}),
    )?;
    response(
        app,
        id,
        Some(
            json!({"id":record.id,"enabled":record.enabled,"registration":{"kind":record.registration.kind}}),
        ),
        None,
    )
}

fn schedule_list(app: &App, id: u64) -> Result<(), ExecdError> {
    let root = app.state.parent().unwrap_or_else(|| Path::new("."));
    response(
        app,
        id,
        Some(Value::Array(schedule_list_value(root, now())?)),
        None,
    )
}

fn schedule_list_value(root: &Path, now_at: u64) -> Result<Vec<Value>, ExecdError> {
    let dir = root.join("schedules");
    let mut entries = Vec::new();
    if dir.exists() {
        for entry in fs::read_dir(dir)?.flatten() {
            if entry.path().extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let Ok(schedule) = serde_json::from_slice::<ScheduleRecord>(
                &fs::read(entry.path()).unwrap_or_default(),
            ) else {
                continue;
            };
            let runs = root.join("schedules").join(&schedule.id).join("runs");
            let mut last_run = schedule::last_run(&runs);
            if let Some(value) = last_run.as_mut() {
                *value = json!({"code":value.get("exit_code"),"ended_at":value.get("ended_at"),"duration_ms":value.get("duration_ms")});
            }
            entries.push(json!({"id":schedule.id,"name":schedule.name,"enabled":schedule.enabled,"schedule":schedule.schedule,
                "next_run_at":if schedule.enabled { schedule::next_run_at(&schedule.schedule,now_at) } else { None },
                "last_run":last_run,"registration":{"kind":schedule.registration.kind}}));
        }
    }
    entries.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    Ok(entries)
}

fn schedule_runs(app: &App, id: u64, params: Value) -> Result<(), ExecdError> {
    let schedule_id = params
        .get("schedule_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !schedule::validate_id(schedule_id) {
        return error(app, id, E_INTERNAL, "invalid schedule id");
    }
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(30)
        .min(30) as usize;
    let root = app.state.parent().unwrap_or_else(|| Path::new("."));
    if !schedule::schedule_path(root, schedule_id).exists() {
        return error(app, id, E_INTERNAL, "schedule not found");
    }
    let runs_dir = root.join("schedules").join(schedule_id).join("runs");
    let mut runs = fs::read_dir(runs_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| serde_json::from_slice::<Value>(&fs::read(entry.path()).ok()?).ok())
        .collect::<Vec<_>>();
    runs.sort_by(|a, b| {
        b.get("ended_at")
            .and_then(Value::as_u64)
            .cmp(&a.get("ended_at").and_then(Value::as_u64))
    });
    runs.truncate(limit);
    response(app, id, Some(Value::Array(runs)), None)
}

fn schedule_delete(app: &App, id: u64, params: Value) -> Result<(), ExecdError> {
    let schedule_id = params
        .get("schedule_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !schedule::validate_id(schedule_id) {
        return error(app, id, E_INTERNAL, "invalid schedule id");
    }
    let root = app.state.parent().unwrap_or_else(|| Path::new("."));
    let record = match schedule::load_schedule(root, schedule_id) {
        Ok(value) => value,
        Err(_) => return error(app, id, E_INTERNAL, "schedule not found"),
    };
    if let Err(failure) = unregister_schedule(root, &record, app.registrar.as_ref()) {
        audit_write(
            app,
            "schedule_registration_failed",
            json!({"schedule_id":schedule_id,"operation":"unregister","error":failure.to_string()}),
        )?;
        return error(
            app,
            id,
            E_INTERNAL,
            &format!("schedule unregister failed: {failure}"),
        );
    }
    audit_write(
        app,
        "schedule_deleted",
        json!({"schedule_id":schedule_id,"approval_id":record.approval.approval_id}),
    )?;
    response(app, id, Some(json!({"deleted":true})), None)
}

fn unregister_schedule(
    root: &Path,
    record: &ScheduleRecord,
    registrar: &dyn SchedulerRegistrar,
) -> io::Result<()> {
    if let Err(error) = registrar.unregister(&record.registration) {
        let mut disabled = record.clone();
        disabled.enabled = false;
        schedule::store_schedule(root, &disabled)?;
        return Err(error);
    }
    fs::remove_file(schedule::schedule_path(root, &record.id))?;
    let _ = fs::remove_dir_all(root.join("schedules").join(&record.id));
    Ok(())
}

fn schedule_set_enabled(app: &App, id: u64, params: Value) -> Result<(), ExecdError> {
    let schedule_id = params
        .get("schedule_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !schedule::validate_id(schedule_id) {
        return error(app, id, E_INTERNAL, "invalid schedule id");
    }
    let enabled = params
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let root = app.state.parent().unwrap_or_else(|| Path::new("."));
    let mut record = match schedule::load_schedule(root, schedule_id) {
        Ok(value) => value,
        Err(_) => return error(app, id, E_INTERNAL, "schedule not found"),
    };
    if enabled && record.enabled {
        return response(app, id, Some(json!({"enabled":enabled})), None);
    }
    if enabled {
        let executable = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("ipad-execd"));
        record.enabled = true;
        schedule::store_schedule(root, &record)?;
        record.registration = match app.registrar.register(&record, root, &executable) {
            Ok(value) => value,
            Err(failure) => {
                record.enabled = false;
                schedule::store_schedule(root, &record)?;
                audit_write(
                    app,
                    "schedule_registration_failed",
                    json!({"schedule_id":schedule_id,"operation":"register","error":failure.to_string()}),
                )?;
                return error(
                    app,
                    id,
                    E_INTERNAL,
                    &format!("schedule registration failed: {failure}"),
                );
            }
        };
    } else if let Err(failure) = unregister_existing_schedule(&record, app.registrar.as_ref()) {
        record.enabled = false;
        schedule::store_schedule(root, &record)?;
        audit_write(
            app,
            "schedule_registration_failed",
            json!({"schedule_id":schedule_id,"operation":"unregister","error":failure.to_string()}),
        )?;
        return error(
            app,
            id,
            E_INTERNAL,
            &format!("schedule unregister failed: {failure}"),
        );
    }
    record.enabled = enabled;
    schedule::store_schedule(root, &record)?;
    audit_write(
        app,
        "schedule_enabled",
        json!({"schedule_id":schedule_id,"enabled":enabled,"approval_id":record.approval.approval_id}),
    )?;
    response(app, id, Some(json!({"enabled":enabled})), None)
}

fn unregister_existing_schedule(
    record: &ScheduleRecord,
    registrar: &dyn SchedulerRegistrar,
) -> io::Result<()> {
    if record.registration.kind == "pending" {
        Ok(())
    } else {
        registrar.unregister(&record.registration)
    }
}

fn run_schedule_cli(id: &str, home: &Path) -> Result<(), ExecdError> {
    if !schedule::validate_id(id) {
        return Err(ExecdError::Config("invalid schedule id".into()));
    }
    let record = schedule::load_schedule(home, id)?;
    if !record.enabled {
        return Err(ExecdError::Config("schedule is disabled".into()));
    }
    let script = STANDARD
        .decode(&record.script_b64)
        .map_err(|error| ExecdError::Config(error.to_string()))?;
    let audit_path = home.join("state/audit.jsonl");
    let mut chain = AuditChain::new();
    if audit_path.exists() {
        let audit_text = fs::read_to_string(&audit_path)?;
        let lines = audit_text.lines().map(str::to_owned).collect::<Vec<_>>();
        AuditChain::verify(&lines).map_err(ExecdError::Config)?;
        for line in audit_text.lines() {
            let mut value: Value = serde_json::from_str(line)
                .map_err(|error| ExecdError::Config(error.to_string()))?;
            if let Some(fields) = value.as_object_mut() {
                fields.remove("seq");
                fields.remove("prev");
                fields.remove("hash");
            }
            chain.append(&value);
        }
    }
    let app = build_silent_app(home, chain)?;
    let trace_id = loop {
        let trace_id = fresh_trace_id(&app)?;
        if record.origin_trace_id.as_deref() != Some(trace_id.as_str()) {
            break trace_id;
        }
    };
    if script_digest(&script) != record.script_sha256 {
        audit_write(
            &app,
            "schedule_hash_mismatch",
            json!({"trace_id":trace_id,"schedule_id":record.id,"approval_id":record.approval.approval_id,"expected":record.script_sha256,"actual":script_digest(&script)}),
        )?;
        return Err(ExecdError::Config("schedule script hash mismatch".into()));
    }
    let session_id = Uuid::new_v4();
    append_trace_binding(&app, &trace_id, &record.script_sha256, session_id)?;
    let started = now();
    let bash = resolve_bash().map_err(|error| ExecdError::Config(error.to_string()))?;
    let meta = make_meta(
        &app,
        &bash,
        session_id,
        &script,
        &record.cwd,
        ExecMode::Script,
        "scheduled",
        Some(record.approval.approval_id.clone()),
        None,
        false,
        Some(trace_id.clone()),
    );
    write_session_meta(&app, &meta)?;
    let output_root = home
        .join("schedules")
        .join(id)
        .join(".output")
        .join(Uuid::new_v4().to_string());
    let _ = fs::remove_dir_all(&output_root);
    fs::create_dir_all(&output_root)?;
    let mut run_app = app.clone();
    run_app.sessions_root = output_root.clone();
    let result = execute_blocking(
        &run_app,
        session_id,
        &script,
        &record.cwd,
        app.config.sandbox.timeout_ms,
        None,
        &record.escalation,
    );
    let ExecutionOutcome {
        code,
        duration,
        output_truncated,
        ..
    } = result?;
    let stdout = tail_file(
        &stream_log_path(&run_app, session_id, Stream::Stdout as u8),
        65536,
    )?;
    let stderr = tail_file(
        &stream_log_path(&run_app, session_id, Stream::Stderr as u8),
        65536,
    )?;
    let truncated = output_truncated || stdout.1 || stderr.1;
    let ended = now();
    let run = json!({"trace_id":trace_id,"session_id":session_id,"schedule_id":id,"exit_code":code,"duration_ms":duration,"stdout_tail":tail_string(&stdout.0),"stderr_tail":tail_string(&stderr.0),"truncated":truncated,"approval_id":record.approval.approval_id,"ended_at":ended,"started_at":started});
    let runs = home.join("schedules").join(id).join("runs");
    fs::create_dir_all(&runs)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            home.join("schedules").join(id),
            fs::Permissions::from_mode(0o700),
        )?;
        fs::set_permissions(&runs, fs::Permissions::from_mode(0o700))?;
    }
    store_run_record(home, id, started, &run)?;
    schedule::trim_runs(&runs, 30)?;
    let _ = fs::remove_dir_all(output_root);
    audit_write(
        &app,
        "schedule_run",
        json!({"trace_id":trace_id,"session_id":session_id,"schedule_id":id,"approval_id":record.approval.approval_id,"code":code,"duration_ms":duration}),
    )?;
    println!(
        "{}",
        json!({"ok":true,"schedule_id":id,"exit_code":code,"duration_ms":duration})
    );
    Ok(())
}

fn store_run_record(root: &Path, id: &str, timestamp: u64, run: &Value) -> Result<(), ExecdError> {
    let runs = root.join("schedules").join(id).join("runs");
    fs::create_dir_all(&runs)?;
    let mut run_ts = timestamp;
    let mut path = runs.join(format!("{run_ts}.json"));
    while path.exists() {
        run_ts = run_ts.saturating_add(1);
        path = runs.join(format!("{run_ts}.json"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        serde_json::to_writer_pretty(&mut file, run)
            .map_err(|error| ExecdError::Config(error.to_string()))?;
    }
    #[cfg(not(unix))]
    fs::write(
        path,
        serde_json::to_vec_pretty(run).map_err(|error| ExecdError::Config(error.to_string()))?,
    )?;
    Ok(())
}

fn build_silent_app(home: &Path, audit: AuditChain) -> Result<App, ExecdError> {
    let config = parse_config(&home.join("config.toml"))?;
    let policy = to_policy(&config.policy)?;
    let state = home.join("state");
    let sessions_root = state.join("sessions");
    fs::create_dir_all(&sessions_root)?;
    Ok(App {
        config,
        policy,
        state,
        sandbox_level: 0,
        pending: Arc::new(Mutex::new(HashMap::new())),
        used_nonces: Arc::new(Mutex::new(HashSet::new())),
        audit: Arc::new(Mutex::new(audit)),
        active: Arc::new(Mutex::new(HashSet::new())),
        buffers: Arc::new(Mutex::new(HashMap::new())),
        output_seq: Arc::new(Mutex::new(HashMap::new())),
        exits: Arc::new(Mutex::new(HashMap::new())),
        ptys: Arc::new(Mutex::new(HashMap::new())),
        sessions_root,
        output: Arc::new(Mutex::new(Box::new(io::sink()))),
        registrar: Arc::new(SystemSchedulerRegistrar),
        silent: true,
    })
}

fn tail_file(path: &Path, limit: usize) -> io::Result<(Vec<u8>, bool)> {
    let bytes = fs::read(path).unwrap_or_default();
    let truncated = bytes.len() > limit;
    Ok((
        bytes[bytes.len().saturating_sub(limit)..].to_vec(),
        truncated,
    ))
}

fn tail_string(bytes: &[u8]) -> String {
    let mut value = String::from_utf8_lossy(bytes).into_owned();
    if value.len() > 65536 {
        let mut end = 65536;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        value.truncate(end);
    }
    value
}

fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

fn write_run_audit_copy(app: &App, run_id: Uuid, script: &[u8]) -> Result<PathBuf, ExecdError> {
    let path = app.state.join("runs").join(format!("{run_id}.sh"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?
            .write_all(script)?;
    }
    #[cfg(not(unix))]
    fs::write(&path, script)?;
    Ok(path)
}

#[allow(clippy::too_many_arguments)]
fn run_session(
    app: App,
    session_id: Uuid,
    run_id: Uuid,
    script: Vec<u8>,
    cwd: String,
    timeout_ms: u64,
    pty: Option<PtyRequest>,
    approval_id: Option<String>,
    escalation: Vec<String>,
    trace_id: Option<String>,
) {
    let app_for_task = app.clone();
    tokio::task::spawn_blocking(move || {
        let result = execute_blocking(
            &app_for_task,
            session_id,
            &script,
            &cwd,
            timeout_ms,
            pty,
            &escalation,
        );
        match result {
            Ok(ExecutionOutcome {
                code,
                duration,
                output_truncated,
                timed_out,
            }) => {
                let buffers = app.buffers.lock().ok();
                let meta = read_meta(&app, session_id);
                if meta.as_ref().and_then(|meta| meta.trace_id.as_deref()) != trace_id.as_deref() {
                    log_warn!("session trace_id changed unexpectedly session={session_id}");
                }
                let truncated = !meta.as_ref().is_some_and(|meta| meta.detachable)
                    && spill_exists(&app, session_id);
                let last_seq = buffers
                    .as_ref()
                    .map(|buffers| {
                        buffers
                            .iter()
                            .filter(|((id, _), _)| *id == session_id)
                            .map(|(_, buffer)| buffer.next_seq)
                            .max()
                            .unwrap_or(0)
                    })
                    .unwrap_or(0);
                drop(buffers);
                let spill_present = spill_exists(&app, session_id);
                if output_truncated {
                    let _ = audit_write(
                        &app,
                        "output_drain_timeout",
                        json!({"trace_id":trace_id,"session_id":session_id,"timeout_ms":OUTPUT_DRAIN_TIMEOUT.as_millis()}),
                    );
                }
                let stdout_offset = app
                    .output_seq
                    .lock()
                    .ok()
                    .and_then(|offsets| offsets.get(&(session_id, Stream::Stdout as u8)).copied())
                    .unwrap_or(0);
                let stderr_offset = app
                    .output_seq
                    .lock()
                    .ok()
                    .and_then(|offsets| offsets.get(&(session_id, Stream::Stderr as u8)).copied())
                    .unwrap_or(0);
                let last_seq = if meta.as_ref().is_some_and(|meta| meta.detachable) {
                    stdout_offset.max(stderr_offset)
                } else {
                    last_seq
                };
                let exit = json!({"trace_id":trace_id,"session_id":session_id,"code":code,"timed_out":timed_out,"last_seq":last_seq,"stdout_offset":stdout_offset,"stderr_offset":stderr_offset,"duration_ms":duration,"sandbox_denied":[],"truncated":output_truncated || truncated || (!meta.as_ref().is_some_and(|meta| meta.detachable) && spill_present),"detachable":meta.as_ref().is_some_and(|meta| meta.detachable),"pty":meta.as_ref().is_some_and(|meta| meta.pty)});
                let mut exit = exit;
                if let Some(object) = exit.as_object_mut() {
                    object.insert("ended_at".into(), Value::from(now()));
                }
                if let Ok(mut exits) = app.exits.lock() {
                    exits.insert(session_id, exit.clone());
                }
                let _ = fs::write(
                    session_dir(&app, session_id).join("exit.json"),
                    serde_json::to_vec(&exit).unwrap_or_default(),
                );
                let _ = audit_write(
                    &app,
                    "execution",
                    json!({"trace_id":trace_id,"session_id":session_id,"result":"exit","code":code,"duration_ms":duration,"output_truncated":output_truncated,"escalation":escalation}),
                );
                let exit_text = serde_json::to_string(
                    &json!({"jsonrpc":"2.0","method":"exec.exit","params":exit}),
                )
                .unwrap_or_default();
                finish_active(&app, session_id);
                if let Err(error) = write_frame(&app, &Frame::Control { text: exit_text }) {
                    log_warn!("failed to send exit frame: {error}");
                }
            }
            Err(error) => {
                log_warn!("execution failed: {error}");
                let meta = read_meta(&app, session_id);
                let exit = json!({"trace_id":trace_id,"session_id":session_id,"code":127,"timed_out":false,"reason":error.to_string(),"last_seq":0,"duration_ms":0,"sandbox_denied":[],"truncated":false,"detachable":meta.as_ref().is_some_and(|meta| meta.detachable),"pty":meta.as_ref().is_some_and(|meta| meta.pty),"ended_at":now()});
                let _ = fs::write(
                    session_dir(&app, session_id).join("exit.json"),
                    serde_json::to_vec(&exit).unwrap_or_default(),
                );
                finish_active(&app, session_id);
                let _ = write_notification(&app, "exec.exit", exit);
                let _ = audit_write(
                    &app,
                    "execution",
                    json!({"trace_id":trace_id,"session_id":session_id,"run_id":run_id,"script_sha256":script_digest(&script),"result":"spawn_error","reason":error.to_string(),"escalation":escalation}),
                );
            }
        }
        if let Some(approval_id) = approval_id {
            if let Ok(mut pending_entries) = app.pending.lock() {
                if let Some(entry) = pending_entries.get_mut(&approval_id) {
                    entry.status = "executed".into();
                    entry.consumed_at = Some(now());
                }
            }
            if let Err(error) = append_pending(&app) {
                log_warn!("failed to persist completed approval {approval_id}: {error}");
            }
        }
    });
}

struct ExecutionOutcome {
    code: i32,
    duration: u64,
    output_truncated: bool,
    timed_out: bool,
}

fn wait_with_deadline(
    child: &mut ipad_sandbox::SandboxChild,
    deadline: Instant,
) -> io::Result<(std::process::ExitStatus, bool)> {
    let pid = child.id() as i32;
    let group = Pid::from_raw(-pid);
    let poll = Duration::from_millis(15);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok((status, false));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        std::thread::sleep(remaining.min(poll));
    }
    if kill(group, Signal::SIGTERM) == Err(nix::errno::Errno::ESRCH) {
        // A very short deadline can expire before the child calls setsid.
        let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
    }
    let grace = Instant::now() + Duration::from_secs(2);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        let remaining = grace.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let _ = kill(group, Signal::SIGKILL);
            return Ok((child.wait()?, true));
        }
        std::thread::sleep(remaining.min(poll));
    };
    // Descendants that ignored SIGTERM can outlive the leader.
    while kill(group, None).is_ok() {
        let remaining = grace.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let _ = kill(group, Signal::SIGKILL);
            break;
        }
        std::thread::sleep(remaining.min(poll));
    }
    Ok((status, true))
}

fn execute_blocking(
    app: &App,
    session_id: Uuid,
    script: &[u8],
    cwd: &str,
    timeout_ms: u64,
    pty: Option<PtyRequest>,
    escalation: &[String],
) -> Result<ExecutionOutcome, ExecdError> {
    let timeout_ms = if timeout_ms == 0 {
        app.config.sandbox.timeout_ms
    } else {
        timeout_ms
    }
    .min(86_400_000);
    let bash = resolve_bash().map_err(|error| ExecdError::Config(error.to_string()))?;
    let start = Instant::now();
    let output_dir = session_dir(app, session_id);
    fs::create_dir_all(&output_dir)?;
    let mut writable = app.config.sandbox.writable.clone();
    let mut pty_reader = None;
    let mut pty_path = None;
    let args = if let Some(size) = pty {
        let system = native_pty_system();
        let pair = system
            .openpty(PtySize {
                rows: size.rows,
                cols: size.cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|error| ExecdError::Config(error.to_string()))?;
        let slave_path = pair
            .master
            .tty_name()
            .ok_or_else(|| ExecdError::Config("PTY slave name unavailable".into()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&slave_path, fs::Permissions::from_mode(0o666))?;
        }
        let reader = pair
            .master
            .try_clone_reader()
            .map_err(|error| ExecdError::Config(error.to_string()))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|error| ExecdError::Config(error.to_string()))?;
        let writer = Arc::new(Mutex::new(writer));
        app.ptys
            .lock()
            .map_err(|_| ExecdError::Config("PTY map poisoned".into()))?
            .insert(
                session_id,
                PtyHandles {
                    writer: writer.clone(),
                    master: Arc::new(Mutex::new(pair.master)),
                    _slave: pair.slave,
                },
            );
        pty_reader = Some(reader);
        pty_path = Some(slave_path.clone());
        writable.push(slave_path.clone());
        vec![
            bash.to_string_lossy().into_owned(),
            "-c".to_owned(),
            format!(
                "cd {} && exec 4<&0 && exec 3<> {} && exec {} /dev/fd/4 <&3 >&3 2>&3",
                shell_quote(Path::new(cwd)),
                shell_quote(&slave_path),
                shell_quote(&bash)
            ),
        ]
    } else {
        let stdout_path = stream_log_path(app, session_id, Stream::Stdout as u8);
        let stderr_path = stream_log_path(app, session_id, Stream::Stderr as u8);
        fs::File::create(&stdout_path)?;
        fs::File::create(&stderr_path)?;
        vec![
            bash.to_string_lossy().into_owned(),
            "-c".to_owned(),
            format!(
                "cd {} && exec {} -s",
                shell_quote(Path::new(cwd)),
                shell_quote(&bash)
            ),
        ]
    };
    let stdout_file = if pty_path.is_some() {
        None
    } else {
        Some(
            OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(stream_log_path(app, session_id, Stream::Stdout as u8))?,
        )
    };
    let stderr_file = if pty_path.is_some() {
        None
    } else {
        Some(
            OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(stream_log_path(app, session_id, Stream::Stderr as u8))?,
        )
    };
    let cfg = SandboxConfig {
        writable,
        network: match app.config.sandbox.network {
            SandboxNetwork::Deny => NetworkPolicy::Deny,
            SandboxNetwork::Allow => NetworkPolicy::Allow,
        },
        preserve_uid: escalation.iter().any(|value| value == "root"),
        ..SandboxConfig::default()
    };
    let (stdout_file, stderr_file) = if let Some(slave_path) = pty_path.as_ref() {
        (
            Some(OpenOptions::new().write(true).open(slave_path)?),
            Some(OpenOptions::new().write(true).open(slave_path)?),
        )
    } else {
        (stdout_file, stderr_file)
    };
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());
    let spawn = ipad_sandbox::spawn_with_io_new_session(
        &cfg,
        &args,
        &[("PATH".into(), path)],
        script,
        stdout_file,
        stderr_file,
    );
    let mut child = spawn.map_err(|error| {
        if let Ok(mut ptys) = app.ptys.lock() {
            ptys.remove(&session_id);
        }
        ExecdError::Config(error.to_string())
    })?;
    let pid = child.id() as i32;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    if pty.is_none() {
        set_session_pgid(app, session_id, pid, 0, 0);
    }
    let complete = Arc::new(AtomicBool::new(false));
    let reader_thread = pty_reader
        .map(|mut reader| {
            let app = app.clone();
            let reader_ready = app.output.clone();
            std::thread::spawn(move || {
                let mut chunk = vec![0_u8; OUTPUT_CHUNK];
                loop {
                    match reader.read(&mut chunk) {
                        Ok(0) => break,
                        Err(_) => break,
                        Ok(count) => {
                            emit_chunk(&app, session_id, Stream::Pty, &chunk[..count]);
                        }
                    }
                }
                drop(reader_ready);
                true
            })
        })
        .or_else(|| {
            if pty.is_some() {
                return None;
            }
            let app = app.clone();
            let complete = complete.clone();
            let output_seq = app.output_seq.clone();
            let pidfile = output_dir.join("pgid");
            let stdout = stream_log_path(&app, session_id, Stream::Stdout as u8);
            let stderr = stream_log_path(&app, session_id, Stream::Stderr as u8);
            Some(std::thread::spawn(move || {
                let stdout_base = read_meta(&app, session_id)
                    .map(|meta| meta.stdout_base)
                    .unwrap_or(0);
                let stderr_base = read_meta(&app, session_id)
                    .map(|meta| meta.stderr_base)
                    .unwrap_or(0);
                let mut raw_read = [0_u64; 2];
                let mut seen = [0_u64; 2];
                let mut tail_seq = [0_u64; 2];
                for (index, path) in [&stdout, &stderr].into_iter().enumerate() {
                    let base = if index == 0 { stdout_base } else { stderr_base };
                    if let Ok(mut file) = fs::File::open(path) {
                        if let Ok(metadata) = file.metadata() {
                            if metadata.len() > base {
                                let start = 0;
                                if file.seek(SeekFrom::Start(start)).is_ok() {
                                    let length = metadata.len() as usize;
                                    let mut bytes = vec![0; length];
                                    if file.read_exact(&mut bytes).is_ok() {
                                        raw_read[index] = metadata.len();
                                        seen[index] = metadata.len();
                                        let stream = if index == 0 {
                                            Stream::Stdout
                                        } else {
                                            Stream::Stderr
                                        };
                                        let mut seq = base + start;
                                        for chunk in bytes.chunks(OUTPUT_CHUNK) {
                                            emit_detached_chunk_at(
                                                &app, session_id, stream, seq, chunk,
                                            );
                                            seq += chunk.len() as u64;
                                        }
                                        if let Ok(mut offsets) = output_seq.lock() {
                                            offsets.insert(
                                                (session_id, stream as u8),
                                                base + metadata.len(),
                                            );
                                        }
                                        tail_seq[index] = base + metadata.len();
                                    }
                                }
                            }
                        }
                    }
                }
                let mut pgid_recorded = false;
                let mut drain_deadline = None;
                loop {
                    if !pgid_recorded {
                        if let Ok(value) = fs::read_to_string(&pidfile) {
                            if let Ok(pgid) = value.trim().parse::<i32>() {
                                set_session_pgid(&app, session_id, pgid, stdout_base, stderr_base);
                                pgid_recorded = true;
                            }
                        }
                    }
                    for (index, (stream, path)) in
                        [(Stream::Stdout, &stdout), (Stream::Stderr, &stderr)]
                            .into_iter()
                            .enumerate()
                    {
                        if let Ok(mut file) = fs::File::open(path) {
                            if let Ok(metadata) = file.metadata() {
                                let mut relative = raw_read[index];
                                if metadata.len() < seen[index] {
                                    raw_read[index] = 0;
                                    seen[index] = 0;
                                    relative = 0;
                                }
                                let mut budget = OUTPUT_DRAIN_BUDGET;
                                while budget > 0 {
                                    let Ok(metadata) = file.metadata() else {
                                        break;
                                    };
                                    if metadata.len() <= relative
                                        || file.seek(SeekFrom::Start(relative)).is_err()
                                    {
                                        break;
                                    }
                                    let length = (metadata.len() - relative)
                                        .min(OUTPUT_CHUNK as u64)
                                        .min(budget as u64)
                                        as usize;
                                    let mut bytes = vec![0_u8; length];
                                    match file.read(&mut bytes) {
                                        Ok(0) | Err(_) => break,
                                        Ok(count) => {
                                            relative += count as u64;
                                            raw_read[index] = relative;
                                            seen[index] = relative;
                                            budget -= count;
                                            let seq = tail_seq[index];
                                            emit_detached_chunk_at(
                                                &app,
                                                session_id,
                                                stream,
                                                seq,
                                                &bytes[..count],
                                            );
                                            tail_seq[index] = seq + count as u64;
                                            output_seq.lock().unwrap().insert(
                                                (session_id, stream as u8),
                                                tail_seq[index],
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if complete.load(Ordering::Acquire) {
                        let deadline = *drain_deadline.get_or_insert_with(|| {
                            std::time::Instant::now() + OUTPUT_DRAIN_TIMEOUT
                        });
                        let caught_up =
                            [&stdout, &stderr]
                                .into_iter()
                                .enumerate()
                                .all(|(index, path)| {
                                    fs::metadata(path)
                                        .map(|metadata| raw_read[index] == metadata.len())
                                        .unwrap_or(false)
                                });
                        let process_tree_exited = read_meta(&app, session_id)
                            .and_then(|meta| meta.pgid)
                            .is_none_or(|pgid| !pgid_alive(pgid));
                        if caught_up && process_tree_exited {
                            break true;
                        }
                        if std::time::Instant::now() >= deadline {
                            break false;
                        }
                    }
                    std::thread::sleep(OUTPUT_DRAIN_POLL);
                }
            }))
        });
    let result = wait_with_deadline(&mut child, deadline);
    complete.store(true, Ordering::Release);
    if let Ok(mut ptys) = app.ptys.lock() {
        ptys.remove(&session_id);
    }
    let output_truncated = reader_thread
        .and_then(|thread| thread.join().ok())
        .is_some_and(|drained| !drained);
    let (status, timed_out) = result?;
    let code = status.code().unwrap_or(128);
    if timed_out {
        audit_write(
            app,
            "exec_timeout",
            json!({"session_id":session_id,"timeout_ms":timeout_ms}),
        )?;
    }
    Ok(ExecutionOutcome {
        code: if timed_out { 124 } else { code },
        duration: start.elapsed().as_millis() as u64,
        output_truncated,
        timed_out,
    })
}

fn session_dir(app: &App, session_id: Uuid) -> PathBuf {
    app.sessions_root.join(session_id.to_string())
}

fn spill_path(app: &App, session_id: Uuid, stream: u8) -> PathBuf {
    let name = match stream {
        0 => "pty",
        1 => "stdout",
        _ => "stderr",
    };
    session_dir(app, session_id).join(format!("{name}.spill"))
}

fn stream_log_path(app: &App, session_id: Uuid, stream: u8) -> PathBuf {
    let name = match stream {
        0 => "pty.log",
        1 => "stdout.log",
        _ => "stderr.log",
    };
    session_dir(app, session_id).join(name)
}

fn emit_chunk(app: &App, session_id: Uuid, stream: Stream, payload: &[u8]) -> u64 {
    let seq = app
        .output_seq
        .lock()
        .ok()
        .and_then(|offsets| offsets.get(&(session_id, stream as u8)).copied())
        .unwrap_or(0);
    emit_chunk_at(app, session_id, stream, seq, payload)
}

fn emit_chunk_at(app: &App, session_id: Uuid, stream: Stream, seq: u64, payload: &[u8]) -> u64 {
    if app.silent {
        return seq.saturating_add(payload.len() as u64);
    }
    let mut output = match app.output.lock() {
        Ok(output) => output,
        Err(_) => return 0,
    };
    let (spilled, evicted) = {
        let mut buffers = match app.buffers.lock() {
            Ok(buffers) => buffers,
            Err(_) => return 0,
        };
        let buffer = buffers.entry((session_id, stream as u8)).or_default();
        buffer.next_seq = seq.saturating_add(payload.len() as u64);
        let record = OutputRecord {
            seq,
            stream: stream as u8,
            payload: payload.to_vec(),
        };
        buffer.bytes += record.payload.len();
        buffer.records.push_back(record.clone());
        let mut spilled = Vec::new();
        let mut evicted = Vec::new();
        while app.config.log_max_kib > 0 && buffer.bytes > app.config.ring_kib.saturating_mul(1024)
        {
            if let Some(old) = buffer.records.pop_front() {
                buffer.bytes = buffer.bytes.saturating_sub(old.payload.len());
                buffer.truncated = true;
                spilled.push(old.clone());
                evicted.push(old.clone());
            } else {
                break;
            }
        }
        (spilled, evicted)
    };
    for old in spilled {
        if let Err(error) = append_spill(app, session_id, old.stream, &old) {
            log_warn!("failed to append output spill: {error}");
        }
    }
    let spill_dir = session_dir(app, session_id);
    let mut spill_buffers: HashMap<u8, Vec<OutputRecord>> = HashMap::new();
    for old in evicted {
        spill_buffers.entry(old.stream).or_default().push(old);
    }
    for (stream, records) in spill_buffers {
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(spill_dir.join(format!(
                "{}.spill",
                match stream {
                    0 => "pty",
                    1 => "stdout",
                    _ => "stderr",
                }
            )))
        {
            for record in records {
                let _ = serde_json::to_writer(&mut file, &record);
                let _ = file.write_all(b"\n");
            }
        }
    }
    let record = OutputRecord {
        seq,
        stream: stream as u8,
        payload: payload.to_vec(),
    };
    if stream == Stream::Pty {
        if let Err(error) = append_output_log(app, session_id, &record) {
            log_warn!("failed to persist output record: {error}");
        }
    }
    let path = stream_log_path(app, session_id, stream as u8);
    let write_result = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(payload));
    if let Err(error) = write_result {
        log_warn!("could not append session output: {error}");
    }
    let encoded = match encode_frame(&Frame::Output {
        session_id,
        stream,
        seq,
        payload: payload.to_vec(),
    }) {
        Ok(encoded) => encoded,
        Err(error) => {
            log_warn!("could not encode output frame: {error}");
            return seq;
        }
    };
    if let Err(error) = output.write_all(&encoded).and_then(|()| output.flush()) {
        log_warn!("failed to send output frame: {error}");
    }
    seq
}

fn emit_detached_chunk_at(
    app: &App,
    session_id: Uuid,
    stream: Stream,
    seq: u64,
    payload: &[u8],
) -> u64 {
    if app.silent {
        return seq.saturating_add(payload.len() as u64);
    }
    let encoded = match encode_frame(&Frame::Output {
        session_id,
        stream,
        seq,
        payload: payload.to_vec(),
    }) {
        Ok(encoded) => encoded,
        Err(error) => {
            log_warn!("could not encode detached output frame: {error}");
            return seq;
        }
    };
    let mut output = match app.output.lock() {
        Ok(output) => output,
        Err(_) => return 0,
    };
    if let Err(error) = output.write_all(&encoded).and_then(|()| output.flush()) {
        log_warn!("failed to send detached output frame: {error}");
    }
    seq
}

fn append_spill(app: &App, session_id: Uuid, stream: u8, record: &OutputRecord) -> io::Result<()> {
    let directory = session_dir(app, session_id);
    fs::create_dir_all(&directory)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(spill_path(app, session_id, stream))?;
    serde_json::to_writer(&mut file, record)?;
    file.write_all(b"\n")
}

fn append_output_log(app: &App, session_id: Uuid, record: &OutputRecord) -> io::Result<()> {
    let directory = session_dir(app, session_id);
    fs::create_dir_all(&directory)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(directory.join("output.jsonl"))?;
    serde_json::to_writer(&mut file, record)?;
    file.write_all(b"\n")
}

fn spill_exists(app: &App, session_id: Uuid) -> bool {
    let directory = session_dir(app, session_id);
    fs::read_dir(directory)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "spill")
                && fs::metadata(entry.path()).is_ok_and(|metadata| metadata.len() > 0)
        })
}

fn replay_records(app: &App, session_id: Uuid, from_seq: u64) -> (Vec<OutputRecord>, Vec<Value>) {
    let output_path = session_dir(app, session_id).join("output.jsonl");
    if let Ok(contents) = fs::read_to_string(output_path) {
        let all: Vec<OutputRecord> = contents
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        let mut spilled = HashMap::<u64, u8>::new();
        for stream in 0..=2 {
            if let Ok(contents) = fs::read_to_string(spill_path(app, session_id, stream)) {
                for record in contents
                    .lines()
                    .filter_map(|line| serde_json::from_str::<OutputRecord>(line).ok())
                {
                    spilled.insert(record.seq, record.stream);
                }
            }
        }
        let mut records: Vec<OutputRecord> = all
            .iter()
            .filter(|record| record.seq >= from_seq && !spilled.contains_key(&record.seq))
            .cloned()
            .collect();
        records.sort_by_key(|record| record.seq);
        let retained: HashSet<u64> = records.iter().map(|record| record.seq).collect();
        let max_seq = all
            .iter()
            .map(|record| record.seq)
            .max()
            .unwrap_or(from_seq);
        let mut gaps = Vec::new();
        let mut start = None;
        for sequence in from_seq..=max_seq {
            if spilled.contains_key(&sequence) && !retained.contains(&sequence) {
                start.get_or_insert(sequence);
            } else if let Some(first) = start.take() {
                gaps.push(json!({"stream":spilled.get(&first).copied().unwrap_or(1),"from_seq":first,"to_seq":sequence - 1}));
            }
        }
        if let Some(first) = start {
            gaps.push(json!({"stream":spilled.get(&first).copied().unwrap_or(1),"from_seq":first,"to_seq":max_seq}));
        }
        return (records, gaps);
    }
    let buffers = match app.buffers.lock() {
        Ok(buffers) => buffers,
        Err(_) => return (Vec::new(), Vec::new()),
    };
    let mut records = Vec::new();
    let mut gaps = Vec::new();
    for ((_, stream), buffer) in buffers.iter().filter(|((id, _), _)| *id == session_id) {
        let first = buffer
            .records
            .front()
            .map(|record| record.seq)
            .unwrap_or(buffer.next_seq.saturating_add(1));
        if from_seq.saturating_add(1) < first {
            gaps.push(json!({"stream":stream,"from_seq":from_seq.saturating_add(1),"to_seq":first.saturating_sub(1)}));
        }
        records.extend(
            buffer
                .records
                .iter()
                .filter(|record| record.seq > from_seq)
                .cloned(),
        );
    }
    records.sort_by_key(|record| record.seq);
    (records, gaps)
}

type LogSlice = (Vec<u8>, Option<(u64, u64)>);

fn read_log_slice(path: &Path, from_seq: u64, base: u64, max_bytes: usize) -> io::Result<LogSlice> {
    let length = fs::metadata(path)
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    let end = base.saturating_add(length);
    let gaps = (from_seq < base).then_some((from_seq, base));
    let offset = from_seq.max(base).min(end);
    let available = end.saturating_sub(offset) as usize;
    let count = available.min(max_bytes);
    let mut bytes = vec![0; count];
    if count > 0 {
        let mut file = fs::File::open(path)?;
        file.seek(SeekFrom::Start(offset.saturating_sub(base)))?;
        file.read_exact(&mut bytes)?;
    }
    Ok((bytes, gaps))
}

fn replay_log_files(
    app: &App,
    session_id: Uuid,
    from_seq: u64,
    streams: &[Stream],
) -> (Vec<OutputRecord>, Vec<Value>) {
    let meta = read_meta(app, session_id);
    let (stdout_base, stderr_base) = meta
        .as_ref()
        .map(|meta| (meta.stdout_base, meta.stderr_base))
        .unwrap_or_default();
    let mut records = Vec::new();
    let mut gaps = Vec::new();
    for (stream, path, base) in [
        (
            Stream::Stdout,
            stream_log_path(app, session_id, Stream::Stdout as u8),
            stdout_base,
        ),
        (
            Stream::Stderr,
            stream_log_path(app, session_id, Stream::Stderr as u8),
            stderr_base,
        ),
    ]
    .into_iter()
    .filter(|(stream, _, _)| streams.contains(stream))
    {
        let mut cursor = from_seq.max(base);
        let mut first_read = true;
        loop {
            match read_log_slice(&path, cursor, base, OUTPUT_CHUNK) {
                Ok((bytes, gap)) => {
                    if first_read {
                        if let Some((from, to)) = gap {
                            if to > from {
                                gaps.push(
                                    json!({"stream":stream as u8,"from_seq":from,"to_seq":to}),
                                );
                            }
                        }
                        first_read = false;
                    }
                    if bytes.is_empty() {
                        break;
                    }
                    let length = bytes.len() as u64;
                    records.push(OutputRecord {
                        seq: cursor,
                        stream: stream as u8,
                        payload: bytes,
                    });
                    cursor = cursor.saturating_add(length);
                }
                Err(error) => {
                    log_warn!("could not read attach output: {error}");
                    break;
                }
            }
        }
    }
    records.sort_by_key(|record| record.seq);
    (records, gaps)
}

fn attach(app: &App, request: &RpcRequest, params: SessionAttach) -> Result<(), ExecdError> {
    let Some(meta) = read_meta(app, params.session_id) else {
        return error(app, request.id, E_SESSION_NOT_FOUND, "session not found");
    };
    let mut output = app
        .output
        .lock()
        .map_err(|_| ExecdError::Config("stdout lock poisoned".into()))?;
    let (records, gaps) = if meta.detachable {
        replay_log_files(
            app,
            params.session_id,
            params.from_seq,
            &[Stream::Stdout, Stream::Stderr],
        )
    } else {
        replay_records(app, params.session_id, params.from_seq)
    };
    let result = json!({"session_id":params.session_id,"gaps":gaps});
    let text = serde_json::to_string(&RpcResponse {
        jsonrpc: "2.0".into(),
        id: request.id,
        result: Some(result),
        error: None,
    })
    .map_err(|error| ExecdError::Config(error.to_string()))?;
    output.write_all(&encode_frame(&Frame::Control { text })?)?;
    let replay_end = records
        .iter()
        .map(|record| record.seq.saturating_add(record.payload.len() as u64))
        .max()
        .unwrap_or(params.from_seq);
    for record in records {
        let stream = Stream::try_from(record.stream).unwrap_or(Stream::Pty);
        write_replay_chunks(
            &mut *output,
            params.session_id,
            stream,
            record.seq,
            &record.payload,
        )?;
    }
    if meta.detachable {
        let current_stdout = fs::metadata(stream_log_path(
            app,
            params.session_id,
            Stream::Stdout as u8,
        ))
        .map(|metadata| metadata.len())
        .unwrap_or(0)
        .saturating_add(meta.stdout_base);
        let current_stderr = fs::metadata(stream_log_path(
            app,
            params.session_id,
            Stream::Stderr as u8,
        ))
        .map(|metadata| metadata.len())
        .unwrap_or(0)
        .saturating_add(meta.stderr_base);
        if current_stdout.max(current_stderr) > replay_end {
            let (live, _) = replay_log_files(
                app,
                params.session_id,
                replay_end,
                &[Stream::Stdout, Stream::Stderr],
            );
            for record in live {
                let stream = Stream::try_from(record.stream).unwrap_or(Stream::Stdout);
                write_replay_chunks(
                    &mut *output,
                    params.session_id,
                    stream,
                    record.seq,
                    &record.payload,
                )?;
            }
        }
    }
    let exit = app
        .exits
        .lock()
        .ok()
        .and_then(|exits| exits.get(&params.session_id).cloned())
        .or_else(|| {
            fs::read(session_dir(app, params.session_id).join("exit.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        });
    if let Some(exit) = exit {
        let text =
            serde_json::to_string(&json!({"jsonrpc":"2.0","method":"exec.exit","params":exit}))
                .map_err(|error| ExecdError::Config(error.to_string()))?;
        output.write_all(&encode_frame(&Frame::Control { text })?)?;
    }
    output.flush()?;
    Ok(())
}

fn write_replay_chunks(
    output: &mut impl Write,
    session_id: Uuid,
    stream: Stream,
    seq: u64,
    payload: &[u8],
) -> Result<(), ExecdError> {
    for (index, chunk) in payload.chunks(OUTPUT_CHUNK).enumerate() {
        output.write_all(&encode_frame(&Frame::Output {
            session_id,
            stream,
            seq: seq.saturating_add((index * OUTPUT_CHUNK) as u64),
            payload: chunk.to_vec(),
        })?)?;
    }
    Ok(())
}

fn finish_active(app: &App, session_id: Uuid) {
    if let Ok(mut active) = app.active.lock() {
        active.remove(&session_id);
    }
}

fn write_notification(app: &App, method: &str, params: Value) -> Result<(), ExecdError> {
    let text = serde_json::to_string(&json!({"jsonrpc":"2.0","method":method,"params":params}))
        .map_err(|error| ExecdError::Config(error.to_string()))?;
    write_frame(app, &Frame::Control { text })
}

fn handle_request(app: &App, request: RpcRequest) -> Result<(), ExecdError> {
    if request.jsonrpc != "2.0" {
        return error(app, request.id, E_INTERNAL, "unsupported JSON-RPC version");
    }
    match request.method.as_str() {
        "hello" => {
            let proto_min = request
                .params
                .get("proto_min")
                .map(|value| {
                    value
                        .as_u64()
                        .and_then(|value| u16::try_from(value).ok())
                        .unwrap_or(0)
                })
                .unwrap_or(1);
            let proto_max = request
                .params
                .get("proto_max")
                .map(|value| {
                    value
                        .as_u64()
                        .and_then(|value| u16::try_from(value).ok())
                        .unwrap_or(0)
                })
                .unwrap_or(1);
            let client_key_id = request.params.get("client_key_id").and_then(Value::as_str);
            audit_write(app, "hello", json!({"client_key_id": client_key_id}))?;
            if !(proto_min <= 1 && 1 <= proto_max) {
                return error(
                    app,
                    request.id,
                    E_VERSION,
                    "no compatible protocol version; server supports only version 1",
                );
            }
            let caps = ipad_sandbox::probe();
            let level = match caps.level {
                ipad_sandbox::SandboxLevel::L0 => 0,
                ipad_sandbox::SandboxLevel::L1 => 1,
                ipad_sandbox::SandboxLevel::L2 => 2,
                ipad_sandbox::SandboxLevel::L3 => 3,
            };
            let hello = HelloOk {
                daemon_version: env!("CARGO_PKG_VERSION").into(),
                proto: 1,
                os: std::env::consts::OS.into(),
                arch: std::env::consts::ARCH.into(),
                sandbox_level: level,
                capabilities: Capabilities {
                    landlock_abi: caps.landlock_abi.unwrap_or(0),
                    seccomp: caps.seccomp,
                    userns: caps.userns,
                    ro_tools: app.config.ro_tools.clone(),
                    network_deny: true,
                    exec_timeout: true,
                    trace_id: true,
                },
            };
            response(app, request.id, Some(result_value(hello)?), None)
        }
        "exec.start" => match serde_json::from_value::<ExecStartRequest>(request.params) {
            Ok(params) => exec_start(app, request.id, params),
            Err(parse_error) => error(
                app,
                request.id,
                E_INTERNAL,
                &format!("bad_params: {parse_error}"),
            ),
        },
        "schedule.create" => schedule_create(app, request.id, request.params),
        "schedule.list" => schedule_list(app, request.id),
        "schedule.runs" => schedule_runs(app, request.id, request.params),
        "schedule.delete" => schedule_delete(app, request.id, request.params),
        "schedule.set_enabled" => schedule_set_enabled(app, request.id, request.params),
        "approval.response" => match serde_json::from_value::<ApprovalResponse>(request.params) {
            Ok(params) => approval_response(app, request.id, params),
            Err(parse_error) => error(
                app,
                request.id,
                E_INTERNAL,
                &format!("bad_params: {parse_error}"),
            ),
        },
        "exec.resize" => {
            let session_id = request
                .params
                .get("session_id")
                .and_then(Value::as_str)
                .and_then(|value| Uuid::parse_str(value).ok());
            let cols = request
                .params
                .get("cols")
                .and_then(Value::as_u64)
                .unwrap_or(80) as u16;
            let rows = request
                .params
                .get("rows")
                .and_then(Value::as_u64)
                .unwrap_or(24) as u16;
            let Some(session_id) = session_id else {
                return error(app, request.id, E_INTERNAL, "invalid session_id");
            };
            let ptys = app
                .ptys
                .lock()
                .map_err(|_| ExecdError::Config("PTY map poisoned".into()))?;
            let Some(handles) = ptys.get(&session_id) else {
                return error(app, request.id, E_INTERNAL, "no-pty");
            };
            handles
                .master
                .lock()
                .map_err(|_| ExecdError::Config("PTY master poisoned".into()))?
                .resize(PtySize {
                    rows,
                    cols,
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .map_err(|error| ExecdError::Config(error.to_string()))?;
            response(app, request.id, Some(json!({"resized":true})), None)
        }
        "session.attach" => match serde_json::from_value::<SessionAttach>(request.params.clone()) {
            Ok(params) => attach(app, &request, params),
            Err(parse_error) => error(
                app,
                request.id,
                E_INTERNAL,
                &format!("bad_params: {parse_error}"),
            ),
        },
        "session.list" => {
            let sessions = scan_sessions(app)?;
            response(
                app,
                request.id,
                Some(
                    json!({"device_id":app.config.device_id,"sessions":sessions,"pty_detachable":false}),
                ),
                None,
            )
        }
        "audit.list" => match serde_json::from_value::<AuditListRequest>(request.params) {
            Ok(params) => audit_list(app, request.id, params),
            Err(parse_error) => error(
                app,
                request.id,
                E_INTERNAL,
                &format!("bad_params: {parse_error}"),
            ),
        },
        "audit.verify" => match request.params {
            Value::Object(params) if params.is_empty() => {
                let result = audit_verify_result(&app.state.join("audit.jsonl"))?;
                response(app, request.id, Some(result_value(result)?), None)
            }
            _ => error(
                app,
                request.id,
                E_INTERNAL,
                "audit.verify params must be an empty object",
            ),
        },
        _ => error(app, request.id, E_INTERNAL, "unsupported method"),
    }
}

fn read_frames() -> mpsc::Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel(16);
    std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut input = stdin.lock();
        loop {
            let mut prefix = [0_u8; 4];
            if input.read_exact(&mut prefix).is_err() {
                break;
            }
            let length = u32::from_be_bytes(prefix) as usize;
            if length == 0 || length > 60_000 {
                log_warn!("invalid frame length: {length}");
                break;
            }
            let mut body = vec![0; length];
            if input.read_exact(&mut body).is_err() {
                break;
            }
            if sender.blocking_send(body).is_err() {
                break;
            }
        }
    });
    receiver
}

async fn run_stdio(config_path: PathBuf) -> Result<(), ExecdError> {
    let config = parse_config(&config_path)?;
    let home = config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let state = home.join("state");
    let sessions_root = state.join("sessions");
    for directory in [state.join("runs"), sessions_root.clone()] {
        fs::create_dir_all(directory)?;
    }
    fs::create_dir_all(home.join("log"))?;
    let pending_path = state.join("pending.json");
    let pending = if pending_path.exists() {
        serde_json::from_slice(&fs::read(pending_path)?).unwrap_or_default()
    } else {
        HashMap::new()
    };
    let active_sessions: HashSet<Uuid> = fs::read_dir(&sessions_root)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| Uuid::parse_str(&entry.file_name().to_string_lossy()).ok())
        .filter(|session_id| {
            read_meta_from_root(&sessions_root, *session_id).is_some_and(|meta| {
                !meta.pty
                    && meta.pgid.is_some_and(pgid_alive)
                    && !session_dir_from_root(&sessions_root, *session_id)
                        .join("exit.json")
                        .exists()
            })
        })
        .collect();
    let policy = to_policy(&config.policy)?;
    let caps = ipad_sandbox::probe();
    let sandbox_level = match caps.level {
        ipad_sandbox::SandboxLevel::L0 => 0,
        ipad_sandbox::SandboxLevel::L1 => 1,
        ipad_sandbox::SandboxLevel::L2 => 2,
        ipad_sandbox::SandboxLevel::L3 => 3,
    };
    let audit_path = state.join("audit.jsonl");
    let mut audit = AuditChain::new();
    let mut used_nonces = HashSet::new();
    if audit_path.exists() {
        let existing = fs::read_to_string(&audit_path)?;
        let lines: Vec<String> = existing.lines().map(str::to_owned).collect();
        AuditChain::verify(&lines).map_err(ExecdError::Config)?;
        for line in lines {
            let mut value: Value = serde_json::from_str(&line)
                .map_err(|error| ExecdError::Config(error.to_string()))?;
            if value["event"] == "approval" && value["result"] == "approved" {
                if let Some(nonce) = value["nonce"].as_u64() {
                    used_nonces.insert(nonce);
                }
            }
            if let Some(fields) = value.as_object_mut() {
                fields.remove("seq");
                fields.remove("prev");
                fields.remove("hash");
            }
            audit.append(&value);
        }
    }
    let app = App {
        config,
        policy,
        state,
        sandbox_level,
        pending: Arc::new(Mutex::new(pending)),
        used_nonces: Arc::new(Mutex::new(used_nonces)),
        audit: Arc::new(Mutex::new(audit)),
        active: Arc::new(Mutex::new(active_sessions)),
        buffers: Arc::new(Mutex::new(HashMap::new())),
        output_seq: Arc::new(Mutex::new(HashMap::new())),
        exits: Arc::new(Mutex::new(HashMap::new())),
        ptys: Arc::new(Mutex::new(HashMap::new())),
        sessions_root,
        output: Arc::new(Mutex::new(Box::new(io::stdout()))),
        registrar: Arc::new(SystemSchedulerRegistrar),
        silent: false,
    };
    let mut input = read_frames();
    let mut expiry_tick = tokio::time::interval(std::time::Duration::from_millis(250));
    loop {
        let body = tokio::select! {
            body = input.recv() => match body {
                Some(body) => body,
                None => break,
            },
            _ = expiry_tick.tick() => {
                if let Err(error) = expire_pending(&app, now()) {
                    log_warn!("pending approval expiry failed: {error}");
                }
                continue;
            }
        };
        match decode_frame_body(&body) {
            Ok(Frame::Control { text }) => match serde_json::from_str::<RpcRequest>(&text) {
                Ok(request) => {
                    log_debug!("request method={} id={}", request.method, request.id);
                    if let Err(error) = handle_request(&app, request) {
                        log_warn!("request handling failed: {error}");
                    }
                }
                Err(error) => log_warn!("invalid JSON-RPC request: {error}"),
            },
            Ok(Frame::Stdin {
                session_id,
                stream,
                seq,
                payload,
            }) => {
                let writer =
                    app.ptys.lock().ok().and_then(|ptys| {
                        ptys.get(&session_id).map(|handles| handles.writer.clone())
                    });
                if let Some(writer) = writer {
                    if let Ok(mut writer) = writer.lock() {
                        if let Err(error) = writer.write_all(&payload).and_then(|()| writer.flush())
                        {
                            log_warn!(
                                "PTY stdin write failed session={session_id} seq={seq}: {error}"
                            );
                        }
                    }
                } else {
                    log_warn!("stdin for non-PTY session discarded session={session_id} stream={stream:?} seq={seq}");
                }
            }
            Ok(Frame::Output { .. }) => log_warn!("unexpected output frame from client"),
            Err(error) => log_warn!("invalid frame: {error}"),
        }
    }
    Ok(())
}

fn session_dir_from_root(root: &Path, session_id: Uuid) -> PathBuf {
    root.join(session_id.to_string())
}

fn read_meta_from_root(root: &Path, session_id: Uuid) -> Option<SessionMeta> {
    serde_json::from_slice(
        &fs::read(session_dir_from_root(root, session_id).join("meta.json")).ok()?,
    )
    .ok()
}

fn usage() {
    eprintln!("usage: ipad-execd --stdio [--config PATH] | init --pubkey BASE64 --device-id ID --config PATH [--ro-script PATH] | revoke --config PATH | audit verify --audit PATH | trace show <trace_id> [--home DIR] | run-schedule --id <id> [--home DIR] | schedule repair [--home DIR] | --version");
}

fn audit_verify(path: &Path) -> Result<bool, ExecdError> {
    let result = audit_verify_result(path)?;
    if result.ok {
        println!(
            "{}",
            json!({"ok":true,"records":result.lines,"head":result.head_sha256})
        );
        Ok(true)
    } else {
        let bad_seq = result.first_bad_line.unwrap_or(0);
        println!(
            "{}",
            json!({"ok":false,"records":bad_seq.saturating_sub(1),"bad_seq":bad_seq,"reason":result.reason})
        );
        Ok(false)
    }
}

fn run_cli() -> Result<(), ExecdError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--version") {
        println!("ipad-execd {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        usage();
        return Ok(());
    }
    match args.first().map(String::as_str) {
        Some("trace") if args.get(1).map(String::as_str) == Some("show") => {
            let Some(trace_id) = args.get(2).filter(|value| !value.starts_with('-')) else {
                return Err(ExecdError::Config(
                    "usage: ipad-execd trace show <trace_id> [--home DIR]".into(),
                ));
            };
            let home = match &args[3..] {
                [] => home_dir().join(".ipad-execd"),
                [flag, dir] if flag == "--home" && !dir.starts_with('-') => PathBuf::from(dir),
                _ => {
                    return Err(ExecdError::Config(
                        "usage: ipad-execd trace show <trace_id> [--home DIR]".into(),
                    ))
                }
            };
            if !valid_trace_id(trace_id) {
                println!(
                    "{}",
                    json!({"error":"trace_id must be 32 lowercase hexadecimal characters"})
                );
                std::process::exit(2);
            }
            let output = trace_show_value(&home, trace_id)?;
            println!(
                "{}",
                serde_json::to_string(&output)
                    .map_err(|error| ExecdError::Config(error.to_string()))?
            );
            Ok(())
        }
        Some("run-schedule") => {
            let value = |name: &str| {
                args.iter()
                    .position(|arg| arg == name)
                    .and_then(|index| args.get(index + 1))
                    .filter(|value| !value.starts_with('-'))
                    .cloned()
            };
            let id = value("--id").ok_or_else(|| {
                ExecdError::Config("usage: ipad-execd run-schedule --id <id> [--home DIR]".into())
            })?;
            if args.iter().any(|arg| arg == "--home") && value("--home").is_none() {
                return Err(ExecdError::Config(
                    "usage: ipad-execd run-schedule --id <id> [--home DIR]".into(),
                ));
            }
            let home = value("--home")
                .map(PathBuf::from)
                .unwrap_or_else(|| home_dir().join(".ipad-execd"));
            run_schedule_cli(&id, &home)
        }
        Some("schedule") if args.get(1).map(String::as_str) == Some("repair") => {
            let home = match &args[2..] {
                [] => home_dir().join(".ipad-execd"),
                [flag, dir] if flag == "--home" && !dir.starts_with('-') => PathBuf::from(dir),
                _ => {
                    return Err(ExecdError::Config(
                        "usage: ipad-execd schedule repair [--home DIR]".into(),
                    ))
                }
            };
            let (repaired, failed) = std::env::current_exe()
                .and_then(|exe| schedule::repair_schedules(&home, &exe))
                .unwrap_or_else(|error| {
                    eprintln!("schedule repair: {error}");
                    (0, 1)
                });
            println!("{{\"ok\":true,\"repaired\":{repaired},\"failed\":{failed}}}");
            if failed > 0 {
                std::process::exit(1);
            }
            Ok(())
        }
        Some("audit") if args.get(1).map(String::as_str) == Some("verify") => {
            let path = args
                .iter()
                .position(|arg| arg == "--audit")
                .and_then(|index| args.get(index + 1))
                .map(PathBuf::from)
                .ok_or_else(|| ExecdError::Config("missing --audit path".into()))?;
            if !audit_verify(&path)? {
                std::process::exit(3);
            }
            Ok(())
        }
        Some("init") => {
            let value = |name: &str| {
                args.iter()
                    .position(|arg| arg == name)
                    .and_then(|index| args.get(index + 1))
                    .cloned()
            };
            let pubkey =
                value("--pubkey").ok_or_else(|| ExecdError::Config("missing --pubkey".into()))?;
            let device_id = value("--device-id")
                .ok_or_else(|| ExecdError::Config("missing --device-id".into()))?;
            let path = PathBuf::from(
                value("--config").ok_or_else(|| ExecdError::Config("missing --config".into()))?,
            );
            let raw = STANDARD
                .decode(&pubkey)
                .map_err(|error| ExecdError::Config(error.to_string()))?;
            VerifyingKey::from_sec1_bytes(&raw)
                .map_err(|error| ExecdError::Config(error.to_string()))?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut config = Config {
                device_id: device_id.clone(),
                max_concurrent: MAX_ACTIVE,
                ring_kib: DEFAULT_RING_KIB,
                log_level: default_log_level(),
                reap_after_hours: 24,
                authorized_clients: vec![],
                ..Config::default()
            };
            let run_args = std::env::args().skip(2).collect::<Vec<_>>();
            if let Some(script_path) = run_args
                .iter()
                .position(|arg| arg == "--ro-script")
                .and_then(|index| run_args.get(index + 1))
            {
                config
                    .policy
                    .ro_allow
                    .push(script_digest(&fs::read(script_path)?));
            }
            let config_path = if path.file_name().is_some_and(|name| name == "config.toml") {
                path.clone()
            } else {
                path.join("config.toml")
            };
            let device_id_for_key = device_id.clone();
            let root = config_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            fs::create_dir_all(root.join("state"))?;
            fs::create_dir_all(root.join("log"))?;
            let auth = toml::Value::Table(
                [(
                    "authorized_clients".to_owned(),
                    toml::Value::Array(vec![toml::Value::Table(
                        [
                            // key_id 必须和客户端 hello / approval.response 里报的 id 一致，
                            // 否则审批时会以 "unknown approval key" 被拒。App 报的是设备密钥 id。
                            (
                                "key_id".to_owned(),
                                toml::Value::String(device_id_for_key.clone()),
                            ),
                            ("public_key".to_owned(), toml::Value::String(pubkey)),
                        ]
                        .into_iter()
                        .collect(),
                    )]),
                )]
                .into_iter()
                .collect(),
            );
            fs::write(
                &config_path,
                toml::to_string_pretty(&config)
                    .map_err(|error| ExecdError::Config(error.to_string()))?,
            )?;
            fs::write(
                root.join("authorized_clients.toml"),
                toml::to_string_pretty(&auth)
                    .map_err(|error| ExecdError::Config(error.to_string()))?,
            )?;
            Ok(())
        }
        Some("revoke") => {
            let index = args
                .iter()
                .position(|arg| arg == "--config")
                .ok_or_else(|| ExecdError::Config("missing --config".into()))?;
            let input_path = PathBuf::from(
                args.get(index + 1)
                    .ok_or_else(|| ExecdError::Config("missing config path".into()))?,
            );
            let path = if input_path.is_dir() {
                input_path.join("config.toml")
            } else {
                input_path
            };
            let root = path.parent().unwrap_or_else(|| Path::new("."));
            let mut config = parse_config(&path)?;
            config.authorized_clients.clear();
            fs::write(
                &path,
                toml::to_string_pretty(&config)
                    .map_err(|error| ExecdError::Config(error.to_string()))?,
            )?;
            let pending = root.join("state/pending.json");
            fs::write(pending, "{}")?;
            fs::write(
                root.join("authorized_clients.toml"),
                "authorized_clients = []\n",
            )?;
            Ok(())
        }
        Some("--stdio") => {
            let config_path = args
                .iter()
                .position(|arg| arg == "--config")
                .and_then(|index| args.get(index + 1))
                .map(PathBuf::from)
                .or_else(|| Some(home_dir().join(".ipad-execd/config.toml")))
                .ok_or_else(|| ExecdError::Config("cannot determine configuration path".into()))?;
            let root = config_path.parent().unwrap_or_else(|| Path::new("."));
            let config = parse_config(&config_path)?;
            init_logging(root, &config.log_level)?;
            log_info!("stdio daemon starting pid={}", std::process::id());
            let status = root.join("state/device-status.json");
            fs::create_dir_all(root.join("state"))?;
            let probe = ipad_sandbox::probe();
            let level = match probe.level {
                ipad_sandbox::SandboxLevel::L0 => 0,
                ipad_sandbox::SandboxLevel::L1 => 1,
                ipad_sandbox::SandboxLevel::L2 => 2,
                ipad_sandbox::SandboxLevel::L3 => 3,
            };
            let status_json = serde_json::to_vec(
                &json!({"pid":std::process::id(),"sandbox_level":level,"ring_kib":config.ring_kib}),
            )
            .map_err(|error| ExecdError::Config(error.to_string()))?;
            fs::write(status, status_json)?;
            let _ = io::stdout().flush();
            std::thread::sleep(std::time::Duration::from_millis(100));
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .map_err(ExecdError::Io)?;
            runtime.block_on(run_stdio(config_path))
        }
        _ => {
            usage();
            Err(ExecdError::Config("missing command".into()))
        }
    }
}

fn main() {
    if let Err(error) = run_cli() {
        eprintln!("ipad-execd: {error}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schedule::CreatedBy;
    use crate::schedule::ScheduleRegistration;
    use ipad_policy::VerifyError;
    use p256::ecdsa::SigningKey;

    #[derive(Default)]
    struct MockSchedulerRegistrar;
    impl SchedulerRegistrar for MockSchedulerRegistrar {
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
        fn unregister(&self, _: &ScheduleRegistration) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn multi_key_verification_keeps_expired_over_later_bad_signature() {
        let outcome =
            prefer_verify_error(Err(VerifyError::Expired), Err(VerifyError::BadSignature));
        assert_eq!(outcome, Err(VerifyError::Expired));
    }

    #[test]
    fn legacy_pending_and_schedule_json_remain_deserializable() {
        let pending: Value = json!({
            "approval_id": {"timeout_ms":1,"request":{"approval_id":"ap","device_id":"d",
                "script_sha256":"00","mode":"script","cwd":"/tmp","escalation":[],
                "nonce":1,"expires_at":2},"script":[],"cwd":"/tmp","mode":"script",
                "session_id":"00000000-0000-0000-0000-000000000001","pty":null,
                "created_at":0,"status":"pending"}
        });
        let parsed: HashMap<String, Pending> = serde_json::from_value(pending).unwrap();
        assert_eq!(parsed["approval_id"].request.trace_id, None);

        let schedule = json!({"id":"sc-abc","name":"old","script_sha256":"00",
            "script_b64":"","cwd":"/tmp","escalation":[],"schedule":{"kind":"hourly"},
            "enabled":false,"created_at":0,"created_by":{"device_id":"d","key_id":"k"},
            "approval":{"approval_id":"a","key_id":"k","nonce":0,"expires_at":0,"sig_b64":"","shown":true},
            "registration":{"kind":"pending","unit":""}});
        let parsed: ScheduleRecord = serde_json::from_value(schedule).unwrap();
        assert_eq!(parsed.origin_trace_id, None);
    }

    pub(super) fn test_app(root: &Path) -> App {
        fs::create_dir_all(root.join("state/runs")).unwrap();
        fs::create_dir_all(root.join("state/sessions")).unwrap();
        let public = STANDARD.encode(
            SigningKey::from_bytes((&[7u8; 32]).into())
                .unwrap()
                .verifying_key()
                .to_sec1_bytes(),
        );
        fs::write(
            root.join("authorized_clients.toml"),
            format!("[[authorized_clients]]\nkey_id = \"test-key\"\npublic_key = \"{public}\"\n"),
        )
        .unwrap();
        fs::write(root.join("config.toml"),"device_id=\"test-device\"\nro_tools=[]\nmax_concurrent=3\nring_kib=64\n[policy]\nro_allow=[]\nforbid_prefixes=[]\nsensitive_paths=[]\napproval_ttl_secs=120\n[sandbox]\nwritable=[]\ntimeout_ms=1000\n").unwrap();
        let config = parse_config(&root.join("config.toml")).unwrap();
        let policy = to_policy(&config.policy).unwrap();
        App {
            config,
            policy,
            state: root.join("state"),
            sandbox_level: 0,
            pending: Arc::new(Mutex::new(HashMap::new())),
            used_nonces: Arc::new(Mutex::new(HashSet::new())),
            audit: Arc::new(Mutex::new(AuditChain::new())),
            active: Arc::new(Mutex::new(HashSet::new())),
            buffers: Arc::new(Mutex::new(HashMap::new())),
            output_seq: Arc::new(Mutex::new(HashMap::new())),
            exits: Arc::new(Mutex::new(HashMap::new())),
            ptys: Arc::new(Mutex::new(HashMap::new())),
            sessions_root: root.join("state/sessions"),
            output: Arc::new(Mutex::new(Box::new(io::sink()))),
            registrar: Arc::new(MockSchedulerRegistrar),
            silent: false,
        }
    }

    #[test]
    fn schedule_create_requires_valid_approval() {
        let root = std::env::temp_dir().join(format!("ipad-unapproved-{}", Uuid::new_v4()));
        let app = test_app(&root);
        let script = b"echo scheduled";
        schedule_create(&app,9,json!({"name":"nightly","script_b64":STANDARD.encode(script),"cwd":"/tmp","schedule":{"kind":"hourly"}})).unwrap();
        let pending = app.pending.lock().unwrap().values().next().unwrap().clone();
        let response = ApprovalResponse {
            approval_id: pending.request.approval_id.clone(),
            decision: ApprovalDecision::Once,
            script_sha256: pending.request.script_sha256.clone(),
            shown: true,
            nonce: pending.request.nonce,
            expires_at: pending.request.expires_at,
            key_id: "test-key".into(),
            sig_b64: STANDARD.encode(b"not DER"),
        };
        approval_response(&app, 10, response).unwrap();
        assert!(
            fs::read_dir(root.join("schedules"))
                .map(|entries| entries.count())
                .unwrap_or(0)
                == 0
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn run_schedule_rejects_script_whose_hash_differs() {
        let root = std::env::temp_dir().join(format!("ipad-mismatch-{}", Uuid::new_v4()));
        let app = test_app(&root);
        let record = ScheduleRecord {
            id: "sc-deadbeef".into(),
            name: "mismatch".into(),
            script_sha256: "00".repeat(32),
            script_b64: STANDARD.encode(b"tampered"),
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
                approval_id: "approval-hash".into(),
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
        schedule::store_schedule(&root, &record).unwrap();
        fs::create_dir_all(root.join("state")).unwrap();
        let run_result = run_schedule_cli("sc-deadbeef", &root);
        assert!(
            run_result.is_err(),
            "expected hash mismatch: {run_result:?}"
        );
        let audit_path = app.state.join("audit.jsonl");
        let audit = fs::read_to_string(&audit_path).unwrap_or_else(|error| {
            panic!(
                "{error}; run result={run_result:?}; path={}",
                audit_path.display()
            )
        });
        assert!(audit.contains("schedule_hash_mismatch"), "{audit}");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn schedule_fires_create_distinct_trace_ids_in_run_audit_and_session_meta() {
        let root = std::env::temp_dir().join(format!("ipad-schedule-trace-{}", Uuid::new_v4()));
        let _app = test_app(&root);
        let script = b"printf scheduled-trace";
        let record = ScheduleRecord {
            id: "sc-f00d".into(),
            name: "trace".into(),
            script_sha256: script_digest(script),
            script_b64: STANDARD.encode(script),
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
                approval_id: "ap-trace".into(),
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
            origin_trace_id: Some("11111111111111111111111111111111".into()),
        };
        schedule::store_schedule(&root, &record).unwrap();
        fs::create_dir_all(root.join("state")).unwrap();
        run_schedule_cli(&record.id, &root).unwrap();
        run_schedule_cli(&record.id, &root).unwrap();
        let runs = fs::read_dir(root.join("schedules/sc-f00d/runs"))
            .unwrap()
            .flatten()
            .filter_map(|entry| serde_json::from_slice::<Value>(&fs::read(entry.path()).ok()?).ok())
            .collect::<Vec<_>>();
        assert_eq!(runs.len(), 2);
        let first = runs[0]["trace_id"].as_str().unwrap();
        let second = runs[1]["trace_id"].as_str().unwrap();
        assert!(valid_trace_id(first) && valid_trace_id(second));
        assert_ne!(first, second);
        assert_ne!(first, record.origin_trace_id.as_deref().unwrap());
        let audit: Vec<Value> = fs::read_to_string(root.join("state/audit.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        for trace_id in [first, second] {
            assert!(audit
                .iter()
                .any(|entry| entry["event"] == "schedule_run" && entry["trace_id"] == trace_id));
            assert!(trace_show_value(&root, trace_id)
                .unwrap()
                .sessions
                .iter()
                .any(|meta| meta["trace_id"] == trace_id));
        }
        let _ = fs::remove_dir_all(root);
    }
}
