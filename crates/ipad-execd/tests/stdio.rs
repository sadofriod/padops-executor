use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ipad_policy::AuditChain;
use ipad_proto::{
    approval_digest, encode_frame, ApprovalDecision, ApprovalDigestInput, ApprovalResponse, Frame,
    Stream,
};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

mod common;

struct Daemon {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    stderr: Option<ChildStderr>,
    state: PathBuf,
}

fn temp_dir(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ipad-execd-{label}-{}-{}",
        std::process::id(),
        Uuid::new_v4()
    ));
    fs::create_dir_all(&path).expect("create test directory");
    path
}

fn sha_hex(script: &[u8]) -> String {
    Sha256::digest(script)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn write_audit_records(path: &Path, count: usize) {
    let mut chain = AuditChain::new();
    let lines = (0..count)
        .map(|index| chain.append(&json!({"event":"test","index":index,"ts":index})))
        .collect::<Vec<_>>();
    fs::write(
        path,
        lines.join("\n") + if lines.is_empty() { "" } else { "\n" },
    )
    .unwrap();
}

fn start_daemon(label: &str, ro_allow: &[String], signing_key: Option<&SigningKey>) -> Daemon {
    start_daemon_with_ring(label, ro_allow, signing_key, 64)
}

fn start_daemon_with_ring(
    label: &str,
    ro_allow: &[String],
    signing_key: Option<&SigningKey>,
    ring_kib: usize,
) -> Daemon {
    let root = temp_dir(label);
    create_daemon(&root, ro_allow, signing_key, ring_kib)
}

fn create_daemon(
    root: &Path,
    ro_allow: &[String],
    signing_key: Option<&SigningKey>,
    ring_kib: usize,
) -> Daemon {
    create_daemon_with_bash(root, ro_allow, signing_key, ring_kib, None)
}

fn create_daemon_with_bash(
    root: &Path,
    ro_allow: &[String],
    signing_key: Option<&SigningKey>,
    ring_kib: usize,
    bash: Option<&str>,
) -> Daemon {
    create_daemon_with_path(root, ro_allow, signing_key, ring_kib, bash, None)
}

fn create_daemon_with_path(
    root: &Path,
    ro_allow: &[String],
    signing_key: Option<&SigningKey>,
    ring_kib: usize,
    bash: Option<&str>,
    path: Option<&str>,
) -> Daemon {
    create_daemon_with_settings(
        root,
        ro_allow,
        signing_key,
        ring_kib,
        bash,
        path,
        120,
        None,
        &[],
        &[],
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
fn create_daemon_with_settings(
    root: &Path,
    ro_allow: &[String],
    signing_key: Option<&SigningKey>,
    ring_kib: usize,
    bash: Option<&str>,
    path: Option<&str>,
    approval_ttl_secs: u64,
    authorized_device: Option<&str>,
    forbid_prefixes: &[&str],
    sensitive_paths: &[&str],
    additional_keys: &[(&str, &SigningKey)],
) -> Daemon {
    let state = root.join("state");
    fs::create_dir_all(state.join("runs")).unwrap();
    fs::create_dir_all(state.join("sessions")).unwrap();
    let config = format!(
        "device_id = \"test-device\"\nro_tools = [\"cat\"]\nmax_concurrent = 3\nring_kib = {ring_kib}\n\n[policy]\nro_allow = [{}]\nforbid_prefixes = [{}]\nsensitive_paths = [{}]\napproval_ttl_secs = {approval_ttl_secs}\n\n[sandbox]\nwritable = [{}, {}]\ntimeout_ms = 30000\n",
        ro_allow.iter().map(|value| format!("\"{value}\"")).collect::<Vec<_>>().join(", "),
        forbid_prefixes.iter().map(|prefix| format!("[{}]", prefix.split_whitespace().map(|part| format!("\"{part}\"")).collect::<Vec<_>>().join(", "))).collect::<Vec<_>>().join(", "),
        sensitive_paths.iter().map(|value| format!("\"{value}\"")).collect::<Vec<_>>().join(", "),
        toml_string(&state.join("runs").to_string_lossy()),
        toml_string(&state.join("sessions").to_string_lossy()),
    );
    let mut auth_config = String::new();
    for (key_id, key) in additional_keys {
        let public = key.verifying_key().to_sec1_point(false);
        auth_config.push_str(&format!(
            "[[authorized_clients]]\nkey_id = \"{key_id}\"\npublic_key = \"{}\"\n",
            STANDARD.encode(public.as_bytes())
        ));
    }
    if let Some(key) = signing_key {
        let public = key.verifying_key().to_sec1_point(false);
        auth_config.push_str(&format!(
            "[[authorized_clients]]\nkey_id = \"test-key\"\npublic_key = \"{}\"\n{}",
            STANDARD.encode(public.as_bytes()),
            authorized_device
                .map(|device| format!("device_id = \"{device}\"\n"))
                .unwrap_or_default()
        ));
    }
    let config_path = root.join("config.toml");
    fs::write(&config_path, config).unwrap();
    fs::write(root.join("authorized_clients.toml"), auth_config).unwrap();
    launch_daemon(root, bash, path)
}

fn launch_daemon(root: &Path, bash: Option<&str>, path: Option<&str>) -> Daemon {
    let state = root.join("state");
    let mut command = Command::new(exec_binary());
    command
        .arg("--stdio")
        .arg("--config")
        .arg(root.join("config.toml"))
        .env("IPAD_EXECD_STATE", &state)
        .env("HOME", root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(bash) = bash {
        command.env("IPAD_EXECD_BASH", bash);
    }
    if let Some(path) = path {
        command.env("PATH", path);
    }
    let mut child = command.spawn().expect("launch ipad-execd");
    Daemon {
        stdin: child.stdin.take(),
        stdout: child.stdout.take().unwrap(),
        stderr: child.stderr.take(),
        child,
        state,
    }
}

fn start_daemon_with_ttl(
    label: &str,
    signing_key: &SigningKey,
    approval_ttl_secs: u64,
    authorized_device: Option<&str>,
) -> Daemon {
    let root = temp_dir(label);
    create_daemon_with_settings(
        &root,
        &[],
        Some(signing_key),
        64,
        None,
        None,
        approval_ttl_secs,
        authorized_device,
        &[],
        &[],
        &[],
    )
}

fn start_daemon_with_patterns(
    label: &str,
    forbid_prefixes: &[&str],
    sensitive_paths: &[&str],
) -> Daemon {
    let root = temp_dir(label);
    create_daemon_with_settings(
        &root,
        &[],
        None,
        64,
        None,
        None,
        120,
        None,
        forbid_prefixes,
        sensitive_paths,
        &[],
    )
}

fn start_daemon_with_key_ring(
    label: &str,
    key: &SigningKey,
    additional_keys: &[(&str, &SigningKey)],
) -> Daemon {
    let root = temp_dir(label);
    create_daemon_with_settings(
        &root,
        &[],
        Some(key),
        64,
        None,
        None,
        120,
        None,
        &[],
        &[],
        additional_keys,
    )
}

fn exec_binary() -> PathBuf {
    if let Some(binary) = std::env::var_os("IPAD_EXECD_BIN") {
        return PathBuf::from(binary);
    }
    let current = std::env::current_exe().expect("test executable path");
    let candidate = current
        .parent()
        .map(|directory| directory.join("ipad-execd"));
    if let Some(binary) = candidate.filter(|path| path.is_file()) {
        return binary;
    }
    PathBuf::from(env!("CARGO_BIN_EXE_ipad-execd"))
}

fn toml_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

impl Daemon {
    fn send(&mut self, id: u64, method: &str, params: Value) {
        let stdin = self.stdin.as_mut().expect("daemon stdin open");
        common::send_control(stdin, id, method, params);
    }

    fn read_frame(&mut self) -> Frame {
        common::read_frame(&mut self.stdout)
    }

    fn read_control(&mut self) -> Value {
        common::read_control(&mut self.stdout)
    }

    fn send_stdin(&mut self, session: Uuid, payload: &[u8]) {
        let frame = Frame::Stdin {
            session_id: session,
            stream: Stream::Pty,
            seq: 0,
            payload: payload.to_vec(),
        };
        let stdin = self.stdin.as_mut().expect("daemon stdin open");
        stdin.write_all(&encode_frame(&frame).unwrap()).unwrap();
        stdin.flush().unwrap();
    }

    fn shutdown(&mut self) -> String {
        drop(self.stdin.take());
        let _ = self.child.wait();
        let mut stderr = String::new();
        if let Some(mut stream) = self.stderr.take() {
            let _ = stream.read_to_string(&mut stderr);
        }
        stderr
    }
}

fn exec_params(session: Uuid, script: &[u8]) -> Value {
    json!({
        "session_id":session,"script_b64":STANDARD.encode(script),"cwd":"/tmp",
        "timeout_ms":30000,"mode":"script"
    })
}

fn exec_params_with_trace(session: Uuid, script: &[u8], trace_id: &str) -> Value {
    let mut params = exec_params(session, script);
    params["trace_id"] = json!(trace_id);
    params
}

fn exec_params_with_escalation(session: Uuid, script: &[u8], escalation: &[&str]) -> Value {
    let mut params = exec_params(session, script);
    params["escalation"] = json!(escalation);
    params
}

fn exec_params_with_pty(session: Uuid, script: &[u8], cols: u16, rows: u16) -> Value {
    let mut params = exec_params(session, script);
    params["pty"] = json!({"cols":cols,"rows":rows});
    params
}

fn exec_start(daemon: &mut Daemon, id: u64, session: Uuid, script: &[u8]) -> Value {
    daemon.send(id, "exec.start", exec_params(session, script));
    daemon.read_control()
}

fn list_sessions(daemon: &mut Daemon, id: u64) -> Value {
    daemon.send(id, "session.list", json!({}));
    daemon.read_control()
}

#[test]
fn attach_unknown_session_returns_e_session_not_found() {
    let mut daemon = start_daemon("attach-unknown", &[], None);
    daemon.send(
        1,
        "session.attach",
        json!({"session_id":Uuid::new_v4(),"from_seq":0}),
    );
    let response = daemon.read_control();
    assert_eq!(response["error"]["code"], -32040);
    assert!(response["result"].is_null());
    assert_eq!(list_sessions(&mut daemon, 2)["id"], 2);
    daemon.shutdown();
}

#[test]
fn timeout_is_enforced_and_reports_124() {
    let root = temp_dir("timeout");
    let key = SigningKey::from_bytes((&[7_u8; 32]).into()).unwrap();
    let next = b"printf ready";
    let public = STANDARD.encode(key.verifying_key().to_sec1_bytes());
    fs::write(
        root.join("authorized_clients.toml"),
        format!("[[authorized_clients]]\nkey_id='test-key'\npublic_key='{public}'\n"),
    )
    .unwrap();
    fs::write(
        root.join("config.toml"),
        format!(
            "device_id='test'\nmax_concurrent=1\n[policy]\nro_allow=['{}']\n",
            sha_hex(next)
        ),
    )
    .unwrap();
    let mut daemon = launch_daemon(&root, None, None);
    let session = Uuid::new_v4();
    let mut params = exec_params(session, b"sleep 5");
    params["timeout_ms"] = json!(500);
    daemon.send(1, "exec.start", params);
    assert_eq!(
        daemon.read_control()["result"]["decision"],
        "needs_approval"
    );
    let approval = daemon.read_control();
    let start = std::time::Instant::now();
    assert_eq!(
        approval_response(&mut daemon, &key, &approval, false).0["result"]["decision"],
        "run"
    );
    let (exit, _) = collect_exit(&mut daemon, session);
    assert!(start.elapsed() < std::time::Duration::from_secs(3));
    assert_eq!(exit["code"], 124);
    assert_eq!(exit["timed_out"], true);
    let audit = fs::read_to_string(daemon.state.join("audit.jsonl")).unwrap();
    assert!(audit.lines().any(|line| {
        let record: Value = serde_json::from_str(line).unwrap();
        record["event"] == "exec_timeout"
            && record["session_id"] == session.to_string()
            && record["timeout_ms"] == 500
    }));
    let session = Uuid::new_v4();
    assert_eq!(
        exec_start(&mut daemon, 2, session, next)["result"]["decision"],
        "run"
    );
    let (exit, _) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    assert_eq!(exit["timed_out"], false);
    daemon.shutdown();
}

#[test]
fn network_denied_by_default_and_allowed_when_opted_in() {
    if ipad_sandbox::probe().landlock_abi < Some(4) {
        println!("skipped: Landlock ABI 4 required");
        return;
    }
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let script = format!(
        "python3 -c 'import socket; socket.create_connection((\"127.0.0.1\",{port}), 2)' 2>&1"
    );
    for (setting, allowed) in [
        ("", false),
        ("network='deny'", false),
        ("network='allow'", true),
    ] {
        let root = temp_dir("network");
        fs::write(root.join("authorized_clients.toml"), "").unwrap();
        fs::write(
            root.join("config.toml"),
            format!(
                "[policy]\nro_allow=['{}']\n[sandbox]\n{setting}\n",
                sha_hex(script.as_bytes())
            ),
        )
        .unwrap();
        let mut daemon = launch_daemon(&root, None, None);
        let session = Uuid::new_v4();
        assert_eq!(
            exec_start(&mut daemon, 1, session, script.as_bytes())["result"]["decision"],
            "run"
        );
        let (exit, output) = collect_exit(&mut daemon, session);
        if allowed {
            assert_eq!(exit["code"], 0);
        } else {
            assert_ne!(exit["code"], 0);
            assert!(String::from_utf8_lossy(&output).contains("Permission denied"));
        }
        daemon.shutdown();
    }
}

#[test]
fn session_list_without_sessions_returns_empty_array() {
    let mut daemon = start_daemon("empty-session-list", &[], None);
    let response = list_sessions(&mut daemon, 1);
    assert_eq!(response["result"]["device_id"], "test-device");
    assert_eq!(response["result"]["sessions"], json!([]));
    daemon.shutdown();
}

#[test]
fn session_list_reports_running_then_exited_fields() {
    let script = b"sleep 1; printf 'done\\n'";
    let mut daemon = start_daemon("session-list-fields", &[sha_hex(script)], None);
    let session = Uuid::new_v4();
    let response = exec_start(&mut daemon, 1, session, script);
    assert_eq!(response["result"]["decision"], "run");

    let running = list_sessions(&mut daemon, 2);
    let running_session = running["result"]["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|value| value["session_id"] == session.to_string())
        .unwrap();
    assert_eq!(running_session["status"], "running");
    assert_eq!(running_session["exit_code"], Value::Null);
    assert!(running_session["started_at"].as_u64().unwrap() > 0);
    assert_eq!(running_session["ended_at"], Value::Null);
    assert_eq!(running_session["mode"], "script");

    let (exit, _) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    let exited = list_sessions(&mut daemon, 3);
    let exited_session = exited["result"]["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|value| value["session_id"] == session.to_string())
        .unwrap();
    assert_eq!(exited_session["status"], "exited");
    assert_eq!(exited_session["exit_code"], 0);
    assert!(exited_session["ended_at"].as_u64().unwrap() > 0);
    assert_eq!(exited_session["stdout_bytes"], 5);
    daemon.shutdown();
}

#[test]
fn reason_is_recorded_and_truncated() {
    let script = b"printf ok";
    let mut daemon = start_daemon("reason-truncated", &[sha_hex(script)], None);
    let session = Uuid::new_v4();
    let reason = "r".repeat(300);
    let mut params = exec_params(session, script);
    params["reason"] = json!(reason);
    daemon.send(1, "exec.start", params);
    let response = daemon.read_control();
    assert_eq!(response["result"]["decision"], "run");
    let (exit, _) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    let meta: Value = serde_json::from_slice(
        &fs::read(
            daemon
                .state
                .join("sessions")
                .join(session.to_string())
                .join("meta.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(meta["reason"].as_str().unwrap().chars().count(), 200);
    assert_eq!(meta["reason"], "r".repeat(200));
    let audit = fs::read_to_string(daemon.state.join("audit.jsonl")).unwrap();
    assert!(audit.contains(&format!("\"reason\":\"{}\"", "r".repeat(200))));
    daemon.shutdown();
}

fn approval_response(
    daemon: &mut Daemon,
    key: &SigningKey,
    notification: &Value,
    tamper: bool,
) -> (Value, ApprovalResponse) {
    let request = &notification["params"];
    let approval_id = request["approval_id"].as_str().unwrap();
    let nonce = request["nonce"].as_u64().unwrap();
    let expires_at = request["expires_at"].as_u64().unwrap();
    if tamper {
        let pending: serde_json::Value =
            serde_json::from_slice(&fs::read(daemon.state.join("pending.json")).unwrap()).unwrap();
        let mut changed: serde_json::Value = pending.clone();
        let mut bytes: Vec<u8> = changed[approval_id]["script"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u8)
            .collect();
        if let Some(first) = bytes.first_mut() {
            *first = if *first == b'x' { b'y' } else { b'x' };
        }
        changed[approval_id]["script"] = serde_json::to_value(bytes).unwrap();
        fs::write(
            daemon.state.join("pending.json"),
            serde_json::to_vec(&changed).unwrap(),
        )
        .unwrap();
    }
    let digest_input = ApprovalDigestInput {
        approval_id: approval_id.to_owned(),
        device_id: request["device_id"].as_str().unwrap().to_owned(),
        script_sha256: request["script_sha256"].as_str().unwrap().to_owned(),
        shown: true,
        mode: serde_json::from_value(request["mode"].clone()).unwrap(),
        cwd: request["cwd"].as_str().unwrap().to_owned(),
        escalation: serde_json::from_value(request["escalation"].clone()).unwrap(),
        nonce,
        expires_at,
        decision: ApprovalDecision::Once,
        rule_pattern: None,
    };
    let signature: Signature = key.sign(&approval_digest(&digest_input));
    let response = ApprovalResponse {
        approval_id: approval_id.to_owned(),
        decision: ApprovalDecision::Once,
        script_sha256: digest_input.script_sha256.clone(),
        shown: true,
        nonce,
        expires_at,
        key_id: "test-key".into(),
        sig_b64: STANDARD.encode(signature.to_der().as_bytes()),
    };
    daemon.send(
        20,
        "approval.response",
        serde_json::to_value(response.clone()).unwrap(),
    );
    (daemon.read_control(), response)
}

fn collect_exit(daemon: &mut Daemon, session: Uuid) -> (Value, Vec<u8>) {
    let mut bytes = Vec::new();
    loop {
        match daemon.read_frame() {
            Frame::Output {
                session_id,
                stream: Stream::Stdout,
                payload,
                ..
            } if session_id == session => bytes.extend(payload),
            Frame::Control { text } => {
                let value: Value = serde_json::from_str(&text).unwrap();
                if value["method"] == "exec.exit"
                    && value["params"]["session_id"] == session.to_string()
                {
                    return (value["params"].clone(), bytes);
                }
            }
            _ => {}
        }
    }
}

fn collect_output_frames(daemon: &mut Daemon, session: Uuid) -> (Value, Vec<(u64, Vec<u8>)>) {
    let mut frames = Vec::new();
    loop {
        match daemon.read_frame() {
            Frame::Output {
                session_id,
                stream: Stream::Stdout,
                seq,
                payload,
            } if session_id == session => frames.push((seq, payload)),
            Frame::Control { text } => {
                let value: Value = serde_json::from_str(&text).unwrap();
                if value["method"] == "exec.exit"
                    && value["params"]["session_id"] == session.to_string()
                {
                    return (value["params"].clone(), frames);
                }
            }
            _ => {}
        }
    }
}

fn collect_pty_exit(daemon: &mut Daemon, session: Uuid) -> (Value, Vec<u8>) {
    let mut bytes = Vec::new();
    loop {
        match daemon.read_frame() {
            Frame::Output {
                session_id,
                stream: Stream::Pty,
                payload,
                ..
            } if session_id == session => bytes.extend(payload),
            Frame::Control { text } => {
                let value: Value = serde_json::from_str(&text).unwrap();
                if value["method"] == "exec.exit"
                    && value["params"]["session_id"] == session.to_string()
                {
                    return (value["params"].clone(), bytes);
                }
            }
            _ => {}
        }
    }
}

#[test]
fn hello_reports_probe_and_allowlisted_result_precedes_output() {
    let script = b"printf 'stdio-success\\n'";
    let mut daemon = start_daemon("allow", &[sha_hex(script)], None);
    daemon.send(
        1,
        "hello",
        json!({"client_version":"test","proto_min":1,"proto_max":1,"client_key_id":"x"}),
    );
    let hello = daemon.read_control();
    assert_eq!(hello["result"]["proto"], 1);
    let probe = ipad_sandbox::probe();
    let expected_level = match probe.level {
        ipad_sandbox::SandboxLevel::L0 => 0,
        ipad_sandbox::SandboxLevel::L1 => 1,
        ipad_sandbox::SandboxLevel::L2 => 2,
        ipad_sandbox::SandboxLevel::L3 => 3,
    };
    assert_eq!(hello["result"]["sandbox_level"], expected_level);
    let capabilities = &hello["result"]["capabilities"];
    assert_eq!(capabilities["ro_tools"], json!(["cat"]));
    assert_eq!(capabilities["network_deny"], true);
    assert_eq!(capabilities["exec_timeout"], true);
    let audit_records: Vec<Value> = fs::read_to_string(daemon.state.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(audit_records
        .iter()
        .any(|record| record["event"] == "hello" && record["client_key_id"] == "x"));

    let session = Uuid::new_v4();
    daemon.send(2, "exec.start", exec_params(session, script));
    let response = daemon.read_frame();
    let result = match response {
        Frame::Control { text } => serde_json::from_str::<Value>(&text).unwrap(),
        frame => panic!("expected result before output frame; got {frame:?}"),
    };
    assert_eq!(result["result"]["decision"], "run");
    let (exit, output) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    assert_eq!(output, b"stdio-success\n");
    eprintln!(
        "real exec.exit: {}",
        json!({"method":"exec.exit","params":exit})
    );
    daemon.shutdown();
}

#[test]
fn hello_rejects_incompatible_protocol_and_accepts_missing_params() {
    let mut daemon = start_daemon("hello-version", &[], None);
    daemon.send(1, "hello", json!({"proto_min":2,"proto_max":2}));
    let incompatible = daemon.read_control();
    assert_eq!(incompatible["error"]["code"], ipad_proto::E_VERSION);
    assert!(incompatible["error"]["message"]
        .as_str()
        .unwrap()
        .contains("only version 1"));

    let stdin = daemon.stdin.as_mut().expect("daemon stdin open");
    common::send_control_raw(stdin, json!({"jsonrpc":"2.0","id":2,"method":"hello"}));
    let legacy = daemon.read_control();
    assert_eq!(legacy["result"]["proto"], 1);
    daemon.shutdown();
}

#[test]
fn script_requires_bash_and_fails_loudly_without_it() {
    let root = temp_dir("bash-unavailable");
    let mut daemon = create_daemon_with_bash(&root, &[], None, 64, Some(""));
    let response = exec_start(
        &mut daemon,
        1,
        Uuid::new_v4(),
        b"set -euo pipefail\necho should-not-run",
    );
    assert_eq!(response["error"]["code"], ipad_proto::E_INTERNAL);
    let message = response["error"]["message"].as_str().unwrap();
    assert!(message.contains("pipefail requires bash"), "{message}");
    assert!(message.contains("IPAD_EXECD_BASH"), "{message}");
    daemon.shutdown();
}

#[test]
fn pipefail_is_in_effect() {
    let script = b"set -euo pipefail\nfalse | true\necho unreachable";
    let mut daemon = start_daemon("pipefail", &[sha_hex(script)], None);
    let session = Uuid::new_v4();
    let response = exec_start(&mut daemon, 1, session, script);
    assert_eq!(response["result"]["decision"], "run");
    let (exit, output) = collect_exit(&mut daemon, session);
    assert_ne!(exit["code"], 0);
    assert!(!String::from_utf8_lossy(&output).contains("unreachable"));
    daemon.shutdown();
}

#[test]
fn live_stream_delivers_one_mebibyte() {
    let script = b"dd if=/dev/zero bs=1024 count=1024 2>/dev/null | tr '\\0' x";
    let mut daemon = start_daemon("live-one-mebibyte", &[sha_hex(script)], None);
    let session = Uuid::new_v4();
    let response = exec_start(&mut daemon, 1, session, script);
    assert_eq!(response["result"]["decision"], "run");
    let (exit, frames) = collect_output_frames(&mut daemon, session);
    let received = frames
        .iter()
        .map(|(_, payload)| payload.len())
        .sum::<usize>();
    eprintln!("live_stream_delivers_one_mebibyte received {received} bytes");
    assert_eq!(received, 1_048_576, "live stream received {received} bytes");
    assert_eq!(exit["code"], 0);
    assert_eq!(exit["truncated"], false);
    let audit = fs::read_to_string(daemon.state.join("audit.jsonl")).unwrap();
    assert!(audit.lines().any(|line| {
        serde_json::from_str::<Value>(line).is_ok_and(|record| {
            record["event"] == "execution"
                && record["result"] == "exit"
                && record["session_id"] == session.to_string()
                && record["output_truncated"] == false
        })
    }));
    daemon.shutdown();
}

#[test]
fn live_stream_chunks_are_byte_contiguous() {
    let script = b"dd if=/dev/zero bs=1024 count=1024 2>/dev/null | tr '\\0' x";
    let mut daemon = start_daemon("live-seq-contiguous", &[sha_hex(script)], None);
    let session = Uuid::new_v4();
    let response = exec_start(&mut daemon, 1, session, script);
    assert_eq!(response["result"]["decision"], "run");
    let (exit, frames) = collect_output_frames(&mut daemon, session);
    let mut expected_seq = 0;
    let mut received = 0;
    for (seq, payload) in frames {
        assert_eq!(seq, expected_seq, "output frame has a gap or duplicate");
        expected_seq += payload.len() as u64;
        received += payload.len();
    }
    assert_eq!(received, 1_048_576);
    assert_eq!(expected_seq, 1_048_576);
    assert_eq!(exit["code"], 0);
    assert_eq!(exit["truncated"], false);
    daemon.shutdown();
}

#[test]
fn fast_output_is_fully_delivered_before_exit_repeatedly() {
    let script = b"head -c 1000000 /dev/zero | tr '\\0' 'a'; exit 0";
    let mut daemon = start_daemon("fast-output-drain", &[sha_hex(script)], None);

    for iteration in 0..5 {
        let session = Uuid::new_v4();
        let response = exec_start(&mut daemon, iteration + 1, session, script);
        assert_eq!(response["result"]["decision"], "run");

        let (exit, frames) = collect_output_frames(&mut daemon, session);
        let frame_count = frames.len();
        let mut output = Vec::new();
        let mut expected_seq = 0;
        for (seq, payload) in frames {
            assert_eq!(seq, expected_seq, "iteration {iteration}: output gap");
            expected_seq += payload.len() as u64;
            output.extend(payload);
        }

        assert_eq!(output.len(), 1_000_000, "iteration {iteration}");
        assert!(
            output.iter().all(|byte| *byte == b'a'),
            "iteration {iteration}"
        );
        assert_eq!(exit["last_seq"], 1_000_000, "iteration {iteration}");
        assert_eq!(exit["stdout_offset"], 1_000_000, "iteration {iteration}");
        assert_eq!(exit["stderr_offset"], 0, "iteration {iteration}");
        assert_eq!(expected_seq, 1_000_000, "iteration {iteration}");

        // A subsequent response acts as a boundary to expose any output frame
        // incorrectly sent after this session's exec.exit.
        daemon.send(100 + iteration, "session.list", json!({}));
        loop {
            match daemon.read_frame() {
                Frame::Output { session_id, .. } if session_id == session => {
                    panic!("iteration {iteration}: output arrived after exec.exit")
                }
                Frame::Control { text } => {
                    let value: Value = serde_json::from_str(&text).unwrap();
                    if value["id"] == 100 + iteration {
                        break;
                    }
                }
                _ => {}
            }
        }
        eprintln!(
            "fast output iteration {iteration}: {frame_count} frames, {} bytes",
            output.len()
        );
    }

    daemon.shutdown();
}

#[cfg(target_os = "linux")]
#[test]
fn detached_child_becomes_session_leader() {
    let script = b"printf '%s %s\\n' \"$$\" \"$(ps -o sid= -p $$ | tr -d ' ')\"";
    let mut daemon = start_daemon("session-leader", &[sha_hex(script)], None);
    let session = Uuid::new_v4();
    let response = exec_start(&mut daemon, 1, session, script);
    assert_eq!(response["result"]["decision"], "run");
    let (exit, output) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    let output = String::from_utf8(output).unwrap();
    let values = output.split_whitespace().collect::<Vec<_>>();
    assert_eq!(values.len(), 2, "session output: {output:?}");
    assert_eq!(
        values[0], values[1],
        "child PID must equal its SID: {output:?}"
    );
    daemon.shutdown();
}

#[test]
fn no_external_setsid_dependency() {
    let script = b"printf portable; exit 23";
    let root = temp_dir("no-external-setsid");
    let mut daemon = create_daemon_with_path(
        &root,
        &[sha_hex(script)],
        None,
        64,
        None,
        Some("/nonexistent"),
    );
    let session = Uuid::new_v4();
    let response = exec_start(&mut daemon, 1, session, script);
    assert_eq!(response["result"]["decision"], "run");
    let (exit, output) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 23);
    assert_eq!(output, b"portable");
    daemon.shutdown();
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_device_nodes_and_business_paths() {
    let dev_null_script = b"echo hi > /dev/null && echo ok";
    let denied_path_script = b"echo x > /tmp/should-fail";
    let mut daemon = start_daemon(
        "sandbox-device-nodes",
        &[sha_hex(dev_null_script), sha_hex(denied_path_script)],
        None,
    );

    let dev_null_session = Uuid::new_v4();
    let response = exec_start(&mut daemon, 1, dev_null_session, dev_null_script);
    assert_eq!(response["result"]["decision"], "run");
    let (exit, output) = collect_exit(&mut daemon, dev_null_session);
    assert_eq!(exit["code"], 0);
    assert!(String::from_utf8_lossy(&output).contains("ok"));

    let denied_session = Uuid::new_v4();
    let response = exec_start(&mut daemon, 2, denied_session, denied_path_script);
    assert_eq!(response["result"]["decision"], "run");
    let (exit, _) = collect_exit(&mut daemon, denied_session);
    assert_ne!(exit["code"], 0);
    daemon.shutdown();
}

#[test]
fn approval_is_signed_consumed_and_replay_is_rejected_with_e_sig() {
    let key = SigningKey::from_bytes((&[7_u8; 32]).into()).unwrap();
    let mut daemon = start_daemon("approval", &[], Some(&key));
    let script = b"printf 'approved-output\\n'";
    let session = Uuid::new_v4();
    let result = exec_start(&mut daemon, 3, session, script);
    assert_eq!(result["id"], 3);
    assert_eq!(result["result"]["decision"], "needs_approval");
    let approval_id = result["result"]["approval_id"].as_str().unwrap().to_owned();
    assert!(!approval_id.is_empty());
    let notification = daemon.read_control();
    assert_eq!(notification["jsonrpc"], "2.0");
    assert_eq!(notification["method"], "approval.request");
    assert!(notification.get("id").is_none());
    assert_eq!(notification["params"]["approval_id"], approval_id);
    assert_eq!(notification["params"]["session_id"], session.to_string());
    assert_eq!(notification["params"]["script_sha256"], sha_hex(script));
    let trace_id = result["result"]["trace_id"].as_str().unwrap();
    assert_eq!(notification["params"]["trace_id"], trace_id);
    assert_eq!(notification["params"]["mode"], "script");
    assert_eq!(notification["params"]["cwd"], "/tmp");
    assert_eq!(notification["params"]["escalation"], json!([]));
    eprintln!("real approval.request: {}", notification);
    let (approved, replay) = approval_response(&mut daemon, &key, &notification, false);
    assert_eq!(approved["result"]["decision"], "run");
    assert_eq!(approved["result"]["trace_id"], trace_id);
    let (exit, output) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    assert_eq!(output, b"approved-output\n");

    daemon.send(
        21,
        "approval.response",
        serde_json::to_value(replay).unwrap(),
    );
    let rejected = daemon.read_control();
    assert_eq!(rejected["error"]["code"], ipad_proto::E_SIG);
    assert_eq!(
        rejected["error"]["message"],
        "approval nonce has already been used"
    );
    daemon.shutdown();
}

#[test]
fn script_patterns_deny_rm_and_shadow_but_keep_other_scripts_on_approval_path() {
    let mut daemon = start_daemon_with_patterns("script-patterns", &["rm -rf /"], &["/etc/shadow"]);
    for (id, script) in [
        (1, b"rm -rf /".as_slice()),
        (2, b"cat /etc/shadow".as_slice()),
    ] {
        let response = exec_start(&mut daemon, id, Uuid::new_v4(), script);
        assert_eq!(response["result"]["decision"], "denied");
    }
    let script = b"systemctl is-active xray";
    let response = exec_start(&mut daemon, 3, Uuid::new_v4(), script);
    assert_eq!(response["result"]["decision"], "needs_approval");
    let _notification = daemon.read_control();
    let audit: Vec<Value> = fs::read_to_string(daemon.state.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        audit
            .iter()
            .filter(|record| record["event"] == "decision" && record["decision"] == "denied")
            .filter(|record| record["reason"] == "script_pattern")
            .count(),
        2
    );
    daemon.shutdown();

    let script = b"systemctl is-active xray";
    let root = temp_dir("script-patterns-allowlist");
    let mut allowlisted = create_daemon_with_settings(
        &root,
        &[sha_hex(script)],
        None,
        64,
        None,
        None,
        120,
        None,
        &["rm -rf /"],
        &["/etc/shadow"],
        &[],
    );
    let response = exec_start(&mut allowlisted, 4, Uuid::new_v4(), script);
    assert_eq!(response["result"]["decision"], "run");
    allowlisted.shutdown();
}

#[test]
fn malformed_approval_params_return_bad_params_internal_error() {
    let key = SigningKey::from_bytes((&[41_u8; 32]).into()).unwrap();
    let mut daemon = start_daemon("bad-approval-params", &[], Some(&key));
    daemon.send(
        1,
        "approval.response",
        json!({
            "approval_id":"missing-digest",
            "decision":"once",
            "shown":true,
            "nonce":1,
            "expires_at":1,
            "key_id":"test-key",
            "sig_b64":"AA=="
        }),
    );
    let response = daemon.read_control();
    assert_eq!(response["error"]["code"], ipad_proto::E_INTERNAL);
    assert!(response["error"]["message"]
        .as_str()
        .unwrap()
        .contains("bad_params"));
    daemon.shutdown();
}

#[test]
fn invalid_approval_signature_remains_signature_error() {
    let trusted = SigningKey::from_bytes((&[61_u8; 32]).into()).unwrap();
    let forged = SigningKey::from_bytes((&[67_u8; 32]).into()).unwrap();
    let mut daemon = start_daemon("invalid-approval-signature", &[], Some(&trusted));
    let started = exec_start(&mut daemon, 1, Uuid::new_v4(), b"printf signature");
    assert_eq!(started["result"]["decision"], "needs_approval");
    let approval = daemon.read_control();
    let (rejected, _) = approval_response(&mut daemon, &forged, &approval, false);
    assert_eq!(rejected["error"]["code"], ipad_proto::E_SIG);
    assert_eq!(
        rejected["error"]["message"],
        "approval signature is invalid"
    );
    daemon.shutdown();
}

#[test]
fn approval_expiration_sends_timeout_notification_and_removes_pending() {
    let key = SigningKey::from_bytes((&[43_u8; 32]).into()).unwrap();
    let mut daemon = start_daemon_with_ttl("approval-expiration", &key, 1, None);
    let started = exec_start(&mut daemon, 1, Uuid::new_v4(), b"printf pending");
    assert_eq!(started["result"]["decision"], "needs_approval");
    let approval = daemon.read_control();
    assert_eq!(approval["method"], "approval.request");
    let approval_id = approval["params"]["approval_id"].as_str().unwrap();
    std::thread::sleep(std::time::Duration::from_secs(2));
    let expired = daemon.read_control();
    assert_eq!(expired["method"], "approval.expired");
    assert_eq!(expired["params"]["approval_id"], approval_id);
    assert_eq!(expired["params"]["code"], ipad_proto::E_APPROVAL_TIMEOUT);
    let pending: Value =
        serde_json::from_slice(&fs::read(daemon.state.join("pending.json")).unwrap()).unwrap();
    assert!(pending.get(approval_id).is_none());
    let audit: Vec<Value> = fs::read_to_string(daemon.state.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(audit.iter().any(|entry| {
        entry["event"] == "approval"
            && entry["approval_id"] == approval_id
            && entry["reason"] == "expired"
    }));
    daemon.shutdown();
}

#[test]
fn authorized_key_device_binding_rejects_other_devices() {
    let key = SigningKey::from_bytes((&[47_u8; 32]).into()).unwrap();
    let mut daemon = start_daemon_with_ttl("approval-device-binding", &key, 120, Some("device-A"));
    let started = exec_start(&mut daemon, 1, Uuid::new_v4(), b"printf device");
    assert_eq!(started["result"]["decision"], "needs_approval");
    let approval = daemon.read_control();
    let (rejected, _) = approval_response(&mut daemon, &key, &approval, false);
    assert_eq!(rejected["error"]["code"], ipad_proto::E_SIG);
    assert!(rejected["error"]["message"]
        .as_str()
        .unwrap()
        .contains("device"));
    daemon.shutdown();
}

#[test]
fn expired_approval_survives_later_bad_signature_trials() {
    let signer = SigningKey::from_bytes((&[53_u8; 32]).into()).unwrap();
    let unrelated = SigningKey::from_bytes((&[59_u8; 32]).into()).unwrap();
    let mut daemon = start_daemon_with_key_ring(
        "approval-expired-key-order",
        &signer,
        &[("unrelated-key", &unrelated)],
    );
    let started = exec_start(&mut daemon, 1, Uuid::new_v4(), b"printf expired");
    assert_eq!(started["result"]["decision"], "needs_approval");
    let approval = daemon.read_control();
    let approval_id = approval["params"]["approval_id"].as_str().unwrap();
    let mut persisted: Value =
        serde_json::from_slice(&fs::read(daemon.state.join("pending.json")).unwrap()).unwrap();
    let expired_at = 1;
    persisted[approval_id]["request"]["expires_at"] = json!(expired_at);
    fs::write(
        daemon.state.join("pending.json"),
        serde_json::to_vec(&persisted).unwrap(),
    )
    .unwrap();
    let root = daemon.state.parent().unwrap().to_path_buf();
    daemon.shutdown();
    let mut daemon = create_daemon_with_settings(
        &root,
        &[],
        Some(&signer),
        64,
        None,
        None,
        120,
        None,
        &[],
        &[],
        &[("unrelated-key", &unrelated)],
    );
    // Keep response cryptographically valid against the expired pending record by re-signing
    // its bound expiry; the first key returns Expired, the later key returns BadSignature.
    let input = ApprovalDigestInput {
        approval_id: approval_id.to_owned(),
        device_id: approval["params"]["device_id"].as_str().unwrap().to_owned(),
        script_sha256: approval["params"]["script_sha256"]
            .as_str()
            .unwrap()
            .to_owned(),
        shown: true,
        mode: serde_json::from_value(approval["params"]["mode"].clone()).unwrap(),
        cwd: approval["params"]["cwd"].as_str().unwrap().to_owned(),
        escalation: vec![],
        nonce: approval["params"]["nonce"].as_u64().unwrap(),
        expires_at: expired_at,
        decision: ApprovalDecision::Once,
        rule_pattern: None,
    };
    let signature: Signature = signer.sign(&approval_digest(&input));
    let response = ApprovalResponse {
        approval_id: approval_id.to_owned(),
        decision: ApprovalDecision::Once,
        script_sha256: input.script_sha256.clone(),
        shown: true,
        nonce: input.nonce,
        expires_at: expired_at,
        key_id: "test-key".into(),
        sig_b64: STANDARD.encode(signature.to_der().as_bytes()),
    };
    daemon.send(
        30,
        "approval.response",
        serde_json::to_value(response).unwrap(),
    );
    let rejected = daemon.read_control();
    assert_eq!(rejected["error"]["code"], ipad_proto::E_SIG);
    assert_eq!(rejected["error"]["message"], "approval has expired");
    daemon.shutdown();
}

#[test]
fn pty_session_survives_approval_roundtrip() {
    let key = SigningKey::from_bytes((&[37_u8; 32]).into()).unwrap();
    let mut daemon = start_daemon("approval-pty-roundtrip", &[], Some(&key));
    let script = b"PS1='approved-pty> '; export PS1; exec bash -i";
    let session = Uuid::new_v4();
    daemon.send(
        1,
        "exec.start",
        exec_params_with_pty(session, script, 80, 24),
    );
    let started = daemon.read_control();
    assert_eq!(started["result"]["decision"], "needs_approval");
    let approval = daemon.read_control();
    assert_eq!(approval["method"], "approval.request");
    assert_eq!(approval["params"]["cwd"], "/tmp");
    assert_eq!(approval["params"]["script_sha256"], sha_hex(script));

    let approval_id = approval["params"]["approval_id"].as_str().unwrap();
    let pending: Value =
        serde_json::from_slice(&fs::read(daemon.state.join("pending.json")).unwrap()).unwrap();
    assert_eq!(pending[approval_id]["pty"], json!({"cols":80,"rows":24}));
    let (approved, _) = approval_response(&mut daemon, &key, &approval, false);
    assert_eq!(approved["result"]["decision"], "run");

    let audit: Vec<Value> = fs::read_to_string(daemon.state.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let requested = audit
        .iter()
        .find(|record| record["event"] == "approval" && record["result"] == "requested")
        .unwrap();
    assert_eq!(requested["pty"], json!({"cols":80,"rows":24}));

    std::thread::sleep(std::time::Duration::from_millis(150));
    daemon.send(
        2,
        "exec.resize",
        json!({"session_id":session,"cols":100,"rows":40}),
    );
    let resize = loop {
        if let Frame::Control { text } = daemon.read_frame() {
            let value: Value = serde_json::from_str(&text).unwrap();
            if value["id"] == 2 {
                break value;
            }
        }
    };
    assert_eq!(resize["result"]["resized"], true);

    daemon.send_stdin(session, b"id -u\nexit\n");
    let (exit, output) = collect_pty_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    assert_eq!(exit["pty"], true);
    let output = String::from_utf8_lossy(&output).replace("\r\n", "\n");
    // PTY 可用的判据：shell 回显了命令，并且输出里有一行是纯数字（`id -u` 的结果）。
    // 不断言具体 uid / 具体提示符：测试账号与镜像的 PS1 各不相同。
    let has_uid_line = output
        .lines()
        .any(|line| line.trim().parse::<u32>().is_ok());
    assert!(
        has_uid_line,
        "expected the id output line from the PTY shell; PTY output was {output:?}"
    );
    assert!(
        !output.contains("no-pty"),
        "PTY resize unexpectedly reported no-pty: {output:?}"
    );
    let stderr = daemon.shutdown();
    assert!(
        !stderr.contains("stdin for non-PTY session discarded"),
        "PTY stdin was discarded: {stderr}"
    );
}

#[test]
fn script_runs_when_cwd_is_root_owned() {
    use std::os::unix::fs::PermissionsExt;

    let key = SigningKey::from_bytes((&[17_u8; 32]).into()).unwrap();
    let root = temp_dir("root-owned-home");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let mut daemon = create_daemon(&root, &[], Some(&key), 64);
    let script = b"printf 'runs-from-memory\\n'\n";
    let session = Uuid::new_v4();
    let result = exec_start(&mut daemon, 30, session, script);
    assert_eq!(result["result"]["decision"], "needs_approval");
    let notification = daemon.read_control();
    assert_eq!(notification["params"]["script_sha256"], sha_hex(script));
    let (approved, _) = approval_response(&mut daemon, &key, &notification, false);
    assert_eq!(approved["result"]["decision"], "run");
    let (exit, output) = collect_exit(&mut daemon, session);
    assert!(
        String::from_utf8_lossy(&output).contains("runs-from-memory"),
        "stdout: {}",
        String::from_utf8_lossy(&output)
    );
    assert_eq!(exit["code"], 0);
    let runs = fs::read_dir(daemon.state.join("runs")).unwrap();
    let audit_script = runs
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "sh"))
        .expect("audit script copy exists");
    assert_eq!(fs::read(&audit_script).unwrap(), script);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(audit_script).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    daemon.shutdown();
}

#[test]
fn executed_bytes_equal_signed_bytes() {
    let key = SigningKey::from_bytes((&[19_u8; 32]).into()).unwrap();
    let script = "printf '你好，世界\\n'\n".as_bytes();
    let mut daemon = start_daemon("signed-script-bytes", &[], Some(&key));
    let session = Uuid::new_v4();
    let result = exec_start(&mut daemon, 31, session, script);
    assert_eq!(result["result"]["decision"], "needs_approval");
    let notification = daemon.read_control();
    let signed_sha256 = notification["params"]["script_sha256"].as_str().unwrap();
    assert_eq!(signed_sha256, sha_hex(script));
    assert!(script.ends_with(b"\n"));
    let (approved, _) = approval_response(&mut daemon, &key, &notification, false);
    assert_eq!(approved["result"]["decision"], "run");
    let (exit, output) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    assert!(
        String::from_utf8_lossy(&output).contains("你好，世界"),
        "stdout: {}",
        String::from_utf8_lossy(&output)
    );
    daemon.shutdown();
}

#[test]
fn modified_pending_script_is_rejected_as_digest_mismatch() {
    let key = SigningKey::from_bytes((&[9_u8; 32]).into()).unwrap();
    let mut daemon = start_daemon("tamper", &[], Some(&key));
    let result = exec_start(&mut daemon, 4, Uuid::new_v4(), b"printf original");
    assert_eq!(result["result"]["decision"], "needs_approval");
    let notification = daemon.read_control();
    assert_eq!(notification["method"], "approval.request");
    let (rejected, _) = approval_response(&mut daemon, &key, &notification, true);
    assert_eq!(rejected["error"]["code"], ipad_proto::E_SIG);
    assert_eq!(rejected["error"]["message"], "DigestMismatch");
    daemon.shutdown();
}

#[test]
fn fourth_concurrent_session_returns_e_busy_and_policy_allowlist_is_effective() {
    let script = b"sleep 2; printf done";
    let mut daemon = start_daemon("busy", &[sha_hex(script)], None);
    for id in 1..=4 {
        daemon.send(id, "exec.start", exec_params(Uuid::new_v4(), script));
    }
    let mut busy_seen = false;
    for _ in 0..4 {
        let response = daemon.read_control();
        if response["id"] == 4 {
            assert_eq!(response["error"]["code"], ipad_proto::E_BUSY);
            busy_seen = true;
        } else {
            assert_eq!(response["result"]["decision"], "run");
        }
    }
    assert!(busy_seen);
    daemon.shutdown();

    let mut daemon = start_daemon("policy-compare", &[], None);
    let response = exec_start(&mut daemon, 1, Uuid::new_v4(), script);
    assert_eq!(response["result"]["decision"], "needs_approval");
    assert!(!response["result"]["approval_id"]
        .as_str()
        .unwrap()
        .is_empty());
    daemon.shutdown();

    let mut daemon = start_daemon("policy-with-allow", &[sha_hex(script)], None);
    let allowed = exec_start(&mut daemon, 1, Uuid::new_v4(), script);
    assert_eq!(allowed["result"]["decision"], "run");
    daemon.shutdown();
}

#[test]
fn escalation_forces_approval_even_for_ro_allowlisted_script() {
    let key = SigningKey::from_bytes((&[29_u8; 32]).into()).unwrap();
    let script = b"printf 'privileged-read-only-script\\n'";
    let mut daemon = start_daemon("escalation-ro-approval", &[sha_hex(script)], Some(&key));
    let session = Uuid::new_v4();
    daemon.send(
        1,
        "exec.start",
        exec_params_with_escalation(session, script, &["root"]),
    );
    let result = daemon.read_control();
    assert_eq!(result["result"]["decision"], "needs_approval");
    let notification = daemon.read_control();
    assert_eq!(notification["params"]["escalation"], json!(["root"]));
    let (approved, _) = approval_response(&mut daemon, &key, &notification, false);
    assert_eq!(approved["result"]["decision"], "run");
    let (exit, output) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    assert_eq!(output, b"privileged-read-only-script\n");

    let records: Vec<Value> = fs::read_to_string(daemon.state.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let decision = records
        .iter()
        .find(|record| record["event"] == "decision")
        .unwrap();
    assert_eq!(decision["escalation"], json!(["root"]));
    let execution = records
        .iter()
        .find(|record| record["event"] == "execution" && record["result"] == "started")
        .unwrap();
    assert_eq!(execution["escalation"], json!(["root"]));
    daemon.shutdown();
}

#[test]
#[ignore = "requires running execd as root; this test environment runs as a non-root user"]
fn root_escalation_runs_as_uid0() {
    if !nix::unistd::geteuid().is_root() {
        println!("skipped: root privileges required");
        return;
    }
    let key = SigningKey::from_bytes((&[31_u8; 32]).into()).unwrap();
    let script = b"id -u";
    let mut daemon = start_daemon("root-escalation-uid", &[], Some(&key));
    let session = Uuid::new_v4();
    daemon.send(
        1,
        "exec.start",
        exec_params_with_escalation(session, script, &["root"]),
    );
    let result = daemon.read_control();
    assert_eq!(result["result"]["decision"], "needs_approval");
    let notification = daemon.read_control();
    let (approved, _) = approval_response(&mut daemon, &key, &notification, false);
    assert_eq!(approved["result"]["decision"], "run");
    let (exit, output) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    assert_eq!(String::from_utf8_lossy(&output).trim(), "0");
    daemon.shutdown();
}

#[test]
fn unknown_escalation_is_denied() {
    let mut daemon = start_daemon("unknown-escalation", &[], None);
    daemon.send(
        1,
        "exec.start",
        exec_params_with_escalation(Uuid::new_v4(), b"id -u", &["admin"]),
    );
    let response = daemon.read_control();
    assert_eq!(response["error"]["code"], ipad_proto::E_POLICY_DENIED);
    daemon.shutdown();
}

#[test]
fn pty_with_escalation_is_denied() {
    let mut daemon = start_daemon("pty-escalation-denied", &[], None);
    let session = Uuid::new_v4();
    let mut params = exec_params_with_pty(session, b"id -u", 80, 24);
    params["escalation"] = json!(["root"]);
    daemon.send(1, "exec.start", params);
    let response = daemon.read_control();
    assert_eq!(response["error"]["code"], ipad_proto::E_POLICY_DENIED);

    let audit: Vec<Value> = fs::read_to_string(daemon.state.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let denial = audit
        .iter()
        .find(|record| record["event"] == "decision" && record["decision"] == "denied")
        .unwrap();
    assert_eq!(denial["reason"], "pty_escalation_not_allowed");
    assert_eq!(denial["pty"], json!({"cols":80,"rows":24}));
    daemon.shutdown();
}

#[test]
fn no_escalation_still_drops_to_nobody() {
    let script = b"id -u";
    let mut daemon = start_daemon("no-escalation-uid", &[sha_hex(script)], None);
    let session = Uuid::new_v4();
    let result = exec_start(&mut daemon, 1, session, script);
    assert_eq!(result["result"]["decision"], "run");
    let (exit, output) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    let uid = String::from_utf8_lossy(&output)
        .trim()
        .parse::<u32>()
        .unwrap();
    let daemon_uid = nix::unistd::getuid().as_raw();
    assert_eq!(uid, if daemon_uid == 0 { 65534 } else { daemon_uid });
    daemon.shutdown();
}

#[test]
fn audit_chain_contains_five_records_and_verifies() {
    let key = SigningKey::from_bytes((&[11_u8; 32]).into()).unwrap();
    let mut daemon = start_daemon("audit", &[], Some(&key));
    let session = Uuid::new_v4();
    let result = exec_start(&mut daemon, 1, session, b"printf audited");
    assert_eq!(result["result"]["decision"], "needs_approval");
    let notification = daemon.read_control();
    assert_eq!(notification["method"], "approval.request");
    let (approved, signature) = approval_response(&mut daemon, &key, &notification, false);
    assert_eq!(approved["result"]["decision"], "run");
    let (exit, output) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    assert_eq!(output, b"audited");
    daemon.send(
        2,
        "approval.response",
        serde_json::to_value(signature).unwrap(),
    );
    let replay = daemon.read_control();
    assert_eq!(replay["error"]["code"], ipad_proto::E_SIG);
    let audit_path = daemon.state.join("audit.jsonl");
    let lines: Vec<String> = fs::read_to_string(audit_path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 7, "expected decision, approval request, approval, execution start, run start, exit, and replay rejection records: {lines:?}");
    assert_eq!(AuditChain::verify(&lines).unwrap(), lines.len());
    daemon.shutdown();
}

#[test]
fn audit_list_returns_entries_newest_first_and_pages() {
    let mut daemon = start_daemon("audit-list-pages", &[], None);
    write_audit_records(&daemon.state.join("audit.jsonl"), 3);

    daemon.send(1, "audit.list", json!({"limit":2}));
    let first_page = daemon.read_control()["result"].clone();
    assert_eq!(first_page["total"], 3);
    assert_eq!(first_page["entries"].as_array().unwrap().len(), 2);
    assert_eq!(first_page["entries"][0]["seq"], 3);
    assert_eq!(first_page["entries"][1]["seq"], 2);
    assert_eq!(first_page["next_before_seq"], 2);

    daemon.send(
        2,
        "audit.list",
        json!({"limit":2,"before_seq":first_page["next_before_seq"]}),
    );
    let second_page = daemon.read_control()["result"].clone();
    assert_eq!(second_page["entries"].as_array().unwrap().len(), 1);
    assert_eq!(second_page["entries"][0]["seq"], 1);
    assert_eq!(second_page["next_before_seq"], Value::Null);
    daemon.shutdown();
}

#[test]
fn audit_list_trace_filter_applies_before_total_and_pagination() {
    let mut daemon = start_daemon("audit-list-trace-filter", &[], None);
    let trace_id = "ffeeddccbbaa99887766554433221100";
    let mut chain = AuditChain::new();
    let lines = [
        chain.append(&json!({"event":"one","trace_id":trace_id,"ts":1})),
        chain
            .append(&json!({"event":"other","trace_id":"00000000000000000000000000000000","ts":2})),
        chain.append(&json!({"event":"two","trace_id":trace_id,"ts":3})),
    ];
    fs::write(daemon.state.join("audit.jsonl"), lines.join("\n") + "\n").unwrap();
    daemon.send(1, "audit.list", json!({"trace_id":trace_id,"limit":1}));
    let first = daemon.read_control()["result"].clone();
    assert_eq!(first["total"], 2);
    assert_eq!(first["entries"].as_array().unwrap().len(), 1);
    assert_eq!(first["entries"][0]["event"], "two");
    assert_eq!(first["next_before_seq"], 3);
    daemon.shutdown();
}

#[test]
fn exec_trace_id_is_bound_returned_and_propagated_to_audit_and_session_meta() {
    let script = b"printf trace";
    let trace_id = "1234567890abcdef1234567890abcdef";
    let mut daemon = start_daemon("trace-allowlisted", &[sha_hex(script)], None);
    let session = Uuid::new_v4();
    daemon.send(
        1,
        "exec.start",
        exec_params_with_trace(session, script, trace_id),
    );
    let response = daemon.read_control();
    assert_eq!(response["result"]["trace_id"], trace_id);
    let _ = collect_exit(&mut daemon, session);
    let meta: Value = serde_json::from_slice(
        &fs::read(
            daemon
                .state
                .join("sessions")
                .join(session.to_string())
                .join("meta.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(meta["trace_id"], trace_id);
    let bindings: Vec<Value> = fs::read_to_string(daemon.state.join("traces.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0]["trace_id"], trace_id);
    assert_eq!(bindings[0]["script_sha256"], sha_hex(script));
    let audit: Vec<Value> = fs::read_to_string(daemon.state.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(audit
        .iter()
        .filter(|entry| entry["session_id"] == session.to_string())
        .all(|entry| entry["trace_id"] == trace_id));
    assert!(audit
        .iter()
        .any(|entry| entry["event"] == "execution" && entry["result"] == "exit"));
    daemon.shutdown();
}

#[test]
fn exec_trace_generates_valid_id_for_legacy_request() {
    let script = b"printf legacy-trace";
    let mut daemon = start_daemon("trace-generated", &[sha_hex(script)], None);
    let session = Uuid::new_v4();
    let response = exec_start(&mut daemon, 1, session, script);
    let trace_id = response["result"]["trace_id"].as_str().unwrap();
    assert!(valid_trace_test(trace_id));
    let _ = collect_exit(&mut daemon, session);
    daemon.shutdown();
}

fn valid_trace_test(trace_id: &str) -> bool {
    trace_id.len() == 32
        && trace_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[test]
fn invalid_exec_trace_has_no_session_or_binding_side_effects() {
    let script = b"printf invalid-trace";
    let mut daemon = start_daemon("trace-invalid", &[sha_hex(script)], None);
    let session = Uuid::new_v4();
    daemon.send(
        1,
        "exec.start",
        exec_params_with_trace(session, script, "ABC"),
    );
    let response = daemon.read_control();
    assert_eq!(response["error"]["code"], ipad_proto::E_TRACE_INVALID);
    assert!(!daemon
        .state
        .join("sessions")
        .join(session.to_string())
        .exists());
    assert!(!daemon.state.join("traces.jsonl").exists());
    daemon.shutdown();
}

#[test]
fn trace_conflict_is_denied_and_same_script_retry_is_allowed() {
    let script = b"printf trace-retry";
    let trace_id = "abcdef0123456789abcdef0123456789";
    let mut daemon = start_daemon("trace-conflict", &[sha_hex(script)], None);
    let first = Uuid::new_v4();
    daemon.send(
        1,
        "exec.start",
        exec_params_with_trace(first, script, trace_id),
    );
    let started = daemon.read_control();
    assert_eq!(started["result"]["trace_id"], trace_id);
    let _ = collect_exit(&mut daemon, first);

    let retry = Uuid::new_v4();
    daemon.send(
        2,
        "exec.start",
        exec_params_with_trace(retry, script, trace_id),
    );
    let retried = daemon.read_control();
    assert_eq!(retried["result"]["trace_id"], trace_id);
    let _ = collect_exit(&mut daemon, retry);

    let conflict_session = Uuid::new_v4();
    daemon.send(
        3,
        "exec.start",
        exec_params_with_trace(conflict_session, b"printf other", trace_id),
    );
    let conflict = daemon.read_control();
    assert_eq!(conflict["error"]["code"], ipad_proto::E_TRACE_CONFLICT);
    assert!(!daemon
        .state
        .join("sessions")
        .join(conflict_session.to_string())
        .exists());
    let audit: Vec<Value> = fs::read_to_string(daemon.state.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(audit.iter().any(|entry| entry["decision"] == "denied"
        && entry["reason"] == "trace_conflict"
        && entry["trace_id"] == trace_id));
    daemon.shutdown();
}

#[test]
fn audit_list_filters_trace_id_and_trace_show_is_read_only() {
    let script = b"printf trace-show";
    let trace_id = "00112233445566778899aabbccddeeff";
    let mut daemon = start_daemon("trace-show", &[sha_hex(script)], None);
    let session = Uuid::new_v4();
    daemon.send(
        1,
        "exec.start",
        exec_params_with_trace(session, script, trace_id),
    );
    let _ = daemon.read_control();
    let _ = collect_exit(&mut daemon, session);
    let audit_path = daemon.state.join("audit.jsonl");
    let before = fs::read(&audit_path).unwrap();
    daemon.send(2, "audit.list", json!({"trace_id":trace_id,"limit":100}));
    let filtered = daemon.read_control()["result"].clone();
    assert!(filtered["entries"]
        .as_array()
        .unwrap()
        .iter()
        .all(|entry| entry["trace_id"] == trace_id));
    assert!(filtered["total"].as_u64().unwrap() > 0);
    assert_eq!(fs::read(&audit_path).unwrap(), before);
    let root = daemon.state.parent().unwrap();
    let output = Command::new(exec_binary())
        .arg("trace")
        .arg("show")
        .arg(trace_id)
        .arg("--home")
        .arg(root)
        .output()
        .unwrap();
    assert!(output.status.success());
    let timeline: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!timeline["audit"].as_array().unwrap().is_empty());
    assert_eq!(timeline["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(timeline["sessions"][0]["trace_id"], trace_id);
    assert_eq!(fs::read(&audit_path).unwrap(), before);
    daemon.shutdown();
}

#[test]
fn audit_verify_ok_on_clean_log() {
    let mut daemon = start_daemon("audit-verify-rpc-ok", &[], None);
    write_audit_records(&daemon.state.join("audit.jsonl"), 3);

    daemon.send(1, "audit.verify", json!({}));
    let result = daemon.read_control()["result"].clone();
    assert_eq!(result["ok"], true);
    assert_eq!(result["lines"], 3);
    assert_eq!(result["first_bad_line"], Value::Null);
    assert_eq!(result["reason"], Value::Null);
    assert_eq!(result["head_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(result["tail_sha256"].as_str().unwrap().len(), 64);
    daemon.shutdown();
}

#[test]
fn audit_verify_reports_first_bad_line_after_tamper() {
    let mut daemon = start_daemon("audit-verify-rpc-tampered", &[], None);
    let audit_path = daemon.state.join("audit.jsonl");
    write_audit_records(&audit_path, 3);
    // The daemon validates its audit file during startup, so tamper the on-disk
    // copy only after it has started.
    daemon.send(99, "hello", json!({}));
    let _ = daemon.read_control();
    let mut lines: Vec<Value> = fs::read_to_string(&audit_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    lines[1]["event"] = json!("tampered");
    fs::write(
        &audit_path,
        lines
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .unwrap();

    daemon.send(1, "audit.verify", json!({}));
    let result = daemon.read_control()["result"].clone();
    assert_eq!(result["ok"], false);
    assert_eq!(result["first_bad_line"], 2);
    assert_eq!(result["reason"], "hash_mismatch");
    daemon.shutdown();
}

#[test]
fn audit_list_does_not_append_events() {
    let mut daemon = start_daemon("audit-list-no-write", &[], None);
    let audit_path = daemon.state.join("audit.jsonl");
    write_audit_records(&audit_path, 3);
    let before = fs::read_to_string(&audit_path).unwrap();
    let line_count = before.lines().count();
    daemon.send(1, "audit.list", json!({}));
    let _ = daemon.read_control();
    let after = fs::read_to_string(&audit_path).unwrap();
    assert_eq!(after.lines().count(), line_count);
    assert_eq!(after, before);
    assert!(!daemon.state.join("pending.json").exists());
    daemon.shutdown();
}

#[test]
fn audit_verify_accepts_intact_chain() {
    let key = SigningKey::from_bytes((&[21_u8; 32]).into()).unwrap();
    let mut daemon = start_daemon("audit-verify-ok", &[], Some(&key));
    let session = Uuid::new_v4();
    let result = exec_start(&mut daemon, 1, session, b"printf verified");
    assert_eq!(result["result"]["decision"], "needs_approval");
    let notification = daemon.read_control();
    let (approved, _) = approval_response(&mut daemon, &key, &notification, false);
    assert_eq!(approved["result"]["decision"], "run");
    let (exit, _) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    daemon.shutdown();

    let audit_path = daemon.state.join("audit.jsonl");
    let output = Command::new(exec_binary())
        .arg("audit")
        .arg("verify")
        .arg("--audit")
        .arg(&audit_path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["ok"], true);
    assert!(result["records"].as_u64().unwrap() >= 3);
    assert_eq!(result["head"].as_str().unwrap().len(), 64);
}

#[test]
fn audit_verify_detects_tampered_record() {
    let key = SigningKey::from_bytes((&[23_u8; 32]).into()).unwrap();
    let mut daemon = start_daemon("audit-verify-tampered", &[], Some(&key));
    let session = Uuid::new_v4();
    let result = exec_start(&mut daemon, 1, session, b"printf verified");
    assert_eq!(result["result"]["decision"], "needs_approval");
    let notification = daemon.read_control();
    let (approved, _) = approval_response(&mut daemon, &key, &notification, false);
    assert_eq!(approved["result"]["decision"], "run");
    let (exit, _) = collect_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    daemon.shutdown();

    let audit_path = daemon.state.join("audit.jsonl");
    let mut lines: Vec<Value> = fs::read_to_string(&audit_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let tampered_seq = 2;
    lines[tampered_seq - 1]["event"] = json!("changed");
    fs::write(
        &audit_path,
        lines
            .iter()
            .map(serde_json::Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .unwrap();

    let output = Command::new(exec_binary())
        .arg("audit")
        .arg("verify")
        .arg("--audit")
        .arg(&audit_path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["ok"], false);
    assert_eq!(result["bad_seq"], tampered_seq);
    assert_eq!(result["reason"], "hash_mismatch");
}

#[test]
fn pending_file_is_pruned_and_bounded() {
    let root = temp_dir("pending-pruned");
    let state = root.join("state");
    fs::create_dir_all(state.join("runs")).unwrap();
    fs::create_dir_all(state.join("sessions")).unwrap();
    let mut entries = serde_json::Map::new();
    for index in 0..50 {
        let approval_id = format!("expired-{index}");
        entries.insert(
            approval_id,
            json!({
                "request": {
                    "approval_id": format!("expired-{index}"),
                    "device_id": "test-device",
                    "script_sha256": "0".repeat(64),
                    "mode": "script",
                    "cwd": "/tmp",
                    "escalation": [],
                    "nonce": index,
                    "expires_at": 1
                },
                "script": vec![b'x'; 8192],
                "cwd": "/tmp",
                "mode": "script",
                "session_id": Uuid::new_v4(),
                "created_at": 1,
                "status": "pending",
                "consumed_at": null,
                "pty": null
            }),
        );
    }
    fs::write(
        state.join("pending.json"),
        serde_json::to_vec(&Value::Object(entries)).unwrap(),
    )
    .unwrap();
    let key = SigningKey::from_bytes((&[25_u8; 32]).into()).unwrap();
    let mut daemon = create_daemon(&root, &[], Some(&key), 64);
    daemon.send(
        1,
        "exec.start",
        exec_params(Uuid::new_v4(), b"printf fresh"),
    );
    let result = loop {
        let response = daemon.read_control();
        if response["id"] == 1 {
            break response;
        }
    };
    assert_eq!(result["result"]["decision"], "needs_approval");
    let pending_path = daemon.state.join("pending.json");
    let bytes = fs::read(&pending_path).unwrap();
    let pending: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(pending.as_object().unwrap().len() < 50);
    assert!(bytes.len() < 256 * 1024);
    assert_eq!(pending.as_object().unwrap().len(), 1);
    daemon.shutdown();
}
