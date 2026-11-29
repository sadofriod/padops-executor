use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::thread;
use std::time::Duration;
use std::time::SystemTime;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ipad_proto::{encode_frame, Frame, Stream};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

struct Daemon {
    child: Child,
    input: Option<ChildStdin>,
    output: ChildStdout,
    state: PathBuf,
}

fn root(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ipad-pty-{name}-{}-{}",
        std::process::id(),
        Uuid::new_v4()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn config(root: &Path, ring_kib: usize, script: &[u8]) -> PathBuf {
    fs::create_dir_all(root.join("state/runs")).unwrap();
    fs::create_dir_all(root.join("state/sessions")).unwrap();
    let key = SigningKey::from_bytes((&[7_u8; 32]).into()).unwrap();
    let public = key.verifying_key().to_sec1_point(false);
    fs::write(
        root.join("authorized_clients.toml"),
        format!(
            "[[authorized_clients]]\nkey_id = \"test\"\npublic_key = \"{}\"\n",
            STANDARD.encode(public.as_bytes())
        ),
    )
    .unwrap();
    let script_path = root.join("ro.sh");
    fs::write(&script_path, script).unwrap();
    let path = root.join("config.toml");
    fs::write(&path, format!("device_id=\"test\"\nring_kib={ring_kib}\nmax_concurrent=3\n\n[policy]\nro_allow=[\"{}\"]\nforbid_prefixes=[]\nsensitive_paths=[]\napproval_ttl_secs=120\n\n[sandbox]\nwritable=[\"{}\",\"{}\"]\ntimeout_ms=30000\n", hex(script), root.join("state/runs").display(), root.join("state/sessions").display())).unwrap();
    path
}

fn init_config(root: &Path, ring_kib: usize, script: &[u8]) -> PathBuf {
    let key = SigningKey::from_bytes((&[7_u8; 32]).into()).unwrap();
    let public = STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes());
    let config = root.join("config.toml");
    fs::create_dir_all(root.join("state/runs")).unwrap();
    fs::create_dir_all(root.join("state/sessions")).unwrap();
    fs::write(root.join("ro.sh"), script).unwrap();
    let status = Command::new(exec_binary())
        .args([
            "init",
            "--pubkey",
            &public,
            "--device-id",
            "matrix",
            "--config",
        ])
        .arg(&config)
        .args(["--ro-script", root.join("ro.sh").to_str().unwrap()])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));
    let mut value: toml::Value = toml::from_str(&fs::read_to_string(&config).unwrap()).unwrap();
    value["ring_kib"] = toml::Value::Integer(ring_kib as i64);
    value["log_max_kib"] = toml::Value::Integer(if script.starts_with(b"head -c 204800") {
        64
    } else {
        0
    });
    value["sandbox"] = toml::Value::Table(
        [
            (
                "writable".to_owned(),
                toml::Value::Array(vec![
                    toml::Value::String(root.join("state/runs").display().to_string()),
                    toml::Value::String(root.join("state/sessions").display().to_string()),
                ]),
            ),
            ("timeout_ms".to_owned(), toml::Value::Integer(30000)),
        ]
        .into_iter()
        .collect(),
    );
    fs::write(&config, toml::to_string_pretty(&value).unwrap()).unwrap();
    config
}

fn start_config(root: &Path, config: PathBuf) -> Daemon {
    let mut child = Command::new(exec_binary())
        .args(["--stdio", "--config"])
        .arg(config)
        .env("HOME", root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    Daemon {
        input: child.stdin.take(),
        output: child.stdout.take().unwrap(),
        child,
        state: root.join("state"),
    }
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

impl Daemon {
    fn send(&mut self, id: u64, method: &str, params: Value) {
        let text = serde_json::to_string(
            &json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
        )
        .unwrap();
        let input = self.input.as_mut().unwrap();
        input
            .write_all(&encode_frame(&Frame::Control { text }).unwrap())
            .unwrap();
        input.flush().unwrap();
    }
    fn send_stdin(&mut self, session_id: Uuid, payload: &[u8]) {
        let frame = Frame::Stdin {
            session_id,
            stream: Stream::Pty,
            seq: 1,
            payload: payload.to_vec(),
        };
        self.input
            .as_mut()
            .unwrap()
            .write_all(&encode_frame(&frame).unwrap())
            .unwrap();
        self.input.as_mut().unwrap().flush().unwrap();
    }
    fn frame(&mut self) -> Frame {
        let mut prefix = [0; 4];
        self.output.read_exact(&mut prefix).unwrap();
        let mut body = vec![0; u32::from_be_bytes(prefix) as usize];
        self.output.read_exact(&mut body).unwrap();
        let mut encoded = prefix.to_vec();
        encoded.extend(body);
        ipad_proto::decode_frame(&encoded).unwrap()
    }
    fn stop(&mut self) {
        drop(self.input.take());
        let _ = self.child.wait();
    }
    fn terminate(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn params(session: Uuid, script: &[u8], pty: bool) -> Value {
    let mut value = json!({"session_id":session,"script_b64":STANDARD.encode(script),"cwd":"/tmp","timeout_ms":30000,"mode":"script"});
    if pty {
        value["pty"] = json!({"cols":80,"rows":24});
    }
    value
}

fn wait_exit(daemon: &mut Daemon, session: Uuid) -> (Value, Vec<Frame>) {
    let mut frames = Vec::new();
    loop {
        let frame = daemon.frame();
        if let Frame::Control { text } = &frame {
            let value: Value = serde_json::from_str(text).unwrap();
            if value["method"] == "exec.exit"
                && value["params"]["session_id"] == session.to_string()
            {
                return (value["params"].clone(), frames);
            }
        }
        frames.push(frame);
    }
}

#[test]
fn pty_round_trip_delivers_stream_zero_and_exit() {
    let root = root("roundtrip");
    let script = b"printf 'abc\\n'";
    let mut daemon = start_config(&root, init_config(&root, 64, script));
    let session = Uuid::new_v4();
    daemon.send(1, "exec.start", params(session, script, true));
    let result = daemon.frame();
    assert!(
        matches!(result, Frame::Control { .. }),
        "start result must precede PTY output: {result:?}"
    );
    let (exit, frames) = wait_exit(&mut daemon, session);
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
    assert_eq!(meta["detachable"], false);
    assert_eq!(exit["detachable"], false);
    let pty_output = frames
        .iter()
        .filter_map(|frame| match frame {
            Frame::Output {
                stream: Stream::Pty,
                payload,
                ..
            } => Some(payload.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect::<Vec<_>>();
    assert!(
        String::from_utf8_lossy(&pty_output).contains("abc"),
        "PTY payload: {:?}",
        String::from_utf8_lossy(&pty_output)
    );
    daemon.stop();
}

#[test]
fn pty_stdin_frame_reaches_shell() {
    let root = root("pty-stdin");
    let script = b"read input; printf 'got:%s\\n' \"$input\"";
    let mut daemon = start_config(&root, config(&root, 64, script));
    let session = Uuid::new_v4();
    daemon.send(1, "exec.start", params(session, script, true));
    let _ = daemon.frame();
    thread::sleep(Duration::from_millis(150));
    daemon.send_stdin(session, b"input-value\n");
    let (exit, frames) = wait_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    let output: Vec<u8> = frames
        .into_iter()
        .filter_map(|frame| match frame {
            Frame::Output {
                stream: Stream::Pty,
                payload,
                ..
            } => Some(payload),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(
        String::from_utf8_lossy(&output).contains("got:input-value"),
        "PTY output was {:?}",
        String::from_utf8_lossy(&output)
    );
    daemon.stop();
}

#[test]
fn pty_resize_updates_the_active_terminal() {
    let root = root("resize-pty");
    let script = b"sleep 1";
    let mut daemon = start_config(&root, config(&root, 64, script));
    let session = Uuid::new_v4();
    daemon.send(1, "exec.start", params(session, script, true));
    let _ = daemon.frame();
    thread::sleep(Duration::from_millis(100));
    daemon.send(
        2,
        "exec.resize",
        json!({"session_id":session,"cols":100,"rows":40}),
    );
    let response: Value = loop {
        if let Frame::Control { text } = daemon.frame() {
            let value: Value = serde_json::from_str(&text).unwrap();
            if value["id"] == 2 {
                break value;
            }
        }
    };
    assert_eq!(response["result"]["resized"], true);
    let (exit, _frames) = wait_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    daemon.stop();
}

#[test]
fn resize_of_non_pty_session_returns_explicit_no_pty_error() {
    let root = root("resize-no-pty");
    let script = b"sleep 1";
    let mut daemon = start_config(&root, config(&root, 64, script));
    let session = Uuid::new_v4();
    daemon.send(1, "exec.start", params(session, script, false));
    let _ = daemon.frame();
    daemon.send(
        2,
        "exec.resize",
        json!({"session_id":session,"cols":100,"rows":40}),
    );
    let response: Value = match daemon.frame() {
        Frame::Control { text } => serde_json::from_str(&text).unwrap(),
        frame => panic!("expected resize error: {frame:?}"),
    };
    assert_eq!(response["error"]["code"], ipad_proto::E_INTERNAL);
    assert_eq!(response["error"]["message"], "no-pty");
    let _ = wait_exit(&mut daemon, session);
    daemon.stop();
}

#[test]
fn init_creates_split_configuration_state_and_log_directories() {
    let root = root("init");
    let config_path = init_config(&root, 64, b"printf test");
    let config = fs::read_to_string(&config_path).unwrap();
    assert!(config.contains("max_concurrent = 3"));
    assert!(config.contains("ring_kib = 64"));
    assert!(config.contains("log_level = \"info\""));
    let auth = fs::read_to_string(root.join("authorized_clients.toml")).unwrap();
    assert!(auth.contains("authorized_clients"));
    assert!(auth.contains("public_key"));
    assert!(root.join("state").is_dir());
    assert!(root.join("log").is_dir());
    let daemon = start_config(&root, config_path);
    let status_path = root.join("state/device-status.json");
    for _ in 0..50 {
        if status_path.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        status_path.exists(),
        "stdio init status probe should be written"
    );
    let status: Value = serde_json::from_slice(&fs::read(status_path).unwrap()).unwrap();
    assert!(status["pid"].as_u64().unwrap() > 0);
    let mut daemon = daemon;
    daemon.stop();
}

#[test]
fn warning_logger_writes_timestamped_stderr_and_append_file() {
    let root = root("logging");
    let script = b"sleep 1";
    let mut daemon = start_config(&root, config(&root, 64, script));
    let session = Uuid::new_v4();
    daemon.send_stdin(session, b"dropped");
    let log_file = root.join("log/execd.log");
    for _ in 0..50 {
        if fs::read_to_string(&log_file)
            .is_ok_and(|text| text.contains("stdin for non-PTY session discarded"))
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let line = fs::read_to_string(log_file).unwrap();
    assert!(
        line.contains("Z WARN"),
        "expected ISO-8601 UTC and WARN: {line}"
    );
    assert!(
        line.contains("ipad_execd") || line.contains("ipad-execd"),
        "expected module name: {line}"
    );
    daemon.stop();
}

#[test]
fn pty_sessions_are_reported_exited_after_the_ssh_process_restarts() {
    let root = root("pty-detached");
    let script = b"sleep 5";
    let config = config(&root, 64, script);
    let mut daemon = start_config(&root, config.clone());
    let session = Uuid::new_v4();
    daemon.send(1, "exec.start", params(session, script, true));
    let _ = daemon.frame();
    let meta_path = daemon
        .state
        .join("sessions")
        .join(session.to_string())
        .join("meta.json");
    let meta: Value = serde_json::from_slice(&fs::read(meta_path).unwrap()).unwrap();
    assert_eq!(meta["detachable"], false);
    daemon.terminate();
    let mut restarted = start_config(&root, config);
    restarted.send(2, "session.list", json!({}));
    let response: Value = match restarted.frame() {
        Frame::Control { text } => serde_json::from_str(&text).unwrap(),
        frame => panic!("expected list response: {frame:?}"),
    };
    assert_eq!(response["result"]["sessions"][0]["status"], "exited");
    assert_eq!(response["result"]["sessions"][0]["detachable"], false);
    restarted.stop();
}

#[test]
fn attach_replays_all_200_lines_in_sequence_after_disconnect() {
    let root = root("attach");
    let script = b"seq 1 200";
    let mut daemon = start_config(&root, config(&root, 64, script));
    let session = Uuid::new_v4();
    daemon.send(1, "exec.start", params(session, script, false));
    let _result = daemon.frame();
    let mut seen = Vec::new();
    let mut offset = 0u64;
    while seen.is_empty() {
        match daemon.frame() {
            Frame::Output {
                seq,
                stream: Stream::Stdout,
                payload,
                ..
            } => {
                assert_eq!(seq, offset);
                offset += payload.len() as u64;
                seen.extend_from_slice(&payload);
            }
            Frame::Control { text } => {
                let value: Value = serde_json::from_str(&text).unwrap();
                if value["method"] == "exec.exit" {
                    break;
                }
            }
            _ => {}
        }
    }
    assert!(
        offset > 0,
        "at least one output byte must be observed before disconnect"
    );
    daemon.stop();

    let mut attached = start_config(&root, config(&root, 64, script));
    attached.send(
        2,
        "session.attach",
        json!({"session_id":session,"from_seq":offset}),
    );
    let response = attached.frame();
    let result: Value = match response {
        Frame::Control { text } => serde_json::from_str(&text).unwrap(),
        frame => panic!("attach response first: {frame:?}"),
    };
    assert_eq!(result["result"]["gaps"].as_array().unwrap().len(), 0);
    let mut frames = Vec::new();
    let exit_frame = loop {
        let frame = attached.frame();
        if matches!(frame, Frame::Control { .. }) {
            break frame;
        }
        frames.push(frame);
    };
    let outputs = frames
        .iter()
        .filter_map(|frame| match frame {
            Frame::Output {
                seq,
                stream: Stream::Stdout,
                payload,
                ..
            } => Some((*seq, payload.clone())),
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut expected = offset;
    let mut bytes = Vec::new();
    for (seq, payload) in outputs {
        assert_eq!(seq, expected, "replayed byte offset must be contiguous");
        expected += payload.len() as u64;
        bytes.extend(payload);
    }
    let mut all_bytes = seen;
    all_bytes.extend(bytes);
    let all_lines: Vec<String> = String::from_utf8(all_bytes)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(all_lines.len(), 200);
    assert_eq!(all_lines.iter().collect::<HashSet<_>>().len(), 200);
    assert_eq!(all_lines.first().map(String::as_str), Some("1"));
    assert_eq!(all_lines.last().map(String::as_str), Some("200"));
    let record_path = root
        .join("state/sessions")
        .join(session.to_string())
        .join("meta.json");
    let record: Value = serde_json::from_slice(&fs::read(record_path).unwrap()).unwrap();
    assert_eq!(record["detachable"], true);
    let exit: Value = match exit_frame {
        Frame::Control { text } => serde_json::from_str(&text).unwrap(),
        frame => panic!("expected attached exit notification: {frame:?}"),
    };
    assert_eq!(exit["method"], "exec.exit");
    assert_eq!(exit["params"]["code"], 0);
    attached.stop();
}

#[test]
fn attach_replays_four_mebibytes_in_valid_output_chunks() {
    const EXPECTED_BYTES: usize = 4 * 1024 * 1024;
    let root = root("attach-large-replay");
    let script = b"dd if=/dev/zero bs=4096 count=1024 2>/dev/null | tr '\\000' x";
    let config = init_config(&root, 64, script);
    let mut daemon = start_config(&root, config.clone());
    let session = Uuid::new_v4();
    daemon.send(1, "exec.start", params(session, script, false));
    let started: Value = match daemon.frame() {
        Frame::Control { text } => serde_json::from_str(&text).unwrap(),
        frame => panic!("expected start response: {frame:?}"),
    };
    assert_eq!(started["result"]["decision"], "run");
    loop {
        if let Frame::Control { text } = daemon.frame() {
            let value: Value = serde_json::from_str(&text).unwrap();
            if value["method"] == "exec.exit" {
                assert_eq!(value["params"]["code"], 0);
                break;
            }
        }
    }
    let log_path = daemon
        .state
        .join("sessions")
        .join(session.to_string())
        .join("stdout.log");
    let expected = fs::read(&log_path).unwrap();
    assert_eq!(expected.len(), EXPECTED_BYTES);
    daemon.send(
        2,
        "session.attach",
        json!({"session_id":session,"from_seq":0}),
    );
    let response: Value = match daemon.frame() {
        Frame::Control { text } => serde_json::from_str(&text).unwrap(),
        frame => panic!("attach response must be a valid control frame: {frame:?}"),
    };
    assert_eq!(response["id"], 2);
    let mut received = Vec::new();
    let mut frame_count = 0;
    loop {
        match daemon.frame() {
            Frame::Output {
                session_id: output_session,
                stream: Stream::Stdout,
                payload,
                ..
            } if output_session == session => {
                frame_count += 1;
                received.extend(payload);
            }
            Frame::Control { text } => {
                let value: Value = serde_json::from_str(&text).unwrap();
                if value["method"] == "exec.exit" {
                    break;
                }
                panic!("unexpected control during replay: {value}");
            }
            frame => panic!("unexpected attach frame: {frame:?}"),
        }
    }
    assert_eq!(frame_count, EXPECTED_BYTES / 4096);
    assert_eq!(received.len(), EXPECTED_BYTES);
    assert_eq!(received, expected);
    eprintln!(
        "attach replay frames={frame_count} bytes={}",
        received.len()
    );
    daemon.stop();
}

#[test]
fn large_output_is_fully_persisted() {
    let root = root("spill");
    let script = b"sleep 1; head -c 204800 /dev/zero | tr '\\000' x";
    let mut daemon = start_config(&root, init_config(&root, 64, script));
    let session = Uuid::new_v4();
    daemon.send(1, "exec.start", params(session, script, false));
    let _ = daemon.frame();
    let initial_rss = process_rss_kib(daemon.child.id()).expect("execd RSS must be measurable");
    let mut peak_rss = initial_rss;
    let exit = loop {
        peak_rss =
            peak_rss.max(process_rss_kib(daemon.child.id()).expect("execd RSS must be measurable"));
        if let Frame::Control { text } = daemon.frame() {
            let value: Value = serde_json::from_str(&text).unwrap();
            if value["method"] == "exec.exit"
                && value["params"]["session_id"] == session.to_string()
            {
                break value["params"].clone();
            }
        }
    };
    assert_eq!(exit["code"], 0);
    assert_eq!(exit["truncated"], false);
    let stdout_path = daemon
        .state
        .join("sessions")
        .join(session.to_string())
        .join("stdout.log");
    assert_eq!(fs::metadata(&stdout_path).unwrap().len(), 204800);
    assert!(
        peak_rss.saturating_sub(initial_rss) < 4 * 1024,
        "execd RSS grew by {} KiB (initial={initial_rss} KiB, peak={peak_rss} KiB)",
        peak_rss.saturating_sub(initial_rss)
    );
    daemon.stop();
}

fn send_rpc(daemon: &mut Daemon, id: u64, method: &str, params: Value) {
    daemon.send(id, method, params);
}

#[test]
fn detached_command_finishes_and_is_listed_after_stdin_disconnect() {
    let root = root("detached-finish");
    let script = b"sleep 2; echo done";
    let config = init_config(&root, 64, script);
    let mut daemon = start_config(&root, config.clone());
    let session = Uuid::new_v4();
    daemon.send(1, "exec.start", params(session, script, false));
    let result: Value = match daemon.frame() {
        Frame::Control { text } => serde_json::from_str(&text).unwrap(),
        frame => panic!("start result expected: {frame:?}"),
    };
    assert_eq!(result["result"]["decision"], "run");
    drop(daemon.input.take());
    let _ = daemon.child.wait();
    thread::sleep(Duration::from_secs(3));
    let mut restarted = start_config(&root, config);
    send_rpc(&mut restarted, 2, "session.list", json!({}));
    let response: Value = match restarted.frame() {
        Frame::Control { text } => serde_json::from_str(&text).unwrap(),
        frame => panic!("session.list response expected: {frame:?}"),
    };
    let session_info = response["result"]["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["session_id"] == session.to_string())
        .unwrap();
    assert_eq!(session_info["status"], "exited");
    let stdout_path = restarted
        .state
        .join("sessions")
        .join(session.to_string())
        .join("stdout.log");
    let stdout_log = fs::read_to_string(&stdout_path).unwrap_or_else(|error| {
        panic!(
            "missing {}: {error}; meta={} exit={}",
            stdout_path.display(),
            fs::read_to_string(stdout_path.parent().unwrap().join("meta.json")).unwrap_or_default(),
            fs::read_to_string(stdout_path.parent().unwrap().join("exit.json")).unwrap_or_default()
        )
    });
    assert_eq!(stdout_log.trim(), "done");
    restarted.stop();
}

#[test]
fn attach_resumes_after_the_last_observed_byte_offset() {
    let root = root("detach-attach");
    let script = b"seq 1 500";
    let config = init_config(&root, 64, script);
    let mut first = start_config(&root, config.clone());
    let session = Uuid::new_v4();
    first.send(1, "exec.start", params(session, script, false));
    let _ = first.frame();
    let mut prefix = Vec::new();
    let mut offset = 0u64;
    let mut lines_seen = 0usize;
    while prefix.is_empty() {
        match first.frame() {
            Frame::Output {
                seq,
                stream: Stream::Stdout,
                payload,
                ..
            } => {
                assert_eq!(seq, offset);
                offset += payload.len() as u64;
                lines_seen += String::from_utf8_lossy(&payload).lines().count();
                prefix.extend(payload);
            }
            Frame::Control { text } => {
                let value: Value = serde_json::from_str(&text).unwrap();
                if value["method"] == "exec.exit" {
                    break;
                }
            }
            _ => {}
        }
    }
    assert!(
        lines_seen > 0,
        "at least one output line must be observed before disconnect"
    );
    drop(first.input.take());
    let _ = first.child.wait();
    thread::sleep(Duration::from_millis(300));

    let mut resumed = start_config(&root, config);
    resumed.send(
        2,
        "session.attach",
        json!({"session_id":session,"from_seq":offset}),
    );
    let response: Value = match resumed.frame() {
        Frame::Control { text } => serde_json::from_str(&text).unwrap(),
        frame => panic!("attach response expected: {frame:?}"),
    };
    assert!(response["result"]["gaps"].as_array().unwrap().is_empty());
    let exit_frame = loop {
        match resumed.frame() {
            Frame::Output {
                seq,
                stream: Stream::Stdout,
                payload,
                ..
            } => {
                assert_eq!(seq, offset);
                offset += payload.len() as u64;
                prefix.extend(payload);
            }
            Frame::Control { text } => {
                let value: Value = serde_json::from_str(&text).unwrap();
                if value["method"] == "exec.exit" {
                    break value;
                }
            }
            _ => {}
        }
    };
    assert_eq!(exit_frame["params"]["code"], 0);
    let lines: Vec<_> = String::from_utf8(prefix)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 500);
    assert_eq!(lines.iter().collect::<HashSet<_>>().len(), 500);
    assert_eq!(lines.first().map(String::as_str), Some("1"));
    assert_eq!(lines.last().map(String::as_str), Some("500"));
    let stdout_log = fs::read_to_string(
        resumed
            .state
            .join("sessions")
            .join(session.to_string())
            .join("stdout.log"),
    )
    .unwrap();
    for line in 1..=500 {
        assert!(
            stdout_log.lines().any(|entry| entry == line.to_string()),
            "stdout log missing line {line}"
        );
    }
    resumed.stop();
}

#[test]
fn detached_session_completes_without_disconnect_control() {
    let root = root("attached-positive");
    let script = b"seq 1 500";
    let config = init_config(&root, 64, script);
    let mut daemon = start_config(&root, config);
    let session = Uuid::new_v4();
    daemon.send(1, "exec.start", params(session, script, false));
    let _ = daemon.frame();
    let (exit, frames) = wait_exit(&mut daemon, session);
    assert_eq!(exit["code"], 0);
    let output: Vec<_> = frames
        .into_iter()
        .filter_map(|frame| match frame {
            Frame::Output {
                stream: Stream::Stdout,
                payload,
                ..
            } => Some(payload),
            _ => None,
        })
        .flatten()
        .collect();
    let lines: Vec<_> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 500);
    assert_eq!(lines.iter().collect::<HashSet<_>>().len(), 500);
    assert_eq!(exit["truncated"], false);
    daemon.stop();
}

fn process_rss_kib(pid: u32) -> Option<usize> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok();
    let from_proc = status.as_deref().and_then(|status| {
        status.lines().find_map(|line| {
            line.strip_prefix("VmRSS:")
                .and_then(|value| value.split_whitespace().next()?.parse().ok())
        })
    });
    from_proc.or_else(|| {
        let output = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        String::from_utf8(output.stdout).ok()?.trim().parse().ok()
    })
}

#[test]
fn session_list_reaps_old_exited_sessions_but_keeps_live_pgid() {
    let root = root("reap");
    let script = b"sleep 5";
    let config = init_config(&root, 64, script);
    let sessions = root.join("state/sessions");
    let old_id = Uuid::new_v4();
    let old_dir = sessions.join(old_id.to_string());
    fs::create_dir_all(&old_dir).unwrap();
    fs::write(old_dir.join("meta.json"), json!({"session_id":old_id,"argv":[],"cwd":"/tmp","started_at":1,"started_at_ms":1,"decision":"run","approval_id":null,"mode":"script","detachable":true,"pty":false,"pgid":null,"stdout_base":0,"stderr_base":0}).to_string()).unwrap();
    fs::write(
        old_dir.join("exit.json"),
        json!({"code":0,"detachable":true}).to_string(),
    )
    .unwrap();
    let past = SystemTime::now() - Duration::from_secs(25 * 3600);
    filetime_set_old(old_dir.join("exit.json"), past);

    let live_id = Uuid::new_v4();
    let mut child = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pgid = child.id() as i32;
    let live_dir = sessions.join(live_id.to_string());
    fs::create_dir_all(&live_dir).unwrap();
    fs::write(live_dir.join("meta.json"), json!({"session_id":live_id,"argv":[],"cwd":"/tmp","started_at":1,"started_at_ms":1,"decision":"run","approval_id":null,"mode":"script","detachable":true,"pty":false,"pgid":pgid,"stdout_base":0,"stderr_base":0}).to_string()).unwrap();

    let mut daemon = start_config(&root, config);
    daemon.send(1, "session.list", json!({}));
    let response: Value = match daemon.frame() {
        Frame::Control { text } => serde_json::from_str(&text).unwrap(),
        frame => panic!("session.list: {frame:?}"),
    };
    assert!(!old_dir.exists(), "expired exited session should be reaped");
    assert!(
        live_dir.exists(),
        "live process group session must be retained"
    );
    assert_eq!(
        response["result"]["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|value| value["session_id"] == live_id.to_string())
            .unwrap()["status"],
        "running"
    );
    daemon.stop();
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert!(
        status.success() || status.code().is_none(),
        "cleanup signal should terminate the live test child: {status:?}"
    );
}

fn filetime_set_old(path: PathBuf, modified: SystemTime) {
    let file = fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_times(fs::FileTimes::new().set_modified(modified))
        .unwrap();
}
