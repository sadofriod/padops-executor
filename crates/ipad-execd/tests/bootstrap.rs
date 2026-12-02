use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use p256::ecdsa::SigningKey;
use serde_json::Value;
use uuid::Uuid;

#[cfg(target_os = "linux")]
use serde_json::json;
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;

#[cfg(target_os = "linux")]
mod common;

fn temp_dir(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ipad-execd-{label}-{}-{}",
        std::process::id(),
        Uuid::new_v4()
    ));
    fs::create_dir_all(&path).expect("create test directory");
    path
}

fn exec_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ipad-execd"))
}

fn installer() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../installer/install.sh")
}

fn key_b64() -> String {
    let key = SigningKey::from_bytes((&[7_u8; 32]).into()).expect("fixed signing key");
    STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes())
}

#[cfg(target_os = "linux")]
fn external_snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, path: &Path, snapshot: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(path).expect("read snapshot directory") {
            let entry = entry.expect("read snapshot entry");
            let child = entry.path();
            let relative = child.strip_prefix(root).unwrap().to_path_buf();
            if relative == Path::new("home") || relative.starts_with("home") {
                continue;
            }
            if child.is_dir() {
                snapshot.insert(relative, Vec::new());
                visit(root, &child, snapshot);
            } else {
                snapshot.insert(relative, fs::read(child).expect("read snapshot file"));
            }
        }
    }

    let mut snapshot = BTreeMap::new();
    visit(root, root, &mut snapshot);
    snapshot
}

fn install(root: &Path, binary: &[u8]) -> std::process::Output {
    let home = root.join("home");
    fs::create_dir_all(&home).expect("create HOME");
    let mut child = Command::new("sh")
        .arg(installer())
        .args(["--device-id", "bootstrap-test", "--pubkey-b64"])
        .arg(key_b64())
        .args(["--home"])
        .arg(home.join(".ipad-execd"))
        .env("HOME", &home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch installer");
    child
        .stdin
        .take()
        .expect("installer stdin")
        .write_all(binary)
        .expect("send binary over stdin");
    child.wait_with_output().expect("wait for installer")
}

#[cfg(target_os = "linux")]
#[test]
fn bootstrap_installs_and_runs_stdio_hello() {
    use std::os::unix::fs::PermissionsExt;

    let root = temp_dir("bootstrap");
    fs::write(root.join("outside-marker"), b"unchanged").unwrap();
    let home = root.join("home");
    fs::create_dir_all(&home).unwrap();
    let before = external_snapshot(&root);

    let output = install(&root, &fs::read(exec_binary()).expect("read built execd"));
    assert!(
        output.status.success(),
        "installer failed: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("installer JSON");
    assert_eq!(report["ok"], true);
    assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(report["device_id"], "bootstrap-test");

    let install_home = home.join(".ipad-execd");
    let executable = install_home.join("bin/current/ipad-execd");
    assert!(executable.is_file());
    assert_ne!(
        fs::metadata(&executable).unwrap().permissions().mode() & 0o111,
        0
    );
    assert!(install_home.join("config.toml").is_file());
    assert_eq!(
        before,
        external_snapshot(&root),
        "installer wrote outside HOME"
    );

    let mut child = Command::new(&executable)
        .args(["--stdio", "--config"])
        .arg(install_home.join("config.toml"))
        .env("HOME", &home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("launch installed stdio process");
    common::send_control(
        &mut child.stdin.take().expect("execd stdin"),
        1,
        "hello",
        json!({"client_version":"bootstrap-test","proto_min":1,"proto_max":1,"client_key_id":"x"}),
    );
    let response = common::read_control(&mut child.stdout.take().expect("execd stdout"));
    assert_eq!(response["id"], 1);
    assert_eq!(response["result"]["proto"], 1);
    assert_eq!(
        response["result"]["daemon_version"],
        env!("CARGO_PKG_VERSION")
    );
    let status = child.wait().expect("wait for stdio process");
    assert!(status.success());
    assert_eq!(
        before,
        external_snapshot(&root),
        "bootstrap wrote outside HOME"
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn bootstrap_truncated_binary_fails_without_current_pointer() {
    let root = temp_dir("bootstrap-truncated");
    let binary = fs::read(exec_binary()).expect("read built execd");
    let output = install(&root, &binary[..binary.len().min(100)]);
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).expect("installer JSON");
    assert_eq!(report["ok"], false);
    assert!(report["stage"]
        .as_str()
        .is_some_and(|stage| !stage.is_empty()));
    assert!(!root.join("home/.ipad-execd/bin/current").exists());
    let _ = fs::remove_dir_all(root);
}

#[cfg(target_os = "linux")]
#[test]
fn bootstrap_reinstall_preserves_config_and_replaces_binary() {
    let root = temp_dir("bootstrap-reinstall");
    let binary = fs::read(exec_binary()).expect("read built execd");
    let first = install(&root, &binary);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stdout)
    );

    let home = root.join("home/.ipad-execd");
    let config = home.join("config.toml");
    let initial = fs::read_to_string(&config).expect("first install creates config.toml");
    let customized = initial.replacen("[sandbox]\n", "[sandbox]\n# local sandbox settings\n", 1);
    assert_ne!(customized, initial, "expected a sandbox section");
    fs::write(&config, &customized).unwrap();

    let executable = home.join("bin/current/ipad-execd");
    fs::write(&executable, b"old binary").unwrap();
    let auth = home.join("authorized_clients.toml");
    let expected_auth = fs::read(&auth).unwrap();
    fs::write(&auth, b"authorized_clients = []\n").unwrap();

    let second = install(&root, &binary);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stdout)
    );
    let report: Value = serde_json::from_slice(&second.stdout).expect("installer JSON");
    assert_eq!(report["ok"], true);
    assert_eq!(fs::read(config).unwrap(), customized.as_bytes());
    assert_eq!(fs::read(executable).unwrap(), binary);
    assert_eq!(fs::read(auth).unwrap(), expected_auth);
    let _ = fs::remove_dir_all(root);
}
