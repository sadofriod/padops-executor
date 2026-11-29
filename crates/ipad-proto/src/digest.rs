//! Canonical approval digest and script hashing helpers.

use sha2::{Digest, Sha256};

use crate::{ApprovalDecision, ExecMode};

/// Input values covered by an approval signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalDigestInput {
    /// Approval identifier.
    pub approval_id: String,
    /// Device identifier.
    pub device_id: String,
    /// Lowercase hexadecimal SHA-256 digest of the script.
    pub script_sha256: String,
    /// Whether the approving device displayed the complete approval request.
    pub shown: bool,
    /// Requested execution mode.
    pub mode: ExecMode,
    /// Requested working directory.
    pub cwd: String,
    /// Requested policy escalations.
    pub escalation: Vec<String>,
    /// Replay-prevention nonce.
    pub nonce: u64,
    /// Expiration time as a Unix timestamp.
    pub expires_at: u64,
    /// Approval decision.
    pub decision: ApprovalDecision,
    /// Optional rule pattern covered by the approval.
    pub rule_pattern: Option<Vec<String>>,
}

/// Computes the lowercase hexadecimal SHA-256 digest of script bytes.
pub fn script_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Verifies a lowercase or uppercase hexadecimal script digest.
pub fn verify_script_hash(expected_hex: &str, bytes: &[u8]) -> bool {
    let actual = script_sha256(bytes);
    if expected_hex.len() != actual.len() {
        return false;
    }
    actual
        .bytes()
        .zip(expected_hex.bytes())
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right.to_ascii_lowercase())
        })
        == 0
}

/// Computes SHA-256 over the canonical JSON representation of an approval.
///
/// Object keys are emitted in ascending UTF-8 byte order with no insignificant
/// whitespace. String values use JSON escaping; integers are decimal and
/// `rule_pattern: null` remains distinct from an empty array, and `shown` is
/// encoded as a JSON boolean.
pub fn approval_digest(input: &ApprovalDigestInput) -> [u8; 32] {
    let mut canonical = String::new();
    canonical.push('{');
    push_key_value_string(&mut canonical, "approval_id", &input.approval_id, true);
    push_key_value_string(&mut canonical, "cwd", &input.cwd, false);
    push_key_value_string(
        &mut canonical,
        "decision",
        match input.decision {
            ApprovalDecision::Once => "once",
            ApprovalDecision::Deny => "deny",
        },
        false,
    );
    push_key_value_string(&mut canonical, "device_id", &input.device_id, false);
    push_key_value_array(&mut canonical, "escalation", &input.escalation, false);
    push_key_value_number(&mut canonical, "expires_at", input.expires_at, false);
    push_key_value_string(
        &mut canonical,
        "mode",
        match input.mode {
            ExecMode::Script => "script",
            ExecMode::Step => "step",
        },
        false,
    );
    push_key_value_number(&mut canonical, "nonce", input.nonce, false);
    canonical.push_str(",\"rule_pattern\":");
    match &input.rule_pattern {
        Some(patterns) => push_string_array(&mut canonical, patterns),
        None => canonical.push_str("null"),
    }
    push_key_value_string(&mut canonical, "script_sha256", &input.script_sha256, false);
    push_key_value_bool(&mut canonical, "shown", input.shown, false);
    canonical.push('}');

    let digest = Sha256::digest(canonical.as_bytes());
    let mut result = [0_u8; 32];
    result.copy_from_slice(&digest);
    result
}

fn push_key_value_string(output: &mut String, key: &str, value: &str, first: bool) {
    push_key_prefix(output, key, first);
    push_json_string(output, value);
}

fn push_key_value_number(output: &mut String, key: &str, value: u64, first: bool) {
    push_key_prefix(output, key, first);
    output.push_str(&value.to_string());
}

fn push_key_value_bool(output: &mut String, key: &str, value: bool, first: bool) {
    push_key_prefix(output, key, first);
    output.push_str(if value { "true" } else { "false" });
}

fn push_key_value_array(output: &mut String, key: &str, values: &[String], first: bool) {
    push_key_prefix(output, key, first);
    push_string_array(output, values);
}

fn push_key_prefix(output: &mut String, key: &str, first: bool) {
    if !first {
        output.push(',');
    }
    push_json_string(output, key);
    output.push(':');
}

fn push_string_array(output: &mut String, values: &[String]) {
    output.push('[');
    for (index, value) in values.iter().enumerate() {
        if index != 0 {
            output.push(',');
        }
        push_json_string(output, value);
    }
    output.push(']');
}

fn push_json_string(output: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{08}' => output.push_str("\\b"),
            '\u{0c}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character <= '\u{1f}' => {
                let value = character as u32;
                output.push_str("\\u00");
                output.push(HEX[((value >> 4) & 0x0f) as usize] as char);
                output.push(HEX[(value & 0x0f) as usize] as char);
            }
            character => output.push(character),
        }
    }
    output.push('"');
}
