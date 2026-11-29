//! Policy evaluation, signed approval verification, and tamper-evident audit logs.

use std::collections::{BTreeMap, HashSet};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ipad_proto::{
    approval_digest, ApprovalDecision, ApprovalDigestInput, ApprovalResponse, ExecMode,
};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// SHA-256 digest bytes.
pub type Digest = [u8; 32];

/// Static policy configuration. `ro_allow` is expected to be fixed by execd at initialization.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct PolicyConfig {
    /// Script hashes for built-in read-only tools.
    pub ro_allow: Vec<Digest>,
    /// Deny-listed argv prefixes.
    pub forbid_prefixes: Vec<Vec<String>>,
    /// Any argv segment containing one of these strings is forbidden.
    pub sensitive_paths: Vec<String>,
    /// Lifetime of generated approvals, in seconds.
    pub approval_ttl_secs: u64,
}

/// Parses a TOML policy configuration.
pub fn parse_policy_config(input: &str) -> Result<PolicyConfig, toml::de::Error> {
    toml::from_str(input)
}

/// Result of evaluating a command against policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decision {
    /// The script is an installed read-only tool and requires no approval.
    RunAllowlisted,
    /// User approval is required.
    NeedsApproval {
        approval_id: String,
        nonce: u64,
        expires_at: u64,
    },
    /// A policy rule denied the command.
    Denied { rule: String },
}

/// Approval details to be signed and displayed by the approving device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalRequest {
    pub approval_id: String,
    pub device_id: String,
    pub script_sha256: String,
    pub mode: String,
    pub cwd: String,
    pub escalation: Vec<String>,
    pub nonce: u64,
    pub expires_at: u64,
}

/// Reasons an approval response is not acceptable.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum VerifyError {
    #[error("signed script digest does not match the requested script")]
    DigestMismatch,
    #[error("approval decision is not an approval")]
    NotMember,
    #[error("approval was not explicitly marked as fully shown")]
    NotFullyShown,
    #[error("approval has expired")]
    Expired,
    #[error("approval nonce has already been used")]
    NonceReused,
    #[error("approval signature is invalid")]
    BadSignature,
    #[error("approval identifier does not match the request")]
    BadId,
}

/// Evaluates command arguments with deny rules taking precedence over the allowlist.
pub fn evaluate(
    cfg: &PolicyConfig,
    script_sha256: &Digest,
    argv: &[String],
    now: u64,
    nonce_source: &mut dyn FnMut() -> u64,
) -> Decision {
    if let Some(path) = cfg
        .sensitive_paths
        .iter()
        .find(|path| argv.iter().any(|arg| arg.contains(path.as_str())))
    {
        return Decision::Denied {
            rule: format!("sensitive_path:{path}"),
        };
    }

    if let Some(prefix) = cfg
        .forbid_prefixes
        .iter()
        .find(|prefix| argv.starts_with(prefix.as_slice()))
    {
        return Decision::Denied {
            rule: format!("forbid_prefix:{}", prefix.join(" ")),
        };
    }

    if cfg.ro_allow.contains(script_sha256) {
        return Decision::RunAllowlisted;
    }

    let nonce = nonce_source();
    let expires_at = now.saturating_add(cfg.approval_ttl_secs);
    let mut id_material = Vec::with_capacity(48);
    id_material.extend_from_slice(script_sha256);
    id_material.extend_from_slice(&nonce.to_be_bytes());
    id_material.extend_from_slice(&expires_at.to_be_bytes());
    let id_hash = Sha256::digest(id_material);
    Decision::NeedsApproval {
        approval_id: format!("approval-{}", encode_hex(&id_hash)),
        nonce,
        expires_at,
    }
}

/// Applies the deny rules to script text before argv policy and allowlist checks.
pub fn evaluate_script(cfg: &PolicyConfig, script: &[u8]) -> Option<Decision> {
    let script = String::from_utf8_lossy(script);
    if let Some(path) = cfg
        .sensitive_paths
        .iter()
        .find(|path| script.contains(path.as_str()))
    {
        return Some(Decision::Denied {
            rule: format!("sensitive_path:{path}"),
        });
    }

    let words = script
        .split_whitespace()
        .map(|word| word.trim_matches(|character: char| ";|&(){}'\"".contains(character)))
        .collect::<Vec<_>>();
    if let Some(prefix) = cfg.forbid_prefixes.iter().find(|prefix| {
        !prefix.is_empty()
            && words.windows(prefix.len()).any(|window| {
                window
                    .iter()
                    .zip(prefix.iter())
                    .all(|(word, expected)| *word == expected)
            })
    }) {
        return Some(Decision::Denied {
            rule: format!("forbid_prefix:{}", prefix.join(" ")),
        });
    }
    None
}

/// Checks a signed approval in fail-closed order and consumes its nonce on success.
pub fn verify_approval(
    req: &ApprovalRequest,
    resp: &ApprovalResponse,
    key: &VerifyingKey,
    now: u64,
    used_nonces: &mut HashSet<u64>,
) -> Result<(), VerifyError> {
    let mode = parse_mode(&req.mode).ok_or(VerifyError::BadSignature)?;
    let digest_input = ApprovalDigestInput {
        approval_id: req.approval_id.clone(),
        device_id: req.device_id.clone(),
        script_sha256: req.script_sha256.clone(),
        shown: resp.shown,
        mode,
        cwd: req.cwd.clone(),
        escalation: req.escalation.clone(),
        nonce: req.nonce,
        expires_at: req.expires_at,
        decision: resp.decision,
        rule_pattern: None,
    };
    let signature_bytes = STANDARD
        .decode(&resp.sig_b64)
        .map_err(|_| VerifyError::BadSignature)?;
    let signature = Signature::from_der(&signature_bytes).map_err(|_| VerifyError::BadSignature)?;
    key.verify(&approval_digest(&digest_input), &signature)
        .map_err(|_| VerifyError::BadSignature)?;

    if resp.approval_id != req.approval_id {
        return Err(VerifyError::BadId);
    }
    if resp.script_sha256 != req.script_sha256 {
        return Err(VerifyError::DigestMismatch);
    }
    if resp.nonce != req.nonce || resp.expires_at != req.expires_at {
        return Err(VerifyError::BadSignature);
    }
    if !resp.shown {
        return Err(VerifyError::NotFullyShown);
    }
    if now >= req.expires_at {
        return Err(VerifyError::Expired);
    }
    if used_nonces.contains(&req.nonce) {
        return Err(VerifyError::NonceReused);
    }
    if resp.decision != ApprovalDecision::Once {
        return Err(VerifyError::NotMember);
    }

    used_nonces.insert(req.nonce);
    Ok(())
}

/// Append-only hash chain state for audit records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditChain {
    prev_hash: String,
    seq: u64,
}

impl Default for AuditChain {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditChain {
    /// Creates an empty chain with the all-zero genesis hash.
    pub fn new() -> Self {
        Self {
            prev_hash: "0".repeat(64),
            seq: 0,
        }
    }

    /// Adds an audit payload and returns its deterministic JSONL representation.
    pub fn append(&mut self, record: &Value) -> String {
        let payload = record.as_object();
        let mut rest = BTreeMap::<String, Value>::new();
        if let Some(payload) = payload {
            for (key, value) in payload {
                if !matches!(key.as_str(), "seq" | "prev" | "hash") {
                    rest.insert(key.clone(), value.clone());
                }
            }
        }
        rest.entry("ts".to_owned()).or_insert(Value::Null);

        self.seq = self.seq.saturating_add(1);
        let prev = self.prev_hash.clone();
        let hash = chain_hash(&prev, &rest);
        let mut line_fields = BTreeMap::new();
        line_fields.insert("seq".to_owned(), Value::from(self.seq));
        line_fields.insert("prev".to_owned(), Value::String(prev));
        line_fields.insert("hash".to_owned(), Value::String(hash.clone()));
        line_fields.extend(rest);
        self.prev_hash = hash;
        serde_json::to_string(&line_fields).expect("serializing JSON values cannot fail")
    }

    /// Verifies sequence numbers, predecessor links, and canonical payload hashes.
    pub fn verify(lines: &[String]) -> Result<usize, String> {
        Self::verify_detailed(lines)
            .map(|(records, _)| records)
            .map_err(|(seq, reason)| format!("line {seq}: {reason}"))
    }

    /// Verifies a chain and returns the verified record count and final hash.
    /// On failure, returns the one-based line number and a machine-readable reason.
    pub fn verify_detailed(lines: &[String]) -> Result<(usize, String), (usize, &'static str)> {
        let mut expected_seq = 1_u64;
        let mut expected_prev = "0".repeat(64);
        for (index, line) in lines.iter().enumerate() {
            let value: Value = serde_json::from_str(line).map_err(|_| (index + 1, "bad_json"))?;
            let mut fields = value.as_object().cloned().ok_or((index + 1, "bad_json"))?;
            let seq = fields
                .remove("seq")
                .and_then(|value| value.as_u64())
                .ok_or((index + 1, "bad_json"))?;
            let prev = fields
                .remove("prev")
                .and_then(|value| value.as_str().map(str::to_owned))
                .ok_or((index + 1, "bad_json"))?;
            let hash = fields
                .remove("hash")
                .and_then(|value| value.as_str().map(str::to_owned))
                .ok_or((index + 1, "bad_json"))?;

            if seq != expected_seq {
                return Err((index + 1, "bad_json"));
            }
            if prev != expected_prev {
                return Err((index + 1, "prev_mismatch"));
            }
            let canonical_fields = fields.into_iter().collect::<BTreeMap<_, _>>();
            if chain_hash(&prev, &canonical_fields) != hash {
                return Err((index + 1, "hash_mismatch"));
            }

            expected_seq = expected_seq.saturating_add(1);
            expected_prev = hash;
        }
        Ok((lines.len(), expected_prev))
    }
}

fn chain_hash(prev: &str, rest: &BTreeMap<String, Value>) -> String {
    let canonical = serde_json::to_vec(rest).expect("serializing JSON values cannot fail");
    let mut hasher = Sha256::new();
    hasher.update(prev.as_bytes());
    hasher.update(canonical);
    encode_hex(&hasher.finalize())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn parse_mode(mode: &str) -> Option<ExecMode> {
    match mode {
        "script" => Some(ExecMode::Script),
        "step" => Some(ExecMode::Step),
        _ => None,
    }
}
