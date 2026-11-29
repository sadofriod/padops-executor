use std::collections::HashSet;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ipad_policy::{
    evaluate, evaluate_script, verify_approval, ApprovalRequest, AuditChain, Decision,
    PolicyConfig, VerifyError,
};
use ipad_proto::{
    approval_digest, ApprovalDecision, ApprovalDigestInput, ApprovalResponse, ExecMode,
};
use p256::ecdsa::{signature::Signer, Signature, SigningKey, VerifyingKey};
use serde_json::json;

fn hex(bytes: &[u8]) -> String {
    let mut output = String::new();
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut output, "{byte:02x}").expect("writing to a String cannot fail");
    }
    output
}

fn hash(label: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(label.as_bytes()).into()
}

fn request(digest: [u8; 32], approval_id: &str) -> ApprovalRequest {
    ApprovalRequest {
        approval_id: approval_id.to_owned(),
        device_id: "device-7".to_owned(),
        script_sha256: hex(&digest),
        mode: "script".to_owned(),
        cwd: "/workspace".to_owned(),
        escalation: vec!["network".to_owned()],
        nonce: 42,
        expires_at: 500,
    }
}

fn signed_response(
    req: &ApprovalRequest,
    key: &SigningKey,
    decision: ApprovalDecision,
    shown: bool,
) -> ApprovalResponse {
    let digest = approval_digest(&ApprovalDigestInput {
        approval_id: req.approval_id.clone(),
        device_id: req.device_id.clone(),
        script_sha256: req.script_sha256.clone(),
        shown,
        mode: ExecMode::Script,
        cwd: req.cwd.clone(),
        escalation: req.escalation.clone(),
        nonce: req.nonce,
        expires_at: req.expires_at,
        decision,
        rule_pattern: None,
    });
    let signature: Signature = key.sign(&digest);
    ApprovalResponse {
        approval_id: req.approval_id.clone(),
        decision,
        script_sha256: req.script_sha256.clone(),
        shown,
        nonce: req.nonce,
        expires_at: req.expires_at,
        key_id: "key-1".to_owned(),
        sig_b64: STANDARD.encode(signature.to_der().as_bytes()),
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes((&[seed; 32]).into()).expect("fixed nonzero P-256 key bytes are valid")
}

#[test]
fn non_allowlisted_script_requires_self_consistent_approval() {
    let cfg = PolicyConfig {
        ro_allow: vec![],
        forbid_prefixes: vec![],
        sensitive_paths: vec![],
        approval_ttl_secs: 30,
    };
    let digest = hash("untrusted script");
    let argv = vec!["sh".to_owned(), "-c".to_owned(), "echo risky".to_owned()];
    let decision = evaluate(&cfg, &digest, &argv, 100, &mut || 19);
    match decision {
        Decision::NeedsApproval {
            approval_id,
            nonce,
            expires_at,
        } => {
            assert!(!approval_id.is_empty());
            assert_eq!(nonce, 19);
            assert_eq!(expires_at, 130);
        }
        other => panic!("expected approval, got {other:?}"),
    }
}

#[test]
fn allowlisted_script_runs_without_consuming_nonce_source() {
    let digest = hash("readonly tool");
    let cfg = PolicyConfig {
        ro_allow: vec![digest],
        forbid_prefixes: vec![],
        sensitive_paths: vec![],
        approval_ttl_secs: 30,
    };
    let mut called = false;
    let result = evaluate(&cfg, &digest, &["tool".to_owned()], 1, &mut || {
        called = true;
        7
    });
    assert_eq!(result, Decision::RunAllowlisted);
    assert!(!called);
}

#[test]
fn a_signature_for_script_a_cannot_authorize_script_b() {
    let signing = key(3);
    let digest_a = hash("script A");
    let digest_b = hash("script B");
    let req_a = request(digest_a, "approval-A");
    let response_a = signed_response(&req_a, &signing, ApprovalDecision::Once, true);
    let mut response_b = response_a.clone();
    response_b.script_sha256 = hex(&digest_b);
    let result = verify_approval(
        &req_a,
        &response_b,
        &VerifyingKey::from(&signing),
        400,
        &mut HashSet::new(),
    );
    assert_eq!(result, Err(VerifyError::DigestMismatch));
}

#[test]
fn used_nonce_cannot_be_replayed() {
    let signing = key(4);
    let req = request(hash("script"), "approval-replay");
    let response = signed_response(&req, &signing, ApprovalDecision::Once, true);
    let mut used = HashSet::new();
    assert_eq!(
        verify_approval(
            &req,
            &response,
            &VerifyingKey::from(&signing),
            400,
            &mut used
        ),
        Ok(())
    );
    assert_eq!(
        verify_approval(
            &req,
            &response,
            &VerifyingKey::from(&signing),
            400,
            &mut used
        ),
        Err(VerifyError::NonceReused)
    );
}

#[test]
fn expired_approval_is_rejected_after_signature_validation() {
    let signing = key(5);
    let req = request(hash("script"), "approval-expired");
    let response = signed_response(&req, &signing, ApprovalDecision::Once, true);
    assert_eq!(
        verify_approval(
            &req,
            &response,
            &VerifyingKey::from(&signing),
            501,
            &mut HashSet::new()
        ),
        Err(VerifyError::Expired)
    );
}

#[test]
fn valid_signature_with_shown_false_is_not_fully_shown() {
    let signing = key(6);
    let req = request(hash("script"), "approval-not-shown");
    let response = signed_response(&req, &signing, ApprovalDecision::Once, false);
    assert_eq!(
        verify_approval(
            &req,
            &response,
            &VerifyingKey::from(&signing),
            400,
            &mut HashSet::new()
        ),
        Err(VerifyError::NotFullyShown)
    );
}

#[test]
fn sensitive_path_denial_precedes_allowlist() {
    let digest = hash("readonly tool");
    let cfg = PolicyConfig {
        ro_allow: vec![digest],
        forbid_prefixes: vec![],
        sensitive_paths: vec!["~/.ssh/id_ed25519".to_owned()],
        approval_ttl_secs: 30,
    };
    let result = evaluate(
        &cfg,
        &digest,
        &[
            "cat".to_owned(),
            "/srv/example/~/.ssh/id_ed25519.bak".to_owned(),
        ],
        10,
        &mut || 0,
    );
    assert!(matches!(result, Decision::Denied { .. }));
}

#[test]
fn revoked_nonce_does_not_make_old_signature_valid_for_another_id() {
    let signing = key(7);
    let req = request(hash("script"), "approval-old-id");
    let mut response = signed_response(&req, &signing, ApprovalDecision::Once, true);
    response.approval_id = "approval-new-id".to_owned();
    let result = verify_approval(
        &req,
        &response,
        &VerifyingKey::from(&signing),
        400,
        &mut HashSet::new(),
    );
    assert_eq!(result, Err(VerifyError::BadId));
}

#[test]
fn signatures_for_shown_true_and_false_cannot_be_interchanged() {
    let signing = key(11);
    let req = request(hash("script"), "approval-shown-binding");
    let response = signed_response(&req, &signing, ApprovalDecision::Once, true);
    let mut altered = response.clone();
    altered.shown = false;
    assert_eq!(
        verify_approval(
            &req,
            &altered,
            &VerifyingKey::from(&signing),
            400,
            &mut HashSet::new()
        ),
        Err(VerifyError::BadSignature)
    );

    let not_shown = signed_response(&req, &signing, ApprovalDecision::Once, false);
    assert_eq!(
        verify_approval(
            &req,
            &not_shown,
            &VerifyingKey::from(&signing),
            400,
            &mut HashSet::new()
        ),
        Err(VerifyError::NotFullyShown)
    );
}

#[test]
fn audit_chain_detects_mutation_and_missing_middle_entry() {
    let mut chain = AuditChain::new();
    let lines = vec![
        chain.append(&json!({"ts": 1, "event": "start"})),
        chain.append(&json!({"ts": 2, "event": "approve"})),
        chain.append(&json!({"ts": 3, "event": "finish"})),
    ];
    assert_eq!(AuditChain::verify(&lines), Ok(3));

    let mut mutated = lines.clone();
    mutated[1] = mutated[1].replace("approve", "revoke");
    assert!(AuditChain::verify(&mutated).is_err());

    let missing_middle = vec![lines[0].clone(), lines[2].clone()];
    assert!(AuditChain::verify(&missing_middle).is_err());

    let reordered = vec![lines[1].clone(), lines[0].clone(), lines[2].clone()];
    assert!(AuditChain::verify(&reordered).is_err());
}

#[test]
fn signature_from_untrusted_private_key_is_rejected() {
    let trusted = key(8);
    let attacker = key(9);
    let req = request(hash("script"), "approval-sig");
    let response = signed_response(&req, &attacker, ApprovalDecision::Once, true);
    assert_eq!(
        verify_approval(
            &req,
            &response,
            &VerifyingKey::from(&trusted),
            400,
            &mut HashSet::new()
        ),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn deny_decision_is_not_a_valid_membership_approval() {
    let signing = key(10);
    let req = request(hash("script"), "approval-denied");
    let response = signed_response(&req, &signing, ApprovalDecision::Deny, true);
    assert_eq!(
        verify_approval(
            &req,
            &response,
            &VerifyingKey::from(&signing),
            400,
            &mut HashSet::new()
        ),
        Err(VerifyError::NotMember)
    );
}

#[test]
fn forbidden_argv_prefix_precedes_allowlist() {
    let digest = hash("readonly tool");
    let cfg = PolicyConfig {
        ro_allow: vec![digest],
        forbid_prefixes: vec![vec!["rm".to_owned(), "-rf".to_owned()]],
        sensitive_paths: vec![],
        approval_ttl_secs: 30,
    };
    let result = evaluate(
        &cfg,
        &digest,
        &["rm".to_owned(), "-rf".to_owned(), "/tmp/data".to_owned()],
        10,
        &mut || 0,
    );
    assert!(matches!(result, Decision::Denied { .. }));
}

#[test]
fn script_patterns_deny_forbidden_commands_and_sensitive_paths() {
    let cfg = PolicyConfig {
        ro_allow: vec![],
        forbid_prefixes: vec![vec!["rm".to_owned(), "-rf".to_owned(), "/".to_owned()]],
        sensitive_paths: vec!["/etc/shadow".to_owned()],
        approval_ttl_secs: 30,
    };
    assert!(matches!(
        evaluate_script(&cfg, b"rm -rf /"),
        Some(Decision::Denied { .. })
    ));
    assert!(matches!(
        evaluate_script(&cfg, b"cat /etc/shadow"),
        Some(Decision::Denied { .. })
    ));
    assert_eq!(evaluate_script(&cfg, b"systemctl is-active xray"), None);
}

#[test]
fn approval_at_expiration_boundary_is_expired() {
    let signing = key(31);
    let mut req = request(hash("script"), "approval-boundary");
    req.expires_at = 500;
    let response = signed_response(&req, &signing, ApprovalDecision::Once, true);
    assert_eq!(
        verify_approval(
            &req,
            &response,
            &VerifyingKey::from(&signing),
            500,
            &mut HashSet::new()
        ),
        Err(VerifyError::Expired)
    );
}
