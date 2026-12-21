use ipad_proto::{
    approval_digest, decode_frame, decode_frame_body, decode_frame_prefix, encode_frame,
    script_sha256, verify_script_hash, ApprovalDecision, ApprovalDigestInput, ExecMode, Frame,
    FrameError, Stream,
};
use uuid::Uuid;

#[test]
fn frame_round_trips_all_types_and_empty_output() {
    let session_id = Uuid::from_bytes([
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ]);
    let frames = [
        Frame::Control {
            text: "{\"jsonrpc\":\"2.0\"}".to_owned(),
        },
        Frame::Output {
            session_id,
            stream: Stream::Stdout,
            seq: 0x0102_0304_0506_0708,
            payload: b"hello".to_vec(),
        },
        Frame::Output {
            session_id,
            stream: Stream::Pty,
            seq: 9,
            payload: Vec::new(),
        },
        Frame::Stdin {
            session_id,
            stream: Stream::Pty,
            seq: 10,
            payload: b"input".to_vec(),
        },
    ];

    for frame in frames {
        assert_eq!(decode_frame(&encode_frame(&frame).unwrap()), Ok(frame));
    }
}

#[test]
fn frame_rejects_oversize_and_truncated_data() {
    let oversized = Frame::Output {
        session_id: Uuid::nil(),
        stream: Stream::Pty,
        seq: 0,
        payload: vec![0; 59_975],
    };
    assert_eq!(encode_frame(&oversized), Err(FrameError::TooLarge));

    let mut short_outer = 10_u32.to_be_bytes().to_vec();
    short_outer.extend_from_slice(&[0x01, b'{', b'}', b' ', b'x']);
    assert_eq!(decode_frame(&short_outer), Err(FrameError::Truncated));
    assert_eq!(decode_frame_body(&[0x02; 25]), Err(FrameError::Truncated));

    let oversized_prefix = (60_001_u32).to_be_bytes();
    assert_eq!(decode_frame(&oversized_prefix), Err(FrameError::TooLarge));
    assert_eq!(decode_frame(&[0, 0, 0, 0]), Err(FrameError::Truncated));
    assert_eq!(decode_frame(&[0, 0, 0]), Err(FrameError::Truncated));
    assert_eq!(decode_frame(&[0, 0, 0, 1]), Err(FrameError::Truncated));
    assert_eq!(
        decode_frame(&[0, 0, 0, 2, 0x01]),
        Err(FrameError::Truncated)
    );
}

#[test]
fn frame_rejects_trailing_bytes_and_prefix_decoder_reports_consumed_length() {
    let frame = Frame::Control {
        text: "{}".to_owned(),
    };
    let encoded = encode_frame(&frame).unwrap();
    assert_eq!(decode_frame(&encoded), Ok(frame.clone()));

    let mut with_trailing = encoded.clone();
    with_trailing.push(0xaa);
    assert_eq!(decode_frame(&with_trailing), Err(FrameError::TrailingBytes));
    assert_eq!(
        decode_frame_prefix(&with_trailing),
        Ok((frame, encoded.len()))
    );

    let empty_frame = encode_frame(&Frame::Control {
        text: String::new(),
    })
    .unwrap();
    assert_eq!(
        decode_frame(&empty_frame),
        Ok(Frame::Control {
            text: String::new()
        })
    );
}

#[test]
fn frame_rejects_unknown_type_bad_stream_and_invalid_utf8() {
    assert_eq!(
        decode_frame_body(&[0x04]),
        Err(FrameError::UnknownType(0x04))
    );

    let mut bad_stream = vec![0x02];
    bad_stream.extend_from_slice(Uuid::nil().as_bytes());
    bad_stream.push(3);
    bad_stream.extend_from_slice(&0_u64.to_be_bytes());
    assert_eq!(
        decode_frame_body(&bad_stream),
        Err(FrameError::BadStream(3))
    );

    assert_eq!(decode_frame_body(&[0x01, 0xff]), Err(FrameError::BadUtf8));
}

fn golden_input() -> ApprovalDigestInput {
    ApprovalDigestInput {
        approval_id: "ap-9".to_owned(),
        device_id: "pi4-home".to_owned(),
        script_sha256: "00".repeat(32),
        shown: true,
        mode: ExecMode::Script,
        cwd: "/home/pi".to_owned(),
        escalation: vec!["write:/etc/xray/config.json".to_owned()],
        nonce: 22,
        expires_at: 600,
        decision: ApprovalDecision::Once,
        rule_pattern: None,
    }
}

#[test]
fn approval_digest_matches_golden_vector() {
    let hex = digest_hex(approval_digest(&golden_input()));
    println!("approval_digest golden: {hex}");
    assert_eq!(
        hex,
        "bd156f40473c5fdfee2e5fd19ae6043daaa2d87b6aad1a6673b7fa92794a5169"
    );
}

#[test]
fn trace_id_protocol_fields_accept_legacy_and_traced_json() {
    let legacy: ipad_proto::ExecStart = serde_json::from_value(serde_json::json!({
        "session_id":"00000000-0000-0000-0000-000000000001",
        "script_b64":"ZWNobw==","cwd":"/tmp","timeout_ms":1000,"mode":"script"
    }))
    .unwrap();
    assert_eq!(legacy.trace_id, None);

    let traced: ipad_proto::ExecStart = serde_json::from_value(serde_json::json!({
        "session_id":"00000000-0000-0000-0000-000000000001",
        "script_b64":"ZWNobw==","cwd":"/tmp","timeout_ms":1000,"mode":"script",
        "trace_id":"0123456789abcdef0123456789abcdef"
    }))
    .unwrap();
    assert_eq!(
        traced.trace_id.as_deref(),
        Some("0123456789abcdef0123456789abcdef")
    );

    let old_approval: ipad_proto::ApprovalRequest = serde_json::from_value(serde_json::json!({
        "approval_id":"ap-1","device_id":"device","script_sha256":"00",
        "mode":"script","cwd":"/tmp","escalation":[],"nonce":1,"expires_at":2
    }))
    .unwrap();
    assert_eq!(old_approval.trace_id, None);
    let old_caps: ipad_proto::Capabilities = serde_json::from_value(serde_json::json!({
        "landlock_abi":0,"seccomp":false,"userns":false,"ro_tools":[]
    }))
    .unwrap();
    assert!(!old_caps.trace_id);
    assert_eq!(ipad_proto::E_TRACE_CONFLICT, -32023);
    assert_eq!(ipad_proto::E_TRACE_INVALID, -32024);

    // Trace identifiers are transport metadata; approval response/signature and digest stay fixed.
    assert!(!serde_json::to_value(ipad_proto::ApprovalResponse {
        approval_id: "ap-1".into(),
        decision: ApprovalDecision::Once,
        script_sha256: "00".into(),
        shown: true,
        nonce: 1,
        expires_at: 2,
        key_id: "key".into(),
        sig_b64: "AA==".into()
    })
    .unwrap()
    .as_object()
    .unwrap()
    .contains_key("trace_id"));
    assert_eq!(
        digest_hex(approval_digest(&golden_input())),
        "bd156f40473c5fdfee2e5fd19ae6043daaa2d87b6aad1a6673b7fa92794a5169"
    );
}

#[test]
fn approval_signature_double_hash_vector_is_stable() {
    let digest = approval_digest(&golden_input());
    let digest_hex_value = digest_hex(digest);
    assert_eq!(
        digest_hex_value,
        "bd156f40473c5fdfee2e5fd19ae6043daaa2d87b6aad1a6673b7fa92794a5169"
    );

    // The client signs SHA256(approval_digest); the daemon hashes once more
    // during ECDSA verification, so the two sides together apply two layers.
    use sha2::{Digest, Sha256};
    let signed_digest = Sha256::digest(digest);
    assert_eq!(
        digest_hex(signed_digest.into()),
        "05665e081bbe052ce906e870e347be8c4a5c5d7063da2dacc1f18562e6904e79"
    );
}

#[test]
fn approval_digest_is_canonical_and_distinguishes_null_from_empty() {
    let input = golden_input();
    let reordered = ApprovalDigestInput {
        rule_pattern: None,
        shown: true,
        decision: ApprovalDecision::Once,
        expires_at: 600,
        nonce: 22,
        escalation: vec!["write:/etc/xray/config.json".to_owned()],
        cwd: "/home/pi".to_owned(),
        mode: ExecMode::Script,
        script_sha256: "00".repeat(32),
        device_id: "pi4-home".to_owned(),
        approval_id: "ap-9".to_owned(),
    };
    assert_eq!(approval_digest(&input), approval_digest(&reordered));

    let empty_pattern = ApprovalDigestInput {
        rule_pattern: Some(Vec::new()),
        ..input
    };
    assert_ne!(approval_digest(&reordered), approval_digest(&empty_pattern));
}

#[test]
fn approval_digest_covers_explicit_shown_boolean() {
    let shown = golden_input();
    let not_shown = ApprovalDigestInput {
        shown: false,
        ..shown.clone()
    };
    assert_ne!(approval_digest(&shown), approval_digest(&not_shown));
    println!(
        "approval_digest shown=true golden: {}",
        digest_hex(approval_digest(&shown))
    );
}

#[test]
fn approval_digest_covers_script_hash() {
    let input = golden_input();
    let changed = ApprovalDigestInput {
        script_sha256: format!("10{}", "00".repeat(31)),
        ..input.clone()
    };
    assert_ne!(approval_digest(&input), approval_digest(&changed));
}

#[test]
fn script_hash_is_lowercase_sha256_and_verifies() {
    let hash = script_sha256(b"abc");
    assert_eq!(
        hash,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert!(verify_script_hash(&hash, b"abc"));
    assert!(verify_script_hash(&hash.to_uppercase(), b"abc"));
    assert!(!verify_script_hash(&hash, b"abd"));
}

fn digest_hex(digest: [u8; 32]) -> String {
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}
