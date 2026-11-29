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
        device_id: "device-example".to_owned(),
        script_sha256: "00".repeat(32),
        shown: true,
        mode: ExecMode::Script,
        cwd: "/srv/example".to_owned(),
        escalation: vec!["write:/etc/example/service.conf".to_owned()],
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
        "8894ddde95579f656db4512b093d303a32f6107e2ad67b9e63901c20df4dc6bc"
    );
}

#[test]
fn approval_signature_double_hash_vector_is_stable() {
    let digest = approval_digest(&golden_input());
    let digest_hex_value = digest_hex(digest);
    assert_eq!(
        digest_hex_value,
        "8894ddde95579f656db4512b093d303a32f6107e2ad67b9e63901c20df4dc6bc"
    );

    // The client signs SHA256(approval_digest); the daemon hashes once more
    // during ECDSA verification, so the two sides together apply two layers.
    use sha2::{Digest, Sha256};
    let signed_digest = Sha256::digest(digest);
    assert_eq!(
        digest_hex(signed_digest.into()),
        "77603ec86190d87cfb76c517849cfc5188c1492bed79cedeac5d1c33552949a3"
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
        escalation: vec!["write:/etc/example/service.conf".to_owned()],
        cwd: "/srv/example".to_owned(),
        mode: ExecMode::Script,
        script_sha256: "00".repeat(32),
        device_id: "device-example".to_owned(),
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
