//! Length-prefixed wire frame encoding and decoding.

use std::string::FromUtf8Error;

use thiserror::Error;
use uuid::Uuid;

const MAX_FRAME_BODY: usize = 60_000;
const DATA_HEADER_LEN: usize = 26;

/// A byte stream carried by an output or stdin frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Stream {
    /// A pseudo-terminal stream.
    Pty = 0,
    /// Standard output.
    Stdout = 1,
    /// Standard error.
    Stderr = 2,
}

impl TryFrom<u8> for Stream {
    type Error = FrameError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Pty),
            1 => Ok(Self::Stdout),
            2 => Ok(Self::Stderr),
            _ => Err(FrameError::BadStream(value)),
        }
    }
}

/// A decoded protocol frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Frame {
    /// A control frame containing UTF-8 JSON-RPC text.
    Control {
        /// UTF-8 JSON-RPC text.
        text: String,
    },
    /// An output frame sent from a session.
    Output {
        /// Session identifier.
        session_id: Uuid,
        /// Output stream.
        stream: Stream,
        /// Monotonic sequence number.
        seq: u64,
        /// Frame payload.
        payload: Vec<u8>,
    },
    /// A stdin frame sent to a session.
    Stdin {
        /// Session identifier.
        session_id: Uuid,
        /// Input stream identifier (normally [`Stream::Pty`]).
        stream: Stream,
        /// Monotonic sequence number.
        seq: u64,
        /// Frame payload.
        payload: Vec<u8>,
    },
}

/// Errors encountered while encoding or decoding a frame.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum FrameError {
    /// A declared or encoded frame body exceeds the protocol maximum.
    #[error("frame body exceeds the maximum size")]
    TooLarge,
    /// The frame is shorter than its length prefix or required header.
    #[error("truncated frame")]
    Truncated,
    /// Bytes remain after the encoded frame.
    #[error("trailing bytes after frame")]
    TrailingBytes,
    /// The frame type byte is not recognized.
    #[error("unknown frame type: 0x{0:02x}")]
    UnknownType(u8),
    /// The control frame body is not valid UTF-8.
    #[error("control frame is not valid UTF-8")]
    BadUtf8,
    /// A stream byte is outside the defined range.
    #[error("invalid stream value: {0}")]
    BadStream(u8),
}

impl From<FromUtf8Error> for FrameError {
    fn from(_: FromUtf8Error) -> Self {
        Self::BadUtf8
    }
}

/// Encodes a frame with its four-byte big-endian body-length prefix.
///
/// Returns [`FrameError::TooLarge`] if the encoded body exceeds 60,000 bytes.
pub fn encode_frame(frame: &Frame) -> Result<Vec<u8>, FrameError> {
    let mut body = Vec::new();
    match frame {
        Frame::Control { text } => {
            body.push(0x01);
            body.extend_from_slice(text.as_bytes());
        }
        Frame::Output {
            session_id,
            stream,
            seq,
            payload,
        } => encode_data_body(&mut body, 0x02, session_id, *stream, *seq, payload),
        Frame::Stdin {
            session_id,
            stream,
            seq,
            payload,
        } => encode_data_body(&mut body, 0x03, session_id, *stream, *seq, payload),
    }
    if body.len() > MAX_FRAME_BODY {
        return Err(FrameError::TooLarge);
    }
    let mut encoded = Vec::with_capacity(body.len().saturating_add(4));
    encoded.extend_from_slice(&(body.len() as u32).to_be_bytes());
    encoded.extend_from_slice(&body);
    Ok(encoded)
}

fn encode_data_body(
    body: &mut Vec<u8>,
    frame_type: u8,
    session_id: &Uuid,
    stream: Stream,
    seq: u64,
    payload: &[u8],
) {
    body.push(frame_type);
    body.extend_from_slice(session_id.as_bytes());
    body.push(stream as u8);
    body.extend_from_slice(&seq.to_be_bytes());
    body.extend_from_slice(payload);
}

/// Decodes one length-prefixed frame.
pub fn decode_frame(encoded: &[u8]) -> Result<Frame, FrameError> {
    let (frame, consumed) = decode_frame_prefix(encoded)?;
    if consumed != encoded.len() {
        return Err(FrameError::TrailingBytes);
    }
    Ok(frame)
}

/// Decodes the first length-prefixed frame and returns its encoded byte length.
///
/// Use this when decoding a buffer that may contain multiple concatenated frames.
pub fn decode_frame_prefix(encoded: &[u8]) -> Result<(Frame, usize), FrameError> {
    if encoded.len() < 4 {
        return Err(FrameError::Truncated);
    }
    let declared_len =
        u32::from_be_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]) as usize;
    if declared_len > MAX_FRAME_BODY {
        return Err(FrameError::TooLarge);
    }
    let consumed = 4 + declared_len;
    if encoded.len() < consumed {
        return Err(FrameError::Truncated);
    }
    let frame = decode_frame_body(&encoded[4..consumed])?;
    Ok((frame, consumed))
}

/// Decodes a frame body without the outer length prefix.
pub fn decode_frame_body(body: &[u8]) -> Result<Frame, FrameError> {
    if body.len() > MAX_FRAME_BODY {
        return Err(FrameError::TooLarge);
    }
    let Some((&frame_type, content)) = body.split_first() else {
        return Err(FrameError::Truncated);
    };
    match frame_type {
        0x01 => Ok(Frame::Control {
            text: String::from_utf8(content.to_vec())?,
        }),
        0x02 | 0x03 => {
            if body.len() < DATA_HEADER_LEN {
                return Err(FrameError::Truncated);
            }
            let session_id = Uuid::from_bytes([
                body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8], body[9],
                body[10], body[11], body[12], body[13], body[14], body[15], body[16],
            ]);
            let stream = Stream::try_from(body[17])?;
            let seq = u64::from_be_bytes([
                body[18], body[19], body[20], body[21], body[22], body[23], body[24], body[25],
            ]);
            let payload = body[DATA_HEADER_LEN..].to_vec();
            if frame_type == 0x02 {
                Ok(Frame::Output {
                    session_id,
                    stream,
                    seq,
                    payload,
                })
            } else {
                Ok(Frame::Stdin {
                    session_id,
                    stream,
                    seq,
                    payload,
                })
            }
        }
        other => Err(FrameError::UnknownType(other)),
    }
}
