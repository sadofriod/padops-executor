use std::io::{Read, Write};

use ipad_proto::{encode_frame, Frame};
use serde_json::{json, Value};

pub fn send_control(writer: &mut impl Write, id: u64, method: &str, params: Value) {
    let text =
        serde_json::to_string(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .expect("serialize control frame");
    writer
        .write_all(&encode_frame(&Frame::Control { text }).unwrap())
        .expect("write control frame");
    writer.flush().expect("flush control frame");
}

#[allow(dead_code)]
pub fn send_control_raw(writer: &mut impl Write, value: Value) {
    let text = serde_json::to_string(&value).expect("serialize control frame");
    writer
        .write_all(&encode_frame(&Frame::Control { text }).unwrap())
        .expect("write control frame");
    writer.flush().expect("flush control frame");
}

pub fn read_frame(reader: &mut impl Read) -> Frame {
    let mut prefix = [0; 4];
    reader.read_exact(&mut prefix).expect("read frame prefix");
    let length = u32::from_be_bytes(prefix) as usize;
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).expect("read frame body");
    let mut encoded = prefix.to_vec();
    encoded.extend(bytes);
    ipad_proto::decode_frame(&encoded).expect("decode frame")
}

pub fn read_control(reader: &mut impl Read) -> Value {
    loop {
        if let Frame::Control { text } = read_frame(reader) {
            return serde_json::from_str(&text).expect("parse control JSON");
        }
    }
}
