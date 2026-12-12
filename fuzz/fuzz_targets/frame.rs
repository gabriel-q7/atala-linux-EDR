//! Sensor → collector IPC: length-prefixed frames carrying JSON messages
//! (ADR 0003). Several frames per input, as on a live connection.
#![no_main]

use std::io::Cursor;

use atala_protocol::message::Message;
use atala_protocol::{DEFAULT_MAX_FRAME_BYTES, frame};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut r = Cursor::new(data);
    for _ in 0..16 {
        match frame::recv(&mut r, DEFAULT_MAX_FRAME_BYTES) {
            Ok(Message::Event(ev)) => {
                if ev.validate().is_ok() {
                    let _ = ev.detail();
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
});
