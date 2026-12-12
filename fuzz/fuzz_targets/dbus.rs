//! Replies from the session bus and the bus address from the environment
//! (desktop notifications, ADR 0010).
#![no_main]

use atala_core::notify::dbus;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = dbus::parse_message(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = dbus::parse_address(text);
    }
});
