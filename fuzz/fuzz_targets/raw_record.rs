//! Kernel ring-buffer records decoded by the sensor.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = atala_protocol::raw::decode(data);
});
