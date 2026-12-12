//! tracefs event `format` files read by the kernel capability probe.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let _ = atala_protocol::tracefs::parse_format(text);
    let _ = atala_protocol::kernel::parse_release(text);
    let _ = atala_protocol::kernel::parse_lockdown(text);
});
