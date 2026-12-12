//! The user's configuration file (TOML).
#![no_main]

use atala_core::config::Config;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    if let Ok(c) = Config::from_toml(text) {
        let _ = c.validate();
    }
});
