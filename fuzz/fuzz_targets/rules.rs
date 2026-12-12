//! Rule and scenario files (TOML) and the glob matcher they compile to,
//! which must stay linear-time (docs/04-security-model.md section 4.7).
#![no_main]

use atala_core::detect::{glob::Glob, rule, scenario};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let _ = rule::compile("fuzz", text, Some("/home/fuzz"));
    let _ = scenario::parse("fuzz", text);
    // First line as a pattern, the rest as the value to match.
    let (pattern, value) = text.split_once('\n').unwrap_or((text, ""));
    if let Ok(g) = Glob::new(pattern) {
        let _ = g.matches(value);
    }
});
