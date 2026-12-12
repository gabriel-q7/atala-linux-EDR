//! pacman's per-package mtree files (integrity checks).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let _ = atala_core::integrity::pkgdb::fuzz_parse_mtree(text);
});
