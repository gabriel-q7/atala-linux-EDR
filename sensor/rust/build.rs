//! Embeds the eBPF object built by `make sensor` (nightly + bpf-linker).
//!
//! The object is looked up at `$ATALA_SENSOR_BPF` or
//! `<workspace>/target/bpf/atala-sensor.bpf.o`. Without it the sensor still
//! builds (so stable-only checkouts and CI work) but `run` refuses to start
//! and says how to build the object; `probe` works either way.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=ATALA_SENSOR_BPF");
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let object = std::env::var_os("ATALA_SENSOR_BPF")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../../target/bpf/atala-sensor.bpf.o"));
    println!("cargo:rerun-if-changed={}", object.display());

    let code = match object.canonicalize() {
        Ok(path) => format!(
            "/// eBPF object embedded at build time.\n\
             pub fn object() -> Option<&'static [u8]> {{\n    \
             Some(aya::include_bytes_aligned!({:?}))\n}}\n",
            path.display().to_string()
        ),
        Err(_) => "/// No eBPF object was available at build time (run `make sensor`).\n\
                   pub fn object() -> Option<&'static [u8]> {\n    None\n}\n"
            .to_owned(),
    };
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("out dir")).join("bpf_object.rs");
    std::fs::write(out, code).expect("write bpf_object.rs");
}
