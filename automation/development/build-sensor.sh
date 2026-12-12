#!/usr/bin/env bash
#
# Build Atala's eBPF object and embed it in atala-sensor.
#
# Needs nightly Rust with rust-src and bpf-linker on PATH (see
# sensor/README.md). Only writes inside target/ and
# sensor/ebpf/target/. Never loads, attaches or runs anything.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: build-sensor.sh [--check] [--release] [--help]

Build the eBPF programs (sensor/ebpf, nightly, target bpfel-unknown-none),
copy the object to target/bpf/atala-sensor.bpf.o and rebuild atala-sensor so
the object is embedded.

Options:
  --check     Only type-check the eBPF crate (no bpf-linker needed).
  --release   Build atala-sensor in release mode (the eBPF object is always
              optimized).
  -h, --help  Show this help.

Exit codes:
  0  Success.
  1  Build failed.
  2  Invalid arguments.
  3  cargo, rustup, the nightly toolchain, rust-src or bpf-linker is missing.
EOF
}

check_only=0
profile_args=()
while (($# > 0)); do
  case "$1" in
    --check) check_only=1 ;;
    --release) profile_args=(--release) ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

require_cmd cargo rustup
cd "${ATALA_ROOT}"

if ! rustup toolchain list | grep -q '^nightly'; then
  die "${EXIT_MISSING_DEP}" "Nightly toolchain missing (install: rustup toolchain install nightly --component rust-src)"
fi
if ! rustup component list --toolchain nightly --installed 2>/dev/null | grep -q '^rust-src'; then
  die "${EXIT_MISSING_DEP}" "rust-src missing for nightly (install: rustup component add rust-src --toolchain nightly)"
fi

ebpf_dir="${ATALA_ROOT}/sensor/ebpf"
if [[ "${check_only}" == "1" ]]; then
  log_info "Type-checking eBPF programs (nightly, bpfel-unknown-none)"
  (cd "${ebpf_dir}" && cargo +nightly check --release --locked) || die "${EXIT_FAILURE}" "eBPF type check failed"
  log_ok "eBPF crate type-checks"
  exit "${EXIT_OK}"
fi

have bpf-linker || die "${EXIT_MISSING_DEP}" "bpf-linker not found on PATH (see sensor/README.md)"

log_info "Building eBPF programs with $(bpf-linker --version 2>/dev/null | head -n 1)"
(cd "${ebpf_dir}" && cargo +nightly build --release --locked) || die "${EXIT_FAILURE}" "eBPF build failed"

object="${ebpf_dir}/target/bpfel-unknown-none/release/atala-sensor-ebpf"
[[ -s "${object}" ]] || die "${EXIT_FAILURE}" "eBPF build reported success but ${object} is missing"
mkdir -p "${ATALA_ROOT}/target/bpf"
cp "${object}" "${ATALA_ROOT}/target/bpf/atala-sensor.bpf.o"
log_ok "eBPF object: target/bpf/atala-sensor.bpf.o ($(wc -c <"${object}") bytes)"

log_info "Building atala-sensor with the embedded object"
cargo build --locked -p atala-sensor "${profile_args[@]}" || die "${EXIT_FAILURE}" "atala-sensor build failed"
profile_dir="debug"
[[ ${#profile_args[@]} -eq 0 ]] || profile_dir="release"
sensor="${ATALA_ROOT}/target/${profile_dir}/atala-sensor"
if ! "${sensor}" version | grep -q 'eBPF object: embedded'; then
  die "${EXIT_FAILURE}" "atala-sensor was built without the object"
fi
log_ok "$("${sensor}" version)"
printf '%s\n' "${sensor}"
