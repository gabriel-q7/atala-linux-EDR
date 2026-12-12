#!/usr/bin/env bash
#
# Coverage-guided fuzzing of the parsers that read untrusted input (ADR 0013),
# with cargo-fuzz (libFuzzer + AddressSanitizer) on nightly Rust. Targets live
# in fuzz/fuzz_targets/. Each target runs for a fixed time over its corpus:
#   fuzz/corpus/<target>/   generated, not versioned (grows between runs)
#   fuzz/seeds/<target>/    small versioned seeds
#   repository data         configs/ for config; rules/ and tests/scenarios/
#                           for rules (read-only inputs)
# A crash is copied to the evidence directory with the command to replay it.
# Writes only fuzz/target, fuzz/corpus, fuzz/artifacts and results/.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"
# shellcheck source=../common/appsec.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/appsec.sh"

readonly ALL_TARGETS=(frame raw_record tracefs_format config rules mtree dbus inventory)

usage() {
  cat <<EOF
Usage: fuzz.sh [--time SECONDS] [--target NAME]... [--smoke] [--strict]
               [--output-dir DIR] [--help]

Run the cargo-fuzz targets, one after another.

Targets: ${ALL_TARGETS[*]}

Options:
  --time SECONDS    Fuzzing time per target (default 60).
  --target NAME     Run only this target (repeatable).
  --smoke           Only replay the existing corpus and seeds (no new inputs):
                    a quick regression check for pull requests.
  --strict          Treat a skipped run (no nightly or cargo-fuzz) as a failure.
  --output-dir DIR  Evidence directory instead of results/security/.
  -h, --help        Show this help.

Needs nightly Rust and cargo-fuzz (cargo install cargo-fuzz --locked).

Exit codes:
  0  No crash (the run may be SKIPPED without --strict).
  1  A target crashed, failed to build, or (--strict) the run was skipped.
  2  Invalid arguments.
EOF
}

seconds=60
smoke=0
out=""
targets=()
while (($# > 0)); do
  case "$1" in
    --time)
      [[ $# -ge 2 && "$2" =~ ^[1-9][0-9]*$ ]] || usage_error "--time requires a positive integer"
      seconds="$2"
      shift
      ;;
    --target)
      [[ $# -ge 2 ]] || usage_error "--target requires a value"
      [[ " ${ALL_TARGETS[*]} " == *" $2 "* ]] || usage_error "Unknown target: $2"
      targets+=("$2")
      shift
      ;;
    --smoke) smoke=1 ;;
    --strict) APPSEC_STRICT=1 ;;
    --output-dir)
      [[ $# -ge 2 ]] || usage_error "--output-dir requires a value"
      out="$2"
      shift
      ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done
((${#targets[@]} > 0)) || targets=("${ALL_TARGETS[@]}")

cd "${ATALA_ROOT}"
appsec_evidence_dir fuzz "${out}"

if ! have cargo || ! cargo +nightly --version >/dev/null 2>&1; then
  appsec_skip fuzz "nightly Rust not installed (rustup toolchain install nightly)"
  appsec_finish "Fuzzing"
fi
if ! cargo +nightly fuzz --version >/dev/null 2>&1; then
  appsec_skip fuzz "cargo-fuzz not installed (cargo install cargo-fuzz --locked)"
  appsec_finish "Fuzzing"
fi

# Read-only corpus directories from the repository, per target.
extra_dirs() {
  case "$1" in
    config) printf '%s\n' configs ;;
    rules) printf '%s\n' rules tests/scenarios ;;
  esac
}

# Build for the host's own target. cargo-fuzz otherwise uses the triple it
# was compiled for: a musl build of cargo-fuzz (as some installers ship)
# would target x86_64-unknown-linux-musl, where AddressSanitizer cannot run.
host="$(rustc +nightly -vV | sed -n 's/^host: //p')"
[[ -n "${host}" ]] || die "${EXIT_FAILURE}" "Cannot read the host target from rustc +nightly -vV"
log_info "Fuzz target triple: ${host}"

# cargo fuzz build takes one target or none (all).
build_args=()
((${#targets[@]} == 1)) && build_args=("${targets[0]}")
log_info "Building fuzz targets"
if ! cargo +nightly fuzz build --fuzz-dir fuzz --target "${host}" "${build_args[@]}" >"${APPSEC_OUT}/build.log" 2>&1; then
  appsec_fail fuzz-build "see build.log"
  appsec_finish "Fuzzing"
fi

for t in "${targets[@]}"; do
  corpus=("fuzz/corpus/${t}")
  mkdir -p "${corpus[0]}" "fuzz/artifacts/${t}"
  [[ -d "fuzz/seeds/${t}" ]] && corpus+=("fuzz/seeds/${t}")
  while IFS= read -r d; do
    [[ -d "${d}" ]] && corpus+=("${d}")
  done < <(extra_dirs "${t}")

  libfuzzer=(-rss_limit_mb=2048 -max_len=65536 "-artifact_prefix=fuzz/artifacts/${t}/")
  if ((smoke == 1)); then
    libfuzzer+=(-runs=0)
    log_info "Replaying corpus of ${t}"
  else
    libfuzzer+=("-max_total_time=${seconds}")
    log_info "Fuzzing ${t} for ${seconds}s"
  fi

  before="$(find "fuzz/artifacts/${t}" -type f | sort)"
  rc=0
  cargo +nightly fuzz run --fuzz-dir fuzz --target "${host}" "${t}" "${corpus[@]}" -- "${libfuzzer[@]}" \
    >"${APPSEC_OUT}/${t}.log" 2>&1 || rc=$?
  new="$(comm -13 <(printf '%s\n' "${before}") <(find "fuzz/artifacts/${t}" -type f | sort) | grep . || true)"

  grep -E '^#[0-9]+[[:space:]]+DONE' "${APPSEC_OUT}/${t}.log" | tail -n 1 | sed 's/^/  /' >&2 || true
  if ((rc == 0)) && [[ -z "${new}" ]]; then
    appsec_pass "fuzz-${t}"
    continue
  fi
  if [[ -n "${new}" ]]; then
    mkdir -p "${APPSEC_OUT}/crashes/${t}"
    while IFS= read -r f; do
      cp -- "${f}" "${APPSEC_OUT}/crashes/${t}/"
      log_error "  crash input: ${f}  (replay: cargo +nightly fuzz run --fuzz-dir fuzz --target ${host} ${t} ${f})"
      appsec_annotate error "fuzz/fuzz_targets/${t}.rs" 1 "fuzz: ${t} crashed" \
        "Crash input $(basename -- "${f}") is in the uploaded report (crashes/${t}/). Replay: cargo +nightly fuzz run --fuzz-dir fuzz --target ${host} ${t} <input>"
    done <<<"${new}"
  fi
  grep -m 3 -E 'panicked at|ERROR: (libFuzzer|AddressSanitizer)' "${APPSEC_OUT}/${t}.log" | sed 's/^/  /' >&2 || true
  appsec_fail "fuzz-${t}" "exit ${rc}, see ${t}.log"
done

appsec_finish "Fuzzing"
