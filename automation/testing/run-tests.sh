#!/usr/bin/env bash
#
# Run Atala test suites and record per-test evidence:
#   logs/<suite>.log   raw output of each suite
#   results.csv        suite,test,expected,actual,status
#   results.json       same data as JSON
#   summary.json       counts per suite and overall status
#   metadata.json      run metadata (see evidence/collect-system-info.sh)
#   manifest.sha256
#
# Suites:
#   unit         Rust unit tests (cargo test)
#   automation   Behaviour tests of the automation scripts (TAP)
#   security     Static privilege checks (security-checks.sh), the IPC,
#                framing and peer-credential tests (Phase 6) and the systemd
#                unit checks (check-units.sh, Phase 7)
#   quality      Rule fixtures and the benign-scenario corpus (Phase 6)
#   performance  Collector ingest benchmark with synthetic load (Phase 6)
#   integration  Sensor → collector → detect in a KVM guest
#                (test-sensor-vm.sh --mode e2e); skipped with a reason when
#                KVM or an atala-sensor with the eBPF object is missing
#   all          unit + automation + the static security checks
#
# The e2e suite (install → activity → alert) is planned and is reported as
# "not implemented" rather than as passing.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

EVIDENCE_SCRIPTS="${ATALA_ROOT}/automation/evidence"

usage() {
  cat <<'EOF'
Usage: run-tests.sh [--suite NAME] [--no-evidence] [--output-dir DIR] [--help]

Options:
  --suite NAME      unit, automation, security, quality, performance,
                    integration or all
                    (default: all = unit + automation + static security checks).
                    performance builds release binaries and takes about a minute.
  --no-evidence     Print results only; do not write an evidence directory.
  --output-dir DIR  Evidence destination (default: results/tests/<timestamp>-<suite>/).
  -h, --help        Show this help.

Exit codes:
  0  All tests passed.
  1  At least one test failed or a suite could not run.
  2  Invalid arguments.
  3  A required tool (cargo, jq) is missing.
EOF
}

suite="all"
evidence=1
output_dir=""
while (($# > 0)); do
  case "$1" in
    --suite)
      [[ $# -ge 2 ]] || usage_error "--suite requires a value"
      suite="$2"
      shift
      ;;
    --no-evidence) evidence=0 ;;
    --output-dir)
      [[ $# -ge 2 && -n "$2" ]] || usage_error "--output-dir requires a value"
      output_dir="$2"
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

case "${suite}" in
  unit) suites=(unit) ;;
  automation) suites=(automation) ;;
  security) suites=(security-static security-ipc security-units) ;;
  quality) suites=(quality) ;;
  performance) suites=(performance) ;;
  integration) suites=(integration) ;;
  all) suites=(unit automation security-static) ;;
  e2e)
    die "${EXIT_FAILURE}" "Suite '${suite}' is planned but not implemented yet (see docs/08-testing-strategy.md)"
    ;;
  *) usage_error "Unknown suite: ${suite}" ;;
esac
require_cmd jq

work="$(mktemp -d)"
trap 'rm -rf -- "${work}"' EXIT
rows="${work}/rows.tsv"
: >"${rows}"
mkdir -p "${work}/logs"

# record <suite> <test> <actual: pass|fail|skip>
record() {
  printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"${rows}"
}

# cargo_suite <suite> [cargo test args...] : run cargo test and record each test.
cargo_suite() {
  local suite="$1" log="${work}/logs/$1.log" rc=0
  shift
  require_cmd cargo
  log_info "Running ${suite} suite (cargo test $*)"
  (cd "${ATALA_ROOT}" && cargo test --workspace --locked --color never "$@") >"${log}" 2>&1 || rc=$?
  local parsed
  parsed="$(sed -nE 's/^test (.+) \.\.\. (ok|FAILED|ignored)$/\1\t\2/p' "${log}")"
  if [[ -n "${parsed}" ]]; then
    while IFS=$'\t' read -r name status; do
      case "${status}" in
        ok) record "${suite}" "${name}" pass ;;
        FAILED) record "${suite}" "${name}" fail ;;
        ignored) record "${suite}" "${name}" skip ;;
      esac
    done <<<"${parsed}"
  fi
  if ((rc != 0)) && ! grep -q 'FAILED' <<<"${parsed}"; then
    record "${suite}" "suite-execution (exit ${rc})" fail
  elif [[ -z "${parsed}" ]]; then
    record "${suite}" "suite-execution (no tests matched)" fail
  fi
}

# tap_suite <suite> <command...> : run a TAP producer and record each test.
tap_suite() {
  local suite="$1" log="${work}/logs/$1.log" rc=0
  shift
  log_info "Running ${suite} suite (${1#"${ATALA_ROOT}"/})"
  "$@" >"${log}" 2>&1 || rc=$?
  local line found_fail=0
  while IFS= read -r line; do
    if [[ "${line}" =~ ^ok\ [0-9]+\ -\ (.*)\ \#\ SKIP ]]; then
      record "${suite}" "${BASH_REMATCH[1]}" skip
    elif [[ "${line}" =~ ^ok\ [0-9]+\ -\ (.*)$ ]]; then
      record "${suite}" "${BASH_REMATCH[1]}" pass
    elif [[ "${line}" =~ ^not\ ok\ [0-9]+\ -\ (.*)$ ]]; then
      record "${suite}" "${BASH_REMATCH[1]}" fail
      found_fail=1
    fi
  done <"${log}"
  if ((rc != 0 && found_fail == 0)); then
    record "${suite}" "suite-execution (exit ${rc})" fail
  fi
}

run_unit() { cargo_suite unit; }

run_automation() { tap_suite automation "${ATALA_ROOT}/tests/integration/test-automation.sh"; }

run_security_static() { tap_suite security "${ATALA_ROOT}/automation/testing/security-checks.sh"; }

# systemd units: verify, exposure scores, hardening policy, and the user
# units' commands under the same hardening in transient user units.
run_security_units() { tap_suite security-units "${ATALA_ROOT}/automation/testing/check-units.sh"; }

# IPC and untrusted-input tests: hostile sensor input over real sockets,
# frame decoding, peer credentials on both ends, socket and directory
# ownership, and terminal escaping of collected strings.
run_security_ipc() {
  cargo_suite security-ipc -- ipc_ frame:: peer:: wrong_peer_uid hello_deadline \
    refuses_foreign connect_refuses_unexpected_peer_uid unknown_message_type invalid_events \
    oversized_frame full_queue escape
}

# Whole pipeline in a KVM guest. Uses the release build when its sensor has
# the eBPF object (make sensor builds debug; build-sensor.sh --release builds
# release), otherwise the debug build.
run_integration() {
  local log="${work}/logs/integration.log" rc=0 profile="" line
  local vm_script="${ATALA_ROOT}/automation/testing/test-sensor-vm.sh"
  for p in release debug; do
    if [[ -x "${ATALA_ROOT}/target/${p}/atala-sensor" ]] &&
      "${ATALA_ROOT}/target/${p}/atala-sensor" version | grep -q 'eBPF object: embedded'; then
      profile="${p}"
      break
    fi
  done
  if [[ -z "${profile}" ]]; then
    record integration "pipeline in a KVM guest # needs an atala-sensor with the eBPF object (make sensor)" skip
    return
  fi
  if [[ ! -r /dev/kvm || ! -w /dev/kvm ]] || ! have qemu-system-x86_64 || ! have cpio || ! have setpriv; then
    record integration "pipeline in a KVM guest # needs a usable /dev/kvm, qemu-system-x86_64, cpio and setpriv" skip
    return
  fi
  require_cmd cargo
  log_info "Running integration suite (test-sensor-vm.sh --mode e2e, ${profile} build)"
  local flags=()
  [[ "${profile}" == "release" ]] && flags=(--release)
  (cd "${ATALA_ROOT}" && cargo build --quiet --locked -p atala "${flags[@]}") >"${log}" 2>&1 || rc=$?
  if ((rc == 0)); then
    ATALA_VM_DIR="${work}/vm" "${vm_script}" --mode e2e --sensor "${ATALA_ROOT}/target/${profile}/atala-sensor" \
      >>"${log}" 2>&1 || rc=$?
  fi
  while IFS= read -r line; do
    case "${line}" in
      "PASS "*) record integration "${line#PASS }" pass ;;
      "FAIL "*) record integration "${line#FAIL }" fail ;;
    esac
  done < <(grep -E '^(PASS|FAIL) ' "${log}" || true)
  if ((rc != 0)) && ! grep -q '^FAIL ' "${log}"; then
    record integration "test-sensor-vm.sh --mode e2e (exit ${rc})" fail
  fi
}

run_quality() { cargo_suite quality -p atala-core -- detect::; }

# Short ingest benchmark: every event sent must be stored or counted as a drop.
run_performance() {
  local log="${work}/logs/performance.log" dir="${work}/logs/ingest" rc=0
  log_info "Running performance suite (automation/benchmarking/measure-ingest.sh)"
  "${ATALA_ROOT}/automation/benchmarking/measure-ingest.sh" --events 20000 --rates 1000,0 \
    --idle 5 --queue 1024 --scenario ingest-suite --output-dir "${dir}" >"${log}" 2>&1 || rc=$?
  if [[ -s "${dir}/summary.json" ]]; then
    while IFS=$'\t' read -r name ok; do
      record performance "${name}" "$([[ "${ok}" == "true" ]] && echo pass || echo fail)"
    done < <(jq -r '.measured.rates[] | ["ingest at \(if .rate_target_eps == 0 then "max" else .rate_target_eps end) events/s: \(.sent) sent, \(.stored) stored, \(.collector_drops + .storage_drops) dropped, 0 unaccounted",
      (.unaccounted == 0 | tostring)] | @tsv' "${dir}/summary.json")
  fi
  if ((rc != 0)); then
    record performance "measure-ingest.sh (exit ${rc})" fail
  fi
}

for s in "${suites[@]}"; do
  case "${s}" in
    unit) run_unit ;;
    automation) run_automation ;;
    security-static) run_security_static ;;
    security-ipc) run_security_ipc ;;
    security-units) run_security_units ;;
    quality) run_quality ;;
    performance) run_performance ;;
    integration) run_integration ;;
  esac
done

results_json="$(jq -Rn '[inputs | split("\t") | {suite: .[0], test: .[1], expected: "pass", actual: .[2],
  status: (if .[2] == "pass" then "PASS" elif .[2] == "skip" then "SKIP" else "FAIL" end)}]' <"${rows}")"
summary_json="$(jq --arg suite "${suite}" '{schema: "atala.test-summary/v1", kind: "tests", suite: $suite,
  totals: {tests: length, passed: map(select(.status == "PASS")) | length,
           failed: map(select(.status == "FAIL")) | length, skipped: map(select(.status == "SKIP")) | length},
  per_suite: (group_by(.suite) | map({suite: .[0].suite, tests: length,
           failed: map(select(.status == "FAIL")) | length})),
  status: (if length == 0 then "FAIL" elif any(.status == "FAIL") then "FAIL" else "PASS" end)}' <<<"${results_json}")"

printf '\n%-12s %-6s %s\n' "SUITE" "STATUS" "TEST"
jq -r '.[] | [.suite, .status, .test] | @tsv' <<<"${results_json}" |
  while IFS=$'\t' read -r su st te; do printf '%-12s %-6s %s\n' "${su}" "${st}" "${te}"; done
jq -r '"\nTotal: \(.totals.tests)  passed: \(.totals.passed)  failed: \(.totals.failed)  skipped: \(.totals.skipped)  => \(.status)"' <<<"${summary_json}"

if [[ "${evidence}" == "1" ]]; then
  if [[ -z "${output_dir}" ]]; then
    output_dir="$(new_evidence_dir tests "${suite}")"
  else
    mkdir -p "${output_dir}"
  fi
  cp -r "${work}/logs" "${output_dir}/"
  printf '%s\n' "${results_json}" | write_atomic "${output_dir}/results.json"
  {
    printf 'suite,test,expected,actual,status\n'
    jq -r '.[] | [.suite, .test, .expected, .actual, .status] | @csv' <<<"${results_json}"
  } | write_atomic "${output_dir}/results.csv"
  printf '%s\n' "${summary_json}" | write_atomic "${output_dir}/summary.json"
  "${EVIDENCE_SCRIPTS}/collect-system-info.sh" --scenario "tests-${suite}" --output "${output_dir}/metadata.json"
  "${EVIDENCE_SCRIPTS}/generate-manifest.sh" "${output_dir}"
  log_ok "Test evidence written to ${output_dir}"
fi

if [[ "$(jq -r '.status' <<<"${summary_json}")" == "PASS" ]]; then
  exit "${EXIT_OK}"
fi
exit "${EXIT_FAILURE}"
