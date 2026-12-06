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
# Suites available in Phase 0:
#   unit        Rust unit tests (cargo test)
#   automation  Behaviour tests of the automation scripts (TAP)
#
# Integration (VM), e2e, security and performance suites are planned and are
# reported as "not implemented" rather than as passing.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

EVIDENCE_SCRIPTS="${ATALA_ROOT}/automation/evidence"

usage() {
  cat <<'EOF'
Usage: run-tests.sh [--suite unit|automation|all] [--no-evidence] [--output-dir DIR] [--help]

Options:
  --suite NAME      Suite to run (default: all = unit + automation).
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
  all) suites=(unit automation) ;;
  integration | e2e | security | performance)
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

run_unit() {
  local log="${work}/logs/unit.log" rc=0
  require_cmd cargo
  log_info "Running unit suite (cargo test)"
  (cd "${ATALA_ROOT}" && cargo test --workspace --locked --color never) >"${log}" 2>&1 || rc=$?
  local parsed
  parsed="$(sed -nE 's/^test (.+) \.\.\. (ok|FAILED|ignored)$/\1\t\2/p' "${log}")"
  if [[ -n "${parsed}" ]]; then
    while IFS=$'\t' read -r name status; do
      case "${status}" in
        ok) record unit "${name}" pass ;;
        FAILED) record unit "${name}" fail ;;
        ignored) record unit "${name}" skip ;;
      esac
    done <<<"${parsed}"
  fi
  if ((rc != 0)) && ! grep -q 'FAILED' <<<"${parsed}"; then
    record unit "suite-execution (exit ${rc})" fail
  fi
}

run_automation() {
  local log="${work}/logs/automation.log" rc=0
  log_info "Running automation suite (tests/integration/test-automation.sh)"
  "${ATALA_ROOT}/tests/integration/test-automation.sh" >"${log}" 2>&1 || rc=$?
  local line found_fail=0
  while IFS= read -r line; do
    if [[ "${line}" =~ ^ok\ [0-9]+\ -\ (.*)\ \#\ SKIP ]]; then
      record automation "${BASH_REMATCH[1]}" skip
    elif [[ "${line}" =~ ^ok\ [0-9]+\ -\ (.*)$ ]]; then
      record automation "${BASH_REMATCH[1]}" pass
    elif [[ "${line}" =~ ^not\ ok\ [0-9]+\ -\ (.*)$ ]]; then
      record automation "${BASH_REMATCH[1]}" fail
      found_fail=1
    fi
  done <"${log}"
  if ((rc != 0 && found_fail == 0)); then
    record automation "suite-execution (exit ${rc})" fail
  fi
}

for s in "${suites[@]}"; do
  case "${s}" in
    unit) run_unit ;;
    automation) run_automation ;;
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

printf '\n%-11s %-6s %s\n' "SUITE" "STATUS" "TEST"
jq -r '.[] | [.suite, .status, .test] | @tsv' <<<"${results_json}" |
  while IFS=$'\t' read -r su st te; do printf '%-11s %-6s %s\n' "${su}" "${st}" "${te}"; done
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
