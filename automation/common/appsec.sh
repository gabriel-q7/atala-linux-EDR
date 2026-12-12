#!/usr/bin/env bash
# shellcheck shell=bash
# Variables defined here are consumed by the scripts that source this file.
# shellcheck disable=SC2034
#
# Atala Linux automation: shared bookkeeping for the AppSec scripts in
# automation/security/ (ADR 0013). Requires lib.sh to be sourced first.
#
# Each check ends as passed, failed or skipped (tool unavailable). Skipped
# checks never count as passed: with --strict they fail the run, the same
# rule as lint.sh.

if [[ -n "${ATALA_APPSEC_LOADED:-}" ]]; then
  return 0
fi
ATALA_APPSEC_LOADED=1

APPSEC_PASSED=()
APPSEC_FAILED=()
APPSEC_SKIPPED=()
APPSEC_STRICT=0
APPSEC_OUT=""

# appsec_evidence_dir <scenario> [explicit-dir]
# Sets APPSEC_OUT to the evidence directory (created if needed).
appsec_evidence_dir() {
  local scenario="$1" explicit="${2:-}"
  if [[ -n "${explicit}" ]]; then
    mkdir -p "${explicit}"
    APPSEC_OUT="$(cd "${explicit}" && pwd)"
  else
    APPSEC_OUT="$(new_evidence_dir security "${scenario}")"
  fi
  log_info "Evidence: ${APPSEC_OUT#"${ATALA_ROOT}"/}"
}

appsec_pass() {
  APPSEC_PASSED+=("$1")
  log_ok "$1: passed"
}
appsec_fail() {
  APPSEC_FAILED+=("$1")
  log_error "$1: FAILED${2:+ ($2)}"
}
appsec_skip() {
  APPSEC_SKIPPED+=("$1")
  log_warn "$1: SKIPPED${2:+ ($2)}"
}

_appsec_json_array() { jq -cn '$ARGS.positional' --args "$@"; }

# appsec_finish <title>: print the summary, write summary.json, exit.
appsec_finish() {
  local title="$1" status="pass"
  printf '\n%s summary\n' "${title}"
  printf '  passed:  %s\n' "${APPSEC_PASSED[*]:-none}"
  printf '  skipped: %s\n' "${APPSEC_SKIPPED[*]:-none}"
  printf '  failed:  %s\n' "${APPSEC_FAILED[*]:-none}"
  if ((${#APPSEC_FAILED[@]} > 0)); then
    status="fail"
  elif [[ "${APPSEC_STRICT}" == "1" && ${#APPSEC_SKIPPED[@]} -gt 0 ]]; then
    status="fail"
    log_error "--strict: skipped checks count as failures"
  fi
  if [[ -n "${APPSEC_OUT}" ]] && have jq; then
    jq -n --arg title "${title}" --arg status "${status}" --arg at "$(utc_iso)" \
      --argjson passed "$(_appsec_json_array "${APPSEC_PASSED[@]}")" \
      --argjson skipped "$(_appsec_json_array "${APPSEC_SKIPPED[@]}")" \
      --argjson failed "$(_appsec_json_array "${APPSEC_FAILED[@]}")" \
      '{title: $title, status: $status, finished_at: $at,
        passed: $passed, skipped: $skipped, failed: $failed}' |
      write_atomic "${APPSEC_OUT}/summary.json"
  fi
  [[ "${status}" == "pass" ]] && exit "${EXIT_OK}"
  exit "${EXIT_FAILURE}"
}
