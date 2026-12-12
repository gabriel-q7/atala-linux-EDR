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
#
# Findings reach reviewers without a paid code-scanning product: in GitHub
# Actions (GITHUB_ACTIONS=true) appsec_annotate prints workflow commands, which
# GitHub shows as annotations on the pull request diff, and appsec_finish
# writes a Markdown report to the job summary (GITHUB_STEP_SUMMARY). Outside
# CI both are silent; the evidence directory holds the full reports.

if [[ -n "${ATALA_APPSEC_LOADED:-}" ]]; then
  return 0
fi
ATALA_APPSEC_LOADED=1

APPSEC_PASSED=()
APPSEC_FAILED=()
APPSEC_SKIPPED=()
APPSEC_STRICT=0
APPSEC_OUT=""
# "level<TAB>file<TAB>line<TAB>title<TAB>message", one per finding.
APPSEC_FINDINGS=()
# At most this many findings are listed in the job summary.
readonly APPSEC_SUMMARY_MAX=50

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

_appsec_in_ci() { [[ "${GITHUB_ACTIONS:-}" == "true" ]]; }

# Escape a value for a workflow command (message, or a property with --prop).
_appsec_gh_escape() {
  local v="$1"
  v="${v//'%'/%25}"
  v="${v//$'\r'/%0D}"
  v="${v//$'\n'/%0A}"
  if [[ "${2:-}" == "--prop" ]]; then
    v="${v//:/%3A}"
    v="${v//,/%2C}"
  fi
  printf '%s' "${v}"
}

# appsec_annotate <error|warning|notice> <file> <line> <title> <message>
# Records a finding; in GitHub Actions also emits an annotation on file:line.
# <file> is relative to the repository root; <line> may be empty.
appsec_annotate() {
  local level="$1" file="$2" line="${3:-}" title="$4" msg="$5" props
  case "${level}" in error | warning | notice) ;; *) level="warning" ;; esac
  [[ "${line}" =~ ^[0-9]+$ ]] || line=""
  APPSEC_FINDINGS+=("${level}"$'\t'"${file}"$'\t'"${line}"$'\t'"${title}"$'\t'"${msg}")
  _appsec_in_ci || return 0
  props="file=$(_appsec_gh_escape "${file}" --prop)"
  [[ -n "${line}" ]] && props+=",line=${line}"
  props+=",title=$(_appsec_gh_escape "${title}" --prop)"
  printf '::%s %s::%s\n' "${level}" "${props}" "$(_appsec_gh_escape "${msg}")"
}

# Markdown cell: no pipes or newlines.
_appsec_md() {
  local v="${1//|/\\|}"
  printf '%s' "${v//$'\n'/ }"
}

# Append this run's result to the GitHub job summary.
_appsec_step_summary() {
  local title="$1" status="$2" f level file line ftitle msg n=0 icon
  [[ -n "${GITHUB_STEP_SUMMARY:-}" ]] || return 0
  [[ "${status}" == "pass" ]] && icon="passed" || icon="FAILED"
  {
    printf '### %s: %s\n\n' "${title}" "${icon}"
    printf '| Check | Result |\n|---|---|\n'
    for f in "${APPSEC_PASSED[@]}"; do printf '| %s | passed |\n' "${f}"; done
    for f in "${APPSEC_SKIPPED[@]}"; do printf '| %s | skipped |\n' "${f}"; done
    for f in "${APPSEC_FAILED[@]}"; do printf '| %s | **failed** |\n' "${f}"; done
    if ((${#APPSEC_FINDINGS[@]} > 0)); then
      printf '\n| Level | Location | Rule | Message |\n|---|---|---|---|\n'
      for f in "${APPSEC_FINDINGS[@]}"; do
        n=$((n + 1))
        ((n <= APPSEC_SUMMARY_MAX)) || break
        IFS=$'\t' read -r level file line ftitle msg <<<"${f}"
        # Backticks are Markdown code spans, not command substitution.
        # shellcheck disable=SC2016
        printf '| %s | `%s%s` | %s | %s |\n' "${level}" "$(_appsec_md "${file}")" \
          "${line:+:${line}}" "$(_appsec_md "${ftitle}")" "$(_appsec_md "${msg}")"
      done
      if ((${#APPSEC_FINDINGS[@]} > APPSEC_SUMMARY_MAX)); then
        printf '\n%d more finding(s) in the uploaded report.\n' \
          "$((${#APPSEC_FINDINGS[@]} - APPSEC_SUMMARY_MAX))"
      fi
    fi
    printf '\n'
  } >>"${GITHUB_STEP_SUMMARY}"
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
  _appsec_step_summary "${title}" "${status}"
  [[ "${status}" == "pass" ]] && exit "${EXIT_OK}"
  exit "${EXIT_FAILURE}"
}
