#!/usr/bin/env bash
#
# Render a Markdown report from one evidence directory (tests or benchmark).
# Uses only recorded data; missing values are shown as "not recorded".

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: generate-report.sh EVIDENCE_DIR [--output FILE] [--help]

Render report.md from summary.json, metadata.json and results.json in
EVIDENCE_DIR. The manifest is verified first and regenerated afterwards to
include the report.

Options:
  --output FILE  Write the report to FILE instead of EVIDENCE_DIR/report.md
                 (the evidence manifest is then left unchanged).
  -h, --help     Show this help.

Exit codes:
  0  Report written.
  1  Manifest verification failed, or summary kind is unknown.
  2  Invalid arguments or missing evidence files.
  3  jq is not installed.
EOF
}

dir=""
output=""
while (($# > 0)); do
  case "$1" in
    --output)
      [[ $# -ge 2 && -n "$2" ]] || usage_error "--output requires a value"
      output="$2"
      shift
      ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    -*) usage_error "Unknown option: $1" ;;
    *)
      [[ -z "${dir}" ]] || usage_error "Only one evidence directory may be given"
      dir="$1"
      ;;
  esac
  shift
done

[[ -n "${dir}" ]] || usage_error "Missing EVIDENCE_DIR"
[[ -f "${dir}/summary.json" ]] || usage_error "No summary.json in ${dir}"
[[ -f "${dir}/metadata.json" ]] || usage_error "No metadata.json in ${dir}"
require_cmd jq

manifest_tool="$(dirname "${BASH_SOURCE[0]}")/../evidence/generate-manifest.sh"
manifest_status="not present"
if [[ -f "${dir}/manifest.sha256" ]]; then
  # A previously generated report.md is covered by the manifest too.
  if "${manifest_tool}" --verify "${dir}" 2>/dev/null; then
    manifest_status="verified"
  else
    die "${EXIT_FAILURE}" "Evidence manifest verification failed for ${dir}; refusing to report on modified evidence"
  fi
fi

kind="$(jq -r '.kind // "unknown"' "${dir}/summary.json")"
target="${output:-${dir}/report.md}"

header() {
  jq -r --arg title "$1" --arg manifest "${manifest_status}" '
    "# \($title)", "",
    "| Field | Value |", "|---|---|",
    "| Timestamp | \(.timestamp // "not recorded") |",
    "| Host ID (pseudonymous) | \(.host_id // "not recorded") |",
    "| Execution environment | \(.execution_environment // "not recorded") |",
    "| Distribution | \(.system.distribution // "not recorded") |",
    "| Kernel | \(.system.kernel // "not recorded") |",
    "| Architecture | \(.system.architecture // "not recorded") |",
    "| Scenario | \(.scenario // "not recorded") |",
    "| Repository commit | \(.repository.commit // "not recorded") (dirty: \(.repository.dirty // "unknown")) |",
    "| rustc | \(.tools.rustc // "" | if . == "" then "not installed" else . end) |",
    "| Evidence manifest | \($manifest) |", ""' "${dir}/metadata.json"
}

case "${kind}" in
  tests)
    [[ -f "${dir}/results.json" ]] || usage_error "No results.json in ${dir}"
    {
      header "Atala Linux Test Report"
      jq -r '
        "## Result: \(.status)", "",
        "| Tests | Passed | Failed | Skipped |", "|---:|---:|---:|---:|",
        "| \(.totals.tests) | \(.totals.passed) | \(.totals.failed) | \(.totals.skipped) |", ""' "${dir}/summary.json"
      jq -r '
        "## Results", "",
        "| Suite | Test | Expected | Actual | Status |", "|---|---|---|---|---|",
        (.[] | "| \(.suite) | `\(.test)` | \(.expected) | \(.actual) | \(.status) |"),
        "",
        "Raw output: `logs/`. Structured data: `results.json`, `results.csv`."' "${dir}/results.json"
    } | write_atomic "${target}"
    ;;
  benchmark)
    {
      header "Atala Linux Benchmark Report"
      jq -r '
        def v: if . == null then "not recorded" else tostring end;
        "## Measurements vs. targets", "",
        "Measured values come from `samples.csv`. Targets are engineering goals, not guarantees.", "",
        "| Metric | Measured | Target |", "|---|---:|---:|",
        "| Samples | \(.measured.samples | v) | - |",
        "| CPU avg (% of one core) | \(.measured.cpu_percent_one_core_avg | v) | <= \(.targets.idle_cpu_percent_max) |",
        "| CPU max (% of one core) | \(.measured.cpu_percent_one_core_max | v) | - |",
        "| RSS avg (MB) | \(.measured.rss_mb_avg | v) | - |",
        "| RSS max (MB) | \(.measured.rss_mb_max | v) | <= \(.targets.idle_rss_mb_max) |",
        "",
        "- Process: `\(.process_name)`",
        "- Completed full duration: \(.completed)",
        "- Within targets: \(.within_targets | v)"' "${dir}/summary.json"
    } | write_atomic "${target}"
    ;;
  *)
    die "${EXIT_FAILURE}" "Unknown summary kind '${kind}' in ${dir}/summary.json"
    ;;
esac

if [[ -z "${output}" && "${manifest_status}" == "verified" ]]; then
  "${manifest_tool}" "${dir}" 2>/dev/null
fi
log_ok "Report written to ${target}"
printf '%s\n' "${target}"
