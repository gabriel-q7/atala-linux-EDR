#!/usr/bin/env bash
#
# Aggregate all evidence under results/ into one Markdown summary:
# test runs, benchmark runs (measured vs. target) and host compatibility.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: aggregate-results.sh [--results-dir DIR] [--output FILE] [--help]

Options:
  --results-dir DIR  Evidence root (default: results/).
  --output FILE      Write Markdown to FILE (default: stdout).
  -h, --help         Show this help.

Exit codes:
  0  Summary produced (possibly with no runs).
  2  Invalid arguments.
  3  jq is not installed.
EOF
}

results_dir="${ATALA_RESULTS_DIR:-${ATALA_ROOT}/results}"
output=""
while (($# > 0)); do
  case "$1" in
    --results-dir | --output)
      [[ $# -ge 2 && -n "$2" ]] || usage_error "$1 requires a value"
      if [[ "$1" == "--results-dir" ]]; then results_dir="$2"; else output="$2"; fi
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

[[ -d "${results_dir}" ]] || usage_error "Results directory not found: ${results_dir}"
require_cmd jq

# Collect matching JSON files into one array (newest first), tagging each with its run directory name.
collect() {
  local pattern="$1" file
  find "${results_dir}" -path "${pattern}" -type f 2>/dev/null | sort -r | while IFS= read -r file; do
    jq -c --arg run "$(basename -- "$(dirname -- "${file}")")" '. + {run: $run}' "${file}" 2>/dev/null || true
  done | jq -cs '.'
}

tests="$(collect "${results_dir}/tests/*/summary.json")"
benchmarks="$(collect "${results_dir}/benchmarks/*/summary.json")"
hosts="$(collect "${results_dir}/host/*/host-discovery.json")"

render() {
  jq -nr --arg ts "$(utc_iso)" --argjson tests "${tests}" --argjson bench "${benchmarks}" --argjson hosts "${hosts}" '
    def v: if . == null then "not recorded" else tostring end;
    def yn: if . == true then "yes" elif . == false then "no" else "unknown" end;
    "# Atala Linux Results Summary", "",
    "Generated: \($ts). Values are copied from evidence files; nothing is estimated.", "",
    "## Test runs (\($tests | length))", "",
    (if ($tests | length) == 0 then "No test runs recorded." else
      ("| Run | Suite | Tests | Passed | Failed | Skipped | Status |", "|---|---|---:|---:|---:|---:|---|",
       ($tests[] | "| \(.run) | \(.suite) | \(.totals.tests) | \(.totals.passed) | \(.totals.failed) | \(.totals.skipped) | \(.status) |"))
     end), "",
    "## Benchmark runs (\($bench | length))", "",
    (if ($bench | length) == 0 then "No benchmark runs recorded." else
      ("| Run | Process | Samples | CPU avg % (target <= \($bench[0].targets.idle_cpu_percent_max)) | RSS max MB (target <= \($bench[0].targets.idle_rss_mb_max)) | Within targets |",
       "|---|---|---:|---:|---:|---|",
       ($bench[] | "| \(.run) | \(.process_name) | \(.measured.samples) | \(.measured.cpu_percent_one_core_avg | v) | \(.measured.rss_mb_max | v) | \(.within_targets | v) |"))
     end), "",
    "## Host compatibility observations (\($hosts | length))", "",
    (if ($hosts | length) == 0 then "No host discovery reports recorded." else
      ("| Run | Host ID | Distribution | Kernel | Arch | BTF | Ring buffer (version) | BPF LSM active | VM testing ready |",
       "|---|---|---|---|---|---|---|---|---|",
       ($hosts[] | "| \(.run) | `\(.host_id)` | \(.distribution.pretty_name) | \(.kernel.release) | \(.kernel.architecture) | \(.ebpf.btf.vmlinux | yn) | \(.ebpf.indicators.kernel_supports_ringbuf | yn) | \(.ebpf.security.bpf_lsm_active | yn) | \(.virtualization.vm_testing_ready | yn) |"),
       "", "> Host rows are capability indicators from discovery, not validated sensor support.")
     end)'
}

if [[ -n "${output}" ]]; then
  mkdir -p "$(dirname -- "${output}")"
  render | write_atomic "${output}"
  log_ok "Summary written to ${output}"
else
  render
fi
