#!/usr/bin/env bash
#
# Sample CPU and memory usage of one process from /proc and write evidence:
#   samples.csv    one row per sample (actual measurements)
#   summary.json   aggregated measurements next to the engineering targets
#   metadata.json  run metadata
#   manifest.sha256
#
# Read-only. Works unprivileged for processes owned by the current user.
# Targets are copied from docs/06-performance-requirements.md and are labelled
# as targets; they are never reported as measurements.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

EVIDENCE_DIR_SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")/../evidence" && pwd)"

# Engineering targets (not guarantees). Keep in sync with docs/06.
readonly TARGET_IDLE_CPU_PERCENT="1.0"
readonly TARGET_IDLE_RSS_MAX_MB="100"

usage() {
  cat <<'EOF'
Usage: measure-process.sh --pid PID [--duration SECONDS] [--interval SECONDS]
                          [--scenario NAME] [--output-dir DIR] [--help]

Options:
  --pid PID          Process to sample (required).
  --duration SECS    Total sampling time (default: 60, max: 86400).
  --interval SECS    Seconds between samples (default: 1).
  --scenario NAME    Scenario label, [a-z0-9-] (default: idle).
  --output-dir DIR   Destination (default: results/benchmarks/<timestamp>-<scenario>/).
  -h, --help         Show this help.

CPU is reported as percent of ONE logical CPU over each interval
(utime+stime delta / elapsed wall time). Memory is VmRSS.

Exit codes:
  0  Measurement completed for the full duration.
  1  The process exited before the duration ended (partial data is kept).
  2  Invalid arguments, or the process does not exist / is not readable.
  3  jq is not installed.
EOF
}

pid=""
duration=60
interval=1
scenario="idle"
output_dir=""
while (($# > 0)); do
  case "$1" in
    --pid | --duration | --interval | --scenario | --output-dir)
      [[ $# -ge 2 && -n "$2" ]] || usage_error "$1 requires a value"
      case "$1" in
        --pid) pid="$2" ;;
        --duration) duration="$2" ;;
        --interval) interval="$2" ;;
        --scenario) scenario="$2" ;;
        --output-dir) output_dir="$2" ;;
      esac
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

[[ "${pid}" =~ ^[1-9][0-9]*$ ]] || usage_error "--pid must be a positive integer"
if ! [[ "${duration}" =~ ^[1-9][0-9]*$ ]] || ((duration > 86400)); then
  usage_error "--duration must be 1..86400"
fi
if ! [[ "${interval}" =~ ^[1-9][0-9]*$ ]] || ((interval > duration)); then
  usage_error "--interval must be 1..duration"
fi
[[ "${scenario}" =~ ^[a-z0-9-]+$ ]] || usage_error "--scenario must match [a-z0-9-]+"
[[ -r "/proc/${pid}/stat" && -r "/proc/${pid}/status" ]] || usage_error "Process ${pid} does not exist or is not readable"
require_cmd jq awk

clk_tck="$(getconf CLK_TCK)"
page_rss_kb() { sed -n 's/^VmRSS:[[:space:]]*\([0-9]*\) kB/\1/p' "/proc/${pid}/status" 2>/dev/null; }
# utime+stime in clock ticks. The command name may contain spaces or
# parentheses, so fields are counted after the last ')'.
cpu_ticks() {
  local stat
  stat="$(cat "/proc/${pid}/stat" 2>/dev/null)" || return 1
  stat="${stat##*) }"
  awk '{print $12 + $13}' <<<"${stat}"
}
uptime_s() { awk '{print $1}' /proc/uptime; }

process_name="$(cat "/proc/${pid}/comm" 2>/dev/null || printf 'unknown')"

if [[ -z "${output_dir}" ]]; then
  output_dir="$(new_evidence_dir benchmarks "${scenario}")"
else
  mkdir -p "${output_dir}"
fi
samples="${output_dir}/samples.csv"
printf 'timestamp,elapsed_s,cpu_percent_one_core,rss_kb\n' >"${samples}"

log_info "Sampling PID ${pid} (${process_name}) every ${interval}s for ${duration}s"
prev_ticks="$(cpu_ticks)" || usage_error "Cannot read /proc/${pid}/stat"
prev_up="$(uptime_s)"
start_up="${prev_up}"
completed=1
count=0
while ((count * interval < duration)); do
  sleep "${interval}"
  if ! ticks="$(cpu_ticks)" || ! rss="$(page_rss_kb)" || [[ -z "${rss}" ]]; then
    log_warn "Process ${pid} exited after ${count} samples"
    completed=0
    break
  fi
  now_up="$(uptime_s)"
  awk -v t="${ticks}" -v pt="${prev_ticks}" -v u="${now_up}" -v pu="${prev_up}" \
    -v su="${start_up}" -v hz="${clk_tck}" -v rss="${rss}" -v ts="$(utc_iso)" \
    'BEGIN { dt = u - pu; cpu = (dt > 0) ? (t - pt) / hz / dt * 100 : 0;
             printf "%s,%.2f,%.3f,%d\n", ts, u - su, cpu, rss }' >>"${samples}"
  prev_ticks="${ticks}"
  prev_up="${now_up}"
  count=$((count + 1))
done

summary_fields="$(awk -F, 'NR > 1 { n++; c += $3; if ($3 > cm) cm = $3; r += $4; if ($4 > rm) rm = $4 }
  END { if (n == 0) { print "0 0 0 0 0"; exit }
        printf "%d %.3f %.3f %.0f %d\n", n, c / n, cm, r / n, rm }' "${samples}")"
read -r n cpu_avg cpu_max rss_avg rss_max <<<"${summary_fields}"

"${EVIDENCE_DIR_SCRIPTS}/collect-system-info.sh" --scenario "benchmark-${scenario}" \
  --output "${output_dir}/metadata.json"

jq -n \
  --arg kind "benchmark" --arg scenario "${scenario}" --arg process "${process_name}" \
  --argjson completed "$(json_bool "${completed}")" \
  --argjson duration "${duration}" --argjson interval "${interval}" --argjson n "${n}" \
  --argjson cpu_avg "${cpu_avg}" --argjson cpu_max "${cpu_max}" \
  --argjson rss_avg "${rss_avg}" --argjson rss_max "${rss_max}" \
  --argjson t_cpu "${TARGET_IDLE_CPU_PERCENT}" --argjson t_rss "${TARGET_IDLE_RSS_MAX_MB}" \
  '{schema: "atala.benchmark-summary/v1", kind: $kind, scenario: $scenario,
    process_name: $process, completed: $completed,
    requested: {duration_s: $duration, interval_s: $interval},
    measured: {samples: $n, cpu_percent_one_core_avg: $cpu_avg, cpu_percent_one_core_max: $cpu_max,
               rss_mb_avg: ($rss_avg / 1024 * 10 | round / 10), rss_mb_max: ($rss_max / 1024 * 10 | round / 10)},
    targets: {idle_cpu_percent_max: $t_cpu, idle_rss_mb_max: $t_rss,
              note: "Engineering targets for an idle Atala daemon, not guarantees."},
    within_targets: (if $n == 0 then null else
      ($cpu_avg <= $t_cpu and ($rss_max / 1024) <= $t_rss) end)}' |
  write_atomic "${output_dir}/summary.json"

"${EVIDENCE_DIR_SCRIPTS}/generate-manifest.sh" "${output_dir}"
log_ok "Benchmark evidence written to ${output_dir}"
printf '%s\n' "${output_dir}"

if [[ "${completed}" == "0" ]]; then
  exit "${EXIT_FAILURE}"
fi
