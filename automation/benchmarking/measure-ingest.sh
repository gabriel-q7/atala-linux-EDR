#!/usr/bin/env bash
#
# Collector ingest benchmark (Phase 6, ADR 0011): start `atala events collect`
# in a throwaway home, feed it synthetic events from atala-loadgen at
# increasing rates, and record for each rate what was sent, stored and
# dropped, and the collector's CPU and peak memory. Also measures the idle
# collector (no sensor connected).
#
# Unprivileged: loads no eBPF program and needs no root. Covers the user-space
# path only (socket, validation, queue, SQLite); the kernel ring buffer and
# the sensor are measured in a VM (test-sensor-vm.sh --mode storm).
#
# Evidence: results.csv (one row per rate), summary.json, metadata.json,
# logs/, manifest.sha256.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

EVIDENCE_DIR_SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")/../evidence" && pwd)"

# Engineering targets (not guarantees). Keep in sync with docs/06.
readonly TARGET_IDLE_CPU_PERCENT="1.0"
readonly TARGET_IDLE_RSS_MAX_MB="100"

usage() {
  cat <<'EOF'
Usage: measure-ingest.sh [--events N] [--rates LIST] [--idle SECONDS]
                         [--queue N] [--atala BIN] [--loadgen BIN]
                         [--scenario NAME] [--output-dir DIR] [--help]

Options:
  --events N       Events per rate (default: 50000).
  --rates LIST     Comma-separated events/s; 0 = as fast as possible
                   (default: 1000,10000,0).
  --idle SECS      Idle measurement before the load (default: 30; 0 skips it).
  --queue N        sensor.queue_capacity for the collector (default: 8192).
  --atala BIN      atala binary (default: build target/release/atala).
  --loadgen BIN    atala-loadgen binary (default: build target/release/atala-loadgen).
  --scenario NAME  Evidence label, [a-z0-9-] (default: ingest).
  --output-dir DIR Destination (default: results/benchmarks/<timestamp>-<scenario>/).
  -h, --help       Show this help.

For each rate the collector must account for every event the generator sent:
stored + collector-queue drops + storage drops + rejected = sent. Drops are
expected at high rates and are reported, not treated as failures.

CPU is percent of ONE logical CPU (utime+stime delta over wall time) of the
collector process. Memory is its peak RSS (VmHWM) and current RSS (VmRSS).

Exit codes:
  0  Every rate completed and every event was accounted for.
  1  An event was unaccounted for, a run failed, or the collector exited.
  2  Invalid arguments.
  3  jq or cargo is missing.
EOF
}

events=50000
rates="1000,10000,0"
idle=30
queue=8192
atala_bin=""
loadgen_bin=""
scenario="ingest"
output_dir=""
while (($# > 0)); do
  case "$1" in
    --events | --rates | --idle | --queue | --atala | --loadgen | --scenario | --output-dir)
      [[ $# -ge 2 && -n "$2" ]] || usage_error "$1 requires a value"
      case "$1" in
        --events) events="$2" ;;
        --rates) rates="$2" ;;
        --idle) idle="$2" ;;
        --queue) queue="$2" ;;
        --atala) atala_bin="$2" ;;
        --loadgen) loadgen_bin="$2" ;;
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

if ! [[ "${events}" =~ ^[1-9][0-9]*$ ]] || ((events > 10000000)); then
  usage_error "--events must be 1..10000000"
fi
[[ "${rates}" =~ ^[0-9]+(,[0-9]+)*$ ]] || usage_error "--rates must be a comma-separated list of integers"
if ! [[ "${idle}" =~ ^[0-9]+$ ]] || ((idle > 3600)); then
  usage_error "--idle must be 0..3600"
fi
if ! [[ "${queue}" =~ ^[1-9][0-9]*$ ]] || ((queue > 1048576)); then
  usage_error "--queue must be 1..1048576"
fi
[[ "${scenario}" =~ ^[a-z0-9-]+$ ]] || usage_error "--scenario must match [a-z0-9-]+"
refuse_root
require_cmd jq awk

if [[ -z "${atala_bin}" || -z "${loadgen_bin}" ]]; then
  require_cmd cargo
  log_info "Building atala and atala-loadgen (release)"
  (cd "${ATALA_ROOT}" && cargo build --quiet --release --locked -p atala -p atala-loadgen)
  atala_bin="${atala_bin:-${ATALA_ROOT}/target/release/atala}"
  loadgen_bin="${loadgen_bin:-${ATALA_ROOT}/target/release/atala-loadgen}"
fi
[[ -x "${atala_bin}" ]] || usage_error "Not executable: ${atala_bin}"
[[ -x "${loadgen_bin}" ]] || usage_error "Not executable: ${loadgen_bin}"

if [[ -z "${output_dir}" ]]; then
  output_dir="$(new_evidence_dir benchmarks "${scenario}")"
else
  mkdir -p "${output_dir}"
fi
mkdir -p "${output_dir}/logs"

work="$(mktemp -d)"
collector_pid=""
cleanup() {
  if [[ -n "${collector_pid}" ]] && kill -0 "${collector_pid}" 2>/dev/null; then
    kill -TERM "${collector_pid}" 2>/dev/null || true
    wait "${collector_pid}" 2>/dev/null || true
  fi
  rm -rf -- "${work}"
}
trap cleanup EXIT

# Throwaway home: the user's real Atala state is never touched.
mkdir -p "${work}/home" "${work}/config/atala" "${work}/state" "${work}/run"
chmod 700 "${work}/run"
printf '[sensor]\nqueue_capacity = %s\n' "${queue}" >"${work}/config/atala/config.toml"
atala() {
  HOME="${work}/home" XDG_CONFIG_HOME="${work}/config" XDG_STATE_HOME="${work}/state" \
    XDG_RUNTIME_DIR="${work}/run" DBUS_SESSION_BUS_ADDRESS="" "${atala_bin}" "$@"
}
socket="${work}/run/atala/sensor.sock"

clk_tck="$(getconf CLK_TCK)"
cpu_ticks() {
  local stat
  stat="$(cat "/proc/$1/stat" 2>/dev/null)" || return 1
  stat="${stat##*) }"
  awk '{print $12 + $13}' <<<"${stat}"
}
status_kb() { sed -n "s/^$2:[[:space:]]*\\([0-9]*\\) kB/\\1/p" "/proc/$1/status" 2>/dev/null; }
uptime_s() { awk '{print $1}' /proc/uptime; }
# cpu_percent <ticks0> <ticks1> <up0> <up1>
cpu_percent() {
  awk -v a="$1" -v b="$2" -v u0="$3" -v u1="$4" -v hz="${clk_tck}" \
    'BEGIN { dt = u1 - u0; printf "%.3f", (dt > 0) ? (b - a) / hz / dt * 100 : 0 }'
}

# Started directly, not through the atala() function: $! must be the
# collector itself, not a subshell waiting for it.
HOME="${work}/home" XDG_CONFIG_HOME="${work}/config" XDG_STATE_HOME="${work}/state" \
  XDG_RUNTIME_DIR="${work}/run" DBUS_SESSION_BUS_ADDRESS="" \
  "${atala_bin}" events collect --sensor-uid "$(id -u)" --duration 86400 \
  >"${output_dir}/logs/collector.out" 2>"${output_dir}/logs/collector.err" &
collector_pid=$!
[[ "$(cat "/proc/${collector_pid}/comm" 2>/dev/null)" == "atala" ]] || sleep 0.2
for _ in $(seq 1 100); do
  [[ -S "${socket}" ]] && break
  sleep 0.1
done
[[ -S "${socket}" ]] || die "${EXIT_FAILURE}" "Collector socket did not appear (see ${output_dir}/logs/collector.err)"
log_info "Collector running (pid ${collector_pid})"

idle_json="null"
if ((idle > 0)); then
  log_info "Idle measurement: ${idle}s with no sensor connected"
  t0="$(cpu_ticks "${collector_pid}")"
  u0="$(uptime_s)"
  sleep "${idle}"
  t1="$(cpu_ticks "${collector_pid}")" || die "${EXIT_FAILURE}" "Collector exited while idle"
  u1="$(uptime_s)"
  idle_json="$(jq -n --argjson s "${idle}" --argjson cpu "$(cpu_percent "${t0}" "${t1}" "${u0}" "${u1}")" \
    --argjson rss "$(status_kb "${collector_pid}" VmRSS)" \
    '{duration_s: $s, cpu_percent_one_core: $cpu, rss_mb: ($rss / 1024 * 10 | round / 10)}')"
fi

results="${output_dir}/results.csv"
printf 'rate_target_eps,rate_achieved_eps,sent,received,stored,rejected,collector_drops,storage_drops,unaccounted,loss_percent,cpu_percent_one_core,peak_rss_mb,elapsed_s\n' >"${results}"
rows="${work}/rows.jsonl"
: >"${rows}"
failures=0
last_id=0
IFS=',' read -r -a rate_list <<<"${rates}"
for rate in "${rate_list[@]}"; do
  log_info "Rate ${rate} events/s (0 = unthrottled): ${events} events"
  t0="$(cpu_ticks "${collector_pid}")"
  u0="$(uptime_s)"
  gen_rc=0
  gen="$("${loadgen_bin}" --socket "${socket}" --events "${events}" --rate "${rate}" \
    2>>"${output_dir}/logs/loadgen.err")" || gen_rc=$?
  printf '%s\n' "${gen}" >>"${output_dir}/logs/loadgen.jsonl"
  # Wait until the collector has closed the session (all batches written).
  session=""
  for _ in $(seq 1 300); do
    session="$(atala events sessions --json 2>/dev/null |
      jq -c --argjson last "${last_id}" '[.[] | select(.id > $last and .ended_at != null)] | max_by(.id) // empty')"
    [[ -n "${session}" ]] && break
    sleep 0.2
  done
  t1="$(cpu_ticks "${collector_pid}")" || die "${EXIT_FAILURE}" "Collector exited during rate ${rate}"
  u1="$(uptime_s)"
  if [[ -z "${session}" || "${gen_rc}" -ne 0 ]]; then
    log_error "Rate ${rate}: no completed session (loadgen exit ${gen_rc})"
    failures=$((failures + 1))
    continue
  fi
  last_id="$(jq '.id' <<<"${session}")"
  cpu="$(cpu_percent "${t0}" "${t1}" "${u0}" "${u1}")"
  hwm="$(status_kb "${collector_pid}" VmHWM)"
  row="$(jq -n --argjson g "${gen}" --argjson s "${session}" --argjson cpu "${cpu}" \
    --argjson hwm "${hwm:-0}" --argjson el "$(awk -v a="${u0}" -v b="${u1}" 'BEGIN{printf "%.2f", b - a}')" \
    '($s.counters) as $c
     | {rate_target_eps: $g.rate_target_eps, rate_achieved_eps: $g.rate_achieved_eps,
        sent: $g.events_sent, received: $c.events_received, stored: $c.events_stored,
        rejected: $c.rejected, collector_drops: $c.collector_drops, storage_drops: $c.storage_drops,
        unaccounted: ($g.events_sent - $c.events_stored - $c.collector_drops - $c.storage_drops - $c.rejected),
        loss_percent: (if $g.events_sent > 0 then
          (($c.collector_drops + $c.storage_drops) / $g.events_sent * 10000 | round / 100) else 0 end),
        cpu_percent_one_core: $cpu, peak_rss_mb: ($hwm / 1024 * 10 | round / 10), elapsed_s: $el}')"
  printf '%s\n' "${row}" >>"${rows}"
  jq -r '[.rate_target_eps, .rate_achieved_eps, .sent, .received, .stored, .rejected, .collector_drops,
          .storage_drops, .unaccounted, .loss_percent, .cpu_percent_one_core, .peak_rss_mb, .elapsed_s] | @csv' \
    <<<"${row}" >>"${results}"
  if [[ "$(jq '.unaccounted' <<<"${row}")" != "0" ]]; then
    log_error "Rate ${rate}: $(jq '.unaccounted' <<<"${row}") events unaccounted for"
    failures=$((failures + 1))
  else
    log_ok "Rate ${rate}: $(jq -r '"sent \(.sent), stored \(.stored), dropped \(.collector_drops + .storage_drops) (\(.loss_percent)%), CPU \(.cpu_percent_one_core)%, peak RSS \(.peak_rss_mb) MB"' <<<"${row}")"
  fi
done

kill -0 "${collector_pid}" 2>/dev/null || failures=$((failures + 1))

"${EVIDENCE_DIR_SCRIPTS}/collect-system-info.sh" --scenario "benchmark-${scenario}" \
  --output "${output_dir}/metadata.json"

jq -s --arg scenario "${scenario}" --argjson idle "${idle_json}" --argjson events "${events}" \
  --argjson queue "${queue}" --argjson failures "${failures}" \
  --argjson t_cpu "${TARGET_IDLE_CPU_PERCENT}" --argjson t_rss "${TARGET_IDLE_RSS_MAX_MB}" \
  '{schema: "atala.ingest-summary/v1", kind: "benchmark", scenario: $scenario,
    component: "collector (atala events collect), user-space path only",
    requested: {events_per_rate: $events, queue_capacity: $queue},
    measured: {idle: $idle, rates: .},
    targets: {idle_cpu_percent_max: $t_cpu, idle_rss_mb_max: $t_rss,
              note: "Engineering targets for the idle daemon and sensor together, not guarantees; this run measures the collector alone."},
    all_events_accounted: ($failures == 0 and all(.[]; .unaccounted == 0)),
    status: (if $failures == 0 then "pass" else "fail" end)}' "${rows}" |
  write_atomic "${output_dir}/summary.json"

"${EVIDENCE_DIR_SCRIPTS}/generate-manifest.sh" "${output_dir}"
log_ok "Ingest evidence written to ${output_dir}"
printf '%s\n' "${output_dir}"
((failures == 0)) || exit "${EXIT_FAILURE}"
