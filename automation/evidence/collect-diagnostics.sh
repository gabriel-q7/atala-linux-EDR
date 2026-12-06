#!/usr/bin/env bash
#
# Collect kernel/eBPF diagnostics and Atala service logs into a directory.
#
# Read-only. Does not require root; anything the current user cannot read is
# recorded as unavailable instead of being escalated. Kernel log lines are
# filtered to BPF/Atala-related entries to avoid collecting unrelated data.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

HOST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../host" && pwd)"

usage() {
  cat <<'EOF'
Usage: collect-diagnostics.sh [--output-dir DIR] [--log-lines N] [--help]

Writes:
  diagnostics.json       eBPF indicators and collection status
  kernel-bpf.log         kernel log lines mentioning bpf/btf/atala (if readable)
  atala-services.log     journal of atala* systemd units (if any exist)
  manifest.sha256

Options:
  --output-dir DIR  Destination (default: results/diagnostics/<timestamp>-diagnostics/).
  --log-lines N     Maximum journal lines per source (default: 500).
  -h, --help        Show this help.

Exit codes:
  0  Diagnostics collected (some sources may be marked unavailable).
  2  Invalid arguments.
  3  jq is not installed.
EOF
}

output_dir=""
log_lines=500
while (($# > 0)); do
  case "$1" in
    --output-dir)
      [[ $# -ge 2 && -n "$2" ]] || usage_error "--output-dir requires a value"
      output_dir="$2"
      shift
      ;;
    --log-lines)
      [[ $# -ge 2 && "$2" =~ ^[1-9][0-9]{0,5}$ ]] || usage_error "--log-lines requires a positive integer"
      log_lines="$2"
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

require_cmd jq
if [[ -z "${output_dir}" ]]; then
  output_dir="$(new_evidence_dir diagnostics diagnostics)"
else
  mkdir -p "${output_dir}"
fi

# Kernel log: try the journal first (often readable for wheel/adm/systemd-journal),
# then dmesg (often restricted by kernel.dmesg_restrict).
# Journal lines are rendered as "<UTC time> <message>" only: the default
# journal formats include the hostname, which must not be collected.
journal_messages() {
  journalctl --no-pager -o json "$@" 2>/dev/null |
    jq -r 'select(.MESSAGE | type == "string")
           | "\((.__REALTIME_TIMESTAMP | tonumber / 1000000 | floor | todate)) \(.MESSAGE)"'
}

kernel_log_status="unavailable"
kernel_filter='bpf|btf|atala'
if have journalctl && journalctl -k -b --no-pager -n 1 >/dev/null 2>&1; then
  journal_messages -k -b |
    grep -iE "${kernel_filter}" | tail -n "${log_lines}" >"${output_dir}/kernel-bpf.log" || true
  kernel_log_status="journal"
elif have dmesg && dmesg >/dev/null 2>&1; then
  dmesg 2>/dev/null | grep -iE "${kernel_filter}" | tail -n "${log_lines}" >"${output_dir}/kernel-bpf.log" || true
  kernel_log_status="dmesg"
else
  log_warn "Kernel log not readable by this user; recorded as unavailable"
fi

# Atala service logs (none exist in Phase 0; this keeps the pipeline ready).
service_log_status="no atala units installed"
if have systemctl; then
  mapfile -t units < <(systemctl list-unit-files 'atala*' --no-legend 2>/dev/null | awk '{print $1}')
  if ((${#units[@]} > 0)); then
    journal_args=()
    for u in "${units[@]}"; do journal_args+=(-u "${u}"); done
    if journalctl "${journal_args[@]}" -n 1 --no-pager >/dev/null 2>&1; then
      journal_messages "${journal_args[@]}" -n "${log_lines}" >"${output_dir}/atala-services.log" || true
      service_log_status="collected (${#units[@]} units)"
    else
      service_log_status="units present but journal not readable"
    fi
  fi
fi

ebpf_json="$("${HOST_DIR}/check-ebpf.sh" --json)"
jq -n --arg ts "$(utc_iso)" --arg host_id "$(host_id)" \
  --arg kernel_log "${kernel_log_status}" --arg services "${service_log_status}" \
  --argjson ebpf "${ebpf_json}" \
  '{schema: "atala.diagnostics/v1", timestamp: $ts, host_id: $host_id,
    sources: {kernel_log: $kernel_log, atala_services: $services},
    ebpf: $ebpf}' | write_atomic "${output_dir}/diagnostics.json"

"$(dirname "${BASH_SOURCE[0]}")/generate-manifest.sh" "${output_dir}"
log_ok "Diagnostics written to ${output_dir}"
printf '%s\n' "${output_dir}"
