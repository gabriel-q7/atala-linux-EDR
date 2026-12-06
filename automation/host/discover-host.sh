#!/usr/bin/env bash
#
# Discover the development host and write a timestamped report:
#   <output-dir>/host-discovery.json   machine-readable
#   <output-dir>/host-discovery.md     human-readable summary
#
# Privacy: no hostname, user name, home path, environment variables, serial
# numbers, MAC/IP addresses or file contents are collected. The host is
# identified by a pseudonymous hash (see host_id in common/lib.sh).

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

HOST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'EOF'
Usage: discover-host.sh [--output-dir DIR] [--stdout] [--help]

Collect distribution, kernel, eBPF indicators, CPU, memory, storage, init
system, virtualization and development tool information.
Read-only; does not require root.

Options:
  --output-dir DIR  Write the report into DIR (created if missing).
                    Default: results/host/<UTC timestamp>-discovery/
  --stdout          Print the JSON report to stdout and write no files.
  -h, --help        Show this help.

Exit codes:
  0  Report produced.
  2  Invalid arguments.
  3  jq is not installed.
EOF
}

output_dir=""
to_stdout=0
while (($# > 0)); do
  case "$1" in
    --output-dir)
      [[ $# -ge 2 && -n "$2" ]] || usage_error "--output-dir requires a value"
      output_dir="$2"
      shift
      ;;
    --stdout) to_stdout=1 ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

require_cmd jq
if [[ "${EUID}" -eq 0 ]]; then
  log_warn "Running as root is not needed; results may differ from an unprivileged run."
fi

log_info "Collecting distribution and kernel information"
distribution="$(json_kv \
  name "$(os_release_value NAME)" \
  id "$(os_release_value ID)" \
  id_like "$(os_release_value ID_LIKE)" \
  version_id "$(os_release_value VERSION_ID)" \
  build_id "$(os_release_value BUILD_ID)" \
  pretty_name "$(os_release_value PRETTY_NAME)")"

kernel="$(json_kv \
  release "$(uname -r)" \
  version_string "$(uname -v)" \
  architecture "$(uname -m)")"

log_info "Collecting CPU and memory information"
cpu_model="$(sed -n 's/^model name[[:space:]]*:[[:space:]]*//p' /proc/cpuinfo | head -n 1)"
[[ -n "${cpu_model}" ]] || cpu_model="unknown"
logical_cpus="$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || printf '0')"
meminfo_kb() { sed -n "s/^$1:[[:space:]]*\([0-9]*\) kB/\1/p" /proc/meminfo | head -n 1; }
mem_total_kb="$(meminfo_kb MemTotal)"
mem_avail_kb="$(meminfo_kb MemAvailable)"
swap_total_kb="$(meminfo_kb SwapTotal)"

cpu="$(jq -cn --arg model "${cpu_model}" --argjson logical "${logical_cpus}" \
  '{model: $model, logical_cpus: $logical}')"
memory="$(jq -cn --argjson total "${mem_total_kb:-0}" --argjson avail "${mem_avail_kb:-0}" \
  --argjson swap "${swap_total_kb:-0}" \
  '{total_bytes: ($total * 1024), available_bytes: ($avail * 1024), swap_total_bytes: ($swap * 1024)}')"

log_info "Collecting storage information"
# df for the root filesystem and the repository filesystem. Mount points are
# labelled, not printed, to avoid leaking home directory paths.
df_json() {
  local label="$1" path="$2" line
  line="$(df -P -B1 -T "${path}" 2>/dev/null | awk 'NR == 2 {print $2, $3, $5}')" || true
  if [[ -z "${line}" ]]; then
    jq -cn --arg label "${label}" '{label: $label, available: false}'
    return 0
  fi
  local fstype size avail
  read -r fstype size avail <<<"${line}"
  jq -cn --arg label "${label}" --arg fstype "${fstype}" --argjson size "${size}" --argjson avail "${avail}" \
    '{label: $label, filesystem: $fstype, size_bytes: $size, available_bytes: $avail}'
}
filesystems="$(jq -cs '.' <<<"$(df_json root /)
$(df_json repository "${ATALA_ROOT}")")"

block_devices="[]"
if have lsblk; then
  # -e 7 excludes loop devices; no model or serial is collected.
  block_devices="$(lsblk -J -b -d -e 7 -o NAME,TYPE,ROTA,SIZE,TRAN 2>/dev/null |
    jq -c '[.blockdevices[]? | {name, type, rotational: (.rota == true or .rota == "1"), size_bytes: (.size | tonumber? // .size), transport: .tran}]' 2>/dev/null ||
    printf '[]')"
fi
storage="$(jq -cn --argjson fs "${filesystems}" --argjson dev "${block_devices}" \
  '{filesystems: $fs, block_devices: $dev}')"

log_info "Collecting init system information"
pid1="$(read_sysfile /proc/1/comm)"
systemd_available=false
systemd_version=""
systemd_state="unknown"
if have systemctl && [[ "${pid1}" == "systemd" ]]; then
  systemd_available=true
  systemd_version="$(systemctl --version 2>/dev/null | head -n 1)"
  systemd_state="$(systemctl is-system-running 2>/dev/null || true)"
  [[ -n "${systemd_state}" ]] || systemd_state="unknown"
fi
init="$(jq -cn --arg pid1 "${pid1}" --argjson sd "${systemd_available}" \
  --arg sdv "${systemd_version}" --arg state "${systemd_state}" \
  '{pid1: $pid1, systemd: {available: $sd, version: $sdv, system_state: $state}}')"

log_info "Running eBPF indicator checks"
ebpf="$("${HOST_DIR}/check-ebpf.sh" --json)"
log_info "Running virtualization checks"
virtualization="$("${HOST_DIR}/check-virtualization.sh" --json)"
log_info "Running development tool checks"
tools="$("${HOST_DIR}/check-dependencies.sh" --json)"

report="$(jq -n \
  --arg schema "atala.host-discovery/v1" \
  --arg generated "$(utc_iso)" \
  --arg host_id "$(host_id)" \
  --argjson privileged "$(json_bool "$([[ "${EUID}" -eq 0 ]] && echo 1 || echo 0)")" \
  --argjson distribution "${distribution}" --argjson kernel "${kernel}" \
  --argjson cpu "${cpu}" --argjson memory "${memory}" --argjson storage "${storage}" \
  --argjson init "${init}" --argjson ebpf "${ebpf}" \
  --argjson virtualization "${virtualization}" --argjson tools "${tools}" \
  '{schema: $schema, generated_at: $generated, host_id: $host_id, ran_as_root: $privileged,
    distribution: $distribution, kernel: $kernel, cpu: $cpu, memory: $memory,
    storage: $storage, init: $init, ebpf: $ebpf, virtualization: $virtualization,
    development_tools: $tools}')"

if [[ "${to_stdout}" == "1" ]]; then
  printf '%s\n' "${report}"
  exit "${EXIT_OK}"
fi

if [[ -z "${output_dir}" ]]; then
  output_dir="$(new_evidence_dir host discovery)"
else
  mkdir -p "${output_dir}"
fi

printf '%s\n' "${report}" | write_atomic "${output_dir}/host-discovery.json"

jq -r '
  def gib: . / 1073741824 * 10 | round / 10 | tostring + " GiB";
  def yn: if . then "yes" else "no" end;
  "# Host Discovery Report",
  "",
  "- Generated: \(.generated_at)",
  "- Host ID (pseudonymous): `\(.host_id)`",
  "- Ran as root: \(.ran_as_root | yn)",
  "",
  "## System",
  "",
  "| Item | Value |",
  "|---|---|",
  "| Distribution | \(.distribution.pretty_name) (id: \(.distribution.id), version: \(.distribution.version_id // "" | if . == "" then "rolling/none" else . end)) |",
  "| Kernel | \(.kernel.release) |",
  "| Architecture | \(.kernel.architecture) |",
  "| CPU | \(.cpu.model) |",
  "| Logical CPUs | \(.cpu.logical_cpus) |",
  "| Memory total | \(.memory.total_bytes | gib) |",
  "| Memory available (at collection) | \(.memory.available_bytes | gib) |",
  "| Init (PID 1) | \(.init.pid1) |",
  "| systemd | \(if .init.systemd.available then .init.systemd.version else "not available" end) |",
  "",
  "## Storage",
  "",
  "| Filesystem | Type | Size | Available |",
  "|---|---|---|---|",
  (.storage.filesystems[] | if .available == false then "| \(.label) | unavailable | | |" else "| \(.label) | \(.filesystem) | \(.size_bytes | gib) | \(.available_bytes | gib) |" end),
  "",
  "## Kernel and eBPF indicators",
  "",
  "| Indicator | Value |",
  "|---|---|",
  "| Kernel BTF (/sys/kernel/btf/vmlinux) | \(.ebpf.btf.vmlinux | yn) |",
  "| Kernel headers for running kernel | \(.ebpf.headers.running_kernel_build_dir | yn) |",
  "| Kernel config source | \(.ebpf.kernel_config.source) |",
  "| CONFIG_BPF_SYSCALL | \(.ebpf.kernel_config.options.CONFIG_BPF_SYSCALL) |",
  "| CONFIG_DEBUG_INFO_BTF | \(.ebpf.kernel_config.options.CONFIG_DEBUG_INFO_BTF) |",
  "| CONFIG_BPF_JIT | \(.ebpf.kernel_config.options.CONFIG_BPF_JIT) |",
  "| CONFIG_BPF_EVENTS | \(.ebpf.kernel_config.options.CONFIG_BPF_EVENTS) |",
  "| CONFIG_BPF_LSM | \(.ebpf.kernel_config.options.CONFIG_BPF_LSM) |",
  "| kernel.unprivileged_bpf_disabled | \(.ebpf.sysctl["kernel.unprivileged_bpf_disabled"]) |",
  "| kernel.perf_event_paranoid | \(.ebpf.sysctl["kernel.perf_event_paranoid"]) |",
  "| LSM stack | \(.ebpf.security.lsm) |",
  "| Lockdown mode | \(.ebpf.security.lockdown) |",
  "| bpffs mounted | \(.ebpf.filesystems.bpffs_mounted | yn) |",
  "| tracefs readable (unprivileged) | \(.ebpf.filesystems.tracefs_readable | yn) |",
  "| Ring buffer by kernel version (>= 5.8) | \(.ebpf.indicators.kernel_supports_ringbuf | yn) |",
  "",
  "> Indicators only. No BPF program was loaded. Program-type and attach-point",
  "> support must be confirmed by loading test programs in a VM.",
  "",
  "## Virtualization",
  "",
  "| Item | Value |",
  "|---|---|",
  "| CPU extension | \(.virtualization.cpu_extension) |",
  "| /dev/kvm usable by user | \(.virtualization.kvm.accessible_by_user | yn) |",
  "| KVM module | \(.virtualization.kvm.module) (nested: \(.virtualization.kvm.nested)) |",
  "| Host itself virtualized | \(.virtualization.host_virtualization) |",
  "| VM testing ready | \(.virtualization.vm_testing_ready | yn) |",
  "",
  "## Development tools",
  "",
  "| Tool | Category | Status | Version |",
  "|---|---|---|---|",
  (.development_tools.tools[] | "| \(.name) | \(.category) | \(if .available then "available" else "**missing**" end) | \(.version | gsub("\\|"; "/")) |"),
  "",
  "## Notes",
  "",
  (.ebpf.notes[] | "- \(.)")
' <<<"${report}" | write_atomic "${output_dir}/host-discovery.md"

log_ok "Host discovery written to ${output_dir}"
printf '%s\n' "${output_dir}"
