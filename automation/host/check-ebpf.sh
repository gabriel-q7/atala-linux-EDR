#!/usr/bin/env bash
#
# Report kernel and eBPF capability INDICATORS without loading any BPF program.
#
# Everything here is read-only and works as an unprivileged user. Some values
# (tracefs, JIT sysctls) are commonly unreadable without root; they are
# reported as "unreadable" rather than guessed.
#
# An indicator being present does NOT prove that a given program type,
# helper, map type or attach point works. That can only be confirmed by
# loading a test program, which this script intentionally does not do.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: check-ebpf.sh [--json] [--help]

Report kernel, BTF, kernel-header and eBPF capability indicators.
Read-only; never loads BPF programs; does not require root.

Options:
  --json     Print a JSON document to stdout instead of a text summary.
  -h, --help Show this help.

Exit codes:
  0  Report produced.
  2  Invalid arguments.
  3  jq is not installed.
EOF
}

format="text"
while (($# > 0)); do
  case "$1" in
    --json) format="json" ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

require_cmd jq

release="$(uname -r)"
kver="$(kernel_version_numeric || true)"
arch="$(uname -m)"

# --- Kernel configuration --------------------------------------------------
KCONFIG_OPTIONS=(
  CONFIG_BPF CONFIG_BPF_SYSCALL CONFIG_BPF_JIT CONFIG_BPF_JIT_ALWAYS_ON
  CONFIG_HAVE_EBPF_JIT CONFIG_DEBUG_INFO_BTF CONFIG_DEBUG_INFO_BTF_MODULES
  CONFIG_BPF_EVENTS CONFIG_KPROBES CONFIG_KPROBE_EVENTS CONFIG_UPROBE_EVENTS
  CONFIG_TRACEPOINTS CONFIG_FTRACE CONFIG_FTRACE_SYSCALLS CONFIG_FPROBE
  CONFIG_BPF_LSM CONFIG_CGROUP_BPF CONFIG_BPF_UNPRIV_DEFAULT_OFF
  CONFIG_SECURITY_LOCKDOWN_LSM CONFIG_IKHEADERS
)

kconfig_source="$(kernel_config_source)"
kconfig_text=""
if [[ "${kconfig_source}" != "unavailable" ]]; then
  kconfig_text="$(kernel_config || true)"
fi

kconfig_value() {
  local opt="$1" line
  if [[ -z "${kconfig_text}" ]]; then
    printf 'unknown\n'
    return 0
  fi
  line="$(grep -E "^${opt}=" <<<"${kconfig_text}" | head -n 1 || true)"
  if [[ -n "${line}" ]]; then
    printf '%s\n' "${line#*=}"
  elif grep -qE "^# ${opt} is not set" <<<"${kconfig_text}"; then
    printf 'n\n'
  else
    printf 'absent\n'
  fi
}

kconfig_pairs=()
for opt in "${KCONFIG_OPTIONS[@]}"; do
  kconfig_pairs+=("${opt}" "$(kconfig_value "${opt}")")
done
kconfig_json="$(json_kv "${kconfig_pairs[@]}")"

# --- BTF and headers ---------------------------------------------------------
btf_vmlinux=false
[[ -r /sys/kernel/btf/vmlinux ]] && btf_vmlinux=true

headers_build=false
[[ -d "/lib/modules/${release}/build/include" ]] && headers_build=true
ikheaders=false
[[ -e /sys/kernel/kheaders.tar.xz ]] && ikheaders=true

# --- Sysctls -----------------------------------------------------------------
sysctl_json="$(json_kv \
  kernel.unprivileged_bpf_disabled "$(read_sysfile /proc/sys/kernel/unprivileged_bpf_disabled)" \
  net.core.bpf_jit_enable "$(read_sysfile /proc/sys/net/core/bpf_jit_enable)" \
  net.core.bpf_jit_harden "$(read_sysfile /proc/sys/net/core/bpf_jit_harden)" \
  kernel.perf_event_paranoid "$(read_sysfile /proc/sys/kernel/perf_event_paranoid)" \
  kernel.kptr_restrict "$(read_sysfile /proc/sys/kernel/kptr_restrict)")"

# --- LSM and lockdown ----------------------------------------------------------
lsm_list="$(read_sysfile /sys/kernel/security/lsm)"
lockdown_raw="$(read_sysfile /sys/kernel/security/lockdown)"
lockdown_mode="${lockdown_raw}"
if [[ "${lockdown_raw}" =~ \[([a-z]+)\] ]]; then
  lockdown_mode="${BASH_REMATCH[1]}"
fi
bpf_lsm_active=false
[[ ",${lsm_list}," == *",bpf,"* ]] && bpf_lsm_active=true

# --- Filesystems -----------------------------------------------------------------
bpffs_mounted=false
grep -qE '^[^ ]+ /sys/fs/bpf bpf ' /proc/mounts 2>/dev/null && bpffs_mounted=true

tracefs_path="absent"
for candidate in /sys/kernel/tracing /sys/kernel/debug/tracing; do
  if [[ -d "${candidate}" ]]; then
    tracefs_path="${candidate}"
    break
  fi
done
tracefs_readable=false
exec_tracepoint="unknown"
if [[ "${tracefs_path}" != "absent" && -r "${tracefs_path}/events" ]]; then
  tracefs_readable=true
  if [[ -d "${tracefs_path}/events/sched/sched_process_exec" ]]; then
    exec_tracepoint="present"
  else
    exec_tracepoint="absent"
  fi
fi

# --- Capabilities of this process (to explain why some checks are limited) -------
cap_eff_hex="$(sed -n 's/^CapEff:[[:space:]]*//p' /proc/self/status)"
cap_has() {
  local bit="$1"
  [[ -n "${cap_eff_hex}" ]] || {
    printf 'false\n'
    return 0
  }
  if (((16#${cap_eff_hex} >> bit) & 1)); then printf 'true\n'; else printf 'false\n'; fi
}
caps_json="$(jq -cn \
  --argjson sys_admin "$(cap_has 21)" \
  --argjson perfmon "$(cap_has 38)" \
  --argjson bpf "$(cap_has 39)" \
  '{CAP_SYS_ADMIN: $sys_admin, CAP_PERFMON: $perfmon, CAP_BPF: $bpf}')"

# --- Derived indicators -----------------------------------------------------------
ringbuf_kernel=false
core_btf=false
cap_bpf_kernel=false
if [[ -n "${kver}" ]]; then
  version_ge "${kver}" 5.8 && ringbuf_kernel=true
  version_ge "${kver}" 5.8 && cap_bpf_kernel=true
fi
[[ "${btf_vmlinux}" == "true" ]] && core_btf=true

bpftool_available=false
have bpftool && bpftool_available=true

notes=()
[[ "${btf_vmlinux}" == "true" ]] || notes+=("No /sys/kernel/btf/vmlinux: CO-RE programs need external BTF (e.g. BTFHub) or will not work.")
[[ "${headers_build}" == "true" ]] || notes+=("Kernel headers for the running kernel are not installed. Not required for CO-RE builds, but needed for non-CO-RE programs.")
[[ "${tracefs_readable}" == "true" ]] || notes+=("tracefs is not readable by this user; tracepoint presence could not be verified without root.")
[[ "${bpftool_available}" == "true" ]] || notes+=("bpftool not installed; 'bpftool feature probe' (requires root) cannot be used to confirm program and map types.")
notes+=("These are indicators only. Program type, helper and attach-point support must be confirmed by loading test programs in a VM.")
notes_json="$(printf '%s\n' "${notes[@]}" | jq -cRs 'split("\n") | map(select(length > 0))')"

report="$(jq -n \
  --arg release "${release}" --arg version "${kver}" --arg arch "${arch}" \
  --argjson btf "${btf_vmlinux}" --argjson headers "${headers_build}" --argjson ikheaders "${ikheaders}" \
  --arg kconfig_source "${kconfig_source}" --argjson kconfig "${kconfig_json}" \
  --argjson sysctl "${sysctl_json}" \
  --arg lsm "${lsm_list}" --arg lockdown "${lockdown_mode}" --argjson bpf_lsm "${bpf_lsm_active}" \
  --argjson bpffs "${bpffs_mounted}" --arg tracefs "${tracefs_path}" --argjson tracefs_readable "${tracefs_readable}" \
  --arg exec_tp "${exec_tracepoint}" \
  --argjson caps "${caps_json}" \
  --argjson ringbuf "${ringbuf_kernel}" --argjson core "${core_btf}" --argjson cap_bpf_kernel "${cap_bpf_kernel}" \
  --argjson bpftool "${bpftool_available}" --argjson notes "${notes_json}" \
  '{
    kernel: {release: $release, version: $version, arch: $arch},
    btf: {vmlinux: $btf},
    headers: {running_kernel_build_dir: $headers, in_kernel_kheaders: $ikheaders},
    kernel_config: {source: $kconfig_source, options: $kconfig},
    sysctl: $sysctl,
    security: {lsm: $lsm, lockdown: $lockdown, bpf_lsm_active: $bpf_lsm},
    filesystems: {bpffs_mounted: $bpffs, tracefs: $tracefs, tracefs_readable: $tracefs_readable,
                  sched_process_exec_tracepoint: $exec_tp},
    current_process_capabilities: $caps,
    indicators: {kernel_supports_ringbuf: $ringbuf, core_with_kernel_btf: $core,
                 kernel_supports_cap_bpf: $cap_bpf_kernel, bpftool_available: $bpftool},
    notes: $notes
  }')"

if [[ "${format}" == "json" ]]; then
  printf '%s\n' "${report}"
  exit "${EXIT_OK}"
fi

jq -r '
  "Kernel:              \(.kernel.release) (\(.kernel.arch))",
  "Kernel BTF:          \(if .btf.vmlinux then "available" else "NOT available" end)",
  "Kernel headers:      \(if .headers.running_kernel_build_dir then "installed" else "not installed" end)",
  "Kernel config:       \(.kernel_config.source)",
  (.kernel_config.options | to_entries[] | "  \(.key) = \(.value)"),
  "Sysctls:",
  (.sysctl | to_entries[] | "  \(.key) = \(.value)"),
  "LSM stack:           \(.security.lsm)",
  "Lockdown:            \(.security.lockdown)",
  "BPF LSM active:      \(.security.bpf_lsm_active)",
  "bpffs mounted:       \(.filesystems.bpffs_mounted)",
  "tracefs readable:    \(.filesystems.tracefs_readable)",
  "Ring buffer (>=5.8): \(.indicators.kernel_supports_ringbuf)",
  "bpftool:             \(if .indicators.bpftool_available then "available" else "not installed" end)",
  "Notes:",
  (.notes[] | "  - \(.)")
' <<<"${report}"
