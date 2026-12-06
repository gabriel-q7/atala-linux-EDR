#!/usr/bin/env bash
#
# Report virtualization capabilities relevant to Atala's VM-based tests.
# Read-only. Does not load modules, change groups or start any VM.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: check-virtualization.sh [--json] [--help]

Report CPU virtualization extensions, KVM access, QEMU/libvirt tooling and
whether this host itself is virtualized. Read-only; does not require root.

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

cpu_ext="none"
if grep -qw vmx /proc/cpuinfo 2>/dev/null; then
  cpu_ext="vmx (Intel VT-x)"
elif grep -qw svm /proc/cpuinfo 2>/dev/null; then
  cpu_ext="svm (AMD-V)"
fi

kvm_device=false
kvm_rw=false
if [[ -c /dev/kvm ]]; then
  kvm_device=true
  [[ -r /dev/kvm && -w /dev/kvm ]] && kvm_rw=true
fi

kvm_module="none"
nested="unknown"
for mod in kvm_amd kvm_intel; do
  if [[ -d "/sys/module/${mod}" ]]; then
    kvm_module="${mod}"
    nested="$(read_sysfile "/sys/module/${mod}/parameters/nested")"
    break
  fi
done

host_virt="unknown"
if have systemd-detect-virt; then
  host_virt="$(systemd-detect-virt 2>/dev/null || true)"
  [[ -n "${host_virt}" ]] || host_virt="none"
fi

# Group membership is reported as booleans only (no user or group listing).
in_group() {
  local g="$1"
  if id -nG 2>/dev/null | tr ' ' '\n' | grep -qx "${g}"; then
    printf 'true\n'
  else
    printf 'false\n'
  fi
}

libvirt_socket=false
[[ -S /run/libvirt/libvirt-sock || -S /var/run/libvirt/libvirt-sock ]] && libvirt_socket=true

report="$(jq -n \
  --arg cpu_ext "${cpu_ext}" \
  --argjson kvm_device "${kvm_device}" --argjson kvm_rw "${kvm_rw}" \
  --arg kvm_module "${kvm_module}" --arg nested "${nested}" \
  --arg host_virt "${host_virt}" \
  --argjson in_kvm "$(in_group kvm)" --argjson in_libvirt "$(in_group libvirt)" \
  --argjson libvirt_socket "${libvirt_socket}" \
  --arg qemu "$(tool_version qemu-system-x86_64)" --arg qemu_img "$(tool_version qemu-img)" \
  --arg virsh "$(tool_version virsh)" \
  '{
    cpu_extension: $cpu_ext,
    kvm: {device_present: $kvm_device, accessible_by_user: $kvm_rw, module: $kvm_module, nested: $nested},
    host_virtualization: $host_virt,
    user_groups: {kvm: $in_kvm, libvirt: $in_libvirt},
    libvirt_system_socket: $libvirt_socket,
    tools: {qemu_system_x86_64: $qemu, qemu_img: $qemu_img, virsh: $virsh},
    vm_testing_ready: ($kvm_rw and ($qemu | length > 0) and ($qemu_img | length > 0))
  }')"

if [[ "${format}" == "json" ]]; then
  printf '%s\n' "${report}"
  exit "${EXIT_OK}"
fi

jq -r '
  "CPU extension:       \(.cpu_extension)",
  "/dev/kvm present:    \(.kvm.device_present)",
  "/dev/kvm usable:     \(.kvm.accessible_by_user)",
  "KVM module:          \(.kvm.module) (nested: \(.kvm.nested))",
  "Host virtualization: \(.host_virtualization)",
  "QEMU:                \(if .tools.qemu_system_x86_64 == "" then "not installed" else .tools.qemu_system_x86_64 end)",
  "qemu-img:            \(if .tools.qemu_img == "" then "not installed" else .tools.qemu_img end)",
  "virsh:               \(if .tools.virsh == "" then "not installed" else .tools.virsh end)",
  "VM testing ready:    \(.vm_testing_ready)"
' <<<"${report}"
