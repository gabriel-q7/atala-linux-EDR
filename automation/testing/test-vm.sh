#!/usr/bin/env bash
#
# Manage disposable, isolated QEMU/KVM test VMs for kernel-facing tests.
#
# This script never changes host virtualization settings, never installs
# packages and never downloads images. You provide a base image (e.g. a
# distribution cloud image you verified yourself). Each VM is a copy-on-write
# qcow2 overlay, so the base image is never modified.
#
# Isolation defaults of the generated QEMU command:
#   - no network (-nic none) unless --network user is chosen
#   - no shared folders, no USB, no clipboard/SPICE agent, no graphics
#   - serial console on stdio, QEMU seccomp sandbox enabled

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

VM_ROOT="${ATALA_VM_DIR:-${ATALA_ROOT}/results/vm}"

usage() {
  cat <<'EOF'
Usage: test-vm.sh <command> --name NAME [options]

Commands:
  create    Create a qcow2 overlay on top of --base-image and a "clean" snapshot.
  snapshot  Create an internal snapshot (VM must be powered off).
  revert    Revert the disk to a snapshot (discards changes; needs --yes).
  command   Print the isolated QEMU command line for the VM (does not run it).
  info      Show the overlay and its snapshots.

Options:
  --name NAME          VM name, [a-z0-9-] (required).
  --base-image PATH    Base disk image (create only). Never modified.
  --snapshot NAME      Snapshot name for snapshot/revert (default: clean).
  --memory MIB         Guest memory for 'command' (default: 2048).
  --cpus N             Guest vCPUs for 'command' (default: 2).
  --network MODE       none (default) or user (restricted user-mode NAT with
                       restrict=on: no guest access to host or Internet).
  --dry-run            Print state-changing commands instead of running them.
  --yes                Confirm a destructive revert.
  -h, --help           Show this help.

VM files live in results/vm/NAME/ (override with ATALA_VM_DIR), which is
excluded from Git.

Exit codes:
  0  Success.
  1  Operation failed.
  2  Invalid arguments.
  3  qemu-img / qemu-system-x86_64 not installed.
  4  KVM is not usable by this user (for 'command').
EOF
}

(($# > 0)) || usage_error "Missing command"
cmd="$1"
shift
case "${cmd}" in
  create | snapshot | revert | command | info) ;;
  -h | --help)
    usage
    exit "${EXIT_OK}"
    ;;
  *) usage_error "Unknown command: ${cmd}" ;;
esac

name=""
base_image=""
snapshot="clean"
memory=2048
cpus=2
network="none"
confirm=0
while (($# > 0)); do
  case "$1" in
    --name | --base-image | --snapshot | --memory | --cpus | --network)
      [[ $# -ge 2 && -n "$2" ]] || usage_error "$1 requires a value"
      case "$1" in
        --name) name="$2" ;;
        --base-image) base_image="$2" ;;
        --snapshot) snapshot="$2" ;;
        --memory) memory="$2" ;;
        --cpus) cpus="$2" ;;
        --network) network="$2" ;;
      esac
      shift
      ;;
    --dry-run) ATALA_DRY_RUN=1 ;;
    --yes) confirm=1 ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

[[ "${name}" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || usage_error "--name must match [a-z0-9-] (max 63 chars)"
[[ "${snapshot}" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || usage_error "--snapshot must match [a-z0-9-]"
if ! [[ "${memory}" =~ ^[0-9]+$ ]] || ((memory < 512 || memory > 65536)); then
  usage_error "--memory must be 512..65536"
fi
if ! [[ "${cpus}" =~ ^[0-9]+$ ]] || ((cpus < 1 || cpus > 64)); then
  usage_error "--cpus must be 1..64"
fi
case "${network}" in none | user) ;; *) usage_error "--network must be none or user" ;; esac

require_cmd qemu-img jq
vm_dir="${VM_ROOT}/${name}"
disk="${vm_dir}/disk.qcow2"

require_disk() {
  [[ -f "${disk}" ]] || die "${EXIT_FAILURE}" "VM '${name}' does not exist (expected ${disk}). Run 'create' first."
}

case "${cmd}" in
  create)
    [[ -n "${base_image}" ]] || usage_error "create requires --base-image"
    [[ -f "${base_image}" && -r "${base_image}" ]] || usage_error "Base image not readable: ${base_image}"
    [[ ! -e "${disk}" ]] || die "${EXIT_FAILURE}" "VM '${name}' already exists: ${disk} (refusing to overwrite)"
    base_abs="$(realpath -- "${base_image}")"
    base_format="$(qemu-img info --output=json -- "${base_abs}" | jq -r '.format')"
    case "${base_format}" in qcow2 | raw) ;; *) die "${EXIT_FAILURE}" "Unsupported base image format: ${base_format}" ;; esac
    log_info "Creating overlay for '${name}' backed by ${base_format} image (base stays read-only)"
    run mkdir -p "${vm_dir}"
    run qemu-img create -q -f qcow2 -F "${base_format}" -b "${base_abs}" "${disk}"
    run qemu-img snapshot -c clean "${disk}"
    log_ok "VM '${name}' prepared with snapshot 'clean'"
    ;;
  snapshot)
    require_disk
    run qemu-img snapshot -c "${snapshot}" "${disk}"
    log_ok "Snapshot '${snapshot}' created"
    ;;
  revert)
    require_disk
    if [[ "${confirm}" != "1" && "${ATALA_DRY_RUN}" != "1" ]]; then
      die "${EXIT_USAGE}" "Revert discards all changes since '${snapshot}'. Re-run with --yes to confirm."
    fi
    run qemu-img snapshot -a "${snapshot}" "${disk}"
    log_ok "Reverted '${name}' to '${snapshot}'"
    ;;
  info)
    require_disk
    qemu-img info -- "${disk}"
    ;;
  command)
    require_disk
    require_cmd qemu-system-x86_64
    if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
      die "${EXIT_UNSUPPORTED}" "/dev/kvm is not usable by this user. See docs/08-testing-strategy.md (no changes were made)."
    fi
    if [[ "${network}" == "none" ]]; then
      nic=(-nic none)
    else
      nic=(-nic "user,model=virtio-net-pci,restrict=on")
    fi
    qemu=(qemu-system-x86_64
      -name "atala-${name}"
      -machine "q35,accel=kvm"
      -cpu host
      -m "${memory}"
      -smp "${cpus}"
      -nodefaults -no-user-config
      -display none
      -serial mon:stdio
      -drive "file=${disk},if=virtio,format=qcow2"
      "${nic[@]}"
      -sandbox "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny")
    printf '%q ' "${qemu[@]}"
    printf '\n'
    ;;
esac
