#!/usr/bin/env bash
#
# Kernel test of atala-sensor in a disposable KVM guest.
#
# The guest boots a kernel directly (default: the host's /boot kernel) with a
# minimal initramfs built here: atala-sensor, bash and a few tools with their
# shared libraries. Nothing is downloaded, nothing on the host is modified,
# and no eBPF program is ever loaded on the host: the sensor runs as root
# only inside the guest, which has no network device and no disk.
#
# Modes:
#   probe  Run `atala-sensor probe --json` as root in the guest and check
#          that tracefs and all tracepoints are available.
#   run    Load the sensor (needs an atala-sensor built with `make sensor`),
#          generate benign synthetic activity (exec of /bin/true, a TCP
#          connect to a closed loopback port) and check the resulting events,
#          parent tracking, privilege drop and drop counters.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: test-sensor-vm.sh [options]

Options:
  --mode MODE      probe, run, or auto (default): run if the sensor binary has
                   an embedded eBPF object, otherwise probe.
  --sensor PATH    atala-sensor binary (default: target/debug/atala-sensor).
  --kernel PATH    Kernel image (default: /boot/vmlinuz-$(uname -r) or the
                   newest readable /boot/vmlinuz*).
  --memory MIB     Guest memory (default: 512).
  --timeout SEC    Abort the guest after this many seconds (default: 120).
  --dry-run        Build nothing and boot nothing; print the plan.
  -h, --help       Show this help.

Output goes to results/vm/sensor-test-<UTC>/ (excluded from Git):
console.log (guest console), output.log (sensor output), summary.txt.

Exit codes:
  0  All checks passed.
  1  A check failed or the guest did not finish.
  2  Invalid arguments.
  3  qemu-system-x86_64, cpio, gzip or ldd is missing.
  4  KVM is not usable by this user, or no readable kernel image.
EOF
}

mode="auto"
sensor="${ATALA_ROOT}/target/debug/atala-sensor"
kernel=""
memory=512
timeout_s=120
while (($# > 0)); do
  case "$1" in
    --mode)
      mode="${2:-}"
      shift
      ;;
    --sensor)
      sensor="${2:-}"
      shift
      ;;
    --kernel)
      kernel="${2:-}"
      shift
      ;;
    --memory)
      memory="${2:-}"
      shift
      ;;
    --timeout)
      timeout_s="${2:-}"
      shift
      ;;
    --dry-run) ATALA_DRY_RUN=1 ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

case "${mode}" in auto | probe | run) ;; *) usage_error "--mode must be auto, probe or run" ;; esac
if [[ ! "${memory}" =~ ^[0-9]+$ ]] || ((memory < 128)); then
  usage_error "--memory must be a number >= 128"
fi
if [[ ! "${timeout_s}" =~ ^[0-9]+$ ]] || ((timeout_s < 10)); then
  usage_error "--timeout must be a number >= 10"
fi

refuse_root
require_cmd qemu-system-x86_64 cpio gzip ldd timeout

if [[ -z "${kernel}" ]]; then
  kernel="/boot/vmlinuz-$(uname -r)"
  if [[ ! -r "${kernel}" ]]; then
    kernel="$(find /boot -maxdepth 1 -name 'vmlinuz*' -readable -print 2>/dev/null | sort | tail -n 1)"
  fi
fi
[[ -n "${kernel}" && -r "${kernel}" ]] || die "${EXIT_UNSUPPORTED}" "No readable kernel image (use --kernel PATH)"
[[ -r /dev/kvm && -w /dev/kvm ]] || die "${EXIT_UNSUPPORTED}" "/dev/kvm is not usable by this user"
[[ -x "${sensor}" ]] || die "${EXIT_FAILURE}" "Sensor binary not found: ${sensor} (run make build or make sensor)"

if [[ "${mode}" == "auto" ]]; then
  if "${sensor}" version | grep -q 'eBPF object: embedded'; then mode="run"; else mode="probe"; fi
fi
if [[ "${mode}" == "run" ]] && ! "${sensor}" version | grep -q 'eBPF object: embedded'; then
  die "${EXIT_FAILURE}" "--mode run needs an atala-sensor built with 'make sensor'"
fi

out_dir="${ATALA_VM_DIR:-${ATALA_ROOT}/results/vm}/sensor-test-$(utc_stamp)"
log_info "Mode: ${mode}; kernel: ${kernel}; output: ${out_dir}"
if [[ "${ATALA_DRY_RUN}" == "1" ]]; then
  # The plan is the output of a dry run: stdout, not affected by ATALA_QUIET.
  printf '[DRY-RUN] would build an initramfs with %s, bash, mount, ip, sleep, true, cat\n' "$(basename "${sensor}")"
  printf '[DRY-RUN] would boot: qemu-system-x86_64 -machine q35,accel=kvm -m %s -nic none -no-reboot -kernel %s (mode %s, timeout %ss)\n' \
    "${memory}" "${kernel}" "${mode}" "${timeout_s}"
  exit "${EXIT_OK}"
fi

root="${out_dir}/root"
mkdir -p "${root}"/{bin,lib,lib64,proc,sys,dev,etc,tmp}
chmod 1777 "${root}/tmp"

# copy_with_libs <binary> : copy into /bin and its shared libraries into the
# same absolute paths inside the guest root.
copy_with_libs() {
  local bin="$1" lib
  cp -L "${bin}" "${root}/bin/$(basename "${bin}")"
  while read -r lib; do
    [[ -n "${lib}" && -e "${lib}" ]] || continue
    mkdir -p "${root}$(dirname "${lib}")"
    cp -L "${lib}" "${root}${lib}"
  done < <(ldd "${bin}" 2>/dev/null | grep -oE '/[^ )]+' | sort -u)
}

for tool in bash mount ip sleep true cat; do
  path="$(type -P "${tool}")" || die "${EXIT_MISSING_DEP}" "Required command not found: ${tool}"
  copy_with_libs "${path}"
done
copy_with_libs "${sensor}"
if [[ "$(basename "${sensor}")" != "atala-sensor" ]]; then
  mv "${root}/bin/$(basename "${sensor}")" "${root}/bin/atala-sensor"
fi

printf 'root:x:0:0:root:/:/bin/bash\nnobody:x:65534:65534:nobody:/:/bin/false\n' >"${root}/etc/passwd"
printf 'root:x:0:\nnobody:x:65534:\n' >"${root}/etc/group"
printf 'passwd: files\ngroup: files\n' >"${root}/etc/nsswitch.conf"

cat >"${root}/init" <<'EOF'
#!/bin/bash
# Guest init: mount pseudo filesystems, run the test, power off.
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null
ip link set lo up
out=/dev/ttyS1
mode=probe
for word in $(cat /proc/cmdline); do
  case "${word}" in atala.mode=*) mode="${word#atala.mode=}" ;; esac
done
echo "ATALA-VM-BEGIN mode=${mode}" >"${out}"
if [ "${mode}" = run ]; then
  /bin/atala-sensor run --stdout --sources process_exec,process_exit,network \
    --duration 8 --user nobody >"${out}" 2>/dev/ttyS0 &
  sensor=$!
  sleep 3
  for i in 1 2 3; do /bin/true; done
  /bin/bash -c '/bin/true; exit 0'
  /bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2>/dev/null
  echo "ATALA-VM-SHELL pid=$$" >/dev/ttyS0
  wait "${sensor}"
  rc=$?
else
  /bin/atala-sensor probe --json >"${out}" 2>/dev/ttyS0
  rc=$?
fi
echo "ATALA-VM-END rc=${rc}" >"${out}"
echo o >/proc/sysrq-trigger
sleep 10
EOF
chmod 755 "${root}/init"

initrd="${out_dir}/initramfs.img"
(cd "${root}" && find . -print0 | cpio --null -o -H newc -R 0:0 --quiet) | gzip -1 >"${initrd}"
log_info "Initramfs: $(wc -c <"${initrd}") bytes"

console="${out_dir}/console.log"
output="${out_dir}/output.log"
log_info "Booting guest (no network, no disk, ${memory} MiB, timeout ${timeout_s}s)"
set +e
timeout "${timeout_s}" qemu-system-x86_64 \
  -machine "q35,accel=kvm" -cpu host -smp 2 -m "${memory}" \
  -kernel "${kernel}" -initrd "${initrd}" \
  -append "console=ttyS0 quiet loglevel=3 panic=-1 rdinit=/init atala.mode=${mode}" \
  -display none -monitor none -nic none -no-reboot \
  -serial "file:${console}" -serial "file:${output}" \
  -sandbox "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"
qemu_rc=$?
set -e

summary="${out_dir}/summary.txt"
failures=0
check() {
  local name="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    printf 'PASS %s\n' "${name}" | tee -a "${summary}" >&2
  else
    printf 'FAIL %s\n' "${name}" | tee -a "${summary}" >&2
    failures=$((failures + 1))
  fi
}
# Check helpers. $1 is text or a file, as named.
no_unavailable_tracepoint() { ! grep -qE '"state": "(missing|unreadable|no_tracefs)"' <<<"$1"; }
four_tracepoints_available() { [[ "$(grep -c '"state": "available"' <<<"$1")" -eq 4 ]]; }
# event_matches <events-jsonl> <jq condition on .body>
event_matches() { jq -e "select(.body | $2)" <<<"$1" | grep -q .; }
hello_has_three_sources() { grep '^{"type":"hello"' "$1" | jq -e '.body.sources | length == 3'; }
# last_stats <output-file> <jq condition on .body>
last_stats() { grep '^{"type":"stats"' "$1" | tail -n 1 | jq -e ".body | $2"; }

{
  printf 'mode=%s kernel=%s qemu_exit=%s\n' "${mode}" "${kernel}" "${qemu_rc}"
  printf 'host_kernel=%s sensor=%s\n' "$(uname -r)" "$("${sensor}" version)"
} >"${summary}"

check "guest finished" grep -q 'ATALA-VM-END rc=0' "${output}"
if [[ "${mode}" == "probe" ]]; then
  json="$(sed -n '/^{/,/^}/p' "${output}")"
  check "probe ran as root" grep -q '"euid": 0' <<<"${json}"
  check "tracefs readable" grep -q '"tracefs": "/sys/kernel/tracing"' <<<"${json}"
  check "no unavailable tracepoint" no_unavailable_tracepoint "${json}"
  check "all four tracepoints available" four_tracepoints_available "${json}"
  check "CAP_BPF or CAP_SYS_ADMIN" grep -qE '"(bpf|sys_admin)": true' <<<"${json}"
  if have jq; then
    check "offsets resolved for all sources" jq -e '.plan.enabled == ["process_exec","process_exit","network"] and (.plan.disabled | length == 0)' <<<"${json}"
    printf 'config_map=%s\n' "$(jq -c '.plan.config' <<<"${json}")" >>"${summary}"
  fi
else
  require_cmd jq
  events="$(grep '^{"type":"event"' "${output}" || true)"
  check "hello lists three sources" hello_has_three_sources "${output}"
  check "exec of /bin/true seen" event_matches "${events}" '.data.kind == "process_exec" and .data.path == "/bin/true"'
  check "exec parent from fork record" event_matches "${events}" '.data.kind == "process_exec" and .process.parent_source == "fork"'
  check "process_exit seen" event_matches "${events}" '.data.kind == "process_exit"'
  check "TCP connect to port 9 seen" event_matches "${events}" '.data.kind == "net_connect" and .data.remote_port == 9'
  check "privileges dropped to nobody" grep -q 'running as uid 65534' "${console}"
  check "no ring buffer drops" last_stats "${output}" '.ring_drops == 0'
  check "no decode errors" last_stats "${output}" '.decode_errors == 0'
  printf 'events=%s\n' "$(grep -c . <<<"${events}")" >>"${summary}"
fi

rm -rf "${root}" "${initrd}"
if ((failures > 0)); then
  log_error "${failures} check(s) failed; see ${out_dir}"
  exit "${EXIT_FAILURE}"
fi
log_ok "All checks passed (${mode} mode); evidence in ${out_dir}"
