#!/usr/bin/env bash
#
# Runs ONE rendered Atomic Red Team atomic inside the disposable Atala KVM
# guest and writes the evidence to the second serial port (/dev/ttyS1).
#
# Never run this anywhere else. It refuses unless every guard holds: the
# kernel command line carries atala.art=1, /etc/atala-art-guest exists (only
# the Docker-built guest rootfs has it), systemd-detect-virt says kvm, the
# DMI vendor is QEMU, and the only network interface is lo.
#
# Test network: the guest has no network device. ART_TEST_ADDR (192.0.2.10,
# TEST-NET-1, from art_render.py) is added to lo, so atomics can reach a
# non-loopback address that Atala's network rules do not exclude, while
# every packet stays inside the guest. The address must be in 192.0.2.0/24
# and there must be no route other than the local ones.
#
# Layout (initramfs payload appended by run-atomics.sh):
#   /opt/atala-art/plan.env      ART_GUID, ART_TECHNIQUE, ART_ROLE, ART_ROOT,
#                                ART_SOURCES, ART_SERVE, ART_TEST_ADDR,
#                                ART_BUDGET
#   /opt/atala-art/attack.sh     rendered atomic (art_render.py)
#   /opt/atala-art/prereq.sh     optional rendered prerequisites
#   /opt/atala-art/atomics/      pinned ART files
#   /opt/atala-art/bin/          atala, atala-sensor
#
# Sequence: test address on lo -> prerequisites -> HTTP server on the test
# address if ART_SERVE -> baseline (inventory snapshot --baseline,
# reconcile) -> collector (uid 1000) and
# sensor (root, drops to nobody) -> the atomic (root or uid 1000, under a
# time budget) -> reconcile, snapshot, detect -> evidence sections.
# ART cleanup commands are never run: the guest is discarded at poweroff.
#
# Failures of the atomic and of each evidence step are captured and
# reported; any other failure ends the run without the final END line,
# which the host reports as guest-error.

set -Eeuo pipefail
if [ "${1:-}" = --help ] || [ "${1:-}" = -h ]; then
  echo "Usage: guest-run.sh   (started by atala-art.service inside the ART guest only)"
  exit 0
fi
if [ "$#" -gt 0 ]; then
  echo "guest-run.sh: takes no arguments (see --help)" >&2
  exit 2
fi
export PATH=/opt/atala-art/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
# Evidence port; stderr when it is not writable, so a refusal is visible.
out=/dev/ttyS1
{ : >>"${out}"; } 2>/dev/null || out=/dev/stderr
art=/opt/atala-art

emit() { printf '%s\n' "$*" >>"${out}"; }
refuse() {
  emit "ATALA-ART-GUARD $*"
  emit "ATALA-ART-END rc=90"
  exit 90
}

# --- Guards ------------------------------------------------------------------
grep -qw 'atala.art=1' /proc/cmdline || refuse "kernel command line lacks atala.art=1"
[ -f /etc/atala-art-guest ] || refuse "marker /etc/atala-art-guest missing"
[ "$(systemd-detect-virt 2>/dev/null)" = kvm ] || refuse "not a KVM guest"
[ "$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)" = QEMU ] || refuse "DMI vendor is not QEMU"
[ "$(ls /sys/class/net)" = lo ] || refuse "a network interface other than lo exists"
[ -r "${art}/plan.env" ] || refuse "payload incomplete"
[ -x "${art}/attack.sh" ] || refuse "payload incomplete"

# shellcheck source=/dev/null
. "${art}/plan.env"
budget="${ART_BUDGET:-20}"
test_addr="${ART_TEST_ADDR:-}"
case "${test_addr}" in
  192.0.2.[0-9] | 192.0.2.[1-9][0-9] | 192.0.2.1[0-9][0-9] | 192.0.2.2[0-4][0-9] | 192.0.2.25[0-4]) ;;
  *) refuse "ART_TEST_ADDR '${test_addr}' is not in 192.0.2.0/24" ;;
esac

# append_out <file>: copy a captured stream to the evidence port, ending
# it with a newline so the next marker always starts a line (an atomic's
# output need not end with one, e.g. `printf 'exit 0' | tee -a`).
append_out() {
  cat "$1" >>"${out}"
  if [ -s "$1" ] && [ -n "$(tail -c 1 "$1")" ]; then
    printf '\n' >>"${out}"
  fi
}
# section <name> <command...>: run a command; stdout between the <name>
# markers, stderr in a separate <name>.stderr block, so diagnostics (for
# example ld.so complaining about /etc/ld.so.preload) never corrupt JSON.
section() {
  local name="$1" rc
  shift
  emit "ATALA-ART-BEGIN ${name}"
  rc=0
  "$@" >/run/atala-art-section.out 2>/tmp/section.err || rc=$?
  append_out /run/atala-art-section.out
  emit "ATALA-ART-END-SECTION ${name} rc=${rc}"
  if [ -s /tmp/section.err ]; then
    emit "ATALA-ART-BEGIN ${name}.stderr"
    append_out /tmp/section.err
    emit "ATALA-ART-END-SECTION ${name}.stderr rc=0"
  fi
  return "${rc}"
}
# The collector and the CLI run as uid 1000 with no groups, no capabilities
# and no_new_privs, as in test-sensor-vm.sh e2e mode.
as_cli() {
  HOME=/home/atala XDG_RUNTIME_DIR=/run/user/1000 USER=atala LOGNAME=atala DBUS_SESSION_BUS_ADDRESS='' \
    setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs "$@"
}
# Non-root atomics run as the user with the user's groups and without
# no_new_privs, so set-id helpers such as crontab behave normally.
as_user() {
  HOME=/home/atala USER=atala LOGNAME=atala SHELL=/bin/bash \
    setpriv --reuid=atala --regid=atala --init-groups "$@"
}
# as_atomic <command...>: the atomic's identity from plan.env.
as_atomic() {
  if [ "${ART_ROOT}" = 1 ]; then
    (cd /root && HOME=/root "$@")
  else
    (cd /home/atala && as_user "$@")
  fi
}

mkdir -p /run/user/1000
chown 1000:1000 /run/user/1000
chmod 700 /run/user/1000

{
  echo "ATALA-ART-BEGIN meta"
  echo "guid=${ART_GUID} technique=${ART_TECHNIQUE} role=${ART_ROLE} root=${ART_ROOT} sources=${ART_SOURCES} budget=${budget}"
  echo "kernel=$(uname -r) virt=$(systemd-detect-virt) cli_uid=1000"
  echo "ATALA-ART-END-SECTION meta rc=0"
} >>"${out}"

# --- Test network ------------------------------------------------------------
ip address add "${test_addr}/32" dev lo
[ "$(ls /sys/class/net)" = lo ] || refuse "a network interface other than lo exists"
[ -z "$(ip -4 route show table main)" ] || refuse "a route leaves the guest"
section test-net ip -brief address show dev lo || true

# --- Preparation (before the sensor: not part of the scenario) ---------------
if [ -f "${art}/prereq.sh" ]; then
  section prereq as_atomic "${art}/prereq.sh" || true
fi
# Started before the baseline so its listener is part of it and is never
# reported as new.
server=""
if [ -n "${ART_SERVE:-}" ]; then
  setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
    python3 -m http.server --bind "${test_addr}" --directory "${art}/${ART_SERVE}" 8000 \
    >/dev/null 2>&1 &
  server=$!
  for _ in $(seq 50); do
    if (exec 3<>"/dev/tcp/${test_addr}/8000") 2>/dev/null; then break; fi
    sleep 0.1
  done
fi
section baseline-snapshot as_cli atala inventory snapshot --baseline || true
section baseline-reconcile as_cli atala reconcile || true

# --- Collection --------------------------------------------------------------
sock=/run/user/1000/atala/sensor.sock
as_cli atala events collect --sensor-uid 0 --duration $((budget + 14)) \
  >/tmp/collect.out 2>/tmp/collect.err &
collector=$!
for _ in $(seq 50); do
  if [ -S "${sock}" ]; then break; fi
  sleep 0.1
done
atala-sensor run --socket "${sock}" --collector-uid 1000 \
  --sources "${ART_SOURCES}" --duration $((budget + 6)) --user nobody 2>/dev/ttyS0 &
sensor=$!
sleep 3

# --- The atomic --------------------------------------------------------------
emit "ATALA-ART-BEGIN attack"
attack_rc=0
as_atomic timeout --kill-after=5 "$((budget - 2))" "${art}/attack.sh" >/run/atala-art-attack.out 2>&1 || attack_rc=$?
append_out /run/atala-art-attack.out
emit "ATALA-ART-END-SECTION attack rc=${attack_rc}"

sensor_rc=0
wait "${sensor}" || sensor_rc=$?
collector_rc=0
wait "${collector}" || collector_rc=$?
if [ -n "${server}" ]; then kill "${server}" 2>/dev/null || true; fi
{
  echo "ATALA-ART-BEGIN collect"
  cat /tmp/collect.out /tmp/collect.err
  echo "sensor_rc=${sensor_rc} collector_rc=${collector_rc}"
  echo "ATALA-ART-END-SECTION collect rc=$((sensor_rc | collector_rc))"
} >>"${out}" 2>&1

# --- After -------------------------------------------------------------------
section reconcile as_cli atala reconcile || true
section snapshot as_cli atala inventory snapshot || true
section detect as_cli atala detect --json || true
section alerts as_cli atala alerts --json || true
section changes as_cli atala changes --json || true
section sessions as_cli atala events sessions --json || true
section events as_cli atala events --limit 5000 --json || true

emit "ATALA-ART-END rc=0 attack_rc=${attack_rc}"
