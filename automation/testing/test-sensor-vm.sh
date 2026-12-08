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
#   storm  Phase 6 event-loss test: an idle sensor run (CPU and memory with
#          nothing to report), then two sensor runs (default buffers, then
#          the smallest ring buffer and queue) while the guest runs
#          /bin/true in a tight loop. Checks that every kernel record was
#          read or counted as a ring drop, that every emitted event was
#          written, that lost execs are covered by the drop counters, and
#          records the sensor's CPU time and peak RSS.
#   e2e    The whole pipeline in the guest: `atala events collect` runs as an
#          unprivileged user (uid 1000), the sensor connects to its socket as
#          root and drops to nobody, the guest runs benign activity including
#          a program copied to /tmp, then `atala detect` and `atala alerts`
#          run as that user. Checks the session, counters, events and the
#          expected alert.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: test-sensor-vm.sh [options]

Options:
  --mode MODE      probe, run, storm, or auto (default): run if the sensor
                   binary has an embedded eBPF object, otherwise probe.
  --execs N        storm mode: /bin/true executions per sensor run
                   (default: 3000).
  --atala PATH     e2e mode: atala binary (default: atala next to the sensor
                   binary).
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
execs=3000
atala_bin=""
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
    --execs)
      execs="${2:-}"
      shift
      ;;
    --atala)
      atala_bin="${2:-}"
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

case "${mode}" in auto | probe | run | storm | e2e) ;; *) usage_error "--mode must be auto, probe, run, storm or e2e" ;; esac
if [[ ! "${execs}" =~ ^[0-9]+$ ]] || ((execs < 100 || execs > 100000)); then
  usage_error "--execs must be a number between 100 and 100000"
fi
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
if [[ "${mode}" == "run" || "${mode}" == "storm" || "${mode}" == "e2e" ]] && ! "${sensor}" version | grep -q 'eBPF object: embedded'; then
  die "${EXIT_FAILURE}" "--mode ${mode} needs an atala-sensor built with 'make sensor'"
fi
# An idle run of 20 s, two storm runs of 30 s each, plus boot.
if [[ "${mode}" == "storm" ]] && ((timeout_s < 180)); then
  timeout_s=180
fi

if [[ "${mode}" == "e2e" ]]; then
  atala_bin="${atala_bin:-$(dirname "${sensor}")/atala}"
  [[ -x "${atala_bin}" ]] || die "${EXIT_FAILURE}" "atala binary not found: ${atala_bin} (build it, or use --atala PATH)"
  require_cmd setpriv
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
if [[ "${mode}" == "e2e" ]]; then
  # setpriv runs the collector and CLI as uid 1000; the others prepare its
  # home and runtime directory.
  for tool in setpriv mkdir chmod chown; do
    path="$(type -P "${tool}")" || die "${EXIT_MISSING_DEP}" "Required command not found: ${tool}"
    copy_with_libs "${path}"
  done
  copy_with_libs "${atala_bin}"
  [[ "$(basename "${atala_bin}")" == "atala" ]] || mv "${root}/bin/$(basename "${atala_bin}")" "${root}/bin/atala"
fi
if [[ "$(basename "${sensor}")" != "atala-sensor" ]]; then
  mv "${root}/bin/$(basename "${sensor}")" "${root}/bin/atala-sensor"
fi

printf 'root:x:0:0:root:/:/bin/bash\nnobody:x:65534:65534:nobody:/:/bin/false\natala:x:1000:1000:atala:/home/atala:/bin/bash\n' >"${root}/etc/passwd"
printf 'root:x:0:\nnobody:x:65534:\natala:x:1000:\n' >"${root}/etc/group"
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
execs=3000
for word in $(cat /proc/cmdline); do
  case "${word}" in
    atala.mode=*) mode="${word#atala.mode=}" ;;
    atala.execs=*) execs="${word#atala.execs=}" ;;
  esac
done
uptime_cs() { local u; read -r u _ </proc/uptime; u="${u/./}"; echo "$((10#${u}))"; }
echo "ATALA-VM-BEGIN mode=${mode}" >"${out}"
if [ "${mode}" = storm ]; then
  rc=0
  # Idle: the sensor attached for 20 s while the guest does nothing.
  start="$(uptime_cs)"
  /bin/atala-sensor run --stdout --sources process_exec,process_exit \
    --duration 20 --user nobody >/tmp/idle.jsonl 2>/dev/ttyS0 &
  sensor=$!
  sleep 18
  read -r stat <"/proc/${sensor}/stat"
  rest="${stat##*) }"
  set -- ${rest}
  ticks=$((${12} + ${13}))
  hwm=0
  while read -r key value _; do
    [ "${key}" = "VmHWM:" ] && hwm="${value}"
  done <"/proc/${sensor}/status"
  sample="$(uptime_cs)"
  wait "${sensor}" || rc=1
  echo "ATALA-IDLE-RESULT cpu_ticks=${ticks} cpu_wall_cs=$((sample - start)) peak_rss_kb=${hwm}" >"${out}"
  for cfg in 1024:8192 4:64; do
    ring="${cfg%%:*}"
    queue="${cfg##*:}"
    log="/tmp/storm-${ring}.jsonl"
    start="$(uptime_cs)"
    /bin/atala-sensor run --stdout --sources process_exec,process_exit \
      --ring-buffer-kib "${ring}" --queue "${queue}" --duration 30 --user nobody \
      >"${log}" 2>/dev/ttyS0 &
    sensor=$!
    sleep 3
    loop_start="$(uptime_cs)"
    i=0
    while [ "${i}" -lt "${execs}" ]; do
      /bin/true
      i=$((i + 1))
    done
    loop_end="$(uptime_cs)"
    # CPU time and peak memory while the sensor is still running.
    read -r stat <"/proc/${sensor}/stat"
    rest="${stat##*) }"
    set -- ${rest}
    ticks=$((${12} + ${13}))
    hwm=0
    while read -r key value _; do
      [ "${key}" = "VmHWM:" ] && hwm="${value}"
    done <"/proc/${sensor}/status"
    sample="$(uptime_cs)"
    wait "${sensor}" || rc=1
    events=0
    exec_true=0
    stats=""
    while IFS= read -r line; do
      case "${line}" in
        '{"type":"event"'*)
          events=$((events + 1))
          case "${line}" in *'"path":"/bin/true"'*) exec_true=$((exec_true + 1)) ;; esac
          ;;
        '{"type":"stats"'*) stats="${line}" ;;
      esac
    done <"${log}"
    echo "ATALA-STORM-RESULT ring_kib=${ring} queue=${queue} execs=${execs} events=${events} exec_true=${exec_true} loop_cs=$((loop_end - loop_start)) cpu_ticks=${ticks} cpu_wall_cs=$((sample - start)) clk_tck=100 peak_rss_kb=${hwm}" >"${out}"
    echo "ATALA-STORM-STATS ring_kib=${ring} ${stats}" >"${out}"
    : >"${log}"
  done
elif [ "${mode}" = e2e ]; then
  rc=0
  mkdir -p /home/atala /run/user/1000
  chown 1000:1000 /home/atala /run/user/1000
  chmod 700 /home/atala /run/user/1000
  # Unprivileged user: no groups, no capabilities (setuid from root clears
  # them), no_new_privs.
  as_user() {
    HOME=/home/atala XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS= \
      setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs "$@"
  }
  sock=/run/user/1000/atala/sensor.sock
  as_user /bin/atala events collect --sensor-uid 0 --duration 16 \
    >/tmp/collect.out 2>/tmp/collect.err &
  collector=$!
  i=0
  while [ ! -S "${sock}" ] && [ "${i}" -lt 50 ]; do
    sleep 0.1
    i=$((i + 1))
  done
  # $collector is the subshell running as_user; report the atala process.
  for dir in /proc/[0-9]*; do
    read -r comm <"${dir}/comm" 2>/dev/null || continue
    [ "${comm}" = atala ] || continue
    while read -r key value _; do
      [ "${key}" = "Uid:" ] && echo "ATALA-E2E-COLLECTOR-UID ${value}" >"${out}"
    done <"${dir}/status"
  done
  /bin/atala-sensor run --socket "${sock}" --collector-uid 1000 \
    --sources process_exec,process_exit,network --duration 10 --user nobody 2>/dev/ttyS0 &
  sensor=$!
  sleep 3
  /bin/true
  # Benign stand-in for a dropped payload: a copy of true run from /tmp,
  # once as root and once as the user.
  cat /bin/true >/tmp/payload
  chmod 755 /tmp/payload
  /tmp/payload
  as_user /tmp/payload
  /bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2>/dev/null
  wait "${sensor}" || rc=1
  wait "${collector}" || rc=1
  {
    echo "ATALA-E2E-BEGIN collect"
    cat /tmp/collect.out /tmp/collect.err
    echo "ATALA-E2E-END collect"
    echo "ATALA-E2E-BEGIN sessions"
    as_user /bin/atala events sessions --json || rc=1
    echo "ATALA-E2E-END sessions"
    echo "ATALA-E2E-BEGIN events"
    as_user /bin/atala events --limit 1000 --json || rc=1
    echo "ATALA-E2E-END events"
    echo "ATALA-E2E-BEGIN detect"
    as_user /bin/atala detect --json || rc=1
    echo "ATALA-E2E-END detect"
    echo "ATALA-E2E-BEGIN alerts"
    as_user /bin/atala alerts --json || rc=1
    echo "ATALA-E2E-END alerts"
  } >"${out}" 2>/dev/ttyS0
elif [ "${mode}" = run ]; then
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
  -append "console=ttyS0 quiet loglevel=3 panic=-1 rdinit=/init atala.mode=${mode} atala.execs=${execs}" \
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
elif [[ "${mode}" == "e2e" ]]; then
  require_cmd jq
  # section <name>: text between the ATALA-E2E markers, without CRs.
  section() { tr -d '\r' <"${output}" | sed -n "/^ATALA-E2E-BEGIN $1\$/,/^ATALA-E2E-END $1\$/p" | sed '1d;$d'; }
  section_matches() { section "$1" | jq -e "$2"; }
  collector_unprivileged() { tr -d '\r' <"${output}" | grep -qE '^ATALA-E2E-COLLECTOR-UID 1000$'; }
  check "collector ran as uid 1000" collector_unprivileged
  check "one sensor session from uid 0 with three sources" section_matches sessions \
    'length == 1 and .[0].peer_uid == 0 and (.[0].sources | length == 3)'
  check "session ended by the sensor" section_matches sessions '.[0].end_reason | startswith("sensor stopped")'
  check "events stored, nothing rejected or dropped" section_matches sessions \
    '.[0].counters | .events_stored > 0 and .rejected == 0 and .collector_drops == 0 and .storage_drops == 0'
  check "no ring or queue drops reported by the sensor" section_matches sessions \
    '.[0].sensor | .ring_drops == 0 and .queue_drops == 0 and .decode_errors == 0'
  check "exec of /tmp/payload by root and by uid 1000 stored" section_matches events \
    '[.[] | select(.data.kind == "process_exec" and .data.path == "/tmp/payload") | .process.uid] | (index(0) != null and index(1000) != null)'
  check "exec of /bin/true stored" section_matches events 'any(.[]; .data.kind == "process_exec" and .data.path == "/bin/true")'
  check "TCP connect to port 9 stored" section_matches events 'any(.[]; .data.kind == "net_connect" and .data.remote_port == 9)'
  check "process_exit stored" section_matches events 'any(.[]; .data.kind == "process_exit")'
  check "privileges dropped to nobody" grep -q 'running as uid 65534' "${console}"
  check "atala detect raised process.exec-from-temp on /tmp/payload" section_matches detect \
    'any(.alerts[]; .rule_id == "process.exec-from-temp" and .subject == "/tmp/payload")'
  check "atala alerts lists it" section_matches alerts \
    'any(.[]; .rule_id == "process.exec-from-temp" and .subject == "/tmp/payload")'
  if section sessions | jq -e 'length == 1' >/dev/null 2>&1; then
    section sessions | jq -c '.[0] | {events_received: .counters.events_received, events_stored: .counters.events_stored,
      sensor_records: .sensor.records_read, end_reason}' | sed 's/^/e2e_session=/' >>"${summary}"
    section detect | jq -c '[.alerts[] | {rule_id, subject}]' 2>/dev/null | sed 's/^/e2e_alerts=/' >>"${summary}" || true
  fi
elif [[ "${mode}" == "storm" ]]; then
  require_cmd jq
  # storm_value <ring_kib> <key> : value from the ATALA-STORM-RESULT line.
  storm_value() {
    grep "^ATALA-STORM-RESULT ring_kib=$1 " "${output}" | tr -d '\r' | tr ' ' '\n' | sed -n "s/^$2=//p"
  }
  storm_stats() { grep "^ATALA-STORM-STATS ring_kib=$1 " "${output}" | sed 's/^[^{]*//'; }
  # every_record_accounted <ring>: records read + ring drops >= 3 records
  # (fork, exec, exit) per /bin/true.
  every_record_accounted() {
    storm_stats "$1" | jq -e --argjson n "${execs}" '.body.records_read + .body.ring_drops >= 3 * $n'
  }
  # every_event_written <ring>: event lines == events_sent.
  every_event_written() {
    [[ "$(storm_value "$1" events)" == "$(storm_stats "$1" | jq '.body.events_sent')" ]]
  }
  # losses_explained <ring>: /bin/true execs not seen <= counted drops.
  losses_explained() {
    storm_stats "$1" | jq -e --argjson n "${execs}" --argjson seen "$(storm_value "$1" exec_true)" \
      '($n - $seen) <= (.body.ring_drops + .body.queue_drops)'
  }
  drops_counted() { storm_stats "$1" | jq -e '.body.ring_drops + .body.queue_drops > 0'; }
  loop_within_run() { (($(storm_value "$1" loop_cs) < 2500)); }
  rss_below_target() { (($(storm_value "$1" peak_rss_kb) < 100 * 1024)); }
  for ring in 1024 4; do
    check "storm ring=${ring}: result recorded" grep -q "^ATALA-STORM-RESULT ring_kib=${ring} " "${output}"
    check "storm ring=${ring}: exec loop finished while the sensor ran" loop_within_run "${ring}"
    check "storm ring=${ring}: every kernel record read or counted as a ring drop" every_record_accounted "${ring}"
    check "storm ring=${ring}: every emitted event written" every_event_written "${ring}"
    check "storm ring=${ring}: missing execs covered by drop counters" losses_explained "${ring}"
    check "storm ring=${ring}: sensor peak RSS below 100 MB" rss_below_target "${ring}"
    if [[ -n "$(storm_stats "${ring}")" ]]; then
      jq -c --argjson n "${execs}" --argjson seen "$(storm_value "${ring}" exec_true)" \
        --argjson ticks "$(storm_value "${ring}" cpu_ticks)" --argjson wall "$(storm_value "${ring}" cpu_wall_cs)" \
        --argjson loop "$(storm_value "${ring}" loop_cs)" --argjson rss "$(storm_value "${ring}" peak_rss_kb)" \
        --argjson ring "${ring}" --arg queue "$(storm_value "${ring}" queue)" \
        '{ring_kib: $ring, queue: ($queue | tonumber), execs: $n, exec_seen: $seen,
          exec_loss_percent: (($n - $seen) / $n * 10000 | round / 100),
          exec_rate_per_s: (if $loop > 0 then ($n / $loop * 100 | round) else null end),
          records_read: .body.records_read, ring_drops: .body.ring_drops, queue_drops: .body.queue_drops,
          decode_errors: .body.decode_errors, events_sent: .body.events_sent,
          sensor_cpu_percent_one_core: (if $wall > 0 then ($ticks / $wall * 100 * 100 | round / 100) else null end),
          sensor_peak_rss_mb: ($rss / 1024 * 10 | round / 10)}' <<<"$(storm_stats "${ring}")" |
        sed 's/^/storm=/' >>"${summary}"
    fi
  done
  check "storm: drops counted under the smallest buffers" drops_counted 4
  idle_value() { grep '^ATALA-IDLE-RESULT ' "${output}" | tr -d '\r' | tr ' ' '\n' | sed -n "s/^$1=//p"; }
  # Target from docs/06 (sensor and daemon together < 1% of one CPU).
  idle_cpu_below_target() { (($(idle_value cpu_ticks) * 100 < $(idle_value cpu_wall_cs))); }
  check "idle: sensor result recorded" grep -q '^ATALA-IDLE-RESULT ' "${output}"
  check "idle: sensor CPU below 1% of one CPU" idle_cpu_below_target
  if grep -q '^ATALA-IDLE-RESULT ' "${output}"; then
    jq -nc --argjson ticks "$(idle_value cpu_ticks)" --argjson wall "$(idle_value cpu_wall_cs)" \
      --argjson rss "$(idle_value peak_rss_kb)" \
      '{duration_s: ($wall / 100), sensor_cpu_percent_one_core: (if $wall > 0 then ($ticks / $wall * 100 * 100 | round / 100) else null end),
        sensor_peak_rss_mb: ($rss / 1024 * 10 | round / 10)}' | sed 's/^/idle=/' >>"${summary}"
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
