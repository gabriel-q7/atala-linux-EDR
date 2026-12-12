#!/usr/bin/env bash
#
# Checks of the systemd units in deployments/systemd/ (Phase 7, ADR 0012).
#
#   1. Every unit passes `systemd-analyze verify`.
#   2. Exposure scores from `systemd-analyze security --offline=yes` stay at
#      or below the reviewed thresholds.
#   3. Policy: the sensor's capability set is exactly the reviewed one, it
#      has no network, and it does not set NoNewPrivileges= (systemd then
#      withholds CAP_SETUID and the drop to nobody fails); the sensor sets
#      no_new_privs itself after the drop. Every user unit sets
#      NoNewPrivileges=, and every unit a system call filter. User units
#      never name a User=.
#   4. Smoke test (unless --no-smoke): the collector, reconcile, snapshot and
#      config commands run in transient `systemd-run --user` units with the
#      hardening directives copied from the unit files, in a throwaway home,
#      and synthetic sensor events reach the database.
#
# Unprivileged: nothing is installed, enabled or loaded into the kernel. The
# sensor unit cannot be started without root, so only checks 1-3 cover it.
# Prints TAP.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: check-units.sh [--no-smoke] [--help]

Verify the systemd units in deployments/systemd/, check their exposure
scores and hardening policy, and run the user units' commands under the same
hardening in transient user units. Prints TAP.

Options:
  --no-smoke  Skip the transient-unit smoke test (no systemd user manager).
  -h, --help  Show this help.

Exit codes:
  0  All checks passed (some may be SKIPPED).
  1  At least one check failed.
  2  Invalid arguments.
EOF
}

smoke=1
while (($# > 0)); do
  case "$1" in
    --no-smoke) smoke=0 ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

# Reviewed exposure thresholds (systemd-analyze security, 0 = best, 10 = worst).
# The sensor runs as root with five capabilities until it drops privileges;
# the user units can only use seccomp-based directives (no mount namespaces
# in a user manager), which systemd scores as MEDIUM.
readonly SENSOR_MAX_EXPOSURE="2.5"
readonly USER_MAX_EXPOSURE="6.5"
readonly SENSOR_CAPS="CAP_BPF CAP_DAC_OVERRIDE CAP_PERFMON CAP_SETGID CAP_SETUID"
# Directives copied from a user unit into the transient smoke-test units.
readonly HARDENING_KEYS="NoNewPrivileges|RestrictAddressFamilies|RestrictNamespaces|LockPersonality|MemoryDenyWriteExecute|RestrictRealtime|SystemCallArchitectures|SystemCallFilter|SystemCallErrorNumber|UMask"

units_dir="${ATALA_ROOT}/deployments/systemd"
sensor_unit="${units_dir}/atala-sensor@.service"
user_units=("${units_dir}"/user/*.service "${units_dir}"/user/*.timer)

n=0
failed=0
ok() {
  n=$((n + 1))
  printf 'ok %d - %s\n' "${n}" "$1"
}
not_ok() {
  n=$((n + 1))
  failed=1
  printf 'not ok %d - %s\n' "${n}" "$1"
  [[ -z "${2:-}" ]] || printf '#   %s\n' "${2//$'\n'/$'\n'#   }"
}
skip() {
  n=$((n + 1))
  printf 'ok %d - %s # SKIP %s\n' "${n}" "$1" "$2"
}

# value <file> <key> : the last value of KEY= in FILE.
value() { sed -nE "s/^$2=(.*)$/\1/p" "$1" | tail -n 1; }

work="$(mktemp -d)"
collector_pid=""
# shellcheck disable=SC2317 # called by the EXIT trap
cleanup() {
  [[ -z "${collector_pid}" ]] || kill "${collector_pid}" 2>/dev/null || true
  rm -rf -- "${work}"
}
trap cleanup EXIT

# --- 3. policy (needs nothing but the files) -----------------------------------

caps="$(value "${sensor_unit}" CapabilityBoundingSet | tr ' ' '\n' | sort | xargs)"
if [[ "${caps}" == "${SENSOR_CAPS}" ]]; then
  ok "sensor capability bounding set is the reviewed one (${caps})"
else
  not_ok "sensor capability bounding set is the reviewed one" "found: ${caps:-none}; reviewed: ${SENSOR_CAPS}"
fi
problems=""
[[ "$(value "${sensor_unit}" AmbientCapabilities)" == "" ]] || problems+="AmbientCapabilities= is not empty"$'\n'
[[ "$(value "${sensor_unit}" PrivateNetwork)" == "yes" ]] || problems+="PrivateNetwork= is not yes"$'\n'
[[ "$(value "${sensor_unit}" RestrictAddressFamilies)" == "AF_UNIX" ]] || problems+="RestrictAddressFamilies= is not AF_UNIX"$'\n'
[[ "$(value "${sensor_unit}" ProtectSystem)" == "strict" ]] || problems+="ProtectSystem= is not strict"$'\n'
grep -q -- '--collector-uid %i' "${sensor_unit}" || problems+="ExecStart= does not pin the collector UID to the instance"$'\n'
# NoNewPrivileges=yes makes systemd start the root service without
# CAP_SETUID in its permitted set: the drop to nobody fails (systemd 262).
[[ -z "$(value "${sensor_unit}" NoNewPrivileges)" ]] || problems+="NoNewPrivileges= is set: the sensor cannot drop to nobody"$'\n'
# ...so the sensor must set no_new_privs itself, after setuid.
awk '/^fn drop_privileges/,/^}/' "${ATALA_ROOT}/sensor/rust/src/run.rs" |
  awk '/setuid\(u\.uid\)/ { s = 1 } s && /set_no_new_privs\(true\)/ { found = 1 } END { exit !found }' ||
  problems+="sensor/rust/src/run.rs: drop_privileges does not set no_new_privs after setuid"$'\n'
if [[ -z "${problems}" ]]; then
  ok "sensor has no network, no ambient capabilities, a read-only system, a pinned collector UID, and sets no_new_privs itself"
else
  not_ok "sensor has no network, no ambient capabilities, a read-only system, a pinned collector UID, and sets no_new_privs itself" "${problems}"
fi
problems=""
for u in "${sensor_unit}" "${units_dir}"/user/*.service; do
  [[ "${u}" == "${sensor_unit}" || "$(value "${u}" NoNewPrivileges)" == "yes" ]] ||
    problems+="${u##*/}: NoNewPrivileges= is not yes"$'\n'
  [[ -n "$(value "${u}" SystemCallFilter)" ]] || problems+="${u##*/}: no SystemCallFilter="$'\n'
  [[ "$(value "${u}" UMask)" == "0077" ]] || problems+="${u##*/}: UMask= is not 0077"$'\n'
done
for u in "${units_dir}"/user/*.service; do
  [[ -z "$(value "${u}" User)" ]] || problems+="${u##*/}: a user unit names User="$'\n'
  [[ "$(value "${u}" RestrictAddressFamilies)" == "AF_UNIX" ]] || problems+="${u##*/}: RestrictAddressFamilies= is not AF_UNIX"$'\n'
done
if [[ -z "${problems}" ]]; then
  ok "every service sets a system call filter and UMask=0077; user units set NoNewPrivileges= and have no User= and no network"
else
  not_ok "every service sets a system call filter and UMask=0077; user units set NoNewPrivileges= and have no User= and no network" "${problems}"
fi

# --- 1 and 2. systemd-analyze ----------------------------------------------------

if ! have systemd-analyze; then
  skip "units pass systemd-analyze verify" "systemd-analyze not found"
  skip "exposure scores within the reviewed thresholds" "systemd-analyze not found"
else
  # verify checks that ExecStart= binaries exist: point them at a build.
  if (cd "${ATALA_ROOT}" && cargo build --quiet --locked -p atala -p atala-sensor -p atala-loadgen) >"${work}/build.log" 2>&1; then
    bin="${ATALA_ROOT}/target/debug"
    mkdir -p "${work}/system" "${work}/user"
    sed "s#/usr/bin/#${bin}/#g" "${sensor_unit}" >"${work}/system/atala-sensor@1000.service"
    for u in "${user_units[@]}"; do
      sed "s#/usr/bin/#${bin}/#g" "${u}" >"${work}/user/${u##*/}"
    done
    out=""
    out+="$(systemd-analyze verify "${work}/system/atala-sensor@1000.service" 2>&1)" || out+=$'\n(exit status not 0)'
    out+="$(systemd-analyze --user verify "${work}"/user/* 2>&1)" || out+=$'\n(exit status not 0)'
    if [[ -z "${out}" ]]; then
      ok "units pass systemd-analyze verify ($((1 + ${#user_units[@]})) files)"
    else
      not_ok "units pass systemd-analyze verify" "${out}"
    fi

    # exposure <scope-flag-or-empty> <file>
    exposure() {
      local args=(security --offline=yes "$2")
      [[ -z "$1" ]] || args=("$1" "${args[@]}")
      systemd-analyze "${args[@]}" 2>/dev/null |
        sed -nE 's/.*Overall exposure level for [^:]*: ([0-9.]+).*/\1/p'
    }
    scores=""
    problems=""
    s="$(exposure "" "${work}/system/atala-sensor@1000.service")"
    scores+="atala-sensor@ ${s:-?}"
    awk -v s="${s:-99}" -v m="${SENSOR_MAX_EXPOSURE}" 'BEGIN { exit !(s <= m) }' ||
      problems+="atala-sensor@.service: ${s:-unknown} > ${SENSOR_MAX_EXPOSURE}"$'\n'
    for u in "${work}"/user/*.service; do
      s="$(exposure --user "${u}")"
      scores+=", ${u##*/} ${s:-?}"
      awk -v s="${s:-99}" -v m="${USER_MAX_EXPOSURE}" 'BEGIN { exit !(s <= m) }' ||
        problems+="${u##*/}: ${s:-unknown} > ${USER_MAX_EXPOSURE}"$'\n'
    done
    if [[ -z "${problems}" ]]; then
      ok "exposure scores within the reviewed thresholds (${scores})"
    else
      not_ok "exposure scores within the reviewed thresholds (${scores})" "${problems}"
    fi
  else
    not_ok "units pass systemd-analyze verify" "cargo build failed: $(tail -n 5 "${work}/build.log")"
    skip "exposure scores within the reviewed thresholds" "no build"
    smoke=0
  fi
fi

# --- 4. smoke test in transient user units ----------------------------------------

smoke_name="user-unit commands run under the units' hardening and store synthetic events"
if ((smoke == 0)); then
  skip "${smoke_name}" "disabled or no build"
elif ! have systemd-run || ! have jq || ! systemctl --user show-environment >/dev/null 2>&1; then
  skip "${smoke_name}" "needs systemd-run, jq and a systemd user manager"
else
  bin="${ATALA_ROOT}/target/debug"
  home="${work}/home"
  runtime="${work}/run"
  mkdir -p "${home}" "${runtime}"
  chmod 0700 "${runtime}"
  props=()
  while IFS= read -r line; do
    props+=(-p "${line}")
  done < <(grep -E "^(${HARDENING_KEYS})=" "${units_dir}/user/atala-collector.service")
  envs=(-E "HOME=${home}" -E "XDG_RUNTIME_DIR=${runtime}" -E "XDG_CONFIG_HOME=${home}/.config"
    -E "XDG_STATE_HOME=${home}/.local/state")
  # hardened <command...> : run one atala command in a transient user unit.
  hardened() {
    timeout 120 systemd-run --user --quiet --wait --pipe --collect "${props[@]}" "${envs[@]}" "${bin}/atala" "$@"
  }
  problems=""
  for c in "config init" "config validate" "inventory snapshot" "reconcile"; do
    # shellcheck disable=SC2086 # split the command words
    hardened ${c} >"${work}/smoke.log" 2>&1 || problems+="atala ${c}: $(tail -n 3 "${work}/smoke.log")"$'\n'
  done
  # The collector accepts the synthetic sensor (this user, not root).
  hardened events collect --sensor-uid "$(id -u)" --duration 20 >"${work}/collect.log" 2>&1 &
  collector_pid=$!
  socket="${runtime}/atala/sensor.sock"
  for _ in $(seq 1 100); do
    [[ -S "${socket}" ]] && break
    sleep 0.1
  done
  sent=0
  if [[ -S "${socket}" ]]; then
    gen="$("${bin}/atala-loadgen" --socket "${socket}" --events 500 2>>"${work}/smoke.log")" ||
      problems+="atala-loadgen failed: $(tail -n 3 "${work}/smoke.log")"$'\n'
    sent="$(jq -r '.events_sent // 0' <<<"${gen:-{\}}" 2>/dev/null || echo 0)"
  else
    problems+="collector socket did not appear: $(tail -n 3 "${work}/collect.log")"$'\n'
  fi
  wait "${collector_pid}" || problems+="atala events collect: $(tail -n 3 "${work}/collect.log")"$'\n'
  collector_pid=""
  stored="$(hardened events sessions --json 2>/dev/null | jq '[.[].counters.events_stored // 0] | add // 0' 2>/dev/null || echo 0)"
  [[ "${sent}" == "500" && "${stored}" == "500" ]] || problems+="sent ${sent}, stored ${stored} (want 500 and 500)"$'\n'
  if [[ -z "${problems}" ]]; then
    ok "${smoke_name} (sent ${sent}, stored ${stored})"
  else
    not_ok "${smoke_name}" "${problems}"
  fi
fi

printf '1..%d\n' "${n}"
exit "${failed}"
