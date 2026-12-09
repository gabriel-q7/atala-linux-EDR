#!/usr/bin/env bash
#
# Install, uninstall or inspect Atala Linux (per-user deployment, ADR 0012).
#
# Installs the `atala` CLI and `atala-sensor`, the system unit
# atala-sensor@.service (one instance per monitored user, named by UID), the
# user units atala-collector.service, atala-reconcile.service and
# atala-snapshot.timer, an example configuration and the operations guide.
#
# Standalone: needs only bash and coreutils (systemctl to enable units). Every
# change is printed first; --dry-run prints and changes nothing. With
# --destdir it stages files for a package and never calls systemctl.
#
# See docs/11-installation-and-operations.md.

set -Eeuo pipefail

readonly EXIT_OK=0 EXIT_FAILURE=1 EXIT_USAGE=2
SRC_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly SRC_ROOT
readonly USER_UNITS=(atala-collector.service atala-reconcile.service atala-snapshot.service atala-snapshot.timer)
# Units enabled in the user's manager (atala-snapshot.service runs from its timer).
readonly USER_ENABLE=(atala-collector.service atala-reconcile.service atala-snapshot.timer)
readonly SENSOR_ENV="/etc/atala/sensor.env"

usage() {
  cat <<'EOF'
Usage: install.sh install   [--user NAME] [--prefix DIR] [--destdir DIR]
                            [--bin-dir DIR | --build] [--no-enable] [--dry-run]
       install.sh uninstall [--user NAME] [--prefix DIR] [--purge-data --yes] [--dry-run]
       install.sh status    [--user NAME] [--prefix DIR]

Commands:
  install    Copy binaries, units and documentation; then (unless --no-enable
             or --destdir) enable the user units for NAME and the sensor
             instance atala-sensor@<UID of NAME>.service.
  uninstall  Stop and disable the units, then remove the files listed in the
             install manifest. /etc/atala/sensor.env and every user's data
             are kept unless --purge-data --yes.
  status     Show installed files and unit states.

Options:
  --user NAME     User whose activity is collected (default: $SUDO_USER).
  --prefix DIR    Installation prefix (default: /usr/local). Units go to
                  /usr/lib/systemd for /usr, else /etc/systemd.
  --destdir DIR   Stage under DIR (for packages): no systemctl, no root needed.
  --bin-dir DIR   Directory holding built atala and atala-sensor
                  (default: target/release next to this script).
  --build         Build them first (cargo --release; the sensor's eBPF object
                  needs automation/development/build-sensor.sh --release).
  --no-enable     Install files only.
  --purge-data    With uninstall: also remove /etc/atala/sensor.env and NAME's
                  configuration and database (needs --yes and --user).
  --yes           Confirm --purge-data.
  --dry-run       Print every change; change nothing.
  -h, --help      Show this help.

Exit codes:
  0  Success.
  1  Failure (nothing is rolled back; re-running install is safe).
  2  Invalid arguments.
EOF
}

say() { printf 'install.sh: %s\n' "$*" >&2; }
die() {
  say "error: $2"
  exit "$1"
}

# act <command> [args...] : print the change; run it unless --dry-run.
act() {
  printf '  %s' "${dry:+[dry-run] }" >&2
  printf '%q ' "$@" >&2
  printf '\n' >&2
  [[ -n "${dry}" ]] || "$@"
}

command=""
user="${SUDO_USER:-}"
prefix="/usr/local"
destdir=""
bin_dir=""
build=0
enable=1
purge=0
yes=0
dry=""
while (($# > 0)); do
  case "$1" in
    install | uninstall | status)
      [[ -z "${command}" ]] || die "${EXIT_USAGE}" "only one command"
      command="$1"
      ;;
    --user | --prefix | --destdir | --bin-dir)
      [[ $# -ge 2 && -n "$2" ]] || die "${EXIT_USAGE}" "$1 requires a value"
      case "$1" in
        --user) user="$2" ;;
        --prefix) prefix="$2" ;;
        --destdir) destdir="$2" ;;
        --bin-dir) bin_dir="$2" ;;
      esac
      shift
      ;;
    --build) build=1 ;;
    --no-enable) enable=0 ;;
    --purge-data) purge=1 ;;
    --yes) yes=1 ;;
    --dry-run) dry=1 ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) die "${EXIT_USAGE}" "unknown argument: $1 (see --help)" ;;
  esac
  shift
done
[[ -n "${command}" ]] || {
  usage >&2
  exit "${EXIT_USAGE}"
}
[[ "${prefix}" == /* ]] || die "${EXIT_USAGE}" "--prefix must be an absolute path"
prefix="${prefix%/}"
[[ -z "${destdir}" || "${destdir}" == /* ]] || die "${EXIT_USAGE}" "--destdir must be an absolute path"
destdir="${destdir%/}"
[[ -z "${destdir}" ]] || enable=0
[[ "${user}" =~ ^[a-z_][a-z0-9_.-]*[$]?$ || -z "${user}" ]] || die "${EXIT_USAGE}" "invalid user name: ${user}"
[[ "${purge}" == 0 || "${command}" == "uninstall" ]] || die "${EXIT_USAGE}" "--purge-data is only valid with uninstall"
((purge == 0 || yes == 1)) || die "${EXIT_USAGE}" "--purge-data removes data; add --yes to confirm"

# --- layout -----------------------------------------------------------------------

bindir="${prefix}/bin"
docdir="${prefix}/share/doc/atala"
datadir="${prefix}/share/atala"
if [[ "${prefix}" == "/usr" ]]; then
  sysunitdir="/usr/lib/systemd/system"
  userunitdir="/usr/lib/systemd/user"
else
  sysunitdir="/etc/systemd/system"
  userunitdir="/etc/systemd/user"
fi
manifest="${datadir}/install-manifest"

uid=""
if [[ -n "${user}" ]]; then
  uid="$(id -u -- "${user}" 2>/dev/null)" || die "${EXIT_USAGE}" "unknown user: ${user}"
  [[ "${uid}" != "0" ]] || die "${EXIT_USAGE}" "--user must not be root: the collector runs unprivileged"
fi

# systemctl for USER's manager.
user_systemctl() { act systemctl --user --machine="${user}@.host" "$@"; }

# --- install ------------------------------------------------------------------------

installed=()
work=""
cleanup() { [[ -z "${work}" ]] || rm -rf -- "${work}"; }
trap cleanup EXIT
# put <mode> <source> <target> : copy SOURCE to DESTDIR+TARGET with MODE.
put() {
  act install -D -m "$1" -- "$2" "${destdir}$3"
  installed+=("$3")
}

# unit_text <file> : the unit with paths rewritten to this prefix.
unit_text() {
  sed -e "s#/usr/bin/#${bindir}/#g" -e "s#/usr/share/doc/atala#${docdir}#g" "$1"
}

do_install() {
  if [[ -z "${bin_dir}" ]]; then
    bin_dir="${SRC_ROOT}/target/release"
    if ((build == 1)); then
      command -v cargo >/dev/null || die "${EXIT_FAILURE}" "cargo not found (needed by --build)"
      say "building atala and atala-sensor (release)"
      act cargo build --release --locked --manifest-path "${SRC_ROOT}/Cargo.toml" -p atala -p atala-sensor
    fi
  fi
  if [[ -z "${dry}" ]]; then
    for b in atala atala-sensor; do
      [[ -x "${bin_dir}/${b}" ]] || die "${EXIT_FAILURE}" "${bin_dir}/${b} not found (build it, or use --build or --bin-dir)"
    done
    if ! "${bin_dir}/atala-sensor" version 2>/dev/null | grep -q 'eBPF object: embedded'; then
      say "warning: ${bin_dir}/atala-sensor has no eBPF object; it will only run 'probe'"
      say "         (build it with automation/development/build-sensor.sh --release)"
    fi
  fi
  if [[ -z "${destdir}" && -z "${dry}" && ! -w "$(nearest_dir "${prefix}")" ]]; then
    die "${EXIT_FAILURE}" "cannot write to ${prefix}: run as root, or stage with --destdir"
  fi

  work="$(mktemp -d)"
  say "installing into ${destdir}${prefix} (units: ${sysunitdir}, ${userunitdir})"
  put 0755 "${bin_dir}/atala" "${bindir}/atala"
  put 0755 "${bin_dir}/atala-sensor" "${bindir}/atala-sensor"
  unit_text "${SRC_ROOT}/deployments/systemd/atala-sensor@.service" >"${work}/atala-sensor@.service"
  put 0644 "${work}/atala-sensor@.service" "${sysunitdir}/atala-sensor@.service"
  for u in "${USER_UNITS[@]}"; do
    unit_text "${SRC_ROOT}/deployments/systemd/user/${u}" >"${work}/${u}"
    put 0644 "${work}/${u}" "${userunitdir}/${u}"
  done
  put 0644 "${SRC_ROOT}/configs/atala.example.toml" "${docdir}/atala.example.toml"
  put 0644 "${SRC_ROOT}/docs/11-installation-and-operations.md" "${docdir}/operations.md"
  put 0644 "${SRC_ROOT}/README.md" "${docdir}/README.md"
  put 0644 "${SRC_ROOT}/LICENSE" "${prefix}/share/licenses/atala/LICENSE"

  # Local sensor settings: written once, never overwritten.
  if [[ -e "${destdir}${SENSOR_ENV}" ]]; then
    say "keeping existing ${destdir}${SENSOR_ENV}"
  else
    cat >"${work}/sensor.env" <<'EOF'
# Extra arguments for every atala-sensor@UID.service instance, e.g.
#   ATALA_SENSOR_ARGS=--sources process_exec,process_exit,network
# See `atala-sensor help`. Restart the instance after a change.
ATALA_SENSOR_ARGS=
EOF
    act install -D -m 0644 -- "${work}/sensor.env" "${destdir}${SENSOR_ENV}"
  fi

  printf '%s\n' "${installed[@]}" >"${work}/install-manifest"
  act install -D -m 0644 -- "${work}/install-manifest" "${destdir}${manifest}"

  if ((enable == 0)); then
    say "files installed; units not enabled"
    next_steps
    return
  fi
  [[ -n "${user}" ]] || die "${EXIT_USAGE}" "--user NAME is required to enable units (or use --no-enable)"
  act systemctl daemon-reload
  # The user's manager must be running (the user is logged in, or lingering).
  local state
  state="$(systemctl --user --machine="${user}@.host" is-system-running 2>/dev/null || true)"
  if [[ -n "${dry}" || "${state}" =~ ^(running|degraded|starting|initializing)$ ]]; then
    user_systemctl daemon-reload
    user_systemctl enable --now "${USER_ENABLE[@]}"
  else
    say "warning: ${user}'s systemd instance is not running; as ${user}, run:"
    say "         systemctl --user enable --now ${USER_ENABLE[*]}"
  fi
  act systemctl enable --now "atala-sensor@${uid}.service"
  next_steps
}

# nearest_dir <path> : PATH or its closest existing parent.
nearest_dir() {
  local d="$1"
  while [[ ! -d "${d}" ]]; do d="$(dirname "${d}")"; done
  printf '%s\n' "${d}"
}

next_steps() {
  cat >&2 <<EOF

Next steps (docs: ${docdir}/operations.md):
  - As the monitored user: atala config init   (optional: write a config to edit)
  - Check: atala status; atala health; systemctl status 'atala-sensor@*'
  - To collect while ${user:-the user} is logged out: loginctl enable-linger ${user:-NAME}
EOF
}

# --- uninstall -----------------------------------------------------------------------

do_uninstall() {
  if [[ -z "${destdir}" ]]; then
    # Every enabled or running sensor instance, not only NAME's.
    local instances=()
    mapfile -t instances < <({
      systemctl list-units --all --plain --no-legend 'atala-sensor@*.service' 2>/dev/null | awk '{print $1}'
      find /etc/systemd/system -name 'atala-sensor@*.service' -printf '%f\n' 2>/dev/null
    } | sort -u)
    if ((${#instances[@]} > 0)); then
      act systemctl disable --now "${instances[@]}" || say "warning: could not disable ${instances[*]}"
    fi
    if [[ -n "${user}" ]]; then
      user_systemctl disable --now "${USER_ENABLE[@]}" ||
        say "warning: could not disable ${user}'s units (as ${user}: systemctl --user disable --now ${USER_ENABLE[*]})"
    else
      say "note: without --user, each user disables their units: systemctl --user disable --now ${USER_ENABLE[*]}"
    fi
  fi
  if [[ -f "${destdir}${manifest}" ]]; then
    local f
    while IFS= read -r f; do
      [[ "${f}" == /* && "${f}" != *..* ]] || continue
      [[ ! -e "${destdir}${f}" ]] || act rm -f -- "${destdir}${f}"
    done <"${destdir}${manifest}"
    act rm -f -- "${destdir}${manifest}"
    for d in "${datadir}" "${docdir}" "${prefix}/share/licenses/atala"; do
      [[ ! -d "${destdir}${d}" ]] || act rmdir --ignore-fail-on-non-empty -- "${destdir}${d}"
    done
  else
    say "no install manifest at ${destdir}${manifest}: nothing to remove for prefix ${prefix}"
  fi
  if [[ -z "${destdir}" ]]; then
    act systemctl daemon-reload || true
  fi
  if ((purge == 1)); then
    [[ -n "${user}" ]] || die "${EXIT_USAGE}" "--purge-data needs --user NAME"
    local home
    home="$(getent passwd "${user}" | cut -d: -f6)"
    [[ "${home}" == /* && "${home}" != "/" ]] || die "${EXIT_FAILURE}" "cannot find ${user}'s home directory"
    act rm -f -- "${destdir}${SENSOR_ENV}"
    [[ ! -d "${destdir}/etc/atala" ]] || act rmdir --ignore-fail-on-non-empty -- "${destdir}/etc/atala"
    act rm -rf -- "${destdir}${home}/.local/state/atala" "${destdir}${home}/.config/atala"
    say "removed ${user}'s Atala configuration and database (XDG_STATE_HOME/XDG_CONFIG_HOME overrides are not followed)"
  else
    say "kept ${SENSOR_ENV} and users' data (~/.config/atala, ~/.local/state/atala); --purge-data --yes removes them"
  fi
}

# --- status -----------------------------------------------------------------------------

do_status() {
  if [[ -f "${destdir}${manifest}" ]]; then
    printf 'Installed under %s (manifest %s):\n' "${prefix}" "${manifest}"
    local f
    while IFS= read -r f; do
      printf '  %-8s %s\n' "$([[ -e "${destdir}${f}" ]] && echo present || echo MISSING)" "${f}"
    done <"${destdir}${manifest}"
  else
    printf 'Not installed under %s (no %s)\n' "${prefix}" "${manifest}"
  fi
  [[ -z "${destdir}" ]] || return 0
  command -v systemctl >/dev/null || return 0
  printf '\nSensor instances:\n'
  systemctl list-units --all --plain --no-legend 'atala-sensor@*.service' 2>/dev/null | sed 's/^/  /' || true
  if [[ -n "${user}" ]]; then
    printf '\nUser units of %s:\n' "${user}"
    for u in "${USER_ENABLE[@]}"; do
      printf '  %-26s %s, %s\n' "${u}" \
        "$(systemctl --user --machine="${user}@.host" is-enabled "${u}" 2>/dev/null || echo unknown)" \
        "$(systemctl --user --machine="${user}@.host" is-active "${u}" 2>/dev/null || echo unknown)"
    done
  fi
}

case "${command}" in
  install) do_install ;;
  uninstall) do_uninstall ;;
  status) do_status ;;
esac
