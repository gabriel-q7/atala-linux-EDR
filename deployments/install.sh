#!/usr/bin/env bash
#
# Install, uninstall or inspect Atala Linux (per-user deployment, ADR 0012).
#
# Installs the `atala` CLI and `atala-sensor`, the system unit
# atala-sensor@.service (one instance per monitored user, named by UID), the
# user units atala-collector.service, atala-reconcile.service and
# atala-snapshot.timer, an example configuration and the operations guide.
#
# One command from a checkout, as the user to monitor:
#
#   deployments/install.sh install
#
# builds both binaries as that user (eBPF object included), then re-runs
# itself with sudo to copy files and enable and (re)start the units. Running
# it again after `git pull` upgrades. Run with sudo and --bin-dir to install
# binaries built elsewhere. From an extracted release archive (ADR 0014) it
# installs the binaries shipped in bin/ and never builds. Every change is printed first; --dry-run prints and
# changes nothing. With --destdir it stages files for a package and never
# calls systemctl.
#
# See docs/11-installation-and-operations.md.

set -Eeuo pipefail

readonly EXIT_OK=0 EXIT_FAILURE=1 EXIT_USAGE=2
SRC_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly SRC_ROOT
# A release archive ships built binaries in bin/ and no sources.
RELEASE_BUNDLE=0
[[ -f "${SRC_ROOT}/Cargo.toml" || ! -x "${SRC_ROOT}/bin/atala" ]] || RELEASE_BUNDLE=1
readonly RELEASE_BUNDLE
readonly USER_UNITS=(atala-collector.service atala-reconcile.service atala-snapshot.service atala-snapshot.timer)
# Units enabled in the user's manager (atala-snapshot.service runs from its timer).
readonly USER_ENABLE=(atala-collector.service atala-reconcile.service atala-snapshot.timer)
readonly SENSOR_ENV="/etc/atala/sensor.env"

usage() {
  cat <<'EOF'
Usage: install.sh install   [--user NAME] [--prefix DIR] [--destdir DIR]
                            [--bin-dir DIR | --build | --no-build] [--no-enable]
                            [--dry-run]
       install.sh uninstall [--user NAME] [--prefix DIR] [--purge-data --yes] [--dry-run]
       install.sh status    [--user NAME] [--prefix DIR]

Run install and uninstall as yourself: they ask for sudo when they need it.

Commands:
  install    Build (unless run as root or given --bin-dir), copy binaries,
             units and documentation; then (unless --no-enable or --destdir)
             enable and restart the user units for NAME and the sensor
             instance atala-sensor@<UID of NAME>.service. Run it again to
             upgrade.
  uninstall  Stop and disable the units, then remove the files listed in the
             install manifest. /etc/atala/sensor.env and every user's data
             are kept unless --purge-data --yes.
  status     Show installed files and unit states.

Options:
  --user NAME     User whose activity is collected (default: the user running
                  the script, or $SUDO_USER under sudo).
  --prefix DIR    Installation prefix (default: /usr/local). Units go to
                  /usr/lib/systemd for /usr, else /etc/systemd.
  --destdir DIR   Stage under DIR (for packages): no systemctl, no root needed.
  --bin-dir DIR   Directory holding built atala and atala-sensor
                  (default: target/release next to this script, or bin/ in
                  an extracted release archive, which never builds).
  --build         Build them first: the default when not run as root. Needs
                  Rust (rustup), nightly with rust-src and bpf-linker; every
                  missing tool is listed with its install command.
  --no-build      Install the binaries already in --bin-dir.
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
build="" # "" = default (build unless root or --bin-dir), 1 = --build, 0 = --no-build
enable=1
purge=0
yes=0
dry=""
readonly ORIG_ARGS=("$@")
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
    --no-build) build=0 ;;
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
is_root=0
[[ "${EUID}" -ne 0 ]] || is_root=1
[[ -n "${user}" || "${is_root}" == 1 ]] || user="$(id -un)"
[[ "${user}" =~ ^[a-z_][a-z0-9_.-]*[$]?$ || -z "${user}" ]] || die "${EXIT_USAGE}" "invalid user name: ${user}"
[[ "${purge}" == 0 || "${command}" == "uninstall" ]] || die "${EXIT_USAGE}" "--purge-data is only valid with uninstall"
((purge == 0 || yes == 1)) || die "${EXIT_USAGE}" "--purge-data removes data; add --yes to confirm"
if [[ "${build}" == 1 && "${RELEASE_BUNDLE}" == 1 ]]; then
  die "${EXIT_USAGE}" "--build needs a source checkout; this release archive ships its binaries in bin/"
fi
if [[ "${build}" == 1 && "${is_root}" == 1 ]]; then
  die "${EXIT_USAGE}" "--build runs cargo, which must not run as root: run install.sh without sudo; it asks for sudo itself"
fi
if [[ -z "${build}" ]]; then
  build=0
  [[ "${is_root}" == 1 || -n "${bin_dir}" || "${RELEASE_BUNDLE}" == 1 ]] || build=1
fi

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
    [[ "${RELEASE_BUNDLE}" == 0 ]] || bin_dir="${SRC_ROOT}/bin"
  fi
  ((build == 0)) || build_binaries
  elevate_if_needed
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
    user_systemctl enable "${USER_ENABLE[@]}"
    # restart, not enable --now: an upgrade must replace running services.
    user_systemctl restart "${USER_ENABLE[@]}"
  else
    say "warning: ${user}'s systemd instance is not running; as ${user}, run:"
    say "         systemctl --user enable --now ${USER_ENABLE[*]}"
  fi
  # After the collector, so the new sensor connects at once.
  act systemctl enable "atala-sensor@${uid}.service"
  act systemctl restart "atala-sensor@${uid}.service"
  next_steps
}

# preflight : list every missing build tool with its install command at once.
preflight() {
  local missing=()
  if ! command -v cargo >/dev/null || ! command -v rustup >/dev/null; then
    missing+=("Rust through rustup: https://rustup.rs (Arch/Manjaro: sudo pacman -S rustup && rustup default stable)")
    missing+=("nightly Rust with rust-src: rustup toolchain install nightly --component rust-src")
  elif ! rustup toolchain list | grep -q '^nightly' ||
    ! rustup component list --toolchain nightly --installed 2>/dev/null | grep -q '^rust-src'; then
    missing+=("nightly Rust with rust-src: rustup toolchain install nightly --component rust-src")
  fi
  command -v bpf-linker >/dev/null ||
    missing+=("bpf-linker: cargo install bpf-linker (needs the distribution's llvm package; see sensor/README.md)")
  ((${#missing[@]} > 0)) || return 0
  say "missing build tools:"
  local m
  for m in "${missing[@]}"; do say "  - ${m}"; done
  [[ -n "${dry}" ]] || die "${EXIT_FAILURE}" "install them and run again, or install prebuilt binaries with sudo and --bin-dir DIR"
}

# build_binaries : atala-sensor with its eBPF object, and atala (release), as
# the invoking user.
build_binaries() {
  preflight
  say "building atala-sensor (with its eBPF object) and atala, release mode"
  act "${SRC_ROOT}/automation/development/build-sensor.sh" --release >/dev/null
  act cargo build --release --locked --manifest-path "${SRC_ROOT}/Cargo.toml" -p atala
}

# elevate_if_needed : re-run this command with sudo when it changes the system
# and is not root. Building already happened, as the user.
elevate_if_needed() {
  [[ "${is_root}" == 0 && -z "${destdir}" && -z "${dry}" ]] || return 0
  command -v sudo >/dev/null || die "${EXIT_FAILURE}" "sudo not found: run this command as root"
  local extra=(--user "${user}")
  [[ "${command}" != "install" ]] || extra+=(--bin-dir "${bin_dir}" --no-build)
  say "root is needed for the next steps; running: sudo ${BASH_SOURCE[0]} ${ORIG_ARGS[*]} ${extra[*]}"
  exec sudo -- "$(realpath -- "${BASH_SOURCE[0]}")" "${ORIG_ARGS[@]}" "${extra[@]}"
}

# nearest_dir <path> : PATH or its closest existing parent.
nearest_dir() {
  local d="$1"
  while [[ ! -d "${d}" ]]; do d="$(dirname "${d}")"; done
  printf '%s\n' "${d}"
}

# warn_other_installs : another atala (for example the Arch package in /usr
# when this installs to /usr/local) is an older or newer build; whichever
# PATH or a shell's command cache finds first may not read the database.
warn_other_installs() {
  [[ -z "${destdir}" ]] || return 0
  local d b owner
  for d in /usr/local/bin /usr/bin; do
    [[ "${d}" != "${bindir}" ]] || continue
    for b in atala atala-sensor; do
      [[ -e "${d}/${b}" ]] || continue
      owner=""
      if command -v pacman >/dev/null; then
        owner="$(pacman -Qqo "${d}/${b}" 2>/dev/null || true)"
      elif command -v dpkg >/dev/null; then
        owner="$(dpkg -S "${d}/${b}" 2>/dev/null | cut -d: -f1 || true)"
      fi
      say "warning: another ${b} is installed at ${d}/${b}${owner:+ (package ${owner})}; it may be a"
      say "         different version that refuses this database. Remove it${owner:+ (e.g. sudo pacman -R ${owner})},"
      say "         then rerun this installer and open a new shell (or run 'hash -r')."
    done
  done
}

next_steps() {
  warn_other_installs
  local upgrade="git pull, then run deployments/install.sh install again"
  [[ "${RELEASE_BUNDLE}" == 0 ]] ||
    upgrade="extract the new release archive, then run its deployments/install.sh install"
  cat >&2 <<EOF

Next steps (docs: ${docdir}/operations.md):
  - Check:   atala status        (then: atala health; atala events sessions)
  - Desktop: atala notifications test   (high alerts pop up by default)
  - Config:  atala config init   (optional: write a config to edit)
  - Upgrade: ${upgrade}
  - To collect while ${user:-the user} is logged out: sudo loginctl enable-linger ${user:-NAME}
EOF
}

# --- uninstall -----------------------------------------------------------------------

do_uninstall() {
  elevate_if_needed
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
