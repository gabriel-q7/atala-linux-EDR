#!/usr/bin/env bash
# shellcheck shell=bash
# Variables defined here are consumed by the scripts that source this file.
# shellcheck disable=SC2034
#
# Atala Linux automation: shared helpers.
#
# This file is meant to be sourced, not executed:
#   source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"
#
# It defines logging, exit codes, dependency checks, timestamps, dry-run
# execution and small JSON helpers. It never modifies the system by itself.

if [[ -n "${ATALA_LIB_LOADED:-}" ]]; then
  return 0
fi
ATALA_LIB_LOADED=1

# Stable, locale-independent parsing of command output.
export LC_ALL=C

ATALA_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export ATALA_ROOT

# Exit codes shared by every Atala automation script.
readonly EXIT_OK=0          # Success.
readonly EXIT_FAILURE=1     # A check or step failed.
readonly EXIT_USAGE=2       # Invalid arguments.
readonly EXIT_MISSING_DEP=3 # A required tool is not installed.
readonly EXIT_UNSUPPORTED=4 # Required capability unavailable on this host.

ATALA_DRY_RUN="${ATALA_DRY_RUN:-0}"
ATALA_QUIET="${ATALA_QUIET:-0}"

# ---------------------------------------------------------------------------
# Logging (always to stderr so stdout stays machine-readable)
# ---------------------------------------------------------------------------

_log() {
  local level="$1"
  shift
  printf '[%s] %s\n' "${level}" "$*" >&2
}

log_info() {
  [[ "${ATALA_QUIET}" == "1" ]] || _log INFO "$@"
}
log_warn() { _log WARN "$@"; }
log_error() { _log ERROR "$@"; }
log_ok() {
  [[ "${ATALA_QUIET}" == "1" ]] || _log OK "$@"
}

# die <exit-code> <message...>
die() {
  local code="$1"
  shift
  log_error "$@"
  exit "${code}"
}

usage_error() {
  log_error "$@"
  log_error "Run with --help for usage."
  exit "${EXIT_USAGE}"
}

# ---------------------------------------------------------------------------
# Commands and dependencies
# ---------------------------------------------------------------------------

have() {
  command -v "$1" >/dev/null 2>&1
}

require_cmd() {
  local cmd
  for cmd in "$@"; do
    have "${cmd}" || die "${EXIT_MISSING_DEP}" "Required command not found: ${cmd}"
  done
}

# Print the first line of a tool's version output, or nothing if missing.
tool_version() {
  local tool="$1"
  have "${tool}" || return 0
  local out=""
  case "${tool}" in
    go) out="$(go version 2>/dev/null)" || true ;;
    shfmt) out="$(shfmt --version 2>/dev/null)" || true ;;
    ssh) out="$(ssh -V 2>&1)" || true ;;
    bpftool) out="$(bpftool version 2>/dev/null)" || true ;;
    virsh) out="$(virsh --version 2>/dev/null)" || true ;;
    docker-compose-plugin) out="$(docker compose version 2>/dev/null)" || true ;;
    *) out="$("${tool}" --version 2>&1)" || true ;;
  esac
  printf '%s\n' "${out}" | head -n 1
}

refuse_root() {
  if [[ "${EUID}" -eq 0 ]]; then
    die "${EXIT_USAGE}" "This script does not need root. Run it as an unprivileged user."
  fi
}

# ---------------------------------------------------------------------------
# Dry-run aware execution for anything that changes state
# ---------------------------------------------------------------------------

# run <command> [args...]
# In dry-run mode, prints the command instead of executing it.
run() {
  if [[ "${ATALA_DRY_RUN}" == "1" ]]; then
    printf '[DRY-RUN]' >&2
    printf ' %q' "$@" >&2
    printf '\n' >&2
    return 0
  fi
  "$@"
}

# ---------------------------------------------------------------------------
# Time and identity
# ---------------------------------------------------------------------------

utc_stamp() { date -u +%Y%m%dT%H%M%SZ; }
utc_iso() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# Pseudonymous, stable host identifier. Derived from machine-id with a
# project-specific prefix, so the raw machine-id is never written anywhere.
host_id() {
  local source=""
  if [[ -r /etc/machine-id ]]; then
    source="$(cat /etc/machine-id)"
  fi
  if [[ -z "${source}" ]]; then
    printf 'unknown\n'
    return 0
  fi
  printf 'atala:%s' "${source}" | sha256sum | cut -c1-12
}

# Read a key from /etc/os-release without sourcing it.
os_release_value() {
  local key="$1" file="/etc/os-release"
  [[ -r "${file}" ]] || file="/usr/lib/os-release"
  [[ -r "${file}" ]] || return 0
  sed -n "s/^${key}=//p" "${file}" | head -n 1 | sed -e 's/^"//' -e 's/"$//'
}

# ---------------------------------------------------------------------------
# Kernel configuration
# ---------------------------------------------------------------------------

# Print the kernel config to stdout, if any source is readable.
# Returns 1 if no config source is available.
kernel_config() {
  local release
  release="$(uname -r)"
  if [[ -r /proc/config.gz ]] && have zcat; then
    zcat /proc/config.gz 2>/dev/null && return 0
  fi
  local candidate
  for candidate in "/boot/config-${release}" "/lib/modules/${release}/build/.config" "/lib/modules/${release}/config"; do
    if [[ -r "${candidate}" ]]; then
      cat "${candidate}" && return 0
    fi
  done
  return 1
}

# Print the source used by kernel_config (for reporting).
kernel_config_source() {
  local release
  release="$(uname -r)"
  if [[ -r /proc/config.gz ]] && have zcat; then
    printf '/proc/config.gz\n'
    return 0
  fi
  local candidate
  for candidate in "/boot/config-${release}" "/lib/modules/${release}/build/.config" "/lib/modules/${release}/config"; do
    if [[ -r "${candidate}" ]]; then
      printf '%s\n' "${candidate}"
      return 0
    fi
  done
  printf 'unavailable\n'
}

# Compare dotted versions: version_ge 6.1 5.8 -> true
version_ge() {
  [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n 1)" == "$2" ]]
}

# Kernel version without local suffix, e.g. 6.12.117
kernel_version_numeric() {
  uname -r | grep -oE '^[0-9]+\.[0-9]+(\.[0-9]+)?'
}

# Read a single-line file; print "unreadable" or "absent" when not possible.
read_sysfile() {
  local path="$1"
  if [[ ! -e "${path}" ]]; then
    printf 'absent\n'
  elif [[ ! -r "${path}" ]]; then
    printf 'unreadable\n'
  else
    head -n 1 "${path}" 2>/dev/null || printf 'unreadable\n'
  fi
}

# ---------------------------------------------------------------------------
# JSON helpers (require jq)
# ---------------------------------------------------------------------------

# json_kv <key> <value> [<key> <value> ...] -> JSON object with string values.
json_kv() {
  (($# % 2 == 0)) || die "${EXIT_FAILURE}" "json_kv: odd number of arguments"
  local args=() filter="{" first=1 i=0
  while (($# > 0)); do
    args+=(--arg "k${i}" "$1" --arg "v${i}" "$2")
    [[ "${first}" == "1" ]] || filter+=","
    filter+="(\$k${i}): \$v${i}"
    first=0
    i=$((i + 1))
    shift 2
  done
  filter+="}"
  jq -cn "${args[@]}" "${filter}"
}

# json_bool <true|false-ish> -> true/false
json_bool() {
  case "$1" in
    1 | true | yes | y) printf 'true\n' ;;
    *) printf 'false\n' ;;
  esac
}

# Write a file atomically: content from stdin to <path>.
write_atomic() {
  local path="$1" tmp
  tmp="$(mktemp "${path}.tmp.XXXXXX")"
  cat >"${tmp}"
  mv -f "${tmp}" "${path}"
}

# Create a timestamped evidence directory under results/ and print its path.
# new_evidence_dir <category> <scenario>
new_evidence_dir() {
  local category="$1" scenario="$2" base dir
  [[ "${category}" =~ ^[a-z0-9-]+$ ]] || die "${EXIT_USAGE}" "Invalid category: ${category}"
  [[ "${scenario}" =~ ^[a-z0-9-]+$ ]] || die "${EXIT_USAGE}" "Invalid scenario: ${scenario}"
  base="${ATALA_RESULTS_DIR:-${ATALA_ROOT}/results}"
  dir="${base}/${category}/$(utc_stamp)-${scenario}"
  mkdir -p "${base}/${category}"
  # Never reuse an existing directory: append a counter on collision.
  local candidate="${dir}" n=1
  while ! mkdir "${candidate}" 2>/dev/null; do
    n=$((n + 1))
    ((n <= 100)) || die "${EXIT_FAILURE}" "Cannot create evidence directory under ${base}/${category}"
    candidate="${dir}-${n}"
  done
  printf '%s\n' "${candidate}"
}
