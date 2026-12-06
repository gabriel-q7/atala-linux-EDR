#!/usr/bin/env bash
#
# Measure the on-disk footprint of one or more installed paths (binaries,
# data directories) and compare the total with the installation target.
# Read-only. Prints JSON to stdout.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

# Engineering target (not a guarantee). Keep in sync with docs/06.
readonly TARGET_INSTALL_MB=500

usage() {
  cat <<'EOF'
Usage: measure-footprint.sh PATH [PATH...]
       measure-footprint.sh --help

Print a JSON document with the apparent size of each PATH and the total,
next to the installation footprint target (500 MB).

Exit codes:
  0  Measured.
  2  Invalid arguments or a PATH does not exist.
  3  jq is not installed.
EOF
}

paths=()
while (($# > 0)); do
  case "$1" in
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    -*) usage_error "Unknown option: $1" ;;
    *) paths+=("$1") ;;
  esac
  shift
done
((${#paths[@]} > 0)) || usage_error "At least one PATH is required"
require_cmd jq du

entries=()
for p in "${paths[@]}"; do
  [[ -e "${p}" ]] || usage_error "No such path: ${p}"
  bytes="$(du -sb -- "${p}" | awk '{print $1}')"
  entries+=("$(jq -cn --arg name "$(basename -- "${p}")" --argjson bytes "${bytes}" '{name: $name, bytes: $bytes}')")
done

printf '%s\n' "${entries[@]}" | jq -s --argjson target "${TARGET_INSTALL_MB}" --arg ts "$(utc_iso)" \
  '{schema: "atala.footprint/v1", timestamp: $ts, measured: {paths: ., total_bytes: (map(.bytes) | add),
    total_mb: ((map(.bytes) | add) / 1048576 * 100 | round / 100)},
    targets: {install_mb_max: $target, note: "Engineering target, not a guarantee."},
    within_target: (((map(.bytes) | add) / 1048576) <= $target)}'
