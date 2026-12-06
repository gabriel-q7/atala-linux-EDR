#!/usr/bin/env bash
#
# Validate that this machine can develop Atala Linux.
# Read-only. Prints what is missing; never installs anything.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: validate-env.sh [--help]

Check required, build and recommended development tools, and confirm the
Rust workspace metadata can be read.

Exit codes:
  0  Required and build tools are present (recommended tools may be missing).
  2  Invalid arguments.
  3  A required or build tool is missing.
EOF
}

(($# <= 1)) || usage_error "Too many arguments"
case "${1:-}" in
  "") ;;
  -h | --help)
    usage
    exit "${EXIT_OK}"
    ;;
  *) usage_error "Unknown argument: $1" ;;
esac

if ! have jq; then
  die "${EXIT_MISSING_DEP}" "jq is required by Atala automation. Install it with your package manager (e.g. 'pacman -S jq', 'apt install jq', 'dnf install jq')."
fi

deps_json="$("$(dirname "${BASH_SOURCE[0]}")/../host/check-dependencies.sh" --json)"
missing_essential="$(jq -r '.essential_missing | join(" ")' <<<"${deps_json}")"
missing_recommended="$(jq -r '[.tools[] | select(.category == "recommended" and (.available | not)) | .name] | join(" ")' <<<"${deps_json}")"

status=0
if [[ -n "${missing_essential}" ]]; then
  log_error "Missing required/build tools: ${missing_essential}"
  status="${EXIT_MISSING_DEP}"
else
  log_ok "Required and build tools are present"
fi

if [[ -n "${missing_recommended}" ]]; then
  log_warn "Missing recommended tools: ${missing_recommended}"
  log_warn "Lint/format checks depending on them will be reported as SKIPPED."
fi

if have cargo; then
  if (cd "${ATALA_ROOT}" && cargo metadata --format-version 1 --no-deps >/dev/null 2>&1); then
    log_ok "Cargo workspace metadata is readable"
  else
    log_error "cargo metadata failed for the workspace"
    status="${EXIT_FAILURE}"
  fi
fi

exit "${status}"
