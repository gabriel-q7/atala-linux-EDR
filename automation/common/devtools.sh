#!/usr/bin/env bash
# shellcheck shell=bash
# Variables defined here are consumed by the scripts that source this file.
# shellcheck disable=SC2034
#
# Atala Linux automation: resolution of development and AppSec tooling
# (ShellCheck, shfmt, gitleaks, semgrep, osv-scanner). Sourced by lint.sh,
# format.sh and the automation/security/ scripts. Requires lib.sh to be
# sourced first.
#
# Native tools are preferred. When --container is passed by the user, pinned
# container images are used instead. That may pull images from a registry,
# so it is never done implicitly.

if [[ -n "${ATALA_DEVTOOLS_LOADED:-}" ]]; then
  return 0
fi
ATALA_DEVTOOLS_LOADED=1

# Keep in step with the versions .github/workflows/ci.yml installs.
readonly SHELLCHECK_IMAGE="docker.io/koalaman/shellcheck:v0.10.0"
readonly SHFMT_IMAGE="docker.io/mvdan/shfmt:v3.10.0"
# AppSec scanners (ADR 0013). Bump deliberately, together with the versions
# installed by .github/workflows/appsec.yml.
readonly GITLEAKS_IMAGE="ghcr.io/gitleaks/gitleaks:v8.30.1"
readonly SEMGREP_IMAGE="docker.io/semgrep/semgrep:1.187.0"
readonly OSV_SCANNER_IMAGE="ghcr.io/google/osv-scanner:v2.7.1"

# shfmt style used across the repository.
readonly SHFMT_FLAGS=(-i 2 -ci)

ATALA_USE_CONTAINER="${ATALA_USE_CONTAINER:-0}"

# resolve_tool <tool> <ro|rw> [network]
# Sets TOOL_CMD (array) to the command to run from ATALA_ROOT with relative
# paths, or empties it if the tool is unavailable. Containers run without a
# network unless the third argument is "network" (osv-scanner must query
# osv.dev; it sends package names and versions, never source code).
resolve_tool() {
  local tool="$1" mode="$2" net="${3:-none}" image=""
  TOOL_CMD=()
  if have "${tool}"; then
    TOOL_CMD=("${tool}")
    return 0
  fi
  if [[ "${ATALA_USE_CONTAINER}" != "1" ]] || ! have docker; then
    return 0
  fi
  case "${tool}" in
    shellcheck) image="${SHELLCHECK_IMAGE}" ;;
    shfmt) image="${SHFMT_IMAGE}" ;;
    gitleaks) image="${GITLEAKS_IMAGE}" ;;
    semgrep) image="${SEMGREP_IMAGE}" ;;
    osv-scanner) image="${OSV_SCANNER_IMAGE}" ;;
    *) die "${EXIT_FAILURE}" "resolve_tool: unknown tool ${tool}" ;;
  esac
  local network="none"
  [[ "${net}" == "network" ]] && network="bridge"
  # semgrep needs a writable HOME for its cache; a tmpfs keeps --read-only.
  TOOL_CMD=(docker run --rm --network "${network}" --read-only
    --tmpfs "/tmp:rw,size=512m" --env HOME=/tmp
    --security-opt no-new-privileges --cap-drop ALL
    --user "$(id -u):$(id -g)"
    -v "${ATALA_ROOT}:/src:${mode}" -w /src "${image}")
  # These images set an entrypoint other than the tool itself.
  case "${tool}" in
    semgrep) TOOL_CMD+=(semgrep) ;;
  esac
}

# Print repository shell scripts, relative to ATALA_ROOT, one per line.
list_shell_scripts() {
  (
    cd "${ATALA_ROOT}" &&
      find . \( -path ./.git -o -path ./target -o -path ./results -o -path ./graphify-out \) -prune -o \
        -type f -name '*.sh' -print | sed 's|^\./||' | sort
  )
}
