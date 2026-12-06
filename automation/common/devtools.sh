#!/usr/bin/env bash
# shellcheck shell=bash
# Variables defined here are consumed by the scripts that source this file.
# shellcheck disable=SC2034
#
# Atala Linux automation: resolution of shell tooling (ShellCheck, shfmt).
# Sourced by lint.sh and format.sh. Requires lib.sh to be sourced first.
#
# Native tools are preferred. When --container is passed by the user, pinned
# container images are used instead. That may pull images from a registry,
# so it is never done implicitly.

if [[ -n "${ATALA_DEVTOOLS_LOADED:-}" ]]; then
  return 0
fi
ATALA_DEVTOOLS_LOADED=1

readonly SHELLCHECK_IMAGE="docker.io/koalaman/shellcheck:v0.10.0"
readonly SHFMT_IMAGE="docker.io/mvdan/shfmt:v3.10.0"

# shfmt style used across the repository.
readonly SHFMT_FLAGS=(-i 2 -ci)

ATALA_USE_CONTAINER="${ATALA_USE_CONTAINER:-0}"

# resolve_tool <shellcheck|shfmt> <ro|rw>
# Sets TOOL_CMD (array) to the command to run from ATALA_ROOT with relative
# paths, or empties it if the tool is unavailable.
resolve_tool() {
  local tool="$1" mode="$2" image=""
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
    *) die "${EXIT_FAILURE}" "resolve_tool: unknown tool ${tool}" ;;
  esac
  TOOL_CMD=(docker run --rm --network none --read-only
    --security-opt no-new-privileges --cap-drop ALL
    --user "$(id -u):$(id -g)"
    -v "${ATALA_ROOT}:/src:${mode}" -w /src "${image}")
}

# Print repository shell scripts, relative to ATALA_ROOT, one per line.
list_shell_scripts() {
  (
    cd "${ATALA_ROOT}" &&
      find . \( -path ./.git -o -path ./target -o -path ./results -o -path ./graphify-out \) -prune -o \
        -type f -name '*.sh' -print | sed 's|^\./||' | sort
  )
}
