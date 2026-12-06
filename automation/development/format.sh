#!/usr/bin/env bash
#
# Check or apply formatting for shell scripts (shfmt) and Rust (rustfmt).
# Default mode is --check, which never modifies files.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"
# shellcheck source=../common/devtools.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/devtools.sh"

usage() {
  cat <<'EOF'
Usage: format.sh [--check|--write] [--strict] [--container] [--help]

Options:
  --check      Report formatting differences without changing files (default).
  --write      Rewrite files in place.
  --strict     Treat a skipped formatter (tool unavailable) as a failure.
  --container  Use a pinned shfmt container image if shfmt is not installed.
               May pull an image from a registry.
  -h, --help   Show this help.

Shell style: shfmt -i 2 -ci (2-space indent, indented case items).

Exit codes:
  0  Formatting is correct (or was applied).
  1  Formatting differences found, or a skipped tool with --strict.
  2  Invalid arguments.
EOF
}

mode="check"
strict=0
while (($# > 0)); do
  case "$1" in
    --check) mode="check" ;;
    --write) mode="write" ;;
    --strict) strict=1 ;;
    --container) ATALA_USE_CONTAINER=1 ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

cd "${ATALA_ROOT}"
failed=()
skipped=()

mapfile -t scripts < <(list_shell_scripts)
if [[ "${mode}" == "write" ]]; then
  resolve_tool shfmt rw
else
  resolve_tool shfmt ro
fi

if ((${#TOOL_CMD[@]} == 0)); then
  log_warn "shfmt not available: SKIPPED (install it, or use --container)"
  skipped+=("shfmt")
elif [[ "${mode}" == "write" ]]; then
  "${TOOL_CMD[@]}" "${SHFMT_FLAGS[@]}" -w "${scripts[@]}" || failed+=("shfmt")
else
  if ! "${TOOL_CMD[@]}" "${SHFMT_FLAGS[@]}" -d "${scripts[@]}"; then
    log_error "Shell formatting differences found. Run: make fmt"
    failed+=("shfmt")
  fi
fi

if have cargo && cargo fmt --version >/dev/null 2>&1; then
  if [[ "${mode}" == "write" ]]; then
    cargo fmt --all || failed+=("rustfmt")
  elif ! cargo fmt --all -- --check; then
    log_error "Rust formatting differences found. Run: make fmt"
    failed+=("rustfmt")
  fi
else
  log_warn "rustfmt not available: SKIPPED"
  skipped+=("rustfmt")
fi

printf '\nFormat summary (%s)\n' "${mode}"
printf '  skipped: %s\n' "${skipped[*]:-none}"
printf '  failed:  %s\n' "${failed[*]:-none}"

if ((${#failed[@]} > 0)); then
  exit "${EXIT_FAILURE}"
fi
if [[ "${strict}" == "1" && ${#skipped[@]} -gt 0 ]]; then
  log_error "--strict: skipped formatters count as failures"
  exit "${EXIT_FAILURE}"
fi
exit "${EXIT_OK}"
