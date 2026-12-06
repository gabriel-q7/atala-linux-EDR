#!/usr/bin/env bash
#
# Static analysis: Bash syntax, ShellCheck and Clippy.
# Unavailable tools are reported as SKIPPED, never as passed.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"
# shellcheck source=../common/devtools.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/devtools.sh"

usage() {
  cat <<'EOF'
Usage: lint.sh [--strict] [--container] [--shell-only|--rust-only] [--help]

Run static analysis:
  1. bash -n syntax check of every *.sh file
  2. ShellCheck (with source following)
  3. cargo clippy (warnings are errors)

Options:
  --strict      Treat a skipped check (tool unavailable) as a failure.
  --container   Use pinned container images for ShellCheck if it is not
                installed. May pull an image from a registry.
  --shell-only  Run only the shell checks.
  --rust-only   Run only Clippy.
  -h, --help    Show this help.

Exit codes:
  0  All checks that ran passed (and none skipped, with --strict).
  1  A check failed, or (with --strict) a check was skipped.
  2  Invalid arguments.
EOF
}

strict=0
do_shell=1
do_rust=1
while (($# > 0)); do
  case "$1" in
    --strict) strict=1 ;;
    --container) ATALA_USE_CONTAINER=1 ;;
    --shell-only) do_rust=0 ;;
    --rust-only) do_shell=0 ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

failed=()
skipped=()
passed=()

cd "${ATALA_ROOT}"

if [[ "${do_shell}" == "1" ]]; then
  mapfile -t scripts < <(list_shell_scripts)
  log_info "Found ${#scripts[@]} shell scripts"

  syntax_ok=1
  for s in "${scripts[@]}"; do
    if ! bash -n "${s}"; then
      log_error "Syntax error: ${s}"
      syntax_ok=0
    fi
  done
  if [[ "${syntax_ok}" == "1" ]]; then passed+=("bash -n"); else failed+=("bash -n"); fi

  resolve_tool shellcheck ro
  if ((${#TOOL_CMD[@]} == 0)); then
    log_warn "ShellCheck not available: SKIPPED (install it, or use --container)"
    skipped+=("shellcheck")
  elif "${TOOL_CMD[@]}" -x -P SCRIPTDIR --severity=style "${scripts[@]}"; then
    passed+=("shellcheck")
  else
    failed+=("shellcheck")
  fi
fi

if [[ "${do_rust}" == "1" ]]; then
  if have cargo && cargo clippy --version >/dev/null 2>&1; then
    if cargo clippy --workspace --all-targets --locked -- -D warnings; then
      passed+=("clippy")
    else
      failed+=("clippy")
    fi
  else
    log_warn "cargo clippy not available: SKIPPED"
    skipped+=("clippy")
  fi
fi

printf '\nLint summary\n'
printf '  passed:  %s\n' "${passed[*]:-none}"
printf '  skipped: %s\n' "${skipped[*]:-none}"
printf '  failed:  %s\n' "${failed[*]:-none}"

if ((${#failed[@]} > 0)); then
  exit "${EXIT_FAILURE}"
fi
if [[ "${strict}" == "1" && ${#skipped[@]} -gt 0 ]]; then
  log_error "--strict: skipped checks count as failures"
  exit "${EXIT_FAILURE}"
fi
exit "${EXIT_OK}"
