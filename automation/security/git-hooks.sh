#!/usr/bin/env bash
#
# Local secret push protection with gitleaks (ADR 0013), an open-source
# replacement for GitHub's push protection:
#   pre-commit  scans the staged changes before a commit is created
#   pre-push    scans every commit about to be pushed
# A finding blocks the commit or push. `git commit --no-verify` and
# `git push --no-verify` bypass the hooks; CI still scans the full history.
#
# `install` writes two small wrappers into this clone's hooks directory and
# changes nothing else (no git config). It refuses to overwrite a hook that
# it did not write.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"
# shellcheck source=../common/devtools.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/devtools.sh"

readonly HOOKS=(pre-commit pre-push)
readonly MARKER="atala-secret-hook"
readonly ZERO_SHA="0000000000000000000000000000000000000000"

usage() {
  cat <<'EOF'
Usage: git-hooks.sh install [--container] [--dry-run]
       git-hooks.sh uninstall [--dry-run]
       git-hooks.sh status
       git-hooks.sh run <pre-commit|pre-push> [git hook arguments]
       git-hooks.sh --help

Secret push protection for this clone with gitleaks and .gitleaks.toml:
the pre-commit hook scans staged changes, the pre-push hook scans the
commits being pushed. A finding blocks the operation.

Commands:
  install     Write the pre-commit and pre-push hooks into the clone's hooks
              directory (git rev-parse --git-path hooks). Refuses to replace
              hooks not written by this script.
  uninstall   Remove the hooks written by this script.
  status      Show which hooks are installed and which gitleaks is used.
  run         Run a hook (used by the installed wrappers).

Options:
  --container   Hooks use the pinned gitleaks image when gitleaks is not
                installed (no network; may pull the image once).
  --dry-run     Print what would change.

Without gitleaks (and without --container) the hooks block with a message.
Bypass once with `git commit --no-verify` or `git push --no-verify`.

Exit codes:
  0  Success, or no secret found.
  1  A secret was found, or the scan could not run.
  2  Invalid arguments.
  3  gitleaks unavailable (hooks).
EOF
}

hooks_dir() { git -C "${ATALA_ROOT}" rev-parse --path-format=absolute --git-path hooks; }

is_ours() { [[ -f "$1" ]] && grep -q "${MARKER}" "$1"; }

cmd_install() {
  local dir hook path container=0
  while (($# > 0)); do
    case "$1" in
      --container) container=1 ;;
      --dry-run) ATALA_DRY_RUN=1 ;;
      *) usage_error "Unknown argument for install: $1" ;;
    esac
    shift
  done
  dir="$(hooks_dir)"
  for hook in "${HOOKS[@]}"; do
    path="${dir}/${hook}"
    if [[ -e "${path}" ]] && ! is_ours "${path}"; then
      die "${EXIT_FAILURE}" "${path} exists and was not written by this script; merge it by hand (call: automation/security/git-hooks.sh run ${hook})"
    fi
  done
  run mkdir -p "${dir}"
  for hook in "${HOOKS[@]}"; do
    path="${dir}/${hook}"
    if [[ "${ATALA_DRY_RUN}" == "1" ]]; then
      log_info "[DRY-RUN] would write ${path}"
      continue
    fi
    printf '%s\n' \
      '#!/usr/bin/env bash' \
      "# ${MARKER}: written by automation/security/git-hooks.sh install (ADR 0013)." \
      '# Remove with: automation/security/git-hooks.sh uninstall' \
      "export ATALA_USE_CONTAINER=\"\${ATALA_USE_CONTAINER:-${container}}\"" \
      "exec \"\$(git rev-parse --show-toplevel)/automation/security/git-hooks.sh\" run ${hook} \"\$@\"" |
      write_atomic "${path}"
    chmod 0755 "${path}"
    log_ok "Installed ${path}"
  done
}

cmd_uninstall() {
  local dir hook path
  while (($# > 0)); do
    case "$1" in
      --dry-run) ATALA_DRY_RUN=1 ;;
      *) usage_error "Unknown argument for uninstall: $1" ;;
    esac
    shift
  done
  dir="$(hooks_dir)"
  for hook in "${HOOKS[@]}"; do
    path="${dir}/${hook}"
    if is_ours "${path}"; then
      run rm -f -- "${path}"
      log_ok "Removed ${path}"
    elif [[ -e "${path}" ]]; then
      log_warn "Kept ${path}: not written by this script"
    fi
  done
}

cmd_status() {
  local dir hook path
  dir="$(hooks_dir)"
  for hook in "${HOOKS[@]}"; do
    path="${dir}/${hook}"
    if is_ours "${path}"; then
      printf '%-11s installed (%s)\n' "${hook}" "${path}"
    elif [[ -e "${path}" ]]; then
      printf '%-11s other hook present (%s)\n' "${hook}" "${path}"
    else
      printf '%-11s not installed\n' "${hook}"
    fi
  done
  # Report what the installed hooks will use.
  if grep -qs 'ATALA_USE_CONTAINER:-1' "${dir}/pre-commit" "${dir}/pre-push"; then
    ATALA_USE_CONTAINER=1
  fi
  resolve_tool gitleaks ro
  if ((${#TOOL_CMD[@]} == 0)); then
    printf 'gitleaks    unavailable (install it, or install the hooks with --container)\n'
  else
    printf 'gitleaks    %s\n' "${TOOL_CMD[0]}$([[ "${TOOL_CMD[0]}" == docker ]] && printf ' (%s)' "${GITLEAKS_IMAGE}")"
  fi
}

# leaks <description> <gitleaks git args...> : scan; exit 1 on a finding.
leaks() {
  local what="$1" rc=0
  shift
  resolve_tool gitleaks ro
  if ((${#TOOL_CMD[@]} == 0)); then
    log_error "Secret scan (${what}) cannot run: gitleaks is not installed."
    log_error "Install gitleaks, or reinstall the hooks with --container, or bypass once with --no-verify."
    exit "${EXIT_MISSING_DEP}"
  fi
  cd "${ATALA_ROOT}"
  "${TOOL_CMD[@]}" git --no-banner --redact --config .gitleaks.toml "$@" . || rc=$?
  case "${rc}" in
    0) return 0 ;;
    1)
      log_error "Secret scan (${what}): possible secret found, ${what} blocked."
      log_error "Remove it (rotate it if it is real). For a false positive, add a reviewed allowlist entry to .gitleaks.toml."
      exit "${EXIT_FAILURE}"
      ;;
    *)
      log_error "Secret scan (${what}): gitleaks failed (exit ${rc})."
      exit "${EXIT_FAILURE}"
      ;;
  esac
}

hook_pre_commit() {
  leaks commit --pre-commit --staged
}

# stdin: "<local ref> <local sha> <remote ref> <remote sha>" per pushed ref.
hook_pre_push() {
  local remote="${1:-origin}" lref lsha rref rsha range
  while read -r lref lsha rref rsha; do
    [[ -n "${lsha:-}" && "${lsha}" != "${ZERO_SHA}" ]] || continue # deletion
    if [[ "${rsha}" != "${ZERO_SHA}" ]] && git -C "${ATALA_ROOT}" cat-file -e "${rsha}^{commit}" 2>/dev/null; then
      range="${rsha}..${lsha}"
    else
      # New branch (or unknown remote tip): commits not on the remote yet.
      range="${lsha} --not --remotes=${remote}"
    fi
    log_info "Secret scan of ${lref} -> ${rref} (${range})"
    leaks push "--log-opts=${range}"
  done
}

(($# > 0)) || usage_error "A command is required"
case "$1" in
  -h | --help)
    usage
    exit "${EXIT_OK}"
    ;;
  install)
    shift
    cmd_install "$@"
    ;;
  uninstall)
    shift
    cmd_uninstall "$@"
    ;;
  status) cmd_status ;;
  run)
    [[ $# -ge 2 ]] || usage_error "run requires a hook name"
    hook="$2"
    shift 2
    case "${hook}" in
      pre-commit) hook_pre_commit ;;
      pre-push) hook_pre_push "$@" ;;
      *) usage_error "Unknown hook: ${hook}" ;;
    esac
    ;;
  *) usage_error "Unknown command: $1" ;;
esac
