#!/usr/bin/env bash
#
# Repository consistency checks: structure, naming, script conventions,
# JSON/TOML validity, Markdown links, ADR sections and obvious secrets.
# Read-only.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"
# shellcheck source=../common/devtools.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/devtools.sh"

usage() {
  cat <<'EOF'
Usage: check-repo.sh [--help]

Checks:
  structure    Required files and directories exist.
  naming       No legacy project name remains (the CLI is "atala").
  scripts      Shell scripts have a bash shebang, strict mode, --help,
               correct executable bit, and no eval.
  json         Every *.json file parses.
  toml         Every *.toml file parses (needs python3 >= 3.11).
  links        Relative Markdown links point to existing files.
  adr          ADRs contain all required sections.
  secrets      No private keys or common token formats are committed.
  ebpf-policy  The eBPF programs use no helper or program type that can change
               kernel behaviour (signals, return overrides, user-memory writes,
               LSM, XDP, TC, socket filters).

Exit codes:
  0  All checks passed (a check may be SKIPPED if its tool is missing).
  1  At least one check failed.
  2  Invalid arguments.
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

cd "${ATALA_ROOT}"
failures=0
fail() {
  log_error "$*"
  failures=$((failures + 1))
}

# Files searched by content checks (excludes generated and VCS data).
list_files() {
  find . \( -path ./.git -o -path ./target -o -path ./sensor/ebpf/target -o -path ./results -o -path ./graphify-out \
    -o -path ./deployments/arch/src -o -path ./deployments/arch/pkg \) -prune -o \
    -type f "$@" -print | sed 's|^\./||' | sort
}

# --- structure -----------------------------------------------------------------
REQUIRED=(
  README.md CONTRIBUTING.md CHANGELOG.md LICENSE .gitignore Makefile Cargo.toml Cargo.lock
  docs/01-project-overview.md docs/02-requirements.md docs/03-system-architecture.md
  docs/04-security-model.md docs/05-linux-compatibility.md docs/06-performance-requirements.md
  docs/07-detection-strategy.md docs/08-testing-strategy.md docs/09-privacy-policy.md
  docs/10-development-roadmap.md docs/11-installation-and-operations.md
  deployments/install.sh deployments/arch/PKGBUILD deployments/systemd/atala-sensor@.service
  docs/adr/README.md docs/adr/0001-implementation-language.md docs/adr/0002-ebpf-framework.md
  docs/adr/0003-local-ipc.md docs/adr/0004-storage-engine.md
  cmd/atala/Cargo.toml cmd/atala/src/main.rs internal/Cargo.toml internal/src/lib.rs
  docs/adr/0005-on-demand-inventory.md docs/adr/0006-sensor-design.md docs/adr/0007-atomic-red-team-scenarios.md
  internal/protocol/Cargo.toml internal/protocol/src/lib.rs
  sensor/common/Cargo.toml sensor/common/src/lib.rs
  sensor/ebpf/Cargo.toml sensor/ebpf/src/main.rs
  sensor/rust/Cargo.toml sensor/rust/src/main.rs
  internal/README.md sensor/README.md rules/README.md configs/atala.example.toml
  deployments/README.md automation/README.md tests/README.md
  docs/compatibility/README.md docs/compatibility/kernel-matrix.md docs/compatibility/distribution-matrix.md
  results/README.md reports/README.md
  docs/adr/0013-appsec-baseline.md docs/security/advisories.md deny.toml .gitleaks.toml
  automation/security/semgrep/atala.yml fuzz/Cargo.toml
  reports/templates/test-report.md reports/templates/security-report.md reports/templates/benchmark-report.md
)
before="${failures}"
for f in "${REQUIRED[@]}"; do
  [[ -e "${f}" ]] || fail "structure: missing ${f}"
done
((failures == before)) && log_ok "structure: ${#REQUIRED[@]} required paths present"

# --- naming ----------------------------------------------------------------------
# The legacy name is assembled at runtime so this file does not match itself.
legacy="sent""inel"
before="${failures}"
mapfile -t files < <(list_files)
if hits="$(grep -nIi -- "${legacy}" "${files[@]}" 2>/dev/null)"; then
  fail "naming: legacy project name found:"
  printf '%s\n' "${hits}" >&2
fi
((failures == before)) && log_ok "naming: no legacy project name"

# --- scripts ---------------------------------------------------------------------
before="${failures}"
mapfile -t scripts < <(list_shell_scripts)
for s in "${scripts[@]}"; do
  first="$(head -n 1 "${s}")"
  [[ "${first}" == "#!/usr/bin/env bash" ]] || fail "scripts: ${s}: shebang must be '#!/usr/bin/env bash'"
  if grep -q '^# shellcheck shell=bash' "${s}"; then
    # Sourced library: must not be executable.
    [[ ! -x "${s}" ]] || fail "scripts: ${s}: sourced library should not be executable"
  else
    [[ -x "${s}" ]] || fail "scripts: ${s}: not executable"
    grep -q '^set -Eeuo pipefail' "${s}" || fail "scripts: ${s}: missing 'set -Eeuo pipefail'"
    grep -q -- '--help' "${s}" || fail "scripts: ${s}: no --help handling"
  fi
  if grep -nE '(^|[;&|[:space:]])eval([[:space:]]|$)' "${s}" | grep -vE '^[0-9]+:[[:space:]]*#' >/dev/null; then
    fail "scripts: ${s}: uses eval"
  fi
done
((failures == before)) && log_ok "scripts: ${#scripts[@]} scripts follow conventions"

# --- json -------------------------------------------------------------------------
before="${failures}"
mapfile -t json_files < <(list_files -name '*.json')
if have jq; then
  for j in "${json_files[@]}"; do
    jq -e . "${j}" >/dev/null 2>&1 || fail "json: invalid ${j}"
  done
  ((failures == before)) && log_ok "json: ${#json_files[@]} files valid"
else
  log_warn "json: SKIPPED (jq not installed)"
fi

# --- toml -------------------------------------------------------------------------
before="${failures}"
mapfile -t toml_files < <(list_files -name '*.toml')
if have python3 && python3 -c 'import tomllib' 2>/dev/null; then
  for t in "${toml_files[@]}"; do
    python3 -I -c 'import sys, tomllib; tomllib.load(open(sys.argv[1], "rb"))' "${t}" 2>/dev/null ||
      fail "toml: invalid ${t}"
  done
  ((failures == before)) && log_ok "toml: ${#toml_files[@]} files valid"
else
  log_warn "toml: SKIPPED (python3 >= 3.11 with tomllib not available)"
fi

# --- links ------------------------------------------------------------------------
before="${failures}"
mapfile -t md_files < <(list_files -name '*.md')
link_count=0
for md in "${md_files[@]}"; do
  md_dir="$(dirname -- "${md}")"
  while IFS= read -r target; do
    target="${target%%#*}"
    [[ -n "${target}" ]] || continue
    case "${target}" in http://* | https://* | mailto:*) continue ;; esac
    link_count=$((link_count + 1))
    [[ -e "${md_dir}/${target}" ]] || fail "links: ${md}: broken link '${target}'"
  done < <(grep -oE '\]\([^) ]+\)' "${md}" | sed -E 's/^\]\(//; s/\)$//' || true)
done
((failures == before)) && log_ok "links: ${link_count} relative links resolve"

# --- adr --------------------------------------------------------------------------
before="${failures}"
SECTIONS=("## Context" "## Considered options" "## Evaluation criteria" "## Decision"
  "## Consequences" "## Risks" "## Validation still required")
mapfile -t adrs < <(find docs/adr -name '[0-9][0-9][0-9][0-9]-*.md' | sort)
for a in "${adrs[@]}"; do
  for sec in "${SECTIONS[@]}"; do
    grep -qF -- "${sec}" "${a}" || fail "adr: ${a}: missing section '${sec}'"
  done
done
((failures == before)) && log_ok "adr: ${#adrs[@]} ADRs contain required sections"

# --- ebpf-policy ------------------------------------------------------------------
# Observation only (docs/04-security-model.md): reject behaviour-changing
# helpers and program types anywhere in the eBPF sources.
before="${failures}"
forbidden='bpf_send_signal|bpf_override_return|bpf_probe_write_user|bpf_sys_bpf|macros::(lsm|xdp|classifier|socket_filter|cgroup_skb|sk_msg|fmod_ret)|#\[(lsm|xdp|classifier|socket_filter|cgroup_skb|sk_msg|fmod_ret)'
if [[ -d sensor/ebpf/src ]]; then
  while IFS= read -r hit; do
    fail "ebpf-policy: forbidden helper or program type: ${hit}"
  done < <(grep -rnE "${forbidden}" sensor/ebpf/src | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//' || true)
fi
((failures == before)) && log_ok "ebpf-policy: no behaviour-changing helpers or program types"

# --- secrets ----------------------------------------------------------------------
before="${failures}"
secret_re='-----BEGIN [A-Z ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}'
if hits="$(grep -nIE -- "${secret_re}" "${files[@]}" 2>/dev/null | grep -v '^automation/development/check-repo.sh:')"; then
  fail "secrets: possible secret material:"
  printf '%s\n' "${hits}" >&2
fi
((failures == before)) && log_ok "secrets: none detected"

if ((failures > 0)); then
  log_error "check-repo: ${failures} problem(s) found"
  exit "${EXIT_FAILURE}"
fi
log_ok "check-repo: all checks passed"
