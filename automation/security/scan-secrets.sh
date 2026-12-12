#!/usr/bin/env bash
#
# Secret scanning with gitleaks (ADR 0013): the working tree and, with
# --history, every commit reachable in the repository. Findings are redacted
# in the report. Read-only: the repository is mounted read-only when the
# container fallback is used.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"
# shellcheck source=../common/devtools.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/devtools.sh"
# shellcheck source=../common/appsec.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/appsec.sh"

usage() {
  cat <<'EOF'
Usage: scan-secrets.sh [--history] [--strict] [--container] [--output-dir DIR] [--help]

Scan for committed secrets with gitleaks and the repository's .gitleaks.toml:
  tree      every file in the working tree (build output and evidence excluded)
  history   every commit (with --history)

Reports (JSON, secrets redacted) go to results/security/<timestamp>-secrets/.

Options:
  --history         Also scan the full git history.
  --strict          Treat a skipped scan (gitleaks unavailable) as a failure.
  --container       Use the pinned gitleaks image if gitleaks is not installed.
                    May pull an image; the container has no network.
  --output-dir DIR  Evidence directory instead of results/security/.
  -h, --help        Show this help.

Exit codes:
  0  No secrets found (scans may be SKIPPED without --strict).
  1  A secret was found, a scan failed, or (--strict) a scan was skipped.
  2  Invalid arguments.
EOF
}

history=0
out=""
while (($# > 0)); do
  case "$1" in
    --history) history=1 ;;
    --strict) APPSEC_STRICT=1 ;;
    --container) ATALA_USE_CONTAINER=1 ;;
    --output-dir)
      [[ $# -ge 2 ]] || usage_error "--output-dir requires a value"
      out="$2"
      shift
      ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

cd "${ATALA_ROOT}"
appsec_evidence_dir secrets "${out}"

resolve_tool gitleaks ro
if ((${#TOOL_CMD[@]} == 0)); then
  appsec_skip gitleaks-tree "gitleaks not installed; install it or use --container"
  ((history == 0)) || appsec_skip gitleaks-history "gitleaks not installed"
  appsec_finish "Secret scanning"
fi

# gitleaks_scan <name> <mode> : mode is "dir" (tree) or "git" (history).
# gitleaks exits 1 when it finds a leak and another non-zero code on error.
gitleaks_scan() {
  local name="$1" mode="$2" report="${APPSEC_OUT}/${1}.json" rc=0 count
  log_info "Running ${name}"
  "${TOOL_CMD[@]}" "${mode}" --no-banner --redact --config .gitleaks.toml \
    --report-format json --report-path - . \
    >"${report}" 2>"${APPSEC_OUT}/${name}.log" || rc=$?
  count="$(jq 'length' "${report}" 2>/dev/null || printf '?')"
  case "${rc}" in
    0) appsec_pass "${name}" ;;
    1)
      appsec_fail "${name}" "${count} finding(s), see ${report#"${ATALA_ROOT}"/}"
      jq -r '.[] | "  \(.RuleID)  \(.File):\(.StartLine)  \(.Commit // "" | .[0:12])"' \
        "${report}" >&2 2>/dev/null || true
      while IFS=$'\t' read -r rule file line commit; do
        appsec_annotate error "${file}" "${line}" "gitleaks: ${rule}" \
          "Possible secret (${rule})${commit:+ in commit ${commit}}. Rotate it, then remove it from history; see docs/04-security-model.md section 4.9."
      done < <(jq -r '.[] | [.RuleID, .File, (.StartLine | tostring), (.Commit // "" | .[0:12])] | @tsv' \
        "${report}" 2>/dev/null || true)
      ;;
    *) appsec_fail "${name}" "gitleaks exited ${rc}, see ${name}.log" ;;
  esac
}

gitleaks_scan gitleaks-tree dir
if ((history == 1)); then
  gitleaks_scan gitleaks-history git
fi

appsec_finish "Secret scanning"
