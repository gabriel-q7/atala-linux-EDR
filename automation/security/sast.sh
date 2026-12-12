#!/usr/bin/env bash
#
# Static application security testing (ADR 0013):
#   semgrep         the repository rules in automation/security/semgrep/,
#                   offline; ERROR findings fail, WARNING findings are listed.
#   clippy-security extra Clippy lints for panics and unchecked arithmetic in
#                   the crates that parse untrusted input (protocol, core,
#                   sensor). Report only: counts per lint, never a failure,
#                   until the baseline is worked down.
# The gating checks that already exist (Clippy -D warnings in lint.sh,
# security-checks.sh, ShellCheck) are not repeated here. Read-only.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"
# shellcheck source=../common/devtools.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/devtools.sh"
# shellcheck source=../common/appsec.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/appsec.sh"

usage() {
  cat <<'EOF'
Usage: sast.sh [--strict] [--container] [--no-clippy] [--output-dir DIR] [--help]

Run semgrep with the repository rules (offline) and a report-only Clippy pass
with security-relevant lints. Evidence goes to
results/security/<timestamp>-sast/: semgrep.sarif, clippy-security.json.

Options:
  --strict          Treat a skipped check (tool unavailable) as a failure.
  --container       Use the pinned semgrep image if semgrep is not installed.
                    May pull an image; the container has no network.
  --no-clippy       Skip the Clippy report (it rebuilds three crates).
  --output-dir DIR  Evidence directory instead of results/security/.
  -h, --help        Show this help.

Exit codes:
  0  No ERROR finding (checks may be SKIPPED without --strict).
  1  An ERROR finding, a tool failure, or (--strict) a skipped check.
  2  Invalid arguments.
EOF
}

out=""
clippy=1
while (($# > 0)); do
  case "$1" in
    --strict) APPSEC_STRICT=1 ;;
    --container) ATALA_USE_CONTAINER=1 ;;
    --no-clippy) clippy=0 ;;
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
appsec_evidence_dir sast "${out}"

# Report-only lints for code that handles untrusted bytes. A panic in the
# collector or sensor is a denial of service; a wrapping length is worse.
readonly SECURITY_LINTS=(
  clippy::indexing_slicing
  clippy::arithmetic_side_effects
  clippy::cast_possible_truncation
  clippy::unwrap_used
  clippy::expect_used
  clippy::panic
)
readonly SECURITY_CRATES=(atala-protocol atala-core atala-sensor)

# --- semgrep ---------------------------------------------------------------------
resolve_tool semgrep ro
if ((${#TOOL_CMD[@]} == 0)); then
  appsec_skip semgrep "semgrep not installed; install it or use --container"
else
  sarif="${APPSEC_OUT}/semgrep.sarif"
  rc=0
  # --no-git-ignore also scans files not committed yet; generated trees are
  # excluded explicitly instead.
  "${TOOL_CMD[@]}" scan --metrics=off --disable-version-check --quiet \
    --config automation/security/semgrep/ --no-git-ignore \
    --exclude .git --exclude target --exclude results --exclude graphify-out \
    --exclude 'reports/generated' --exclude 'fuzz/corpus' --exclude 'fuzz/artifacts' \
    --exclude 'deployments/arch/src' --exclude 'deployments/arch/pkg' \
    --sarif . >"${sarif}" 2>"${APPSEC_OUT}/semgrep.log" || rc=$?
  if ((rc != 0)) || ! jq -e '.runs' "${sarif}" >/dev/null 2>&1; then
    appsec_fail semgrep "semgrep exited ${rc}, see semgrep.log"
  else
    # A result's level defaults to its rule's level.
    findings="$(jq -c '.runs[]
      | (.tool.driver.rules | map({key: .id, value: .defaultConfiguration.level}) | from_entries) as $lv
      | .results[]
      | {level: (.level // $lv[.ruleId] // "warning"), rule: (.ruleId | sub("^.*\\."; "")),
         file: .locations[0].physicalLocation.artifactLocation.uri,
         line: .locations[0].physicalLocation.region.startLine,
         message: .message.text}
      | .at = "\(.file):\(.line)"' \
      "${sarif}")"
    jq -r '"  \(.level | ascii_upcase)  \(.rule)  \(.at)"' <<<"${findings}" | sort >&2
    while IFS=$'\t' read -r level file line rule message; do
      [[ -n "${file}" ]] || continue
      appsec_annotate "${level}" "${file}" "${line}" "semgrep: ${rule}" "${message}"
    done < <(jq -r '[.level, .file, (.line | tostring), .rule, .message] | @tsv' <<<"${findings}")
    errors="$(jq -s '[.[] | select(.level == "error")] | length' <<<"${findings}")"
    warnings="$(jq -s '[.[] | select(.level != "error")] | length' <<<"${findings}")"
    log_info "semgrep: ${errors} error(s), ${warnings} warning(s) for review"
    if ((errors > 0)); then
      appsec_fail semgrep "${errors} ERROR finding(s)"
    else
      appsec_pass semgrep
    fi
  fi
fi

# --- clippy-security (report only) --------------------------------------------------
if ((clippy == 0)); then
  log_info "clippy-security: not requested (--no-clippy)"
elif ! have cargo || ! cargo clippy --version >/dev/null 2>&1; then
  appsec_skip clippy-security "cargo clippy not available"
else
  lint_args=()
  for l in "${SECURITY_LINTS[@]}"; do lint_args+=(-W "${l}"); done
  pkg_args=()
  for c in "${SECURITY_CRATES[@]}"; do pkg_args+=(-p "${c}"); done
  raw="${APPSEC_OUT}/clippy-security.jsonl"
  rc=0
  # Default targets: libraries and binaries, not tests.
  cargo clippy --locked --quiet "${pkg_args[@]}" --message-format=json -- \
    "${lint_args[@]}" >"${raw}" 2>"${APPSEC_OUT}/clippy-security.log" || rc=$?
  if ((rc != 0)); then
    appsec_fail clippy-security "cargo clippy exited ${rc}, see clippy-security.log"
  else
    jq -s --args '
      [ .[] | select(.reason == "compiler-message")
            | .message | select(.code.code as $c | $c != null and ($ARGS.positional | index($c)))
            | {lint: .code.code, file: .spans[0].file_name, line: .spans[0].line_start} ]
      | unique
      | {total: length,
         by_lint: (group_by(.lint) | map({key: .[0].lint, value: length}) | from_entries),
         by_file: (group_by(.file) | map({key: .[0].file, value: length}) | from_entries),
         findings: .}' "${SECURITY_LINTS[@]}" <"${raw}" |
      write_atomic "${APPSEC_OUT}/clippy-security.json"
    rm -f "${raw}"
    jq -r '"clippy-security: \(.total) finding(s) (report only)",
      (.by_lint | to_entries[] | "  \(.key): \(.value)")' \
      "${APPSEC_OUT}/clippy-security.json" >&2
    appsec_pass clippy-security
  fi
fi

appsec_finish "SAST"
