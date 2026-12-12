#!/usr/bin/env bash
#
# Software composition analysis (ADR 0013) for the three lock files: the
# workspace (Cargo.lock), the eBPF programs (sensor/ebpf/Cargo.lock) and the
# fuzz harness (fuzz/Cargo.lock), the last two outside the workspace.
#
#   cargo-deny   advisories (RustSec), licences, sources and bans, per
#                deny.toml. The full policy; used in CI.
#   cargo-audit  advisories only, when cargo-deny is not installed.
#   osv-scanner  advisories only, pinned container, with --container when
#                neither is installed. Needs network: it sends package names
#                and versions to osv.dev, never source code.
#
# The advisory ignores in deny.toml apply to every tool. Read-only, apart
# from the advisory database the tools cache under ~/.cargo.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"
# shellcheck source=../common/devtools.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/devtools.sh"
# shellcheck source=../common/appsec.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/appsec.sh"

usage() {
  cat <<'EOF'
Usage: sca.sh [--strict] [--container] [--output-dir DIR] [--help]

Check dependencies of Cargo.lock, sensor/ebpf/Cargo.lock and fuzz/Cargo.lock for known
vulnerabilities, unmaintained or yanked crates, licences and sources.
Uses cargo-deny (full policy, deny.toml), else cargo-audit (advisories only),
else with --container the pinned osv-scanner image (advisories only).
Evidence goes to results/security/<timestamp>-sca/.

Options:
  --strict          Treat a skipped check as a failure, including licence and
                    source checks skipped because cargo-deny is missing.
  --container       Allow the osv-scanner container fallback. May pull an
                    image; the container needs network to query osv.dev.
  --output-dir DIR  Evidence directory instead of results/security/.
  -h, --help        Show this help.

Exit codes:
  0  No policy violation (checks may be SKIPPED without --strict).
  1  A violation, a tool failure, or (--strict) a skipped check.
  2  Invalid arguments.
EOF
}

out=""
while (($# > 0)); do
  case "$1" in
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
appsec_evidence_dir sca "${out}"

# name -> manifest directory
readonly TARGETS=(workspace:. ebpf:sensor/ebpf fuzz:fuzz)

# lock_path <manifest dir> : the lock file, relative to the repository root.
lock_path() { [[ "$1" == "." ]] && printf 'Cargo.lock' || printf '%s/Cargo.lock' "$1"; }

# lock_line <lock file> <crate> <version> : line of that package's entry.
lock_line() {
  awk -v n="name = \"$2\"" -v v="version = \"$3\"" '
    $0 == n { at = NR; next }
    at && $0 == v { print at; exit }
    /^\[\[package\]\]/ { at = 0 }' "$1" 2>/dev/null
}

# Advisory IDs ignored in deny.toml, one per line.
ignored_ids() {
  have python3 || return 0
  python3 -I -c '
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    adv = tomllib.load(f).get("advisories", {})
for e in adv.get("ignore", []):
    print(e["id"] if isinstance(e, dict) else e)
' deny.toml
}
mapfile -t IGNORED < <(ignored_ids)
((${#IGNORED[@]} == 0)) || log_info "Ignored advisories (deny.toml): ${IGNORED[*]}"

# --- cargo-deny ----------------------------------------------------------------------
if have cargo-deny; then
  for t in "${TARGETS[@]}"; do
    name="deny-${t%%:*}" dir="${t#*:}" rc=0
    log_info "Running ${name}"
    # The eBPF crate's own rust-toolchain.toml selects nightly there; cargo
    # metadata needs nothing else. deny.toml is always the repository's.
    cargo deny --manifest-path "${dir}/Cargo.toml" --config deny.toml --locked --format json \
      check --show-stats advisories bans licenses sources \
      >"${APPSEC_OUT}/${name}.stdout" 2>"${APPSEC_OUT}/${name}.json" || rc=$?
    # cargo-deny writes diagnostics (JSON lines) to stderr.
    jq -r 'select(.type == "diagnostic") | .fields
      | select(.severity == "error")
      | "  \(.code // "-")  \(.message)"' "${APPSEC_OUT}/${name}.json" >&2 2>/dev/null || true
    before=${#APPSEC_FINDINGS[@]}
    lock="$(lock_path "${dir}")"
    while IFS=$'\t' read -r code span message; do
      read -r crate version _ <<<"${span}"
      appsec_annotate error "${lock}" "$(lock_line "${lock}" "${crate:-}" "${version:-}")" \
        "cargo-deny: ${code}" "${message}${span:+ (${crate} ${version})}"
    done < <(jq -r 'select(.type == "diagnostic") | .fields | select(.severity == "error")
      | [(.code // "-"), (.labels[0].span // ""), .message] | @tsv' \
      "${APPSEC_OUT}/${name}.json" 2>/dev/null || true)
    if ((rc != 0 && ${#APPSEC_FINDINGS[@]} == before)); then
      appsec_annotate error "${lock}" "" "cargo-deny: ${name}" \
        "cargo-deny exited ${rc} without a policy diagnostic (lock file out of date, network?); see ${name}.json in the report."
    fi
    if ((rc == 0)); then appsec_pass "${name}"; else appsec_fail "${name}" "see ${name}.json"; fi
  done
  appsec_finish "SCA"
fi

# --- cargo-audit (advisories only) ------------------------------------------------------
if have cargo-audit; then
  ignore_args=()
  for id in "${IGNORED[@]}"; do ignore_args+=(--ignore "${id}"); done
  for t in "${TARGETS[@]}"; do
    name="audit-${t%%:*}" dir="${t#*:}" rc=0
    log_info "Running ${name}"
    cargo audit --file "${dir}/Cargo.lock" --deny unmaintained --deny unsound --deny yanked \
      --json "${ignore_args[@]}" >"${APPSEC_OUT}/${name}.json" 2>"${APPSEC_OUT}/${name}.log" || rc=$?
    jq -r '(.vulnerabilities.list[]?, (.warnings // {} | .[][]?))
      | "  \(.advisory.id // .kind)  \(.package.name) \(.package.version)  \(.advisory.title // "")"' \
      "${APPSEC_OUT}/${name}.json" >&2 2>/dev/null || true
    lock="$(lock_path "${dir}")"
    while IFS=$'\t' read -r id pkg title; do
      read -r crate version <<<"${pkg}"
      appsec_annotate error "${lock}" "$(lock_line "${lock}" "${crate}" "${version}")" \
        "cargo-audit: ${id}" "${pkg}: ${title}"
    done < <(jq -r '(.vulnerabilities.list[]?, (.warnings // {} | .[][]?))
      | [(.advisory.id // .kind), "\(.package.name) \(.package.version)", (.advisory.title // "")] | @tsv' \
      "${APPSEC_OUT}/${name}.json" 2>/dev/null || true)
    if ((rc == 0)); then appsec_pass "${name}"; else appsec_fail "${name}" "see ${name}.json"; fi
  done
  appsec_skip licenses-sources-bans "cargo-deny not installed"
  appsec_finish "SCA"
fi

# --- osv-scanner container (advisories only) -----------------------------------------------
resolve_tool osv-scanner ro network
if [[ "${ATALA_USE_CONTAINER}" == "1" && ${#TOOL_CMD[@]} -gt 0 ]]; then
  for t in "${TARGETS[@]}"; do
    name="osv-${t%%:*}" dir="${t#*:}" rc=0
    log_info "Running ${name}"
    "${TOOL_CMD[@]}" scan source --format json --lockfile "${dir}/Cargo.lock" \
      >"${APPSEC_OUT}/${name}.json" 2>"${APPSEC_OUT}/${name}.log" || rc=$?
    # Exit 1 means vulnerabilities were found; anything else above 1 is an error.
    if ((rc > 1)) || ! jq -e '.results' "${APPSEC_OUT}/${name}.json" >/dev/null 2>&1; then
      appsec_fail "${name}" "osv-scanner exited ${rc}, see ${name}.log"
      continue
    fi
    # Drop advisories ignored in deny.toml (matched by ID or alias).
    open="$(jq -c --args '
      [ .results[].packages[] | .package as $p | .vulnerabilities[]
        | select(([.id] + (.aliases // [])) as $ids
                 | any($ARGS.positional[]; . as $i | any($ids[]; . == $i)) | not)
        | {id, package: $p.name, version: $p.version, summary} ]' \
      "${IGNORED[@]}" <"${APPSEC_OUT}/${name}.json")"
    jq -r '.[] | "  \(.id)  \(.package) \(.version)  \(.summary // "")"' <<<"${open}" >&2
    lock="$(lock_path "${dir}")"
    while IFS=$'\t' read -r id pkg summary; do
      read -r crate version <<<"${pkg}"
      appsec_annotate error "${lock}" "$(lock_line "${lock}" "${crate}" "${version}")" \
        "osv-scanner: ${id}" "${pkg}: ${summary}"
    done < <(jq -r '.[] | [.id, "\(.package) \(.version)", (.summary // "")] | @tsv' <<<"${open}")
    if [[ "$(jq length <<<"${open}")" == "0" ]]; then
      appsec_pass "${name}"
    else
      appsec_fail "${name}" "$(jq length <<<"${open}") open advisory(ies)"
    fi
  done
  appsec_skip licenses-sources-bans "cargo-deny not installed"
  appsec_finish "SCA"
fi

appsec_skip advisories "install cargo-deny (or cargo-audit), or use --container"
appsec_skip licenses-sources-bans "cargo-deny not installed"
appsec_finish "SCA"
