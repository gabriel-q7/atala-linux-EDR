#!/usr/bin/env bash
#
# Curated Atomic Red Team (ART) atomics for Atala: fetch, verify and render.
#
# Decision and rules: adr/0007-atomic-red-team-scenarios.md
# Allowlist:          tests/atomic/curated.toml
#
# This script runs nothing from ART on the host. It downloads the pinned ART
# files as data into results/atomic/cache/<commit>/, checks every file
# against the SHA-256 recorded in curated.toml, and renders each selected
# atomic into a plain shell script for review (art_render.py refuses
# non-allowlisted, excluded, non-Linux or non-sh/bash atomics, and rendered
# commands that reach a non-loopback address or look destructive).
#
# Running the rendered atomics happens only in the disposable KVM guest
# (qemu -snapshot, no NIC); that step needs the prepared guest image and is
# not implemented yet. Until then only --render-only is accepted.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: run-atomics.sh --render-only [options]

Options:
  --render-only    Fetch, verify and render; boot nothing (required for now).
  --guid GUID      Select one allowlisted atomic (repeatable).
  --role ROLE      Select by role: trigger, blind-spot, control, load
                   (repeatable). Default: every allowlisted atomic.
  --offline        Do not download; use the existing cache only.
  --dry-run        Print the plan and exit.
  -h, --help       Show this help.

Output: results/atomic/<UTC>-render/ (excluded from Git) with one directory
per atomic (attack.sh, optional prereq.sh, plan.env) and index.json.

Exit codes:
  0  Rendered.
  1  A file failed verification, or an atomic was refused.
  2  Invalid arguments.
  3  python3 (with PyYAML), curl or sha256sum is missing.
EOF
}

render_only=0
offline=0
select_args=()
while (($# > 0)); do
  case "$1" in
    --render-only) render_only=1 ;;
    --offline) offline=1 ;;
    --guid)
      [[ "${2:-}" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] ||
        usage_error "--guid needs a full lowercase GUID"
      select_args+=(--guid "$2")
      shift
      ;;
    --role)
      case "${2:-}" in trigger | blind-spot | control | load) ;; *) usage_error "--role must be trigger, blind-spot, control or load" ;; esac
      select_args+=(--role "$2")
      shift
      ;;
    --dry-run) ATALA_DRY_RUN=1 ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

((render_only == 1)) || usage_error "Running atomics in the guest is not implemented yet; use --render-only"

refuse_root
require_cmd python3 sha256sum
((offline == 1)) || require_cmd curl
# The renderer runs isolated (-I): no user site-packages, no current
# directory on sys.path, so nothing in the cache can be imported.
python3 -I -c 'import tomllib, yaml' 2>/dev/null ||
  die "${EXIT_MISSING_DEP}" "python3 >= 3.11 with PyYAML is required (tomllib, yaml)"

curated="${ATALA_ROOT}/tests/atomic/curated.toml"
renderer="${ATALA_ROOT}/automation/testing/art_render.py"
results="${ATALA_RESULTS_DIR:-${ATALA_ROOT}/results}"

# pinned_files: "<path> <sha256>" per line from [source.sha256].
pinned_files() {
  python3 -I -c 'import sys, tomllib
cur = tomllib.load(open(sys.argv[1], "rb"))
for rel, digest in cur["source"]["sha256"].items():
    print(rel, digest)' "${curated}"
}
commit="$(python3 -I -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["source"]["commit"])' "${curated}")"
[[ "${commit}" =~ ^[0-9a-f]{40}$ ]] || die "${EXIT_FAILURE}" "curated.toml: invalid pinned commit"
cache="${results}/atomic/cache/${commit}"

log_info "ART commit ${commit}; cache ${cache}"
if [[ "${ATALA_DRY_RUN}" == "1" ]]; then
  printf '[DRY-RUN] would fetch %s pinned files into %s, verify SHA-256 and render into %s/atomic/<UTC>-render\n' \
    "$(pinned_files | wc -l)" "${cache}" "${results}"
  exit "${EXIT_OK}"
fi

if ((offline == 0)); then
  mkdir -p "${cache}"
  while read -r rel digest; do
    [[ "${rel}" =~ ^atomics/[A-Za-z0-9._/-]+$ && "${rel}" != *..* ]] || die "${EXIT_FAILURE}" "Unsafe path in curated.toml: ${rel}"
    dest="${cache}/${rel}"
    if [[ -f "${dest}" ]] && [[ "$(sha256sum "${dest}" | cut -d' ' -f1)" == "${digest}" ]]; then
      continue
    fi
    mkdir -p "$(dirname "${dest}")"
    log_info "Fetching ${rel}"
    curl -fsSL --proto '=https' --max-time 60 -o "${dest}.part" \
      "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/${commit}/${rel}" ||
      die "${EXIT_FAILURE}" "Download failed: ${rel}"
    mv -f "${dest}.part" "${dest}"
  done < <(pinned_files)
fi

python3 -I "${renderer}" verify --curated "${curated}" --cache "${cache}" || exit "${EXIT_FAILURE}"
out="$(new_evidence_dir atomic render)"
rmdir "${out}" # art_render.py creates it and refuses to reuse one.
python3 -I "${renderer}" render --curated "${curated}" --cache "${cache}" --out "${out}" "${select_args[@]}" ||
  exit "${EXIT_FAILURE}"
log_ok "Review the rendered scripts in ${out} before running them in the guest"
