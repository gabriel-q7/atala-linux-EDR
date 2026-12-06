#!/usr/bin/env bash
#
# Create or verify a SHA-256 manifest (manifest.sha256) for an evidence
# directory. Paths in the manifest are relative to the directory.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

readonly MANIFEST="manifest.sha256"

usage() {
  cat <<'EOF'
Usage: generate-manifest.sh [--verify] DIR
       generate-manifest.sh --help

Create DIR/manifest.sha256 covering every regular file in DIR (recursively),
except the manifest itself. With --verify, check an existing manifest.

Exit codes:
  0  Manifest written, or verification passed.
  1  Verification failed.
  2  Invalid arguments or DIR does not exist.
  3  sha256sum is not installed.
EOF
}

verify=0
dir=""
while (($# > 0)); do
  case "$1" in
    --verify) verify=1 ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    -*) usage_error "Unknown option: $1" ;;
    *)
      [[ -z "${dir}" ]] || usage_error "Only one directory may be given"
      dir="$1"
      ;;
  esac
  shift
done

[[ -n "${dir}" ]] || usage_error "Missing DIR"
[[ -d "${dir}" ]] || usage_error "Not a directory: ${dir}"
require_cmd sha256sum find sort

cd "${dir}"

if [[ "${verify}" == "1" ]]; then
  [[ -f "${MANIFEST}" ]] || die "${EXIT_FAILURE}" "No ${MANIFEST} in ${dir}"
  if sha256sum --quiet --strict -c "${MANIFEST}"; then
    # Also detect files added after the manifest was written.
    extra="$(comm -13 <(sed 's/^[0-9a-f]*  //' "${MANIFEST}" | sort) \
      <(find . -type f ! -name "${MANIFEST}" -printf '%P\n' | sort))"
    if [[ -n "${extra}" ]]; then
      log_error "Files not covered by the manifest:"
      printf '  %s\n' "${extra}" >&2
      exit "${EXIT_FAILURE}"
    fi
    log_ok "Manifest verified: ${dir}"
    exit "${EXIT_OK}"
  fi
  log_error "Manifest verification failed: ${dir}"
  exit "${EXIT_FAILURE}"
fi

find . -type f ! -name "${MANIFEST}" ! -name "${MANIFEST}.tmp.*" -printf '%P\0' |
  sort -z |
  xargs -0 -r sha256sum -- |
  write_atomic "${MANIFEST}"

count="$(wc -l <"${MANIFEST}")"
log_ok "Wrote ${MANIFEST} with ${count} entries"
