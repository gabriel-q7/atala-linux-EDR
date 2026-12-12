#!/usr/bin/env bash
#
# Check that a release version is consistent everywhere (ADR 0014). The
# source of truth is `version` in [workspace.package] of Cargo.toml; the
# release tag is "v" + that version. Checks:
#   - the version is a SemVer 2.0.0 version (MAJOR.MINOR.PATCH[-PRE])
#   - deployments/arch/PKGBUILD pkgver matches (pre-release suffix aside)
#   - CHANGELOG.md has a "## [VERSION] - YYYY-MM-DD" section
#   - every Cargo.lock (workspace, sensor/ebpf, fuzz) records the crates that
#     take the workspace version at that version, so `--locked` builds and
#     cargo-deny do not fail on a stale lockfile after a bump
#   - with --tag, the tag is exactly "v" + version
# Prints the version on stdout. Read-only.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: check-version.sh [--tag TAG] [--notes FILE] [--help]

Check the release version in Cargo.toml, the Arch PKGBUILD, CHANGELOG.md and
the Cargo.lock files, and print it.

Options:
  --tag TAG     Also require TAG == "v<version>" (release builds).
  --notes FILE  Write the version's CHANGELOG section to FILE (release notes).
  -h, --help    Show this help.

Exit codes:
  0  Consistent.
  1  A mismatch, a stale lockfile, or a missing CHANGELOG section.
  2  Invalid arguments.
EOF
}

tag=""
notes=""
while (($# > 0)); do
  case "$1" in
    --tag)
      [[ $# -ge 2 ]] || usage_error "--tag requires a value"
      tag="$2"
      shift
      ;;
    --notes)
      [[ $# -ge 2 ]] || usage_error "--notes requires a value"
      notes="$2"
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
failures=0
fail() {
  log_error "$*"
  failures=$((failures + 1))
}

# version in [workspace.package], without a TOML parser dependency.
version="$(awk '
  /^\[/ { in_pkg = ($0 == "[workspace.package]") ; next }
  in_pkg && /^version[[:space:]]*=/ { gsub(/^[^"]*"|".*$/, ""); print; exit }' Cargo.toml)"
[[ -n "${version}" ]] || die "${EXIT_FAILURE}" "No version in [workspace.package] of Cargo.toml"

semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'
[[ "${version}" =~ ${semver} ]] || fail "Cargo.toml: '${version}' is not a SemVer version"
core="${version%%-*}"

pkgver="$(sed -n 's/^pkgver=//p' deployments/arch/PKGBUILD | head -n 1)"
[[ "${pkgver}" == "${core}" ]] || fail "deployments/arch/PKGBUILD: pkgver=${pkgver}, expected ${core}"

if ! grep -qE "^## \[${version//./\\.}\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md; then
  fail "CHANGELOG.md: no '## [${version}] - YYYY-MM-DD' section"
fi

# Crates whose manifest says version.workspace = true carry this version;
# the excluded crates' lockfiles (sensor/ebpf, fuzz) depend on some of them
# by path and must be refreshed too (cargo update -p <crate> in each).
workspace_crates=()
while IFS= read -r manifest; do
  if grep -qE '^version(\.workspace[[:space:]]*=[[:space:]]*true|[[:space:]]*=[[:space:]]*\{[[:space:]]*workspace[[:space:]]*=[[:space:]]*true)' "${manifest}"; then
    workspace_crates+=("$(awk -F'"' '/^\[package\]/ { p = 1; next } /^\[/ { p = 0 } p && /^name[[:space:]]*=/ { print $2; exit }' "${manifest}")")
  fi
done < <(git ls-files '*Cargo.toml')
for lock in Cargo.lock sensor/ebpf/Cargo.lock fuzz/Cargo.lock; do
  [[ -f "${lock}" ]] || continue
  while IFS=' ' read -r name locked; do
    fail "${lock}: ${name} is ${locked}, expected ${version} (run: cargo update -p ${name} --offline in $(dirname "${lock}"))"
  done < <(awk -v want="${version}" -v names="${workspace_crates[*]}" '
    BEGIN { n = split(names, list, " "); for (i = 1; i <= n; i++) ours[list[i]] = 1 }
    /^\[\[package\]\]/ { name = ""; next }
    /^name = / { gsub(/^name = "|"$/, ""); name = $0; next }
    /^version = / && (name in ours) { gsub(/^version = "|"$/, ""); if ($0 != want) print name, $0 }' "${lock}")
done

if [[ -n "${tag}" && "${tag}" != "v${version}" ]]; then
  fail "tag '${tag}' does not match the version: expected 'v${version}'"
fi

if [[ -n "${notes}" ]]; then
  awk -v h="## [${version}]" '
    index($0, h) == 1 { on = 1; next }
    on && /^## \[/ { exit }
    on && /^\[[^]]+\]: / { exit }
    on { print }' CHANGELOG.md | write_atomic "${notes}"
fi

((failures == 0)) || exit "${EXIT_FAILURE}"
log_ok "Version ${version} is consistent${tag:+ with tag ${tag}}"
printf '%s\n' "${version}"
