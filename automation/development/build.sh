#!/usr/bin/env bash
#
# Build the Atala workspace. Only writes inside target/.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: build.sh [--release] [--help]

Build all workspace crates with the locked dependency set.

Options:
  --release   Optimized build (target/release).
  -h, --help  Show this help.

Exit codes:
  0  Build succeeded.
  1  Build failed.
  2  Invalid arguments.
  3  cargo is not installed.
EOF
}

profile="debug"
cargo_args=(build --workspace --locked)
while (($# > 0)); do
  case "$1" in
    --release)
      profile="release"
      cargo_args+=(--release)
      ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

require_cmd cargo
cd "${ATALA_ROOT}"

log_info "Building workspace (${profile})"
if ! cargo "${cargo_args[@]}"; then
  die "${EXIT_FAILURE}" "Build failed"
fi

target_dir="$(cargo metadata --format-version 1 --no-deps 2>/dev/null | jq -r '.target_directory' 2>/dev/null || true)"
[[ -n "${target_dir}" ]] || target_dir="${ATALA_ROOT}/target"
binary="${target_dir}/${profile}/atala"
if [[ ! -x "${binary}" ]]; then
  die "${EXIT_FAILURE}" "Build reported success but ${binary} is missing"
fi
log_ok "Built $("${binary}" version | head -n 1)"
printf '%s\n' "${binary}"
