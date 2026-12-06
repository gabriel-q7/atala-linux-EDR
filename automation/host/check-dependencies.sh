#!/usr/bin/env bash
#
# Report which development tools are installed and their versions.
# Read-only. Does not install anything.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: check-dependencies.sh [--json] [--strict] [--help]

Report development tool availability and versions for Atala Linux.

Options:
  --json     Print a JSON document to stdout instead of a text table.
  --strict   Exit 3 if any tool in the "required" or "build" category is missing.
  -h, --help Show this help.

Categories:
  required        Needed by every automation script.
  build           Needed to build and test the Rust code.
  recommended     Needed for full static analysis and config validation.
  ebpf            Needed later for eBPF development (Phase 2).
  virtualization  Needed for kernel-facing VM tests.
  containers      Optional: containerized userspace tooling.
  optional        Evaluated alternatives, not used by the build.

Exit codes:
  0  Report produced (and, with --strict, nothing essential missing).
  2  Invalid arguments.
  3  --strict was given and a required/build tool is missing.
EOF
}

format="text"
strict=0
while (($# > 0)); do
  case "$1" in
    --json) format="json" ;;
    --strict) strict=1 ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

require_cmd jq

# name|category|probe-command
TOOLS=(
  "bash|required|bash"
  "git|required|git"
  "make|required|make"
  "jq|required|jq"
  "sha256sum|required|sha256sum"
  "cargo|build|cargo"
  "rustc|build|rustc"
  "rustfmt|build|rustfmt"
  "cargo-clippy|build|cargo-clippy"
  "shellcheck|recommended|shellcheck"
  "shfmt|recommended|shfmt"
  "python3|recommended|python3"
  "sqlite3|recommended|sqlite3"
  "clang|ebpf|clang"
  "llvm-strip|ebpf|llvm-strip"
  "bpftool|ebpf|bpftool"
  "bpf-linker|ebpf|bpf-linker"
  "qemu-system-x86_64|virtualization|qemu-system-x86_64"
  "qemu-img|virtualization|qemu-img"
  "virsh|virtualization|virsh"
  "docker|containers|docker"
  "docker-compose-plugin|containers|docker"
  "docker-compose|containers|docker-compose"
  "go|optional|go"
)

entries=()
missing_essential=()
for spec in "${TOOLS[@]}"; do
  IFS='|' read -r name category probe <<<"${spec}"
  available=false
  version=""
  if have "${probe}"; then
    version="$(tool_version "${name}")"
    available=true
    # The compose plugin is a docker subcommand; check it separately.
    if [[ "${name}" == "docker-compose-plugin" && -z "${version}" ]]; then
      available=false
    fi
  fi
  if [[ "${available}" == "false" && ("${category}" == "required" || "${category}" == "build") ]]; then
    missing_essential+=("${name}")
  fi
  entries+=("$(jq -cn --arg name "${name}" --arg category "${category}" \
    --argjson available "${available}" --arg version "${version}" \
    '{name: $name, category: $category, available: $available, version: $version}')")
done

tools_json="$(printf '%s\n' "${entries[@]}" | jq -cs '.')"
missing_json="$(printf '%s\n' "${missing_essential[@]+"${missing_essential[@]}"}" | jq -cRs 'split("\n") | map(select(length > 0))')"

if [[ "${format}" == "json" ]]; then
  jq -n --argjson tools "${tools_json}" --argjson missing "${missing_json}" \
    '{tools: $tools, essential_missing: $missing}'
else
  printf '%-24s %-15s %-10s %s\n' "TOOL" "CATEGORY" "STATUS" "VERSION"
  jq -r '.[] | [.name, .category, (if .available then "available" else "MISSING" end), .version] | @tsv' \
    <<<"${tools_json}" |
    while IFS=$'\t' read -r n c s v; do
      printf '%-24s %-15s %-10s %s\n' "${n}" "${c}" "${s}" "${v}"
    done
  if ((${#missing_essential[@]} > 0)); then
    log_warn "Missing required/build tools: ${missing_essential[*]}"
  fi
fi

if [[ "${strict}" == "1" && ${#missing_essential[@]} -gt 0 ]]; then
  exit "${EXIT_MISSING_DEP}"
fi
exit "${EXIT_OK}"
