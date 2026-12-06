#!/usr/bin/env bash
#
# Print compact run metadata (JSON) for an evidence directory:
# timestamp, pseudonymous host id, distribution, kernel, architecture,
# tool versions and repository revision.
#
# Privacy: no hostname, user name, paths, environment variables or file
# contents are included.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: collect-system-info.sh [--scenario NAME] [--output FILE] [--help]

Options:
  --scenario NAME  Scenario label stored in the metadata (default: unspecified).
  --output FILE    Write JSON to FILE instead of stdout.
  -h, --help       Show this help.

Exit codes:
  0  Metadata produced.
  2  Invalid arguments.
  3  jq is not installed.
EOF
}

scenario="unspecified"
output=""
while (($# > 0)); do
  case "$1" in
    --scenario)
      [[ $# -ge 2 && -n "$2" ]] || usage_error "--scenario requires a value"
      scenario="$2"
      shift
      ;;
    --output)
      [[ $# -ge 2 && -n "$2" ]] || usage_error "--output requires a value"
      output="$2"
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

require_cmd jq

git_commit="unknown"
git_dirty="unknown"
if have git && git -C "${ATALA_ROOT}" rev-parse --git-dir >/dev/null 2>&1; then
  git_commit="$(git -C "${ATALA_ROOT}" rev-parse --short=12 HEAD 2>/dev/null || printf 'none')"
  if [[ -n "$(git -C "${ATALA_ROOT}" status --porcelain 2>/dev/null)" ]]; then
    git_dirty="true"
  else
    git_dirty="false"
  fi
fi

execution_env="host"
if have systemd-detect-virt; then
  virt="$(systemd-detect-virt 2>/dev/null || true)"
  [[ -n "${virt}" && "${virt}" != "none" ]] && execution_env="${virt}"
fi

json="$(jq -n \
  --arg schema "atala.run-metadata/v1" \
  --arg ts "$(utc_iso)" \
  --arg host_id "$(host_id)" \
  --arg env "${execution_env}" \
  --arg scenario "${scenario}" \
  --arg distro "$(os_release_value PRETTY_NAME)" \
  --arg distro_id "$(os_release_value ID)" \
  --arg kernel "$(uname -r)" \
  --arg arch "$(uname -m)" \
  --arg bash_v "${BASH_VERSION}" \
  --arg rustc "$(tool_version rustc)" \
  --arg cargo "$(tool_version cargo)" \
  --arg jq_v "$(tool_version jq)" \
  --arg shellcheck "$(tool_version shellcheck)" \
  --arg shfmt "$(tool_version shfmt)" \
  --arg commit "${git_commit}" \
  --arg dirty "${git_dirty}" \
  '{schema: $schema, timestamp: $ts, host_id: $host_id, execution_environment: $env,
    scenario: $scenario,
    system: {distribution: $distro, distribution_id: $distro_id, kernel: $kernel, architecture: $arch},
    tools: {bash: $bash_v, rustc: $rustc, cargo: $cargo, jq: $jq_v, shellcheck: $shellcheck, shfmt: $shfmt},
    repository: {commit: $commit, dirty: $dirty}}')"

if [[ -n "${output}" ]]; then
  printf '%s\n' "${json}" | write_atomic "${output}"
else
  printf '%s\n' "${json}"
fi
