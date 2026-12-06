#!/usr/bin/env bash
#
# Behaviour tests for the Atala automation scripts. Output is TAP
# (https://testanything.org) so automation/testing/run-tests.sh can record
# each test as evidence.
#
# All tests are unprivileged and write only to a temporary directory.

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
AUTO="${ROOT}/automation"

usage() {
  cat <<'EOF'
Usage: test-automation.sh [--help]

Run behaviour tests for automation scripts and print TAP output.
Exit code 0 if every test passed, 1 otherwise.
EOF
}
case "${1:-}" in
  -h | --help)
    usage
    exit 0
    ;;
  "") ;;
  *)
    printf 'Unknown argument: %s\n' "$1" >&2
    exit 2
    ;;
esac

export LC_ALL=C
TMP="$(mktemp -d)"
export ATALA_RESULTS_DIR="${TMP}/results"
export ATALA_VM_DIR="${TMP}/vm"
export ATALA_QUIET=1
BG_PIDS=()
cleanup() {
  local p
  for p in "${BG_PIDS[@]+"${BG_PIDS[@]}"}"; do kill "${p}" 2>/dev/null || true; done
  rm -rf -- "${TMP}"
}
trap cleanup EXIT

n=0
failed=0

# t <description> <function>
# Each test runs as an asynchronous job: errexit is ignored inside if/||
# contexts, but an async subshell keeps "set -e", so every failing step of a
# test function fails the test.
t() {
  local desc="$1" fn="$2" log="${TMP}/test-output.log" rc=0
  n=$((n + 1))
  "${fn}" >"${log}" 2>&1 &
  wait "$!" || rc=$?
  if ((rc == 0)); then
    printf 'ok %d - %s\n' "${n}" "${desc}"
  else
    failed=$((failed + 1))
    printf 'not ok %d - %s\n' "${n}" "${desc}"
    tail -n 20 "${log}" | sed 's/^/# /'
  fi
}

skip() {
  n=$((n + 1))
  printf 'ok %d - %s # SKIP %s\n' "${n}" "$1" "$2"
}

have() { command -v "$1" >/dev/null 2>&1; }

executable_scripts() {
  find "${AUTO}" -type f -name '*.sh' -perm -u+x | sort
}

# --- generic CLI conventions ---------------------------------------------------
test_help_all() {
  local s
  while IFS= read -r s; do
    "${s}" --help | grep -q '^Usage:' || {
      echo "no usage: ${s}"
      return 1
    }
  done < <(executable_scripts)
}

test_bad_args_all() {
  local s rc
  while IFS= read -r s; do
    rc=0
    "${s}" --definitely-not-an-option >/dev/null 2>&1 || rc=$?
    [[ "${rc}" -eq 2 ]] || {
      echo "${s}: expected exit 2, got ${rc}"
      return 1
    }
  done < <(executable_scripts)
}

# --- host checks -----------------------------------------------------------------
test_ebpf_json() {
  "${AUTO}/host/check-ebpf.sh" --json |
    jq -e '(.kernel.release | length > 0) and (.btf.vmlinux | type == "boolean")
           and (.indicators | has("kernel_supports_ringbuf")) and (.notes | length > 0)' >/dev/null
}

test_virt_json() {
  "${AUTO}/host/check-virtualization.sh" --json |
    jq -e '(.kvm.device_present | type == "boolean") and has("vm_testing_ready")' >/dev/null
}

test_deps_json() {
  "${AUTO}/host/check-dependencies.sh" --json |
    jq -e '.tools | map(select(.name == "jq"))[0].available == true' >/dev/null
}

test_discover_host() {
  local out="${TMP}/discovery"
  "${AUTO}/host/discover-host.sh" --output-dir "${out}" >/dev/null
  jq -e '.schema == "atala.host-discovery/v1" and (.host_id | test("^[0-9a-f]{12}$|^unknown$"))' \
    "${out}/host-discovery.json" >/dev/null
  grep -q '^# Host Discovery Report' "${out}/host-discovery.md"
}

test_discover_privacy() {
  local out="${TMP}/discovery-privacy" user host
  "${AUTO}/host/discover-host.sh" --output-dir "${out}" >/dev/null
  user="$(id -un)"
  host="$(cat /proc/sys/kernel/hostname 2>/dev/null || true)"
  # Short or generic names would match unrelated words; only check distinctive ones.
  if [[ ${#user} -ge 4 && "${user}" != "root" ]] && grep -qiwF -- "${user}" "${out}"/*; then
    echo "user name leaked"
    return 1
  fi
  if [[ ${#host} -ge 4 ]] && grep -qiF -- "${host}" "${out}"/*; then
    echo "hostname leaked"
    return 1
  fi
  if grep -qF -- "${HOME}" "${out}"/*; then
    echo "home path leaked"
    return 1
  fi
  if [[ -r /etc/machine-id ]] && grep -qF -- "$(cat /etc/machine-id)" "${out}"/*; then
    echo "raw machine-id leaked"
    return 1
  fi
}

test_discover_stdout_writes_nothing() {
  local before after
  mkdir -p "${ATALA_RESULTS_DIR}"
  before="$(find "${ATALA_RESULTS_DIR}" -type f 2>/dev/null | wc -l)"
  "${AUTO}/host/discover-host.sh" --stdout | jq -e '.schema' >/dev/null
  after="$(find "${ATALA_RESULTS_DIR}" -type f 2>/dev/null | wc -l)"
  [[ "${before}" == "${after}" ]]
}

# --- evidence ---------------------------------------------------------------------
test_system_info() {
  "${AUTO}/evidence/collect-system-info.sh" --scenario unit-check |
    jq -e '.scenario == "unit-check" and (.system.kernel | length > 0) and (.repository | has("commit"))' >/dev/null
}

test_manifest_roundtrip() {
  local d="${TMP}/manifest"
  mkdir -p "${d}/sub"
  printf 'a\n' >"${d}/a.txt"
  printf 'b\n' >"${d}/sub/b.txt"
  "${AUTO}/evidence/generate-manifest.sh" "${d}"
  [[ "$(wc -l <"${d}/manifest.sha256")" -eq 2 ]]
  "${AUTO}/evidence/generate-manifest.sh" --verify "${d}"
}

test_manifest_detects_tampering() {
  local d="${TMP}/manifest-tamper"
  mkdir -p "${d}"
  printf 'original\n' >"${d}/a.txt"
  "${AUTO}/evidence/generate-manifest.sh" "${d}"
  printf 'changed\n' >"${d}/a.txt"
  ! "${AUTO}/evidence/generate-manifest.sh" --verify "${d}" 2>/dev/null
}

test_manifest_detects_extra_file() {
  local d="${TMP}/manifest-extra"
  mkdir -p "${d}"
  printf 'a\n' >"${d}/a.txt"
  "${AUTO}/evidence/generate-manifest.sh" "${d}"
  printf 'new\n' >"${d}/added.txt"
  ! "${AUTO}/evidence/generate-manifest.sh" --verify "${d}" 2>/dev/null
}

test_diagnostics() {
  local d="${TMP}/diag"
  "${AUTO}/evidence/collect-diagnostics.sh" --output-dir "${d}" --log-lines 50 >/dev/null
  jq -e '.schema == "atala.diagnostics/v1" and (.sources | has("kernel_log"))' "${d}/diagnostics.json" >/dev/null
  "${AUTO}/evidence/generate-manifest.sh" --verify "${d}"
}

test_diagnostics_privacy() {
  local d="${TMP}/diag-privacy" host
  "${AUTO}/evidence/collect-diagnostics.sh" --output-dir "${d}" --log-lines 50 >/dev/null
  host="$(cat /proc/sys/kernel/hostname 2>/dev/null || true)"
  if [[ ${#host} -ge 4 ]] && grep -rqiF -- "${host}" "${d}"; then
    echo "hostname leaked into diagnostics"
    return 1
  fi
  if grep -rqF -- "${HOME}" "${d}"; then
    echo "home path leaked into diagnostics"
    return 1
  fi
}

# --- benchmarking and reporting -------------------------------------------------------
BENCH_DIR="${TMP}/results/benchmarks/20000101T000000Z-selftest"

test_measure_process() {
  sleep 30 &
  local pid=$!
  BG_PIDS+=("${pid}")
  mkdir -p "$(dirname "${BENCH_DIR}")"
  "${AUTO}/benchmarking/measure-process.sh" --pid "${pid}" --duration 2 --interval 1 \
    --scenario selftest --output-dir "${BENCH_DIR}" >/dev/null
  kill "${pid}" 2>/dev/null || true
  jq -e '.kind == "benchmark" and .measured.samples == 2 and .completed == true
         and .targets.idle_cpu_percent_max == 1.0' "${BENCH_DIR}/summary.json" >/dev/null
  [[ "$(wc -l <"${BENCH_DIR}/samples.csv")" -eq 3 ]]
}

test_measure_missing_process() {
  local rc=0
  "${AUTO}/benchmarking/measure-process.sh" --pid 999999999 --duration 1 >/dev/null 2>&1 || rc=$?
  [[ "${rc}" -eq 2 ]]
}

test_footprint() {
  local f="${TMP}/footprint.bin"
  head -c 2048 /dev/zero >"${f}"
  "${AUTO}/benchmarking/measure-footprint.sh" "${f}" |
    jq -e '.measured.total_bytes == 2048 and .within_target == true' >/dev/null
}

test_report_benchmark() {
  [[ -f "${BENCH_DIR}/summary.json" ]] || {
    echo "depends on measure-process test"
    return 1
  }
  "${AUTO}/reporting/generate-report.sh" "${BENCH_DIR}" >/dev/null
  grep -q 'Measurements vs. targets' "${BENCH_DIR}/report.md"
  "${AUTO}/evidence/generate-manifest.sh" --verify "${BENCH_DIR}"
}

test_report_refuses_tampered_evidence() {
  local d="${TMP}/tampered"
  cp -r "${BENCH_DIR}" "${d}"
  printf 'x\n' >>"${d}/samples.csv"
  ! "${AUTO}/reporting/generate-report.sh" "${d}" >/dev/null 2>&1
}

test_aggregate() {
  local out="${TMP}/summary.md"
  "${AUTO}/reporting/aggregate-results.sh" --output "${out}"
  grep -q '20000101T000000Z-selftest' "${out}"
  grep -q '## Host compatibility observations' "${out}"
}

# --- VM tooling ------------------------------------------------------------------------
test_vm_lifecycle() {
  local base="${TMP}/base.img" cmd rc=0
  qemu-img create -q -f raw "${base}" 16M
  # Dry run must not create anything.
  "${AUTO}/testing/test-vm.sh" create --name dry --base-image "${base}" --dry-run 2>/dev/null
  [[ ! -e "${ATALA_VM_DIR}/dry" ]] || {
    echo "dry-run created files"
    return 1
  }
  "${AUTO}/testing/test-vm.sh" create --name selftest --base-image "${base}"
  qemu-img snapshot -l "${ATALA_VM_DIR}/selftest/disk.qcow2" | grep -qw clean
  # Refuses to overwrite.
  if "${AUTO}/testing/test-vm.sh" create --name selftest --base-image "${base}" 2>/dev/null; then
    echo "create overwrote an existing VM"
    return 1
  fi
  # Revert needs explicit confirmation.
  "${AUTO}/testing/test-vm.sh" revert --name selftest >/dev/null 2>&1 || rc=$?
  [[ "${rc}" -eq 2 ]] || {
    echo "revert without --yes returned ${rc}"
    return 1
  }
  "${AUTO}/testing/test-vm.sh" revert --name selftest --yes
  if [[ -r /dev/kvm && -w /dev/kvm ]] && have qemu-system-x86_64; then
    cmd="$("${AUTO}/testing/test-vm.sh" command --name selftest)"
    [[ "${cmd}" == *"-nic none"* && "${cmd}" == *"-sandbox on"* ]]
    [[ "${cmd}" != *virtfs* && "${cmd}" != *usb* && "${cmd}" != *spice* ]]
  fi
}

# --- repository checks -------------------------------------------------------------------
test_check_repo() {
  "${AUTO}/development/check-repo.sh"
}

test_lint_shell_syntax() {
  "${AUTO}/development/lint.sh" --shell-only
}

printf 'TAP version 13\n'
t "all automation scripts provide --help" test_help_all
t "all automation scripts reject unknown arguments with exit 2" test_bad_args_all
t "check-ebpf.sh --json emits expected structure" test_ebpf_json
t "check-virtualization.sh --json emits expected structure" test_virt_json
t "check-dependencies.sh --json reports jq" test_deps_json
t "discover-host.sh writes JSON and Markdown reports" test_discover_host
t "discover-host.sh output contains no user, hostname, home path or machine-id" test_discover_privacy
t "discover-host.sh --stdout writes no files" test_discover_stdout_writes_nothing
t "collect-system-info.sh emits run metadata" test_system_info
t "generate-manifest.sh creates and verifies a manifest" test_manifest_roundtrip
t "generate-manifest.sh --verify detects modified files" test_manifest_detects_tampering
t "generate-manifest.sh --verify detects unlisted files" test_manifest_detects_extra_file
t "collect-diagnostics.sh writes diagnostics and a valid manifest" test_diagnostics
t "collect-diagnostics.sh output contains no hostname or home path" test_diagnostics_privacy
t "measure-process.sh samples a live process" test_measure_process
t "measure-process.sh rejects a missing process with exit 2" test_measure_missing_process
t "measure-footprint.sh measures file sizes" test_footprint
t "generate-report.sh renders a benchmark report and keeps manifest valid" test_report_benchmark
t "generate-report.sh refuses tampered evidence" test_report_refuses_tampered_evidence
t "aggregate-results.sh summarizes evidence" test_aggregate
if have qemu-img; then
  t "test-vm.sh lifecycle: dry-run, create, no-overwrite, guarded revert, isolated command" test_vm_lifecycle
else
  skip "test-vm.sh lifecycle" "qemu-img not installed"
fi
t "check-repo.sh passes on the repository" test_check_repo
t "lint.sh --shell-only passes" test_lint_shell_syntax
printf '1..%d\n' "${n}"

((failed == 0))
