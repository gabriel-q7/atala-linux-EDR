#!/usr/bin/env bash
#
# Curated Atomic Red Team (ART) atomics for Atala, run in a disposable KVM
# guest.
#
# Decision and rules: docs/adr/0007-atomic-red-team-scenarios.md
# Allowlist:          tests/atomic/curated.toml
#
# Host side (nothing from ART runs here): download the pinned ART files as
# data into results/atomic/cache/<commit>/, check each against the SHA-256
# in curated.toml, and render each selected atomic into a plain script
# (art_render.py refuses non-allowlisted, excluded, non-Linux or non-sh/bash
# atomics, and commands that reach an address other than loopback and the
# guest's test address, or look destructive). --render-only stops here.
#
# Guest side: one KVM boot per atomic. The guest is the Docker-built Debian
# root filesystem (build-art-rootfs.sh) booted as an initramfs with the host
# kernel and systemd as init: RAM only, no disk, no network device
# (-nic none), QEMU seccomp sandbox. The guest adds a test address
# (192.0.2.10, TEST-NET-1) to lo, so network rules can be exercised
# without any packet leaving it. Each boot starts from the same clean
# filesystem, so nothing an atomic changes survives it; ART cleanup commands
# are never run. A second initramfs appended per atomic carries the rendered
# script, the pinned ART files, atala, atala-sensor and
# art-guest/guest-run.sh, which refuses to run outside such a guest.
# Evidence comes back on the second serial port only.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: run-atomics.sh [options]

Options:
  --render-only    Fetch, verify and render; boot nothing.
  --guid GUID      Select one allowlisted atomic (repeatable).
  --role ROLE      Select by role: trigger, blind-spot, control, load
                   (repeatable; adds to --guid). Default: every allowlisted atomic.
  --offline        Do not download; use the existing ART cache only.
  --sensor PATH    atala-sensor with an embedded eBPF object
                   (default: target/debug/atala-sensor; build with make sensor).
  --atala PATH     atala binary (default: atala next to the sensor).
  --kernel PATH    Guest kernel (default: /boot/vmlinuz-$(uname -r) or the
                   newest readable /boot/vmlinuz*).
  --memory MIB     Guest memory (default: 2048; the root filesystem is in RAM).
  --dry-run        Print the plan and exit.
  -h, --help       Show this help.

Output: results/atomic/<UTC>-run/ (or -render/), excluded from Git:
index.json and per atomic attack.sh, plan.env, optional prereq.sh; after a
run also console.log, output.log and result.json per atomic, plus
results.json, summary.txt and manifest.sha256.

Status per atomic:
  control, blind-spot   pass when no alert is raised, else unexpected-alert.
  trigger, load         match when every rule id named in expect_phase4 was
                        raised, else check (the prediction text may be
                        conditional; read it with the evidence).
  any                   guest-error when the guest did not finish or refused.

Exit codes:
  0  Rendered, or every atomic ran with no guest-error and no
     unexpected-alert.
  1  Verification failed, an atomic was refused, or a run failed.
  2  Invalid arguments.
  3  python3 (with PyYAML), curl, sha256sum, qemu-system-x86_64, cpio,
     gzip, jq or docker is missing.
  4  KVM or the Docker daemon is not usable, or no readable kernel.
EOF
}

render_only=0
offline=0
select_args=()
sensor="${ATALA_ROOT}/target/debug/atala-sensor"
atala_bin=""
kernel=""
memory=2048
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
    --sensor)
      sensor="${2:-}"
      shift
      ;;
    --atala)
      atala_bin="${2:-}"
      shift
      ;;
    --kernel)
      kernel="${2:-}"
      shift
      ;;
    --memory)
      memory="${2:-}"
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
if [[ ! "${memory}" =~ ^[0-9]+$ ]] || ((memory < 1024)); then
  usage_error "--memory must be a number >= 1024"
fi

refuse_root
require_cmd python3 sha256sum
((offline == 1)) || require_cmd curl
# The renderer runs isolated (-I): no user site-packages, no current
# directory on sys.path, so nothing in the cache can be imported.
python3 -I -c 'import tomllib, yaml' 2>/dev/null ||
  die "${EXIT_MISSING_DEP}" "python3 >= 3.11 with PyYAML is required (tomllib, yaml)"

curated="${ATALA_ROOT}/tests/atomic/curated.toml"
renderer="${ATALA_ROOT}/automation/testing/art_render.py"
guest_run="${ATALA_ROOT}/automation/testing/art-guest/guest-run.sh"
results="${ATALA_RESULTS_DIR:-${ATALA_ROOT}/results}"

if ((render_only == 0)); then
  require_cmd qemu-system-x86_64 cpio gzip jq timeout docker
  if [[ -z "${kernel}" ]]; then
    kernel="/boot/vmlinuz-$(uname -r)"
    [[ -r "${kernel}" ]] || kernel="$(find /boot -maxdepth 1 -name 'vmlinuz*' -readable -print 2>/dev/null | sort | tail -n 1)"
  fi
  [[ -n "${kernel}" && -r "${kernel}" ]] || die "${EXIT_UNSUPPORTED}" "No readable kernel image (use --kernel PATH)"
  [[ -r /dev/kvm && -w /dev/kvm ]] || die "${EXIT_UNSUPPORTED}" "/dev/kvm is not usable by this user"
  [[ -x "${sensor}" ]] || die "${EXIT_FAILURE}" "Sensor binary not found: ${sensor} (run make sensor)"
  "${sensor}" version | grep -q 'eBPF object: embedded' ||
    die "${EXIT_FAILURE}" "${sensor} has no embedded eBPF object (run make sensor)"
  atala_bin="${atala_bin:-$(dirname "${sensor}")/atala}"
  [[ -x "${atala_bin}" ]] || die "${EXIT_FAILURE}" "atala binary not found: ${atala_bin} (build it, or use --atala PATH)"
fi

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
  printf '[DRY-RUN] would fetch %s pinned files into %s, verify SHA-256 and render into %s/atomic/<UTC>-*\n' \
    "$(pinned_files | wc -l)" "${cache}" "${results}"
  if ((render_only == 0)); then
    printf '[DRY-RUN] would build the guest rootfs (build-art-rootfs.sh) and boot, per atomic: qemu-system-x86_64 -machine q35,accel=kvm -m %s -nic none -no-reboot -kernel %s (initramfs root, atala.art=1)\n' \
      "${memory}" "${kernel}"
  fi
  exit "${EXIT_OK}"
fi

# --- Fetch, verify, render -----------------------------------------------------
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
if ((render_only == 1)); then out="$(new_evidence_dir atomic render)"; else out="$(new_evidence_dir atomic run)"; fi
rmdir "${out}" # art_render.py creates it and refuses to reuse one.
python3 -I "${renderer}" render --curated "${curated}" --cache "${cache}" --out "${out}" "${select_args[@]}" ||
  exit "${EXIT_FAILURE}"
if ((render_only == 1)); then
  log_ok "Review the rendered scripts in ${out} before running them in the guest"
  exit "${EXIT_OK}"
fi

# --- Guest ---------------------------------------------------------------------
rootfs="$(ATALA_QUIET=1 "${ATALA_ROOT}/automation/testing/build-art-rootfs.sh" --atala "${atala_bin}")" ||
  die "${EXIT_FAILURE}" "Building the guest root filesystem failed"
log_info "Guest rootfs ${rootfs}; kernel ${kernel}"

# Rule ids the evaluation recognises in expect_phase4 text.
known_rules="$(grep -rhoE '^id *= *"[^"]+"' "${ATALA_ROOT}/rules" | sed -E 's/^id *= *"([^"]+)"/\1/' | sort -u)"

# section <output.log> <name>: text between the markers, without CRs and
# without the lines the T1574.006 preload library prints from every process.
section() {
  tr -d '\r' <"$1" |
    sed -n "/^ATALA-ART-BEGIN $2\$/,/^ATALA-ART-END-SECTION $2 /p" | sed '1d;$d' |
    grep -vxE 'Loaded Atomic Red Team Library successfully!|Unloading Atomic Red Team preload\.\.\.' || true
}

failures=0
work="$(mktemp -d "${out}/.work.XXXXXX")"
trap 'rm -rf "${work}"' EXIT
while IFS=$'\t' read -r guid role expect; do
  dir="${out}/${guid}"
  # shellcheck source=/dev/null
  budget="$(. "${dir}/plan.env" && printf '%s' "${ART_BUDGET}")"
  log_info "Atomic ${guid} (${role}, budget ${budget}s)"

  # Payload initramfs: everything under /opt/atala-art, owned by root.
  rm -rf "${work:?}/p" && mkdir -p "${work}/p/opt/atala-art/bin"
  cp "${guest_run}" "${work}/p/opt/atala-art/guest-run.sh"
  cp "${dir}/plan.env" "${dir}/attack.sh" "${work}/p/opt/atala-art/"
  [[ -f "${dir}/prereq.sh" ]] && cp "${dir}/prereq.sh" "${work}/p/opt/atala-art/"
  cp -r "${cache}/atomics" "${work}/p/opt/atala-art/atomics"
  cp "${atala_bin}" "${work}/p/opt/atala-art/bin/atala"
  cp "${sensor}" "${work}/p/opt/atala-art/bin/atala-sensor"
  chmod -R go-w "${work}/p"
  (cd "${work}/p" && find . -mindepth 1 -print0 | cpio --null -o -H newc -R 0:0 --quiet) | gzip -1 >"${work}/payload.cpio.gz"
  cat "${rootfs}" "${work}/payload.cpio.gz" >"${work}/initrd.img"

  set +e
  timeout "$((budget + 120))" qemu-system-x86_64 \
    -machine "q35,accel=kvm" -cpu host -smp 2 -m "${memory}" \
    -kernel "${kernel}" -initrd "${work}/initrd.img" \
    -append "console=ttyS0 rdinit=/sbin/init atala.art=1 panic=-1 quiet systemd.show_status=0" \
    -display none -monitor none -nic none -no-reboot \
    -serial "file:${dir}/console.log" -serial "file:${dir}/output.log" \
    -sandbox "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"
  qemu_rc=$?
  set -e
  rm -f "${work}/initrd.img"

  log="${dir}/output.log"
  # Unreadable evidence is a guest-error, never "no alerts".
  evidence_ok=1
  section "${log}" alerts | jq -e 'type == "array"' >/dev/null 2>&1 || evidence_ok=0
  section "${log}" sessions | jq -e 'type == "array" and length == 1' >/dev/null 2>&1 || evidence_ok=0
  actual="$(section "${log}" alerts | jq -r '.[].rule_id' 2>/dev/null | sort -u | paste -sd, -)" || actual=""
  expected="$(grep -oE '[a-z]+\.[a-z0-9-]+' <<<"${expect}" | grep -Fxf <(printf '%s\n' "${known_rules}") | sort -u | paste -sd, -)" || expected=""
  # From the final line, which the guest writes after its own output.
  attack_rc="$(tr -d '\r' <"${log}" | sed -n 's/^ATALA-ART-END rc=0 attack_rc=\([0-9]*\)$/\1/p')"
  if ! tr -d '\r' <"${log}" | grep -q '^ATALA-ART-END rc=0' || ((evidence_ok == 0)); then
    status="guest-error"
  elif [[ "${role}" == control || "${role}" == blind-spot ]]; then
    if [[ -z "${actual}" ]]; then status="pass"; else status="unexpected-alert"; fi
  else
    missing="$(comm -23 <(tr ',' '\n' <<<"${expected}" | sed '/^$/d') <(tr ',' '\n' <<<"${actual}" | sed '/^$/d') | paste -sd, -)"
    if [[ -z "${missing}" ]]; then status="match"; else status="check"; fi
  fi
  case "${status}" in guest-error | unexpected-alert) failures=$((failures + 1)) ;; esac
  jq -n --arg guid "${guid}" --arg role "${role}" --arg status "${status}" \
    --arg expected "${expected}" --arg actual "${actual}" --arg expect_text "${expect}" \
    --arg qemu_rc "${qemu_rc}" --arg attack_rc "${attack_rc:-}" \
    '{guid: $guid, role: $role, status: $status, qemu_rc: ($qemu_rc | tonumber), attack_rc: $attack_rc,
      expected_rules: ($expected | split(",") | map(select(. != ""))),
      actual_rules: ($actual | split(",") | map(select(. != ""))), expect_phase4: $expect_text}' >"${dir}/result.json"
  printf '%-16s %-10s %-36s expected=[%s] actual=[%s]\n' "${status}" "${role}" "${guid}" "${expected}" "${actual}" >&2
done < <(jq -r '.atomics[] | [.guid, .role, (.expect_phase4 | gsub("[\t\n]"; " "))] | @tsv' "${out}/index.json")

rm -rf "${work}"
jq -s '.' "${out}"/*/result.json >"${out}/results.json"
{
  printf 'Atala ART run %s\n' "$(utc_iso)"
  printf 'Atomic Red Team (c) Red Canary, MIT licence; %s at %s\n' "$(jq -r .repository "${out}/index.json")" "${commit}"
  printf 'kernel=%s rootfs=%s\nsensor=%s\n' "${kernel}" "${rootfs}" "$("${sensor}" version)"
  printf 'Technique ids are MITRE ATT&CK(R) Enterprise ids as ART maps them at that commit;\n'
  printf 'names, tactics and links: docs/08-testing-strategy.md, "ATT&CK mapping".\n'
  printf 'MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.\n'
  printf 'Results for the listed atomics only; not an ATT&CK coverage or detection rate.\n\n'
  # Each row ends with the technique's page on attack.mitre.org
  # (T1136.001 -> /techniques/T1136/001/).
  jq -r --slurpfile idx "${out}/index.json" '
    ($idx[0].atomics | map({key: .guid, value: .technique}) | from_entries) as $tech
    | .[] | ($tech[.guid] // "?") as $t
    | [.status, .role, .guid, $t, ("expected=" + (.expected_rules | join(","))),
       ("actual=" + (.actual_rules | join(","))),
       ("https://attack.mitre.org/techniques/" + ($t | gsub("\\."; "/")) + "/")] | @tsv' "${out}/results.json"
} >"${out}/summary.txt"
"${ATALA_ROOT}/automation/evidence/generate-manifest.sh" "${out}" >/dev/null

if ((failures > 0)); then
  log_error "${failures} atomic(s) with guest-error or unexpected-alert; see ${out}/summary.txt"
  exit "${EXIT_FAILURE}"
fi
log_ok "Run finished; see ${out}/summary.txt"
