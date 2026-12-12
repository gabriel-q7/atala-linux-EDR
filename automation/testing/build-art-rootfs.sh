#!/usr/bin/env bash
#
# Build the root filesystem of the disposable ART guest (ADR 0007).
#
# Docker builds automation/testing/art-guest/Dockerfile (network is used only
# here, by apt inside the build). The image is then exported and repacked,
# as root inside a --network none container of the same image, into a gzip
# newc cpio archive that the host kernel unpacks as an initramfs. Repacking
# inside the container keeps file ownership and set-id bits (sudo), which an
# unprivileged host-side extraction would lose.
#
# Nothing is ever run as a container workload besides that repacking step:
# the atomics run only in KVM (run-atomics.sh). Nothing on the host outside
# results/atomic/rootfs/ is modified.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: build-art-rootfs.sh [options]

Options:
  --atala PATH     atala binary whose glibc needs are checked against the
                   guest (default: target/debug/atala).
  --force          Rebuild the archive even if one exists for this image.
  --dry-run        Print the plan and exit.
  -h, --help       Show this help.

Prints the path of rootfs.cpio.gz on stdout. Output lives in
results/atomic/rootfs/<image-id>/ (excluded from Git) with image.txt
(image id, base digest, guest glibc, package list).

Exit codes:
  0  Built (or already present).
  1  Build failed, or the guest glibc is older than the binaries need.
  2  Invalid arguments.
  3  docker, gzip or objdump is missing.
  4  The Docker daemon is not reachable by this user.
EOF
}

atala_bin="${ATALA_ROOT}/target/debug/atala"
force=0
while (($# > 0)); do
  case "$1" in
    --atala)
      atala_bin="${2:-}"
      shift
      ;;
    --force) force=1 ;;
    --dry-run) ATALA_DRY_RUN=1 ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

refuse_root
require_cmd docker gzip objdump
context="${ATALA_ROOT}/automation/testing/art-guest"
tag="atala-art-guest:local"

if [[ "${ATALA_DRY_RUN}" == "1" ]]; then
  printf '[DRY-RUN] would docker build %s as %s, export it and repack it into results/atomic/rootfs/<image-id>/rootfs.cpio.gz\n' \
    "${context}" "${tag}"
  exit "${EXIT_OK}"
fi
docker info >/dev/null 2>&1 || die "${EXIT_UNSUPPORTED}" "The Docker daemon is not reachable by this user"

log_info "Building ${tag} from ${context}"
docker build --quiet --pull=false -t "${tag}" "${context}" >/dev/null || die "${EXIT_FAILURE}" "docker build failed"
image_id="$(docker image inspect "${tag}" --format '{{.Id}}')"
short="${image_id#sha256:}"
short="${short:0:16}"
out_dir="${ATALA_RESULTS_DIR:-${ATALA_ROOT}/results}/atomic/rootfs/${short}"
archive="${out_dir}/rootfs.cpio.gz"

# glibc check: the guest libc must provide every GLIBC_x.y the binaries use.
guest_glibc="$(docker run --rm --network none "${tag}" sh -c 'ldd --version | head -n 1' | grep -oE '[0-9]+\.[0-9]+$')"
for bin in "${atala_bin}" "$(dirname "${atala_bin}")/atala-sensor"; do
  [[ -x "${bin}" ]] || continue
  need="$(objdump -T "${bin}" | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sed 's/GLIBC_//' | sort -Vu | tail -n 1)"
  if [[ -n "${need}" ]] && ! version_ge "${guest_glibc}" "${need}"; then
    die "${EXIT_FAILURE}" "$(basename "${bin}") needs glibc ${need}; the guest has ${guest_glibc}. Use a newer base image in ${context}/Dockerfile"
  fi
done

if [[ -s "${archive}" && "${force}" -eq 0 ]]; then
  log_ok "Rootfs already built for image ${short}"
  printf '%s\n' "${archive}"
  exit "${EXIT_OK}"
fi

mkdir -p "${out_dir}"
container="$(docker create --network none "${tag}")"
trap 'docker rm -f "${container}" >/dev/null 2>&1 || true' EXIT
log_info "Exporting and repacking (as root in a --network none container)"
# The repacker reads the exported tar on stdin and writes the cpio to stdout;
# Docker's own files (.dockerenv, resolv.conf, hosts, hostname) are
# dropped or rewritten: docker export carries the container's versions.
docker export "${container}" |
  docker run --rm -i --network none --user 0 "${tag}" sh -ec '
    mkdir /r && tar -x -C /r --numeric-owner -p
    rm -f /r/.dockerenv
    : > /r/etc/resolv.conf; echo atala-art-guest > /r/etc/hostname
    printf "127.0.0.1 localhost\n::1 localhost\n127.0.1.1 atala-art-guest\n" > /r/etc/hosts
    cd /r && find . -mindepth 1 -print0 | cpio --null -o -H newc --quiet | gzip -6' \
    >"${archive}.part" || die "${EXIT_FAILURE}" "Repacking the root filesystem failed"
mv -f "${archive}.part" "${archive}"

{
  printf 'image_id=%s\n' "${image_id}"
  printf 'base=%s\n' "$(grep -m1 '^FROM ' "${context}/Dockerfile" | cut -d' ' -f2)"
  printf 'guest_glibc=%s\n' "${guest_glibc}"
  printf 'archive_sha256=%s\n' "$(sha256sum "${archive}" | cut -d' ' -f1)"
  printf 'packages:\n'
  docker run --rm --network none "${tag}" dpkg-query -W -f '  ${Package} ${Version}\n'
} >"${out_dir}/image.txt"
log_ok "Rootfs: ${archive} ($(du -h "${archive}" | cut -f1))"
printf '%s\n' "${archive}"
