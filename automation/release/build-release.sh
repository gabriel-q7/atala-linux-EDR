#!/usr/bin/env bash
#
# Build the release archive (ADR 0014):
#   dist/atala-<version>-<arch>-linux-gnu.tar.gz
#   dist/SHA256SUMS
#   dist/RELEASE_NOTES.md   (the version's CHANGELOG section)
# The archive holds the two release binaries (atala-sensor with its eBPF
# object embedded) and what deployments/install.sh needs to install them:
# the installer, the systemd units, the example configuration, the
# operations guide, README, CHANGELOG and LICENSE. It is built
# reproducibly (sorted entries, fixed owner and mtime from the last commit).
# Writes only target/ and the output directory.

set -Eeuo pipefail

# shellcheck source=../common/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../common/lib.sh"

usage() {
  cat <<'EOF'
Usage: build-release.sh [--tag TAG] [--output-dir DIR] [--no-build] [--help]

Build atala and atala-sensor in release mode and package them with the
installer into a tar.gz, with SHA-256 checksums and release notes.

Options:
  --tag TAG         Require the tag to match the version (CI release builds).
  --output-dir DIR  Where to write the archive (default: dist/).
  --no-build        Package the binaries already in target/release.
  -h, --help        Show this help.

Needs: cargo, nightly Rust with rust-src and bpf-linker (see sensor/README.md),
tar, gzip, sha256sum.

Exit codes:
  0  Archive written.
  1  Build, version check or verification failed.
  2  Invalid arguments.
  3  A required tool is missing.
EOF
}

tag=""
out=""
build=1
while (($# > 0)); do
  case "$1" in
    --tag)
      [[ $# -ge 2 ]] || usage_error "--tag requires a value"
      tag="$2"
      shift
      ;;
    --output-dir)
      [[ $# -ge 2 ]] || usage_error "--output-dir requires a value"
      out="$2"
      shift
      ;;
    --no-build) build=0 ;;
    -h | --help)
      usage
      exit "${EXIT_OK}"
      ;;
    *) usage_error "Unknown argument: $1" ;;
  esac
  shift
done

require_cmd tar gzip sha256sum git
cd "${ATALA_ROOT}"
[[ -n "${out}" ]] || out="${ATALA_ROOT}/dist"
mkdir -p "${out}"
out="$(cd "${out}" && pwd)"

check_args=(--notes "${out}/RELEASE_NOTES.md")
[[ -z "${tag}" ]] || check_args+=(--tag "${tag}")
version="$("${ATALA_ROOT}/automation/release/check-version.sh" "${check_args[@]}")"

case "$(uname -m)" in
  x86_64) arch="x86_64" ;;
  aarch64) arch="aarch64" ;;
  *) die "${EXIT_UNSUPPORTED}" "Unsupported architecture: $(uname -m)" ;;
esac
name="atala-${version}-${arch}-linux-gnu"

if ((build == 1)); then
  require_cmd cargo
  log_info "Building atala-sensor (eBPF object embedded) and atala, release mode"
  "${ATALA_ROOT}/automation/development/build-sensor.sh" --release >&2
  cargo build --release --locked -p atala >&2
fi

bin="${ATALA_ROOT}/target/release"
for b in atala atala-sensor; do
  [[ -x "${bin}/${b}" ]] || die "${EXIT_FAILURE}" "${bin}/${b} not found (build it, or drop --no-build)"
done
# The archive must carry what its name says.
sensor_version="$("${bin}/atala-sensor" version)"
cli_version="$("${bin}/atala" --version)"
[[ "${sensor_version}" == "atala-sensor ${version} "* ]] ||
  die "${EXIT_FAILURE}" "atala-sensor reports '${sensor_version}', expected version ${version}"
[[ "${sensor_version}" == *"eBPF object: embedded"* ]] ||
  die "${EXIT_FAILURE}" "atala-sensor has no eBPF object embedded; build it with build-sensor.sh --release"
[[ "${cli_version}" == "atala ${version} "* || "${cli_version}" == "atala ${version}" ]] ||
  die "${EXIT_FAILURE}" "atala reports '${cli_version}', expected version ${version}"

stage="$(mktemp -d)"
trap 'rm -rf -- "${stage}"' EXIT
root="${stage}/${name}"
mkdir -p "${root}/bin"
install -m 0755 "${bin}/atala" "${bin}/atala-sensor" "${root}/bin/"
# Only what deployments/install.sh reads from its source root.
while IFS= read -r f; do
  install -D -m "$([[ -x "${f}" ]] && printf 0755 || printf 0644)" "${f}" "${root}/${f}"
done < <(git ls-files deployments/install.sh deployments/systemd configs/atala.example.toml \
  docs/11-installation-and-operations.md README.md CHANGELOG.md LICENSE)
cat >"${root}/INSTALL.txt" <<EOF
Atala Linux ${version} (${arch}, glibc, systemd 254 or later, kernel 5.15+ with BTF)

Install as the user to monitor; it asks for your password to run the system
steps as root:

  deployments/install.sh install --dry-run   # optional: print every change
  deployments/install.sh install

Uninstall: deployments/install.sh uninstall
Guide: docs/11-installation-and-operations.md
Runtime dependency: the system SQLite library (libsqlite3.so.0).
EOF

# Reproducible: stable order, numeric root owner, mtime of the last commit.
epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
archive="${out}/${name}.tar.gz"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${epoch}" \
  --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
  -C "${stage}" -cf - "${name}" | gzip -9 -n >"${archive}.tmp"
mv -f "${archive}.tmp" "${archive}"
(cd "${out}" && sha256sum -- "${name}.tar.gz" | write_atomic SHA256SUMS)

log_ok "Release ${version}: ${archive#"${ATALA_ROOT}"/}"
cat "${out}/SHA256SUMS" >&2
printf '%s\n' "${archive}"
