# ADR 0014: Semantic versioning and tag-triggered binary releases

- Status: **Accepted**. The archive was built, checked and installed (staged
  with `--destdir`) on one host on 2026-12-12; the release workflow has not
  run on GitHub yet and no tag exists.
- Date: 2026-12-12
- Deciders: project maintainer

## Context

Atala had a version (0.1.0 in `Cargo.toml` and the Arch `PKGBUILD`) but no
tags, no releases and a CHANGELOG with everything under `[Unreleased]`.
Installing meant cloning the repository and building with rustup, nightly
Rust, `rust-src` and `bpf-linker`, a heavy toolchain for someone who only
wants to run the tool. The maintainer wants one version number with clear
rules, releases started by a tag, and a downloadable build on GitHub.

## Considered options

Versioning:

1. **SemVer 2.0.0, one workspace version** in `[workspace.package]` of
   `Cargo.toml`, tags `vMAJOR.MINOR.PATCH`.
2. Calendar versions (`2026.12`).
3. A version per crate.

Release trigger and artifact:

1. **A tag push runs the release workflow**, which calls the existing CI,
   AppSec and fuzz workflows, builds one archive and publishes a GitHub
   Release; pull request checks stay as they are.
2. Run every workflow only on tags (no pull request checks).
3. Release from a manual `workflow_dispatch` with a version input.

Archive contents:

1. **Binaries plus the installer, units and documentation**, installed by
   the same `deployments/install.sh`.
2. Binaries only.
3. Distribution packages (deb, rpm) per distribution.

## Evaluation criteria

| Criterion | SemVer + tag release + installer archive | Tags only | Binaries only | Packages per distribution |
|---|---|---|---|---|
| Problems seen before tagging | yes (pull request checks) | no | — | — |
| One install path to maintain | yes (`install.sh`) | — | no: manual unit setup | no: one per format |
| Works without the Rust toolchain | yes | — | yes | yes |
| Effort now | small | small | smallest | large |

## Decision

- **Version.** SemVer 2.0.0. The only source is `version` in
  `[workspace.package]` of `Cargo.toml`; every crate inherits it. Before
  1.0.0, a MINOR bump may contain incompatible changes (configuration keys,
  database schema without migration, CLI output) and PATCH is for fixes
  only. From 1.0.0 the usual SemVer rules apply to the CLI, the
  configuration file, the rule format and the on-disk database. Pre-releases
  use a suffix (`0.2.0-rc.1`).
- **Consistency.** `automation/release/check-version.sh` (`make
  release-check`) fails unless `Cargo.toml`, `deployments/arch/PKGBUILD`
  (`pkgver`), a `## [VERSION] - YYYY-MM-DD` section of `CHANGELOG.md` and
  the three `Cargo.lock` files (workspace, `sensor/ebpf`, `fuzz`, for the
  crates that take the workspace version) agree, and, with `--tag`, unless
  the tag is `v` + the version.
- **Trigger.** `.github/workflows/release.yml` runs on tags
  `vMAJOR.MINOR.PATCH[-PRE]`: version check, then `ci.yml`, `appsec.yml` and
  `fuzz.yml` (corpus replay) as reusable workflows, and the build. Only when
  all pass does the `publish` job, the one job with `contents: write`, create
  the GitHub Release (marked pre-release for a suffix) with the archive,
  `SHA256SUMS` and the version's CHANGELOG section as notes. Pull request and
  `main` checks are unchanged.
- **Archive.** `automation/release/build-release.sh` (`make dist`) builds
  `atala-<version>-x86_64-linux-gnu.tar.gz`: `bin/atala`, `bin/atala-sensor`
  (eBPF object embedded, checked), `deployments/install.sh`, the systemd
  units, `configs/atala.example.toml`, the operations guide, README,
  CHANGELOG, LICENSE and `INSTALL.txt`. Entries are sorted, owned by 0:0 and
  dated with the last commit (`SOURCE_DATE_EPOCH`), so the same commit and
  binaries give the same bytes. CI builds on Ubuntu 22.04 (glibc 2.35).
  The binaries link the system SQLite (`libsqlite3.so.0`); the
  `bundled-sqlite` feature is not used (RUSTSEC-2026-0459, ADR 0013).
- **Installer.** Run from an extracted archive (a `bin/` directory and no
  `Cargo.toml`), `deployments/install.sh install` installs the shipped
  binaries and never builds; `--build` is refused there.

Releasing:

```bash
# 1. set the version in Cargo.toml and deployments/arch/PKGBUILD, refresh
#    the lockfiles (root, sensor/ebpf, fuzz; see CONTRIBUTING.md)
# 2. move CHANGELOG [Unreleased] entries under "## [X.Y.Z] - <date>"
make release-check
git commit -am "chore: release X.Y.Z"
git tag -a vX.Y.Z -m "Atala Linux X.Y.Z"
git push origin main vX.Y.Z
```

## Consequences

- Anyone with access to the repository can install a release without Rust:
  download, check `SHA256SUMS`, extract, run `deployments/install.sh install`.
  While the repository is private, that means collaborators only (`gh
  release download`); once public, plain `curl`.
- A release is never published with failing checks: the publish job needs
  every check job.
- First run (2026-12-12, local): `make dist` built the 0.1.0 archive
  (1.7 MB), two builds from the same commit had identical SHA-256, and
  `install.sh install --destdir` from the extracted archive staged the 13
  expected files without building.
- First tag: the `v0.1.0` release run failed in the fuzz job (the CI's
  musl build of cargo-fuzz defaulted to the musl target, which ASan
  rejects), so nothing was published. `fuzz.sh` now passes the host triple
  and 0.1.1 was meant to be the first published release; a failed tag is never moved,
  a new patch version supersedes it.
- Second tag: the `v0.1.1` run failed in `appsec / sca`. The bump had not
  refreshed `sensor/ebpf/Cargo.lock` (it depends on `atala-sensor-common`
  by path), and `cargo deny --locked` refused it; the build job passed
  because the eBPF build ran without `--locked` and rewrote the lockfile.
  Now `check-version.sh` checks every lockfile and the eBPF build uses
  `--locked`; 0.1.2 supersedes 0.1.1.

## Risks

- x86_64 only; an aarch64 build needs an ARM runner or cross-compiling the
  eBPF loader.
- Binaries need glibc 2.35 or later and the system SQLite library; older
  or musl-based distributions must build from source.
- The archive is not signed. `SHA256SUMS` detects corruption, not a
  replaced release; signing (minisign or Sigstore) is still open. GitHub
  artifact attestations are not available on a private repository without
  a paid plan.
- The release notes are the CHANGELOG section verbatim; relative links in
  it do not resolve on the release page.

## Validation still required

1. First tag: `release.yml` passes and the Release has both assets.
2. Install the published archive on a clean machine (Arch, Debian 12 or
   Ubuntu 22.04) and run `atala health`.
3. Decide on signing before the repository is made public.
