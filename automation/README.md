# automation/

Bash automation for Atala Linux. Every script supports `--help`, validates
its arguments, uses the shared exit codes and writes logs to stderr and
machine-readable output to stdout.

**None of these scripts needs root, installs packages, changes system
configuration or loads eBPF programs.**

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Success |
| 1 | A check or step failed |
| 2 | Invalid arguments |
| 3 | A required tool is missing |
| 4 | Required capability unavailable on this host |

## Scripts

| Script | Purpose | Changes state? |
|---|---|---|
| `common/lib.sh` | Shared helpers (sourced): logging, exit codes, dry-run `run`, JSON helpers, pseudonymous host id, evidence directories | — |
| `common/devtools.sh` | Shared resolution of ShellCheck, shfmt, gitleaks, semgrep and osv-scanner (native or opt-in pinned container) | — |
| `common/appsec.sh` | Shared pass/fail/skip bookkeeping and `summary.json` for the AppSec scripts; in GitHub Actions, findings as annotations and a job-summary table (sourced) | — |
| `host/discover-host.sh` | Full host discovery → `host-discovery.json` + `.md` | writes `results/host/` |
| `host/check-ebpf.sh` | Kernel config, BTF, headers, sysctls, LSM, lockdown, bpffs/tracefs, capability indicators | no |
| `host/check-virtualization.sh` | CPU extensions, `/dev/kvm`, KVM module/nesting, QEMU/libvirt | no |
| `host/check-dependencies.sh` | Development tool availability and versions | no |
| `development/validate-env.sh` | Fails (exit 3) when required/build tools are missing | no |
| `development/build.sh` | `cargo build --locked` (debug or `--release`) | writes `target/` |
| `development/build-sensor.sh` | Build the eBPF object (nightly + bpf-linker) and embed it in `atala-sensor`; `--check` type-checks only | writes `target/`, `sensor/ebpf/target/` |
| `development/format.sh` | shfmt + rustfmt; `--check` (default) or `--write` | `--write` only |
| `development/lint.sh` | `bash -n`, ShellCheck, Clippy; `--strict` fails on skipped tools | no |
| `development/check-repo.sh` | Structure, naming, script conventions, JSON/TOML, links, ADR sections, secrets | no |
| `testing/run-tests.sh` | Runs suites (unit, automation, security, quality, performance, integration), records per-test evidence | writes `results/tests/` |
| `testing/security-checks.sh` | Static privilege checks: process spawning, signals, privilege changes, file writes, network code, `unsafe`, eBPF program types against reviewed call sites (TAP) | no |
| `testing/check-units.sh` | systemd units: `systemd-analyze verify`, exposure thresholds, capability and hardening policy, user units' commands run under their own hardening in transient `systemd-run --user` units (throwaway home); `--no-smoke` (TAP) | no (temporary dirs only) |
| `testing/test-vm.sh` | Disposable QEMU/KVM overlays, snapshots, isolated command line; `--dry-run`, guarded `revert` | writes `results/vm/` |
| `testing/test-sensor-vm.sh` | Boots a kernel in KVM with a minimal initramfs and tests `atala-sensor` as root inside the guest (probe, run, storm or e2e mode: storm measures idle CPU/RSS and exec-flood event accounting; e2e runs collector, sensor and detection together); no network, no disk; `--dry-run` | writes `results/vm/sensor-test-*` |
| `testing/run-atomics.sh` | Curated Atomic Red Team atomics (ADR 0007): downloads the pinned ART files as data, verifies SHA-256, renders each allowlisted atomic via `testing/art_render.py` (refuses excluded, non-Linux, non-sh/bash, non-loopback or destructive commands), then boots one KVM guest per atomic (Docker-built rootfs as initramfs, host kernel, RAM only, `-nic none`) and compares alerts with `expect_phase4`; `--render-only`, `--dry-run` | writes `results/atomic/` |
| `testing/build-art-rootfs.sh` | Builds `testing/art-guest/Dockerfile` (Debian 13, pinned digest) and repacks it as root in a `--network none` container into `rootfs.cpio.gz`; checks the guest glibc against the binaries; Docker is a build tool only, no atomic runs in a container | writes `results/atomic/rootfs/` |
| `security/scan-secrets.sh` | gitleaks on the working tree and, with `--history`, every commit; redacted JSON reports (ADR 0013) | writes `results/security/` |
| `security/sast.sh` | semgrep with `security/semgrep/` rules (ERROR gates, WARNING listed) and a report-only Clippy pass with security lints | writes `results/security/` |
| `security/sca.sh` | cargo-deny on the workspace, eBPF and fuzz lock files per `deny.toml`; cargo-audit or (`--container`) osv-scanner as advisory-only fallbacks | writes `results/security/` |
| `security/git-hooks.sh` | Secret push protection: `install`/`uninstall`/`status` of gitleaks `pre-commit` (staged changes) and `pre-push` (outgoing commits) hooks in this clone; refuses to overwrite other hooks; `--dry-run` | writes the clone's hooks directory (`install`, `uninstall`) |
| `security/fuzz.sh` | cargo-fuzz targets in `fuzz/`, timed (`--time`) or corpus replay (`--smoke`); crash inputs copied to the evidence | writes `fuzz/corpus`, `fuzz/artifacts`, `results/security/` |
| `release/check-version.sh` | Version in `Cargo.toml`, `PKGBUILD` and `CHANGELOG.md` agree (and match `--tag`); `--notes` extracts the release notes (ADR 0014) | no (`--notes` writes a file) |
| `release/build-release.sh` | Release build, reproducible `atala-<version>-<arch>-linux-gnu.tar.gz` with binaries, installer, units and docs, plus `SHA256SUMS` and `RELEASE_NOTES.md` | writes `target/`, `dist/` |
| `evidence/collect-system-info.sh` | Run metadata JSON | optional file |
| `evidence/generate-manifest.sh` | Create/verify `manifest.sha256` | writes manifest |
| `evidence/collect-diagnostics.sh` | eBPF indicators, filtered kernel log, Atala service logs | writes `results/diagnostics/` |
| `benchmarking/measure-process.sh` | Sample CPU/RSS of a PID against targets | writes `results/benchmarks/` |
| `benchmarking/measure-footprint.sh` | Disk footprint against the 500 MB target | no |
| `benchmarking/measure-ingest.sh` | Runs `atala events collect` in a throwaway home and feeds it `atala-loadgen` events at several rates: sent vs. stored vs. dropped, CPU, peak RSS, idle | writes `results/benchmarks/`; its own collector process only |
| `reporting/generate-report.sh` | Markdown report from one evidence directory (verifies manifest first) | writes `report.md` |
| `reporting/aggregate-results.sh` | Summary of all evidence: tests, benchmarks, host compatibility | optional file |

Most scripts are wrapped by `make` targets; run `make help`.

## Environment variables

| Variable | Effect |
|---|---|
| `ATALA_RESULTS_DIR` | Evidence root (default `results/`) |
| `ATALA_VM_DIR` | VM overlay root (default `results/vm/`) |
| `ATALA_DRY_RUN=1` | `run` prints commands instead of executing them |
| `ATALA_QUIET=1` | Suppress INFO/OK logs |
| `ATALA_USE_CONTAINER=1` | Same as `--container` for lint/format and the AppSec scripts |

## Conventions

See [CONTRIBUTING.md](../CONTRIBUTING.md#bash). In short: `set -Eeuo pipefail`,
quote everything, no `eval`, `--help`, `--dry-run` for state changes,
`LC_ALL=C` for parsing, never collect secrets or personal data.
