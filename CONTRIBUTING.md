# Contributing to Atala Linux

Thank you for helping. Atala is a security tool, so correctness, honesty
about coverage and minimal privileges matter more than feature count.

## Ground rules

1. **Read-only.** No change may make Atala kill processes, modify files,
   permissions, accounts, services or firewall rules, or remediate anything.
   Changing that policy requires a new ADR.
2. **No false claims.** Documentation, CLI output and reports must separate
   implemented, planned and unvalidated functionality. Never fabricate test
   results or benchmark numbers.
3. **Privacy by default.** Do not add collection of command-line arguments,
   environment variables, process memory or file contents to the default
   configuration. See [docs/09-privacy-policy.md](docs/09-privacy-policy.md).
4. **Least privilege.** Anything needing root or capabilities must be isolated
   in the sensor, documented in [docs/04-security-model.md](docs/04-security-model.md)
   and justified in the pull request.
5. **No real malware.** Security tests use benign synthetic activity in
   disposable VMs only.

## Workflow

```bash
make env      # check your toolchain
make fmt      # apply formatting (shfmt + rustfmt)
make check    # format check, lint, tests, repository checks
```

`make check` must pass before a pull request is opened, and `make security`
should: CI runs the AppSec checks only weekly and when a release is tagged
(see [ADR 0013](docs/adr/0013-appsec-baseline.md)). If ShellCheck or shfmt
are not installed, those checks are reported as SKIPPED; CI uses
`make check-strict`, where skipped checks fail.

## Coding conventions

### Rust

- Edition 2024, MSRV in `Cargo.toml`. `unsafe` is forbidden workspace-wide
  until a reviewed need exists (the eBPF loader may require an exception).
- `cargo clippy -D warnings` and `cargo fmt` clean.
- Every new dependency needs a one-line justification in the PR. Prefer the
  standard library. It must pass `make security-sca` (cargo-deny: no known
  advisory, licence on the allow list in `deny.toml`, crates.io only).
- A change to a parser of untrusted input (IPC, D-Bus, `/proc`, package
  databases, TOML) keeps its fuzz target in `fuzz/` working; a crash found by
  `make security-fuzz` becomes a regression test.
- Errors are explicit; no silent fallbacks when a monitoring feature is
  unavailable.

### Bash

- `#!/usr/bin/env bash` and `set -Eeuo pipefail` in executable scripts.
- Source `automation/common/lib.sh` for logging, exit codes and helpers.
- Validate arguments, provide `--help`, quote every expansion, never use
  `eval`.
- Use the shared exit codes: 0 ok, 1 failure, 2 usage, 3 missing dependency,
  4 unsupported.
- State-changing scripts support `--dry-run` and refuse destructive actions
  without explicit confirmation.
- Logs go to stderr; machine-readable output to stdout.
- Format with `shfmt -i 2 -ci`; pass ShellCheck.

### Documentation

- English only.
- Mark status explicitly: **[Implemented]**, **[Planned]**, **[Proposed]**,
  **[Unvalidated]**.
- Architecture changes are recorded as ADRs in [docs/adr/](docs/adr/README.md).

## Roadmap and milestones

The roadmap ([docs/10-development-roadmap.md](docs/10-development-roadmap.md))
is organised in milestones. Ways to help, from smallest to largest:

1. **Validate M1.** The M1 validation backlog lists checks that need another
   machine, desktop or kernel: run one, record the result in
   [docs/compatibility/](docs/compatibility/README.md) or the relevant
   report, and open a pull request. Report failures as they happened.
2. **Work on an accepted milestone.** Pick an item from a milestone marked
   **[Planned]**, say in its issue that you are taking it, and follow the
   milestone's ADR.
3. **Shape a candidate.** Candidate milestones (**[Proposed]**) have open
   questions. Answers with evidence, prototypes or a draft ADR are welcome
   in the candidate's issue.
4. **Propose a milestone.** Open an issue with the *Milestone proposal*
   template. State the goal, scope, non-goals and which ground rules it
   touches. If it is accepted as a candidate, it is added to the roadmap;
   an ADR then turns it into a numbered milestone.

A proposal that breaks a ground rule (for example, one that writes files or
opens network listeners) is not rejected for that alone, but its ADR must
change the rule explicitly and say why.

## Commits

Use Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`,
`refactor:`), imperative mood, English.

## Secrets

Never commit credentials, tokens or private keys, not even in tests: use
obviously fake values. Run `make install-hooks` once per clone: gitleaks
then checks staged changes before each commit and the outgoing commits
before each push, and blocks on a finding (add `APPSEC_FLAGS=--container`
if gitleaks is not installed). `make security-secrets` scans the tree and
the whole history; CI runs it weekly and before every release, not on each
push, so the hooks are the first line. A secret that reached a commit
is rotated first, then removed from history.

## Versions and releases

Atala follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
([ADR 0014](docs/adr/0014-versioning-and-releases.md)). The version lives
only in `[workspace.package]` of `Cargo.toml`. Before 1.0.0, MINOR may break
compatibility and PATCH is for fixes. Every pull request adds its entry
under `[Unreleased]` in `CHANGELOG.md`.

To release (maintainer):

1. Set the version in `Cargo.toml` and `pkgver` in `deployments/arch/PKGBUILD`,
   then refresh the three lockfiles: `cargo update -w --offline` at the root,
   `cargo update -p atala-sensor-common --offline` in `sensor/ebpf` and
   `cargo update -p atala-core --offline` in `fuzz` (`make release-check`
   names any lockfile left behind).
2. Move the `[Unreleased]` entries under `## [X.Y.Z] - YYYY-MM-DD` and
   update the comparison links at the bottom of `CHANGELOG.md`.
3. `make release-check`, commit, then
   `git tag -a vX.Y.Z -m "Atala Linux X.Y.Z" && git push origin main vX.Y.Z`.

The tag starts `.github/workflows/release.yml`: all checks, then the build
and the GitHub Release with the archive and `SHA256SUMS`. `make dist`
builds the same archive locally under `dist/`.

## Reporting security issues

Do not open a public issue for a vulnerability in Atala itself. Contact the
maintainer privately through the repository's security advisory feature.
