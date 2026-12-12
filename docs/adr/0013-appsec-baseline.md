# ADR 0013: Application security baseline (secrets, SAST, SCA, fuzzing)

- Status: **Accepted**. Every check ran on one Manjaro host on 2026-12-12
  (results below). The GitHub workflows have not run yet.
- Date: 2026-12-12
- Deciders: project maintainer

## Context

Atala runs with privileges and reads hostile input: a root-started sensor
that loads eBPF programs, a collector that reads a Unix socket, parsers for
`/proc`, `/etc/passwd`, the dpkg and pacman databases (including gzip mtree
files), a D-Bus client, and TOML rule and configuration files. A bug in any
of them is a bug in a security tool.

Before this ADR the project had: `unsafe_code = "forbid"`, Clippy with
`-D warnings`, ShellCheck, a list of reviewed privileged call sites
(`security-checks.sh`, ADR 0011), hostile-IPC tests and systemd exposure
scoring. It had no CI, no secret scanning, no dependency advisories or
licence policy, and no coverage-guided fuzzer. ADR 0003 and ADR 0011 both
listed the fuzzer as still to do.

### Technology map

| Layer | Technology | Exposure | Control (this ADR in bold) |
|---|---|---|---|
| Rust code (stable, MSRV 1.85) | 6 workspace crates | parsers of untrusted bytes; privileged sensor | Clippy `-D warnings`; **semgrep rules**; **Clippy security report** |
| eBPF programs (nightly) | `sensor/ebpf`, aya-ebpf | runs in the kernel | `check-repo.sh` ebpf-policy; verifier; KVM tests |
| `unsafe` | forbidden in the workspace; present in dependencies (aya, rustix, nix, rusqlite) | memory safety of dependencies | **cargo-deny advisories, unsound crates denied** |
| C code | system SQLite (default) or bundled SQLite (`bundled-sqlite` feature) | database files | **RustSec advisories for libsqlite3-sys**; distribution updates for the system library |
| Dependencies | `Cargo.lock`, `sensor/ebpf/Cargo.lock`, `fuzz/Cargo.lock`; crates.io only | supply chain | **cargo-deny: advisories, yanked, licences, sources, wildcards**; weekly SCA run |
| Shell | `automation/`, root `deployments/install.sh` | runs as the user, installer with sudo | ShellCheck; `check-repo.sh` (no `eval`); **semgrep shell rules** |
| systemd units | hardened units (ADR 0012) | service sandbox | `check-units.sh` (verify, exposure score) |
| IPC, D-Bus, file formats | length-prefixed JSON frames; D-Bus wire format; TOML; text tables | input from other processes and files | hostile-IPC tests; **cargo-fuzz targets** |
| Repository | git history, fixtures, configs | leaked credentials | `check-repo.sh` regexes; **gitleaks (tree and history)** |
| CI | GitHub Actions | third-party code with repository access | **actions pinned by SHA, read-only token, semgrep workflow rules** |

Atala has no HTTP interface, so classic DAST (crawling and attacking a web
endpoint) does not apply. Its dynamic attack surface is the IPC socket, the
session bus and the files it parses.

## Considered options

1. **Native tools behind `make` targets and the same scripts in GitHub
   Actions**, containers only on request (`--container`), the pattern of
   `lint.sh`.
2. A hosted platform (GitHub Advanced Security code scanning, a SaaS SCA).
3. Containers always, for reproducibility.

Per area:

- Secrets: **gitleaks**; trufflehog (verifies live credentials over the
  network, which a local check should not do); the existing regexes only.
- SAST: **semgrep with repository rules plus Clippy restriction lints**;
  CodeQL (Rust support is recent and code scanning on a private repository
  needs GitHub Code Security); semgrep registry rules (need network and an
  account for the Rust pack).
- SCA: **cargo-deny** (advisories, licences, sources, bans in one policy);
  cargo-audit (advisories only; kept as a fallback); osv-scanner (container
  fallback when neither is installed).
- DAST: **cargo-fuzz on every parser of untrusted input, the existing
  hostile-IPC tests and systemd checks**; a network scanner (nothing to scan).

## Evaluation criteria

| Criterion | Native + make + CI | Hosted platform | Containers always |
|---|---|---|---|
| Works offline, unprivileged, nothing installed by scripts | yes (SKIPPED when missing) | no | yes, after pulling images |
| Same command locally and in CI | yes | no | yes |
| Cost on a private repository | none | paid | none |
| Rust-specific depth | Clippy, RustSec, libFuzzer | depends on the product | same as native |
| Honest about gaps | skipped tools listed; `--strict` fails | dashboard | yes |

## Decision

Option 1. Scripts in `automation/security/`, shared bookkeeping in
`automation/common/appsec.sh`, tool resolution in `automation/common/devtools.sh`
(images pinned by tag: gitleaks v8.30.1, semgrep 1.187.0, osv-scanner v2.7.1).

| Area | Command | Gate | Report only |
|---|---|---|---|
| Secrets | `make security-secrets` → `scan-secrets.sh --history` | any gitleaks finding in the tree or any commit | — |
| Push protection | `make install-hooks` → `git-hooks.sh` (pre-commit: staged changes; pre-push: commits being pushed) | a gitleaks finding blocks the commit or push | — |
| SAST | `make security-sast` → `sast.sh` | semgrep `ERROR` rules | semgrep `WARNING` rules; Clippy `indexing_slicing`, `arithmetic_side_effects`, `cast_possible_truncation`, `unwrap_used`, `expect_used`, `panic` on protocol, core and sensor |
| SCA | `make security-sca` → `sca.sh` | vulnerable, unmaintained, unsound or yanked crate; licence outside the allow list; source other than crates.io; wildcard version | duplicate versions |
| Dynamic | `make security-fuzz`, `make security-fuzz-smoke`, `make security-dynamic` | a crash or sanitizer error; hostile-IPC and unit-check failures | coverage numbers |

Rules and policies:

- `.gitleaks.toml`: default rules; the allowlist holds only build output and
  generated evidence.
- `automation/security/semgrep/atala.yml`: shell started as a program,
  `#[allow(unsafe_code)]`, MD5 outside the integrity code, SQL built with
  `format!` (warning: every current site interpolates constants only),
  `curl | sh`, `rm -r "$VAR/"` without `:?`, `sudo` in automation, unpinned
  actions, untrusted `${{ github.event.* }}` expansion, `pull_request_target`.
  A reviewed exception is a `nosemgrep: <rule-id>` comment with its reason.
- `deny.toml`: the only advisory ignore list; `sca.sh` passes it to
  cargo-audit and osv-scanner too. One licence exception: `libfuzzer-sys`
  (bundles LLVM's libFuzzer, NCSA), used only by the fuzz harness. Every entry has a triage record in
  [docs/security/advisories.md](../security/advisories.md).
- `fuzz/`: a cargo-fuzz crate outside the workspace (nightly), eight
  targets: `frame` (IPC frames and messages), `raw_record` (kernel records),
  `tracefs_format`, `config`, `rules` (rule and scenario TOML, glob
  matcher), `mtree`, `dbus` (bus replies and addresses), `inventory`
  (passwd, group, dpkg, pacman, `/proc/net`, `/proc/<pid>/stat`). Small seeds
  are versioned in `fuzz/seeds/`; the repository's `configs/`, `rules/` and
  `tests/scenarios/` are read-only corpus. `atala-core` exposes its private
  mtree parser only under the `fuzzing` feature.
- CI: `.github/workflows/ci.yml` (`make check-strict`), `appsec.yml`
  (secrets, SAST, SCA weekly, on demand and before every release tag, not
  on each push or pull request), `fuzz.yml` (corpus
  replay on pull requests touching parsers, 300 s per target weekly).
  `permissions: contents: read`, `persist-credentials: false`, actions
  pinned by commit SHA. No automated update bot: the weekly `appsec` run
  reports new advisories, and updates are made by hand (`cargo update -p
  <crate>`, action SHAs bumped together with their version comment).

Open-source replacements for GitHub's paid security features (the
repository is private, where code scanning and secret push protection need
GitHub Code Security and Secret Protection):

| GitHub feature | Replacement | How |
|---|---|---|
| Code scanning alerts | Workflow annotations and job summary | `appsec_annotate` (`automation/common/appsec.sh`) prints `::error`/`::warning` workflow commands for every semgrep, gitleaks, cargo-deny/cargo-audit/osv-scanner and fuzz finding, at the file and line (lock-file entry for a crate); GitHub shows them on the pull request diff with no extra permission. Each script appends a pass/fail and findings table to the job summary. Full SARIF/JSON reports are workflow artifacts (30 days) |
| Findings history and triage dashboard | Not needed yet; [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) (BSD-3-Clause, self-hosted) imports the same artifacts (semgrep SARIF, gitleaks JSON, cargo-audit JSON) if it ever is | — |
| Secret push protection | gitleaks git hooks, opt-in per clone | `make install-hooks` writes `pre-commit` (`gitleaks git --pre-commit --staged`) and `pre-push` (`gitleaks git --log-opts=<remote>..<local>`) wrappers; refuses to overwrite foreign hooks; `--no-verify` bypasses, so the `appsec` workflow's full-history scan stays the backstop |

## Consequences

First run, 2026-12-12, on the maintainer's host (results in
`results/security/`, not versioned):

- Secrets: no finding in the tree or in the 28 commits then in history.
- SAST: no `ERROR`; 12 `WARNING` (SQL with `format!`, all reviewed:
  constants only). Clippy security report: 219 findings (143
  `arithmetic_side_effects`, 61 `indexing_slicing`, 12
  `cast_possible_truncation`, 3 `expect_used`), the baseline to work down.
- SCA: four advisories and one yanked release:
  `serde_json` 1.0.154 (RUSTSEC-2026-0649, -0650, -0659) and yanked
  `serde` 1.0.229, fixed by updating both lock files to `serde_json`
  1.0.157 and `serde` 1.0.230; `libsqlite3-sys` 0.38.2 (RUSTSEC-2026-0459)
  ignored with its reason. All licences are on the allow list; all
  sources are crates.io.
- Fuzzing: 15 to 30 s per target found one panic:
  `inventory::network::decode_address` sliced a 32-byte address by byte
  offset and panicked inside a multi-byte character. Fixed (hex digits
  only) with a regression test. The other seven targets ran without a
  finding.

Every new dependency now has to pass cargo-deny, every workflow change the
semgrep workflow rules, and every parser change the corpus replay.

## Risks

- Tools are not installed on the maintainer's host; locally the checks are
  SKIPPED unless `APPSEC_FLAGS=--container` is passed or the tools are
  installed. CI uses `--strict`, where a skipped check fails.
- Repository semgrep rules are few and pattern-based; they miss data flow.
  The Clippy report is not a gate until its baseline is worked down.
- Short fuzz runs find shallow bugs only. The corpus is not shared between
  CI runs.
- osv-scanner sends package names and versions to osv.dev; it is used only
  with `--container`.
- The hooks are opt-in and can be bypassed with `--no-verify`; unlike
  server-side push protection they do not protect clones that never ran
  `make install-hooks`. CI scans the full history weekly and before each
  release, so a secret that bypassed the hooks can sit on GitHub for up to
  a week before it is reported, and must still be rotated.
- AppSec findings no longer appear on pull requests: a pull request that
  adds a vulnerable dependency or an `ERROR` semgrep finding merges unless
  the author ran `make security`; the weekly run or the release gate
  catches it later. A release cannot be published with such a finding.
- Dependency and action updates are manual. A crate update without an
  advisory (or a moved action release) is only noticed when someone looks.
- Annotations have no state: a finding reappears on every run until fixed,
  and GitHub shows at most 10 error and 10 warning annotations per step
  (the job summary lists up to 50 and the artifact all of them).

## Validation still required

1. First green run of `ci.yml`, `appsec.yml` and `fuzz.yml` on GitHub.
2. Work the Clippy security report down per crate, then make it a gate for
   `atala-protocol` first.
3. Raise the MSRV to 1.89 to take `rusqlite` 0.41 and drop the
   RUSTSEC-2026-0459 ignore.
4. Longer fuzz runs (hours) on `frame`, `config` and `rules`; keep the
   corpus between CI runs (cache or artifact).
5. Install the hooks in every clone used for development and confirm a
   blocked push on a planted test key (done on a scratch repository
   2026-12-12, not yet in a real clone).
6. First annotated pull request on GitHub (annotations and job summary
   were checked with a simulated `GITHUB_ACTIONS` environment only).
