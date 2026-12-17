# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed — `network.shell-outbound` missed shell scripts

- A script run directly (`./scan.sh`) is recorded under the script's path,
  so a script that opens `/dev/tcp` itself never had `name = bash` and the
  rule stayed silent (seen with the ART T1046 port scan, ADR 0007).
- The collector now records the interpreter of a script exec: when
  `/proc/<pid>/exe` differs from the program path with its symbolic links
  resolved, it is stored as the exec event's optional `interpreter`
  (protocol field, collector-filled; a value sent by the sensor is
  dropped). It reads nothing but `/proc` links and the path's symbolic
  links, and only for the collector user's own processes.
- New rule fields `interpreter` and `interpreter_name`, carried by lineage
  to later events of the process and its forks. `network.shell-outbound`
  matches a shell as `name` or as `interpreter_name`.
- The ART port scan collects `process_exec` too, so its connections carry
  the program path.

### Fixed — detection hung on a burst of matching events

- With the fix above, the 65,535 connects of the ART port scan all match,
  and `atala detect` (run by `atala reconcile`) did not finish within the
  guest's time budget; on the host, a synthetic burst of 58,000 matching
  connects ran for more than 10 minutes without finishing.
- Correlation compared every new signal with every other signal and
  cloned their keys before checking the step: quadratic for
  `correlation.document-shell-then-network`, whose second step is
  `network.*`. Partners are now filtered by step once per rule and
  grouped by the `join` fields.
- Storing detections re-read, re-parsed and rewrote the alert for every
  detection of the same rule and subject. Alerts touched in a run are now
  kept in memory and written once; deduplication is unchanged.
- The same synthetic burst now takes about 6 s (debug build). New test:
  3,500 connects from a shell script make one alert with count 3,500.

### Added — test network in the ART guest (ADR 0007)

- The guest runner adds `192.0.2.10/32` (TEST-NET-1, RFC 5737) to `lo`, so
  atomics reach an address Atala classifies as `public` while no packet
  leaves the guest (no network device; the runner refuses any route other
  than the local ones, and an address outside `192.0.2.0/24`). The
  renderer's lint accepts loopback and this address only.
- T1046 port scan now targets the test address; T1105 downloads from
  `http://192.0.2.10:8000/`. The scan was predicted to raise
  `network.shell-outbound` and did not: a script's exec path is the script,
  not the shell, and the atomic collects network events only. Recorded as
  a blind spot in ADR 0007, not tuned.
  The `serve` HTTP server listens on the test address and starts before the
  baseline snapshot, so it is never reported as a new listener.
- New blind-spot atomic T1048.003 #8 (`python3 -m http.server` for 10 s).
- The guest image installs `iproute2`.

### Added — MITRE ATT&CK references for the curated atomics

- `docs/08-testing-strategy.md` maps every technique a curated atomic
  exercises or a rule names to its ATT&CK name, tactics, link, the rules
  that name it and the alerts the atomics raised. Ids were checked against
  ATT&CK Enterprise v20.1 (STIX bundle): all exist, none is deprecated or
  revoked, all list Linux. MITRE trademark notice added.
- `rules/README.md` explains how to choose and check `attack` ids.
- Run summaries print each atomic's technique id and attack.mitre.org link,
  plus the trademark notice.
- `persistence.system-systemd-unit`, `persistence.user-systemd-unit` and
  `baseline.new-enabled-service` also name T1053.006 (Systemd Timers):
  timer units are units, and the T1053.006 atomic raises them.

### Changed — stricter `attack` id check

- Rule loading now accepts only `Tnnnn` or `Tnnnn.nnn` in `attack`; it
  previously accepted any `T` followed by digits and dots (`T1.2.3`).

### Added — 12 more curated ART atomics (ADR 0007)

- `tests/atomic/curated.toml` lists 31 atomics (was 19): a UID/GID 0
  account, a second account's `.bash_logout`, `~/.bash_profile`,
  `/etc/profile`, `/etc/profile.d`, a systemd service and timer, a
  transient system timer, an `at` job, `rc.local`, a malicious PAM rule,
  `LD_PRELOAD` and private SSH key discovery. Predictions were recorded
  before the run; the results and the gaps they document are in ADR 0007.
- Four more reviewed exclusions: the user transient timer (no user service
  manager in the guest), the PAM module and Go compile atomics (their
  prerequisites install packages from the network) and the C compile
  atomic (its prerequisite would download from GitHub; the lint refuses
  it).
- The guest image installs `at`, with `atd.service` masked like
  `cron.service`, so a queued job never runs.

### Fixed — ART guest output markers

- An atomic whose output did not end with a newline glued the next
  section marker onto its last line, and the host recorded an empty
  `attack_rc` (seen with T1037.004 `rc.local`). The guest now ends every
  captured stream with a newline, and the host reads `attack_rc` from the
  final `ATALA-ART-END` line.

## [0.1.2] - 2026-12-12

Supersedes 0.1.1: the `v0.1.1` release run failed in the SCA job, so no
0.1.1 release was published.

### Fixed — stale eBPF lockfile after a version bump

- `sensor/ebpf/Cargo.lock` still recorded `atala-sensor-common` 0.1.0, so
  `cargo deny --locked` (SCA) refused it. Refreshed.
- `automation/release/check-version.sh` (`make release-check`, first job
  of every release) now fails when any `Cargo.lock` (workspace,
  `sensor/ebpf`, `fuzz`) records a workspace crate at another version, and
  says which `cargo update -p` to run.
- `automation/development/build-sensor.sh` builds and checks the eBPF crate
  with `--locked`, so a stale lockfile fails the build instead of being
  rewritten silently.

## [0.1.1] - 2026-12-12

Supersedes 0.1.0: the `v0.1.0` tag exists but its release run failed in
the fuzz job, so no 0.1.0 release was published.

### Fixed — fuzz job in release runs

- `automation/security/fuzz.sh` passes the host triple (`--target`) to
  `cargo fuzz build` and `cargo fuzz run`. The CI's prebuilt cargo-fuzz is
  a musl build and defaults to `x86_64-unknown-linux-musl`, where the
  AddressSanitizer refuses a statically linked libc and nightly has no
  `core` for that target; every target failed to build.

### Changed — AppSec weekly, releases only from tags

- The `appsec` workflow (secrets, SAST, SCA) no longer runs on every push
  to `main` or pull request: it runs weekly (Mondays 06:17 UTC), on demand
  (`workflow_dispatch`) and as a gate of every release tag. Run
  `make security` and install the gitleaks hooks (`make install-hooks`)
  to catch findings before that.
- `release.yml` stays the only publishing workflow and runs only for
  `v*` tags; its header says so.

## [0.1.0] - 2026-12-12

First tagged release ([ADR 0014](docs/adr/0014-versioning-and-releases.md)).

### Added — versioned releases with downloadable binaries

- Semantic versioning: the version in `Cargo.toml` (`[workspace.package]`)
  is the only source; tags are `vMAJOR.MINOR.PATCH`.
  `automation/release/check-version.sh` checks it against the Arch
  `PKGBUILD` and this file.
- `.github/workflows/release.yml`: a `v*` tag runs the CI, AppSec and fuzz
  workflows (as reusable workflows), builds the release archive and
  publishes a GitHub Release with `atala-<version>-x86_64-linux-gnu.tar.gz`,
  `SHA256SUMS` and the version's notes from this file.
- `automation/release/build-release.sh` (`make dist`): reproducible
  archive with both binaries (eBPF object embedded), the installer, units,
  example configuration and operations guide.
- `deployments/install.sh` installs the bundled `bin/` binaries when run
  from an extracted release archive, without building.
- README: optional installation from a release archive.

### Removed — Dependabot

- `.github/dependabot.yml` is gone. Dependency and action updates are made
  by hand; the weekly `appsec` run still reports new advisories against
  the lock files (ADR 0013).

### Changed — open-source replacements for GitHub code scanning and push protection

- Secret push protection: `automation/security/git-hooks.sh` and
  `make install-hooks` / `make uninstall-hooks` install gitleaks
  `pre-commit` (staged changes) and `pre-push` (outgoing commits) hooks in
  the clone; a finding blocks the commit or push. Opt-in, never overwrites
  hooks it did not write.
- Code scanning: the AppSec scripts report every finding (semgrep,
  gitleaks, cargo-deny, cargo-audit, osv-scanner, fuzz crashes) as GitHub
  annotations on the file and line (the lock-file entry for a crate) and as
  a table in the job summary; SARIF/JSON stay workflow artifacts. No paid
  GitHub security product is needed on the private repository. ADR 0013
  names DefectDojo as the self-hosted option for a findings dashboard.

### Added — application security baseline (ADR 0013)

- Secret scanning: `automation/security/scan-secrets.sh` runs gitleaks on
  the working tree and the whole git history with `.gitleaks.toml`
  (`make security-secrets`).
- SAST: `automation/security/sast.sh` runs semgrep with repository rules
  (`automation/security/semgrep/atala.yml`: shell as program,
  `allow(unsafe_code)`, MD5 outside integrity, SQL built with `format!`,
  `curl | sh`, unguarded `rm -r "$VAR/"`, `sudo` in automation, unpinned
  actions, untrusted workflow expressions, `pull_request_target`) and a
  report-only Clippy pass with security lints (`make security-sast`).
- SCA: `deny.toml` (advisories, yanked, licences, sources, wildcards) and
  `automation/security/sca.sh` for the three lock files (workspace, eBPF,
  fuzz), with cargo-audit and
  osv-scanner fallbacks (`make security-sca`). Triage log in
  `docs/security/advisories.md`.
- Fuzzing: a cargo-fuzz crate in `fuzz/` with eight targets (IPC frames,
  kernel records, tracefs formats, configuration, rules and globs, mtree,
  D-Bus replies, inventory parsers), seeds in `fuzz/seeds/` and
  `automation/security/fuzz.sh` (`make security-fuzz`,
  `make security-fuzz-smoke`). `atala-core` gains a `fuzzing` feature that
  exposes its mtree parser to the fuzz target only.
- `make security`, `make security-strict` and `make security-dynamic`;
  `APPSEC_FLAGS=--container` uses pinned gitleaks, semgrep and osv-scanner
  images.
- GitHub Actions: `ci.yml` (`make check-strict`), `appsec.yml` (secrets,
  SAST, SCA; weekly too) and `fuzz.yml` (corpus replay on pull requests,
  weekly fuzzing), with read-only tokens and actions pinned by SHA.
- docs/04 §4.9 describes the program; docs/08, `CONTRIBUTING.md` and
  `automation/README.md` list the new checks.

### Fixed — found by the first AppSec run

- `inventory::network::decode_address` panicked on a 32-byte address with a
  multi-byte character (byte-offset slicing). It now accepts hex digits
  only. Found by the `inventory` fuzz target; regression test added.
- `serde_json` 1.0.154 → 1.0.157 (RUSTSEC-2026-0649, -0650, -0659) and
  yanked `serde` 1.0.229 → 1.0.230, in `Cargo.lock` and
  `sensor/ebpf/Cargo.lock`. The minimum `serde_json` requirement is now
  1.0.157.
- RUSTSEC-2026-0459 (`libsqlite3-sys`, bundled SQLite) is ignored in
  `deny.toml`: only the optional `bundled-sqlite` feature is affected and
  the fix needs Rust 1.89.

### Changed — roadmap organised in milestones

- `docs/10-development-roadmap.md` groups Phases 0–7 as Milestone 1
  (personal EDR foundation) and collects their open items in one M1
  validation backlog.
- New sections: how a milestone goes from idea to [Proposed], [Planned]
  (via an ADR), [Implemented] and validated; phase numbers stay global
  (the next milestone starts at Phase 8); a template for candidates.
- Three [Proposed] candidates: distribution and kernel compatibility,
  terminal UI, and deception (honeypots and canaries), the last with its
  conflict with the read-only policy stated as an open question for its ADR.
- `CONTRIBUTING.md` explains how to contribute to the roadmap, and
  `.github/ISSUE_TEMPLATE/milestone-proposal.md` adds a proposal template.

### Changed — simpler installation

- `deployments/install.sh install` is one command, run as the user to
  monitor: it builds `atala-sensor` (eBPF object included) and `atala` as
  that user, then runs itself again with `sudo` for the steps that need
  root. `uninstall` asks for `sudo` the same way. `--user` defaults to the
  user running it.
- Before building, the installer lists every missing build tool (rustup,
  nightly with `rust-src`, `bpf-linker`) with its install command.
- `--build` now builds the eBPF object too, and is refused under `sudo` so
  cargo never runs as root. `--no-build` installs the binaries already in
  `--bin-dir`.
- Units are enabled and restarted rather than `enable --now`, so running the
  installer again upgrades: `git pull && deployments/install.sh install`.
- README install section rewritten around this flow, with the prerequisites
  for Arch Linux and Manjaro and a desktop-notification check.

### Changed — notifications (ADR 0010 amendment)

- New high alerts notify by default (`alerts.always_notify_high = true`),
  even when `alerts.desktop_notifications` is false.
- A high alert whose match count grows notifies again, at most once per
  `alerts.renotify_high_interval_s` (default 3600; 0 = never).
- Notifications are sorted by severity before the 5-per-run cap, so a high
  alert is not folded into the summary behind lower ones.
- A failed notification is retried by the next detection run ("delayed").
- Storage schema v7 adds `alert_notifications`; v6 databases are migrated.
- `atala notifications`, `atala health` and the detection output show the
  new settings and counts.

### Changed — repository layout

- ADRs moved from `adr/` to `docs/adr/`, and the observed compatibility
  matrices from `compatibility/` to `docs/compatibility/`, next to the
  design documents they complement. Links, script comments and
  `check-repo.sh` follow the new paths.
- `graphify-out/` no longer tracks the per-run state of the daily graph
  update (lock, stamp, log, pending labels); `.gitignore` lists them and
  loses a duplicated `deployments/arch` block.

### Added — Atomic Red Team atomics in a KVM guest (ADR 0007)

- `automation/testing/run-atomics.sh` and `make test-atomics` run each
  rendered atomic in its own KVM boot: the guest root filesystem, built
  with Docker by `build-art-rootfs.sh` (`make art-rootfs`) from
  `automation/testing/art-guest/Dockerfile` (Debian 13 pinned by digest),
  is booted as an initramfs with the host kernel and systemd as init, in
  RAM, with `-nic none` and the QEMU seccomp sandbox. No disk image is
  needed and nothing an atomic changes survives its boot. Docker only
  builds the filesystem; no atomic runs in a container.
- `art-guest/guest-run.sh` refuses to run without `atala.art=1`, the guest
  marker file, a KVM/QEMU platform and an `lo`-only network; it takes a
  baseline (inventory snapshot, reconcile), runs collector and sensor, the
  atomic under a time budget, then reconcile, snapshot and detect, and
  returns evidence on the second serial port.
- Per atomic `result.json`; per run `results.json`, `summary.txt` (with the
  ART MIT credit) and `manifest.sha256`. Controls and blind spots fail on
  any alert; triggers are `match` when every rule id named in
  `expect_phase4` was raised, otherwise `check` for review.
- `curated.toml`: optional `serve` field (pinned directory served on
  `127.0.0.1:8000` in the guest), used by T1105.
- First full run (2026-12-12): 19 atomics, no guest error, no alert on
  controls or blind spots, 8 of 10 triggers matched their prediction and
  the other 2 agree with a conditional one. It found a false positive:
  `process.exec-from-memory` (and, with a new unit file, the high-severity
  `correlation.temp-exec-then-persistence`) fires on systemd >= 255 starting
  services through `/proc/self/fd/N`. Fixed below.

### Fixed — systemd-executor false positive (ADR 0007 run)

- `process.exec-from-memory` no longer fires when systemd >= 255 starts a
  service (PID 1's child, as root, executes its `systemd-executor`
  descriptor `/proc/self/fd/N`); `correlation.temp-exec-then-persistence`
  therefore no longer pairs it with a new unit file. Residual risk: a root
  process that reparents to PID 1 before executing a memfd is not reported
  by this rule (root is out of scope, docs/07 §7.6).
- Rule language: `[[match.except]]` groups exclude a fact only when all of
  their conditions hold (at least two), with a `reason` shown by
  `atala rules show`; `none` still excludes on any single condition.

### Added — Atomic Red Team rendering (ADR 0007)

- `automation/testing/run-atomics.sh --render-only` and
  `make test-atomics-render`: download the ART files pinned in
  `tests/atomic/curated.toml` (data only, nothing from ART runs on the
  host), verify every SHA-256, and render each allowlisted atomic into
  `results/atomic/<UTC>-render/<guid>/` (`attack.sh`, `prereq.sh` when the
  atomic has prerequisites, `plan.env`, plus `index.json`).
- `automation/testing/art_render.py` (run with `python3 -I`) refuses
  excluded or unlisted GUIDs, non-Linux atomics, executors other than
  `sh`/`bash`, an elevation flag that differs from `curated.toml`,
  overrides for undeclared inputs, unresolved placeholders, and rendered
  commands that reach a non-loopback address or match a destructive
  pattern. All 19 allowlisted atomics render at the pinned commit.

### Added — Phase 7: stable personal deployment

- Per-user deployment ([ADR 0012](docs/adr/0012-per-user-deployment.md)):
  - `deployments/systemd/atala-sensor@.service`, a system unit whose
    instance is the monitored user's UID. It runs as root with
    `CAP_BPF CAP_PERFMON CAP_DAC_OVERRIDE CAP_SETUID CAP_SETGID`, then drops
    to `nobody`. It has no network, `ProtectSystem=strict` and a system call
    filter, and its `systemd-analyze security` exposure is 2.0. It does not
    set `NoNewPrivileges=`: with it, systemd 262 withheld `CAP_SETUID` and
    the drop to `nobody` failed with `EPERM`. The sensor sets `no_new_privs`
    itself after the drop.
  - User units `atala-collector.service`, `atala-reconcile.service` and
    `atala-snapshot.service` with `.timer`. They use seccomp-based
    hardening, and each runs `atala config validate` before it starts.
- `deployments/install.sh` with `install`, `uninstall` and `status`. It
  supports `--prefix`, `--destdir`, `--dry-run`, `--no-enable` and
  `--purge-data --yes`. Uninstall works from an install manifest, and
  `/etc/atala/sensor.env` is never overwritten.
- `deployments/arch/PKGBUILD` (`make package-arch`): an Arch/Manjaro package
  built and tested from the checkout. It enables nothing.
- `atala config init [--force]`, `atala config path` and
  `atala config show [--json]`.
- `automation/testing/check-units.sh` (`make check-units`, part of the
  `security` suite) checks the units:
  - `systemd-analyze verify`;
  - exposure thresholds;
  - the capability and hardening policy;
  - the user units' commands, run under their own hardening in transient
    user units.
- [docs/11-installation-and-operations.md](docs/11-installation-and-operations.md)
  covers install, configuration, upgrade, uninstall, recovery, quick
  disable and logs.

### Changed — Phase 7

- `atala events`, `atala status` and `atala health` say why there are no
  events. Either the collector is listening and no sensor is connected
  (check `atala-sensor@UID.service`), or no collector is running. They tell
  the two apart by reading `/proc/net/unix`, without connecting to the
  collector. A second `atala events collect` points to
  `atala-collector.service`. Under systemd, the collector no longer prints
  the manual `sudo atala-sensor run` command.
- The planned system daemon `atalad` and the `atala` group are withdrawn.
  docs/03 and docs/04 describe the per-user deployment, and docs/04 §4.5.2
  reviews its privileges. docs/09 states that, on a machine with several
  monitored users, each one's database holds events of all users.

### Added — Phase 6: security and performance validation

- Privilege review in [docs/04-security-model.md](docs/04-security-model.md)
  §4.5.1, kept true by `automation/testing/security-checks.sh`. The script
  checks against reviewed call sites:
  - process spawning, shells and helper programs;
  - signals and privilege changes;
  - file writes;
  - network code and crates;
  - `unsafe`;
  - eBPF program types and helpers.

  Code placed after a test module cannot escape the checks.
- IPC security tests over real sockets
  (`internal/src/collector_security_tests.rs`):
  - malformed messages mid-session, bad hellos, pseudo-random byte streams;
  - a stalled sensor;
  - exact event accounting under a flood and at the storage cap.
- `atala-loadgen` (`tests/loadgen`): an unprivileged synthetic sensor
  that sends valid events at a fixed rate. Development only, not installed.
- `automation/benchmarking/measure-ingest.sh` (`make benchmark-ingest`):
  collector throughput, sent vs. stored vs. dropped, CPU, peak RSS and idle
  cost, in a throwaway home.
- `test-sensor-vm.sh --mode storm` (`make test-sensor-storm`):
  - idle sensor CPU and RSS;
  - two exec floods in a KVM guest, with default and smallest buffers.

  It checks that every kernel record is read or counted as a ring drop,
  every emitted event is written, and every missing exec is covered by the
  drop counters.
- Benign-scenario corpus for detection quality
  (`tests/scenarios/benign/`, `internal/src/detect/scenario.rs`): seven
  scenarios of desktop activity, each listing the alerts it is known to
  raise. Results are in docs/07 §7.7.
- `run-tests.sh` suites `security`, `quality` and `performance`; `all` now
  includes the static security checks. Make targets `test-security`,
  `test-quality`, `test-performance`, `benchmark-ingest`,
  `test-sensor-storm`.
- ADR 0011.

- `test-sensor-vm.sh --mode e2e` (`make test-sensor-e2e`, `run-tests.sh
  --suite integration`, `make test-integration`): runs the whole pipeline in
  a KVM guest.
  1. `atala events collect` runs as uid 1000.
  2. The sensor connects to its socket as root and drops to `nobody`.
  3. The guest generates benign activity, including a copy of `true` run
     from `/tmp`.
  4. `atala detect` and `atala alerts` run as the same user.

  The test checks the session, counters, events, privilege drops and the
  `process.exec-from-temp` alert.

### Fixed — Phase 6

- `process.exec-from-memory` missed memfd names that contain `/`, such as
  runc's `runc_cloned:/proc/self/exe` or any name an attacker chooses. The
  glob is now `/memfd:**`. A fixture covers the case.

### Added — Phase 5: CLI and notifications

- `atala events show ID`: one event with the program the process was
  running, its parent program, the program's other events up to its exit,
  the programs it started, and the alerts whose evidence cites it. `atala
  events` now shows event ids (its JSON is unchanged).
- `atala alerts --rule ID|PREFIX* --since DURATION`.
- `atala rules` lists every built-in rule with its state (`STATE` column,
  `enabled` and `disabled` in JSON). `atala rules disable ID [--reason
  TEXT]` and `atala rules enable ID` record the change in Atala's database;
  the configuration file is never edited. `atala rules show` works for
  disabled rules, and `atala rules test` runs every rule's fixtures.
- `atala diagnostics [--json]`: versions, settings, storage counts, last
  runs, sensor drop counters, rule states and health checks, with home paths
  shown as `~` and no hostname, user names or record contents.
- Optional desktop notifications for new alerts
  (`alerts.desktop_notifications`, off by default; `notify_min_severity`),
  at most 5 per detection run, through a minimal D-Bus client with no new
  dependencies. `atala notifications [status]`, `atala notifications test`,
  and a `notifications` health check.
- Storage schema v5 (`rule_overrides`); v1–v4 databases are migrated.
- ADR 0010.

### Changed — Phase 5

- `atala health` and `atala status` count rules disabled with `atala rules
  disable`.
- The planned-command mechanism (exit code 3) has no commands left.

### Fixed — review of Phases 1–5

- `atala diagnostics` no longer quotes configuration contents in errors
  and no longer panics on a clock earlier than the last run.
- D-Bus notifications: replies have a 5 s deadline per call in total (a
  slow peer can no longer stall a run), error text from the bus is clipped
  and stripped of control characters, and markup escaping counts towards
  the field limit.
- Storage schema v6: `events`, `changes` and `alerts` use `AUTOINCREMENT`,
  so ids are never reused after retention deletes the newest rows. v5
  databases with reused ids are repaired, and the detection cursor is
  reset when it is ahead. Detection notes events and changes deleted by
  retention before it evaluated them.
- Exec paths: the collector resolves relative and descriptor paths
  (`./x`, `/dev/fd/3`) from `/proc/<pid>/cwd` and `/proc/<pid>/exe` for the
  user's own processes and stores them as `resolved_path`; rules see the
  resolved, normalized path, with `path_raw`, `path_unresolved` and
  `path_inherited` fields. Forked children without their own exec use their
  parent's program. Integrity lookups follow merged-`/usr` aliases.
- New rule `process.exec-from-memory` (memfd or unresolved descriptor
  execution). An exec path the sensor could not read, or that was
  truncated, is resolved from `/proc/<pid>/exe` when possible.
- Safe file reads: hashing, configuration and package-database reads open
  files non-blocking and check that the descriptor is a regular file, so a
  FIFO or device (`--config /dev/zero`) can no longer hang a scan. Walked
  and integrity-checked files are opened with `O_NOFOLLOW`.
- Storage refuses a state directory owned by another user and an
  `atala.db` that is a symbolic link; it no longer chmods a link target.
- Persistence scans: a subdirectory removed during the scan no longer marks
  the whole target missing; directory listings are bounded by
  `watch.max_entries`; targets that stop being scanned are reported as
  coverage lost; `~/.local/share/systemd/user` and `/etc/xdg/systemd/user`
  are watched. Expired changes are pruned before a scan is stored, so a
  database at its size cap recovers. Package activity is sampled at the
  start and end of a scan.
- Inventory: user unit directories follow systemd's search order; multi-arch
  packages and sockets that share addresses get distinct keys; kernel
  threads are no longer counted as permission-denied; helper commands run
  with a fixed `PATH` and a minimal environment.
- Health: an open sensor session whose sensor is gone is reported as
  unavailable; the services check reports a host not booted with systemd.
- Detection: every new inventory snapshot is compared with the baseline in
  order (a difference that appeared and disappeared between runs is
  reported); a baseline record reports only fields that changed since the
  previous snapshot; a pruned previous snapshot is replaced by the newest
  older one instead of re-reporting everything.
- Rules: `filesystem.sshd-config` also fires when a file is removed;
  `process.exec-from-hidden-dir` no longer excludes all of `~/.local`, only
  `~/.local/bin` and common tool directories;
  `correlation.temp-exec-then-persistence` requires the exec to come first.
- Sensor: capabilities are cleared and verified after attaching (also when
  started without root), writes to the collector time out after 10 s, the
  ring buffer is drained in bounded passes, and the lineage table sweep
  runs at most once per second. The collector refuses to replace a socket
  another collector listens on, and the `Hello` deadline is 5 s in total.
- CLI: `--help` works after a subcommand (`atala alerts --help`);
  diagnostics also redacts the canonical form of the home path; evidence
  references are escaped in `atala alerts show`.
- ADR 0003 now says that only the peer UID is checked.

### Added — CLI colour

- Coloured terminal output: severities and scores by band, health and
  status values, change kinds, integrity verdicts, coverage, score terms
  and headings. Table alignment is unchanged.
- Enabled only when stdout is a terminal; `NO_COLOR` disables it,
  `CLICOLOR_FORCE` forces it, `TERM=dumb` and `--json` never use it.
  Styles are added after sanitization, so collected strings still cannot
  inject escape sequences. No new dependencies.
- `atala rules test` prefixes each failing fixture with `FAIL`.

### Added — Phase 4: detection engine

- Declarative TOML rule format (`rules/`, embedded in the binary): `all`,
  `any` and `none` conditions with `in`, `glob` and `present` on per-source
  fields; unknown keys and fields are rejected at load time. Every rule
  documents its rationale and benign causes and ships fixtures that must
  and must not match.
- 28 built-in rules (29 since the review fixes): process (temporary and hidden-directory execution,
  shell from a document application), network (connection from a temporary
  directory, shell connecting out, listener from a user location),
  persistence (systemd user and system units, autostart, shell startup,
  cron, SSH keys added, SSH rc), filesystem (`ld.so.preload`, sshd
  configuration, sensitive configuration, new set-id executables),
  integrity (modified or new unowned executables, a modified executable
  being run), baseline (new account, extra UID 0 account, new listener, new
  enabled service), monitoring (coverage lost), and 3 correlations.
- Facts from stored events (with parent executable from the same sensor
  session and the executable's integrity verdict), persistence and
  integrity changes (with before/after values and package activity), and
  the newest inventory snapshot compared with the baseline.
- Explainable scores: base, package-activity reduction, allowlist, and a
  correlation bonus, each stored with its reason; severity bands from the
  score.
- Alerts deduplicated per rule and subject within
  `detection.dedup_window_s`, with up to 20 evidence references each.
- `atala detect`, `atala alerts [--severity S] [--limit N]`,
  `atala alerts show ID`, `atala rules [list]`, `atala rules show ID`,
  `atala rules test`. `atala reconcile` runs detection after each pass.
  `atala status` and `atala health` report the engine.
- Each reconciliation records whether the package database changed since
  the previous one (metadata only).
- Storage schema v4 (`detection_state`, `detection_runs`, `signals`,
  `alerts`, `watch_scans.package_activity`); v1 to v3 databases are
  migrated.
- Configuration: `[detection] enabled, after_reconcile, disabled_rules,
  dedup_window_s, max_events_per_run` and `[[detection.allow]]`;
  `retention.alerts_days` is now enforced.
- ADR 0009. `tests/atomic/curated.toml` records the expected Phase 4 rule
  ids (`expect_phase4`). These are predictions, not runs.

### Added — Phase 3: persistence and integrity monitoring

- `atala reconcile`: scans a fixed catalogue of persistence locations
  (systemd system and user units, `*.wants/` links, drop-ins and generators;
  XDG autostart; shell startup files; cron and at; SSH `authorized_keys` and
  `rc`; security-sensitive configuration plus `inventory.sensitive_paths`).
  It compares the result with the stored state and records added, removed
  and modified files. `--watch` repeats it every
  `inventory.reconcile_interval_s`. The first run is adopted as the
  reference without reporting changes.
- Locations that cannot be read completely are reported as not observable.
  Their last known state is kept, and `coverage_lost` and
  `coverage_restored` are recorded instead of false removals.
- `authorized_keys` changes are reported by key type and OpenSSH SHA-256
  fingerprint. Comments and option text are never kept.
- Executable integrity: the direct children of `integrity.paths` are
  compared with pacman `mtree` SHA-256 digests or dpkg `md5sums`. Verdicts:
  verified, modified, unowned, unverifiable, unreadable, too large,
  missing. Digests are cached by inode, size and timestamps (`--full`
  ignores the cache). rpm is reported as unsupported.
- `atala changes [--category C]... [--limit N]` and `atala integrity
  [--all]`. `atala status` shows the last reconciliation; `atala health`
  has an `integrity` check.
- Storage schema v3 (`watch_scans`, `watch_state`, `watch_targets`,
  `changes`, `integrity_cache`); v1 and v2 databases are migrated.
- Configuration: `[watch] max_entries`, `[integrity] enabled, paths,
  max_files, max_hash_bytes`, `retention.changes_days`.
- ADR 0008. `tests/atomic/curated.toml` records the expected Phase 3
  outcome (`expect_phase3`) of the persistence atomics. These are
  predictions, not runs.
- Dependencies: `md-5` (to compare with dpkg lists) and `flate2` with its
  pure-Rust backend (pacman `mtree` files).

### Added — test scenarios

- ADR 0007 (Provisional): Atomic Red Team atomics may be used as VM test
  scenarios, only from a reviewed allowlist at a pinned commit, with
  loopback overrides and snapshot revert.
- `tests/atomic/curated.toml`: 19 allowlisted atomics with the expected
  Phase 2 outcome and later signal for each (trigger, blind spot, control,
  load), 9 reviewed exclusions, and SHA-256 of the pinned files. No runner
  yet; nothing has been run.

### Added — Phase 2: runtime event collection

- `atala-sensor` (`sensor/rust`): `probe` (file-based kernel capability
  discovery, no privileges, loads nothing) and `run` (loads the eBPF
  programs, forwards events over a Unix socket or as JSON lines, drops to
  `nobody` after setup). Refuses `run` when built without the eBPF object.
- eBPF tracepoint programs in Rust (`sensor/ebpf`, nightly, outside the
  workspace): exec, fork (lineage), exit and TCP connect/listen; ring buffer
  with a per-CPU drop counter; tracepoint offsets from tracefs (no CO-RE).
  Validated in a KVM guest on kernel 6.12 (`make test-sensor-vm`, run mode).
  Offsets are masked to < 1024 bytes so the verifier can bound
  `ctx + offset` (the first VM run was rejected without it).
- `atala-protocol` (`internal/protocol`) and `atala-sensor-common`
  (`sensor/common`): `atala.event/v1` schema, length-prefixed JSON framing
  with a hard limit, `SO_PEERCRED`, raw record decoding, normalization with
  parent tracking, tracefs parser, kernel probe.
- Collector (`atala events collect`): private runtime directory and socket,
  peer-UID check, bounded queue, batched writes, retention.
- SQLite schema v2: `sensor_sessions`, `events`; migration from v1.
- `atala events [--kind] [--pid] [--limit] [--json]`,
  `atala events sessions`; `status` and `health` report sensor support and
  sessions.
- Drop accounting at four stages (ring buffer, sensor queue, collector
  queue, storage cap), shown by `atala events sessions`.
- `make sensor`, `make sensor-check`, `make sensor-probe`,
  `make test-sensor-vm` (KVM direct kernel boot with a minimal initramfs);
  optional nightly Clippy for the eBPF crate in `make lint`; `check-repo`
  rejects behaviour-changing eBPF helpers and program types.
- ADR 0006 (sensor design); ADR 0003 accepted for the sensor channel.

### Changed — Phase 2

- `general.runtime_dir` is optional (default `/run/atala` for root,
  `$XDG_RUNTIME_DIR/atala` otherwise); new `collector.sensor_uid`.
- `atala status` reports `ACTIVE` while a sensor session is open.

### Added — Phase 1: read-only inventory

- `atala-core` library (`internal/`): configuration loading/validation,
  inventory collectors, SQLite storage, health checks.
- Inventory sources: processes, users, groups, systemd units (service,
  socket, timer, path), packages (pacman, dpkg, rpm), TCP/UDP sockets,
  security-sensitive file metadata with SHA-256. Each source reports
  complete / partial / unavailable coverage.
- `atala inventory [SOURCE...] [--json]`, `atala inventory snapshot
  [--baseline]`, `atala inventory snapshots`, `atala health`,
  `atala config validate`, `--config PATH`.
- SQLite snapshots (schema v1) with baseline, retention
  (`retention.snapshots_keep`), size cap, private file permissions.
- Terminal output escapes control and bidi characters from collected data.
- ADR 0005 (on-demand inventory, no daemon); ADR 0004 accepted (system
  SQLite by default, `bundled-sqlite` feature).
- CLI end-to-end and privacy tests in the automation suite.

### Changed

- Example configuration documents the built-in defaults (tested to match),
  leaves `state_dir` unset, adds `snapshots_keep`, `max_hash_bytes` and
  `~/.ssh/authorized_keys`.
- CLI exit codes: 0 ok, 1 failure, 2 usage, 3 not implemented.

### Added — Phase 0: repository foundation

- Project documentation (`docs/01` to `docs/10`) distinguishing implemented,
  planned and proposed functionality.
- ADRs 0001–0004: implementation language (provisional Rust-only), eBPF
  framework (provisional Aya), local IPC (Unix domain sockets), storage
  (SQLite).
- Cargo workspace with a dependency-free `atala` CLI implementing `version`,
  `status` and `help`; planned commands report "not implemented".
- Host discovery and read-only kernel/eBPF, virtualization and dependency
  checks with JSON and Markdown output.
- Development automation: build, format, lint (bash -n, ShellCheck, Clippy),
  test runner with per-test evidence, repository consistency checks.
- Evidence automation: run metadata, SHA-256 manifests, diagnostics.
- Benchmark sampling of process CPU/RSS and install footprint against targets.
- Report generation and aggregation from evidence.
- Disposable QEMU/KVM test VM tooling with isolated defaults.
- Automation behaviour test suite (TAP).

[Unreleased]: https://github.com/gabriel-q7/atala-linux-EDR/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/gabriel-q7/atala-linux-EDR/releases/tag/v0.1.2
[0.1.1]: https://github.com/gabriel-q7/atala-linux-EDR/tree/v0.1.1
[0.1.0]: https://github.com/gabriel-q7/atala-linux-EDR/tree/v0.1.0
