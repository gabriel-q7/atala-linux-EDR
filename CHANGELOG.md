# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
- 28 built-in rules: process (temporary and hidden-directory execution,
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
