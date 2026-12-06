# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
