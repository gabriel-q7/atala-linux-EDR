# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
