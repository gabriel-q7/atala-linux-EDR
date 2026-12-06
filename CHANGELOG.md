# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
