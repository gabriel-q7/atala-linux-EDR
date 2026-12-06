# 10. Development Roadmap

Atala remains **read-only throughout every phase** unless a future explicit
project decision (a new ADR) changes that policy.

Each phase ends with: passing `make check-strict`, an evidence-backed test
report, updated documentation status tags, and explicit approval before the
next phase starts.

## Phase 0 — Repository foundation [Implemented]

- Repository structure, documentation, ADRs 0001–0004.
- Host discovery and kernel/eBPF/virtualization/dependency checks.
- Development automation: build, format, lint, tests, repository checks.
- Testing conventions, evidence (metadata, manifests, diagnostics),
  benchmarking tooling, reporting.
- Disposable VM tooling.
- `atala version | status | help`.

Exit criteria: see the Phase 0 acceptance criteria in the project brief;
validation status is in the Phase 0 implementation report.

## Phase 1 — Read-only inventory [Planned]

- Process, user/group, systemd service, installed package and network state
  inventory.
- Security-sensitive file metadata.
- Initial baseline.
- SQLite persistence (ADR 0004).
- Configuration loading and validation (`atala config validate`).
- CLI: `atala inventory`, `atala health`.
- Spike: confirm whether inventory needs a daemon yet.

## Phase 2 — Runtime event collection [Planned]

- Spike first: Aya prototype attaching to `sched_process_exec` in a VM;
  compare Rust vs. C eBPF programs (ADR 0002 validation).
- `atala-sensor` with kernel capability discovery.
- Process execution and termination events; parent-child relationships.
- Selected network events.
- Event normalization and versioned schema.
- Bounded event transport over Unix sockets (ADR 0003); drop accounting.
- CLI: `atala events`.

## Phase 3 — Persistence and integrity monitoring [Planned]

- systemd service changes; user autostart changes.
- SSH `authorized_keys` changes.
- Security-sensitive configuration changes.
- Executable integrity checks.
- Periodic reconciliation.

## Phase 4 — Detection engine [Planned]

- Deterministic detection rules and rule format.
- Event correlation.
- Baseline comparisons.
- Explainable risk scoring.
- Alert generation.

## Phase 5 — CLI and notifications [Planned]

- Event and alert inspection; rule management (read-only listing and
  enable/disable of rules in Atala's own config).
- Diagnostics (`atala diagnostics`).
- Optional desktop notifications through D-Bus (off by default).

## Phase 6 — Security and performance validation [Planned]

- Privilege review.
- IPC security tests (peer credentials, oversize frames, malformed input).
- Event loss tests under synthetic load.
- Resource measurements against the targets in
  [06-performance-requirements.md](06-performance-requirements.md).
- Compatibility testing across distributions and kernels.
- Detection quality evaluation on benign synthetic scenarios.

## Phase 7 — Stable personal deployment [Planned]

- Native installation (distribution packages or a documented installer).
- systemd integration with hardening.
- Configuration management.
- Installation and uninstall procedures.
- Recovery documentation.

## CLI direction

| Command | Phase | Status |
|---|---|---|
| `atala version` | 0 | [Implemented] |
| `atala status` | 0 | [Implemented] (reports inactive monitoring) |
| `atala health` | 1 | [Planned] |
| `atala inventory` | 1 | [Planned] |
| `atala config validate` | 1 | [Planned] |
| `atala events` | 2 | [Planned] |
| `atala alerts`, `atala alerts show <id>` | 4 | [Planned] |
| `atala rules list` | 4 | [Planned] |
| `atala diagnostics` | 5 | [Planned] |

No command will kill, block, quarantine, delete or otherwise remediate. The
CLI unit tests assert that the help text advertises no such command.
