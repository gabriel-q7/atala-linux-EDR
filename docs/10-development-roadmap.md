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

## Phase 1 — Read-only inventory [Implemented]

- Process, user/group, systemd service, installed package and network state
  inventory, each with explicit coverage (complete / partial / unavailable).
- Security-sensitive file metadata and SHA-256.
- Initial baseline (first snapshot; `--baseline` replaces it).
- SQLite persistence (ADR 0004), retention and size cap.
- Configuration loading and validation (`atala config validate`).
- CLI: `atala inventory [SOURCE...|snapshot|snapshots]`, `atala health`.
- Decision: no daemon in Phase 1 (ADR 0005).

Not in Phase 1 (deliberately): baseline comparison/diff (Phase 3–4),
periodic collection (Phase 3), Flatpak/Snap packages, NSS accounts beyond
`/etc/passwd`, Unix domain sockets.

## Phase 2 — Runtime event collection [Implemented; kernel path Unvalidated]

Design: [ADR 0006](../adr/0006-sensor-design.md).

- `atala-sensor` with kernel capability discovery (`probe`, file-based,
  validated as root in a KVM guest).
- eBPF tracepoint programs in Rust (aya-ebpf), offsets from tracefs (no
  CO-RE, no BTF requirement).
- Process exec and exit events; parent-child relationships from fork
  records with a `/proc` fallback.
- Selected network events: TCP connect attempts and listens.
- Normalized, versioned event schema (`atala.event/v1`).
- Bounded transport over a Unix socket with peer-credential checks and
  64 KiB frames (ADR 0003); drop accounting at four stages.
- Unprivileged collector and event storage (schema v2, retention, size cap).
- CLI: `atala events`, `atala events collect`, `atala events sessions`;
  `status` and `health` report sensor support and sessions.
- KVM test harness (`make test-sensor-vm`).

Still open before Phase 2 is validated: link the eBPF object (needs
`bpf-linker`), pass `make test-sensor-vm` in run mode, and repeat on other
kernels. The Rust-vs-C comparison from ADR 0002 was not done.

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
| `atala health` | 1 | [Implemented] |
| `atala inventory` (+ `snapshot`, `snapshots`) | 1 | [Implemented] |
| `atala config validate` | 1 | [Implemented] |
| `atala events` (+ `collect`, `sessions`) | 2 | [Implemented] |
| `atala alerts`, `atala alerts show <id>` | 4 | [Planned] |
| `atala rules list` | 4 | [Planned] |
| `atala diagnostics` | 5 | [Planned] |

No command will kill, block, quarantine, delete or otherwise remediate. The
CLI unit tests assert that the help text advertises no such command.
