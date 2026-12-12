# Architecture Decision Records

ADRs record significant technical decisions, the options considered and the
evidence (or lack of it) behind them. They follow a lightweight
[Michael Nygard](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions)
style with sections required by `check-repo.sh`:

`Context`, `Considered options`, `Evaluation criteria`, `Decision`,
`Consequences`, `Risks`, `Validation still required`.

## Statuses

- **Provisional** — the best current choice without prototype evidence;
  expected to be confirmed or replaced by a named validation step.
- **Accepted** — confirmed by evidence.
- **Superseded** — replaced by a later ADR (link it).

## Index

| ADR | Title | Status |
|---|---|---|
| [0001](0001-implementation-language.md) | Implementation language strategy | Accepted |
| [0002](0002-ebpf-framework.md) | eBPF framework | Provisional (Aya + Rust programs implemented; loaded on 6.12 only) |
| [0003](0003-local-ipc.md) | Local IPC mechanism | Accepted for the sensor socket (Phase 2) |
| [0004](0004-storage-engine.md) | Storage engine | Accepted (Phases 1–2) |
| [0005](0005-on-demand-inventory.md) | On-demand inventory without a daemon (Phase 1) | Accepted (Phase 1) |
| [0006](0006-sensor-design.md) | Sensor design for Phase 2 | Accepted (Phase 2; validated on kernel 6.12) |
| [0007](0007-atomic-red-team-scenarios.md) | Atomic Red Team as a source of test scenarios | Provisional (list reviewed, nothing run) |
| [0008](0008-persistence-integrity-monitoring.md) | Persistence and integrity monitoring (Phase 3) | Accepted (Phase 3; fixtures and one pacman host) |
| [0009](0009-detection-engine.md) | Detection engine (Phase 4) | Accepted (Phase 4; synthetic fixtures and an end-to-end CLI test) |
| [0010](0010-cli-inspection-notifications.md) | CLI inspection, rule management, diagnostics and notifications (Phase 5) | Accepted (Phase 5; fake bus, private bus on one Xfce host, end-to-end CLI test) |
| [0011](0011-security-performance-validation.md) | Security and performance validation (Phase 6) | Accepted (Phase 6; one host, KVM guests on kernel 6.12) |
| [0012](0012-per-user-deployment.md) | Per-user deployment with systemd (Phase 7) | Accepted (Phase 7; units verified and scored on systemd 262; sensor unit not yet started under systemd) |
| [0013](0013-appsec-baseline.md) | Application security baseline: secrets, SAST, SCA, fuzzing | Accepted (all checks run on one host; GitHub workflows not run yet) |
| [0014](0014-versioning-and-releases.md) | Semantic versioning and tag-triggered binary releases | Accepted (archive built and staged locally; release workflow not run yet) |

SQLite (ADR 0004) is implemented and tested in Phases 1–5, and the Unix
socket transport (ADR 0003) in Phase 2. The Aya loader and Rust eBPF
programs (ADR 0002, 0006) pass a KVM test on kernel 6.12 only. Phase 6
(ADR 0011) benchmarked the sensor in a KVM guest and the collector on one
host; see docs/06 §6.4. Statements about ecosystems reflect public documentation and general
engineering experience, not Atala measurements.

## Adding an ADR

Copy the structure of an existing ADR, use the next number, keep it short,
and update this index. Changing the read-only policy requires its own ADR.
