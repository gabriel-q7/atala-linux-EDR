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
| [0001](0001-implementation-language.md) | Implementation language strategy | Provisional |
| [0002](0002-ebpf-framework.md) | eBPF framework | Provisional |
| [0003](0003-local-ipc.md) | Local IPC mechanism | Provisional |
| [0004](0004-storage-engine.md) | Storage engine | Accepted (Phase 1) |
| [0005](0005-on-demand-inventory.md) | On-demand inventory without a daemon (Phase 1) | Accepted (Phase 1) |

SQLite (ADR 0004) is implemented and tested in Phase 1. No other technology
listed here has been prototyped or benchmarked by this project yet. Statements about ecosystems reflect public documentation and general
engineering experience, not Atala measurements.

## Adding an ADR

Copy the structure of an existing ADR, use the next number, keep it short,
and update this index. Changing the read-only policy requires its own ADR.
