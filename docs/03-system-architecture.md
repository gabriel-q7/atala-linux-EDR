# 3. System Architecture

> **Everything in this document except Section 3.6 is [Proposed].** It is the
> intended design, recorded so that Phase 1+ work has a direction. It will be
> revised when prototypes produce evidence. Decisions are tracked in
> [ADRs](../adr/README.md).

## 3.1 Overview

```text
                 kernel space
  ┌──────────────────────────────────────────────┐
  │  eBPF programs (tracepoints, later LSM/kprobe)│
  │  └── ring buffer (bounded, per-CPU fallback)  │
  └───────────────┬──────────────────────────────┘
                  │ read-only observations
  ┌───────────────▼──────────────┐  privileged: CAP_BPF, CAP_PERFMON
  │ atala-sensor                 │  - loads/attaches BPF programs
  │  - capability discovery      │  - no storage, no rules, no network
  │  - minimal decoding          │
  │  - bounded queue + drop count│
  └───────────────┬──────────────┘
                  │ Unix domain socket (peer creds checked, size-limited)
  ┌───────────────▼──────────────┐  unprivileged system user "atala"
  │ atalad                       │
  │  - inventory collector       │
  │  - normalizer                │
  │  - detection engine          │
  │  - storage (SQLite)          │
  │  - alert generation          │
  └───────────────┬──────────────┘
                  │ Unix domain socket (group-restricted)
  ┌───────────────▼──────────────┐  invoking user
  │ atala (CLI)                  │
  └──────────────────────────────┘
```

Three binaries, two long-running processes. This is the minimum that allows
privilege separation; it is not a microservice architecture.

## 3.2 Components

| Component | Responsibility | Privileges | Phase |
|---|---|---|---|
| `atala-sensor` | Load and attach eBPF programs, read the ring buffer, apply minimal decoding, forward events, count drops. | `CAP_BPF` + `CAP_PERFMON` (kernel ≥ 5.8); `CAP_SYS_ADMIN` only where older kernels require it. | 2 |
| `atalad` | Inventory, normalization, detection, storage, alerting, CLI API. | Unprivileged dedicated user; read access to `/proc` and selected files. | 1 (inventory), 2–4 |
| `atala` | User-facing CLI. Talks to `atalad`; never to the sensor. | Invoking user, member of group `atala`. | 0 (stub), 1+ |
| Rules | Declarative files evaluated by `atalad`. | Data only; never executed. | 4 |
| Storage | SQLite database owned by the `atala` user. | File permissions `0600`. | 1 |

In Phase 1 there is no sensor: `atalad` (or the CLI directly, if a daemon is
not yet justified) performs read-only inventory without elevated privileges.

## 3.3 Data flow and backpressure

1. eBPF programs write fixed-size records into a BPF ring buffer of
   configurable size. If the buffer is full, the program increments a
   per-CPU drop counter map instead of blocking.
2. The sensor drains the ring buffer into a bounded in-memory queue. If the
   queue is full, the sensor drops the newest events and increments a
   counter. Drops are never silent: counters are forwarded to `atalad`.
3. `atalad` receives batches, normalizes them, deduplicates repeated
   identical events within a short window, and writes in batched SQLite
   transactions.
4. Detection runs off the collection path on normalized events, so slow
   rules cannot stall collection.
5. Retention jobs delete events older than the configured window.

All queue sizes, batch sizes and intervals are configuration values with
safe defaults (see [configs/atala.example.toml](../configs/atala.example.toml)).

## 3.4 Event schema (direction)

A versioned, minimal envelope:

```text
schema_version, event_id, timestamp_ns (monotonic + wall clock),
source (sensor|inventory|reconcile), kind (process.exec, process.exit, ...),
host-local identifiers (pid, ppid, uid, gid, exe path),
kind-specific fields, collection metadata (drops since last event)
```

Command-line arguments and environment variables are excluded by default
(see [09-privacy-policy.md](09-privacy-policy.md)).

## 3.5 Module map

Directory names follow the layout requested for the repository. How they map
to Rust crates and modules is described in
[internal/README.md](../internal/README.md) and decided in
[ADR 0001](../adr/0001-implementation-language.md).

| Directory | Planned content |
|---|---|
| `cmd/atala` | CLI binary crate **[Implemented]** |
| `internal/events` | Event schema and normalization |
| `internal/collector` | Bounded transport from the sensor |
| `internal/inventory` | Read-only host inventory |
| `internal/detection` | Rule engine, correlation, scoring |
| `internal/storage` | SQLite persistence and retention |
| `internal/ipc` | Framing, peer-credential checks, size limits |
| `internal/config` | Configuration loading and validation |
| `internal/notify` | Optional D-Bus desktop notifications for new alerts [Implemented] |
| `internal/platform` | Kernel/distribution capability discovery |
| `sensor/` | eBPF programs and the privileged loader |

## 3.6 What exists now [Implemented]

```text
 kernel   tracepoints: sched_process_exec/fork/exit, sock/inet_sock_set_state
          └─ eBPF programs (sensor/ebpf) ─▶ ring buffer EVENTS + per-CPU DROPS
                                     │
 root→nobody  atala-sensor (sensor/rust): probe, attach, decode, normalize,
              lineage, bounded queue ── JSON frames over a Unix socket ──┐
                                                                         │ SO_PEERCRED
 user     atala events collect ──▶ atala-core::collector ◀───────────────┘
          atala (CLI) ──calls──▶ atala-core (library)
                                  ├─ config       load + validate atala.toml
                                  ├─ inventory    /proc, /etc, systemctl, package DBs
                                  ├─ collector    socket, peer check, bounded queue, batches
                                  ├─ event_store  sessions, events, retention
                                  ├─ watch        persistence catalogue scan, reconcile
                                  ├─ integrity    executables vs. pacman/dpkg records
                                  ├─ watch_store  scans, latest state, changes, digest cache
                                  ├─ detect       facts, TOML rules (rules/), scores, correlation
                                  ├─ detect_store cursors, runs, signals, alerts
                                  ├─ storage      SQLite (~/.local/state/atala/atala.db)
                                  └─ health       capability checks
          atala-protocol (internal/protocol): event schema, framing, peer creds,
          raw decoding, normalization, tracefs parsing, kernel probe
```

- Inventory and reconciliation (`atala reconcile`, ADR 0008) run on
  demand; `atala reconcile --watch` repeats it in the foreground. Runtime events are recorded while
  `atala events collect` (user) and `atala-sensor run` (root, then
  `nobody`) both run (ADR 0006). There is still no `atalad`.
- Detection (`atala detect`, ADR 0009) evaluates stored events, changes
  and the newest snapshot against the baseline since its last run, and
  runs after every `atala reconcile`. It reads from storage only, so
  slow rules cannot stall collection. Rules are data embedded in the
  binary.
- `atala-core` holds all logic; `cmd/atala` parses arguments and renders
  output (escaping untrusted strings). The sensor links only
  `atala-protocol`, never storage.
- The sensor has been validated in a KVM guest on kernel 6.12 only
  (see ADR 0006).
- Bash automation for discovery, build, quality checks, VM tests, evidence
  and reports (see [automation/README.md](../automation/README.md)).

## 3.7 Open questions

- When `atalad` is introduced (Phases 1–2 use the CLI, ADR 0005, ADR 0006).
- Whether JSON frames on the sensor socket are fast enough (ADR 0006).
- Whether file-change events (fanotify or eBPF) are added to the periodic
  reconciliation of Phase 3 (ADR 0008), given privilege and portability
  costs. They would also let rules link a downloaded file to its exec.
- Whether detection should move into the collector for near-real-time
  alerts on events (ADR 0009 keeps it on demand).
- Whether user rule files are supported, and from which trusted location.
