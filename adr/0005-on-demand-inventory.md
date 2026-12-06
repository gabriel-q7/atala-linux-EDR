# ADR 0005: On-demand inventory without a daemon (Phase 1)

- Status: **Accepted** (for Phase 1; revisit in Phase 2)
- Date: 2026-12-06
- Deciders: project maintainer

## Context

Phase 1 delivers read-only inventory (processes, accounts, systemd units,
packages, sockets, sensitive-file metadata), an initial baseline and SQLite
persistence. The proposed architecture
([03-system-architecture.md](../docs/03-system-architecture.md)) has an
unprivileged daemon `atalad`, but its first real need is receiving events
from the eBPF sensor, which arrives in Phase 2. The roadmap asked whether
Phase 1 needs a daemon at all.

## Considered options

1. **On-demand CLI.** `atala inventory` collects when invoked;
   `atala inventory snapshot` stores the result. No background process.
2. **Daemon now.** Introduce `atalad` with periodic reconciliation, a
   systemd unit and a CLI socket (ADR 0003) in Phase 1.
3. **CLI plus a systemd timer.** On-demand CLI, with an optional user timer
   running `atala inventory snapshot` periodically.

## Evaluation criteria

| Criterion | On-demand CLI | Daemon now | CLI + timer |
|---|---|---|---|
| Idle resource use | none | small but non-zero | none between runs |
| New attack surface | none | socket, long-running process | timer unit |
| Code needed now | collectors + storage | + IPC, lifecycle, service hardening | + unit files |
| Value before Phase 2 | full inventory and baseline | periodic snapshots | periodic snapshots |
| Install / privilege needs | none (runs as the user) | system user, unit install | user unit (optional) |

## Decision

**On-demand CLI (option 1)** for Phase 1. Collection code lives in the
`atala-core` library (`internal/`), so a daemon or timer can call it
unchanged later.

- Runs unprivileged as the invoking user. Data that needs privileges
  (other users' executable paths, socket owners, `/etc/sudoers`) is reported
  as **partial coverage**, never escalated.
- The database lives in the user's XDG state directory by default
  (`~/.local/state/atala/atala.db`, directory `0700`, file `0600`); root
  uses `/var/lib/atala`.
- The first snapshot becomes the baseline; `--baseline` replaces it.
- Periodic collection (option 3) is left to the user for now; a supported
  timer unit can be added in Phase 3 together with reconciliation.
  (Phase 3 outcome, ADR 0008: `atala reconcile --watch` runs in the
  foreground; no unit is shipped before Phase 7.)

## Consequences

- No background resource use and no new local attack surface in Phase 1.
- `atala status` must say clearly that monitoring is inactive and inventory
  is on demand (implemented).
- Each user who runs Atala has their own database; there is no system-wide
  view until a privileged deployment exists (Phase 7).
- `systemctl` is called with fixed arguments for unit state; it is a
  read-only query, executed without a shell, with a timeout.

## Risks

- Users may believe they are monitored after taking one snapshot. Mitigated
  by the status and health output and documentation.
- Unprivileged inventory is incomplete on multi-user systems; coverage is
  reported per source.

## Validation still required

1. Phase 2: decide whether `atalad` starts with the sensor or the CLI keeps
   talking to the database directly for read-only queries. Decided in
   [ADR 0006](0006-sensor-design.md): no `atalad` yet; the collector is a
   foreground CLI command and read-only queries open the database directly.
2. Snapshot cost. Observed once on the development host (2026-12-06, release
   build, unprivileged): about 1.5 s per snapshot, of which about 1.4 s is the
   two `systemctl` queries per scope; the other six sources together took
   56 ms. Peak RSS sampled from `VmHWM` every 20 ms: about 4.7 MB. Database
   growth is in ADR 0004. Repeat on other hosts; consider querying systemd
   over D-Bus if `systemctl` latency matters in later phases.
