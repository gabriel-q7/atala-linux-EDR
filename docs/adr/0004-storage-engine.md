# ADR 0004: Storage engine

- Status: **Accepted** for inventory snapshots (Phase 1,
  `internal/src/storage.rs`) and runtime events (Phase 2,
  `internal/src/event_store.rs`)
- Date: 2026-12-06
- Deciders: project maintainer

## Context

Atala stores inventory snapshots, a baseline, normalized events, alerts with
evidence references, and its own health counters. Requirements:

- Local, embedded, no server process.
- Bounded size with retention (events: days; alerts: months).
- Queries by time range, kind, process, alert id; joins between alerts and
  events.
- Crash safety; low write amplification with batched inserts.
- Readable by tooling for debugging (users can inspect their own data).

## Considered options

1. **SQLite** (WAL mode).
2. **Embedded key-value stores** (e.g. redb, sled, LMDB).
3. **Append-only JSON Lines files** with rotation.
4. **DuckDB** (embedded analytical database).
5. **PostgreSQL** or another server database.

## Evaluation criteria

| Criterion | SQLite | KV store | JSONL files | DuckDB | PostgreSQL |
|---|---|---|---|---|---|
| Embedded, no server | yes | yes | yes | yes | no |
| Ad hoc queries / joins | SQL | manual indexes | grep/jq only | SQL (analytical) | SQL |
| Crash safety | WAL, well-proven | varies by engine | partial lines possible | yes | yes |
| Retention | `DELETE` + incremental vacuum | manual | file rotation (easy) | `DELETE` | `DELETE` |
| Footprint | small library | small | none | larger library | large |
| Transparency for the user | `sqlite3` CLI widely available | needs custom tool | very high | needs duckdb CLI | needs server |
| Rust support | rusqlite (mature) | native crates | std | duckdb-rs | several |

## Decision

**Provisional: SQLite** via `rusqlite`, introduced in Phase 1.

Usage rules:

- WAL journal mode; `synchronous=NORMAL`; batched writes in transactions
  (every N events or T ms, both configurable).
- Schema versioned with forward-only migrations.
- Retention by periodic `DELETE` on indexed timestamps plus incremental
  vacuum; database size cap with explicit "storage full" health status.
- Database file `0600`, owned by the `atala` system user, under
  `/var/lib/atala/` (state directory) [Proposed].
- Once `atalad` exists, only it opens the system database and the CLI goes
  through IPC. In Phase 1 the CLI opens its own per-user database directly
  (ADR 0005).
- No SQL is ever constructed from event data by string concatenation;
  parameters are bound.

**Linking (decided in Phase 1):** the system `libsqlite3` is used by default,
so SQLite security fixes arrive through distribution updates. The
`atala-core` feature `bundled-sqlite` builds SQLite from rusqlite's bundled
sources for reproducible or static builds (needs a C compiler).

**Implemented schema (v1):** `snapshots`, `source_status` (coverage per
source and snapshot) and `records` (`source`, stable `key`, JSON `data`).
Records keyed by identity (e.g. `unit:system:sshd.service`) allow baseline
comparison in later phases with a join on `(source, key)`.

**Schema v2 (Phase 2):** `sensor_sessions` (sensor identity, kernel
capability report, drop counters per stage) and `events` (indexed `time_ns`,
`kind`, `pid`; the full `atala.event/v1` JSON in `data`). Version 1
databases are migrated on the first read-write open and can still be read
by read-only commands. Events are inserted in batches (`collector.batch_size`
or `batch_max_delay_ms`), pruned by `retention.events_days`, and refused
above `max_database_mb` (counted as storage drops). Migrations are
driven by `PRAGMA user_version`; a newer schema than the binary supports is
refused.

## Consequences

- One additional dependency (`rusqlite`, plus `libsqlite3-sys`), justified
  by the query and durability needs.
- Users can inspect data with `sqlite3` (read-only open recommended).
- JSON export of events/alerts can be added for portability without
  changing the store.

## Risks

- Write bursts during event storms; mitigated by batching, deduplication and
  upstream drop accounting.
- WAL file growth if checkpoints starve; monitor and checkpoint explicitly.
- Database corruption on hardware faults; integrity check on start and a
  documented reset procedure.

## Validation still required

1. Database growth per snapshot. Observed once on the development host
   (2026-12-06, release build, ~2,880 records per snapshot, WAL checkpointed):
   about 585 KB per snapshot, so the default 30 snapshots + baseline stay near
   18 MB, well under the 256 MB cap. A single host and run; repeat on other
   hosts before treating it as typical.
2. Done (Phase 6, ADR 0011) for the collector: floods from `atala-loadgen`
   and a zero storage cap are stored or counted as collector or storage
   drops, never block the reader, and keep peak RSS bounded by the queue
   size (`measure-ingest.sh`, `collector_security_tests.rs`).
