# ADR 0004: Storage engine

- Status: **Provisional**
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
- Only `atalad` opens the database; the CLI goes through IPC.
- No SQL is ever constructed from event data by string concatenation;
  parameters are bound.

Whether to use the system SQLite or `rusqlite`'s bundled build will be
decided in Phase 1 (bundled is more reproducible; system gets distribution
security updates).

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

1. Phase 1: measure insert throughput and database growth per day on the
   development host with realistic inventory data.
2. Phase 6: event storm test in a VM; confirm bounded memory and that drops
   are reported rather than writes blocking collection.
3. Decide bundled vs. system SQLite.
