# Dependency advisories

Triage record for every advisory or yanked release that the SCA checks
([ADR 0013](../adr/0013-appsec-baseline.md), `make security-sca`) report
against `Cargo.lock`, `sensor/ebpf/Cargo.lock` or `fuzz/Cargo.lock`. An
advisory is recorded here even when Atala is not affected, with the
evidence. Every `ignore` entry in `deny.toml` points to a row below.

Status values: **Fixed** (lock file or code changed), **Ignored** (in
`deny.toml`, with the reason), **Open** (being worked on).

## Log

| Date | Advisory | Crate (lock file) | Affected? | Status | Decision and evidence |
|---|---|---|---|---|---|
| 2026-12-12 | RUSTSEC-2026-0649 | serde_json 1.0.154 (workspace, ebpf) | No: Atala never deserializes `RawValue` (no use in the sources) | Fixed | Updated to 1.0.157 in both lock files; minimum raised to `1.0.157` in every crate manifest |
| 2026-12-12 | RUSTSEC-2026-0650 | serde_json 1.0.154 (workspace, ebpf) | Low: the collector parses sensor frames into typed messages, and `detect/facts.rs` parses a `Value` from Atala's own database; the eBPF copy is a build dependency (`cargo_metadata`) | Fixed | Same update (1.0.157) |
| 2026-12-12 | RUSTSEC-2026-0659 | serde_json 1.0.154 (workspace, ebpf) | No: no map with `bool` keys is deserialized | Fixed | Same update (1.0.156+) |
| 2026-12-12 | yanked release | serde, serde_core, serde_derive 1.0.229 (workspace, ebpf) | No known flaw; cargo-deny denies yanked crates | Fixed | Updated to 1.0.230 in both lock files (MSRV 1.85 compatible) |
| 2026-12-12 | RUSTSEC-2026-0459 (CVE-2026-119375) | libsqlite3-sys 0.38.2 (workspace) | Only builds with the optional `bundled-sqlite` feature, which compiles SQLite 3.53.x. Default and packaged builds link the system SQLite (3.54.1 on the evaluation host, fixed). Exposure also needs a database and `-wal` file written by a less trusted party; Atala's database lives in the user's private state directory | Ignored | The fix (`libsqlite3-sys` 0.39, `rusqlite` 0.41) needs Rust 1.89, above the MSRV (1.85). Remove the ignore when the MSRV is raised (ADR 0013, validation step 3). Until then, do not ship builds with `bundled-sqlite` |

## How to add a row

1. Run `make security-sca` (or read the `sca` job of the `appsec` workflow).
2. Check whether Atala reaches the vulnerable code: search the sources for
   the affected API, and note which binary and which input reach it.
3. Prefer updating the lock file (`cargo update -p <crate>`). If no fixed
   version fits the MSRV, add an `ignore` entry to `deny.toml` with the
   reason and this file's path, and a validation step to remove it.
4. Add the row, with the date of the evaluation.
