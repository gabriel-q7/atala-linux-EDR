# internal/ — `atala-core`

Library crate with all Atala logic. The `atala` CLI (`cmd/atala`) only parses
arguments and renders output. Per [ADR 0001](../docs/adr/0001-implementation-language.md)
the code is Rust; `unsafe` is forbidden.

## Implemented modules (Phases 1–4)

| Module | Responsibility |
|---|---|
| [`config`](src/config.rs) | Load `atala.toml` (`--config`, XDG user file, `/etc/atala`, defaults); reject unknown keys, out-of-range values and unsupported privacy settings |
| [`platform`](src/platform.rs) | `HostPaths` (live system or test fixture root), `/proc` facts, `hidepid` detection, read-only helper commands with timeout and no shell |
| [`inventory`](src/inventory/mod.rs) | Sources with explicit coverage: [`processes`](src/inventory/processes.rs), [`accounts`](src/inventory/accounts.rs) (users, groups), [`services`](src/inventory/services.rs), [`packages`](src/inventory/packages.rs), [`network`](src/inventory/network.rs) (sockets), [`files`](src/inventory/files.rs) |
| [`storage`](src/storage.rs) | SQLite schema v4 (migrates v1 to v3), private permissions, snapshots, baseline, retention, size cap (ADR 0004) |
| [`event_store`](src/event_store.rs) | Sensor sessions with drop counters, events, queries, event retention |
| [`collector`](src/collector.rs) | Unprivileged receiver for `atala-sensor`: private socket, `SO_PEERCRED`, frame limits, bounded queue, batched writes (ADR 0006); hostile-input tests in [`collector_security_tests.rs`](src/collector_security_tests.rs) (ADR 0011) |
| [`hashing`](src/hashing.rs) | Bounded SHA-256/MD5 file digests shared by inventory, watch and integrity |
| [`watch`](src/watch/mod.rs) | Persistence catalogue ([`targets`](src/watch/targets.rs)), scanning ([`scan`](src/watch/scan.rs)), SSH key fingerprints ([`sshkeys`](src/watch/sshkeys.rs)), reconciliation with coverage-aware change detection (ADR 0008) |
| [`integrity`](src/integrity/mod.rs) | Executables vs. package records ([`pkgdb`](src/integrity/pkgdb.rs): pacman `mtree`, dpkg `md5sums`), verdicts, digest cache |
| [`watch_store`](src/watch_store.rs) | Scans, latest state, change log, digest cache, change retention, package activity per scan |
| [`detect`](src/detect/mod.rs) | Detection engine (ADR 0009): [`rule`](src/detect/rule.rs) format and validation, [`glob`](src/detect/glob.rs) matching, [`facts`](src/detect/facts.rs) from events, changes and baseline differences, [`builtin`](src/detect/builtin.rs) rules embedded from `rules/`, scoring and correlation, [`run`](src/detect/run.rs) orchestration, [`scenario`](src/detect/scenario.rs) benign-scenario evaluation (ADR 0011) |
| [`detect_store`](src/detect_store.rs) | Cursors, detection runs, signals for correlation, alerts with deduplication, alert and signal retention |
| [`health`](src/health.rs) | Capability checks for `atala health`, including sensor support and sessions |
| [`time`](src/time.rs) | RFC 3339 UTC formatting without a date crate |

Every collector reads through `HostPaths`, so unit tests run against fixture
`/proc` and `/etc` trees in a temporary directory.

## `protocol/` — `atala-protocol`

Shared by the collector and the privileged sensor, so the sensor does not
link storage: event schema `atala.event/v1` ([`event`](protocol/src/event.rs)),
length-prefixed JSON framing ([`frame`](protocol/src/frame.rs)),
[`message`](protocol/src/message.rs) types, `SO_PEERCRED`
([`peer`](protocol/src/peer.rs)), raw record decoding
([`raw`](protocol/src/raw.rs)), normalization and parent tracking
([`normalize`](protocol/src/normalize.rs)), tracefs parsing
([`tracefs`](protocol/src/tracefs.rs)) and the kernel probe
([`kernel`](protocol/src/kernel.rs)).

Phase 5 ([ADR 0010](../docs/adr/0010-cli-inspection-notifications.md)):
[`notify`](src/notify/mod.rs) selects new alerts and sends desktop
notifications through a minimal D-Bus client ([`notify/dbus`](src/notify/dbus.rs));
[`rule_state`](src/rule_state.rs) stores rules disabled with
`atala rules disable` (schema v5).

## Rules for every module

- No module performs remediation or modifies system state; the only writes
  are Atala's own state and runtime directories.
- Untrusted input (kernel data, file names, unit names, rule files) is
  bounded and validated at the module boundary.
- Unavailable capabilities return explicit coverage or status, never empty
  "all clear" results.
- No command-line arguments, environment variables, file contents, password
  data or GECOS fields are collected.
