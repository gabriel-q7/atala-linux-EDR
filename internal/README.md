# internal/ — `atala-core`

Library crate with all Atala logic. The `atala` CLI (`cmd/atala`) only parses
arguments and renders output. Per [ADR 0001](../adr/0001-implementation-language.md)
the code is Rust; `unsafe` is forbidden.

## Implemented modules (Phase 1)

| Module | Responsibility |
|---|---|
| [`config`](src/config.rs) | Load `atala.toml` (`--config`, XDG user file, `/etc/atala`, defaults); reject unknown keys, out-of-range values and unsupported privacy settings |
| [`platform`](src/platform.rs) | `HostPaths` (live system or test fixture root), `/proc` facts, `hidepid` detection, read-only helper commands with timeout and no shell |
| [`inventory`](src/inventory/mod.rs) | Sources with explicit coverage: [`processes`](src/inventory/processes.rs), [`accounts`](src/inventory/accounts.rs) (users, groups), [`services`](src/inventory/services.rs), [`packages`](src/inventory/packages.rs), [`network`](src/inventory/network.rs) (sockets), [`files`](src/inventory/files.rs) |
| [`storage`](src/storage.rs) | SQLite schema v1, private permissions, snapshots, baseline, retention, size cap (ADR 0004) |
| [`health`](src/health.rs) | Capability checks for `atala health` |
| [`time`](src/time.rs) | RFC 3339 UTC formatting without a date crate |

Every collector reads through `HostPaths`, so unit tests run against fixture
`/proc` and `/etc` trees in a temporary directory.

## Planned modules

| Module | Responsibility | Phase |
|---|---|---|
| `events` | Versioned event schema and normalization | 2 |
| `ipc` | Framing, size limits, peer-credential checks (ADR 0003) | 2 |
| `collector` | Bounded receive path from the sensor; drop accounting | 2 |
| `detection` | Rule loading, matching, correlation, scoring; baseline comparison | 3–4 |
| `alerts` | Alert model, CLI rendering, optional D-Bus notifications | 4–5 |

The sensor (Phase 2) will be a separate crate under `sensor/` so the
privileged binary does not link storage or detection code.

## Rules for every module

- No module performs remediation or modifies system state; the only writes
  are Atala's own state directory.
- Untrusted input (kernel data, file names, unit names, rule files) is
  bounded and validated at the module boundary.
- Unavailable capabilities return explicit coverage or status, never empty
  "all clear" results.
- No command-line arguments, environment variables, file contents, password
  data or GECOS fields are collected.
