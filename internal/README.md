# internal/

Planned internal modules of Atala. **None of them exist yet [Planned].**
Empty placeholder modules are intentionally not created; each one is added
in the roadmap phase that first needs it, together with tests.

Per [ADR 0001](../adr/0001-implementation-language.md), the code is Rust.
The expected mapping is one library crate (`internal/`, crate name
`atala-core`) with one module per directory below, split into separate
crates only if build times or privilege separation require it (for example,
the sensor must not link the storage code).

| Module | Responsibility | Phase | Privilege |
|---|---|---|---|
| `platform` | Kernel and distribution capability discovery (Rust port of the checks in `automation/host/`) | 1 | unprivileged |
| `config` | Load and validate `atala.toml`; reject unknown keys | 1 | unprivileged |
| `inventory` | Read-only process, account, service, package, socket and file-metadata inventory | 1 | unprivileged |
| `storage` | SQLite schema, migrations, batched writes, retention (ADR 0004) | 1 | unprivileged |
| `events` | Versioned event schema and normalization | 2 | unprivileged |
| `ipc` | Framing, size limits, peer-credential checks (ADR 0003) | 2 | both sides |
| `collector` | Bounded receive path from the sensor; drop accounting | 2 | unprivileged |
| `detection` | Rule loading, matching, correlation, scoring | 4 | unprivileged |
| `alerts` | Alert model, CLI rendering, optional D-Bus notifications | 4–5 | unprivileged |

Rules for every module:

- No module may perform remediation or modify system state.
- Untrusted input (kernel data, file names, rule files) is bounded and
  validated at the module boundary.
- Unavailable capabilities return explicit errors/status, never empty
  "all clear" results.
