# tests/

Test strategy: [docs/08-testing-strategy.md](../docs/08-testing-strategy.md).

## Layout

| Path | Content | Status |
|---|---|---|
| Rust `#[cfg(test)]` modules (e.g. `cmd/atala/src/cli.rs`) | Unit tests, next to the code | [Implemented] |
| `internal/src/watch/**`, `internal/src/integrity/**`, `internal/src/watch_store.rs` `#[cfg(test)]` | Persistence scan and reconcile on fixture trees (added/removed/modified, coverage loss without false removals, entry limits, symlink aliases, SSH fingerprints), pacman `mtree` and dpkg lists with merged-usr aliases, verdicts and digest cache, schema v3 storage and pruning | [Implemented] |
| `internal/src/detect/**`, `internal/src/detect_store.rs` `#[cfg(test)]` | Rule loading and validation, globs, facts and lineage, scoring with package activity and allowlist, correlation windows, every built-in rule's fixtures, incremental and deduplicated runs on a real database, concurrent-run refusal, alert filters and evidence lookup | [Implemented] |
| `internal/src/notify/**`, `internal/src/rule_state.rs`, `cmd/atala/src/diag_cmds.rs` `#[cfg(test)]` | D-Bus address parsing, message and `Notify` body byte layouts, reply parsing of malformed input, a fake bus over a real Unix socket, notification selection and text cleaning, rule overrides and v4 → v5 migration, diagnostics redaction | [Implemented] |
| `internal/src/**` `#[cfg(test)]` | Inventory parsers, fixture `/proc` and `/etc` trees, config, storage, event store, collector over real Unix sockets (peer UID, oversized/malformed frames, full queue) | [Implemented] |
| [internal/src/collector_security_tests.rs](../internal/src/collector_security_tests.rs) | IPC security (Phase 6): malformed messages mid-session, bad hellos, pseudo-random byte streams, a stalled sensor, event accounting under a flood and at the storage cap | [Implemented] |
| [scenarios/benign/](scenarios/benign/) + `internal/src/detect/scenario.rs` | Detection quality (Phase 6): benign desktop activity as facts, with the alerts each scenario is known to raise | [Implemented] |
| [loadgen/](loadgen/) (`atala-loadgen`) | Synthetic sensor that sends valid events at a fixed rate to a collector socket; used by `measure-ingest.sh` | [Implemented] |
| `internal/protocol/src/**`, `sensor/rust/src/**` `#[cfg(test)]` | Event schema, framing (incl. pseudo-random input), raw decoding, normalization and lineage, tracefs parsing, kernel probe, sensor options and peer check | [Implemented] |
| [integration/test-automation.sh](integration/test-automation.sh) | Behaviour tests of the automation scripts and end-to-end tests of the `atala` CLI with isolated `XDG_*` state (TAP output) | [Implemented] |
| `unit/` | Cross-crate unit test helpers, if ever needed | [Planned] |
| [automation/testing/test-sensor-vm.sh](../automation/testing/test-sensor-vm.sh) (`make test-sensor-vm`, `make test-sensor-storm`, `make test-integration`) | Sensor in a KVM guest: probe, run and storm mode; e2e mode runs the unprivileged collector, the sensor over the socket and `atala detect` in the guest [Implemented, passed on kernel 6.12] | Phases 2 and 6 |
| `e2e/` | Install → synthetic activity in a VM → alert | [Planned] Phase 7 (needs an installation; the CLI path to an alert is covered by `test-automation.sh`) |
| [atomic/curated.toml](atomic/curated.toml) | Allowlist of Atomic Red Team atomics (pinned commit, SHA-256, overrides, expected outcome per phase including Phase 4 rule ids); see [ADR 0007](../docs/adr/0007-atomic-red-team-scenarios.md) | List [Implemented]; runner [Planned] |

Directories marked [Planned] are created with their first test.

## Running

```bash
make test             # unit + automation + static security checks, evidence in results/tests/
make test-quick       # no evidence
make test-security    # static checks + IPC security tests + systemd unit checks
make test-quality     # rule fixtures + benign scenarios
make test-performance # short ingest benchmark
tests/integration/test-automation.sh   # TAP directly
```

## Conventions

- Tests are unprivileged and never touch the real system state; automation
  tests write only below a temporary directory (`ATALA_RESULTS_DIR`,
  `ATALA_VM_DIR` are redirected).
- Each test states its expectation; the runner records expected vs. actual.
- No real malware or exploits. Synthetic scenarios must be benign and run
  only in disposable VMs when they imitate attacker behaviour. Atomic Red
  Team atomics are allowed only if listed in `atomic/curated.toml`.
- A skipped test is reported as SKIP with a reason, never as a pass.
