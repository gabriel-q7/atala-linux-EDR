# tests/

Test strategy: [docs/08-testing-strategy.md](../docs/08-testing-strategy.md).

## Layout

| Path | Content | Status |
|---|---|---|
| Rust `#[cfg(test)]` modules (e.g. `cmd/atala/src/cli.rs`) | Unit tests, next to the code | [Implemented] |
| `internal/src/**` `#[cfg(test)]` | Collector parsers, fixture `/proc` and `/etc` trees, config, storage | [Implemented] |
| [integration/test-automation.sh](integration/test-automation.sh) | Behaviour tests of the automation scripts and end-to-end tests of the `atala` CLI with isolated `XDG_*` state (TAP output) | [Implemented] |
| `unit/` | Cross-crate unit test helpers, if ever needed | [Planned] |
| `integration/` (VM) | Sensor/daemon integration in KVM guests | [Planned] Phase 2 |
| `e2e/` | Install → synthetic activity → alert | [Planned] Phase 4–5 |
| `security/` | IPC peer/size checks, malformed input, privilege review scripts | [Planned] Phase 6 |
| `performance/` | Benchmark scenarios driving `automation/benchmarking/` | [Planned] Phase 6 |
| `fixtures/` | Benign synthetic scenarios and sample data | [Planned] |

Directories marked [Planned] are created with their first test.

## Running

```bash
make test             # unit + automation, evidence in results/tests/
make test-quick       # no evidence
tests/integration/test-automation.sh   # TAP directly
```

## Conventions

- Tests are unprivileged and never touch the real system state; automation
  tests write only below a temporary directory (`ATALA_RESULTS_DIR`,
  `ATALA_VM_DIR` are redirected).
- Each test states its expectation; the runner records expected vs. actual.
- No real malware or exploits. Synthetic scenarios must be benign and run
  only in disposable VMs when they imitate attacker behaviour.
- A skipped test is reported as SKIP with a reason, never as a pass.
