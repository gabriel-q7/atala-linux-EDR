# Atala Linux Test Report

<!-- Fill every field from evidence files. Write "not recorded" for missing data. -->

| Field | Value |
|---|---|
| Timestamp | {{metadata.timestamp}} |
| Host ID (pseudonymous) | {{metadata.host_id}} |
| Execution environment | {{metadata.execution_environment}} (host / kvm / ...) |
| Distribution | {{metadata.system.distribution}} |
| Kernel | {{metadata.system.kernel}} |
| Architecture | {{metadata.system.architecture}} |
| Scenario | {{metadata.scenario}} |
| Repository commit | {{metadata.repository.commit}} (dirty: {{metadata.repository.dirty}}) |
| Evidence directory | `results/tests/<run>` |
| Evidence manifest | verified / not verified |

## Result: {{summary.status}}

| Tests | Passed | Failed | Skipped |
|---:|---:|---:|---:|
| {{summary.totals.tests}} | {{summary.totals.passed}} | {{summary.totals.failed}} | {{summary.totals.skipped}} |

## Results

| Suite | Test | Expected | Actual | Status |
|---|---|---|---|---|
| | | | | |

## Failures and diagnostics

For each failure: test name, relevant log excerpt from `logs/`, suspected
cause, follow-up issue.

## Not covered by this run

List suites or scenarios that were not executed and why (tool missing,
planned, requires VM).
