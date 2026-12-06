# reports/

Report templates and generated summaries.

| Path | Content |
|---|---|
| [templates/test-report.md](templates/test-report.md) | Structure of a test report (also the shape produced by `generate-report.sh`) |
| [templates/benchmark-report.md](templates/benchmark-report.md) | Structure of a benchmark report |
| [templates/security-report.md](templates/security-report.md) | Manually written security review report |
| `generated/` | Output of `make summary` (git-ignored) |

## Generating reports

```bash
automation/reporting/generate-report.sh results/tests/<run>   # writes <run>/report.md
make summary                                                   # reports/generated/summary.md
```

Reporting rules:

- Copy values from evidence; never estimate or fill in missing data.
- Show measurements and targets in separate columns.
- State the environment (host or VM, kernel, distribution) of every result.
- Mark anything not validated as such.
