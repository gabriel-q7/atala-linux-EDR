# results/

Generated evidence. **Everything in this directory except this README is
git-ignored**, because results are machine-specific, may be large, and may
contain information about the host that should be reviewed before sharing.

```text
results/
├── host/          host discovery reports        (make discover)
├── tests/         test run evidence             (make test)
├── benchmarks/    CPU/RSS sampling evidence      (make benchmark PID=...)
├── diagnostics/   kernel/eBPF diagnostics        (make diagnostics)
└── vm/            disposable VM overlays         (automation/testing/test-vm.sh)
```

Each run directory is named `<UTC timestamp>-<scenario>` and, where
applicable, contains `metadata.json`, `summary.json`, raw data, `logs/` and
`manifest.sha256`. Verify integrity with:

```bash
automation/evidence/generate-manifest.sh --verify results/tests/<run>
```

See [docs/08-testing-strategy.md](../docs/08-testing-strategy.md#84-evidence-conventions-implemented).
