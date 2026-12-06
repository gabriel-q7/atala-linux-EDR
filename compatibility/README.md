# compatibility/

Observed compatibility of Atala across kernels and distributions.

- [kernel-matrix.md](kernel-matrix.md) — kernel versions and eBPF features.
- [distribution-matrix.md](distribution-matrix.md) — distributions and
  userspace concerns (init system, package manager).

## Rules

- A row records **observations with a date and evidence reference**, never
  expectations. Expected support lives in
  [docs/05-linux-compatibility.md](../docs/05-linux-compatibility.md).
- Levels of evidence:
  - **indicator** — from `discover-host.sh` (no BPF loaded);
  - **loaded** — a test program loaded and attached in a VM;
  - **validated** — Atala's sensor test suite passed in a VM.
- Update rows from evidence with:

```bash
make discover                      # on the host or inside a guest
automation/reporting/aggregate-results.sh   # "Host compatibility observations" table
```
