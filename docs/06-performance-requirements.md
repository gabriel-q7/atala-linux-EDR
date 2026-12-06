# 6. Performance Requirements

## 6.1 Targets

These are **engineering targets, not verified guarantees**. No Atala
monitoring component exists yet, so nothing has been measured against them.

| Metric | Target | Scope | Status |
|---|---:|---|---|
| Idle CPU usage | < 1% of one logical CPU (average) | `atalad` + `atala-sensor` together, idle desktop | [Unvalidated] |
| Idle memory usage | 50–100 MB RSS total | same | [Unvalidated] |
| Installation footprint | < 500 MB | binaries + default data directory after 7 days | [Unvalidated] |
| Default network activity | none | all components | Policy (no network code exists) |

The CPU and memory targets are encoded in
[measure-process.sh](../automation/benchmarking/measure-process.sh) and
[measure-footprint.sh](../automation/benchmarking/measure-footprint.sh) and
are always printed **next to** measurements, never in place of them.

## 6.2 Design rules for staying lightweight [Proposed]

- **No busy polling.** Event-driven where possible (ring buffer epoll,
  inotify/fanotify); reconciliation runs at configurable intervals
  (default minutes, not seconds).
- **No full-system hashing by default.** Only configured security-sensitive
  files are hashed, and only when metadata changed.
- **Bounded everything.** Ring buffer size, in-memory queues, batch sizes,
  database size and retention are capped by configuration.
- **Backpressure, not growth.** When a queue is full, events are dropped and
  counted; drops are reported to the user.
- **Cheap collection path.** The sensor only copies and forwards fixed-size
  records. Parsing, enrichment and rule evaluation happen in `atalad`.
- **Kernel-side filtering.** Filter in eBPF (e.g. ignore Atala's own PIDs,
  configurable noisy executables) before data reaches user space.
- **Deduplication.** Identical events within a short window are counted, not
  stored repeatedly.
- **Batched writes.** SQLite writes in transactions every N events or T
  milliseconds, with WAL mode.
- **Quiet logs.** Background logging defaults to `warn`; no per-event logs.

## 6.3 Measurement methodology [Implemented: tooling]

### CPU and memory

`automation/benchmarking/measure-process.sh --pid <pid> --duration <s>`

- Samples `/proc/<pid>/stat` (utime + stime) and `/proc/<pid>/status`
  (`VmRSS`) every interval.
- CPU% = Δ(utime+stime) / CLK_TCK / Δwall × 100, i.e. percent of **one**
  logical CPU.
- Writes `samples.csv` (raw), `summary.json` (avg/max + targets),
  `metadata.json` and a SHA-256 manifest.
- Limitations: per-process only (sum components manually until a
  multi-PID mode exists); RSS counts shared pages; the sampling script
  itself is not included.

Protocol for idle measurements [Planned for Phase 6]:

1. Boot the test VM or host; log in; wait 5 minutes for desktop startup to
   settle.
2. Start Atala components; wait 2 minutes for initial inventory.
3. Measure for at least 30 minutes with 1 s interval, no user interaction.
4. Repeat 3 times; report each run, not only the best one.
5. Record kernel, distribution and configuration (done automatically by
   `metadata.json`).

### Footprint

`automation/benchmarking/measure-footprint.sh <paths...>` reports apparent
size of binaries and data directories against the 500 MB target.

### Event throughput and loss [Planned, Phase 6]

Synthetic benign load (e.g. tight loops spawning `/bin/true`) at increasing
rates inside a VM; measure events received vs. generated and drop counters.

## 6.4 Reporting rules

- Report actual measurements with the environment they were taken in.
- Never interpolate or estimate missing values; show "not recorded".
- A target that was not measured stays **[Unvalidated]**.
