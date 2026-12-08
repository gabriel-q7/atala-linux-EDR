# 6. Performance Requirements

## 6.1 Targets

These are **engineering targets, not verified guarantees**. `atalad` does
not exist yet; its role is played by the collector (`atala events collect`).
Phase 6 measurements are in §6.4.

| Metric | Target | Scope | Status |
|---|---:|---|---|
| Idle CPU usage | < 1% of one logical CPU (average) | `atalad` + `atala-sensor` together, idle desktop | Within target in short runs (0.17% + 0.05%); 30-minute protocol not run |
| Idle memory usage | 50–100 MB RSS total | same | Within target in short runs (18 MB + 7 MB) |
| Installation footprint | < 500 MB | binaries + default data directory after 7 days | Binaries 3.6 MB; 7 days of data not measured |
| Default network activity | none | all components | Policy; `security-checks.sh` fails on network code |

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

Protocol for idle measurements [Planned; Phase 6 ran shorter windows, §6.4]:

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

### Event throughput and loss [Implemented, Phase 6]

- **Kernel and sensor**: `test-sensor-vm.sh --mode storm` (`make
  test-sensor-storm`). A KVM guest runs `/bin/true` N times in a loop, with
  the default buffers and then with the smallest ones. The test compares the
  records read and the ring drops with the records generated, and the events
  written with the sensor's own count.
- **Collector**: `measure-ingest.sh` (`make benchmark-ingest`).
  `atala-loadgen` sends synthetic events at fixed rates to a collector
  running in a throwaway home. The script records sent vs. stored vs.
  dropped, and the collector's CPU time and peak RSS (`VmHWM`) per rate.

## 6.4 Results (Phase 6, 2026-12-07)

Environment:

- Host: Manjaro, kernel 6.12.117, AMD Ryzen 5 5500U (12 logical CPUs),
  btrfs.
- Guest: the same kernel under KVM, 2 vCPUs, 512 MiB, initramfs root.
- Release builds of `atala`, `atala-sensor` and `atala-loadgen`.
- Evidence (git-ignored): `results/benchmarks/*-ingest-default`,
  `*-ingest-queue256`, and `results/vm/sensor-test-*` (storm).

These are single runs on one machine.

### Idle

| Component | Where | Window | CPU (% of one CPU) | Memory |
|---|---|---:|---:|---:|
| `atala-sensor run` (exec, exit, fork) | KVM guest | 18 s | 0.17 | 17.9 MB peak RSS |
| `atala events collect`, no sensor connected | host | 60 s | 0.05 | 6.6 MB RSS |

Together that is below both idle targets. It is not the protocol of §6.3:
the windows are short, the components ran on different machines, and the
guest had no desktop.

### Sensor under an exec flood (KVM guest, 20,000 × `/bin/true`)

| Ring / queue | Exec rate | Execs seen | Ring drops | Queue drops | Sensor CPU | Peak RSS |
|---|---:|---:|---:|---:|---:|---:|
| 1 MiB / 8,192 (default) | ~2,400/s | 20,000 (0 % loss) | 0 | 0 | 0.71 % | 18.2 MB |
| 4 KiB / 64 (smallest) | ~2,000/s | 1,764 (91 % loss) | 54,570 | 0 | 0.54 % | 18.2 MB |

In both runs every record was read or counted as a ring drop, and every
emitted event was written. Sensor CPU is averaged over the 30 s run,
including the 3 s before the flood.

### Collector ingest (host, 50,000 events per rate, default queue 8,192)

| Rate (events/s) | Stored | Dropped (collector queue) | CPU (% of one CPU) | Peak RSS |
|---|---:|---:|---:|---:|
| 1,000 | 50,000 | 0 | 5.2 | 8.9 MB |
| 10,000 | 50,000 | 0 | 16.7 | 9.5 MB |
| unthrottled (~236,000) | 44,441 | 5,559 (11.1 %) | 84.1 | 11 MB |
| unthrottled, queue 256, 200,000 events (~267,000) | 147,968 | 52,032 (26.0 %) | 136.7 | 10.6 MB |

Every event was stored or counted, with 0 unaccounted at every rate. Peak
memory stays flat because the queue is fixed. CPU above 100 % means the
reader and writer threads ran at the same time. At 10,000 events/s the
collector keeps up with room to spare. The kernel storm above generated
about 4,800 events/s from 2 vCPUs.

### Footprint

`measure-footprint.sh target/release/atala target/release/atala-sensor`:
3.6 MB (2.7 MB + 1.0 MB). The data directory after 7 days was not measured.

## 6.5 Reporting rules

- Report actual measurements with the environment they were taken in.
- Never interpolate or estimate missing values; show "not recorded".
- A target that was not measured stays **[Unvalidated]**.
