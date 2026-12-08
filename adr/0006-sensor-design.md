# ADR 0006: Sensor design for Phase 2

- Status: **Accepted** for Phase 2 (validated in a KVM guest on kernel 6.12;
  other kernels open, see the last section)
- Date: 2026-12-06
- Deciders: project maintainer

## Context

Phase 2 adds runtime events: process execution and exit with parent-child
relationships, and selected network events. ADR 0002 chose Aya as the
loader and left the program language and the portability mechanism open.
ADR 0003 chose Unix domain sockets with peer credentials and size limits.
ADR 0005 deferred the question of whether `atalad` starts with the sensor.

Constraints from the project brief: observation only; least privilege; no
command lines, environment or file contents; bounded queues with visible
drops; no network-facing API; eBPF loaded only where explicitly
implemented, and during development only inside VMs.

Toolchain facts on the development host (2026-12-06): stable Rust 1.99,
nightly installed for this phase; `clang`, `bpftool` and system LLVM
development files are not installed. `bpf-linker` could not be built from
source (no `llvm-config`); the maintainer later installed it and the object
was linked and tested in a VM.

## Considered options

Portability of tracepoint field access:

1. **CO-RE** relocations against kernel BTF.
2. **tracefs offsets**: user space reads `events/<cat>/<name>/format` and
   passes field offsets to the programs in a map.
3. **Hard-coded offsets** for known kernels.

Process lineage:

1. Read `task->real_parent->tgid` in the program (needs `task_struct`
   offsets, i.e. CO-RE or BTF parsing).
2. **`sched_process_fork` records** feeding a bounded parent table in user
   space, with `/proc/<pid>/stat` for processes that predate the sensor.

Collector process:

1. Start `atalad` now (system user, systemd unit, CLI socket).
2. **Foreground collector in the CLI** (`atala events collect`) running as
   the user; the CLI reads the database directly (as in ADR 0005).

Serialization on the sensor socket: JSON frames vs. a binary encoding.

## Evaluation criteria

| Criterion | CO-RE | tracefs offsets | Hard-coded |
|---|---|---|---|
| Works without kernel BTF | no | yes | yes |
| Works on unknown kernels | yes | yes (stable tracepoint ABI) | no |
| Toolchain needs | BTF-aware relocations in Rust programs (less mature in Aya, ADR 0002) | none extra | none |
| Reach | any kernel structure | tracepoint fields only | — |
| Failure mode | load failure | source disabled with a reason | silent misreads |

| Criterion | Fork records | `task_struct` read |
|---|---|---|
| Needs structure offsets | no | yes |
| Processes started before the sensor | `/proc` fallback (marked) | yes |
| Cost | one extra record per fork | none |
| Reparenting | not tracked | current parent |

## Decision

- **Programs in Rust** (`aya-ebpf` 0.1, nightly, `bpfel-unknown-none`),
  loader `aya` 0.13 (the newest release supporting the workspace MSRV 1.85).
  The C comparison from ADR 0002 was not done (no clang on the host).
- **tracefs offsets, no CO-RE.** Field offsets are read from tracefs and
  written into the `CONFIG` array map; a field with an unexpected size or
  type disables only its source, with the reason printed. Kernel BTF is not
  required.
- **Tracepoints only**: `sched_process_exec`, `sched_process_fork`,
  `sched_process_exit` (thread-group leaders only), and
  `sock/inet_sock_set_state` filtered in the kernel to TCP `CLOSE→SYN_SENT`
  (connect attempts) and `→LISTEN`. No kprobes, no LSM, no packet programs.
- **Offsets are masked** to `MAX_FIELD_OFFSET - 1` (1023) in the programs,
  and user space refuses fields beyond 1024 bytes. Without the mask the
  verifier rejected `ctx + offset` as unbounded (first VM run, 2026-12-06).
- **Fixed 352-byte records** in one BPF ring buffer (size from
  `sensor.ring_buffer_kib`); a full buffer increments a per-CPU `DROPS`
  counter. User space decodes by offset (no casts; `unsafe` stays confined to
  the eBPF crate, which is outside the workspace).
- **Lineage from fork records** (table bounded at 65,536 entries, overflow
  counted), `/proc` fallback, and `parent_source` on every event
  (`fork`, `procfs`, `unknown`).
- **Exec path only**: the path passed to `execve`, truncated at 256 bytes and
  flagged. Arguments, environment and exit codes are not captured (exit code
  needs `task_struct`).
- **Transport**: the sensor connects to the collector's socket, checks with
  `SO_PEERCRED` that the peer has the expected UID before sending anything,
  then drops to `nobody` (`setgroups`, `setgid`, `setuid`, verified, then
  `PR_SET_NO_NEW_PRIVS`). Frames are a `u32` length plus JSON, at most
  64 KiB, first message `Hello` with protocol version 1. JSON was chosen for
  debuggability; measured throughput may justify a binary encoding later.
- **Collector**: `atala events collect`, unprivileged, foreground. Socket in
  `$XDG_RUNTIME_DIR/atala/` (`0700` directory, `0600` socket) or
  `/run/atala` for root; accepts only `collector.sensor_uid` (default 0);
  bounded queue (`sensor.queue_capacity`), batched transactions, retention by
  `events_days`, size cap. `atalad` is still not introduced.
- **Drops are recorded at four points** and shown by `atala events sessions`:
  kernel ring buffer, sensor queue, collector queue, storage size cap.
- **No pinning**: when the sensor exits, the kernel detaches the programs.
- eBPF programs are licensed `MIT OR GPL-2.0-only` with license string
  `Dual MIT/GPL`, as ADR 0002 anticipated, because of GPL-only helpers.

## Consequences

- Kernel ≥ 5.8 (ring buffer, `bpf_ktime_get_boot_ns`) and tracefs are
  required; BTF is not. `atala-sensor probe` and `atala health` report this
  without privileges; tracefs is normally readable only by root.
- Building the eBPF object needs nightly Rust and `bpf-linker`; the rest of
  the workspace builds on stable, and `atala-sensor` without the object
  refuses `run` with a clear message.
- Monitoring happens only while both `atala events collect` and
  `sudo atala-sensor run` are running; `atala status` says so.
- A user-mode collector means each user has their own event database; a
  system-wide deployment is Phase 7.

## Risks

- Fork records also describe threads; the parent table is bounded and
  pruned against `/proc`, but heavy thread churn can fill it (counted as
  `lineage_overflow`).
- Exec records do not include reparenting or the exit code.
- The sensor follows a socket path given on its command line as root; the
  peer-UID check prevents sending events to the wrong process, but the
  connect itself happens with root privileges.
- `net_connect.local_port` is usually 0: the kernel enters `SYN_SENT`
  before it assigns the source port.
- JSON per event costs CPU at high event rates; unmeasured.
- The sensor polls the ring buffer every 20 ms when idle (no `epoll`
  without `unsafe` in Aya 0.13).

## Validation still required

1. Done 2026-12-06 on kernel 6.12.117 (KVM guest, `make test-sensor-vm`):
   probe mode, then run mode with exec of `/bin/true`, parent from fork
   records (child of `bash` reported with that bash's PID), exit, TCP
   connect to port 9, drop to uid 65534, 0 ring drops, 0 decode errors
   (21 records, 14 events). `net_listen` was not exercised in the VM.
2. Verifier acceptance on kernels 5.15 and 6.1 (other guest kernels).
3. Done 2026-12-07 on kernel 6.12.117 (`make test-sensor-storm`, release
   build, 2 vCPUs): 20,000 execs of `/bin/true` at about 2,400/s.
   - Default buffers (1 MiB ring, 8,192 queue): all 20,000 execs seen,
     0 drops.
   - Smallest buffers (4 KiB ring, 64 queue): 91 % of execs lost, all
     covered by the ring-drop counter (54,570).
   - In both runs, every record read or counted, and every event written.
   - Peak sensor RSS 18 MB.
4. Done for the same guest: the idle sensor used 0.17 % of one CPU over
   18 s, and 0.71 % over a 30 s run that included the flood. Collector
   write rate: see
   [06-performance-requirements.md](../docs/06-performance-requirements.md).
   Not yet done: the 30-minute idle protocol, and other kernels.
