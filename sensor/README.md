# sensor/

The kernel-facing component of Atala (Phase 2). Design and rationale:
[ADR 0006](../adr/0006-sensor-design.md).

**Status:** user space is implemented and tested; the eBPF programs compile
(`cargo check` for `bpfel-unknown-none`) but have **not been linked or
loaded yet**, because `bpf-linker` is not installed on the development host.
The kernel capability probe has been checked as root in a KVM guest.

## Layout

```text
sensor/
├── common/   atala-sensor-common: record layout shared by kernel and user space (no_std)
├── ebpf/     atala-sensor-ebpf: tracepoint programs (Rust, aya-ebpf, nightly; not a workspace member)
└── rust/     atala-sensor: loader and forwarder (Aya, stable Rust)
```

The event schema, framing, normalization and kernel probe live in
[`internal/protocol`](../internal/protocol/src/lib.rs) (`atala-protocol`),
shared with the collector. The sensor never links storage or detection code.

## What it observes

| Source (`--sources`) | Tracepoints | Events |
|---|---|---|
| `process_exec` | `sched/sched_process_exec`, `sched/sched_process_fork` | `process_exec` (executable path, first 256 bytes); fork records only feed parent tracking |
| `process_exit` | `sched/sched_process_exit` | `process_exit` (thread-group leaders only; no exit code) |
| `network` | `sock/inet_sock_set_state` | `net_connect` (TCP `CLOSE→SYN_SENT`), `net_listen` (TCP `→LISTEN`) |

Never captured: arguments, environment, file contents, payloads.

## Requirements

- Linux ≥ 5.8 (BPF ring buffer), tracefs. Kernel BTF is **not** required:
  field offsets come from tracefs `format` files.
- Root, or `CAP_BPF` + `CAP_PERFMON` (`CAP_SYS_ADMIN` on older kernels).
- Not under `lockdown=confidentiality` (blocks reading exec paths).

Check without privileges (reads files only, loads nothing):

```bash
make sensor-probe            # or: target/debug/atala-sensor probe [--json]
```

As a normal user tracefs is usually unreadable; the probe says so.

## Building the eBPF object

Needs nightly Rust with `rust-src`, and `bpf-linker` built against an LLVM
that matches the nightly's LLVM (nightly 2026-12-05 uses LLVM 23):

```bash
rustup toolchain install nightly --component rust-src
# bpf-linker: one of
cargo install bpf-linker              # needs llvm-config (distribution "llvm" package)
# or the upstream static release (https://github.com/aya-rs/bpf-linker/releases),
# verified against the published SHA-256, unpacked into a directory on PATH
make sensor                           # builds target/bpf/atala-sensor.bpf.o and embeds it
make sensor-check                     # type-check only; no bpf-linker needed
```

Without the object, `atala-sensor run` exits with code 4 and explains how to
build it.

## Running

Terminal 1 (unprivileged collector; prints the exact sensor command):

```bash
atala events collect
```

Terminal 2:

```bash
sudo atala-sensor run --socket "$XDG_RUNTIME_DIR/atala/sensor.sock" --collector-uid "$(id -u)"
```

The sensor connects, checks the collector's UID with `SO_PEERCRED`, loads and
attaches the programs, then switches to `nobody`. Stop it with Ctrl-C (or
`--duration SECONDS`); the kernel detaches the programs when it exits.
`--stdout` writes JSON lines instead of using a socket (used by the VM test).

## Testing in a VM

```bash
make test-sensor-vm
```

Boots the host kernel in a KVM guest without network or disk, with a
minimal initramfs (the sensor, bash and a few tools). Probe mode checks
tracefs, tracepoints and offsets as root in the guest. Run mode (when the
object is embedded) generates benign activity (`/bin/true`, a TCP connect to
a closed loopback port) and checks the events, parent tracking, the drop to
`nobody` and the drop counters. Evidence goes to `results/vm/`.

## Forbidden

Program types and helpers that change behaviour are never used:
`bpf_send_signal`, `bpf_override_return`, `bpf_probe_write_user`, packet
dropping XDP/TC programs, socket filters, and LSM programs. `make check-repo`
fails if one appears in `sensor/ebpf/src`. See
[04-security-model.md](../docs/04-security-model.md).

## License

The eBPF programs (`sensor/ebpf`) are `MIT OR GPL-2.0-only` and declare
`Dual MIT/GPL` to the kernel, because they call GPL-only helpers (ADR 0002,
ADR 0006). Everything else is Apache-2.0.
