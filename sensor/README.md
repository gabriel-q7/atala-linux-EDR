# sensor/

The kernel-facing component of Atala. **[Planned] for Phase 2.** No eBPF
code exists yet, and no eBPF program is loaded by anything in this
repository.

## Planned layout

```text
sensor/
├── rust/   privileged user-space loader `atala-sensor` (Aya, ADR 0002)
└── ebpf/   eBPF programs (Rust with aya-ebpf, or C with CO-RE; decided by the Phase 2 spike)
```

These directories are created with the first real code, not before.

## Responsibilities

- Discover kernel capabilities (BTF, program/map types, attach points) and
  report what is unavailable.
- Load and attach **observation-only** programs:
  `sched_process_exec`, `sched_process_exit`, selected network tracepoints.
- Drain the ring buffer into a bounded queue; count drops at both levels.
- Forward events to `atalad` over a Unix domain socket (ADR 0003).
- Hold `CAP_BPF` and `CAP_PERFMON` only; no storage, rules or network.

## Forbidden

Program types and helpers that change behaviour are never used:
`bpf_send_signal`, `bpf_override_return`, `bpf_probe_write_user`, packet
dropping XDP/TC programs, and LSM programs that deny operations. See
[04-security-model.md](../docs/04-security-model.md).

## Prerequisites (not installed on the development host)

clang/LLVM and/or nightly Rust + `bpf-linker`, and `bpftool` for
inspection. Installing them requires explicit approval. Run
`make check-ebpf` and `make deps` to see the current state.
