# ADR 0002: eBPF framework

- Status: **Provisional**. Phase 2 implements Aya 0.13 with Rust programs
  (aya-ebpf 0.1) and no CO-RE ([ADR 0006](0006-sensor-design.md)); loaded and
  tested in a KVM guest on 6.12; other kernels and the C comparison are not
  validated yet
- Date: 2026-12-06
- Deciders: project maintainer

## Context

Phase 2 needs eBPF programs for process exec/exit and selected network
events, plus a privileged user-space loader. ADR 0001 provisionally chose
Rust. Requirements:

- Portability across kernels without compiling on the target (CO-RE with
  kernel BTF).
- Ring buffer transport (Linux ≥ 5.8) with perf-buffer fallback.
- Observation only: no program types or helpers that change kernel behaviour.
- Minimal runtime dependencies on the target (no LLVM/clang at runtime).

Development host facts (discovered 2026-12-06): kernel 6.12 with BTF and
BPF LSM; `clang`, `llvm-strip`, `bpftool` and `bpf-linker` are **not
installed**. Installing them requires user approval.

## Considered options

1. **Aya** — Rust loader (no libbpf dependency); programs in Rust
   (`aya-ebpf`) or C compiled with clang and loaded by Aya.
2. **libbpf-rs** — Rust bindings over libbpf; programs in C with CO-RE and
   generated skeletons.
3. **libbpf (C)** — reference implementation; would add C to the user-space
   code base.
4. **cilium/ebpf (Go)** — only relevant with Go (ADR 0001 fallback).
5. **BCC** — compiles programs at runtime with LLVM on the target.
6. **bpftrace** — scripting front end.

## Evaluation criteria

| Criterion | Aya | libbpf-rs | libbpf (C) | BCC | bpftrace |
|---|---|---|---|---|---|
| Fits Rust-only (ADR 0001) | yes | yes (C for programs) | no | no | no |
| CO-RE relocations | supported for C objects; for Rust programs relies on Aya's BTF support, more limited **[Unvalidated]** | full (libbpf is the reference) | full | n/a (runtime compile) | n/a |
| Runtime deps on target | none beyond the binary | libbpf (static or shared) + libelf/zlib | same | LLVM, kernel headers | bpftrace + LLVM |
| Build deps | Rust programs: nightly + bpf-linker; C programs: clang | clang, bpftool (skeletons) | clang | — | — |
| Maturity | actively developed, pre-1.0 API | mature, tracks libbpf | reference | mature but heavy | prototyping tool |
| Suitability for a lightweight daemon | good | good | good | poor (LLVM at runtime) | poor |

## Decision

**Provisional: Aya as the user-space loader.** BCC and bpftrace are rejected
for the product (runtime LLVM, footprint); bpftrace remains acceptable for
manual exploration inside VMs.

The **program language is left open** until the Phase 2 spike: Rust programs
with `aya-ebpf` (single language) vs. C programs with CO-RE compiled by clang
and loaded by Aya (most proven relocation path). libbpf-rs is the fallback
loader if Aya's CO-RE handling proves insufficient.

Policy constraints, regardless of framework:

- Prefer stable tracepoints / raw tracepoints (`sched_process_exec`,
  `sched_process_exit`) over kprobes; kprobes only where no tracepoint exists.
- Allowed program types: tracepoint, raw tracepoint, kprobe/fentry
  (observation), LSM **only in observe mode** (always return 0 / allow).
- Forbidden: `bpf_send_signal`, `bpf_override_return`, `bpf_probe_write_user`,
  XDP/TC programs that drop or modify packets, LSM programs that deny.
- eBPF programs are licensed `GPL-2.0 OR MIT`, because many helpers
  require a GPL-compatible license string.

## Consequences

- Phase 2 needs a toolchain decision: nightly + bpf-linker (Rust programs)
  or clang (C programs). Both require installing tools with user approval.
- Kernel BTF (`/sys/kernel/btf/vmlinux`) becomes a hard requirement for the
  sensor; hosts without it fall back to inventory-only mode (see
  [05-linux-compatibility.md](../docs/05-linux-compatibility.md)).
- The sensor crate isolates all Aya usage so the rest of the workspace does
  not depend on it.

## Risks

- Aya API churn before 1.0.
- CO-RE gaps for Rust-written programs on older kernels.
- Verifier differences across kernels may reject programs that load on the
  development kernel; this is why compatibility tests run in multiple VMs.
- Some distributions restrict BPF via lockdown or LSM policy.

## Validation still required

1. Install (with approval) the eBPF toolchain in a VM or on the host.
2. Spike: exec/exit tracepoints + ring buffer with Aya; once in Rust, once in
   C; load both on kernels 5.15, 6.1 and 6.12 in KVM guests.
3. Record verifier results, binary size and loader RSS as evidence.
4. Confirm drop accounting when the ring buffer is full.
