# Kernel Matrix

Evidence levels: **indicator** (discovery only) · **loaded** (test program
attached in a VM) · **validated** (sensor tests passed). No Atala eBPF code
exists yet, so every row is at most **indicator**.

| Date | Kernel | Arch | Environment | BTF | Ring buffer (by version) | BPF LSM active | Lockdown | Exec tracepoint | Evidence level | Notes |
|---|---|---|---|---|---|---|---|---|---|---|
| 2026-12-06 | 6.12.117-1-MANJARO | x86_64 | dev host | yes | yes | yes | none | not verified (tracefs unreadable unprivileged) | indicator | `CONFIG_BPF_SYSCALL/JIT/EVENTS/LSM=y`; no headers; no bpftool |

## Planned test kernels (Phase 2)

| Kernel | Why |
|---|---|
| 5.15 LTS | Lower bound of the supported tier |
| 6.1 LTS | Widely deployed LTS |
| 6.6 LTS | Widely deployed LTS |
| 6.12 LTS | Development host kernel |
| Latest stable | Catch new verifier behaviour early |
