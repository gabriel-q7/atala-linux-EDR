# Kernel Matrix

Evidence levels: **indicator** (discovery only) · **loaded** (test program
attached in a VM) · **probed** (`atala-sensor probe` as root in a VM:
tracepoints and field offsets resolved, nothing loaded) · **validated**
(sensor tests passed). The eBPF object has not been linked yet, so no row is
above **probed**.

| Date | Kernel | Arch | Environment | BTF | Ring buffer (by version) | BPF LSM active | Lockdown | Exec tracepoint | Evidence level | Notes |
|---|---|---|---|---|---|---|---|---|---|---|
| 2026-12-06 | 6.12.117-1-MANJARO | x86_64 | dev host | yes | yes | yes | none | not verified (tracefs unreadable unprivileged) | indicator | `CONFIG_BPF_SYSCALL/JIT/EVENTS/LSM=y`; no headers; no bpftool |
| 2026-12-06 | 6.12.117-1-MANJARO (host image) | x86_64 | KVM guest, `make test-sensor-vm` probe mode | yes | yes | not checked | not mounted | available (exec, fork, exit, inet_sock_set_state) | probed | offsets: exec `filename` 8, fork `child_pid` 44, inet fields 16–56 |

## Planned test kernels (Phase 2)

| Kernel | Why |
|---|---|
| 5.15 LTS | Lower bound of the supported tier |
| 6.1 LTS | Widely deployed LTS |
| 6.6 LTS | Widely deployed LTS |
| 6.12 LTS | Development host kernel |
| Latest stable | Catch new verifier behaviour early |
