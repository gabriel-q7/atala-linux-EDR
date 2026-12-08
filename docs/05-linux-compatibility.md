# 5. Linux Compatibility

## 5.1 Strategy

Atala targets mainstream Linux distributions, not only the development
host. Compatibility is handled by **discovery and graceful degradation**:

1. At start, discover which kernel features are present (BTF, BPF program
   and map types, attach points, LSM stack, lockdown mode, capabilities).
2. Enable only the event sources that are supported.
3. Report unavailable sources in `atala status` / `atala health` and in logs.
   A missing feature is never treated as "no suspicious activity".

The host checks in [automation/host/](../automation/host/) implement step 1
at the **indicator** level [Implemented]. `atala-sensor probe` adds a
file-based probe [Implemented]: kernel version (≥ 5.8 for the BPF ring
buffer), tracefs and the four tracepoints, tracepoint field offsets,
`unprivileged_bpf_disabled`, lockdown and the process's capabilities. It
loads nothing. The sensor does **not** need kernel BTF: it reads tracepoint
field offsets from tracefs (ADR 0006). Loading has been validated on kernel
6.12 only.

## 5.2 Kernel baseline [Proposed]

| Tier | Kernel | Rationale |
|---|---|---|
| Supported target | ≥ 5.15 with `CONFIG_DEBUG_INFO_BTF=y` | BTF for CO-RE, BPF ring buffer (5.8), `CAP_BPF`/`CAP_PERFMON` (5.8), memcg-based BPF memory accounting (5.11); 5.15 is an LTS used by several long-lived distributions |
| Best effort | 5.8 – 5.14 with BTF | Ring buffer and `CAP_BPF` exist; fewer helpers |
| Inventory only | < 5.8, or no BTF | eBPF sensor disabled with an explicit message; inventory and reconciliation still work |

These tiers are **[Unvalidated]**: they come from kernel documentation and
release history, not from Atala tests. The kernel matrix in
[compatibility/kernel-matrix.md](../compatibility/kernel-matrix.md) records
what has actually been observed.

## 5.3 Feature dependencies

| Atala feature | Kernel requirement | Fallback |
|---|---|---|
| Process exec/exit events | `sched_process_exec` / `sched_process_exit` tracepoints, `CONFIG_BPF_EVENTS` | Periodic `/proc` scan (lower fidelity, short-lived processes missed — reported as such) |
| CO-RE portability | `/sys/kernel/btf/vmlinux` | External BTF (e.g. BTFHub) is a possible future option; otherwise sensor disabled |
| Ring buffer transport | Linux ≥ 5.8 | Perf event array (per-CPU buffers) |
| Network events | tracepoints such as `sock:inet_sock_set_state`, or kprobes | `/proc/net` snapshots during reconciliation |
| LSM-hook observation | `CONFIG_BPF_LSM=y` **and** `bpf` in the active LSM list | Not used before Phase 3+; observation only, never denial |
| File change detection | fanotify, BPF LSM, or none | Periodic reconciliation with metadata comparison |

## 5.4 Distribution concerns

| Concern | Notes |
|---|---|
| Package databases | pacman, dpkg, rpm differ; Phase 1 inventory abstracts them behind `internal/platform` and reports unsupported managers. |
| Init system | systemd is assumed for service inventory and deployment; non-systemd hosts get reduced inventory, reported explicitly. |
| Lockdown | `integrity`/`confidentiality` lockdown modes can restrict BPF (e.g. reading kernel memory); detected via `/sys/kernel/security/lockdown`. |
| `kernel.unprivileged_bpf_disabled` | Irrelevant to Atala's design (the sensor is privileged), but recorded. |
| `hidepid` on `/proc` | Limits what an unprivileged `atalad` can see; detected and reported. |
| Kernel headers | Not required for CO-RE builds; recorded because some tooling expects them. |
| Secure Boot / module signing | Irrelevant: Atala loads no kernel modules. |

## 5.5 Development host findings (2026-12-06) [Implemented: discovered]

Collected with `make discover` as an unprivileged user. Indicators only; no
BPF program was loaded.

| Item | Observed |
|---|---|
| Distribution | Manjaro Linux (rolling, no VERSION_ID) |
| Kernel | 6.12.117-1-MANJARO, x86_64 (Manjaro build; not obviously custom) |
| BTF | `/sys/kernel/btf/vmlinux` present; `CONFIG_DEBUG_INFO_BTF=y` |
| BPF config | `CONFIG_BPF_SYSCALL=y`, `CONFIG_BPF_JIT=y`, `CONFIG_BPF_JIT_ALWAYS_ON=y`, `CONFIG_BPF_EVENTS=y`, `CONFIG_BPF_LSM=y`, `CONFIG_FPROBE=y` |
| LSM stack | capability, landlock, lockdown, yama, bpf, apparmor (BPF LSM active) |
| Lockdown | none |
| `unprivileged_bpf_disabled` | 2 |
| `perf_event_paranoid` | 2 |
| Kernel headers | not installed for the running kernel |
| tracefs | not readable unprivileged; tracepoint presence not verified |
| bpftool, clang, llvm | not installed |
| CPU / memory | AMD Ryzen 5 5500U, 12 logical CPUs, 22.8 GiB RAM (the project brief said 16 GB; discovery shows more) |
| Storage | btrfs, 238 GiB, ~40 GiB free at collection |
| Virtualization | AMD-V, `/dev/kvm` usable, `kvm_amd` nested=1, QEMU 11.1, libvirt 12.9 |

Interpretation: by indicators, this host is a good Phase 2 development
target (recent LTS kernel, BTF, BPF LSM available). Installing `bpftool` and
`clang` would be needed for eBPF development and for `bpftool feature probe`
(which needs root). That requires user approval.

## 5.6 Compatibility testing

- [Implemented] `make test-sensor-vm` boots a kernel (default: the host's)
  in a KVM guest with a minimal initramfs and runs the sensor as root inside
  it. Probe and run mode passed on 6.12.117 (2026-12-06).
- [Implemented] `--mode storm` (Phase 6) adds an idle run and an exec
  flood with default and minimal buffers; passed on 6.12.117 (2026-12-07).
- [Implemented] `--mode e2e`: the collector as an unprivileged guest user,
  the sensor connected to its socket, and detection in the guest; passed
  on 6.12.117 (2026-12-07).
- [Planned] Repeat with guest kernels 5.15 and 6.1 and other distributions;
  record results in the matrices.
- Each compatibility run produces an evidence directory (host discovery
  inside the guest + test results). See
  [08-testing-strategy.md](08-testing-strategy.md).
