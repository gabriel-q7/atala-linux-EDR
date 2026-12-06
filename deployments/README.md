# deployments/

Deployment material. Nothing here is installable yet.

## systemd [Planned, Phase 7]

No unit files are shipped yet because there is no daemon or sensor binary.
When they exist, `deployments/systemd/` will contain `atalad.service` and
`atala-sensor.service` with at least:

| Directive | atalad | atala-sensor |
|---|---|---|
| `User=` | `atala` | dedicated sensor account (or root with reduced capabilities) |
| `CapabilityBoundingSet=` / `AmbientCapabilities=` | empty | `CAP_BPF CAP_PERFMON` (more only where a kernel requires it) |
| `NoNewPrivileges=` | yes | yes |
| `ProtectSystem=` | strict | strict |
| `ProtectHome=` | read-only (inventory of user persistence) | yes |
| `PrivateNetwork=` | no (needs socket inventory via `/proc/net`) | yes |
| `RestrictAddressFamilies=` | `AF_UNIX AF_NETLINK` | `AF_UNIX` |
| `StateDirectory=` / `RuntimeDirectory=` | `atala` | — / `atala` |
| `MemoryDenyWriteExecute=`, `LockPersonality=`, `RestrictNamespaces=` | yes | yes |
| `SystemCallFilter=` | `@system-service` | `@system-service bpf perf_event_open` |

Each directive will be validated with `systemd-analyze security` and the
result stored as evidence.

## virtualization [Implemented: tooling]

Kernel-facing tests run in disposable KVM guests managed by
[automation/testing/test-vm.sh](../automation/testing/test-vm.sh). See
[08-testing-strategy.md](../docs/08-testing-strategy.md) for the workflow and
isolation defaults. VM disks live in `results/vm/` (git-ignored).

Checklist for a risky experiment:

1. `test-vm.sh snapshot --name <vm> --snapshot before-<experiment>`
2. Start with `--network none` unless the experiment needs a network.
3. No shared folders, clipboard, USB passthrough (the generated command has none).
4. Use only benign synthetic activity.
5. Copy evidence out through the serial console log or a fresh disk image,
   not through a shared folder.
6. `test-vm.sh revert --name <vm> --snapshot clean --yes`
