# deployments/

Deployment material (Phase 7, [ADR 0012](../docs/adr/0012-per-user-deployment.md)).
Operations guide: [docs/11-installation-and-operations.md](../docs/11-installation-and-operations.md).

| Path | What |
|---|---|
| [install.sh](install.sh) | `install`, `uninstall`, `status`; run as the user (builds, then asks for sudo); `--prefix`, `--destdir`, `--bin-dir`, `--dry-run`, `--no-enable`, `--purge-data --yes` |
| [systemd/atala-sensor@.service](systemd/atala-sensor@.service) | System unit; instance = the monitored user's UID |
| [systemd/user/](systemd/user/) | `atala-collector.service`, `atala-reconcile.service`, `atala-snapshot.service` + `.timer` |
| [arch/PKGBUILD](arch/PKGBUILD) | Arch/Manjaro package built from this checkout (`make package-arch`) |

## systemd [Implemented]

The sensor runs as root with a reduced capability set until it has attached
and connected. Then it drops to `nobody`. The collector, reconcile and
snapshot run as the user in the user's systemd instance. The unit files list
each directive with its reason.
[docs/04 §4.5.2](../docs/04-security-model.md#452-deployment-privileges-phase-7-implemented)
reviews them.

| Directive | atala-sensor@.service | user units |
|---|---|---|
| `User=` | root, then `nobody` (dropped by the sensor) | the user (user manager) |
| `CapabilityBoundingSet=` | `CAP_BPF CAP_PERFMON CAP_DAC_OVERRIDE CAP_SETUID CAP_SETGID` | n/a (unprivileged) |
| `NoNewPrivileges=` | no: systemd 262 would withhold `CAP_SETUID`; the sensor sets `no_new_privs` itself after the drop | yes |
| `ProtectSystem=` / `ProtectHome=` | strict / read-only | not available in a user manager |
| `PrivateNetwork=` / `RestrictAddressFamilies=` | yes / `AF_UNIX` | no / `AF_UNIX` |
| `SystemCallFilter=` | `@system-service bpf perf_event_open` | `@system-service` |
| `MemoryDenyWriteExecute=`, `LockPersonality=`, `RestrictNamespaces=`, `RestrictRealtime=` | yes | yes |
| `UMask=` | 0077 | 0077 |
| Exposure (systemd 262) | 2.0 OK | 5.9 MEDIUM |

`make check-units` verifies the units, scores them and runs the user units'
commands under the same hardening in transient units. The sensor unit has
not yet been started under systemd; ADR 0012 lists this as open.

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
