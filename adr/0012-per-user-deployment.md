# ADR 0012: Per-user deployment with systemd (Phase 7)

- Status: **Accepted** for Phase 7. The units, the installer and the Arch
  package were checked on one Manjaro host with systemd 262. The sensor unit
  has not yet run under systemd (see Validation).
- Date: 2026-12-09
- Deciders: project maintainer

## Context

Phase 7 must make Atala installable. The roadmap asks for five things:
native installation, systemd integration with hardening, configuration
management, install and uninstall procedures, and recovery documentation.

Phases 1–6 built a per-user design without a daemon:

- the CLI reads the user's own database (`~/.local/state/atala/atala.db`,
  ADR 0005);
- the collector, `atala events collect`, runs as the user, owns the socket in
  `$XDG_RUNTIME_DIR/atala/` and checks the sensor's credentials;
- the sensor starts as root, connects, checks that the collector UID is the
  expected one, and drops to `nobody` (ADR 0006).

docs/03 and docs/04 still describe the earlier plan: a system daemon
`atalad` running as a dedicated user `atala`, with a CLI socket and members
of group `atala` as clients. Nothing of it exists.

Constraints:

- Atala observes and reports only. Installation must not add a way to
  change the system.
- No new language (ADR 0001). The installer is a shell script, which the
  project already allows for automation.
- Automation and tests run without root. eBPF is loaded only in VMs.

## Considered options

Deployment model:

1. **Per user**: a system unit `atala-sensor@<UID>.service` per monitored
   user, plus user units for the collector, reconcile and snapshots.
2. **System daemon**: introduce `atalad` as user `atala` with a system
   database, a CLI socket and group-based access.
3. **Sensor only as a service**: install binaries and the sensor unit; users
   run the collector by hand.

Packaging:

1. **An installer script plus a PKGBUILD** for the development distribution
   (Arch/Manjaro).
2. Native packages for several distributions (deb, rpm) built with a tool
   such as nfpm.
3. A tarball and written steps only.

## Evaluation criteria

| Criterion | Per user | System daemon | Sensor only |
|---|---|---|---|
| Matches the code of Phases 1–6 | yes | no: new daemon, CLI socket, protocol | yes |
| Data stays private to the user | yes, 0700 home | needs group access rules | yes |
| Survives logout | with `loginctl enable-linger` | yes | no |
| Several users on one machine | one sensor instance each | one sensor | manual |
| New privileged code | none | none, but a new long-running service with system-wide data | none |
| Hardening available to the collector | seccomp only (user manager) | full (system manager) | none |

| Criterion | Installer + PKGBUILD | deb/rpm | Tarball |
|---|---|---|---|
| Testable here without root | yes (`--destdir`, `--dry-run`) | build yes, install no | yes |
| Uninstall removes exactly what was installed | yes (manifest; pacman) | yes | manual |
| Effort | small | medium, plus one test machine per format | smallest |
| Validated on a real package manager | pacman (build only) | none here | n/a |

## Decision

- **Per-user deployment.** `atala-sensor@.service` is a system unit whose
  instance is the collector user's UID. Its `ExecStart=` pins
  `--collector-uid %i` and the socket `/run/user/%i/atala/sensor.sock`. It
  is `WantedBy=` and `PartOf=user@%i.service`, so it follows the user's
  systemd instance.
- **User units**:
  - `atala-collector.service` runs `atala events collect`;
  - `atala-reconcile.service` runs `atala reconcile --watch`, which also
    runs detection;
  - `atala-snapshot.timer` runs `atala inventory snapshot` once a day.

  Each runs `atala config validate` first, where that applies.
- **No `atalad`.** The earlier plan for a daemon is withdrawn for this
  release. Each user's data stays in that user's home, and there is no CLI
  socket or `atala` group. docs/03 and docs/04 record the change.
- **Hardening**:
  - The sensor runs as root with a bounding set of `CAP_BPF`,
    `CAP_PERFMON`, `CAP_DAC_OVERRIDE`, `CAP_SETUID` and `CAP_SETGID`. It
    does **not** set `NoNewPrivileges=`: with it, systemd 262 withheld
    `CAP_SETUID` and the drop to `nobody` failed. The sensor sets
    `no_new_privs` itself right after the drop. The unit has
    `ProtectSystem=strict`,
    `ProtectHome=read-only`, `PrivateNetwork=` with `IPAddressDeny=any` and
    `RestrictAddressFamilies=AF_UNIX`, and the `Protect*` kernel directives.
    Its system call filter is `@system-service bpf perf_event_open`.
    Restarts back off and never give up, because the collector may start
    later.
  - The user units get the directives a user manager can apply with
    seccomp alone: `NoNewPrivileges=`, `SystemCallFilter=@system-service`,
    `RestrictAddressFamilies=AF_UNIX`, `RestrictNamespaces=`,
    `MemoryDenyWriteExecute=`, `LockPersonality=`, `RestrictRealtime=` and
    `UMask=0077`.
- **`deployments/install.sh`** handles `install`, `uninstall` and `status`.
  It supports `--prefix`, `--destdir`, `--dry-run`, `--no-enable` and
  `--purge-data --yes`. It prints every change, writes a manifest that
  `uninstall` uses, and never overwrites `/etc/atala/sensor.env`.
- **`deployments/arch/PKGBUILD`**: builds from the checkout, runs the
  tests, and packages with `install.sh --destdir`. It enables nothing.
- **Configuration management** in the CLI:
  - `atala config path` shows the search order and the file in use;
  - `atala config init [--force]` writes the documented example with mode
    0600, replacing an existing file only atomically and only with
    `--force`;
  - `atala config show` prints the effective settings.
- **`automation/testing/check-units.sh`** checks the units. It runs in the
  `security` suite and fails on any of these:
  - a unit that fails `systemd-analyze verify`;
  - an exposure score above 2.5 for the sensor or 6.5 for the user units;
  - a change to the sensor's capability set;
  - `NoNewPrivileges=` missing from a user unit, or present in the sensor
    unit;
  - a sensor that no longer sets `no_new_privs` after `setuid`;
  - a missing system call filter or umask;
  - a user unit that does not run its commands under its own hardening
    (checked in transient `systemd-run --user` units).
- **Recovery and operations** are in docs/11.

## Consequences

- Monitoring needs the user's systemd instance. Without lingering, nothing
  is collected while the user is logged out. The sensor waits for the user
  instance and retries with back-off.
- Each monitored user has a separate sensor. Two monitored users load the
  programs twice and see each other's activity, because the eBPF programs
  are system-wide. Each sensor sends everything to its own collector, which
  stores it in that user's home. For a shared machine this is a privacy
  trade-off, stated in docs/09.
- The user units score MEDIUM (5.9) in `systemd-analyze security`, because a
  user manager cannot create mount namespaces. They run with the user's own
  privileges and add no new ones.
- `CAP_DAC_OVERRIDE` stays in the sensor's bounding set until the drop. It
  is needed to reach the socket in the user's 0700 runtime directory.
- Requirements and docs that name `atalad` now describe the collector and
  the CLI instead.

## Risks

- **The sensor unit has been started only once under systemd.** The first
  start, on Manjaro with systemd 262 and kernel 6.12, attached the programs
  and connected to the collector. It then failed at the drop to `nobody`,
  because `NoNewPrivileges=` withheld `CAP_SETUID`. That directive is
  removed, and the fix still has to be confirmed on a real start. On other
  kernels and systemd versions, `PrivateDevices=`,
  `ProtectKernelTunables=` and `ProtectSystem=strict` could still block
  tracefs or BPF file-system access during attach. The static checks cannot
  show this.
- **Directive support varies by systemd version.** `RestartSteps=` needs
  254. Older versions log a warning and ignore it.
- **The installer runs as root.** It quotes every path, refuses relative
  prefixes and user names that are not valid, and prints every change.
  Review it with `--dry-run` before a real install.
- **`uninstall --purge-data` follows `getent passwd`** for the home
  directory. It does not follow `XDG_*` overrides, and it says so.

## Validation still required

1. Boot a guest with systemd and run `atala-sensor@.service` with the full
   hardening: programs attach, the socket connects, privileges drop and
   events arrive. Use the same kernel as Phase 6, then the kernel matrix.
2. Install the Arch package with pacman on a clean Manjaro and Arch system,
   then remove it, and confirm that nothing is left behind.
3. A real install and uninstall with `install.sh` as root on a test machine,
   including `--purge-data`.
4. Lingering and multi-user behaviour on a shared machine.
5. deb and rpm packaging, if other distributions are targeted.
