<p align="center">
  <img src="docs/assets/atala-banner.png" alt="Atala Linux EDR: Rust crab mascot holding a Linux shield, surrounded by feature badges" width="100%">
</p>

# Atala Linux

**Lightweight Personal Endpoint Detection and Response for Linux.**

Atala Linux is a local-first, privacy-focused security monitoring tool for
personal Linux workstations. Its goal is to observe system activity, collect
relevant security events, identify suspicious behaviour, correlate evidence
and notify the user:

```text
Observe → Collect → Normalize → Analyze → Alert
```

### Why "Atala"?

*Atala* is short for **atalaia**, a word of Arabic origin (from *aṭ-ṭalāʾiʿ*,
"the lookouts", the scouts sent ahead to watch for the enemy). It came into
Portuguese and Spanish during the centuries of Arabic presence in the Iberian
Peninsula, and means both a watchtower and the sentinel who keeps watch from
it. Coastal and border towns once
posted an *atalaia* on high ground to spot danger early and raise the alarm
before it arrived.

That is the job this project does for a Linux workstation: it stands watch,
notices what changes, and warns you. Like a sentinel, it observes and reports
but does not act on its own: it never kills processes, blocks connections or
changes your files.

> **Project status: Phase 7 (stable personal deployment).**
> Atala takes on-demand, read-only inventories (Phase 1) and records runtime
> events from an eBPF sensor (Phase 2, validated in a KVM guest on kernel
> 6.12 only; see [ADR 0006](docs/adr/0006-sensor-design.md)). Phase 3 adds
> `atala reconcile`: a periodic scan of persistence locations (systemd,
> autostart, shell startup, cron, SSH keys, sensitive configuration) and of
> executables against the package database. It records what changed
> ([ADR 0008](docs/adr/0008-persistence-integrity-monitoring.md)). Phase 4 adds
> `atala detect`: 29 declarative rules evaluate stored events, changes and
> the newest snapshot against the baseline, and raise explainable,
> deduplicated alerts ([ADR 0009](docs/adr/0009-detection-engine.md)). Detection
> runs on demand and after each reconciliation, not in real time, and has
> been checked with synthetic fixtures only. Phase 5 adds event inspection,
> rule enable/disable, `atala diagnostics` and optional desktop
> notifications, off by default ([ADR 0010](docs/adr/0010-cli-inspection-notifications.md)).
> Phase 6 adds a privilege review enforced by static checks, IPC hostile-input
> and event-loss tests, resource measurements and a benign-scenario
> false-positive corpus ([ADR 0011](docs/adr/0011-security-performance-validation.md)).
> Phase 7 makes it installable: hardened systemd units per monitored user,
> an installer, an Arch/Manjaro package, configuration commands and an
> operations and recovery guide ([ADR 0012](docs/adr/0012-per-user-deployment.md)).
> `atala status` says what is active.
> Atala does not, and will never claim to, detect every threat or provide
> complete protection.

## Principles

- Local-first. No mandatory cloud services, no telemetry by default.
- Read-only monitoring. Atala never kills processes, changes files,
  permissions, firewall rules, accounts or services.
- Least privilege. Only the kernel-facing sensor will hold eBPF
  capabilities; analysis and storage run unprivileged.
- Explainable detections. Every alert will name the rule and the evidence.
- Lightweight. Bounded queues, no full-system hashing, no excessive polling.
- Honest compatibility. Missing kernel features are reported, not hidden.
- Reproducible tests and evidence; automation first.

## What exists today

| Area | Status |
|---|---|
| Documentation, ADRs, roadmap | Implemented (Phase 0) |
| Host discovery and kernel/eBPF capability indicators | Implemented |
| Development automation (build, format, lint, tests, repo checks) | Implemented |
| Evidence collection, SHA-256 manifests, benchmark sampling, reports | Implemented |
| Disposable VM tooling (QEMU/KVM overlays, isolated command line) | Implemented |
| On-demand inventory: processes, users, groups, systemd units, packages, sockets, sensitive files | Implemented (Phase 1) |
| SQLite snapshots with baseline and retention | Implemented (Phase 1) |
| Sensor kernel capability probe (`atala-sensor probe`), checked as root in a KVM guest | Implemented (Phase 2) |
| eBPF sensor (exec, fork lineage, exit, TCP connect/listen), collector, event storage | Implemented (Phase 2); validated in a KVM guest on kernel 6.12 |
| Persistence monitoring (systemd, autostart, shell startup, cron, SSH keys, sensitive config) with periodic reconciliation | Implemented (Phase 3); tested with fixtures and on one pacman host |
| Executable integrity against the package database (pacman SHA-256, dpkg MD5; rpm unsupported) | Implemented (Phase 3); dpkg tested with fixtures only |
| Detection engine: declarative rules, baseline comparison, correlation, explainable scores, deduplicated alerts | Implemented (Phase 4); synthetic fixtures and an end-to-end CLI test only |
| `atala` CLI | `status`, `health`, `inventory`, `events`, `reconcile`, `changes`, `integrity`, `detect`, `alerts`, `rules`, `notifications`, `diagnostics`, `config validate\|init\|path\|show`, `version`, `help` |
| Event inspection, alert filters, rule enable/disable, diagnostics, optional D-Bus desktop notifications | Implemented (Phase 5); notifications tested on one Xfce desktop |
| Static privilege checks, IPC security tests, event-loss tests (KVM exec storm, collector floods), resource measurements, benign-scenario detection quality | Implemented (Phase 6); one host and kernel 6.12 only; results in [docs/06](docs/06-performance-requirements.md) §6.4 and [docs/07](docs/07-detection-strategy.md) §7.7 |
| Installer, Arch/Manjaro package, hardened systemd units (sensor per user, user units for collector, reconcile, snapshots), recovery guide | Implemented (Phase 7); units verified and scored, user units run hardened; sensor unit attaches under systemd; the privilege-drop fix still needs confirming on a real start ([docs/11](docs/11-installation-and-operations.md)) |

## Install

Atala monitors **one user per sensor instance**: on a desktop, that is you.
Three pieces run:

| Piece | Runs as | Started by |
|---|---|---|
| `atala-sensor@<UID>.service`: loads the eBPF programs and forwards events | root with 5 capabilities, then `nobody` with none | the system manager, when your systemd user instance starts |
| `atala-collector.service`: stores events in `~/.local/state/atala/atala.db` | you | your systemd user instance |
| `atala-reconcile.service` (persistence, integrity and detection) and `atala-snapshot.timer` (daily inventory) | you | your systemd user instance |

Nothing blocks, kills or changes anything on the system. The full guide,
with recovery and logs, is [docs/11](docs/11-installation-and-operations.md).

### 1. Prerequisites (once)

- Linux 5.15 or later with BTF (5.8 to 5.14 is best effort), systemd 254 or
  later.
- Build tools: Rust through rustup, nightly with `rust-src`, and
  `bpf-linker`. On Arch Linux or Manjaro:

  ```bash
  sudo pacman -S --needed git rustup llvm
  rustup default stable
  rustup toolchain install nightly --component rust-src
  cargo install bpf-linker
  ```

  On other distributions, install rustup from <https://rustup.rs> and your
  distribution's `llvm` package, then run the last three commands. The
  installer lists anything still missing, with the command that installs it.

### 2. Install

Run it as yourself, **not** with `sudo`:

```bash
git clone https://github.com/gabriel-q7/atala-linux-EDR.git && cd atala-linux-EDR
deployments/install.sh install --dry-run   # optional: print every change, make none
deployments/install.sh install
```

The installer builds `atala` and `atala-sensor` (eBPF object included) as
you, then asks for your sudo password and:

1. copies the binaries to `/usr/local/bin`, the units to
   `/etc/systemd/{system,user}` and the documentation to
   `/usr/local/share/doc/atala`;
2. writes `/etc/atala/sensor.env`, unless it already exists;
3. records every installed file in `/usr/local/share/atala/install-manifest`;
4. enables and (re)starts your user units and `atala-sensor@<UID>.service`.

Useful options: `--user NAME` monitors another user, `--no-enable` copies
files only, `--prefix /usr` installs under `/usr/lib/systemd`, and
`sudo deployments/install.sh install --bin-dir DIR` installs binaries built
elsewhere. See `deployments/install.sh --help`.

### 3. Verify

```bash
atala status                    # what is active
atala health                    # every check ok, or a stated "partial"
atala events sessions           # a sensor session is open
atala notifications test        # a desktop notification should appear
```

New high-severity alerts pop up as desktop notifications by default. To
keep collecting while you are logged out, run
`sudo loginctl enable-linger "$USER"`.

### 4. Configure (optional)

```bash
atala config init        # write the documented example to ~/.config/atala/atala.toml (0600)
atala config show        # the effective settings, defaults included
atala config validate && systemctl --user restart atala-collector.service atala-reconcile.service
```

Sensor options, such as `--sources process_exec,process_exit,network`, go in
`ATALA_SENSOR_ARGS` in `/etc/atala/sensor.env`. Restart the sensor after you
change them with `sudo systemctl restart "atala-sensor@$(id -u).service"`.

### Upgrade, disable and uninstall

- **Upgrade:** `git pull && deployments/install.sh install`. It rebuilds,
  replaces the files, keeps `/etc/atala/sensor.env` and restarts the
  services.
- **Disable** without uninstalling:
  `sudo systemctl disable --now "atala-sensor@$(id -u).service"`.
- **Uninstall:** `deployments/install.sh uninstall` (add `--dry-run` to
  review it first). It stops and disables the units and removes the files
  in the manifest. Your data in `~/.config/atala` and `~/.local/state/atala`
  and the file `/etc/atala/sensor.env` are kept; `--purge-data --yes`
  removes them too.

### Optional: install a prebuilt release (no Rust toolchain)

Each version tag publishes a GitHub Release with a ready-built archive
([ADR 0014](docs/adr/0014-versioning-and-releases.md)): both binaries
(eBPF object included), the installer, the systemd units and the guide.
Requirements: x86_64, glibc 2.35 or later (Ubuntu 22.04, Debian 12, Fedora
36, Arch and newer), the system SQLite library (`libsqlite3`), systemd 254
or later and the kernel of step 1. Pick a version on the
[Releases page](https://github.com/gabriel-q7/atala-linux-EDR/releases), then,
as yourself:

```bash
VERSION=0.1.0
BASE=https://github.com/gabriel-q7/atala-linux-EDR/releases/download/v${VERSION}
curl -fLO "${BASE}/atala-${VERSION}-x86_64-linux-gnu.tar.gz"
curl -fLO "${BASE}/SHA256SUMS"
sha256sum -c SHA256SUMS                  # must print: OK
tar -xzf "atala-${VERSION}-x86_64-linux-gnu.tar.gz"
cd "atala-${VERSION}-x86_64-linux-gnu"
deployments/install.sh install --dry-run  # optional: print every change, make none
deployments/install.sh install
```

While the repository is private, `curl` cannot fetch the files: download
them with `gh release download "v${VERSION}" -R gabriel-q7/atala-linux-EDR`
(GitHub CLI, signed in with access to the repository) or from the Releases
page, then continue from `sha256sum -c`.

The installer uses the archive's `bin/` binaries and does not build; it
then works exactly as in step 2 and step 3 applies unchanged. **Upgrade:**
download and extract the newer archive and run its
`deployments/install.sh install`. **Uninstall:** `deployments/install.sh
uninstall` from any extracted archive.

### Alternative: Arch Linux / Manjaro package

```bash
cd deployments/arch
makepkg -sif         # -f rebuilds; add --nodeps when Rust and bpf-linker come from rustup/cargo
sudo systemctl enable --now "atala-sensor@$(id -u).service"
systemctl --user enable --now atala-collector.service atala-reconcile.service atala-snapshot.timer
```

The package installs under `/usr`, enables nothing, and keeps a modified
`/etc/atala/sensor.env` on upgrade. Upgrade with `makepkg -sif` and restart
the services; remove with `sudo pacman -R atala` after disabling the units.

> On a machine with several users, the eBPF programs see everyone's
> activity. A monitored user's database therefore also holds other users'
> process and network events. See [docs/09](docs/09-privacy-policy.md).
> The sensor unit's first real start under systemd failed at the privilege
> drop. The cause, `NoNewPrivileges=`, is fixed, and the fix still needs
> confirming on a real start
> ([ADR 0012](docs/adr/0012-per-user-deployment.md)). If
> `journalctl -u "atala-sensor@$(id -u).service"` shows `setuid: EPERM`,
> reinstall.

## Quick start (development)

Requirements: Bash, Git, Make, jq, coreutils, and a Rust toolchain (1.85+).
ShellCheck and shfmt are recommended. Run `make env` to see what is missing.

```bash
make help        # list targets
make env         # validate the development environment (read-only)
make discover    # host discovery report -> results/host/<timestamp>-discovery/
make build       # build the workspace
make check       # format check, lint, tests and repository checks
./target/debug/atala status
```

Using the CLI (unprivileged; data needing privileges is reported as partial):

```bash
atala health                      # which capabilities work on this host
atala inventory                   # coverage summary of every source
atala inventory sockets files     # records of selected sources
atala inventory --json            # full inventory as JSON
atala inventory snapshot          # store a snapshot (first one = baseline)
atala inventory snapshots         # list stored snapshots
atala config validate             # check the configuration file
```

Output is coloured when stdout is a terminal: severities, check statuses,
change kinds, verdicts and headings. Colour is never the only signal; the
same words are printed. `NO_COLOR=1` turns it off, `CLICOLOR_FORCE=1` keeps
it when piped, and `--json` is never coloured.

Runtime events (Phase 2) are recorded while two processes run: the
unprivileged collector and the root sensor, which drops to `nobody` after
attaching. Building the sensor's eBPF object needs nightly Rust and
`bpf-linker` (see [sensor/README.md](sensor/README.md)).

```bash
atala-sensor probe                # can the sensor run here? (no privileges, loads nothing)
atala events collect              # terminal 1: prints the exact sensor command
sudo atala-sensor run --socket "$XDG_RUNTIME_DIR/atala/sensor.sock" --collector-uid "$(id -u)"
atala events                      # newest events
atala events --kind net_connect   # filter by kind (process_exec, process_exit, net_connect, net_listen)
atala events sessions             # sensor sessions and dropped-event counters
```

Persistence and integrity changes (Phase 3) are recorded by `atala
reconcile`. The first run records the current state as the reference;
later runs report what changed. It needs no privileges; locations the user
cannot read are reported as not observable.

```bash
atala reconcile                   # scan now and record changes since the last run
atala reconcile --watch           # repeat every inventory.reconcile_interval_s (foreground)
atala changes                     # recorded changes, newest last
atala changes --category ssh_keys # one category (systemd_system, autostart, cron, ...)
atala integrity                   # executables that do not match the package database
```

Detection (Phase 4) evaluates everything recorded since its last run: it
runs after every `atala reconcile`, or on its own with `atala detect`.
Alerts are reports; Atala never changes the system.

```bash
atala detect                      # evaluate new events, changes and snapshots
atala alerts                      # alerts, newest first (--severity medium, --limit N)
atala alerts show 3               # rule, evidence, score terms, common benign causes
atala rules                       # the 29 built-in rules (rules/)
atala rules show persistence.autostart
atala rules test                  # run every rule's synthetic fixtures
```

Expected alerts (your own edits, development tools) can be allowlisted with
`[[detection.allow]]` in the configuration; see
[configs/atala.example.toml](configs/atala.example.toml).

Snapshots, events and changes are stored in `~/.local/state/atala/atala.db`
(directory `0700`, file `0600`). Command-line arguments, environment
variables, file contents and password data are never collected.

No make target requires root, installs packages, or loads eBPF programs on
the host (`make package-arch` builds a package file and installs nothing). `make test-sensor-vm` and `make test-sensor-storm` run the sensor
only inside a disposable KVM guest.

## Repository layout

| Path | Purpose |
|---|---|
| [docs/](docs/) | Project documentation (overview → roadmap) |
| [docs/adr/](docs/adr/README.md) | Architecture Decision Records |
| [cmd/atala/](cmd/atala/) | `atala` CLI crate |
| [internal/](internal/README.md) | `atala-core` library: config, inventory, collector, storage, health; `internal/protocol` event schema and IPC |
| [sensor/](sensor/README.md) | eBPF sensor: programs, shared layout, `atala-sensor` loader |
| [rules/](rules/README.md) | Built-in detection rules and rule format |
| [configs/](configs/atala.example.toml) | Example configuration |
| [deployments/](deployments/README.md) | Installer, systemd units, Arch package, virtualization notes |
| [automation/](automation/README.md) | Bash automation |
| [tests/](tests/README.md) | Test conventions and suites |
| [docs/compatibility/](docs/compatibility/README.md) | Kernel and distribution matrices |
| [results/](results/README.md) | Generated evidence (git-ignored) |
| [reports/](reports/README.md) | Report templates |

## Documentation

1. [Project overview](docs/01-project-overview.md)
2. [Requirements](docs/02-requirements.md)
3. [System architecture](docs/03-system-architecture.md)
4. [Security model](docs/04-security-model.md)
5. [Linux compatibility](docs/05-linux-compatibility.md)
6. [Performance requirements](docs/06-performance-requirements.md)
7. [Detection strategy](docs/07-detection-strategy.md)
8. [Testing strategy](docs/08-testing-strategy.md)
9. [Privacy policy](docs/09-privacy-policy.md)
10. [Development roadmap](docs/10-development-roadmap.md)
11. [Installation and operations](docs/11-installation-and-operations.md)

## License

Apache License 2.0; see [LICENSE](LICENSE). Future eBPF kernel programs are
expected to be dual-licensed (GPL-2.0 OR MIT) because the kernel requires a
GPL-compatible license for many BPF helpers; see
[ADR 0002](docs/adr/0002-ebpf-framework.md).
