# 11 — Installation and Operations

Status: **[Implemented]** (Phase 7). Design: [ADR 0012](adr/0012-per-user-deployment.md).

This guide covers installing Atala on one machine, configuring it, upgrading,
removing it, and recovering from the failures it is known to have. Atala
observes and reports. It never blocks, kills or changes anything, and nothing
in this guide changes that.

## 11.1 What runs where

Atala monitors **one user per sensor instance**. The user is named by UID.

| Unit | Manager | Runs as | Does |
|---|---|---|---|
| `atala-sensor@<UID>.service` | system | root with 5 capabilities, then `nobody` with none | Loads the tracepoint programs, connects to the user's collector socket, forwards events |
| `atala-collector.service` | the user's (`systemctl --user`) | the user | `atala events collect`: receives events and stores them in `~/.local/state/atala/atala.db` |
| `atala-reconcile.service` | the user's | the user | `atala reconcile --watch`: scans persistence and integrity, then runs detection |
| `atala-snapshot.timer` → `.service` | the user's | the user | `atala inventory snapshot` once a day |

The socket is `/run/user/<UID>/atala/sensor.sock`. Its directory has mode 0700
and the socket has mode 0600. Each end checks the other's credentials with
`SO_PEERCRED`: the sensor accepts only the collector UID in its instance name,
and the collector accepts only UID 0, which is the sensor before it drops
privileges. The sensor instance belongs to `user@<UID>.service`. It starts
when the user's systemd instance starts, at login or with lingering, and it
stops when that instance stops.

## 11.2 Requirements

- Linux 5.15 or later with BTF; 5.8 to 5.14 is best effort. See
  [05-linux-compatibility.md](05-linux-compatibility.md). Check with
  `atala-sensor probe`, which loads nothing and needs no privileges.
- systemd 254 or later for the sensor unit's restart back-off
  (`RestartSteps=`). Older versions warn about it and ignore it.
- To build: Rust through rustup, nightly with `rust-src`, and `bpf-linker`
  (see [README](../README.md#1-prerequisites-once) and
  [sensor/README.md](../sensor/README.md)). The installer checks for all of
  them before it builds and lists each missing one with its install command.
  A sensor binary without the embedded eBPF object can only run `probe`, and
  the installer warns about one.

## 11.3 Install

### From a source checkout (`deployments/install.sh`)

Run the installer as the user to monitor, without `sudo`:

```bash
deployments/install.sh install --dry-run   # review: prints every change, makes none
deployments/install.sh install
```

As that user, it builds `atala-sensor` with its eBPF object
(`build-sensor.sh --release`) and `atala` (`cargo build --release`). Then it
runs itself again with `sudo`, adding `--user <you> --bin-dir target/release
--no-build`, for the steps that need root. Cargo never runs as root: with
`sudo`, the installer installs the binaries already in `--bin-dir` (default
`target/release`) and refuses `--build`.

The installer prints every change before making it. With the default
`--prefix /usr/local` it installs:

| Path | Mode |
|---|---|
| `/usr/local/bin/atala`, `/usr/local/bin/atala-sensor` | 0755 |
| `/etc/systemd/system/atala-sensor@.service` | 0644 |
| `/etc/systemd/user/atala-{collector,reconcile,snapshot}.service`, `atala-snapshot.timer` | 0644 |
| `/usr/local/share/doc/atala/{operations.md,README.md,atala.example.toml}` | 0644 |
| `/usr/local/share/atala/install-manifest`: the file list used by `uninstall` | 0644 |
| `/etc/atala/sensor.env`: written once, never overwritten | 0644 |

With `--prefix /usr`, the units go to `/usr/lib/systemd/{system,user}`
instead. After copying, the installer runs `daemon-reload`, then
`systemctl --user --machine=<user>@.host enable` and `restart` for the user
units, then `systemctl enable` and `restart` for
`atala-sensor@<UID>.service`, after the collector so that the sensor connects
at once. `restart` rather than `enable --now` makes a second run an upgrade.
If the user's systemd instance is not running, the installer prints the
`systemctl --user` command for the user to run. `--no-enable` copies the
files only.

To keep collecting while the user is logged out, turn on lingering:
`loginctl enable-linger <user>`.

### From a release archive (no build)

Every tag `vX.Y.Z` publishes `atala-X.Y.Z-x86_64-linux-gnu.tar.gz` and
`SHA256SUMS` on the GitHub Releases page
([ADR 0014](adr/0014-versioning-and-releases.md)). Check the checksum,
extract, and run `deployments/install.sh install` from the extracted
directory as the monitored user. Run from an archive, the installer takes
the binaries in `bin/` and never builds (`--build` is refused); everything
else (sudo, units, manifest, `--dry-run`, `--destdir`) is the same as from
a checkout. The binaries need glibc 2.35 or later and `libsqlite3.so.0`.
The README has the full command list.

### Arch Linux and Manjaro package

```bash
cd deployments/arch
makepkg -sif         # builds from the checkout, installs with pacman
sudo systemctl enable --now atala-sensor@$(id -u).service
systemctl --user enable --now atala-collector.service atala-reconcile.service atala-snapshot.timer
```

The package installs under `/usr` and enables nothing. pacman tracks its files
and keeps a modified `/etc/atala/sensor.env` as a backup file. The PKGBUILD
runs `install.sh --destdir`, so the package and a source install contain the
same files.

### Check the installation

```bash
atala status
atala health                       # every check should be ok or a known "partial"
systemctl status atala-sensor@$(id -u).service
systemctl --user status atala-collector.service
atala events sessions              # a session opened by the sensor
```

## 11.4 Configuration

| Command | Does |
|---|---|
| `atala config path` | Lists where configuration is looked for (`--config`, the user's file, `/etc/atala/atala.toml`) and which file is in use |
| `atala config init [--force]` | Writes the documented example (every setting at its default) to `~/.config/atala/atala.toml`, mode 0600. An existing file is kept unless `--force`, which replaces it atomically |
| `atala config validate` | Parses and checks the file in use. The collector and reconcile units run it before they start, so an invalid file stops them with the reason in the journal |
| `atala config show` | Prints the effective configuration with defaults filled in, as TOML or with `--json` |

The per-user file takes precedence over `/etc/atala/atala.toml`, and the first
file found is used whole. Files are not merged. After a change:

```bash
atala config validate && systemctl --user restart atala-collector.service atala-reconcile.service
```

Sensor options live in `/etc/atala/sensor.env` as `ATALA_SENSOR_ARGS`, for
example `--sources process_exec,process_exit,network` or
`--ring-buffer-kib 4096`. See `atala-sensor help`. Restart the sensor after a
change with `sudo systemctl restart atala-sensor@<UID>.service`.

## 11.5 Upgrade

From a source checkout, as the monitored user:

```bash
git pull && deployments/install.sh install
```

It rebuilds, replaces the files, keeps `/etc/atala/sensor.env` and restarts
the services. From a release archive: extract the newer archive and run its
`deployments/install.sh install`; nothing is rebuilt.

With the Arch package, rebuild it with `makepkg -sif`, then restart the
services, because pacman does not:
`sudo systemctl restart atala-sensor@<UID>.service` and
`systemctl --user restart atala-collector.service atala-reconcile.service`.

The database schema is versioned. A newer `atala` migrates the schema on
first open. An older `atala` refuses a newer database and does not damage it.
To downgrade, install the older version and move the database aside, as in
§11.7.

## 11.6 Uninstall

```bash
deployments/install.sh uninstall --dry-run   # review
deployments/install.sh uninstall             # asks for sudo
```

The uninstaller stops and disables every `atala-sensor@*` instance and the
user units of `--user` (default: the user running it). Then it removes every file listed in the install
manifest. It keeps `/etc/atala/sensor.env` and each user's
`~/.config/atala` and `~/.local/state/atala`. To remove them too for one
user, add `--purge-data --yes`. On Arch, run `sudo pacman -R atala` and
disable the units first.

## 11.7 Recovery

| Symptom | Cause | Recovery |
|---|---|---|
| `atala-collector.service` fails at start with `invalid configuration` | Bad edit of `atala.toml` | `atala config validate` names every problem. Fix the file, or move it aside: `mv ~/.config/atala/atala.toml{,.bad}` |
| `atala events collect`: `another collector is already listening on …/sensor.sock` | `atala-collector.service` already runs (expected after installation) | Nothing to do: read events with `atala events`. Run `events collect` by hand only when the service is stopped |
| `atala events`, `status` or `health`: `the collector is listening …, but no sensor is connected` | The sensor unit is failing or not enabled | `systemctl status atala-sensor@<UID>.service` and `journalctl -u atala-sensor@<UID>.service` show why; see the sensor rows below |
| `atala events`, `status` or `health`: `no collector is running` | The user units are stopped or not enabled | `systemctl --user enable --now atala-collector.service` |
| Collector: `… exists and is not this user's socket` | A foreign file at the socket path | Inspect it, then remove it. Atala refuses to replace a file it does not own |
| A stale socket after a crash | The collector was killed | Nothing to do. The next start replaces a stale socket of its own and closes the sessions left open (`closed N sessions left open by an earlier collector`) |
| Sensor restarts every few seconds, `cannot connect to collector socket` | The collector is not running, or the user's systemd instance is not running | `systemctl --user status atala-collector.service`. The sensor retries with back-off up to every 2 minutes, so it recovers on its own once the collector is up |
| Sensor restarts every few seconds, journal: `setuid: EPERM: Operation not permitted` | A unit file from before the fix sets `NoNewPrivileges=yes`, and systemd withholds `CAP_SETUID` | Reinstall, or check that `systemctl cat atala-sensor@<UID>.service` has no `NoNewPrivileges=` line (and no drop-in that adds one) |
| A fix in the checkout has no effect after `makepkg -si` | Without `-f`, makepkg reinstalls the package file already in `deployments/arch/` | Rebuild with `makepkg -sif`, and compare `systemctl cat atala-sensor@<UID>.service` with `deployments/systemd/` |
| Sensor exits with status 4 | Unsupported kernel, or a binary without the eBPF object | `atala-sensor probe` and `atala-sensor version`. Rebuild with `build-sensor.sh --release` |
| Sensor: `collector socket … is owned by a process with uid …, expected …` | Another user's process holds the socket path, or the instance number is wrong | Check the instance number, which must equal the collector user's UID (`id -u <user>`) |
| `storage` check is `error` in `atala health`: `state directory … is accessible by other users` or `owned by uid …` | Changed permissions or ownership | `chmod 700 ~/.local/state/atala`. Atala refuses to write to a directory that other users can read |
| Storage errors such as `database disk image is malformed`, or `quick_check` in `atala diagnostics` is not `ok` | Corrupted database, for example after a disk-full or power loss | Stop the user units. Move the database aside with `mv ~/.local/state/atala/atala.db{,.corrupt}`, plus any `-wal` and `-shm` files. Start the units again: a new database is created, and the next `atala inventory snapshot --baseline` sets a new baseline. Keep the old file if you need its history |
| `database schema version N is newer than this version of atala supports` | Downgrade | Install the newer version again, or move the database aside as above |
| `database schema version N is newer …` right after an upgrade, while the services run fine | Two installations: the Arch package in `/usr/bin` and a source install in `/usr/local/bin`. The shell runs the older one, often because it cached the command's path before the newer one existed. The installer warns about this | `type -a atala` lists both. Keep one: `sudo pacman -R atala`, then rerun `deployments/install.sh install` (removal deletes an unmodified `/etc/atala/sensor.env`, and the installer writes it again). Open a new shell, or run `hash -r` |
| Units do not start after login | User units not enabled, or no lingering for headless use | `systemctl --user enable --now atala-collector.service atala-reconcile.service atala-snapshot.timer`. Run `loginctl enable-linger <user>` for headless use |
| Too many alerts from one rule | A rule that does not fit this machine | `atala rules disable RULE --reason TEXT`, or an allowlist entry in `atala.toml` ([07-detection-strategy.md](07-detection-strategy.md)) |

### Quick disable

These stop collection without uninstalling:

```bash
sudo systemctl disable --now atala-sensor@<UID>.service    # no kernel instrumentation
systemctl --user disable --now atala-collector.service atala-reconcile.service atala-snapshot.timer
```

Stopping the sensor detaches its programs, because the kernel unloads them
when the process exits. Stored data is kept.

### Logs

- `journalctl -u atala-sensor@<UID>.service` shows the sensor's journal.
- `journalctl --user -u atala-collector.service -u atala-reconcile.service`
  shows the user units' journal.
- `atala diagnostics` prints a troubleshooting report. Review it before you
  share it: paths are included, and file contents are not.

## 11.8 Hardening summary

The unit files are the reference. `automation/testing/check-units.sh` checks
them with `systemd-analyze verify` and with
`systemd-analyze security --offline=yes`. It also enforces a policy on
capabilities, network, `NoNewPrivileges=`, the system call filter and the
umask. Finally, it runs the user units' commands in transient
`systemd-run --user` units that carry the same hardening directives.

| Unit | Exposure (systemd 262) | Residual risk accepted |
|---|---|---|
| `atala-sensor@.service` | 2.0 OK | Root until the drop; no `NoNewPrivileges=` (systemd 262 would withhold `CAP_SETUID`; the sensor sets `no_new_privs` itself after the drop); `CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_OVERRIDE`, `CAP_SETUID`, `CAP_SETGID` in the bounding set; `bpf` and `perf_event_open` in the system call filter; full `/proc` |
| user units | 5.9 MEDIUM | A user manager cannot create mount namespaces. The units use seccomp-based directives only (`NoNewPrivileges=`, `SystemCallFilter=@system-service`, `RestrictAddressFamilies=AF_UNIX`, `RestrictNamespaces=`, `MemoryDenyWriteExecute=`, `LockPersonality=`, `RestrictRealtime=`), and they run with the user's own privileges |

The sensor unit was first started under systemd on 2026-12-09, on one
Manjaro host with systemd 262. It attached its programs and connected to the
collector, but the drop to `nobody` failed: `NoNewPrivileges=` made systemd
withhold `CAP_SETUID`. The directive was removed, and the fix still has to be
confirmed on a real start. The KVM guest tests start the sensor without
systemd, so a booted-guest run of the unit also remains open
([10-development-roadmap.md](10-development-roadmap.md)).
