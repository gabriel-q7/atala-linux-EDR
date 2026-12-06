# ADR 0008: Persistence and integrity monitoring (Phase 3)

- Status: **Accepted** for Phase 3 (tested with fixtures and on one Manjaro
  host with pacman; dpkg tested with fixtures only)
- Date: 2026-12-06
- Deciders: project maintainer

## Context

Phase 3 must detect changes to systemd units, user autostart entries,
shell startup files, cron, SSH `authorized_keys`, and security-sensitive
configuration. It must also check executable integrity and reconcile
periodically (FR-PER-1 to FR-PER-6). The Phase 2 sensor sees exec, exit
and TCP events only: no file writes. ADR 0005 chose on-demand commands over
a daemon, and Atala stays read-only.

## Considered options

How changes are seen:

1. **Periodic scans of a fixed location catalogue**, compared with the last
   stored state.
2. File-change notifications (inotify/fanotify) in a resident process.
3. File-write tracepoints or LSM hooks in the eBPF sensor.

What executables are compared against:

1. **The package manager's own records** (pacman `mtree` SHA-256, dpkg
   `md5sums`).
2. A baseline of digests taken by Atala on first run.
3. Both.

How history is stored:

1. Full state per scan (like inventory snapshots).
2. **Latest state plus a change log.**

## Evaluation criteria

| Criterion | Periodic scans | inotify/fanotify | eBPF file events |
|---|---|---|---|
| Needs a resident process | no (one-shot or `--watch`) | yes | yes, and root |
| Misses changes between scans | yes (the interval) | no, unless the watch queue overflows | no, unless the ring buffer drops |
| Catches changes made while Atala was not running | yes | no | no |
| Privileges | none (reads what the user can read) | fanotify needs root | root |
| Shows who made the change | no | no (inotify) | yes |
| Complexity | low | medium | high (new programs, path reconstruction) |

| Criterion | Package records | Own baseline |
|---|---|---|
| Trusts the first run | no | yes (a compromised file becomes the reference) |
| Package upgrades | are expected changes | look like tampering |
| Files no package owns | no reference | covered |

## Decision

- **Periodic reconciliation**: `atala reconcile` scans once. With
  `--watch` it runs in the foreground every `inventory.reconcile_interval_s`
  seconds (900 by default). There are no file-change notifications and no
  new eBPF programs. File-write events can still be added to the sensor
  later; reconciliation would remain the safety net for changes made while
  Atala was not running.
- **Fixed catalogue** ([`targets.rs`](../internal/src/watch/targets.rs))
  plus `inventory.sensitive_paths`, in seven categories: `systemd_system`
  (units, `*.wants/` links, drop-ins, generators), `systemd_user`,
  `autostart`, `shell_startup`, `cron` (and `at`), `ssh_keys`,
  `sensitive_config`.
  - Directories are listed two levels deep at most, without following
    symbolic links.
  - Files configured directly are followed through symbolic links.
  - Locations that resolve to the same directory (`/lib` → `/usr/lib`) are
    scanned once.
- **Kept per file**:
  - Type, mode, owner, size, modification time, symbolic-link target, and
    SHA-256 (bounded by `inventory.max_hash_bytes`).
  - For `authorized_keys`: key type, OpenSSH SHA-256 fingerprint, and
    whether options precede the key. Comments and option text are not kept.
- **Change detection**:
  - Compared fields: digest, mode, owner, type, link target and key set.
  - Size and modification time are compared only when no digest exists
    (file unreadable or too large). An identical rewrite (same content,
    new mtime) is therefore not a change.
- **Coverage, not silence**:
  - A location that cannot be listed completely (permission denied, or the
    `watch.max_entries` limit reached) is marked not observable.
  - Its last known entries are carried forward, so it never produces false
    "removed" changes.
  - One `coverage_lost` change is recorded when it becomes unreadable, and
    one `coverage_restored` when it can be read again. On restore, the
    differences against the last known state are reported.
- **The first scan is adopted silently** as the reference (`is_initial`).
  Targets added later (for example a new `sensitive_paths` entry) are
  adopted the same way.
- **Executable integrity against package records** (option 1):
  - What is checked: the direct children of `integrity.paths`, by default
    `/usr/bin`, `/usr/sbin`, `/usr/local/bin` and `/usr/local/sbin`.
    Symbolic-link directories (Arch's `/usr/sbin`) are covered through
    their target. Merged-`/usr` aliases in dpkg lists (`/bin/ls`) are
    mapped to `/usr`.
  - Verdicts: `verified`, `modified`, `unowned`, `unverifiable`,
    `unreadable`, `too_large`, `missing`.
  - Every executable is also part of the stored state. A changed digest,
    owner or verdict of an unowned file, such as one in `/usr/local/bin`,
    is reported like any other change. This covers what option 2 would
    add, without trusting the first run for owned files.
  - rpm is detected and reported as unsupported.
- **Digest cache**:
  - Each digest is cached by device, inode, size, modification time and
    change time (nanoseconds).
  - A file whose metadata is unchanged is not re-read. `--full` ignores the
    cache.
  - Setting a file's timestamps back does not reset its change time
    (ctime), so faking the metadata needs root.
- **Storage**:
  - Schema v3 holds `watch_scans`, `watch_state` (latest state only),
    `watch_targets`, `changes` and `integrity_cache`.
  - One reconciliation is one `IMMEDIATE` transaction.
  - Changes are kept for `retention.changes_days` (90). Scans without
    changes are pruned with them, except the newest. The existing
    `retention.max_database_mb` cap applies.
- **CLI**: `atala reconcile [--full] [--watch [--interval S] [--duration S]]`,
  `atala changes [--category C]... [--limit N]`,
  `atala integrity [--all]`. `atala status` and `atala health` report the
  last reconciliation and the package database.
- **Changes are records, not alerts.** Severity, baseline policy and
  correlation belong to Phase 4. (Phase 4 outcome, ADR 0009: rules turn
  changes into alerts; each reconciliation also records package activity.)

## Consequences

- Changes between two scans are seen at the next scan, without the process
  that made them. A file created and removed between scans is invisible.
- What a scan sees depends on who runs it. As a normal user,
  `/root/.ssh/authorized_keys` and `/etc/sudoers.d` were not observable on
  the test host, and coverage said so. Running as root covers them, but
  then `~` refers to root's home.
- On dpkg systems integrity uses MD5, the only digest dpkg records. It
  catches accidental and casual changes, but not a deliberate collision.
  The scan prints a note saying so.
- dpkg diversions are not applied, so a diverted file can show as
  `modified` (a note is printed when diversions exist).
- A periodic `--watch` needs a terminal or a user-written service unit.
  Atala ships no unit until Phase 7 (ADR 0005).

## Risks

- An attacker with root can edit the package database or Atala's own
  database. Both are inputs that root controls; detecting that is out of
  scope (see [04-security-model.md](../docs/04-security-model.md)).
- First scan on one host: about 3 s and 3,259 files hashed; the next scan
  took 0.7 s, all from the cache (2026-12-06, Manjaro, pacman, 3,824
  executables, 5,076 entries). One machine, not a benchmark.
- Busy locations (`/etc` packages being upgraded) produce bursts of changes
  during package transactions. Phase 4 must correlate them with package
  activity before alerting. (Done in ADR 0009 as a score reduction when the
  package database changed since the previous reconciliation.)

## Validation still required

1. Run the persistence atomics in
   [tests/atomic/curated.toml](../tests/atomic/curated.toml) in a VM and
   compare with `expect_phase3` (no runner yet, see ADR 0007).
2. dpkg on a real Debian or Ubuntu system (fixtures only so far).
3. Measure reconcile cost against
   [06-performance-requirements.md](../docs/06-performance-requirements.md)
   on more than one host.
