# 9. Privacy Policy

Atala monitors the computer of the person who installs it. That makes it a
sensitive data collector by nature. This policy defines what it may and may
not collect. On-demand inventory is **[Implemented]** (Phase 1); runtime
event collection is **[Implemented]** (Phase 2, ADR 0006). The policy applies to both.

## 9.1 Commitments

1. **Local only.** All data stays on the machine. There is no telemetry, no
   crash reporting service, no update check and no automatic upload.
2. **No network.** Atala components open no network sockets by default.
3. **Minimal collection.** Each collected field must be needed by a
   documented detection or diagnostic. "Might be useful later" is not a
   reason.
4. **User control.** Collection, retention and notification settings are in
   one configuration file; the user can inspect and delete all stored data.
5. **Transparency.** `atala status` / `atala health` will show which sources
   are collecting.

## 9.2 Never collected by default

| Data | Reason |
|---|---|
| Command-line arguments | Frequently contain passwords, tokens, URLs with credentials |
| Environment variables | Frequently contain API keys and tokens |
| Process memory | Contains everything, including secrets |
| User file contents | Personal data; only metadata and hashes of configured files are needed |
| Passwords, password hashes, keys, tokens | Never needed |
| Keystrokes, screen content, clipboard | Out of scope |
| Network payloads | Out of scope; only connection metadata |
| Browser history, documents, messages | Out of scope |

Command-line collection may become an **opt-in** setting later, with
redaction of common secret patterns, a clear warning, and a short retention
window. It is `false` in [configs/atala.example.toml](../configs/atala.example.toml).

## 9.3 Collected

| Data | Purpose | Phase |
|---|---|---|
| Process metadata: PID, PPID, UID, `comm` name, state, executable path, start time | Process trees, exec-from-temp detection | 1 **[Implemented]** |
| Exec events: time, PID, thread ID, PPID (and how it was determined), UID, GID, `comm`, the executable path passed to `execve` (first 256 bytes) and, when that path is relative or a file descriptor, the program path the collector resolves from `/proc/<pid>/cwd` or `/proc/<pid>/exe`; for a script run directly, its interpreter's path from `/proc/<pid>/exe` (both for the user's own processes only). No arguments, no environment, no file contents | Process trees, exec-from-temp detection | 2 **[Implemented]** |
| Exit events: time, PID, PPID, UID, GID, `comm` (no exit code) | Process lifetimes | 2 **[Implemented]** |
| Network events: TCP connect attempts and listens with local/remote address and port, and the process fields above. No payloads, no DNS names, no UDP | Unusual connection / new listener detection | 2 **[Implemented]** |
| Sensor sessions: start/end time, sensor version, sources, kernel capability report, drop counters | Showing blind spots | 2 **[Implemented]** |
| Account metadata: user/group names, IDs, home, shell, group members (no hashes, no GECOS/real names; `/etc/shadow` never read) | New-account and privilege detection | 1 **[Implemented]** |
| systemd unit metadata: name, scope, unit-file state, load/active/sub state, unit file path (no descriptions) | Persistence detection | 1 **[Implemented]** |
| Package names and versions (pacman, dpkg, rpm) | Integrity context | 1 **[Implemented]** |
| Socket metadata: protocol, local/remote address and port, state, UID, owning PID and process name when visible | New listener / unusual connection detection | 1 **[Implemented]** |
| File metadata and SHA-256 of configured sensitive files (contents never stored) | Integrity checks | 1 **[Implemented]** |
| Persistence locations (systemd, autostart, shell startup, cron, SSH, sensitive configuration; list in ADR 0008): path, type, mode, owner, size, modification time, symbolic-link target, SHA-256. Contents are hashed, never stored. When run as root this includes the digest of `/etc/shadow` and `/etc/gshadow` (the digest of the whole file, which reveals no password hash) | Persistence and configuration change detection | 3 **[Implemented]** |
| `authorized_keys`: key type, OpenSSH SHA-256 fingerprint, whether options precede the key. No comments (often `user@host`), no option text | SSH key persistence detection | 3 **[Implemented]** |
| Executables in `integrity.paths`: path, owning package, verdict, metadata, SHA-256 (MD5 on dpkg systems) | Integrity checks | 3 **[Implemented]** |
| Recorded changes: category, path, kind, before/after values of the fields above | Change history | 3 **[Implemented]** |
| Alerts: rule id and text, subject (a path or inventory key), first/last seen, count, score terms, and up to 20 evidence items. Evidence copies the fields of the stored event, change or snapshot record listed above (paths, `comm`, IDs, addresses, ports, digests, verdicts) and nothing beyond them | Explainability | 4 **[Implemented]** |
| Detection signals (rule matches kept for correlation) and per-run counters | Correlation, showing what ran | 4 **[Implemented]** |
| Rules disabled with `atala rules disable`: rule id, reason, time | Tuning | 5 **[Implemented]** |

## 9.4 Retention

| Data | Default retention |
|---|---|
| Inventory snapshots | newest 30 plus the baseline (`retention.snapshots_keep`) **[Implemented]** |
| Database size | capped at 256 MB; new snapshots refused above it (`retention.max_database_mb`) **[Implemented]** |
| Baseline | until replaced (`atala inventory snapshot --baseline`) or deleted by the user **[Implemented]** |
| Runtime events | 7 days (`retention.events_days`), pruned when the collector starts and every 10 minutes; counted against `max_database_mb`, above which new events are counted as dropped, not stored **[Implemented]** |
| Persistence and integrity changes | 90 days (`retention.changes_days`), pruned after each reconciliation; only the latest observed state is kept, not one copy per scan **[Implemented]** |
| Alerts | 90 days after their last match (`retention.alerts_days`), pruned after each detection run **[Implemented]** |
| Detection signals | 7 days (the longest correlation window), pruned after each detection run **[Implemented]** |
| Diagnostics/evidence produced by automation | until deleted by the user (`results/`, git-ignored) |

Storage: each user's own database at
`~/.local/state/atala/atala.db` (or `$XDG_STATE_HOME/atala/`), directory
`0700`, file `0600`; Atala refuses a state directory other users can access.
Root uses `/var/lib/atala`. Delete all stored data with
`rm -r ~/.local/state/atala`. The collector socket lives in
`$XDG_RUNTIME_DIR/atala/` (`0700`, socket `0600`) and is removed when the
collector exits.

**Several monitored users on one machine (Phase 7, ADR 0012).** The eBPF
programs observe the whole system. Each `atala-sensor@<UID>` instance sends
every event it sees to that user's collector, so a monitored user's
database also holds process and network events of other users. Examples
are executable paths, UIDs and destination addresses; command lines are
never collected. On a shared machine, monitor only with the other users'
knowledge, or monitor only the administrator's account.

## 9.5 Diagnostics and notifications [Implemented]

- `atala diagnostics` prints versions, settings, counts, run times, drop
  counters, rule states and health checks. It leaves out event contents,
  alert subjects, inventory records, allowlist subjects, command lines, the
  hostname and user names. Every path under the home directory is shown as
  `~`. It writes nothing. An automated test checks its output for the home
  path, the hostname and file contents. Review it before sharing anyway.
- Desktop notifications for every severity are off by default
  (`alerts.desktop_notifications`). High alerts notify by default
  (`alerts.always_notify_high = true`), and again when their match count
  grows (at most once per `alerts.renotify_high_interval_s`, default 1 h).
  Set `always_notify_high = false` to turn them off. Notifications go only
  to the invoking user's own session bus and show the alert id, severity,
  rule title and subject (usually a path). The desktop's notification
  server may keep its own history, outside Atala's retention. Atala's
  database keeps, per alert, when a notification was delivered and whether
  one is owed; those rows are deleted with the alert.

## 9.6 Development automation

Automation scripts follow the same rules [Implemented]:

- Host discovery collects no hostname, user name, home directory paths,
  environment variables, serial numbers, MAC or IP addresses, or file
  contents.
- The host is identified by `sha256("atala:" + machine-id)` truncated to 12
  hex characters; the raw machine-id is never written.
- Kernel-log diagnostics keep only lines matching `bpf|btf|atala`, rendered
  as timestamp and message only (journal formats that include the hostname
  are not used).
- An automated test checks discovery output for user name, hostname, home
  path and raw machine-id leaks.

Before sharing any evidence directory publicly, review it anyway.
