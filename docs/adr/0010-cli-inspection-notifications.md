# ADR 0010: CLI inspection, rule management, diagnostics and notifications (Phase 5)

- Status: **Accepted** for Phase 5. Tested with unit tests, a fake bus, an
  end-to-end CLI test with a throwaway home, and one call through a private
  `dbus-daemon` on one Manjaro (Xfce) host. Notifications have not been
  tested on other desktops.
- Date: 2026-12-06
- Deciders: project maintainer

## Context

Phase 5 must add event and alert inspection, read-only rule listing with
enable/disable of rules (FR-CLI-4), `atala diagnostics` (FR-CLI-5) and
optional desktop notifications through D-Bus, off by default (FR-ALR-3).

These constraints apply:

- Atala stays read-only towards the system. The only writes are its own
  state and runtime directories (and, for notifications, a message to the
  user's own notification server).
- No new dependencies without a reason in the pull request. No daemon
  (ADR 0005).
- Collected data must not leave the host unless the user moves it. Anything
  meant to be shared (diagnostics) must be reviewable and leave out
  personal data.

## Considered options

Where `atala rules disable` records its change:

1. **A table in Atala's database** (`rule_overrides`), merged with
   `detection.disabled_rules` from the configuration file.
2. Edit the user's configuration file in place.
3. A separate Atala-managed file next to the configuration file.

How notifications reach the desktop:

1. **A minimal D-Bus client written for Atala**: Unix socket, `EXTERNAL`
   authentication, one method call.
2. A D-Bus crate (`zbus`, `dbus`).
3. Run `notify-send` or `gdbus`.

What `atala diagnostics` contains:

1. **Versions, settings, counts, run times, drop counters and health checks**,
   with paths under the home shown as `~`.
2. A full dump (configuration file, recent events, alerts).

## Evaluation criteria

| Criterion | Database table | Edit config | Managed file |
|---|---|---|---|
| Keeps comments and layout of the user's file | yes | needs a format-preserving TOML editor (new dependency) | yes |
| Works with `/etc/atala/atala.toml` or `--config` | yes (per state directory) | needs write access to that file | needs a second lookup order |
| Shows in `atala config validate` | no (shown by `atala rules`) | yes | yes if validated |
| New file-safety concerns (symlinks, permissions) | none (existing private database) | yes | yes |

| Criterion | Own client | D-Bus crate | `notify-send` |
|---|---|---|---|
| New dependencies | none | dozens of crates (async runtime for `zbus`) or libdbus | an external program that may be missing |
| Code to review | a few hundred lines, plus tests | large | small, plus process spawning |
| Input handling | values are D-Bus strings, never parsed by a shell | same | arguments, no shell |
| Protocol coverage | one call, Unix sockets only | complete | complete |

## Decision

- **Inspection.**
  - `atala events` shows event ids.
  - `atala events show ID` prints one event with the context Atala has:
    - the program the process was running (its exec in the same sensor
      session, unless the process exited in between);
    - the parent's program;
    - the other events of that program, up to its exit;
    - the programs it started;
    - the alerts whose evidence cites `event #ID`.
  - `atala alerts` gains `--rule ID` (a trailing `*` matches a prefix) and
    `--since DURATION` (`30m`, `24h`, `7d`).
- **Rule management.**
  - `atala rules` lists every built-in rule with its state, and why it is
    disabled.
  - `atala rules disable ID [--reason TEXT]` and `atala rules enable ID`
    write the table `rule_overrides` (schema v5) in Atala's own database.
  - `detection.disabled_rules` still works and is merged. Atala never edits
    the configuration file, so `rules enable` refuses a rule that file
    disables and says where to change it.
  - Disabling a rule that a correlation uses prints the affected
    correlations. `atala rules test` runs the fixtures of every rule,
    disabled ones included.
- **Diagnostics.** `atala diagnostics [--json]` prints:
  - the version, build and phase;
  - the kernel release and the `ID`, `ID_LIKE`, `VERSION_ID` and
    `PRETTY_NAME` fields of os-release;
  - the effective uid;
  - the configuration source, its retention and alert settings, and the
    number of allowlist entries (not their subjects);
  - storage: schema version, size, `quick_check`, row counts, and the last
    snapshot, reconciliation and detection run;
  - the last 5 sensor sessions with their drop counters;
  - the rule states and the fixture results;
  - every health check.

  It leaves out event contents, alert subjects, inventory records, allowlist
  subjects, command lines, the hostname and user names. Every occurrence of
  the home directory becomes `~`. It writes nothing.
- **Notifications** ([internal/src/notify](../../internal/src/notify/mod.rs)).
  - When `alerts.desktop_notifications = true`, every detection run (from
    `atala detect` or `atala reconcile`) notifies about its **new** alerts
    at or above `alerts.notify_min_severity` (default `medium`).
    Notifications go to `org.freedesktop.Notifications` on the invoking
    user's session bus.
  - A run sends at most 5 notifications. Past 5 alerts, the fifth
    notification summarizes the rest. Updated alerts do not notify.
  - The notification shows the alert id, severity, rule title and subject.
    Markup characters are escaped, control characters replaced, and each
    field capped at 160 characters. High alerts use the critical urgency.
  - The bus address comes from `DBUS_SESSION_BUS_ADDRESS`, else
    `$XDG_RUNTIME_DIR/bus`. A socket path must be owned by the effective
    user.
  - The client authenticates with `EXTERNAL`, sends `Hello` and `Notify`,
    and reads replies within a 5 s deadline per call (in total, not per
    read) and a 64 KiB cap. Error text from the bus is clipped to 200
    characters with control characters replaced.
  - A failure is reported in the run's output and its JSON (`notifications`)
    and never fails detection.
  - `atala notifications` shows the settings and the bus.
    `atala notifications test` sends one test notification, whatever the
    setting.
- **Storage.** Schema v5 adds `rule_overrides`. v1–v4 databases are migrated.
  Schema v6 (review fix) rebuilds `events`, `changes` and `alerts` with
  `AUTOINCREMENT` so ids are never reused.

## Consequences

- Disabled rules are per state directory, not per configuration file. A
  second configuration with a different `state_dir` starts with none.
- `atala config validate` does not show rules disabled with
  `atala rules disable`; `atala rules`, `atala health` and
  `atala diagnostics` do.
- Notifications need a running graphical session. `reconcile --watch`
  started outside it (for example from a system service) has no session
  bus; the run notes it.
- A subject shown in a notification may be kept in the desktop's
  notification history. This is documented in `atala notifications` and the
  privacy policy.
- The D-Bus client supports only what one method call needs. Systems where
  the session bus is reachable only over TCP or through file-descriptor
  passing are not supported.

## Risks

- **Hand-written protocol code.** Mistakes in marshalling would make calls
  fail, not run code. Mitigations:
  - replies are parsed with bounds checks and a size cap;
  - unit tests check byte layouts and parse malformed input;
  - the messages were decoded by `dbus-monitor` (libdbus) on a private bus.
- **Testing reached a real desktop once.** The private bus used for testing
  started `xfce4-notifyd` through D-Bus activation, so one test notification
  was shown. Automated tests now blank `DBUS_SESSION_BUS_ADDRESS` and point
  `XDG_RUNTIME_DIR` at a temporary directory.
- **Notification fatigue or leaks.** Notifications for every severity are
  off by default and limited per run. Medium is the default minimum, because
  high alerts need correlations or high-score rules. High alerts notify by
  default since the 2026-12-12 amendment.
- **Disabling rules hides activity.** That is the user's choice. The state
  and reason are shown in `atala rules`, `atala health` and diagnostics.

## Amendment (2026-12-12): high alerts always notify

Status: **Accepted**. Tested with unit tests (planner, ordering, retries
against a real SQLite store) and the CLI integration test.

Context: with the original defaults a host could raise high alerts and the
user saw nothing: notifications were off unless configured, an alert seen
again (count growing) never notified, a high alert could be folded into the
"N more" summary behind lower ones, and a failed `Notify` call was only
logged. On the maintainer's host six high alerts were raised in one run
without any notification.

Decision:

- `alerts.always_notify_high` (default `true`): new high alerts notify even
  when `alerts.desktop_notifications` is `false`. Other severities still
  need `desktop_notifications = true` and `notify_min_severity`.
- `alerts.renotify_high_interval_s` (default 3600, `0` = never, else
  60..=604800): a high alert updated by a run notifies again ("again (N
  matches)") when its count grew since the last delivered notification and
  the interval has passed. A high alert never notified before (raised
  before this amendment, or while high alerts did not notify) notifies on
  its next update.
- A run's notifications are sorted by severity (high first), then by id,
  before the 5-per-run cap. A high alert reaches the summary only when more
  than 4 high alerts are due.
- Schema v7 adds `alert_notifications` (alert id, last delivery time and
  count, `pending`). Delivered notifications are recorded; ones that failed
  or were not reached are marked pending and sent by the next run as
  "(delayed)", while still eligible. Rows are deleted with their alert
  (`ON DELETE CASCADE`).
- `atala notifications` and `atala health` show the new settings.

Consequences:

- The default changes from "no notifications" to "high alerts notify".
  False-positive high alerts now interrupt the user, and repeat at most
  hourly while they recur; the answer is the allowlist or
  `atala rules disable`, or `always_notify_high = false`.
- On a host without a graphical session (for example a server), owed
  notifications stay pending until the alert is pruned. They cost one row
  each and at most 200 are read per run.
- Two concurrent detection runs can notify about the same alert twice.

## Validation still required

1. Notifications on GNOME, KDE Plasma and a minimal server (dunst, mako).
2. Diagnostics reviewed by someone other than the author for personal data.
3. Notification behaviour during `reconcile --watch` over a day of normal
   use (volume, usefulness).
