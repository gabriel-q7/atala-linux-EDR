# 7. Detection Strategy

> **[Implemented]** in Phase 4 ([ADR 0009](adr/0009-detection-engine.md)):
> 29 deterministic rules (26 signal, 3 correlation), explainable scores,
> deduplicated alerts, `atala detect`, `atala alerts`, `atala rules`.
> Checked with synthetic fixtures and an end-to-end CLI test only. Atala
> has no measured detection rate.

## 7.1 Philosophy

1. **Deterministic and explainable.** Every alert answers four questions:
   which rule, which evidence, why it matters, and what is normal. The core
   engine has no machine learning.
2. **Behaviour over signatures.** Rules look at what happens: execution from
   temporary directories, new persistence, changed system binaries. They do
   not use hashes of known malware.
3. **Baseline-aware.** A personal workstation has a small, fairly stable set
   of services, accounts, listeners and autostart entries. Changes to that
   set are high-signal.
4. **Correlation for severity.** A single weak signal is low or medium; a
   related pair raises the score.
5. **Few, good rules.** Each rule has a rationale, documented benign causes,
   and fixtures that must and must not match.
6. **Observe, never act.** Detections produce alerts, never remediation.

## 7.2 Signal sources

| Source | Facts | Phase |
|---|---|---|
| Process events | Exec path, name, directory, uid, parent's executable (same sensor session), integrity verdict of the executable | 2 data, 4 rules |
| Network events | TCP connect/listen, addresses, ports, address scope, executable when known | 2 data, 4 rules |
| Persistence and integrity changes | Category, kind, before/after attributes, setid, SSH key counts, package activity | 3 data, 4 rules |
| Inventory baseline | Records of the newest snapshot that are added, removed or changed relative to the baseline snapshot (users, groups, services, sockets, packages, files) | 1 data, 4 rules |

Facts carry only data that Atala already stores. They never include command
lines, environment variables or file contents.

## 7.3 Rule model

Rules are TOML files in [rules/](../rules/README.md), embedded in the binary.
The format, field lists and fixtures are documented there.

- **Signal rules** match one fact with `all`, `any` and `none` conditions.
  The operators are `in`, `glob` and `present`.
- **Correlation rules** pair signals from two named rules within a time
  window. They can require order and equal field values.

The format cannot run code or commands, read files, or reach the network.
Unknown keys and unknown fields are errors when rules are loaded.

## 7.4 Risk scoring

`score = base + package_activity + allowlist`, capped to 0–100. For
correlations: `score = max(signal scores) + bonus`, capped to 100.

| Term | When | Value |
|---|---|---|
| `base` | Always | The rule's `score.base` (1–100) |
| `package_activity` | The rule opts in, and the package database changed since the previous reconciliation | `score.package_activity` (≤ 0) |
| `allowlist` | A `[[detection.allow]]` entry matches the rule and the subject | Minus the score so far (result 0, no alert) |
| `correlation` | Correlation rules | `score.bonus` |
| `cap` | The sum is above 100 | Brings it back to 100 |

Severity bands: info 0–24, low 25–49, medium 50–74, high 75–100.

`atala alerts show ID` prints every term with its reason, the evidence
records, the rule's rationale and its documented benign causes.

## 7.5 Alerts

- One alert per rule and subject. Matches within
  `detection.dedup_window_s` (one day) of the alert's last match update it:
  the count, last seen, up to 20 evidence items, and the highest score.
- Alerts are kept for `retention.alerts_days` (90). Signals are kept 7 days
  for correlation.
- Evaluation runs when `atala detect` or `atala reconcile` runs, not in real
  time.
- A burst of matches costs about one pass: correlation looks up partners
  only among signals that can fill the other step, grouped by the `join`
  fields, and an alert updated many times in one run is written once. A
  synthetic storm of 58,000 `network.shell-outbound` matches took about
  6 s on a debug build (it did not finish in 10 minutes before the fix;
  2026-12-13).
- Desktop notifications announce new high alerts by default, and new alerts
  at or above `alerts.notify_min_severity` when
  `alerts.desktop_notifications` is on. A high alert whose match count grows
  notifies again at most once per `alerts.renotify_high_interval_s`. The
  most severe go first, at most 5 per run, and a failed notification is
  retried by the next run
  ([ADR 0010](adr/0010-cli-inspection-notifications.md#amendment-2026-12-12-high-alerts-always-notify)).
- `atala alerts --rule ID --since 24h` filters the list; `atala events show
  ID` shows an event with its process context and the alerts citing it.

## 7.6 Known limitations

- An attacker with root or kernel access can evade or disable detection,
  including by editing Atala's database.
- Short-lived processes are missed when the sensor is not running; only
  stored events are evaluated.
- There are no file-write or file-open events, so "download → chmod →
  execute" cannot be linked through the file. Persistence changes are seen
  at the next reconciliation and timed by it.
- Code passed to an interpreter (`bash x.sh`, `python3 x.py`) appears as
  the interpreter: the script path is an argument, and command lines are
  not collected, for privacy. A script run directly (`./x.sh`, `#!` line)
  appears as the script; the collector records its interpreter from
  `/proc/<pid>/exe` (`interpreter`, `interpreter_name`), and lineage
  carries it to later events of that process and its forks, so
  `network.shell-outbound` also matches a shell script that opens
  `/dev/tcp` itself. Like path resolution, this works for the collector
  user's own processes only (a root script is not covered), and it is
  read after the exec: a process that has already exec'd again reports
  its new program. The interpreter is set only when `exe` differs from
  the program path with its symbolic links resolved.
- A process's parent is known only if the parent was exec'd during the same
  sensor session.
- The kernel reports the path given to `execve`, which can be relative
  (`./x`) or a descriptor (`/dev/fd/3`). The collector resolves it from
  `/proc/<pid>/cwd` or `/proc/<pid>/exe` while the process lives, which it
  can only do for the collector user's own processes. Otherwise the path is
  matched as received, normalized (`/tmp/../x` → `/x`) and marked
  `path_unresolved`; a relative path then misses path rules.
  `process.exec-from-memory` reports memfd and unresolved descriptor
  execution, except a root child of PID 1 executing `/proc/self/fd/N` or
  `/dev/fd/N`: that is how systemd >= 255 starts every service
  (`systemd-executor`). A root process that reparents to PID 1 before
  executing a memfd is therefore not reported by that rule (see the first
  item: root is out of scope). A process that exits between exec and resolution, or a
  directory renamed in between, can give a wrong or missing path.
- Events of a process forked during the session without its own exec use
  the parent's program (`path_inherited`). A process whose parent was read
  from `/proc` gets no program.
- Package activity is detected per reconciliation interval. A malicious
  change in the same interval as a package upgrade gets the same reduction;
  the explanation shows it.
- Containers and namespaces complicate path and PID attribution.
- Rules produce false positives on developer workstations (temporary and
  hidden directories, shell startup edits). Tuning with
  `detection.allow`, `detection.disabled_rules` or `atala rules disable` is
  expected.
- Dropped events (backpressure) are blind spots. They are counted
  (`atala events sessions`), not hidden. On kernels before 6.5 the sensor
  cannot read its ring-buffer drop counter after dropping privileges; it is
  then reported as unknown, not as 0.
- Sockets that share addresses (`SO_REUSEPORT`, a UDP port opened by
  several programs) are told apart by owner uid and program name. When
  that program name changes, the baseline sees a new socket once.
- Packages installed for several architectures (dpkg multi-arch, rpm
  multilib) are keyed with their architecture; a package that gains a
  second architecture appears once as removed and added in the baseline.
- `atala reconcile --watch` has no signal handler. Stopping it (Ctrl-C) is
  safe: each reconciliation is stored in one transaction.

## 7.7 Evaluation

### Rule fixtures [Implemented, Phase 4]

Each rule ships synthetic fixtures (83 in total). `atala rules test` and
the unit tests run them; they check rule logic only.

### Benign scenarios [Implemented, Phase 6]

Design: [ADR 0011](adr/0011-security-performance-validation.md).

[tests/scenarios/benign/](../tests/scenarios/benign/) holds seven scenarios
of ordinary desktop activity (75 facts). They are written as facts, the
input of the rules. The unit test
`detect::scenario::tests::benign_scenarios_raise_only_known_alerts` runs
them through the built-in rules with the default configuration: signal
rules, scoring, then correlation. Every alert is a false positive by
construction. Each scenario lists the alerts it is known to raise and why.
The test fails when an unlisted alert appears or a listed one is no longer
raised, so this table cannot go stale. Print it with
`cargo test -p atala-core benign_scenarios -- --nocapture`.

Results on 2026-12-07 (26 alerts from 75 facts, no allowlist):

| Scenario | Alerts | Highest | What raises them |
|---|---:|---|---|
| `desktop-session`: terminal, browser, xdg-open from a PDF viewer, Flatpak, AppImage, Steam | 0 | — | — |
| `containers`: rootless Podman, runc re-executed from a memfd | 1 | medium (55) | `process.exec-from-memory` on runc's sealed copy |
| `developer-rust`: cargo, rustc, build scripts, a test helper in `/tmp/.tmp*` | 1 | low (45) | `process.exec-from-temp` |
| `developer-web`: Vite on `0.0.0.0` from nvm, venv, a published container port, `go run` | 4 | medium (55) | `exec-from-temp` and `connect-from-temp` (`go run`), `listen-from-user-location`, `baseline.new-listening-socket` |
| `package-upgrade`: pacman upgrade with a new service, setuid helper, autostart entry and system account | 8 | low (35) | 7 change rules reduced to info (10–20) by package activity; `baseline.new-user` (35) is not reduced |
| `aur-build`: AUR helper building in `~/.cache/yay`, package ships a unit | 5 | medium (55) | `exec-from-hidden-dir` ×2, `system-systemd-unit` (10), `correlation.temp-exec-then-persistence` ×2 |
| `user-configuration`: `.profile`/`.bashrc` edits, user service, autostart, crontab, own SSH key | 6 | medium (60) | one persistence rule per change, by design |

Findings:

- **Fixed: memfd names with a slash evaded `process.exec-from-memory`.**
  The glob was `/memfd:*`, and `*` stops at `/`. runc's memfd is named
  `runc_cloned:/proc/self/exe`, and an attacker can choose any name. The
  rule now uses `/memfd:**`, with a fixture for the case.
- **Correlations are not reduced by package activity.** In `aur-build`, a
  unit installed with the package scores 10, but the correlation adds its
  bonus to the exec signal (30 + 25 = 55, medium). Building from
  `~/.cache` and installing a service looks like execute-then-persist.
- **Baseline facts carry no package activity.** A package that creates a
  system account raises `baseline.new-user` at full score (35).
- **Developer tools are the main source.** `go run`, test helpers in
  `/tmp`, AUR builds and dev servers on all interfaces account for 10 of
  the 26 alerts. `detection.allow` or `atala rules disable` is the intended
  tuning.

Limits: the scenarios are synthetic and fact-level. They do not exercise the
collector, reconciliation or fact building, and they measure behaviour on
known benign patterns, not a false-positive rate on real machines. A
false-positive rate over days of normal use is still open.

### Attack scenarios [Planned]

The curated Atomic Red Team atomics
([ADR 0007](adr/0007-atomic-red-team-scenarios.md)), with expected rule
ids in `expect_phase4`, still have to be run in a VM. Results will be
reported for those atomics only, never as a general detection rate.
