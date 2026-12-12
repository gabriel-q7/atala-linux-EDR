# ADR 0009: Detection engine (Phase 4)

- Status: **Accepted** for Phase 4. Tested with rule fixtures, unit tests on
  a real database, and an end-to-end CLI test with a throwaway home on one
  Manjaro host. Not yet tested against real attack scenarios in a VM.
- Date: 2026-12-06
- Deciders: project maintainer

## Context

Phase 4 must evaluate deterministic, declarative rules against events and
inventory (FR-DET-1), correlate related signals (FR-DET-2), compare with the
baseline (FR-DET-3), produce an explainable risk score (FR-DET-4), and raise
alerts that name the rule, the evidence and the reason (FR-ALR-1).

These inputs already exist:

- Runtime events stored by `atala events collect`: exec, exit, TCP connect
  and listen (Phase 2).
- Persistence and integrity changes stored by `atala reconcile` (Phase 3,
  ADR 0008).
- Inventory snapshots, one of them the baseline (Phase 1).

Atala has no daemon (ADR 0005), and stays read-only.

## Considered options

Rule language:

1. **Declarative TOML**: field conditions (`in`, `glob`, `present`)
   combined with `all`, `any` and `none`. *Amended 2026-12-12:* plus
   `[[match.except]]` groups, which exclude a fact only when all of their
   conditions hold, with a recorded reason (first use: the systemd >= 255
   service start in `process.exec-from-memory`, ADR 0007).
2. An expression language (CEL, Rego, a custom DSL).
3. Sigma rules translated to an internal form.
4. Rules written in Rust.

When rules run:

1. **On demand** (`atala detect`), plus after each `atala reconcile`.
2. Inside the collector, as each event batch arrives.
3. A new resident detection daemon.

Correlation:

1. **Pairs of signals** from named rules within a time window, optionally
   joined on equal field values.
2. A general sequence or state-machine engine.

## Evaluation criteria

| Criterion | TOML conditions | Expression language | Sigma | Rust |
|---|---|---|---|---|
| Can run code or reach the system | no | depends on the engine | no | yes |
| New dependencies | none (toml is already used) | an interpreter | a translator plus field mapping | none |
| Reviewable by a non-programmer | yes | partly | yes | no |
| Field typos found at load time | yes (fields are listed per source) | depends | partly | at compile time |
| Expressiveness | equality, globs, presence | high | high | unlimited |

| Criterion | On demand | In the collector | Daemon |
|---|---|---|---|
| Latency for events | until the next `detect` or `reconcile` | about a second | about a second |
| Fits ADR 0005 (no daemon) | yes | yes | no |
| Sees changes and snapshots | yes | no (the collector sees events only) | yes |
| Complexity | low | medium (locking, two writers) | high |

## Decision

- **Rule files.** Rules are TOML files in [rules/](../../rules/README.md), one
  rule per file, embedded in the binary at build time
  ([builtin.rs](../../internal/src/detect/builtin.rs)).
  - Each rule has an id, a title, a category, a description, a rationale,
    `false_positives` (what is normal), optional ATT&CK ids, a score, and
    test fixtures.
  - Unknown keys, unknown fields for the source, and conditions with more
    than one operator are rejected.
  - There are no user rule files yet. Users tune detection with
    `detection.disabled_rules` and `[[detection.allow]]`.
- **Facts.** Stored records become facts. Each fact has a source (`event`,
  `change` or `baseline`), a time, a subject (a path or an inventory key)
  and string fields ([facts.rs](../../internal/src/detect/facts.rs)).
  - Events add process lineage: the parent's executable path, learned from
    exec events of the same sensor session. A parent that started before
    the session is unknown.
  - Events also add the integrity verdict of the executable from the latest
    reconciliation.
  - Changes add before and after values, `setid`, SSH key counts, and
    `package_activity`.
  - Baseline facts compare the newest snapshot with the baseline. A
    difference is reported in the first snapshot that shows it, not again
    in later ones.
- **Signal rules** match one fact and give it a base score from 1 to 100.
- **Correlation rules** pair two signals from named rules (a trailing `*`
  matches a prefix) within `within_s` seconds (60 s to 7 days).
  - They can require order, and equal values for `join` fields (for example
    the same session and PID).
  - The score is the higher of the two signal scores plus a bonus.
  - Changes are timed by the reconciliation that found them, so windows
    that include changes must be longer than the reconciliation interval.
- **Score.** The score is the base, plus a package-activity term, plus an
  allowlist term, capped to 0–100. Every term is stored with its reason.
  - **Package activity.** Each reconciliation records whether the package
    database (pacman's local directory, dpkg's status file, the rpm
    database) changed since the previous reconciliation started. Rules for
    files that packages install opt in with a negative
    `score.package_activity`. This is metadata only; package logs are not
    read.
  - **Allowlist.** A `[[detection.allow]]` entry (rule pattern, subject
    glob, reason) reduces a matching signal to 0. Suppressed signals raise
    no alert, are counted per run, and do not correlate.
  - **Severity** comes from the score: info < 25 ≤ low < 50 ≤ medium < 75 ≤
    high.
- **Alerts.** A match of the same rule on the same subject within
  `detection.dedup_window_s` (one day by default) of an alert's last match
  updates that alert: count, last seen, extra evidence (at most 20 items)
  and the higher score.
  - An alert stores the rule's text, the score terms and the evidence.
  - Evidence references the stored record (`event #12`, `change #3`,
    `snapshot #2 user:x`) and copies its fields.
- **Execution.** `atala detect` evaluates records added since the last run.
  Cursors (highest event, change and snapshot ids) are kept in
  `detection_state`.
  - `atala reconcile` runs detection after each pass
    (`detection.after_reconcile`).
  - A run is one `IMMEDIATE` transaction. It fails without writing if
    another run moved the cursors first.
  - A run evaluates at most `detection.max_events_per_run` events (500,000
    by default); the rest wait for the next run.
  - Signals are kept 7 days for correlation; alerts are kept for
    `retention.alerts_days`.
- **CLI.** `atala detect`, `atala alerts [--severity S] [--limit N]`,
  `atala alerts show ID`, `atala rules [list]`, `atala rules show ID` and
  `atala rules test`. `atala status` and `atala health` report the engine.
- **Storage.** Schema v4 adds `detection_state`, `detection_runs`,
  `signals`, `alerts` and `watch_scans.package_activity`. v1, v2 and v3
  databases are migrated.

## Consequences

- Events are evaluated when `atala detect` or `atala reconcile` runs, not
  in real time. `reconcile --watch` gives periodic detection without a new
  daemon.
- Rules see only what Atala already stores. There are no file-write events,
  so "download → chmod → execute" cannot be linked through a file. The
  shipped correlations use what exists: exec location plus persistence
  change, SSH key plus sshd change, document-app shell plus network.
- Interpreted payloads appear as the interpreter, because command lines are
  not collected (privacy). `process.shell-from-document-app` still sees the
  shell.
- A rule set change applies to new records only; already evaluated records
  are not re-evaluated.
- User rule files would need a trusted location, ownership checks and a
  review story. They are deferred.

## Risks

- **False positives on developer machines**: the hidden-directory and
  temporary-directory rules, and shell-startup edits. Each rule documents
  its benign causes; the allowlist and `disabled_rules` exist for tuning.
  Base scores keep these rules at low or medium severity.
- **Package activity is coarse.** Any package transaction since the previous
  reconciliation lowers the score of package-managed persistence changes,
  including an attacker's change made in the same interval. The reduction
  is shown in the explanation, never hidden, and never applies to
  `integrity.modified-executable` or to SSH keys.
- **An attacker with root** can edit Atala's database or the package
  database. This is out of scope, as before (see
  [04-security-model.md](../04-security-model.md)).

## Validation still required

1. Run the curated atomics ([tests/atomic/curated.toml](../../tests/atomic/curated.toml))
   in a VM with the sensor and compare the alerts with `expect_phase4`
   (no runner yet, see ADR 0007).
2. Measure false positives over days of normal use on a workstation, and
   tune base scores and exclusions.
3. Measure `atala detect` cost with a week of retained events.
