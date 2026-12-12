# 10. Development Roadmap

Atala remains **read-only in every milestone** unless a future explicit
project decision (a new ADR) changes that policy.

The roadmap is split into **milestones**. A milestone is a coherent goal
that someone can own, such as "runs on Debian and Fedora" or "has a terminal
UI". Milestone 1 (Phases 0–7) built the personal EDR. Later milestones are
added when there is a reason and, ideally, a person to drive them.

## 10.1 Milestones at a glance

| Milestone | Goal | Status |
|---|---|---|
| [M1 — Personal EDR foundation](#103-m1--personal-edr-foundation) | One user, one Arch/Manjaro desktop: inventory, eBPF events, persistence and integrity, detection, CLI, notifications, hardened install | [Implemented]; validation backlog open |
| [Distribution and kernel compatibility](#candidate-distribution-and-kernel-compatibility) | Debian, Ubuntu, Fedora, openSUSE; LTS kernels 5.15 to 6.6 | [Proposed] |
| [Terminal UI](#candidate-terminal-ui) | Browse alerts, events and rules in a TUI | [Proposed] |
| [Deception (honeypots and canaries)](#candidate-deception-honeypots-and-canaries) | Alert when decoy files or credentials are touched | [Proposed]; conflicts with read-only policy, ADR needed |

Candidate milestones are not ordered and carry no number. A milestone gets
its number (M2, M3, ...) when it is accepted, in the order of acceptance.

## 10.2 How a milestone evolves

Milestones use the same status tags as every other document
([01-project-overview.md](01-project-overview.md)).

1. **Idea.** Anyone opens a GitHub issue with the *Milestone proposal*
   template ([CONTRIBUTING.md](../CONTRIBUTING.md#roadmap-and-milestones)).
   No code yet.
2. **[Proposed].** The maintainer adds a candidate section to this file,
   using the template in §10.5: goal, scope, non-goals, which project
   principles it touches, open questions.
3. **[Planned] (accepted).** An ADR in [adr/](adr/README.md) answers the
   open questions and fixes the exit criteria. The milestone gets its number
   and an owner. Its work is split into phases.
4. **In progress.** Phases are implemented one at a time. Each phase ends
   with a passing `make check-strict`, an evidence-backed test report,
   updated status tags, and approval before the next phase starts.
5. **[Implemented].** Every phase is done. What could not be validated is
   listed in the milestone's validation backlog.
6. **Validated.** The backlog is empty, or each remaining item is moved to
   a later milestone with a reason. The milestone closes with a tagged
   release (first one: `v0.1.0` for M1) **[Proposed]**.

Phase numbers are global and never reused: the first phase of M2 is
Phase 8. ADRs, requirements ([02-requirements.md](02-requirements.md)),
tests and reports refer to phases, so the numbers must stay unique.

A milestone may be rejected or withdrawn. It then stays in §10.4 with the
reason, as the planned `atalad` daemon did in Phase 7.

## 10.3 M1 — Personal EDR foundation

Status: **[Implemented]** (Phases 0–7). Scope: one user on one
Arch/Manjaro desktop, kernel 6.12, read-only, no daemon (ADR 0005).

### Validation backlog

Each phase below lists what it left open. Collected here, these are the
best first contributions: most need a different machine, desktop or kernel,
not deep knowledge of the code.

| Area | Item | From |
|---|---|---|
| Kernels | Sensor run and storm modes on 5.15, 6.1 and 6.6 | Phases 2, 6 |
| Sensor | Ring-buffer overflow test | Phase 2 |
| Sensor | Rust-vs-C comparison from ADR 0002 | Phase 2 |
| Sensor | `atala-sensor@.service` started by systemd in a booted guest; confirm the drop to `nobody` after the `NoNewPrivileges=` fix ([11 §11.8](11-installation-and-operations.md)) | Phase 7 |
| Integrity | dpkg integrity on a real Debian or Ubuntu system | Phase 3 |
| Integrity | Reconcile cost on hosts other than the development host | Phase 3 |
| Detection | Persistence atomics (ADR 0007) and curated atomics (`expect_phase4`) in a VM | Phases 3, 4, 6 |
| Detection | False-positive rates over days of normal use | Phases 4, 6 |
| Detection | `atala detect` cost with a week of events | Phase 4 |
| Notifications | GNOME, KDE, dunst, mako; notification volume over a day | Phase 5 |
| Privacy | Review of `atala diagnostics` output by a second person | Phase 5 |
| Performance | 30-minute idle protocol on a real desktop, sensor and collector together | Phase 6 |
| Security | Long coverage-guided fuzz runs (hours) on the IPC protocol and rule parsers; the fuzzer exists since [ADR 0013](adr/0013-appsec-baseline.md), with short runs only | Phase 6 |
| Install | Package installed with pacman on clean systems; real root install and uninstall on a test machine | Phase 7 |
| Install | Lingering and multi-user behaviour | Phase 7 |

deb and rpm packages and other distributions belong to the
[distribution and kernel compatibility](#candidate-distribution-and-kernel-compatibility)
candidate, not to M1.

The phases below are kept as they were written when each one closed.

### Phase 0 — Repository foundation [Implemented]

- Repository structure, documentation, ADRs 0001–0004.
- Host discovery and kernel/eBPF/virtualization/dependency checks.
- Development automation: build, format, lint, tests, repository checks.
- Testing conventions, evidence (metadata, manifests, diagnostics),
  benchmarking tooling, reporting.
- Disposable VM tooling.
- `atala version | status | help`.

Exit criteria: see the Phase 0 acceptance criteria in the project brief;
validation status is in the Phase 0 implementation report.

### Phase 1 — Read-only inventory [Implemented]

- Process, user/group, systemd service, installed package and network state
  inventory, each with explicit coverage (complete / partial / unavailable).
- Security-sensitive file metadata and SHA-256.
- Initial baseline (first snapshot; `--baseline` replaces it).
- SQLite persistence (ADR 0004), retention and size cap.
- Configuration loading and validation (`atala config validate`).
- CLI: `atala inventory [SOURCE...|snapshot|snapshots]`, `atala health`.
- Decision: no daemon in Phase 1 (ADR 0005).

Not in Phase 1 (deliberately): baseline comparison/diff (Phase 3–4;
persistence locations are compared in Phase 3), periodic collection
(Phase 3: `atala reconcile --watch`), Flatpak/Snap packages, NSS accounts beyond
`/etc/passwd`, Unix domain sockets.

### Phase 2 — Runtime event collection [Implemented]

Design: [ADR 0006](adr/0006-sensor-design.md).

- `atala-sensor` with kernel capability discovery (`probe`, file-based,
  validated as root in a KVM guest).
- eBPF tracepoint programs in Rust (aya-ebpf), offsets from tracefs (no
  CO-RE, no BTF requirement).
- Process exec and exit events; parent-child relationships from fork
  records with a `/proc` fallback.
- Selected network events: TCP connect attempts and listens.
- Normalized, versioned event schema (`atala.event/v1`).
- Bounded transport over a Unix socket with peer-credential checks and
  64 KiB frames (ADR 0003); drop accounting at four stages.
- Unprivileged collector and event storage (schema v2, retention, size cap).
- CLI: `atala events`, `atala events collect`, `atala events sessions`;
  `status` and `health` report sensor support and sessions.
- KVM test harness (`make test-sensor-vm`).

Validated: `make test-sensor-vm` run mode passed on kernel 6.12 (2026-12-06).
Still open: other kernels (5.15, 6.1), a ring-buffer overflow test, and the
Rust-vs-C comparison from ADR 0002 (not done).

### Phase 3 — Persistence and integrity monitoring [Implemented]

Design: [ADR 0008](adr/0008-persistence-integrity-monitoring.md).

- `atala reconcile`: scan of a fixed catalogue of persistence locations and
  comparison with the stored state.
  - Covered: systemd system and user units, enablement links, drop-ins and
    generators; XDG autostart; shell startup files; cron and at; SSH
    `authorized_keys` (by key fingerprint) and `rc`; security-sensitive
    configuration plus `inventory.sensitive_paths`.
  - Locations that cannot be read are reported as not observable, never
    as emptied.
- Executable integrity against the package database (pacman SHA-256, dpkg
  MD5; rpm reported as unsupported), with a digest cache.
- Periodic reconciliation: `atala reconcile --watch` (foreground; no
  daemon, ADR 0005).
- Change log and latest state in storage schema v3; `atala changes`,
  `atala integrity`; `status` and `health` report the last reconciliation
  and the package database.

Validated: unit and end-to-end tests with fixtures, and two reconciliations
on one Manjaro host (pacman, 3,824 executables). Still open: dpkg on a real
system, the persistence atomics from ADR 0007 in a VM, and reconcile cost
on other hosts.

### Phase 4 — Detection engine [Implemented]

See [ADR 0009](adr/0009-detection-engine.md) and
[07-detection-strategy.md](07-detection-strategy.md).

- Declarative TOML rule format with load-time validation (unknown keys and
  fields rejected); 29 built-in rules in [rules/](../rules/README.md), each
  with fixtures that must and must not match.
- Facts from runtime events (with process lineage and integrity verdicts),
  persistence and integrity changes, and the newest inventory snapshot
  compared with the baseline.
- Correlation of two signals within a time window, optionally ordered and
  joined on fields (3 correlation rules).
- Explainable score: base, package activity, allowlist, correlation bonus;
  severity bands from the score.
- Deduplicated alerts with evidence references; `atala detect`,
  `atala alerts [show ID]`, `atala rules [list|show ID|test]`; detection
  after every `atala reconcile`.
- Storage schema v4 (cursors, runs, signals, alerts, package activity per
  reconciliation).

Validated: rule fixtures, unit tests on a real database (incremental runs,
deduplication, lineage across runs, concurrent-run refusal, v3 → v4
migration), and an end-to-end CLI test with a throwaway home. Still open:
the curated atomics in a VM (`expect_phase4`), false-positive rates over
days of normal use, and `atala detect` cost with a week of events.

### Phase 5 — CLI and notifications [Implemented]

See [ADR 0010](adr/0010-cli-inspection-notifications.md).

- **Event and alert inspection.**
  - `atala events` shows ids.
  - `atala events show ID` gives the program, parent program, the
    program's other events, the programs it started, and the alerts citing
    the event.
  - `atala alerts --rule ID|PREFIX* --since DURATION`.
- **Rule management.**
  - `atala rules` lists every rule with its state.
  - `atala rules disable ID [--reason TEXT]` and `atala rules enable ID`
    record the change in Atala's own database (schema v5), not the
    configuration file. `detection.disabled_rules` still applies.
- **Diagnostics.** `atala diagnostics [--json]`, with home paths shown as
  `~` and no hostname, user names or record contents.
- **Notifications.** Optional desktop notifications for new alerts, through a
  minimal D-Bus client (no new dependencies). Off by default.
  `atala notifications [test]`, and a `notifications` health check.

Validated with:
- unit tests (D-Bus marshalling, a fake bus, rule overrides, event context,
  v4 → v5 migration, alert filters);
- an end-to-end CLI test with a throwaway home and a synthetic sensor;
- one `Notify` call through a private `dbus-daemon`, decoded by
  `dbus-monitor` and accepted by `xfce4-notifyd`.

Still open: other desktops (GNOME, KDE, dunst, mako), a review of the
diagnostics output by a second person, and notification volume over a day
of use.

### Phase 6 — Security and performance validation [Implemented]

See [ADR 0011](adr/0011-security-performance-validation.md).

- **Privilege review.**
  - [04-security-model.md](04-security-model.md) §4.5.1 records what each
    binary may do.
  - `security-checks.sh` (`make test-security`, part of `make test`) fails
    on unreviewed process spawning, signals, privilege changes, file writes,
    network code, `unsafe`, or eBPF program types and helpers.
- **IPC security tests** over real sockets:
  - malformed messages mid-session, bad hellos, pseudo-random byte
    streams, a stalled sensor;
  - exact event accounting under a flood and at the storage cap.
- **Event loss under synthetic load.**
  - `test-sensor-vm.sh --mode storm` floods a KVM guest with execs, using
    the default and the smallest buffers.
  - `measure-ingest.sh` drives the collector with `atala-loadgen` (Rust)
    at several rates.
  - Every kernel record and every event is either delivered or counted as
    dropped.
- **Resource measurements** against
  [06-performance-requirements.md](06-performance-requirements.md) (§6.4):
  - idle sensor 0.17 % CPU and 18 MB; idle collector 0.05 % CPU and 7 MB;
  - binaries 3.6 MB;
  - the collector keeps up with 10,000 events/s without drops.
- **Detection quality** on seven benign scenarios
  ([07-detection-strategy.md](07-detection-strategy.md) §7.7):
  - 26 known alerts, each with a reason;
  - found and fixed a memfd-name evasion of `process.exec-from-memory`.
- **Compatibility:** probe, run and storm modes pass on kernel 6.12 only.

Validated: unit tests, automation tests, the security, quality and
performance suites, and storm mode in a KVM guest (kernel 6.12.117).

Still open:

- the 30-minute idle protocol on a real desktop, with sensor and collector
  together;
- kernels 5.15, 6.1 and 6.6, and other distributions;
- long coverage-guided fuzz runs (the fuzzer was set up later, in
  [ADR 0013](adr/0013-appsec-baseline.md));
- false-positive rates over days of use, and the curated atomics in a VM.

### Phase 7 — Stable personal deployment [Implemented]

Design: [ADR 0012](adr/0012-per-user-deployment.md). Guide:
[11-installation-and-operations.md](11-installation-and-operations.md).

- **Native installation.**
  - `deployments/install.sh` handles install, uninstall and status. It
    supports `--prefix`, `--destdir`, `--dry-run` and an install manifest.
  - `deployments/arch/PKGBUILD` builds an Arch/Manjaro package from the
    checkout (`make package-arch`).
- **systemd integration with hardening**, per user:
  - `atala-sensor@<UID>.service`, a system unit that runs as root with five
    capabilities and then drops to `nobody`; its exposure score is 2.0;
  - the user units `atala-collector.service`, `atala-reconcile.service` and
    `atala-snapshot.timer`, with seccomp-based hardening; their exposure
    score is 5.9.

  The planned daemon `atalad` was withdrawn.
- **Configuration management:** `atala config init [--force]`,
  `config path` and `config show`, next to `config validate`. Every unit
  runs `config validate` before it starts.
- **Installation and uninstall procedures:** docs/11 §11.3 to §11.6. The
  uninstaller removes only the files in the manifest, and keeps
  `sensor.env` and users' data unless `--purge-data --yes` is given.
- **Recovery documentation:** docs/11 §11.7 covers invalid configuration,
  socket conflicts, sensor restart loops, unsupported kernels, unsafe
  permissions, a corrupt database, downgrades and quick disable.

Validated:

- `check-units.sh`, in the `security` suite:
  - `systemd-analyze verify` passes on all five unit files;
  - exposure scores are within their thresholds;
  - the capability and hardening policy holds;
  - the user units' commands run under their own hardening in transient
    units, and 500 of 500 synthetic events are stored;
- staged installs, reinstalls and uninstalls, and `--dry-run`;
- `makepkg` builds and checks the package, 1.5 MB, with the eBPF object
  embedded.

Still open:

- the sensor unit started by systemd in a booted guest;
- installing the package with pacman on clean systems;
- a real root install and uninstall on a test machine;
- lingering and multi-user behaviour;
- deb and rpm packages.

## 10.4 Candidate milestones

These are **[Proposed]**: nothing here is scheduled, and any of them may
change or be rejected by its ADR. Help shaping them is welcome
([CONTRIBUTING.md](../CONTRIBUTING.md#roadmap-and-milestones)).

### Candidate: Distribution and kernel compatibility

- **Goal.** Atala installs and is validated on the planned test
  distributions in
  [compatibility/distribution-matrix.md](compatibility/distribution-matrix.md)
  and the LTS kernels in
  [compatibility/kernel-matrix.md](compatibility/kernel-matrix.md).
- **Scope.**
  - Debian stable and Ubuntu LTS: dpkg integrity on real systems,
    a deb package, AppArmor interaction with the sensor unit.
  - Fedora and openSUSE: rpm integrity (today reported as unsupported),
    an rpm package, SELinux enforcing with the sensor unit.
  - Kernels 5.15, 6.1 and 6.6: probe, run and storm modes, each recorded in
    the kernel matrix with its evidence level.
  - `deployments/install.sh` and the README prerequisites per distribution.
- **Non-goals.** Non-systemd init systems; architectures other than x86_64
  (a separate candidate if wanted).
- **Principles touched.** Least privilege (the sensor unit under SELinux
  and AppArmor policies), no false claims (one matrix row per real run).
- **Open questions.** Which distributions are tier 1 (tested in CI or a VM
  on every release) and which are community-supported? Does rpm integrity
  use `rpm -V` output or read the rpm database directly?
- **Good for contributors.** Each distribution can have its own owner who
  runs the VM tests and keeps its matrix rows current.

### Candidate: Terminal UI

- **Goal.** A read-only terminal UI to browse alerts, events with their
  process tree, persistence changes and rule state, without chaining CLI
  commands.
- **Scope.** List and detail views over the existing storage; filters as in
  `atala alerts --rule/--since`; rule enable and disable, which the CLI
  already offers and which only write Atala's own database.
- **Non-goals.** Any action on the system (kill, block, quarantine, delete);
  remote viewing; a web UI.
- **Principles touched.** Read-only (the TUI must offer no remediation; the
  CLI help-text test should cover it too); dependencies (a TUI crate such as
  `ratatui` needs a justification); privacy (the TUI shows nothing the CLI
  does not).
- **Open questions.** A subcommand (`atala tui`) or a separate binary that
  keeps the TUI dependencies out of `atala`? Live refresh from the
  collector, or polling the database?

### Candidate: Deception (honeypots and canaries)

- **Goal.** High-confidence alerts when something touches decoy files,
  decoy credentials (for example a fake SSH key or cloud credentials file)
  or, later, decoy network ports.
- **Conflict with policy.** Creating decoys means writing files, and a
  decoy port means opening a listening socket. Both break the read-only
  ground rule and the network-code check in `security-checks.sh`. The ADR
  must choose one of:
  1. the user creates the decoys and lists them in the configuration;
     Atala only watches them (fits the current policy);
  2. Atala creates and removes decoys itself, under an explicit amendment
     to the read-only policy;
  3. a separate, optional tool creates decoys, and Atala stays read-only.
- **Scope (if accepted).** A decoy catalogue in the configuration; file
  access events for those paths only; rules with a high base score; tests
  with benign access in a VM.
- **Non-goals.** Interacting with an attacker, tarpitting, collecting
  attacker data beyond the access event.
- **Principles touched.** Read-only, least privilege (file access events
  need a new eBPF program type, reviewed under ADR 0011), privacy (decoy
  access must not turn into general file-access monitoring).
- **Open questions.** Which kernel hook gives file opens on a fixed path
  set at low cost (tracepoint, fentry, or BPF LSM)? How are decoys kept out
  of backups and file indexers?

## 10.5 Template for a new candidate milestone

```markdown
### Candidate: <name>

- **Goal.** One sentence a user would understand.
- **Scope.** What it delivers, as a list.
- **Non-goals.** What it will not do.
- **Principles touched.** Read-only, privacy, least privilege, no false
  claims: which ones, and how they stay true.
- **Open questions.** What the ADR must answer.
- **Good for contributors.** Parts someone can own (optional).
```

## 10.6 CLI direction

| Command | Phase (milestone) | Status |
|---|---|---|
| `atala version` | 0 (M1) | [Implemented] |
| `atala status` | 0 (M1) | [Implemented] (reports monitoring, persistence and detection state) |
| `atala health` | 1 (M1) | [Implemented] |
| `atala inventory` (+ `snapshot`, `snapshots`) | 1 (M1) | [Implemented] |
| `atala config validate` | 1 (M1) | [Implemented] |
| `atala config init [--force]`, `config path`, `config show` | 7 (M1) | [Implemented] |
| `atala events` (+ `collect`, `sessions`) | 2 (M1) | [Implemented] |
| `atala reconcile` (+ `--watch`), `atala changes`, `atala integrity` | 3 (M1) | [Implemented] |
| `atala detect` | 4 (M1) | [Implemented] |
| `atala alerts [--severity S] [--limit N]`, `atala alerts show <id>` | 4 (M1) | [Implemented] |
| `atala rules [list]`, `rules show <id>`, `rules test` | 4 (M1) | [Implemented] |
| `atala events show <id>`, `atala alerts --rule/--since` | 5 (M1) | [Implemented] |
| `atala rules disable <id>`, `rules enable <id>` | 5 (M1) | [Implemented] |
| `atala notifications [status]`, `notifications test` | 5 (M1) | [Implemented] |
| `atala diagnostics` | 5 (M1) | [Implemented] |

No command will kill, block, quarantine, delete or otherwise remediate. The
CLI unit tests assert that the help text advertises no such command.
