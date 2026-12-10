# 10. Development Roadmap

Atala remains **read-only throughout every phase** unless a future explicit
project decision (a new ADR) changes that policy.

Each phase ends with: passing `make check-strict`, an evidence-backed test
report, updated documentation status tags, and explicit approval before the
next phase starts.

## Phase 0 — Repository foundation [Implemented]

- Repository structure, documentation, ADRs 0001–0004.
- Host discovery and kernel/eBPF/virtualization/dependency checks.
- Development automation: build, format, lint, tests, repository checks.
- Testing conventions, evidence (metadata, manifests, diagnostics),
  benchmarking tooling, reporting.
- Disposable VM tooling.
- `atala version | status | help`.

Exit criteria: see the Phase 0 acceptance criteria in the project brief;
validation status is in the Phase 0 implementation report.

## Phase 1 — Read-only inventory [Implemented]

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

## Phase 2 — Runtime event collection [Implemented]

Design: [ADR 0006](../adr/0006-sensor-design.md).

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

## Phase 3 — Persistence and integrity monitoring [Implemented]

Design: [ADR 0008](../adr/0008-persistence-integrity-monitoring.md).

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

## Phase 4 — Detection engine [Implemented]

See [ADR 0009](../adr/0009-detection-engine.md) and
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

## Phase 5 — CLI and notifications [Implemented]

See [ADR 0010](../adr/0010-cli-inspection-notifications.md).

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

## Phase 6 — Security and performance validation [Implemented]

See [ADR 0011](../adr/0011-security-performance-validation.md).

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
- a coverage-guided fuzzer;
- false-positive rates over days of use, and the curated atomics in a VM.

## Phase 7 — Stable personal deployment [Implemented]

Design: [ADR 0012](../adr/0012-per-user-deployment.md). Guide:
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

## CLI direction

| Command | Phase | Status |
|---|---|---|
| `atala version` | 0 | [Implemented] |
| `atala status` | 0 | [Implemented] (reports monitoring, persistence and detection state) |
| `atala health` | 1 | [Implemented] |
| `atala inventory` (+ `snapshot`, `snapshots`) | 1 | [Implemented] |
| `atala config validate` | 1 | [Implemented] |
| `atala config init [--force]`, `config path`, `config show` | 7 | [Implemented] |
| `atala events` (+ `collect`, `sessions`) | 2 | [Implemented] |
| `atala reconcile` (+ `--watch`), `atala changes`, `atala integrity` | 3 | [Implemented] |
| `atala detect` | 4 | [Implemented] |
| `atala alerts [--severity S] [--limit N]`, `atala alerts show <id>` | 4 | [Implemented] |
| `atala rules [list]`, `rules show <id>`, `rules test` | 4 | [Implemented] |
| `atala events show <id>`, `atala alerts --rule/--since` | 5 | [Implemented] |
| `atala rules disable <id>`, `rules enable <id>` | 5 | [Implemented] |
| `atala notifications [status]`, `notifications test` | 5 | [Implemented] |
| `atala diagnostics` | 5 | [Implemented] |

No command will kill, block, quarantine, delete or otherwise remediate. The
CLI unit tests assert that the help text advertises no such command.
