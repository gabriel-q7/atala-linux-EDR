# 2. Requirements

Requirement IDs are stable and referenced by tests and ADRs. The **Phase**
column is the roadmap phase expected to satisfy the requirement. Functional
requirements are **[Planned]** unless marked **[Implemented]**.

## 2.1 Functional requirements

### Inventory (Phase 1)

| ID | Requirement | Phase |
|---|---|---|
| FR-INV-1 | List running processes with PID, PPID, UID, executable path and start time. Command-line arguments are excluded by default. || 1 — **[Implemented]** |
| FR-INV-2 | List local users and groups from the account databases (no password hashes). || 1 — **[Implemented]** |
| FR-INV-3 | List system and user systemd units, their state and unit file paths. || 1 — **[Implemented]** |
| FR-INV-4 | List installed packages through the distribution package manager database, where supported. || 1 — **[Implemented]** |
| FR-INV-5 | List listening sockets and established connections (addresses, ports, owning process). || 1 — **[Implemented]** |
| FR-INV-6 | Record metadata (owner, mode, size, mtime, hash) of a configured list of security-sensitive files. || 1 — **[Implemented]** |
| FR-INV-7 | Store an initial baseline of inventory data. || 1 — **[Implemented]** |

### Runtime events (Phase 2)

| ID | Requirement | Phase |
|---|---|---|
| FR-EVT-1 | Observe process execution and termination through eBPF. | 2 — **[Implemented]** (VM test, kernel 6.12) |
| FR-EVT-2 | Maintain parent-child process relationships. | 2 — **[Implemented]** (fork records + `/proc` fallback; VM test, kernel 6.12) |
| FR-EVT-3 | Observe selected network events (e.g. outbound connect, listen). | 2 — **[Implemented]** (TCP connect attempts, listen; connect verified in VM, listen unit-tested only) |
| FR-EVT-4 | Normalize observations into a versioned event schema. | 2 — **[Implemented]** (`atala.event/v1`) |
| FR-EVT-5 | Report dropped or lost events with counters visible in the CLI. | 2 — **[Implemented]** (`atala events sessions`; ring-buffer counter read in VM, overflow not yet provoked) |
| FR-EVT-6 | Discover kernel capabilities at start and report unavailable event sources. | 2 — **[Implemented]** (`atala-sensor probe`, `atala health`; validated as root in a KVM guest) |

### Persistence and integrity (Phase 3)

| ID | Requirement | Phase |
|---|---|---|
| FR-PER-1 | Detect creation or modification of systemd units (system and user). | 3 — **[Implemented]** (units, `*.wants/` links, drop-ins, generators; by periodic scan) |
| FR-PER-2 | Detect changes to XDG autostart entries, shell profiles and cron/timers. | 3 — **[Implemented]** (timers are systemd units; `/var/spool/cron` needs root) |
| FR-PER-3 | Detect changes to `~/.ssh/authorized_keys` and SSH daemon configuration. | 3 — **[Implemented]** (keys by fingerprint; `sshd_config` and `sshd_config.d`) |
| FR-PER-4 | Detect changes to configured security-sensitive files. | 3 — **[Implemented]** (built-in list plus `inventory.sensitive_paths`) |
| FR-PER-5 | Verify integrity of configured executables against the baseline. | 3 — **[Implemented]** (against package records: pacman SHA-256, dpkg MD5; unowned files against the previous scan; rpm unsupported) |
| FR-PER-6 | Periodically reconcile state to catch changes missed by events. | 3 — **[Implemented]** (`atala reconcile --watch`, foreground) |

### Detection and alerts (Phases 4–5)

| ID | Requirement | Phase |
|---|---|---|
| FR-DET-1 | Evaluate deterministic, declarative rules against events and inventory. | 4 — **[Implemented]** (TOML rules in `rules/`; events, changes, baseline facts; on demand and after `reconcile`) |
| FR-DET-2 | Correlate related events (e.g. download → execute → persist). | 4 — **[Implemented]** (pairs of signals in a time window, optional order and field join; no file-write events, so a download cannot be linked to its exec) |
| FR-DET-3 | Compare against the baseline to flag new or changed items. | 4 — **[Implemented]** (newest snapshot vs. baseline snapshot; persistence vs. the adopted reference state) |
| FR-DET-4 | Produce an explainable risk score listing contributing factors. | 4 — **[Implemented]** (base, package activity, allowlist, correlation bonus; every term stored with its reason) |
| FR-ALR-1 | Every alert names the rule, the evidence events and the reason. | 4 — **[Implemented]** (rule text, evidence references, score terms, benign causes) |
| FR-ALR-2 | Alerts are viewable in the CLI (`atala alerts`, `atala alerts show <id>`). | 5 — **[Implemented]** early, in Phase 4 |
| FR-ALR-3 | Desktop notifications via D-Bus: high alerts always (can be turned off), other severities optional and disabled by default. | 5 — **[Implemented]** (new high alerts by default, others at or above `alerts.notify_min_severity` when enabled; high alerts again when their count grows; most severe first, at most 5 per run; failures retried; ADR 0010 amendment 2026-12-12) |

### CLI

| ID | Requirement | Phase |
|---|---|---|
| FR-CLI-1 | `atala version` and `atala status`. | 0 — **[Implemented]** |
| FR-CLI-2 | `atala health`, `inventory`, `config validate`. | 1 — **[Implemented]** |
| FR-CLI-3 | `atala events` (+ `collect`, `sessions`). | 2 — **[Implemented]** |
| FR-CLI-4 | `atala alerts`, `alerts show <id>`, `rules list`. | 4 — **[Implemented]** (plus `detect`, `rules show`, `rules test`); Phase 5 adds `events show <id>`, `alerts --rule/--since`, `rules disable/enable` |
| FR-CLI-5 | `atala diagnostics`. | 5 — **[Implemented]** (home paths shown as `~`; no hostname, user names or record contents) |
| FR-CLI-6 | No CLI command may imply or perform remediation. | all — **[Implemented]** (unit test) |

## 2.2 Non-functional requirements

| ID | Requirement | Status |
|---|---|---|
| NFR-SEC-1 | Read-only: no process termination, file modification, permission, account, service or firewall changes. | Policy; enforced by review and tests |
| NFR-SEC-2 | Only the sensor process holds eBPF-related capabilities (`CAP_BPF`, `CAP_PERFMON`; others only if a kernel requires them). | [Implemented] in design: the sensor drops to `nobody` after attach; the collector and CLI run unprivileged. Privilege drop verified in the VM test |
| NFR-SEC-3 | IPC uses Unix domain sockets with peer-credential checks and a maximum message size. | [Implemented] for the sensor socket (ADR 0003, 0006; tests for wrong UID, oversized and malformed frames; Phase 6 hostile-input tests, ADR 0011) |
| NFR-SEC-4 | Event data is never interpreted as a command or passed to a shell. | Policy; `security-checks.sh` fails on any spawn site, shell or non-literal helper program outside the reviewed one (Phase 6) |
| NFR-SEC-5 | No network-facing API. | Policy; `security-checks.sh` fails on TCP/UDP sockets or network crates (Phase 6) |
| NFR-PRV-1 | Default configuration excludes command-line arguments, environment variables, process memory and file contents. | [Implemented] for inventory and events (exec events carry only the executable path); enabling them is rejected by config validation (tested) |
| NFR-PRV-2 | No telemetry, no automatic upload. | Policy |
| NFR-PRV-3 | Data retention is bounded and configurable. | [Implemented] for snapshots (`snapshots_keep`), events (`events_days`), changes (`changes_days`) and alerts (`alerts_days`; signals 7 days), under `max_database_mb` |
| NFR-PERF-1 | Idle CPU below 1% of one core (target). | Short runs within target (sensor in a VM, collector on the host; docs/06 §6.4); the 30-minute protocol is not yet run |
| NFR-PERF-2 | Idle memory 50–100 MB total (target). | Short runs within target (docs/06 §6.4) |
| NFR-PERF-3 | Installation footprint below 500 MB (target). | Binaries measured (docs/06 §6.4); 7 days of data not measured |
| NFR-PERF-4 | All queues bounded, with explicit backpressure and drop accounting. | [Implemented]; exec storm in a VM and collector floods account for every record and event (Phase 6, ADR 0011) |
| NFR-REL-1 | Missing kernel features degrade gracefully and are reported, never silently ignored. | [Implemented] for inventory sources (per-source coverage) and sensor sources (disabled with a reason) |
| NFR-REL-2 | Configuration is validated before use; invalid config fails fast. | [Implemented] |
| NFR-OPS-1 | Structured logging; quiet by default in the background. | [Planned] |
| NFR-OPS-2 | Builds are reproducible where practical; dependencies are locked (`Cargo.lock`). | [Implemented] (lockfile) |
| NFR-QA-1 | Every test and benchmark run can produce a timestamped evidence directory with a SHA-256 manifest. | [Implemented] |
| NFR-QA-2 | Automation scripts are idempotent where possible, support `--help`, and `--dry-run` when they change state. | [Implemented] |

## 2.3 Constraints

- Linux only. x86_64 first; aarch64 is a later goal.
- No microservices; at most three binaries (CLI, unprivileged daemon,
  privileged sensor) [Proposed].
- No container may be treated as a security boundary for risky tests; use VMs.
- English for all project artifacts.
