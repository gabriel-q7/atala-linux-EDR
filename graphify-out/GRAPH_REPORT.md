# Graph Report - atala-linux-EDR  (2026-12-06)

## Corpus Check
- 99 files · ~62,153 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 7 file(s) not represented in the graph (top: .toml 4, (none) 3)

## Summary
- 1258 nodes · 2355 edges · 82 communities (72 shown, 10 thin omitted)
- Extraction: 97% EXTRACTED · 3% INFERRED · 0% AMBIGUOUS · INFERRED: 62 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `82a63b4c`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- HostPaths
- config.rs
- frame.rs
- common/src/lib.rs
- run.rs
- test-automation.sh
- services.rs
- lib.sh
- files.rs
- ebpf/src/main.rs
- mod.rs
- collector.rs
- storage.rs
- platform.rs
- event_store.rs
- kernel.rs
- Atala Linux Security Review Report
- StorageError
- raw.rs
- fake_sensor.py
- network.rs
- serve
- tracefs.rs
- packages.rs
- health.rs
- rust/src/main.rs
- 08-testing-strategy.md
- normalize.rs
- internal/src/lib.rs
- sample
- Source
- 4. Security Model
- 7. Detection Strategy
- test-sensor-vm.sh
- 2.1 Functional requirements
- 10. Development Roadmap
- KernelCapabilities
- ADR 0004: Storage engine
- [Unreleased]
- compatibility/README.md
- Contributing to Atala Linux
- sensor/
- ADR 0001: Implementation language strategy
- ADR 0002: eBPF framework
- ADR 0005: On-demand inventory without a daemon (Phase 1)
- ADR 0006: Sensor design for Phase 2
- ADR 0007: Atomic Red Team as a source of test scenarios
- measure-process.sh
- test-vm.sh
- 3. System Architecture
- 6. Performance Requirements
- Coverage
- devtools.sh
- 1. Project Overview
- 5. Linux Compatibility
- Atala Linux
- run-tests.sh
- 9. Privacy Policy
- ExeStatus
- atala-protocol
- check-repo.sh
- check-ebpf.sh
- discover-host.sh
- automation/
- aggregate-results.sh
- internal/ — `atala-core`
- Architecture Decision Records
- measure-footprint.sh
- collect-diagnostics.sh
- generate-manifest.sh
- check-virtualization.sh
- generate-report.sh
- build.sh
- build-sensor.sh
- format.sh
- lint.sh
- validate-env.sh
- collect-system-info.sh
- check-dependencies.sh
- panic

## God Nodes (most connected - your core abstractions)
1. `HostPaths` - 56 edges
2. `StorageError` - 34 edges
3. `Source` - 25 edges
4. `Store` - 24 edges
5. `Event` - 22 edges
6. `SourceReport` - 22 edges
7. `Config` - 20 edges
8. `Command` - 18 edges
9. `run()` - 18 edges
10. `collect()` - 17 edges

## Surprising Connections (you probably didn't know these)
- `Risks` --references--> `connect()`  [INFERRED]
  adr/0003-local-ipc.md → tests/integration/fake_sensor.py
- `load()` --references--> `LiveFormats`  [INFERRED]
  sensor/rust/src/run.rs → internal/protocol/src/kernel.rs
- `Command` --references--> `Source`  [EXTRACTED]
  cmd/atala/src/cli.rs → internal/src/inventory/mod.rs
- `section()` --references--> `Source`  [EXTRACTED]
  cmd/atala/src/commands.rs → internal/src/inventory/mod.rs
- `section()` --references--> `SourceReport`  [EXTRACTED]
  cmd/atala/src/commands.rs → internal/src/inventory/mod.rs

## Import Cycles
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/network.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/packages.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/processes.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/services.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/accounts.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/accounts.rs`
- 2-file cycle: `internal/src/inventory/files.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/files.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 4-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/config.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 4-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/accounts.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 4-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/files.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 4-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/network.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 4-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/packages.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 4-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/processes.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 4-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/services.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`

## Communities (82 total, 10 thin omitted)

### Community 0 - "HostPaths"
Cohesion: 0.06
Nodes (67): basic_commands(), cmd(), Command, ConfigValidate, Events, EventsCollect, EventsSessions, Health (+59 more)

### Community 1 - "config.rs"
Cohesion: 0.05
Nodes (44): Alerts, check_range(), Collector, Config, ConfigError, Invalid, Io, Parse (+36 more)

### Community 2 - "frame.rs"
Cohesion: 0.05
Nodes (41): detail_formats_sockets(), EVENT_SCHEMA, EventData, NetConnect, NetListen, ProcessExec, ProcessExit, exec_event() (+33 more)

### Community 3 - "common/src/lib.rs"
Cohesion: 0.04
Nodes (54): AF_INET, AF_INET6, AUX, BOOT_NS, CLOSE, COMM, COMM_LEN, DADDR (+46 more)

### Community 4 - "run.rs"
Cohesion: 0.08
Nodes (23): args(), clock_offset(), connect(), connect_refuses_unexpected_peer_uid(), drop_privileges(), failed(), IDLE_SLEEP, LINEAGE_CAPACITY (+15 more)

### Community 5 - "test-automation.sh"
Cohesion: 0.06
Nodes (18): atala(), ATALA_QUIET, ATALA_RESULTS_DIR, ATALA_VM_DIR, have(), LC_ALL, test-automation.sh script, skip() (+10 more)

### Community 6 - "services.rs"
Cohesion: 0.10
Nodes (28): collect(), collect_scope(), fixture_is_reported_unavailable(), merge(), merge_combines_states_and_paths(), parse_unit_files(), parse_units(), parses_systemctl_outputs_and_ignores_irrelevant_units() (+20 more)

### Community 7 - "lib.sh"
Cohesion: 0.09
Nodes (23): die(), EXIT_FAILURE, EXIT_MISSING_DEP, EXIT_OK, EXIT_UNSUPPORTED, EXIT_USAGE, have(), json_kv() (+15 more)

### Community 8 - "files.rs"
Cohesion: 0.09
Nodes (22): cfg(), collect(), file_type_name(), FileRecord, FileStatus, Error, Missing, PermissionDenied (+14 more)

### Community 9 - "ebpf/src/main.rs"
Cohesion: 0.14
Nodes (18): RawEvent, atala_exec(), atala_exit(), atala_fork(), atala_inet_state(), cfg(), CONFIG, count_drop() (+10 more)

### Community 10 - "mod.rs"
Cohesion: 0.15
Nodes (20): collect_groups(), collect_users(), Group, group_members_are_split(), is_skippable(), NSS_NOTE, parse_group(), parse_passwd() (+12 more)

### Community 11 - "collector.rs"
Cohesion: 0.14
Nodes (21): Event, ACCEPT_POLL, collect(), frame_reason(), full_queue_drops_and_counts(), hello(), HELLO_TIMEOUT, invalid_events_are_counted_not_stored() (+13 more)

### Community 12 - "storage.rs"
Cohesion: 0.11
Nodes (14): TempDir, Baseline, IfMissing, Replace, creates_private_files_and_first_snapshot_is_baseline(), DB_FILE, fixture_inventory(), prune_keeps_baseline_and_newest() (+6 more)

### Community 13 - "platform.rs"
Cohesion: 0.12
Nodes (20): collect(), collects_from_fixture_without_command_lines(), hidepid_makes_coverage_partial(), parse_stat(), parse_status_uid(), parses_real_uid(), parses_stat_with_hostile_names(), stat_line() (+12 more)

### Community 14 - "event_store.rs"
Cohesion: 0.14
Nodes (12): SensorStats, Summary, DEFAULT_EVENT_LIMIT, events_round_trip_filter_and_limit(), full_database_refuses_events(), SessionCounters, SessionInfo, sessions_record_counters_and_prune() (+4 more)

### Community 15 - "kernel.rs"
Cohesion: 0.13
Nodes (21): CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN, Capabilities, Fixture, Formats, layout_mismatch_disables_source(), LiveFormats (+13 more)

### Community 16 - "Atala Linux Security Review Report"
Cohesion: 0.08
Nodes (21): Generating reports, reports/, Atala Linux Benchmark Report, Interpretation and limitations, Measurements vs. targets, Protocol, Repetitions, 1. Summary (+13 more)

### Community 17 - "StorageError"
Cohesion: 0.16
Nodes (10): io_err(), StorageError, Full, Insecure, Io, Schema, Serialize, Sqlite (+2 more)

### Community 18 - "raw.rs"
Cohesion: 0.16
Nodes (15): addr_at(), comm_stops_at_nul_even_without_terminator(), decode(), DecodeError, BadPathLen, Short, UnknownKind, encode() (+7 more)

### Community 19 - "fake_sensor.py"
Cohesion: 0.15
Nodes (11): ADR 0003: Local IPC mechanism, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required (+3 more)

### Community 20 - "network.rs"
Cohesion: 0.19
Nodes (13): collect(), decode_address(), decodes_ipv4_and_ipv6_addresses(), HEADER, no_tables_is_unavailable(), parse_table(), parses_tcp_table(), resolves_owner_from_fd_links() (+5 more)

### Community 21 - "serve"
Cohesion: 0.19
Nodes (12): bind(), CollectorError, Setup, Storage, prune(), refuses_foreign_files_and_shared_dirs(), run(), serve() (+4 more)

### Community 23 - "tracefs.rs"
Cohesion: 0.19
Nodes (13): EXEC_FORMAT, Field, Format, format_path(), garbage_is_ignored(), INET_FORMAT, locate(), Location (+5 more)

### Community 24 - "packages.rs"
Cohesion: 0.22
Nodes (15): collect(), collect_dpkg(), collect_pacman(), collect_rpm(), collects_pacman_fixture_and_reports_bad_entries(), detect_managers(), DPKG_STATUS, no_database_is_unavailable() (+7 more)

### Community 25 - "health.rs"
Cohesion: 0.27
Nodes (13): Check, check(), CheckStatus, Degraded, Error, Ok, Unavailable, HealthReport (+5 more)

### Community 26 - "rust/src/main.rs"
Cohesion: 0.18
Nodes (10): EXIT_FAILURE, EXIT_UNSUPPORTED, EXIT_USAGE, main(), probe(), probe_plan(), probe_rendering_lists_blockers(), render_probe() (+2 more)

### Community 27 - "08-testing-strategy.md"
Cohesion: 0.14
Nodes (11): 8.1 Test levels, 8.2 Isolation rules, 8.3 VM workflow [Implemented: tooling], 8.4 Evidence conventions [Implemented], 8.5 Writing tests, 8. Testing Strategy, results/, Conventions (+3 more)

### Community 28 - "normalize.rs"
Cohesion: 0.16
Nodes (7): ParentSource, Fork, Procfs, Unknown, Process, addr(), net_data()

### Community 29 - "internal/src/lib.rs"
Cohesion: 0.16
Nodes (5): COUNTER, VERSION, civil_from_days(), formats_known_instants(), rfc3339_utc()

### Community 30 - "sample"
Cohesion: 0.27
Nodes (7): fork_then_exec_then_exit_tracks_parent(), lineage_table_is_bounded(), network_transitions(), Normalizer, procfs_fallback_parses_stat_with_parens(), unknown_parent_without_procfs(), sample()

### Community 31 - "Source"
Cohesion: 0.18
Nodes (9): Source, .ALL, Files, Groups, Packages, Processes, Services, Sockets (+1 more)

### Community 32 - "4. Security Model"
Cohesion: 0.18
Nodes (11): 4.1 Security goals, 4.2 Non-goals and honest limits, 4.3 Threat model (summary), 4.4 Privilege separation [Proposed], 4.5 Permitted privileged operations, 4.6 IPC security [Proposed], 4.7 Handling untrusted data, 4.8 Automation safety [Implemented] (+3 more)

### Community 33 - "7. Detection Strategy"
Cohesion: 0.18
Nodes (9): 7.1 Philosophy, 7.2 Signal sources, 7.3 Rule model (direction), 7.4 Risk scoring (direction), 7.5 Known limitations, 7.6 Evaluation [Planned, Phase 6], 7. Detection Strategy, Requirements for every rule (+1 more)

### Community 34 - "test-sensor-vm.sh"
Cohesion: 0.27
Nodes (4): check(), copy_with_libs(), test-sensor-vm.sh script, usage()

### Community 35 - "2.1 Functional requirements"
Cohesion: 0.20
Nodes (9): 2.1 Functional requirements, 2.2 Non-functional requirements, 2.3 Constraints, 2. Requirements, CLI, Detection and alerts (Phases 4–5), Inventory (Phase 1), Persistence and integrity (Phase 3) (+1 more)

### Community 36 - "10. Development Roadmap"
Cohesion: 0.20
Nodes (10): 10. Development Roadmap, CLI direction, Phase 0 — Repository foundation [Implemented], Phase 1 — Read-only inventory [Implemented], Phase 2 — Runtime event collection [Implemented], Phase 3 — Persistence and integrity monitoring [Planned], Phase 4 — Detection engine [Planned], Phase 5 — CLI and notifications [Planned] (+2 more)

### Community 37 - "KernelCapabilities"
Cohesion: 0.24
Nodes (7): KernelCapabilities, Tracepoint, TracepointState, Available, Missing, NoTracefs, Unreadable

### Community 38 - "ADR 0004: Storage engine"
Cohesion: 0.22
Nodes (8): ADR 0004: Storage engine, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 39 - "[Unreleased]"
Cohesion: 0.22
Nodes (8): Added — Phase 0: repository foundation, Added — Phase 1: read-only inventory, Added — Phase 2: runtime event collection, Added — test scenarios, Changed, Changed — Phase 2, Changelog, [Unreleased]

### Community 40 - "compatibility/README.md"
Cohesion: 0.25
Nodes (6): Distribution Matrix, Planned test distributions, Kernel Matrix, Planned test kernels (Phase 2), compatibility/, Rules

### Community 41 - "Contributing to Atala Linux"
Cohesion: 0.22
Nodes (9): Bash, Coding conventions, Commits, Contributing to Atala Linux, Documentation, Ground rules, Reporting security issues, Rust (+1 more)

### Community 42 - "sensor/"
Cohesion: 0.22
Nodes (9): Building the eBPF object, Forbidden, Layout, License, Requirements, Running, sensor/, Testing in a VM (+1 more)

### Community 43 - "ADR 0001: Implementation language strategy"
Cohesion: 0.25
Nodes (8): ADR 0001: Implementation language strategy, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 44 - "ADR 0002: eBPF framework"
Cohesion: 0.25
Nodes (8): ADR 0002: eBPF framework, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 45 - "ADR 0005: On-demand inventory without a daemon (Phase 1)"
Cohesion: 0.25
Nodes (8): ADR 0005: On-demand inventory without a daemon (Phase 1), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 46 - "ADR 0006: Sensor design for Phase 2"
Cohesion: 0.25
Nodes (8): ADR 0006: Sensor design for Phase 2, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 47 - "ADR 0007: Atomic Red Team as a source of test scenarios"
Cohesion: 0.25
Nodes (8): ADR 0007: Atomic Red Team as a source of test scenarios, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 48 - "measure-process.sh"
Cohesion: 0.39
Nodes (7): cpu_ticks(), page_rss_kb(), measure-process.sh script, TARGET_IDLE_CPU_PERCENT, TARGET_IDLE_RSS_MAX_MB, uptime_s(), usage()

### Community 49 - "test-vm.sh"
Cohesion: 0.32
Nodes (6): require_disk(), test-vm.sh script, usage(), deployments/, systemd [Planned, Phase 7], virtualization [Implemented: tooling]

### Community 50 - "3. System Architecture"
Cohesion: 0.25
Nodes (8): 3.1 Overview, 3.2 Components, 3.3 Data flow and backpressure, 3.4 Event schema (direction), 3.5 Module map, 3.6 What exists now [Implemented], 3.7 Open questions, 3. System Architecture

### Community 51 - "6. Performance Requirements"
Cohesion: 0.25
Nodes (8): 6.1 Targets, 6.2 Design rules for staying lightweight [Proposed], 6.3 Measurement methodology [Implemented: tooling], 6.4 Reporting rules, 6. Performance Requirements, CPU and memory, Event throughput and loss [Planned, Phase 6], Footprint

### Community 52 - "Coverage"
Cohesion: 0.25
Nodes (5): Coverage, Complete, Partial, Unavailable, SourceReport<T>

### Community 53 - "devtools.sh"
Cohesion: 0.29
Nodes (4): devtools.sh script, SHELLCHECK_IMAGE, SHFMT_FLAGS, SHFMT_IMAGE

### Community 54 - "1. Project Overview"
Cohesion: 0.29
Nodes (7): 1.1 Purpose, 1.2 Scope, 1.3 Principles, 1.4 Current state (Phase 1), 1.5 Users and environment, 1.6 Naming, 1. Project Overview

### Community 55 - "5. Linux Compatibility"
Cohesion: 0.29
Nodes (7): 5.1 Strategy, 5.2 Kernel baseline [Proposed], 5.3 Feature dependencies, 5.4 Distribution concerns, 5.5 Development host findings (2026-12-06) [Implemented: discovered], 5.6 Compatibility testing, 5. Linux Compatibility

### Community 56 - "Atala Linux"
Cohesion: 0.29
Nodes (7): Atala Linux, Documentation, License, Principles, Quick start, Repository layout, What exists today

### Community 57 - "run-tests.sh"
Cohesion: 0.67
Nodes (5): record(), run_automation(), run_unit(), run-tests.sh script, usage()

### Community 58 - "9. Privacy Policy"
Cohesion: 0.33
Nodes (6): 9.1 Commitments, 9.2 Never collected by default, 9.3 Collected, 9.4 Retention, 9.5 Development automation, 9. Privacy Policy

### Community 59 - "ExeStatus"
Cohesion: 0.33
Nodes (6): ExeStatus, Available, Deleted, KernelThread, PermissionDenied, Unavailable

### Community 60 - "atala-protocol"
Cohesion: 0.40
Nodes (6): atala, atala-core, atala-protocol, atala-sensor, atala-sensor-common, atala-sensor-ebpf

### Community 61 - "check-repo.sh"
Cohesion: 0.60
Nodes (3): fail(), check-repo.sh script, usage()

### Community 62 - "check-ebpf.sh"
Cohesion: 0.70
Nodes (4): cap_has(), kconfig_value(), check-ebpf.sh script, usage()

### Community 63 - "discover-host.sh"
Cohesion: 0.70
Nodes (4): df_json(), meminfo_kb(), discover-host.sh script, usage()

### Community 64 - "automation/"
Cohesion: 0.40
Nodes (5): automation/, Conventions, Environment variables, Exit codes, Scripts

### Community 65 - "aggregate-results.sh"
Cohesion: 0.70
Nodes (4): collect(), render(), aggregate-results.sh script, usage()

### Community 66 - "internal/ — `atala-core`"
Cohesion: 0.40
Nodes (5): Implemented modules (Phases 1–2), internal/ — `atala-core`, Planned modules, `protocol/` — `atala-protocol`, Rules for every module

### Community 67 - "Architecture Decision Records"
Cohesion: 0.50
Nodes (4): Adding an ADR, Architecture Decision Records, Index, Statuses

### Community 68 - "measure-footprint.sh"
Cohesion: 0.67
Nodes (3): measure-footprint.sh script, TARGET_INSTALL_MB, usage()

### Community 69 - "collect-diagnostics.sh"
Cohesion: 0.83
Nodes (3): journal_messages(), collect-diagnostics.sh script, usage()

### Community 70 - "generate-manifest.sh"
Cohesion: 0.67
Nodes (3): MANIFEST, generate-manifest.sh script, usage()

### Community 71 - "check-virtualization.sh"
Cohesion: 0.83
Nodes (3): in_group(), check-virtualization.sh script, usage()

### Community 72 - "generate-report.sh"
Cohesion: 0.83
Nodes (3): header(), generate-report.sh script, usage()

## Knowledge Gaps
- **108 isolated node(s):** `TARGET_INSTALL_MB`, `TARGET_IDLE_CPU_PERCENT`, `TARGET_IDLE_RSS_MAX_MB`, `SHELLCHECK_IMAGE`, `SHFMT_IMAGE` (+103 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 540 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **10 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `RawEvent` connect `ebpf/src/main.rs` to `common/src/lib.rs`?**
  _High betweenness centrality (0.081) - this node is a cross-community bridge._
- **What connects `TARGET_INSTALL_MB`, `TARGET_IDLE_CPU_PERCENT`, `TARGET_IDLE_RSS_MAX_MB` to the rest of the system?**
  _108 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `HostPaths` be split into smaller, more focused modules?**
  _Cohesion score 0.05975485188968335 - nodes in this community are weakly interconnected._
- **Why does `Source` connect `Source` to `HostPaths`, `ebpf/src/main.rs`, `mod.rs`, `storage.rs`, `kernel.rs`?**
  _High betweenness centrality (0.071) - this node is a cross-community bridge._
- **Should `config.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.05027322404371585 - nodes in this community are weakly interconnected._
- **Why does `Config` connect `config.rs` to `HostPaths`, `ebpf/src/main.rs`, `mod.rs`, `storage.rs`, `kernel.rs`?**
  _High betweenness centrality (0.055) - this node is a cross-community bridge._
- **Should `frame.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.05143191116306254 - nodes in this community are weakly interconnected._