# Graph Report - atala-linux-EDR  (2026-12-06)

## Corpus Check
- 109 files · ~76,086 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 7 file(s) not represented in the graph (top: .toml 4, (none) 3)

## Summary
- 1493 nodes · 3023 edges · 110 communities (97 shown, 13 thin omitted)
- Extraction: 97% EXTRACTED · 3% INFERRED · 0% AMBIGUOUS · INFERRED: 100 edges (avg confidence: 0.84)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `597d2c0a`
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
- cli.rs
- internal/README.md
- tracefs.rs
- packages.rs
- health.rs
- rust/src/main.rs
- 8. Testing Strategy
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
- README.md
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
- pkgdb.rs
- processes.rs
- atala-protocol
- check-repo.sh
- check-ebpf.sh
- discover-host.sh
- automation/
- aggregate-results.sh
- internal/ — `atala-core`
- Architecture Decision Records
- ADR 0008: Persistence and integrity monitoring (Phase 3)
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
- watch/mod.rs
- scan.rs
- integrity/mod.rs
- Entry
- event.rs
- Config
- Category
- sshkeys.rs
- run
- Message
- hashing.rs
- targets.rs
- protocol/src/lib.rs
- load
- Verdict
- Algorithm
- ConfigError
- HashStatus
- LogLevel
- Severity
- .check
- args
- Write
- tests/
- deployments/
- .unavailable
- Output

## God Nodes (most connected - your core abstractions)
1. `HostPaths` - 81 edges
2. `StorageError` - 46 edges
3. `Category` - 33 edges
4. `Store` - 28 edges
5. `Entry` - 26 edges
6. `Config` - 25 edges
7. `Source` - 25 edges
8. `Command` - 22 edges
9. `LoadedConfig` - 22 edges
10. `SourceReport` - 22 edges

## Surprising Connections (you probably didn't know these)
- `Risks` --references--> `connect()`  [INFERRED]
  adr/0003-local-ipc.md → tests/integration/fake_sensor.py
- `load()` --references--> `LiveFormats`  [INFERRED]
  sensor/rust/src/run.rs → internal/protocol/src/kernel.rs
- `Command` --references--> `Source`  [EXTRACTED]
  cmd/atala/src/cli.rs → internal/src/inventory/mod.rs
- `Command` --references--> `Category`  [EXTRACTED]
  cmd/atala/src/cli.rs → internal/src/watch/mod.rs
- `section()` --references--> `Source`  [EXTRACTED]
  cmd/atala/src/commands.rs → internal/src/inventory/mod.rs

## Import Cycles
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/network.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/packages.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/processes.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/services.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/scan.rs -> internal/src/watch/mod.rs`
- 2-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/sshkeys.rs -> internal/src/watch/mod.rs`
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/watch_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `internal/src/integrity/mod.rs -> internal/src/integrity/pkgdb.rs -> internal/src/integrity/mod.rs`
- 2-file cycle: `internal/src/inventory/files.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/files.rs`
- 2-file cycle: `internal/src/inventory/accounts.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/accounts.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/watch/mod.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 3-file cycle: `internal/src/integrity/mod.rs -> internal/src/watch/mod.rs -> internal/src/watch/scan.rs -> internal/src/integrity/mod.rs`
- 3-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/scan.rs -> internal/src/watch/sshkeys.rs -> internal/src/watch/mod.rs`
- 3-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/scan.rs -> internal/src/watch/targets.rs -> internal/src/watch/mod.rs`
- 4-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/config.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 4-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/files.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 4-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/accounts.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 4-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/network.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 4-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/packages.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`

## Communities (110 total, 13 thin omitted)

### Community 0 - "HostPaths"
Cohesion: 0.11
Nodes (45): Invocation, atala_protocol_probe(), collect_cmd(), config_validate(), euid(), events_cmd(), health_cmd(), inventory_cmd() (+37 more)

### Community 1 - "config.rs"
Cohesion: 0.18
Nodes (11): check_range(), defaults_are_valid(), EXAMPLE, example_config_parses_and_is_valid(), load_file(), MAX_CONFIG_BYTES, range_and_path_problems_are_all_reported(), SENSOR_SOURCES (+3 more)

### Community 2 - "frame.rs"
Cohesion: 0.15
Nodes (16): decoder_survives_arbitrary_input(), FrameError, Closed, Empty, Io, Json, TooLarge, Truncated (+8 more)

### Community 3 - "common/src/lib.rs"
Cohesion: 0.04
Nodes (54): AF_INET, AF_INET6, AUX, BOOT_NS, CLOSE, COMM, COMM_LEN, DADDR (+46 more)

### Community 4 - "run.rs"
Cohesion: 0.09
Nodes (5): clock_offset(), IDLE_SLEEP, LINEAGE_CAPACITY, STATS_INTERVAL, writer()

### Community 5 - "test-automation.sh"
Cohesion: 0.05
Nodes (19): atala(), ATALA_QUIET, ATALA_RESULTS_DIR, ATALA_VM_DIR, have(), LC_ALL, test-automation.sh script, skip() (+11 more)

### Community 6 - "services.rs"
Cohesion: 0.16
Nodes (19): collect(), collect_scope(), fixture_is_reported_unavailable(), merge(), merge_combines_states_and_paths(), parse_unit_files(), parse_units(), parses_systemctl_outputs_and_ignores_irrelevant_units() (+11 more)

### Community 7 - "lib.sh"
Cohesion: 0.09
Nodes (23): die(), EXIT_FAILURE, EXIT_MISSING_DEP, EXIT_OK, EXIT_UNSUPPORTED, EXIT_USAGE, have(), json_kv() (+15 more)

### Community 8 - "files.rs"
Cohesion: 0.17
Nodes (14): cfg(), collect(), file_type_name(), FileRecord, FileStatus, Error, Missing, PermissionDenied (+6 more)

### Community 9 - "ebpf/src/main.rs"
Cohesion: 0.14
Nodes (18): RawEvent, atala_exec(), atala_exit(), atala_fork(), atala_inet_state(), cfg(), CONFIG, count_drop() (+10 more)

### Community 10 - "mod.rs"
Cohesion: 0.15
Nodes (21): collect_groups(), collect_users(), Group, group_members_are_split(), is_skippable(), NSS_NOTE, parse_group(), parse_passwd() (+13 more)

### Community 11 - "collector.rs"
Cohesion: 0.10
Nodes (33): Event, ACCEPT_POLL, bind(), collect(), CollectorError, Setup, Storage, frame_reason() (+25 more)

### Community 12 - "storage.rs"
Cohesion: 0.08
Nodes (20): TempDir, Baseline, IfMissing, Replace, creates_private_files_and_first_snapshot_is_baseline(), DB_FILE, fixture_inventory(), io_err() (+12 more)

### Community 13 - "platform.rs"
Cohesion: 0.10
Nodes (19): systemctl(), boot_time(), CommandError, Failed, NotFound, Spawn, TimedOut, current_uids() (+11 more)

### Community 14 - "event_store.rs"
Cohesion: 0.16
Nodes (12): SensorStats, DEFAULT_EVENT_LIMIT, event(), events_round_trip_filter_and_limit(), full_database_refuses_events(), SessionCounters, SessionInfo, sessions_record_counters_and_prune() (+4 more)

### Community 15 - "kernel.rs"
Cohesion: 0.16
Nodes (18): CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN, Capabilities, layout_mismatch_disables_source(), MIN_KERNEL, offset_of(), parse_lockdown() (+10 more)

### Community 16 - "Atala Linux Security Review Report"
Cohesion: 0.08
Nodes (21): Generating reports, reports/, Atala Linux Benchmark Report, Interpretation and limitations, Measurements vs. targets, Protocol, Repetitions, 1. Summary (+13 more)

### Community 17 - "StorageError"
Cohesion: 0.11
Nodes (19): IntegrityJson, ReconcileJson, StorageError, Full, Io, Serialize, Sqlite, config() (+11 more)

### Community 18 - "raw.rs"
Cohesion: 0.18
Nodes (15): addr_at(), comm_stops_at_nul_even_without_terminator(), decode(), DecodeError, BadPathLen, Short, UnknownKind, encode() (+7 more)

### Community 19 - "fake_sensor.py"
Cohesion: 0.15
Nodes (11): ADR 0003: Local IPC mechanism, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required (+3 more)

### Community 20 - "network.rs"
Cohesion: 0.19
Nodes (12): collect(), decode_address(), decodes_ipv4_and_ipv6_addresses(), HEADER, no_tables_is_unavailable(), parse_table(), parses_tcp_table(), resolves_owner_from_fd_links() (+4 more)

### Community 21 - "cli.rs"
Cohesion: 0.08
Nodes (35): basic_commands(), cmd(), Command, Changes, ConfigValidate, Events, EventsCollect, EventsSessions (+27 more)

### Community 22 - "internal/README.md"
Cohesion: 0.18
Nodes (6): 9.1 Commitments, 9.2 Never collected by default, 9.3 Collected, 9.4 Retention, 9.5 Development automation, 9. Privacy Policy

### Community 23 - "tracefs.rs"
Cohesion: 0.16
Nodes (16): Fixture, Formats, LiveFormats, EXEC_FORMAT, Field, Format, format_path(), garbage_is_ignored() (+8 more)

### Community 24 - "packages.rs"
Cohesion: 0.22
Nodes (15): collect(), collect_dpkg(), collect_pacman(), collect_rpm(), collects_pacman_fixture_and_reports_bad_entries(), detect_managers(), DPKG_STATUS, no_database_is_unavailable() (+7 more)

### Community 25 - "health.rs"
Cohesion: 0.27
Nodes (13): Check, check(), CheckStatus, Degraded, Error, Ok, Unavailable, HealthReport (+5 more)

### Community 26 - "rust/src/main.rs"
Cohesion: 0.18
Nodes (10): EXIT_FAILURE, EXIT_UNSUPPORTED, EXIT_USAGE, main(), probe(), probe_plan(), probe_rendering_lists_blockers(), render_probe() (+2 more)

### Community 27 - "8. Testing Strategy"
Cohesion: 0.33
Nodes (6): 8.1 Test levels, 8.2 Isolation rules, 8.3 VM workflow [Implemented: tooling], 8.4 Evidence conventions [Implemented], 8.5 Writing tests, 8. Testing Strategy

### Community 28 - "normalize.rs"
Cohesion: 0.16
Nodes (7): ParentSource, Fork, Procfs, Unknown, Process, addr(), net_data()

### Community 29 - "internal/src/lib.rs"
Cohesion: 0.19
Nodes (5): COUNTER, VERSION, civil_from_days(), formats_known_instants(), rfc3339_utc()

### Community 30 - "sample"
Cohesion: 0.27
Nodes (7): fork_then_exec_then_exit_tracks_parent(), lineage_table_is_bounded(), network_transitions(), Normalizer, procfs_fallback_parses_stat_with_parens(), unknown_parent_without_procfs(), sample()

### Community 31 - "Source"
Cohesion: 0.18
Nodes (9): Source, .ALL, Files, Groups, Packages, Processes, Services, Sockets (+1 more)

### Community 32 - "4. Security Model"
Cohesion: 0.17
Nodes (12): 4.1 Security goals, 4.2 Non-goals and honest limits, 4.3 Threat model (summary), 4.4 Privilege separation [Proposed], 4.5 Permitted privileged operations, 4.6 IPC security [Proposed], 4.7 Handling untrusted data, 4.8 Automation safety [Implemented] (+4 more)

### Community 33 - "7. Detection Strategy"
Cohesion: 0.29
Nodes (7): 7.1 Philosophy, 7.2 Signal sources, 7.3 Rule model (direction), 7.4 Risk scoring (direction), 7.5 Known limitations, 7.6 Evaluation [Planned, Phase 6], 7. Detection Strategy

### Community 34 - "test-sensor-vm.sh"
Cohesion: 0.27
Nodes (4): check(), copy_with_libs(), test-sensor-vm.sh script, usage()

### Community 35 - "2.1 Functional requirements"
Cohesion: 0.20
Nodes (9): 2.1 Functional requirements, 2.2 Non-functional requirements, 2.3 Constraints, 2. Requirements, CLI, Detection and alerts (Phases 4–5), Inventory (Phase 1), Persistence and integrity (Phase 3) (+1 more)

### Community 36 - "10. Development Roadmap"
Cohesion: 0.20
Nodes (10): 10. Development Roadmap, CLI direction, Phase 0 — Repository foundation [Implemented], Phase 1 — Read-only inventory [Implemented], Phase 2 — Runtime event collection [Implemented], Phase 3 — Persistence and integrity monitoring [Implemented], Phase 4 — Detection engine [Planned], Phase 5 — CLI and notifications [Planned] (+2 more)

### Community 37 - "KernelCapabilities"
Cohesion: 0.24
Nodes (7): KernelCapabilities, Tracepoint, TracepointState, Available, Missing, NoTracefs, Unreadable

### Community 38 - "ADR 0004: Storage engine"
Cohesion: 0.22
Nodes (8): ADR 0004: Storage engine, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 39 - "[Unreleased]"
Cohesion: 0.20
Nodes (9): Added — Phase 0: repository foundation, Added — Phase 1: read-only inventory, Added — Phase 2: runtime event collection, Added — Phase 3: persistence and integrity monitoring, Added — test scenarios, Changed, Changed — Phase 2, Changelog (+1 more)

### Community 40 - "README.md"
Cohesion: 0.13
Nodes (9): Distribution Matrix, Planned test distributions, Kernel Matrix, Planned test kernels (Phase 2), compatibility/, Rules, results/, Requirements for every rule (+1 more)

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
Cohesion: 0.83
Nodes (3): require_disk(), test-vm.sh script, usage()

### Community 50 - "3. System Architecture"
Cohesion: 0.25
Nodes (8): 3.1 Overview, 3.2 Components, 3.3 Data flow and backpressure, 3.4 Event schema (direction), 3.5 Module map, 3.6 What exists now [Implemented], 3.7 Open questions, 3. System Architecture

### Community 51 - "6. Performance Requirements"
Cohesion: 0.25
Nodes (8): 6.1 Targets, 6.2 Design rules for staying lightweight [Proposed], 6.3 Measurement methodology [Implemented: tooling], 6.4 Reporting rules, 6. Performance Requirements, CPU and memory, Event throughput and loss [Planned, Phase 6], Footprint

### Community 52 - "Coverage"
Cohesion: 0.40
Nodes (3): Coverage, Complete, Partial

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

### Community 58 - "pkgdb.rs"
Cohesion: 0.17
Nodes (19): DbKind, Dpkg, Pacman, detect(), Filter, load(), load_dpkg(), load_pacman() (+11 more)

### Community 59 - "processes.rs"
Cohesion: 0.18
Nodes (16): collect(), collects_from_fixture_without_command_lines(), ExeStatus, Available, Deleted, KernelThread, PermissionDenied, Unavailable (+8 more)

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
Nodes (5): Implemented modules (Phases 1–3), internal/ — `atala-core`, Planned modules, `protocol/` — `atala-protocol`, Rules for every module

### Community 67 - "Architecture Decision Records"
Cohesion: 0.50
Nodes (4): Adding an ADR, Architecture Decision Records, Index, Statuses

### Community 68 - "ADR 0008: Persistence and integrity monitoring (Phase 3)"
Cohesion: 0.15
Nodes (11): ADR 0008: Persistence and integrity monitoring (Phase 3), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required (+3 more)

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

### Community 82 - "watch/mod.rs"
Cohesion: 0.24
Nodes (15): aliased_locations_are_scanned_once(), detects_added_removed_and_modified_files(), entry_limit_truncates_without_false_removals(), LIMITS, prev_map(), reconcile(), Reconciled, rescan() (+7 more)

### Community 83 - "scan.rs"
Cohesion: 0.16
Nodes (16): TargetState, Error, Missing, PermissionDenied, Present, Truncated, Unavailable, CategoryCoverage (+8 more)

### Community 84 - "integrity/mod.rs"
Cohesion: 0.23
Nodes (13): CacheEntry, cfg(), dpkg_md5_and_unsupported_databases(), file_limit_marks_directory_truncated(), IntegrityScan, IntegritySummary, pacman_fixture(), pacman_verdicts_and_cache() (+5 more)

### Community 85 - "Entry"
Cohesion: 0.16
Nodes (13): added_or_removed(), Change, ChangeKind, Added, CoverageLost, CoverageRestored, Modified, Removed (+5 more)

### Community 86 - "event.rs"
Cohesion: 0.14
Nodes (14): detail_formats_sockets(), EVENT_SCHEMA, EventData, NetConnect, NetListen, ProcessExec, ProcessExit, exec_event() (+6 more)

### Community 87 - "Config"
Cohesion: 0.11
Nodes (9): Collector, Config, Integrity, Inventory, Ipc, Privacy, Retention, Sensor (+1 more)

### Community 88 - "Category"
Cohesion: 0.14
Nodes (12): Category, .ALL, Autostart, Cron, Executables, .PERSISTENCE, SensitiveConfig, ShellStartup (+4 more)

### Community 89 - "sshkeys.rs"
Cohesion: 0.23
Nodes (12): B64, base64_decode(), base64_encode_unpadded(), base64_round_trip(), fingerprints_options_and_no_comments(), FP, is_key_type(), KEY (+4 more)

### Community 90 - "run"
Cohesion: 0.39
Nodes (10): connect(), connect_refuses_unexpected_peer_uid(), drop_privileges(), failed(), load(), Options, run(), RunError (+2 more)

### Community 91 - "Message"
Cohesion: 0.20
Nodes (7): Message, Event, Goodbye, Hello, Stats, stats_round_trip(), offer()

### Community 92 - "hashing.rs"
Cohesion: 0.27
Nodes (8): digest_file(), HashError, Other, PermissionDenied, TooLarge, hex(), sha256_file(), sha256_md5_and_limits()

### Community 93 - "targets.rs"
Cohesion: 0.31
Nodes (10): BUILT_IN, catalogue(), catalogue_has_no_duplicates_and_adds_configured_paths(), D1, D2, F, Kind, Dir (+2 more)

### Community 94 - "protocol/src/lib.rs"
Cohesion: 0.31
Nodes (5): DEFAULT_MAX_FRAME_BYTES, PROTOCOL_VERSION, peer_cred(), PeerCred, socketpair_peer_is_this_process()

### Community 95 - "load"
Cohesion: 0.28
Nodes (9): ConfigSource, Defaults, Explicit, System, User, invalid_file_is_an_error_not_a_fallback(), load(), load_prefers_user_file_then_system_then_defaults() (+1 more)

### Community 96 - "Verdict"
Cohesion: 0.22
Nodes (9): Integrity, Verdict, Missing, Modified, TooLarge, Unowned, Unreadable, Unverifiable (+1 more)

### Community 97 - "Algorithm"
Cohesion: 0.22
Nodes (8): Algorithm, Md5, Sha256, Expected, Reference, File, Link, Owned

### Community 98 - "ConfigError"
Cohesion: 0.25
Nodes (5): ConfigError, Invalid, Io, Parse, TooLarge

### Community 99 - "HashStatus"
Cohesion: 0.25
Nodes (8): HashStatus, Computed, Disabled, Error, NotApplicable, NotRegularFile, PermissionDenied, TooLarge

### Community 100 - "LogLevel"
Cohesion: 0.29
Nodes (6): General, LogLevel, Debug, Error, Info, Warn

### Community 101 - "Severity"
Cohesion: 0.33
Nodes (6): Alerts, Severity, High, Info, Low, Medium

### Community 103 - "args"
Cohesion: 0.60
Nodes (4): args(), parse_requires_one_output_and_uid_for_socket(), parse_validates_ranges_and_sources(), run_without_object_is_unsupported()

### Community 105 - "tests/"
Cohesion: 0.50
Nodes (4): Conventions, Layout, Running, tests/

### Community 106 - "deployments/"
Cohesion: 0.67
Nodes (3): deployments/, systemd [Planned, Phase 7], virtualization [Implemented: tooling]

### Community 109 - "Output"
Cohesion: 0.67
Nodes (3): Output, Socket, Stdout

## Knowledge Gaps
- **148 isolated node(s):** `Help`, `Version`, `Status`, `Health`, `Inventory` (+143 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 615 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **13 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `HostPaths` connect `HostPaths` to `config.rs`, `services.rs`, `files.rs`, `mod.rs`, `storage.rs`, `platform.rs`, `StorageError`, `network.rs`, `packages.rs`, `health.rs`, `pkgdb.rs`, `processes.rs`, `watch/mod.rs`, `scan.rs`, `integrity/mod.rs`, `Config`, `load`, `.check`, `Write`?**
  _High betweenness centrality (0.075) - this node is a cross-community bridge._
- **What connects `Help`, `Version`, `Status` to the rest of the system?**
  _148 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `HostPaths` be split into smaller, more focused modules?**
  _Cohesion score 0.1057945566286216 - nodes in this community are weakly interconnected._
- **Why does `RawEvent` connect `ebpf/src/main.rs` to `common/src/lib.rs`?**
  _High betweenness centrality (0.058) - this node is a cross-community bridge._
- **Should `common/src/lib.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.03636363636363636 - nodes in this community are weakly interconnected._
- **Why does `Config` connect `Config` to `HostPaths`, `config.rs`, `LogLevel`, `Severity`, `ebpf/src/main.rs`, `mod.rs`, `storage.rs`, `kernel.rs`, `StorageError`, `scan.rs`, `integrity/mod.rs`?**
  _High betweenness centrality (0.056) - this node is a cross-community bridge._
- **Should `run.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.09 - nodes in this community are weakly interconnected._