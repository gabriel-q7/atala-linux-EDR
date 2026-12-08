# Graph Report - atala-linux-EDR  (2026-12-07)

## Corpus Check
- 131 files · ~122,762 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 43 file(s) not represented in the graph (top: .toml 40, (none) 3)
- WARNING: 43 of 174 files seen (25%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 2106 nodes · 4710 edges · 129 communities (118 shown, 11 thin omitted)
- Extraction: 95% EXTRACTED · 5% INFERRED · 0% AMBIGUOUS · INFERRED: 252 edges (avg confidence: 0.82)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `70eed69c`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- HostPaths
- normalize.rs
- frame.rs
- common/src/lib.rs
- src/run.rs
- test-automation.sh
- services.rs
- lib.sh
- files.rs
- ebpf/src/main.rs
- Serialize
- collector_security_tests.rs
- storage.rs
- platform.rs
- event_store.rs
- kernel.rs
- Atala Linux Security Review Report
- StorageError
- facts.rs
- fake_sensor.py
- network.rs
- cli.rs
- raw.rs
- packages.rs
- health.rs
- rust/src/main.rs
- commands.rs
- detect_store.rs
- scenario.rs
- detect/mod.rs
- Source
- 4. Security Model
- 7. Detection Strategy
- test-sensor-vm.sh
- 2.1 Functional requirements
- 10. Development Roadmap
- KernelCapabilities
- ADR 0004: Storage engine
- [Unreleased]
- loadgen/src/main.rs
- Contributing to Atala Linux
- sensor/
- ADR 0001: Implementation language strategy
- ADR 0002: eBPF framework
- ADR 0005: On-demand inventory without a daemon (Phase 1)
- ADR 0006: Sensor design for Phase 2
- 08-testing-strategy.md
- measure-process.sh
- rule.rs
- 3. System Architecture
- 6. Performance Requirements
- SourceReport
- devtools.sh
- 1. Project Overview
- serve
- Atala Linux
- run-tests.sh
- pkgdb.rs
- ExeStatus
- atala-protocol
- check-repo.sh
- check-ebpf.sh
- discover-host.sh
- diag_cmds.rs
- aggregate-results.sh
- watch/mod.rs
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
- FactSource
- output.rs
- reconcile
- scan.rs
- integrity/mod.rs
- ChangeKind
- Event
- config.rs
- Category
- sshkeys.rs
- Glob
- Message
- hashing.rs
- StorageError
- protocol/src/lib.rs
- RuleCategory
- ADR 0009: Detection engine (Phase 4)
- detect_cmds.rs
- 9. Privacy Policy
- dbus.rs
- reply
- watch_cmds.rs
- run
- measure-footprint.sh
- notify/mod.rs
- rules/
- detect/run.rs
- rule_state.rs
- measure-ingest.sh
- security-checks.sh
- 5. Linux Compatibility
- targets.rs
- Verdict
- ConfigError
- .call
- Algorithm
- ADR 0010: CLI inspection, rule management, diagnostics and notifications (Phase 5)
- test-vm.sh
- Severity
- ADR 0007: Atomic Red Team as a source of test scenarios
- Writer
- ADR 0011: Security and performance validation (Phase 6)
- time.rs
- args
- reader
- .check
- FileStatus
- Read
- .unavailable

## God Nodes (most connected - your core abstractions)
1. `HostPaths` - 107 edges
2. `StorageError` - 86 edges
3. `Store` - 45 edges
4. `LoadedConfig` - 41 edges
5. `Command` - 35 edges
6. `Category` - 35 edges
7. `Outcome` - 34 edges
8. `Config` - 33 edges
9. `run()` - 33 edges
10. `to_json()` - 32 edges

## Surprising Connections (you probably didn't know these)
- `Risks` --references--> `connect()`  [INFERRED]
  adr/0003-local-ipc.md → tests/integration/fake_sensor.py
- `alert_show_cmd()` --calls--> `severity()`  [INFERRED]
  cmd/atala/src/detect_cmds.rs → internal/src/detect/mod.rs
- `load()` --references--> `LiveFormats`  [INFERRED]
  sensor/rust/src/run.rs → internal/protocol/src/kernel.rs
- `correlations_using()` --references--> `Rule`  [EXTRACTED]
  cmd/atala/src/detect_cmds.rs → internal/src/detect/rule.rs
- `rule_conditions()` --references--> `Rule`  [EXTRACTED]
  cmd/atala/src/detect_cmds.rs → internal/src/detect/rule.rs

## Import Cycles
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/watch_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/inspect_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/detect_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/diag_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `internal/src/detect/mod.rs -> internal/src/detect/rule.rs -> internal/src/detect/mod.rs`
- 2-file cycle: `internal/src/detect/glob.rs -> internal/src/detect/mod.rs -> internal/src/detect/glob.rs`
- 2-file cycle: `internal/src/integrity/mod.rs -> internal/src/integrity/pkgdb.rs -> internal/src/integrity/mod.rs`
- 2-file cycle: `internal/src/inventory/accounts.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/accounts.rs`
- 2-file cycle: `internal/src/inventory/files.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/files.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/processes.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/network.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/packages.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/services.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/scan.rs -> internal/src/watch/mod.rs`
- 2-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/sshkeys.rs -> internal/src/watch/mod.rs`
- 2-file cycle: `internal/src/notify/dbus.rs -> internal/src/notify/mod.rs -> internal/src/notify/dbus.rs`
- 3-file cycle: `internal/src/detect/glob.rs -> internal/src/detect/mod.rs -> internal/src/detect/rule.rs -> internal/src/detect/glob.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/config.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/watch/mod.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`

## Communities (129 total, 11 thin omitted)

### Community 0 - "HostPaths"
Cohesion: 0.30
Nodes (25): Invocation, collect_cmd(), config_validate(), events_cmd(), health_cmd(), inventory_cmd(), open_store(), Outcome (+17 more)

### Community 1 - "normalize.rs"
Cohesion: 0.12
Nodes (16): ParentSource, Fork, Procfs, Unknown, Process, addr(), fork_then_exec_then_exit_tracks_parent(), lineage_table_is_bounded() (+8 more)

### Community 2 - "frame.rs"
Cohesion: 0.14
Nodes (17): decoder_survives_arbitrary_input(), FrameError, Closed, Empty, Io, Json, TooLarge, Truncated (+9 more)

### Community 3 - "common/src/lib.rs"
Cohesion: 0.04
Nodes (54): AF_INET, AF_INET6, AUX, BOOT_NS, CLOSE, COMM, COMM_LEN, DADDR (+46 more)

### Community 4 - "src/run.rs"
Cohesion: 0.08
Nodes (8): connect_refuses_unexpected_peer_uid(), IDLE_SLEEP, LINEAGE_CAPACITY, MAX_RECORDS_PER_PASS, offer(), STATS_INTERVAL, WRITE_TIMEOUT, writer()

### Community 5 - "test-automation.sh"
Cohesion: 0.05
Nodes (21): atala(), ATALA_QUIET, ATALA_RESULTS_DIR, ATALA_VM_DIR, have(), LC_ALL, test-automation.sh script, skip() (+13 more)

### Community 6 - "services.rs"
Cohesion: 0.11
Nodes (26): collect(), collect_scope(), fixture_is_reported_unavailable(), merge(), merge_combines_states_and_paths(), parse_unit_files(), parse_units(), parses_systemctl_outputs_and_ignores_irrelevant_units() (+18 more)

### Community 7 - "lib.sh"
Cohesion: 0.09
Nodes (23): die(), EXIT_FAILURE, EXIT_MISSING_DEP, EXIT_OK, EXIT_UNSUPPORTED, EXIT_USAGE, have(), json_kv() (+15 more)

### Community 8 - "files.rs"
Cohesion: 0.17
Nodes (15): cfg(), collect(), hash_file(), hashes_present_files_and_reports_missing_ones(), HashStatus, Computed, Disabled, Error (+7 more)

### Community 9 - "ebpf/src/main.rs"
Cohesion: 0.13
Nodes (19): RawEvent, atala_exec(), atala_exit(), atala_fork(), atala_inet_state(), cfg(), CONFIG, count_drop() (+11 more)

### Community 10 - "Serialize"
Cohesion: 0.25
Nodes (8): Group, User, FileRecord, collect(), Inventory, Record, Process, Service

### Community 11 - "collector_security_tests.rs"
Cohesion: 0.25
Nodes (22): collect(), collect_with(), hello(), invalid_events_are_counted_not_stored(), me(), oversized_frame_and_missing_hello_end_the_connection(), after_one_event(), Case (+14 more)

### Community 12 - "storage.rs"
Cohesion: 0.05
Nodes (29): hello_deadline_is_total_not_per_read(), COUNTER, TempDir, VERSION, Baseline, IfMissing, Replace, creates_private_files_and_first_snapshot_is_baseline() (+21 more)

### Community 13 - "platform.rs"
Cohesion: 0.12
Nodes (21): collect(), collects_from_fixture_without_command_lines(), hidepid_makes_coverage_partial(), parse_stat(), parse_status_uid(), parses_real_uid(), parses_stat_with_hostile_names(), stat_line() (+13 more)

### Community 14 - "event_store.rs"
Cohesion: 0.15
Nodes (14): SensorStats, DEFAULT_EVENT_LIMIT, event_lookup_lineage_and_children(), EventFilter, events_round_trip_filter_and_limit(), full_database_refuses_events(), MAX_PROCESS_EVENTS, SessionInfo (+6 more)

### Community 15 - "kernel.rs"
Cohesion: 0.09
Nodes (34): CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN, Capabilities, Fixture, Formats, layout_mismatch_disables_source(), LiveFormats (+26 more)

### Community 16 - "Atala Linux Security Review Report"
Cohesion: 0.08
Nodes (21): Generating reports, reports/, Atala Linux Benchmark Report, Interpretation and limitations, Measurements vs. targets, Protocol, Repetitions, 1. Summary (+13 more)

### Community 17 - "StorageError"
Cohesion: 0.13
Nodes (13): IntegrityJson, ReconcileJson, config(), json(), parse(), SCAN_COLUMNS, scan_info(), scan_row() (+5 more)

### Community 18 - "facts.rs"
Cohesion: 0.10
Nodes (33): EventData, NetConnect, NetListen, ProcessExec, ProcessExit, baseline_differences_are_reported_once(), baseline_facts(), BASELINE_SOURCES (+25 more)

### Community 19 - "fake_sensor.py"
Cohesion: 0.15
Nodes (11): ADR 0003: Local IPC mechanism, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required (+3 more)

### Community 20 - "network.rs"
Cohesion: 0.20
Nodes (15): collect(), decode_address(), decodes_ipv4_and_ipv6_addresses(), HEADER, no_tables_is_unavailable(), parse_table(), parses_tcp_table(), qualify_duplicates() (+7 more)

### Community 21 - "cli.rs"
Cohesion: 0.06
Nodes (51): basic_commands(), check_rule_id(), cmd(), Command, Alerts, AlertShow, Changes, ConfigValidate (+43 more)

### Community 23 - "raw.rs"
Cohesion: 0.16
Nodes (14): addr_at(), comm_stops_at_nul_even_without_terminator(), decode(), DecodeError, BadPathLen, Short, UnknownKind, encode() (+6 more)

### Community 24 - "packages.rs"
Cohesion: 0.21
Nodes (17): collect(), collect_dpkg(), collect_pacman(), collect_rpm(), collects_pacman_fixture_and_reports_bad_entries(), detect_managers(), DPKG_STATUS, multi_arch_packages_get_distinct_keys() (+9 more)

### Community 25 - "health.rs"
Cohesion: 0.25
Nodes (15): Check, check(), CheckStatus, Degraded, Error, Ok, Unavailable, HealthReport (+7 more)

### Community 26 - "rust/src/main.rs"
Cohesion: 0.18
Nodes (10): EXIT_FAILURE, EXIT_UNSUPPORTED, EXIT_USAGE, main(), probe(), probe_plan(), probe_rendering_lists_blockers(), render_probe() (+2 more)

### Community 27 - "commands.rs"
Cohesion: 0.11
Nodes (14): PHASE, VERSION, atala_protocol_probe(), monitoring_summary(), persistence_summary(), record_tables(), section(), SnapshotJson (+6 more)

### Community 28 - "detect_store.rs"
Cohesion: 0.15
Nodes (16): Evidence, Outcome, Alert, ALERT_COLUMNS, alert_summary(), AlertData, Committed, Cursor (+8 more)

### Community 29 - "scenario.rs"
Cohesion: 0.21
Nodes (18): severity(), severity_bands(), severity_name(), Alert, benign_scenarios_raise_only_known_alerts(), check(), check_reports_missing_and_unexpected_alerts(), corpus() (+10 more)

### Community 30 - "detect/mod.rs"
Cohesion: 0.16
Nodes (21): builtin_rules(), clamp(), correlate_rule(), correlation_pairs_signals_within_the_window_once(), Detection, disabled_rules_do_not_match(), Engine, engine() (+13 more)

### Community 31 - "Source"
Cohesion: 0.13
Nodes (13): serialize_records(), Source, .ALL, Files, Groups, Packages, Processes, Services (+5 more)

### Community 32 - "4. Security Model"
Cohesion: 0.15
Nodes (13): 4.1 Security goals, 4.2 Non-goals and honest limits, 4.3 Threat model (summary), 4.4 Privilege separation [Proposed], 4.5.1 Privilege review (Phase 6) [Implemented], 4.5 Permitted privileged operations, 4.6 IPC security [Proposed], 4.7 Handling untrusted data (+5 more)

### Community 33 - "7. Detection Strategy"
Cohesion: 0.18
Nodes (11): 7.1 Philosophy, 7.2 Signal sources, 7.3 Rule model, 7.4 Risk scoring, 7.5 Alerts, 7.6 Known limitations, 7.7 Evaluation, 7. Detection Strategy (+3 more)

### Community 34 - "test-sensor-vm.sh"
Cohesion: 0.13
Nodes (8): check(), copy_with_libs(), drops_counted(), every_record_accounted(), losses_explained(), test-sensor-vm.sh script, storm_stats(), usage()

### Community 35 - "2.1 Functional requirements"
Cohesion: 0.20
Nodes (9): 2.1 Functional requirements, 2.2 Non-functional requirements, 2.3 Constraints, 2. Requirements, CLI, Detection and alerts (Phases 4–5), Inventory (Phase 1), Persistence and integrity (Phase 3) (+1 more)

### Community 36 - "10. Development Roadmap"
Cohesion: 0.20
Nodes (10): 10. Development Roadmap, CLI direction, Phase 0 — Repository foundation [Implemented], Phase 1 — Read-only inventory [Implemented], Phase 2 — Runtime event collection [Implemented], Phase 3 — Persistence and integrity monitoring [Implemented], Phase 4 — Detection engine [Implemented], Phase 5 — CLI and notifications [Implemented] (+2 more)

### Community 37 - "KernelCapabilities"
Cohesion: 0.24
Nodes (7): KernelCapabilities, Tracepoint, TracepointState, Available, Missing, NoTracefs, Unreadable

### Community 38 - "ADR 0004: Storage engine"
Cohesion: 0.22
Nodes (8): ADR 0004: Storage engine, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 39 - "[Unreleased]"
Cohesion: 0.12
Nodes (16): Added — CLI colour, Added — Phase 0: repository foundation, Added — Phase 1: read-only inventory, Added — Phase 2: runtime event collection, Added — Phase 3: persistence and integrity monitoring, Added — Phase 4: detection engine, Added — Phase 5: CLI and notifications, Added — Phase 6: security and performance validation (+8 more)

### Community 40 - "loadgen/src/main.rs"
Cohesion: 0.15
Nodes (10): args(), event(), main(), now_ns(), Options, options_are_validated(), parse(), run() (+2 more)

### Community 41 - "Contributing to Atala Linux"
Cohesion: 0.22
Nodes (9): Bash, Coding conventions, Commits, Contributing to Atala Linux, Documentation, Ground rules, Reporting security issues, Rust (+1 more)

### Community 42 - "sensor/"
Cohesion: 0.22
Nodes (9): Building the eBPF object, Forbidden, Layout, License, Requirements, Running, sensor/, Testing in a VM (+1 more)

### Community 43 - "ADR 0001: Implementation language strategy"
Cohesion: 0.22
Nodes (9): ADR 0001: Implementation language strategy, Consequences, Considered options, Context, Decision, Evaluation criteria, Review after Phase 5, Risks (+1 more)

### Community 44 - "ADR 0002: eBPF framework"
Cohesion: 0.25
Nodes (8): ADR 0002: eBPF framework, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 45 - "ADR 0005: On-demand inventory without a daemon (Phase 1)"
Cohesion: 0.25
Nodes (8): ADR 0005: On-demand inventory without a daemon (Phase 1), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 46 - "ADR 0006: Sensor design for Phase 2"
Cohesion: 0.25
Nodes (8): ADR 0006: Sensor design for Phase 2, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 47 - "08-testing-strategy.md"
Cohesion: 0.09
Nodes (17): Distribution Matrix, Planned test distributions, Kernel Matrix, Planned test kernels (Phase 2), compatibility/, Rules, 8.1 Test levels, 8.2 Isolation rules (+9 more)

### Community 48 - "measure-process.sh"
Cohesion: 0.39
Nodes (7): cpu_ticks(), page_rss_kb(), measure-process.sh script, TARGET_IDLE_CPU_PERCENT, TARGET_IDLE_RSS_MAX_MB, uptime_s(), usage()

### Community 49 - "rule.rs"
Cohesion: 0.10
Nodes (31): every_rule_file_is_embedded_and_named_after_its_id(), FILES, load(), rules!, BASELINE_FIELDS, CHANGE_FIELDS, COMMON_FIELDS, compile() (+23 more)

### Community 50 - "3. System Architecture"
Cohesion: 0.15
Nodes (12): 3.1 Overview, 3.2 Components, 3.3 Data flow and backpressure, 3.4 Event schema (direction), 3.5 Module map, 3.6 What exists now [Implemented], 3.7 Open questions, 3. System Architecture (+4 more)

### Community 51 - "6. Performance Requirements"
Cohesion: 0.15
Nodes (13): 6.1 Targets, 6.2 Design rules for staying lightweight [Proposed], 6.3 Measurement methodology [Implemented: tooling], 6.4 Results (Phase 6, 2026-12-07), 6.5 Reporting rules, 6. Performance Requirements, Collector ingest (host, 50,000 events per rate, default queue 8,192), CPU and memory (+5 more)

### Community 52 - "SourceReport"
Cohesion: 0.21
Nodes (13): collect_groups(), collect_users(), group_members_are_split(), is_skippable(), NSS_NOTE, parse_group(), parse_passwd(), passwd_excludes_gecos_and_counts_bad_lines() (+5 more)

### Community 53 - "devtools.sh"
Cohesion: 0.29
Nodes (4): devtools.sh script, SHELLCHECK_IMAGE, SHFMT_FLAGS, SHFMT_IMAGE

### Community 54 - "1. Project Overview"
Cohesion: 0.29
Nodes (7): 1.1 Purpose, 1.2 Scope, 1.3 Principles, 1.4 Current state (Phase 1), 1.5 Users and environment, 1.6 Naming, 1. Project Overview

### Community 55 - "serve"
Cohesion: 0.14
Nodes (18): ACCEPT_POLL, bind(), CollectorError, Setup, Storage, HELLO_TIMEOUT, prune(), refuses_foreign_files_and_shared_dirs() (+10 more)

### Community 56 - "Atala Linux"
Cohesion: 0.29
Nodes (7): Atala Linux, Documentation, License, Principles, Quick start, Repository layout, What exists today

### Community 57 - "run-tests.sh"
Cohesion: 0.39
Nodes (11): cargo_suite(), record(), run_automation(), run_performance(), run_quality(), run_security_ipc(), run_security_static(), run_unit() (+3 more)

### Community 58 - "pkgdb.rs"
Cohesion: 0.14
Nodes (21): DB_MARKERS, DbKind, Dpkg, Pacman, detect(), Filter, load(), load_dpkg() (+13 more)

### Community 59 - "ExeStatus"
Cohesion: 0.33
Nodes (6): ExeStatus, Available, Deleted, KernelThread, PermissionDenied, Unavailable

### Community 60 - "atala-protocol"
Cohesion: 0.33
Nodes (7): atala, atala-core, atala-loadgen, atala-protocol, atala-sensor, atala-sensor-common, atala-sensor-ebpf

### Community 61 - "check-repo.sh"
Cohesion: 0.60
Nodes (3): fail(), check-repo.sh script, usage()

### Community 62 - "check-ebpf.sh"
Cohesion: 0.70
Nodes (4): cap_has(), kconfig_value(), check-ebpf.sh script, usage()

### Community 63 - "discover-host.sh"
Cohesion: 0.70
Nodes (4): df_json(), meminfo_kb(), discover-host.sh script, usage()

### Community 64 - "diag_cmds.rs"
Cohesion: 0.25
Nodes (17): lead_word(), notified_line(), render_run(), build_report(), detection_section(), diagnostics_cmd(), os_release(), redact() (+9 more)

### Community 65 - "aggregate-results.sh"
Cohesion: 0.70
Nodes (4): collect(), render(), aggregate-results.sh script, usage()

### Community 66 - "watch/mod.rs"
Cohesion: 0.30
Nodes (9): added_or_removed(), Change, diff_group(), Entry, FieldChange, LIMITS, modified(), Reconciled (+1 more)

### Community 67 - "Architecture Decision Records"
Cohesion: 0.50
Nodes (4): Adding an ADR, Architecture Decision Records, Index, Statuses

### Community 68 - "ADR 0008: Persistence and integrity monitoring (Phase 3)"
Cohesion: 0.25
Nodes (8): ADR 0008: Persistence and integrity monitoring (Phase 3), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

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

### Community 80 - "FactSource"
Cohesion: 0.19
Nodes (14): FactSource, Baseline, Change, Event, compile_conditions(), Condition, expand(), fields_for() (+6 more)

### Community 81 - "output.rs"
Cohesion: 0.09
Nodes (31): alerts_table(), colour_error_prefix(), main(), cell(), cell_style(), COLOR, color_on(), color_wanted() (+23 more)

### Community 82 - "reconcile"
Cohesion: 0.24
Nodes (14): aliased_locations_are_scanned_once(), detects_added_removed_and_modified_files(), entry_limit_truncates_without_false_removals(), prev_map(), reconcile(), rescan(), ssh_key_changes_are_reported_by_fingerprint(), state_of() (+6 more)

### Community 83 - "scan.rs"
Cohesion: 0.16
Nodes (18): file_type_name(), TargetState, Error, Missing, PermissionDenied, Present, Truncated, Unavailable (+10 more)

### Community 84 - "integrity/mod.rs"
Cohesion: 0.25
Nodes (14): CacheEntry, cfg(), dpkg_md5_and_unsupported_databases(), file_limit_marks_directory_truncated(), IntegrityScan, IntegritySummary, pacman_fixture(), pacman_verdicts_and_cache() (+6 more)

### Community 85 - "ChangeKind"
Cohesion: 0.25
Nodes (6): ChangeKind, Added, CoverageLost, CoverageRestored, Modified, Removed

### Community 86 - "Event"
Cohesion: 0.14
Nodes (15): detail_formats_sockets(), Event, EVENT_SCHEMA, exec_event(), exec_path_needs_resolving(), exec_paths_are_normalized_lexically(), json_shape_is_stable(), KINDS (+7 more)

### Community 87 - "config.rs"
Cohesion: 0.07
Nodes (29): Allow, check_range(), Collector, Config, defaults_are_valid(), Detection, detection_allowlist_is_validated(), EXAMPLE (+21 more)

### Community 88 - "Category"
Cohesion: 0.12
Nodes (14): Category, .ALL, Autostart, Cron, Executables, .PERSISTENCE, SensitiveConfig, ShellStartup (+6 more)

### Community 89 - "sshkeys.rs"
Cohesion: 0.21
Nodes (12): B64, base64_decode(), base64_encode_unpadded(), base64_round_trip(), fingerprints_options_and_no_comments(), FP, is_key_type(), KEY (+4 more)

### Community 90 - "Glob"
Cohesion: 0.19
Nodes (11): Glob, literal_and_wildcards(), m(), MAX_PATTERN_BYTES, rejects_bad_patterns_and_stays_fast(), Token, Any, Char (+3 more)

### Community 91 - "Message"
Cohesion: 0.25
Nodes (6): Message, Event, Goodbye, Hello, Stats, stats_round_trip()

### Community 92 - "hashing.rs"
Cohesion: 0.22
Nodes (14): digest_file(), fifos_devices_and_links_are_refused_without_blocking(), Follow, No, Yes, HashError, Other, PermissionDenied (+6 more)

### Community 93 - "StorageError"
Cohesion: 0.10
Nodes (10): json(), parse(), severity_rank(), Store, to_u64(), StorageError, Full, Io (+2 more)

### Community 94 - "protocol/src/lib.rs"
Cohesion: 0.31
Nodes (5): DEFAULT_MAX_FRAME_BYTES, PROTOCOL_VERSION, peer_cred(), PeerCred, socketpair_peer_is_this_process()

### Community 95 - "RuleCategory"
Cohesion: 0.18
Nodes (10): RuleCategory, .ALL, Baseline, Correlation, Filesystem, Integrity, Monitoring, Network (+2 more)

### Community 96 - "ADR 0009: Detection engine (Phase 4)"
Cohesion: 0.25
Nodes (8): ADR 0009: Detection engine (Phase 4), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 97 - "detect_cmds.rs"
Cohesion: 0.13
Nodes (20): alert_show_cmd(), correlations_using(), detect_json(), DetectionResult, DetectJson, Disabled, Config, RulesDisable (+12 more)

### Community 98 - "9. Privacy Policy"
Cohesion: 0.15
Nodes (12): automation/, Conventions, Environment variables, Exit codes, Scripts, 9.1 Commitments, 9.2 Never collected by default, 9.3 Collected (+4 more)

### Community 99 - "dbus.rs"
Cohesion: 0.09
Nodes (24): addresses(), BusAddress, Abstract, Path, CALL_TIMEOUT, ERROR, FIELD_DESTINATION, FIELD_ERROR_NAME (+16 more)

### Community 100 - "reply"
Cohesion: 0.29
Nodes (12): message(), notify_body(), parse_message(), parses_replies_and_rejects_garbage(), Reader, reply(), Var, Byte (+4 more)

### Community 101 - "watch_cmds.rs"
Cohesion: 0.15
Nodes (21): euid(), event_show_cmd(), event_time(), events_table(), exec_path(), opt(), sanitize(), changes_table() (+13 more)

### Community 102 - "run"
Cohesion: 0.58
Nodes (9): connect(), drop_capabilities(), drop_privileges(), failed(), load(), run(), RunError, Failed (+1 more)

### Community 103 - "measure-footprint.sh"
Cohesion: 0.67
Nodes (3): measure-footprint.sh script, TARGET_INSTALL_MB, usage()

### Community 104 - "notify/mod.rs"
Cohesion: 0.17
Nodes (21): EventShowJson, Alerts, AlertSummary, alert(), clean(), cleans_markup_controls_and_length(), disabled_or_nothing_eligible_sends_nothing(), for_alerts() (+13 more)

### Community 105 - "rules/"
Cohesion: 0.50
Nodes (4): Fields, Requirements for every rule, Rule format, rules/

### Community 106 - "detect/run.rs"
Cohesion: 0.23
Nodes (10): add_snapshot(), baseline_facts_since(), every_new_snapshot_is_compared_and_pruned_previous_is_replaced(), exec(), ids_are_not_reused_after_retention_and_gaps_are_noted(), MAX_LINEAGE_EVENTS, MAX_SNAPSHOTS_PER_RUN, run() (+2 more)

### Community 107 - "rule_state.rs"
Cohesion: 0.21
Nodes (4): disable_enable_round_trip(), MAX_REASON_BYTES, RuleOverride, Store

### Community 108 - "measure-ingest.sh"
Cohesion: 0.29
Nodes (9): atala(), cpu_percent(), cpu_ticks(), measure-ingest.sh script, status_kb(), TARGET_IDLE_CPU_PERCENT, TARGET_IDLE_RSS_MAX_MB, uptime_s() (+1 more)

### Community 109 - "security-checks.sh"
Cohesion: 0.33
Nodes (10): ALLOW_KILL, ALLOW_PRIV, ALLOW_SPAWN, ALLOW_WRITE, not_ok(), ok(), only_in(), security-checks.sh script (+2 more)

### Community 110 - "5. Linux Compatibility"
Cohesion: 0.29
Nodes (7): 5.1 Strategy, 5.2 Kernel baseline [Proposed], 5.3 Feature dependencies, 5.4 Distribution concerns, 5.5 Development host findings (2026-12-06) [Implemented: discovered], 5.6 Compatibility testing, 5. Linux Compatibility

### Community 111 - "targets.rs"
Cohesion: 0.31
Nodes (10): BUILT_IN, catalogue(), catalogue_has_no_duplicates_and_adds_configured_paths(), D1, D2, F, Kind, Dir (+2 more)

### Community 112 - "Verdict"
Cohesion: 0.22
Nodes (9): Integrity, Verdict, Missing, Modified, TooLarge, Unowned, Unreadable, Unverifiable (+1 more)

### Community 113 - "ConfigError"
Cohesion: 0.13
Nodes (14): ConfigError, Invalid, Io, Parse, TooLarge, ConfigSource, Defaults, Explicit (+6 more)

### Community 114 - ".call"
Cohesion: 0.33
Nodes (5): Call, clip(), Connection, io(), talks_to_a_fake_bus()

### Community 115 - "Algorithm"
Cohesion: 0.22
Nodes (8): Algorithm, Md5, Sha256, Expected, Reference, File, Link, Owned

### Community 116 - "ADR 0010: CLI inspection, rule management, diagnostics and notifications (Phase 5)"
Cohesion: 0.25
Nodes (8): ADR 0010: CLI inspection, rule management, diagnostics and notifications (Phase 5), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 117 - "test-vm.sh"
Cohesion: 0.32
Nodes (6): require_disk(), test-vm.sh script, usage(), deployments/, systemd [Planned, Phase 7], virtualization [Implemented: tooling]

### Community 118 - "Severity"
Cohesion: 0.25
Nodes (6): Severity, High, Info, Low, Medium, AlertFilter

### Community 119 - "ADR 0007: Atomic Red Team as a source of test scenarios"
Cohesion: 0.25
Nodes (8): ADR 0007: Atomic Red Team as a source of test scenarios, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 121 - "ADR 0011: Security and performance validation (Phase 6)"
Cohesion: 0.25
Nodes (8): ADR 0011: Security and performance validation (Phase 6), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 122 - "time.rs"
Cohesion: 0.38
Nodes (3): civil_from_days(), formats_known_instants(), rfc3339_utc()

### Community 123 - "args"
Cohesion: 0.28
Nodes (8): args(), Options, Output, Socket, Stdout, parse_requires_one_output_and_uid_for_socket(), parse_validates_ranges_and_sources(), run_without_object_is_unsupported()

### Community 124 - "reader"
Cohesion: 0.43
Nodes (6): full_queue_drops_and_counts(), Item, End, Event, Hello, reader()

### Community 125 - ".check"
Cohesion: 0.43
Nodes (3): Checker, ns(), clock_offset()

### Community 126 - "FileStatus"
Cohesion: 0.40
Nodes (5): FileStatus, Error, Missing, PermissionDenied, Present

## Knowledge Gaps
- **200 isolated node(s):** `TARGET_IDLE_CPU_PERCENT`, `TARGET_IDLE_RSS_MAX_MB`, `ALLOW_SPAWN`, `ALLOW_KILL`, `ALLOW_PRIV` (+195 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 795 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **11 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `HostPaths` connect `HostPaths` to `services.rs`, `files.rs`, `Serialize`, `storage.rs`, `platform.rs`, `StorageError`, `network.rs`, `packages.rs`, `health.rs`, `commands.rs`, `detect/mod.rs`, `SourceReport`, `pkgdb.rs`, `diag_cmds.rs`, `watch/mod.rs`, `output.rs`, `reconcile`, `scan.rs`, `integrity/mod.rs`, `config.rs`, `detect_cmds.rs`, `watch_cmds.rs`, `ConfigError`, `.check`?**
  _High betweenness centrality (0.059) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `HostPaths` (e.g. with `builtin_rules()` and `load_engine()`) actually correct?**
  _`HostPaths` has 2 INFERRED edges - model-reasoned connections that need verification._
- **What connects `TARGET_IDLE_CPU_PERCENT`, `TARGET_IDLE_RSS_MAX_MB`, `ALLOW_SPAWN` to the rest of the system?**
  _200 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `normalize.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.12043010752688173 - nodes in this community are weakly interconnected._
- **Why does `Config` connect `config.rs` to `HostPaths`, `notify/mod.rs`, `ebpf/src/main.rs`, `detect/run.rs`, `Serialize`, `storage.rs`, `kernel.rs`, `StorageError`, `facts.rs`, `scan.rs`, `integrity/mod.rs`, `health.rs`, `detect/mod.rs`?**
  _High betweenness centrality (0.053) - this node is a cross-community bridge._
- **Should `frame.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.14130434782608695 - nodes in this community are weakly interconnected._
- **Why does `RawEvent` connect `ebpf/src/main.rs` to `common/src/lib.rs`?**
  _High betweenness centrality (0.052) - this node is a cross-community bridge._