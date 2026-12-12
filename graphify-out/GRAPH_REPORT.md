# Graph Report - atala-linux-EDR  (2026-12-10)

## Corpus Check
- 137 files · ~136,508 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 50 file(s) not represented in the graph (top: .toml 40, (none) 4, .service 4)
- WARNING: 50 of 187 files seen (27%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 2233 nodes · 4932 edges · 133 communities (121 shown, 12 thin omitted)
- Extraction: 95% EXTRACTED · 5% INFERRED · 0% AMBIGUOUS · INFERRED: 260 edges (avg confidence: 0.82)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `049e789c`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- HostPaths
- detect/run.rs
- frame.rs
- common/src/lib.rs
- src/run.rs
- test-automation.sh
- services.rs
- lib.sh
- files.rs
- ebpf/src/main.rs
- collector_security_tests.rs
- storage.rs
- platform.rs
- event_store.rs
- kernel.rs
- Atala Linux Security Review Report
- StorageError
- facts.rs
- art_render.py
- network.rs
- cli.rs
- config.rs
- packages.rs
- .validate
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
- load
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
- health.rs
- Atala Linux
- run-tests.sh
- pkgdb.rs
- processes.rs
- atala-protocol
- check-repo.sh
- check-ebpf.sh
- discover-host.sh
- diag_cmds.rs
- aggregate-results.sh
- HashStatus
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
- LogLevel
- output.rs
- watch/mod.rs
- scan.rs
- integrity/mod.rs
- ChangeKind
- Event
- Config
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
- internal/README.md
- dbus.rs
- reply
- watch_cmds.rs
- install.sh
- measure-footprint.sh
- notify/mod.rs
- rules/
- detect/mod.rs
- rule_state.rs
- measure-ingest.sh
- security-checks.sh
- 5. Linux Compatibility
- tracefs.rs
- FactSource
- ConfigError
- .call
- check-units.sh
- ADR 0010: CLI inspection, rule management, diagnostics and notifications (Phase 5)
- test-vm.sh
- Severity
- 11 — Installation and Operations
- Writer
- ADR 0011: Security and performance validation (Phase 6)
- atala
- KernelCapabilities
- collector.rs
- compatibility/README.md
- ADR 0012: Per-user deployment with systemd (Phase 7)
- table
- Coverage
- test-automation.sh script
- run-atomics.sh
- deployments/
- protocol/src/lib.rs

## God Nodes (most connected - your core abstractions)
1. `HostPaths` - 113 edges
2. `StorageError` - 86 edges
3. `Store` - 45 edges
4. `LoadedConfig` - 42 edges
5. `Command` - 38 edges
6. `Outcome` - 37 edges
7. `Invocation` - 35 edges
8. `Config` - 35 edges
9. `Category` - 35 edges
10. `to_json()` - 34 edges

## Surprising Connections (you probably didn't know these)
- `Risks` --references--> `connect()`  [INFERRED]
  adr/0003-local-ipc.md → tests/integration/fake_sensor.py
- `detection_summary()` --references--> `LoadedConfig`  [EXTRACTED]
  cmd/atala/src/detect_cmds.rs → internal/src/config.rs
- `load()` --references--> `LiveFormats`  [INFERRED]
  sensor/rust/src/run.rs → internal/protocol/src/kernel.rs
- `alert_show_cmd()` --calls--> `severity()`  [INFERRED]
  cmd/atala/src/detect_cmds.rs → internal/src/detect/mod.rs
- `Command` --references--> `Severity`  [EXTRACTED]
  cmd/atala/src/cli.rs → internal/src/config.rs

## Import Cycles
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/network.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/packages.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/processes.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/services.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/scan.rs -> internal/src/watch/mod.rs`
- 2-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/sshkeys.rs -> internal/src/watch/mod.rs`
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/detect_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/diag_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/inspect_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/watch_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `internal/src/detect/mod.rs -> internal/src/detect/rule.rs -> internal/src/detect/mod.rs`
- 2-file cycle: `internal/src/integrity/mod.rs -> internal/src/integrity/pkgdb.rs -> internal/src/integrity/mod.rs`
- 2-file cycle: `internal/src/inventory/accounts.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/accounts.rs`
- 2-file cycle: `internal/src/inventory/files.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/files.rs`
- 2-file cycle: `internal/src/detect/glob.rs -> internal/src/detect/mod.rs -> internal/src/detect/glob.rs`
- 2-file cycle: `internal/src/notify/dbus.rs -> internal/src/notify/mod.rs -> internal/src/notify/dbus.rs`
- 3-file cycle: `internal/src/detect/glob.rs -> internal/src/detect/mod.rs -> internal/src/detect/rule.rs -> internal/src/detect/glob.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/config.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/watch/mod.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`

## Communities (133 total, 12 thin omitted)

### Community 0 - "HostPaths"
Cohesion: 0.26
Nodes (27): Invocation, collect_cmd(), config_init(), config_path(), config_show(), config_target(), config_validate(), events_cmd() (+19 more)

### Community 1 - "detect/run.rs"
Cohesion: 0.20
Nodes (12): every_rule_file_is_embedded_and_named_after_its_id(), load(), add_snapshot(), baseline_facts_since(), every_new_snapshot_is_compared_and_pruned_previous_is_replaced(), exec(), ids_are_not_reused_after_retention_and_gaps_are_noted(), MAX_LINEAGE_EVENTS (+4 more)

### Community 2 - "frame.rs"
Cohesion: 0.13
Nodes (17): decoder_survives_arbitrary_input(), FrameError, Closed, Empty, Io, Json, TooLarge, Truncated (+9 more)

### Community 3 - "common/src/lib.rs"
Cohesion: 0.04
Nodes (54): AF_INET, AF_INET6, AUX, BOOT_NS, CLOSE, COMM, COMM_LEN, DADDR (+46 more)

### Community 4 - "src/run.rs"
Cohesion: 0.08
Nodes (27): ns(), args(), clock_offset(), connect(), connect_refuses_unexpected_peer_uid(), drop_capabilities(), drop_privileges(), failed() (+19 more)

### Community 5 - "test-automation.sh"
Cohesion: 0.05
Nodes (4): ATALA_QUIET, ATALA_RESULTS_DIR, ATALA_VM_DIR, LC_ALL

### Community 6 - "services.rs"
Cohesion: 0.11
Nodes (27): collect(), collect_scope(), fixture_is_reported_unavailable(), merge(), merge_combines_states_and_paths(), parse_unit_files(), parse_units(), parses_systemctl_outputs_and_ignores_irrelevant_units() (+19 more)

### Community 7 - "lib.sh"
Cohesion: 0.09
Nodes (23): die(), EXIT_FAILURE, EXIT_MISSING_DEP, EXIT_OK, EXIT_UNSUPPORTED, EXIT_USAGE, have(), json_kv() (+15 more)

### Community 8 - "files.rs"
Cohesion: 0.20
Nodes (13): cfg(), collect(), FileRecord, FileStatus, Error, Missing, PermissionDenied, Present (+5 more)

### Community 9 - "ebpf/src/main.rs"
Cohesion: 0.05
Nodes (44): addr(), fork_then_exec_then_exit_tracks_parent(), lineage_table_is_bounded(), net_data(), network_transitions(), Normalizer, procfs_fallback_parses_stat_with_parens(), SWEEP_INTERVAL (+36 more)

### Community 11 - "collector_security_tests.rs"
Cohesion: 0.34
Nodes (16): collect_with(), hello(), me(), after_one_event(), Case, flood(), ipc_flood_accounts_for_every_event(), ipc_malformed_messages_mid_session_end_it_and_keep_earlier_events() (+8 more)

### Community 12 - "storage.rs"
Cohesion: 0.06
Nodes (28): hello_deadline_is_total_not_per_read(), COUNTER, VERSION, Baseline, IfMissing, Replace, creates_private_files_and_first_snapshot_is_baseline(), DB_FILE (+20 more)

### Community 13 - "platform.rs"
Cohesion: 0.16
Nodes (12): boot_time(), COMMAND_ENV, COMMAND_PATH, hidepid_is_parsed_from_proc_mount_only(), hidepid_restricts(), kernel_release(), MAX_COMMAND_OUTPUT, parse_hidepid() (+4 more)

### Community 14 - "event_store.rs"
Cohesion: 0.13
Nodes (15): EventShowJson, Summary, DEFAULT_EVENT_LIMIT, event_lookup_lineage_and_children(), events_round_trip_filter_and_limit(), full_database_refuses_events(), MAX_PROCESS_EVENTS, SessionCounters (+7 more)

### Community 15 - "kernel.rs"
Cohesion: 0.13
Nodes (22): CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN, Capabilities, Fixture, Formats, layout_mismatch_disables_source(), LiveFormats (+14 more)

### Community 16 - "Atala Linux Security Review Report"
Cohesion: 0.08
Nodes (21): Generating reports, reports/, Atala Linux Benchmark Report, Interpretation and limitations, Measurements vs. targets, Protocol, Repetitions, 1. Summary (+13 more)

### Community 17 - "StorageError"
Cohesion: 0.14
Nodes (13): IntegrityJson, ReconcileJson, ChangeFilter, json(), parse(), SCAN_COLUMNS, scan_info(), scan_row() (+5 more)

### Community 18 - "facts.rs"
Cohesion: 0.13
Nodes (28): baseline_differences_are_reported_once(), baseline_facts(), BASELINE_SOURCES, CHANGE_ATTRS, change_fact(), dir_name(), ev(), event_fact() (+20 more)

### Community 19 - "art_render.py"
Cohesion: 0.08
Nodes (24): ADR 0003: Local IPC mechanism, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required (+16 more)

### Community 20 - "network.rs"
Cohesion: 0.20
Nodes (15): collect(), decode_address(), decodes_ipv4_and_ipv6_addresses(), HEADER, no_tables_is_unavailable(), parse_table(), parses_tcp_table(), qualify_duplicates() (+7 more)

### Community 21 - "cli.rs"
Cohesion: 0.05
Nodes (54): basic_commands(), check_rule_id(), cmd(), Command, Alerts, AlertShow, Changes, ConfigInit (+46 more)

### Community 23 - "config.rs"
Cohesion: 0.20
Nodes (7): Allow, Detection, EXAMPLE, EXAMPLE_CONFIG, MAX_CONFIG_BYTES, SENSOR_SOURCES, SYSTEM_CONFIG

### Community 24 - "packages.rs"
Cohesion: 0.21
Nodes (17): collect(), collect_dpkg(), collect_pacman(), collect_rpm(), collects_pacman_fixture_and_reports_bad_entries(), detect_managers(), DPKG_STATUS, multi_arch_packages_get_distinct_keys() (+9 more)

### Community 25 - ".validate"
Cohesion: 0.25
Nodes (8): check_range(), defaults_are_valid(), detection_allowlist_is_validated(), example_config_parses_and_is_valid(), load_file(), range_and_path_problems_are_all_reported(), unknown_keys_are_rejected(), unsupported_privacy_settings_are_refused()

### Community 26 - "rust/src/main.rs"
Cohesion: 0.17
Nodes (10): EXIT_FAILURE, EXIT_UNSUPPORTED, EXIT_USAGE, main(), probe(), probe_plan(), probe_rendering_lists_blockers(), render_probe() (+2 more)

### Community 27 - "commands.rs"
Cohesion: 0.12
Nodes (15): atala_protocol_probe(), ConfigPathJson, ConfigPlace, lead_word(), monitoring_summary(), persistence_summary(), record_tables(), section() (+7 more)

### Community 28 - "detect_store.rs"
Cohesion: 0.13
Nodes (15): Outcome, Alert, ALERT_COLUMNS, alert_summary(), Committed, Cursor, DEFAULT_ALERT_LIMIT, MAX_EVIDENCE (+7 more)

### Community 29 - "scenario.rs"
Cohesion: 0.21
Nodes (15): Alert, benign_scenarios_raise_only_known_alerts(), check(), check_reports_missing_and_unexpected_alerts(), corpus(), engine(), evaluate(), FactSpec (+7 more)

### Community 30 - "detect/mod.rs"
Cohesion: 0.21
Nodes (12): builtin_rules(), clamp(), correlate_rule(), Engine, Fact, load_engine(), matches(), run_rule_tests() (+4 more)

### Community 31 - "Source"
Cohesion: 0.15
Nodes (16): collect(), Inventory, serialize_records(), Source, .ALL, Files, Groups, Packages (+8 more)

### Community 32 - "4. Security Model"
Cohesion: 0.14
Nodes (14): 4.1 Security goals, 4.2 Non-goals and honest limits, 4.3 Threat model (summary), 4.4 Privilege separation [Implemented, Phase 7], 4.5.1 Privilege review (Phase 6) [Implemented], 4.5.2 Deployment privileges (Phase 7) [Implemented], 4.5 Permitted privileged operations, 4.6 IPC security [Proposed] (+6 more)

### Community 33 - "7. Detection Strategy"
Cohesion: 0.18
Nodes (11): 7.1 Philosophy, 7.2 Signal sources, 7.3 Rule model, 7.4 Risk scoring, 7.5 Alerts, 7.6 Known limitations, 7.7 Evaluation, 7. Detection Strategy (+3 more)

### Community 34 - "test-sensor-vm.sh"
Cohesion: 0.12
Nodes (10): check(), copy_with_libs(), drops_counted(), every_record_accounted(), losses_explained(), section(), section_matches(), test-sensor-vm.sh script (+2 more)

### Community 35 - "2.1 Functional requirements"
Cohesion: 0.20
Nodes (9): 2.1 Functional requirements, 2.2 Non-functional requirements, 2.3 Constraints, 2. Requirements, CLI, Detection and alerts (Phases 4–5), Inventory (Phase 1), Persistence and integrity (Phase 3) (+1 more)

### Community 36 - "10. Development Roadmap"
Cohesion: 0.20
Nodes (10): 10. Development Roadmap, CLI direction, Phase 0 — Repository foundation [Implemented], Phase 1 — Read-only inventory [Implemented], Phase 2 — Runtime event collection [Implemented], Phase 3 — Persistence and integrity monitoring [Implemented], Phase 4 — Detection engine [Implemented], Phase 5 — CLI and notifications [Implemented] (+2 more)

### Community 37 - "load"
Cohesion: 0.27
Nodes (11): ConfigSource, Defaults, Explicit, System, User, invalid_file_is_an_error_not_a_fallback(), load(), load_prefers_user_file_then_system_then_defaults() (+3 more)

### Community 38 - "ADR 0004: Storage engine"
Cohesion: 0.22
Nodes (8): ADR 0004: Storage engine, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 39 - "[Unreleased]"
Cohesion: 0.11
Nodes (19): Added — Atomic Red Team rendering (ADR 0007), Added — CLI colour, Added — Phase 0: repository foundation, Added — Phase 1: read-only inventory, Added — Phase 2: runtime event collection, Added — Phase 3: persistence and integrity monitoring, Added — Phase 4: detection engine, Added — Phase 5: CLI and notifications (+11 more)

### Community 40 - "loadgen/src/main.rs"
Cohesion: 0.16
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
Nodes (19): ADR 0007: Atomic Red Team as a source of test scenarios, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required (+11 more)

### Community 48 - "measure-process.sh"
Cohesion: 0.39
Nodes (7): cpu_ticks(), page_rss_kb(), measure-process.sh script, TARGET_IDLE_CPU_PERCENT, TARGET_IDLE_RSS_MAX_MB, uptime_s(), usage()

### Community 49 - "rule.rs"
Cohesion: 0.11
Nodes (26): BASELINE_FIELDS, CHANGE_FIELDS, COMMON_FIELDS, compile(), compiles_a_valid_rule_and_expands_home(), ConditionSpec, correlation_rules_are_validated(), EVENT_FIELDS (+18 more)

### Community 50 - "3. System Architecture"
Cohesion: 0.25
Nodes (8): 3.1 Overview, 3.2 Components, 3.3 Data flow and backpressure, 3.4 Event schema (direction), 3.5 Module map, 3.6 What exists now [Implemented], 3.7 Open questions, 3. System Architecture

### Community 51 - "6. Performance Requirements"
Cohesion: 0.15
Nodes (13): 6.1 Targets, 6.2 Design rules for staying lightweight [Proposed], 6.3 Measurement methodology [Implemented: tooling], 6.4 Results (Phase 6, 2026-12-07), 6.5 Reporting rules, 6. Performance Requirements, Collector ingest (host, 50,000 events per rate, default queue 8,192), CPU and memory (+5 more)

### Community 52 - "SourceReport"
Cohesion: 0.21
Nodes (12): collect_groups(), collect_users(), Group, group_members_are_split(), is_skippable(), NSS_NOTE, parse_group(), parse_passwd() (+4 more)

### Community 53 - "devtools.sh"
Cohesion: 0.29
Nodes (4): devtools.sh script, SHELLCHECK_IMAGE, SHFMT_FLAGS, SHFMT_IMAGE

### Community 54 - "1. Project Overview"
Cohesion: 0.29
Nodes (7): 1.1 Purpose, 1.2 Scope, 1.3 Principles, 1.4 Current state (Phase 1), 1.5 Users and environment, 1.6 Naming, 1. Project Overview

### Community 55 - "health.rs"
Cohesion: 0.19
Nodes (19): Check, check(), CheckStatus, Degraded, Error, Ok, Unavailable, collector_listening() (+11 more)

### Community 56 - "Atala Linux"
Cohesion: 0.14
Nodes (14): 1. Check the host, 2. Install from source, 3. Or install the Arch Linux / Manjaro package, 4. Verify, 5. Configure, Atala Linux, Documentation, Install (+6 more)

### Community 57 - "run-tests.sh"
Cohesion: 0.35
Nodes (13): cargo_suite(), record(), run_automation(), run_integration(), run_performance(), run_quality(), run_security_ipc(), run_security_static() (+5 more)

### Community 58 - "pkgdb.rs"
Cohesion: 0.10
Nodes (30): Algorithm, Md5, Sha256, database_mtime(), DB_MARKERS, DbKind, Dpkg, Pacman (+22 more)

### Community 59 - "processes.rs"
Cohesion: 0.18
Nodes (16): collect(), collects_from_fixture_without_command_lines(), ExeStatus, Available, Deleted, KernelThread, PermissionDenied, Unavailable (+8 more)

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
Cohesion: 0.21
Nodes (16): PHASE, VERSION, ConfigShowJson, Config, build_report(), detection_section(), diagnostics_cmd(), os_release() (+8 more)

### Community 65 - "aggregate-results.sh"
Cohesion: 0.70
Nodes (4): collect(), render(), aggregate-results.sh script, usage()

### Community 66 - "HashStatus"
Cohesion: 0.25
Nodes (8): HashStatus, Computed, Disabled, Error, NotApplicable, NotRegularFile, PermissionDenied, TooLarge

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

### Community 80 - "LogLevel"
Cohesion: 0.29
Nodes (6): General, LogLevel, Debug, Error, Info, Warn

### Community 81 - "output.rs"
Cohesion: 0.10
Nodes (29): colour_error_prefix(), main(), cell(), cell_style(), COLOR, color_on(), color_wanted(), colour_keeps_alignment_and_styles_only_status_columns() (+21 more)

### Community 82 - "watch/mod.rs"
Cohesion: 0.16
Nodes (25): added_or_removed(), aliased_locations_are_scanned_once(), Change, detects_added_removed_and_modified_files(), diff_group(), Entry, entry_limit_truncates_without_false_removals(), FieldChange (+17 more)

### Community 83 - "scan.rs"
Cohesion: 0.16
Nodes (18): file_type_name(), TargetState, Error, Missing, PermissionDenied, Present, Truncated, Unavailable (+10 more)

### Community 84 - "integrity/mod.rs"
Cohesion: 0.14
Nodes (23): CacheEntry, cfg(), Checker, dpkg_md5_and_unsupported_databases(), file_limit_marks_directory_truncated(), Integrity, IntegrityScan, IntegritySummary (+15 more)

### Community 85 - "ChangeKind"
Cohesion: 0.25
Nodes (6): ChangeKind, Added, CoverageLost, CoverageRestored, Modified, Removed

### Community 86 - "Event"
Cohesion: 0.10
Nodes (23): detail_formats_sockets(), Event, EVENT_SCHEMA, EventData, NetConnect, NetListen, ProcessExec, ProcessExit (+15 more)

### Community 87 - "Config"
Cohesion: 0.10
Nodes (10): Collector, Config, Integrity, Inventory, Ipc, Privacy, Retention, Sensor (+2 more)

### Community 88 - "Category"
Cohesion: 0.11
Nodes (21): Category, .ALL, Autostart, Cron, Executables, .PERSISTENCE, SensitiveConfig, ShellStartup (+13 more)

### Community 89 - "sshkeys.rs"
Cohesion: 0.21
Nodes (12): B64, base64_decode(), base64_encode_unpadded(), base64_round_trip(), fingerprints_options_and_no_comments(), FP, is_key_type(), KEY (+4 more)

### Community 90 - "Glob"
Cohesion: 0.19
Nodes (11): Glob, literal_and_wildcards(), m(), MAX_PATTERN_BYTES, rejects_bad_patterns_and_stays_fast(), Token, Any, Char (+3 more)

### Community 91 - "Message"
Cohesion: 0.28
Nodes (7): Message, Event, Goodbye, Hello, Stats, SensorStats, stats_round_trip()

### Community 92 - "hashing.rs"
Cohesion: 0.15
Nodes (15): digest_file(), fifos_devices_and_links_are_refused_without_blocking(), Follow, No, Yes, HashError, Other, PermissionDenied (+7 more)

### Community 93 - "StorageError"
Cohesion: 0.09
Nodes (13): json(), parse(), severity_rank(), Store, to_u64(), io_err(), StorageError, Full (+5 more)

### Community 94 - "protocol/src/lib.rs"
Cohesion: 0.53
Nodes (3): peer_cred(), PeerCred, socketpair_peer_is_this_process()

### Community 95 - "RuleCategory"
Cohesion: 0.18
Nodes (10): RuleCategory, .ALL, Baseline, Correlation, Filesystem, Integrity, Monitoring, Network (+2 more)

### Community 96 - "ADR 0009: Detection engine (Phase 4)"
Cohesion: 0.25
Nodes (8): ADR 0009: Detection engine (Phase 4), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 97 - "detect_cmds.rs"
Cohesion: 0.15
Nodes (22): alert_show_cmd(), alerts_table(), correlations_using(), detection_summary(), DetectJson, Disabled, RulesDisable, disabled_text() (+14 more)

### Community 98 - "internal/README.md"
Cohesion: 0.09
Nodes (18): automation/, Conventions, Environment variables, Exit codes, Scripts, 9.1 Commitments, 9.2 Never collected by default, 9.3 Collected (+10 more)

### Community 99 - "dbus.rs"
Cohesion: 0.10
Nodes (21): addresses(), BusAddress, Abstract, Path, CALL_TIMEOUT, ERROR, FIELD_DESTINATION, FIELD_ERROR_NAME (+13 more)

### Community 100 - "reply"
Cohesion: 0.21
Nodes (16): Call, hello_message_layout(), message(), notify_body(), notify_body_layout(), parse_message(), parses_replies_and_rejects_garbage(), Reader (+8 more)

### Community 101 - "watch_cmds.rs"
Cohesion: 0.14
Nodes (20): detect_json(), DetectionResult, run_detection(), opt(), changes_cmd(), changes_table(), detect_after(), Detected (+12 more)

### Community 102 - "install.sh"
Cohesion: 0.19
Nodes (18): act(), die(), do_install(), do_status(), do_uninstall(), EXIT_FAILURE, EXIT_OK, EXIT_USAGE (+10 more)

### Community 103 - "measure-footprint.sh"
Cohesion: 0.67
Nodes (3): measure-footprint.sh script, TARGET_INSTALL_MB, usage()

### Community 104 - "notify/mod.rs"
Cohesion: 0.18
Nodes (20): Alerts, AlertSummary, alert(), clean(), cleans_markup_controls_and_length(), disabled_or_nothing_eligible_sends_nothing(), for_alerts(), MAX_FIELD_CHARS (+12 more)

### Community 105 - "rules/"
Cohesion: 0.50
Nodes (4): Fields, Requirements for every rule, Rule format, rules/

### Community 106 - "detect/mod.rs"
Cohesion: 0.20
Nodes (16): correlation_pairs_signals_within_the_window_once(), Detection, disabled_rules_do_not_match(), engine(), Evidence, exec(), fact(), MAX_PAIRS_PER_RULE (+8 more)

### Community 107 - "rule_state.rs"
Cohesion: 0.31
Nodes (3): disable_enable_round_trip(), RuleOverride, Store

### Community 108 - "measure-ingest.sh"
Cohesion: 0.29
Nodes (9): atala(), cpu_percent(), cpu_ticks(), measure-ingest.sh script, status_kb(), TARGET_IDLE_CPU_PERCENT, TARGET_IDLE_RSS_MAX_MB, uptime_s() (+1 more)

### Community 109 - "security-checks.sh"
Cohesion: 0.33
Nodes (10): ALLOW_KILL, ALLOW_PRIV, ALLOW_SPAWN, ALLOW_WRITE, not_ok(), ok(), only_in(), security-checks.sh script (+2 more)

### Community 110 - "5. Linux Compatibility"
Cohesion: 0.29
Nodes (7): 5.1 Strategy, 5.2 Kernel baseline [Proposed], 5.3 Feature dependencies, 5.4 Distribution concerns, 5.5 Development host findings (2026-12-06) [Implemented: discovered], 5.6 Compatibility testing, 5. Linux Compatibility

### Community 111 - "tracefs.rs"
Cohesion: 0.18
Nodes (12): EXEC_FORMAT, Field, Format, garbage_is_ignored(), INET_FORMAT, locate(), Location, Readable (+4 more)

### Community 112 - "FactSource"
Cohesion: 0.17
Nodes (14): FactSource, Baseline, Change, Event, compile_conditions(), Condition, expand(), fields_for() (+6 more)

### Community 113 - "ConfigError"
Cohesion: 0.22
Nodes (5): ConfigError, Invalid, Io, Parse, TooLarge

### Community 114 - ".call"
Cohesion: 0.38
Nodes (4): clip(), Connection, io(), talks_to_a_fake_bus()

### Community 115 - "check-units.sh"
Cohesion: 0.22
Nodes (12): exposure(), hardened(), HARDENING_KEYS, not_ok(), ok(), SENSOR_CAPS, SENSOR_MAX_EXPOSURE, check-units.sh script (+4 more)

### Community 116 - "ADR 0010: CLI inspection, rule management, diagnostics and notifications (Phase 5)"
Cohesion: 0.25
Nodes (8): ADR 0010: CLI inspection, rule management, diagnostics and notifications (Phase 5), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 117 - "test-vm.sh"
Cohesion: 0.83
Nodes (3): require_disk(), test-vm.sh script, usage()

### Community 118 - "Severity"
Cohesion: 0.25
Nodes (6): Severity, High, Info, Low, Medium, AlertFilter

### Community 119 - "11 — Installation and Operations"
Cohesion: 0.14
Nodes (14): 11.1 What runs where, 11.2 Requirements, 11.3 Install, 11.4 Configuration, 11.5 Upgrade, 11.6 Uninstall, 11.7 Recovery, 11.8 Hardening summary (+6 more)

### Community 121 - "ADR 0011: Security and performance validation (Phase 6)"
Cohesion: 0.25
Nodes (8): ADR 0011: Security and performance validation (Phase 6), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 122 - "atala"
Cohesion: 0.17
Nodes (12): atala(), test_cli_config_init_path_show(), test_cli_config_validate(), test_cli_detect_raises_explained_alerts(), test_cli_events_collect_with_synthetic_sensor(), test_cli_inventory_excludes_command_lines(), test_cli_inventory_json(), test_cli_reconcile_detects_persistence_changes() (+4 more)

### Community 123 - "KernelCapabilities"
Cohesion: 0.24
Nodes (7): KernelCapabilities, Tracepoint, TracepointState, Available, Missing, NoTracefs, Unreadable

### Community 124 - "collector.rs"
Cohesion: 0.10
Nodes (31): ACCEPT_POLL, bind(), collect(), CollectorError, Setup, Storage, exec_paths_are_resolved_from_proc(), frame_reason() (+23 more)

### Community 125 - "compatibility/README.md"
Cohesion: 0.25
Nodes (6): Distribution Matrix, Planned test distributions, Kernel Matrix, Planned test kernels (Phase 2), compatibility/, Rules

### Community 126 - "ADR 0012: Per-user deployment with systemd (Phase 7)"
Cohesion: 0.25
Nodes (8): ADR 0012: Per-user deployment with systemd (Phase 7), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 127 - "table"
Cohesion: 0.50
Nodes (7): euid(), event_show_cmd(), event_time(), events_table(), exec_path(), table(), table_aligns_and_truncates()

### Community 128 - "Coverage"
Cohesion: 0.25
Nodes (5): Coverage, Complete, Partial, Unavailable, SourceReport<T>

### Community 129 - "test-automation.sh script"
Cohesion: 0.33
Nodes (6): have(), test-automation.sh script, skip(), t(), test_vm_lifecycle(), usage()

### Community 131 - "deployments/"
Cohesion: 0.67
Nodes (3): deployments/, systemd [Implemented], virtualization [Implemented: tooling]

## Knowledge Gaps
- **213 isolated node(s):** `SENSOR_MAX_EXPOSURE`, `USER_MAX_EXPOSURE`, `SENSOR_CAPS`, `HARDENING_KEYS`, `ALLOW_SPAWN` (+208 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 852 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **12 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `StorageError` connect `StorageError` to `detect/run.rs`, `rule_state.rs`, `storage.rs`, `detect_store.rs`, `event_store.rs`, `StorageError`, `facts.rs`, `collector.rs`?**
  _High betweenness centrality (0.068) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `HostPaths` (e.g. with `builtin_rules()` and `load_engine()`) actually correct?**
  _`HostPaths` has 2 INFERRED edges - model-reasoned connections that need verification._
- **What connects `SENSOR_MAX_EXPOSURE`, `USER_MAX_EXPOSURE`, `SENSOR_CAPS` to the rest of the system?**
  _213 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `frame.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.12615384615384614 - nodes in this community are weakly interconnected._
- **Why does `RawEvent` connect `ebpf/src/main.rs` to `common/src/lib.rs`?**
  _High betweenness centrality (0.049) - this node is a cross-community bridge._
- **Should `common/src/lib.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.03636363636363636 - nodes in this community are weakly interconnected._
- **Why does `HostPaths` connect `HostPaths` to `services.rs`, `files.rs`, `storage.rs`, `platform.rs`, `StorageError`, `network.rs`, `config.rs`, `packages.rs`, `commands.rs`, `detect/mod.rs`, `Source`, `load`, `SourceReport`, `health.rs`, `pkgdb.rs`, `processes.rs`, `diag_cmds.rs`, `output.rs`, `watch/mod.rs`, `scan.rs`, `integrity/mod.rs`, `Config`, `detect_cmds.rs`, `watch_cmds.rs`, `table`?**
  _High betweenness centrality (0.047) - this node is a cross-community bridge._