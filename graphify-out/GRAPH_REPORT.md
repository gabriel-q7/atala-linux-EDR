# Graph Report - atala-linux-EDR  (2026-12-06)

## Corpus Check
- 118 files · ~92,664 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 35 file(s) not represented in the graph (top: .toml 32, (none) 3)
- WARNING: 35 of 153 files seen (23%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 1750 nodes · 3734 edges · 107 communities (96 shown, 11 thin omitted)
- Extraction: 96% EXTRACTED · 4% INFERRED · 0% AMBIGUOUS · INFERRED: 137 edges (avg confidence: 0.82)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `06b7e137`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- HostPaths
- StorageError
- frame.rs
- common/src/lib.rs
- src/run.rs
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
- facts.rs
- fake_sensor.py
- network.rs
- cli.rs
- tracefs.rs
- packages.rs
- health.rs
- rust/src/main.rs
- 8. Testing Strategy
- detect_store.rs
- internal/src/lib.rs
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
- 05-linux-compatibility.md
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
- Coverage
- devtools.sh
- 1. Project Overview
- serve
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
- Rule
- watch/mod.rs
- scan.rs
- integrity/mod.rs
- ChangeKind
- event.rs
- config.rs
- Category
- sshkeys.rs
- Glob
- Message
- hashing.rs
- FactSource
- protocol/src/lib.rs
- RuleCategory
- ADR 0009: Detection engine (Phase 4)
- Detection
- 9. Privacy Policy
- HashStatus
- EventData
- time.rs
- CollectorError
- measure-footprint.sh
- locate
- rules/
- deployments/

## God Nodes (most connected - your core abstractions)
1. `HostPaths` - 94 edges
2. `StorageError` - 69 edges
3. `Store` - 36 edges
4. `Category` - 35 edges
5. `LoadedConfig` - 34 edges
6. `Event` - 31 edges
7. `Config` - 30 edges
8. `Entry` - 30 edges
9. `Command` - 29 edges
10. `Outcome` - 27 edges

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
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/services.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/packages.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/processes.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/scan.rs -> internal/src/watch/mod.rs`
- 2-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/sshkeys.rs -> internal/src/watch/mod.rs`
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/detect_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/watch_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `internal/src/detect/mod.rs -> internal/src/detect/rule.rs -> internal/src/detect/mod.rs`
- 2-file cycle: `internal/src/detect/glob.rs -> internal/src/detect/mod.rs -> internal/src/detect/glob.rs`
- 2-file cycle: `internal/src/inventory/files.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/files.rs`
- 2-file cycle: `internal/src/inventory/accounts.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/accounts.rs`
- 3-file cycle: `internal/src/detect/glob.rs -> internal/src/detect/mod.rs -> internal/src/detect/rule.rs -> internal/src/detect/glob.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/config.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/watch/mod.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 3-file cycle: `internal/src/integrity/mod.rs -> internal/src/watch/mod.rs -> internal/src/watch/scan.rs -> internal/src/integrity/mod.rs`
- 3-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/scan.rs -> internal/src/watch/targets.rs -> internal/src/watch/mod.rs`
- 3-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/scan.rs -> internal/src/watch/sshkeys.rs -> internal/src/watch/mod.rs`
- 4-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/config.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`

## Communities (107 total, 11 thin omitted)

### Community 0 - "HostPaths"
Cohesion: 0.07
Nodes (72): Invocation, atala_protocol_probe(), collect_cmd(), config_validate(), euid(), events_cmd(), health_cmd(), inventory_cmd() (+64 more)

### Community 1 - "StorageError"
Cohesion: 0.10
Nodes (14): alert_summary(), json(), parse(), severity_rank(), Store, to_u64(), io_err(), StorageError (+6 more)

### Community 2 - "frame.rs"
Cohesion: 0.14
Nodes (17): decoder_survives_arbitrary_input(), FrameError, Closed, Empty, Io, Json, TooLarge, Truncated (+9 more)

### Community 3 - "common/src/lib.rs"
Cohesion: 0.04
Nodes (54): AF_INET, AF_INET6, AUX, BOOT_NS, CLOSE, COMM, COMM_LEN, DADDR (+46 more)

### Community 4 - "src/run.rs"
Cohesion: 0.07
Nodes (24): main(), args(), clock_offset(), connect(), connect_refuses_unexpected_peer_uid(), drop_privileges(), failed(), IDLE_SLEEP (+16 more)

### Community 5 - "test-automation.sh"
Cohesion: 0.05
Nodes (20): atala(), ATALA_QUIET, ATALA_RESULTS_DIR, ATALA_VM_DIR, have(), LC_ALL, test-automation.sh script, skip() (+12 more)

### Community 6 - "services.rs"
Cohesion: 0.11
Nodes (28): collect(), collect_scope(), fixture_is_reported_unavailable(), merge(), merge_combines_states_and_paths(), parse_unit_files(), parse_units(), parses_systemctl_outputs_and_ignores_irrelevant_units() (+20 more)

### Community 7 - "lib.sh"
Cohesion: 0.09
Nodes (23): die(), EXIT_FAILURE, EXIT_MISSING_DEP, EXIT_OK, EXIT_UNSUPPORTED, EXIT_USAGE, have(), json_kv() (+15 more)

### Community 8 - "files.rs"
Cohesion: 0.18
Nodes (13): cfg(), collect(), FileRecord, FileStatus, Error, Missing, PermissionDenied, Present (+5 more)

### Community 9 - "ebpf/src/main.rs"
Cohesion: 0.05
Nodes (43): addr(), fork_then_exec_then_exit_tracks_parent(), lineage_table_is_bounded(), net_data(), network_transitions(), Normalizer, procfs_fallback_parses_stat_with_parens(), unknown_parent_without_procfs() (+35 more)

### Community 10 - "mod.rs"
Cohesion: 0.21
Nodes (13): collect_groups(), collect_users(), Group, group_members_are_split(), is_skippable(), NSS_NOTE, parse_group(), parse_passwd() (+5 more)

### Community 11 - "collector.rs"
Cohesion: 0.19
Nodes (20): ACCEPT_POLL, bind(), collect(), Setup, hello(), HELLO_TIMEOUT, invalid_events_are_counted_not_stored(), me() (+12 more)

### Community 12 - "storage.rs"
Cohesion: 0.09
Nodes (19): refuses_foreign_files_and_shared_dirs(), TempDir, Baseline, IfMissing, Replace, creates_private_files_and_first_snapshot_is_baseline(), DB_FILE, fixture_inventory() (+11 more)

### Community 13 - "platform.rs"
Cohesion: 0.15
Nodes (11): boot_time(), current_uids(), hidepid_is_parsed_from_proc_mount_only(), hidepid_restricts(), kernel_release(), MAX_COMMAND_OUTPUT, parse_hidepid(), proc_hidepid() (+3 more)

### Community 14 - "event_store.rs"
Cohesion: 0.17
Nodes (9): DEFAULT_EVENT_LIMIT, event(), events_round_trip_filter_and_limit(), full_database_refuses_events(), sessions_record_counters_and_prune(), SessionStart, start(), Store (+1 more)

### Community 15 - "kernel.rs"
Cohesion: 0.16
Nodes (18): CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN, Capabilities, layout_mismatch_disables_source(), MIN_KERNEL, offset_of(), parse_lockdown() (+10 more)

### Community 16 - "Atala Linux Security Review Report"
Cohesion: 0.08
Nodes (21): Generating reports, reports/, Atala Linux Benchmark Report, Interpretation and limitations, Measurements vs. targets, Protocol, Repetitions, 1. Summary (+13 more)

### Community 17 - "StorageError"
Cohesion: 0.12
Nodes (13): IntegrityJson, ReconcileJson, config(), json(), parse(), SCAN_COLUMNS, scan_info(), scan_row() (+5 more)

### Community 18 - "facts.rs"
Cohesion: 0.13
Nodes (22): baseline_differences_are_reported_once(), baseline_facts(), BASELINE_SOURCES, CHANGE_ATTRS, change_fact(), dir_name(), ev(), event_fact() (+14 more)

### Community 19 - "fake_sensor.py"
Cohesion: 0.15
Nodes (11): ADR 0003: Local IPC mechanism, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required (+3 more)

### Community 20 - "network.rs"
Cohesion: 0.23
Nodes (13): collect(), decode_address(), decodes_ipv4_and_ipv6_addresses(), HEADER, no_tables_is_unavailable(), parse_table(), parses_tcp_table(), resolves_owner_from_fd_links() (+5 more)

### Community 21 - "cli.rs"
Cohesion: 0.05
Nodes (50): basic_commands(), cmd(), Command, Alerts, AlertShow, Changes, ConfigValidate, Detect (+42 more)

### Community 23 - "tracefs.rs"
Cohesion: 0.20
Nodes (12): Fixture, Formats, LiveFormats, EXEC_FORMAT, Field, Format, format_path(), garbage_is_ignored() (+4 more)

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

### Community 28 - "detect_store.rs"
Cohesion: 0.12
Nodes (19): exec(), gather_facts(), MAX_LINEAGE_EVENTS, Outcome, run(), runs_are_incremental_deduplicated_and_lineage_spans_runs(), SIGNAL_RETENTION_S, Alert (+11 more)

### Community 30 - "detect/mod.rs"
Cohesion: 0.18
Nodes (16): clamp(), correlate_rule(), correlation_pairs_signals_within_the_window_once(), disabled_rules_do_not_match(), exec(), Fact, fact(), matches() (+8 more)

### Community 31 - "Source"
Cohesion: 0.15
Nodes (15): collect(), Inventory, serialize_records(), Source, .ALL, Files, Groups, Packages (+7 more)

### Community 32 - "4. Security Model"
Cohesion: 0.17
Nodes (12): 4.1 Security goals, 4.2 Non-goals and honest limits, 4.3 Threat model (summary), 4.4 Privilege separation [Proposed], 4.5 Permitted privileged operations, 4.6 IPC security [Proposed], 4.7 Handling untrusted data, 4.8 Automation safety [Implemented] (+4 more)

### Community 33 - "7. Detection Strategy"
Cohesion: 0.25
Nodes (8): 7.1 Philosophy, 7.2 Signal sources, 7.3 Rule model, 7.4 Risk scoring, 7.5 Alerts, 7.6 Known limitations, 7.7 Evaluation [Planned, Phase 6], 7. Detection Strategy

### Community 34 - "test-sensor-vm.sh"
Cohesion: 0.27
Nodes (4): check(), copy_with_libs(), test-sensor-vm.sh script, usage()

### Community 35 - "2.1 Functional requirements"
Cohesion: 0.20
Nodes (9): 2.1 Functional requirements, 2.2 Non-functional requirements, 2.3 Constraints, 2. Requirements, CLI, Detection and alerts (Phases 4–5), Inventory (Phase 1), Persistence and integrity (Phase 3) (+1 more)

### Community 36 - "10. Development Roadmap"
Cohesion: 0.20
Nodes (10): 10. Development Roadmap, CLI direction, Phase 0 — Repository foundation [Implemented], Phase 1 — Read-only inventory [Implemented], Phase 2 — Runtime event collection [Implemented], Phase 3 — Persistence and integrity monitoring [Implemented], Phase 4 — Detection engine [Implemented], Phase 5 — CLI and notifications [Planned] (+2 more)

### Community 37 - "KernelCapabilities"
Cohesion: 0.24
Nodes (7): KernelCapabilities, Tracepoint, TracepointState, Available, Missing, NoTracefs, Unreadable

### Community 38 - "ADR 0004: Storage engine"
Cohesion: 0.22
Nodes (8): ADR 0004: Storage engine, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 39 - "[Unreleased]"
Cohesion: 0.18
Nodes (10): Added — Phase 0: repository foundation, Added — Phase 1: read-only inventory, Added — Phase 2: runtime event collection, Added — Phase 3: persistence and integrity monitoring, Added — Phase 4: detection engine, Added — test scenarios, Changed, Changed — Phase 2 (+2 more)

### Community 40 - "05-linux-compatibility.md"
Cohesion: 0.13
Nodes (13): Distribution Matrix, Planned test distributions, Kernel Matrix, Planned test kernels (Phase 2), compatibility/, Rules, 5.1 Strategy, 5.2 Kernel baseline [Proposed] (+5 more)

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

### Community 47 - "08-testing-strategy.md"
Cohesion: 0.11
Nodes (16): ADR 0007: Atomic Red Team as a source of test scenarios, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required (+8 more)

### Community 48 - "measure-process.sh"
Cohesion: 0.39
Nodes (7): cpu_ticks(), page_rss_kb(), measure-process.sh script, TARGET_IDLE_CPU_PERCENT, TARGET_IDLE_RSS_MAX_MB, uptime_s(), usage()

### Community 49 - "rule.rs"
Cohesion: 0.13
Nodes (23): BASELINE_FIELDS, CHANGE_FIELDS, COMMON_FIELDS, compile(), compiles_a_valid_rule_and_expands_home(), ConditionSpec, correlation_rules_are_validated(), EVENT_FIELDS (+15 more)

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

### Community 55 - "serve"
Cohesion: 0.19
Nodes (8): Item, End, Event, Hello, reader(), serve(), Session, Shared

### Community 56 - "Atala Linux"
Cohesion: 0.29
Nodes (7): Atala Linux, Documentation, License, Principles, Quick start, Repository layout, What exists today

### Community 57 - "run-tests.sh"
Cohesion: 0.67
Nodes (5): record(), run_automation(), run_unit(), run-tests.sh script, usage()

### Community 58 - "pkgdb.rs"
Cohesion: 0.10
Nodes (29): Algorithm, Md5, Sha256, database_mtime(), DB_MARKERS, DbKind, Dpkg, Pacman (+21 more)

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
Nodes (5): Implemented modules (Phases 1–4), internal/ — `atala-core`, Planned modules, `protocol/` — `atala-protocol`, Rules for every module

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

### Community 80 - "Rule"
Cohesion: 0.22
Nodes (10): every_rule_file_is_embedded_and_named_after_its_id(), FILES, load(), rules!, Engine, engine(), every_builtin_rule_passes_its_fixtures(), load_engine() (+2 more)

### Community 82 - "watch/mod.rs"
Cohesion: 0.19
Nodes (21): added_or_removed(), aliased_locations_are_scanned_once(), Change, detects_added_removed_and_modified_files(), diff_group(), Entry, entry_limit_truncates_without_false_removals(), FieldChange (+13 more)

### Community 83 - "scan.rs"
Cohesion: 0.14
Nodes (21): CacheEntry, IntegritySummary, TargetReport, TargetState, Error, Missing, PermissionDenied, Present (+13 more)

### Community 84 - "integrity/mod.rs"
Cohesion: 0.13
Nodes (21): cfg(), Checker, dpkg_md5_and_unsupported_databases(), file_limit_marks_directory_truncated(), Integrity, IntegrityScan, ns(), pacman_fixture() (+13 more)

### Community 85 - "ChangeKind"
Cohesion: 0.25
Nodes (6): ChangeKind, Added, CoverageLost, CoverageRestored, Modified, Removed

### Community 86 - "event.rs"
Cohesion: 0.13
Nodes (16): detail_formats_sockets(), Event, EVENT_SCHEMA, exec_event(), json_shape_is_stable(), KINDS, MAX_COMM_BYTES, MAX_PATH_BYTES (+8 more)

### Community 87 - "config.rs"
Cohesion: 0.05
Nodes (43): Allow, check_range(), Collector, Config, ConfigError, Invalid, Io, Parse (+35 more)

### Community 88 - "Category"
Cohesion: 0.11
Nodes (22): Category, .ALL, Autostart, Cron, Executables, .PERSISTENCE, SensitiveConfig, ShellStartup (+14 more)

### Community 89 - "sshkeys.rs"
Cohesion: 0.23
Nodes (12): B64, base64_decode(), base64_encode_unpadded(), base64_round_trip(), fingerprints_options_and_no_comments(), FP, is_key_type(), KEY (+4 more)

### Community 90 - "Glob"
Cohesion: 0.19
Nodes (11): Glob, literal_and_wildcards(), m(), MAX_PATTERN_BYTES, rejects_bad_patterns_and_stays_fast(), Token, Any, Char (+3 more)

### Community 91 - "Message"
Cohesion: 0.22
Nodes (8): Message, Event, Goodbye, Hello, Stats, SensorStats, stats_round_trip(), SessionInfo

### Community 92 - "hashing.rs"
Cohesion: 0.24
Nodes (8): digest_file(), HashError, Other, PermissionDenied, TooLarge, hex(), sha256_file(), sha256_md5_and_limits()

### Community 93 - "FactSource"
Cohesion: 0.19
Nodes (14): FactSource, Baseline, Change, Event, compile_conditions(), Condition, expand(), fields_for() (+6 more)

### Community 94 - "protocol/src/lib.rs"
Cohesion: 0.31
Nodes (5): DEFAULT_MAX_FRAME_BYTES, PROTOCOL_VERSION, peer_cred(), PeerCred, socketpair_peer_is_this_process()

### Community 95 - "RuleCategory"
Cohesion: 0.18
Nodes (10): RuleCategory, .ALL, Baseline, Correlation, Filesystem, Integrity, Monitoring, Network (+2 more)

### Community 96 - "ADR 0009: Detection engine (Phase 4)"
Cohesion: 0.25
Nodes (8): ADR 0009: Detection engine (Phase 4), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 97 - "Detection"
Cohesion: 0.32
Nodes (8): Detection, Evidence, Term, RuleInfo, RuleKind, Correlation, Signal, AlertData

### Community 98 - "9. Privacy Policy"
Cohesion: 0.33
Nodes (6): 9.1 Commitments, 9.2 Never collected by default, 9.3 Collected, 9.4 Retention, 9.5 Development automation, 9. Privacy Policy

### Community 99 - "HashStatus"
Cohesion: 0.25
Nodes (8): HashStatus, Computed, Disabled, Error, NotApplicable, NotRegularFile, PermissionDenied, TooLarge

### Community 100 - "EventData"
Cohesion: 0.33
Nodes (5): EventData, NetConnect, NetListen, ProcessExec, ProcessExit

### Community 101 - "time.rs"
Cohesion: 0.47
Nodes (3): civil_from_days(), formats_known_instants(), rfc3339_utc()

### Community 103 - "measure-footprint.sh"
Cohesion: 0.67
Nodes (3): measure-footprint.sh script, TARGET_INSTALL_MB, usage()

### Community 104 - "locate"
Cohesion: 0.67
Nodes (4): locate(), Location, Readable, Unreadable

### Community 105 - "rules/"
Cohesion: 0.50
Nodes (4): Fields, Requirements for every rule, Rule format, rules/

### Community 106 - "deployments/"
Cohesion: 0.67
Nodes (3): deployments/, systemd [Planned, Phase 7], virtualization [Implemented: tooling]

## Knowledge Gaps
- **172 isolated node(s):** `Help`, `Version`, `Status`, `Health`, `Inventory` (+167 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 686 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **11 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `HostPaths` connect `HostPaths` to `src/run.rs`, `services.rs`, `files.rs`, `mod.rs`, `storage.rs`, `platform.rs`, `Rule`, `StorageError`, `watch/mod.rs`, `scan.rs`, `integrity/mod.rs`, `network.rs`, `config.rs`, `packages.rs`, `health.rs`, `pkgdb.rs`, `processes.rs`, `Source`?**
  _High betweenness centrality (0.084) - this node is a cross-community bridge._
- **What connects `Help`, `Version`, `Status` to the rest of the system?**
  _172 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `HostPaths` be split into smaller, more focused modules?**
  _Cohesion score 0.07252998286693318 - nodes in this community are weakly interconnected._
- **Why does `RawEvent` connect `ebpf/src/main.rs` to `common/src/lib.rs`?**
  _High betweenness centrality (0.055) - this node is a cross-community bridge._
- **Should `StorageError` be split into smaller, more focused modules?**
  _Cohesion score 0.1039136302294197 - nodes in this community are weakly interconnected._
- **Why does `Config` connect `config.rs` to `HostPaths`, `ebpf/src/main.rs`, `storage.rs`, `kernel.rs`, `Rule`, `StorageError`, `scan.rs`, `cli.rs`, `detect_store.rs`, `Source`?**
  _High betweenness centrality (0.053) - this node is a cross-community bridge._
- **Should `frame.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.14130434782608695 - nodes in this community are weakly interconnected._