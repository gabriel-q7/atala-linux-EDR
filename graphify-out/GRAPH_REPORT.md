# Graph Report - atala-linux-EDR  (2026-12-14)

## Corpus Check
- 167 files · ~165,348 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 67 file(s) not represented in the graph (top: .toml 43, (none) 17, .service 5)
- WARNING: 67 of 235 files seen (29%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 2629 nodes · 5545 edges · 158 communities (145 shown, 13 thin omitted)
- Extraction: 95% EXTRACTED · 5% INFERRED · 0% AMBIGUOUS · INFERRED: 279 edges (avg confidence: 0.82)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `9e68a8ce`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- steps
- with
- frame.rs
- common/src/lib.rs
- src/run.rs
- test-automation.sh
- services.rs
- lib.sh
- files.rs
- ebpf/src/main.rs
- ci.yml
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
- README.md
- rules
- packages.rs
- cli.rs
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
- 10.3 M1 — Personal EDR foundation
- load
- appsec.sh
- [Unreleased]
- loadgen/src/main.rs
- Contributing to Atala Linux
- sensor/
- git-hooks.sh
- jobs
- guest-run.sh
- ADR 0001: Implementation language strategy
- run-atomics.sh
- measure-process.sh
- rule.rs
- Event
- 6. Performance Requirements
- SourceReport
- devtools.sh
- 1. Project Overview
- health.rs
- Atala Linux
- run-tests.sh
- pkgdb.rs
- fuzz_target
- atala-protocol
- check-repo.sh
- check-ebpf.sh
- discover-host.sh
- diag_cmds.rs
- aggregate-results.sh
- ADR 0004: Storage engine
- ADR 0010: CLI inspection, rule management, diagnostics and notifications (Phase 5)
- ADR 0013: Application security baseline (secrets, SAST, SCA, fuzzing)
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
- compatibility/README.md
- Config
- Category
- sshkeys.rs
- Glob
- deserialize
- hashing.rs
- StorageError
- protocol/src/lib.rs
- RuleCategory
- 9. Privacy Policy
- detect_cmds.rs
- internal/README.md
- notify/dbus.rs
- ADR 0002: eBPF framework
- watch_cmds.rs
- install.sh
- measure-footprint.sh
- notify/mod.rs
- rules/
- ADR 0006: Sensor design for Phase 2
- rule_state.rs
- measure-ingest.sh
- security-checks.sh
- 5. Linux Compatibility
- ADR 0007: Atomic Red Team as a source of test scenarios
- FactSource
- ADR 0008: Persistence and integrity monitoring (Phase 3)
- ADR 0009: Detection engine (Phase 4)
- check-units.sh
- ADR 0011: Security and performance validation (Phase 6)
- ADR 0012: Per-user deployment with systemd (Phase 7)
- Severity
- 11 — Installation and Operations
- ADR 0014: Semantic versioning and tag-triggered binary releases
- milestone-proposal.md
- atala
- KernelCapabilities
- collector.rs
- release.yml
- with
- inspect_cmds.rs
- Coverage
- test-automation.sh script
- sca.sh
- deployments/
- 8. Testing Strategy
- steps
- publish
- fuzz.sh
- sast.sh
- scan.rs
- fuzz
- check-version.sh
- scan-secrets.sh
- Architecture Decision Records
- build-release.sh
- Dependency advisories
- env
- version
- tracefs.rs
- fuzz/README.md
- src/config.rs
- .validate
- ConfigError
- ADR 0005: On-demand inventory without a daemon (Phase 1)
- HashStatus
- test-vm.sh
- tests/
- build-art-rootfs.sh
- SnapshotJson
- help_text

## God Nodes (most connected - your core abstractions)
1. `HostPaths` - 113 edges
2. `StorageError` - 91 edges
3. `Store` - 49 edges
4. `LoadedConfig` - 42 edges
5. `Command` - 38 edges
6. `Outcome` - 37 edges
7. `Config` - 36 edges
8. `Invocation` - 35 edges
9. `Category` - 35 edges
10. `sanitize()` - 34 edges

## Surprising Connections (you probably didn't know these)
- `Risks` --references--> `connect()`  [INFERRED]
  docs/adr/0003-local-ipc.md → tests/integration/fake_sensor.py
- `script_interpreter_follows_the_process_and_its_forks()` --calls--> `connect()`  [INFERRED]
  internal/src/detect/facts.rs → sensor/rust/src/run.rs
- `alert_show_cmd()` --calls--> `severity()`  [INFERRED]
  cmd/atala/src/detect_cmds.rs → internal/src/detect/mod.rs
- `a_burst_from_a_shell_script_is_one_alert()` --calls--> `connect()`  [INFERRED]
  internal/src/detect/run.rs → sensor/rust/src/run.rs
- `load()` --references--> `LiveFormats`  [INFERRED]
  sensor/rust/src/run.rs → internal/protocol/src/kernel.rs

## Import Cycles
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/watch_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/inspect_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/detect_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `cmd/atala/src/commands.rs -> cmd/atala/src/diag_cmds.rs -> cmd/atala/src/commands.rs`
- 2-file cycle: `internal/src/detect/mod.rs -> internal/src/detect/rule.rs -> internal/src/detect/mod.rs`
- 2-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/scan.rs -> internal/src/watch/mod.rs`
- 2-file cycle: `internal/src/watch/mod.rs -> internal/src/watch/sshkeys.rs -> internal/src/watch/mod.rs`
- 2-file cycle: `internal/src/detect/glob.rs -> internal/src/detect/mod.rs -> internal/src/detect/glob.rs`
- 2-file cycle: `internal/src/inventory/accounts.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/accounts.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/network.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/packages.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/processes.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/mod.rs -> internal/src/inventory/services.rs -> internal/src/inventory/mod.rs`
- 2-file cycle: `internal/src/inventory/files.rs -> internal/src/inventory/mod.rs -> internal/src/inventory/files.rs`
- 2-file cycle: `internal/src/notify/dbus.rs -> internal/src/notify/mod.rs -> internal/src/notify/dbus.rs`
- 3-file cycle: `internal/src/detect/glob.rs -> internal/src/detect/mod.rs -> internal/src/detect/rule.rs -> internal/src/detect/glob.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/inventory/mod.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/config.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 3-file cycle: `cmd/atala/src/cli.rs -> internal/src/watch/mod.rs -> internal/src/platform.rs -> cmd/atala/src/cli.rs`
- 3-file cycle: `internal/src/integrity/mod.rs -> internal/src/watch/mod.rs -> internal/src/watch/scan.rs -> internal/src/integrity/mod.rs`

## Communities (158 total, 13 thin omitted)

### Community 0 - "steps"
Cohesion: 0.05
Nodes (38): concurrency, cancel-in-progress, group, SECONDS_PER_TARGET, runs-on, steps, timeout-minutes, seconds (+30 more)

### Community 1 - "with"
Cohesion: 0.07
Nodes (35): concurrency, cancel-in-progress, group, jobs, sast, sca, secrets, name (+27 more)

### Community 2 - "frame.rs"
Cohesion: 0.13
Nodes (20): decoder_survives_arbitrary_input(), FrameError, Closed, Empty, Io, Json, TooLarge, Truncated (+12 more)

### Community 3 - "common/src/lib.rs"
Cohesion: 0.04
Nodes (54): AF_INET, AF_INET6, AUX, BOOT_NS, CLOSE, COMM, COMM_LEN, DADDR (+46 more)

### Community 4 - "src/run.rs"
Cohesion: 0.09
Nodes (27): ns(), args(), clock_offset(), connect(), connect_refuses_unexpected_peer_uid(), drop_capabilities(), drop_privileges(), failed() (+19 more)

### Community 5 - "test-automation.sh"
Cohesion: 0.05
Nodes (4): ATALA_QUIET, ATALA_RESULTS_DIR, ATALA_VM_DIR, LC_ALL

### Community 6 - "services.rs"
Cohesion: 0.11
Nodes (26): collect(), collect_scope(), fixture_is_reported_unavailable(), merge(), merge_combines_states_and_paths(), parse_unit_files(), parse_units(), parses_systemctl_outputs_and_ignores_irrelevant_units() (+18 more)

### Community 7 - "lib.sh"
Cohesion: 0.09
Nodes (23): die(), EXIT_FAILURE, EXIT_MISSING_DEP, EXIT_OK, EXIT_UNSUPPORTED, EXIT_USAGE, have(), json_kv() (+15 more)

### Community 8 - "files.rs"
Cohesion: 0.18
Nodes (13): cfg(), collect(), file_type_name(), FileStatus, Error, Missing, PermissionDenied, Present (+5 more)

### Community 9 - "ebpf/src/main.rs"
Cohesion: 0.05
Nodes (44): addr(), fork_then_exec_then_exit_tracks_parent(), lineage_table_is_bounded(), net_data(), network_transitions(), Normalizer, procfs_fallback_parses_stat_with_parens(), SWEEP_INTERVAL (+36 more)

### Community 10 - "ci.yml"
Cohesion: 0.08
Nodes (24): runs-on, steps, timeout-minutes, concurrency, cancel-in-progress, group, jobs, check (+16 more)

### Community 11 - "collector_security_tests.rs"
Cohesion: 0.23
Nodes (24): collect(), collect_with(), full_queue_drops_and_counts(), hello(), invalid_events_are_counted_not_stored(), Event, me(), oversized_frame_and_missing_hello_end_the_connection() (+16 more)

### Community 12 - "storage.rs"
Cohesion: 0.07
Nodes (27): hello_deadline_is_total_not_per_read(), COUNTER, TempDir, VERSION, Baseline, IfMissing, Replace, creates_private_files_and_first_snapshot_is_baseline() (+19 more)

### Community 13 - "platform.rs"
Cohesion: 0.12
Nodes (22): collect(), collects_from_fixture_without_command_lines(), hidepid_makes_coverage_partial(), parse_stat(), parse_status_uid(), parses_real_uid(), parses_stat_with_hostile_names(), stat_line() (+14 more)

### Community 14 - "event_store.rs"
Cohesion: 0.12
Nodes (16): EventShowJson, SensorStats, DEFAULT_EVENT_LIMIT, event_lookup_lineage_and_children(), EventFilter, events_round_trip_filter_and_limit(), full_database_refuses_events(), MAX_PROCESS_EVENTS (+8 more)

### Community 15 - "kernel.rs"
Cohesion: 0.12
Nodes (23): CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN, Capabilities, Fixture, Formats, layout_mismatch_disables_source(), LiveFormats (+15 more)

### Community 16 - "Atala Linux Security Review Report"
Cohesion: 0.08
Nodes (21): Generating reports, reports/, Atala Linux Benchmark Report, Interpretation and limitations, Measurements vs. targets, Protocol, Repetitions, 1. Summary (+13 more)

### Community 17 - "StorageError"
Cohesion: 0.19
Nodes (9): IntegrityJson, ReconcileJson, json(), parse(), scan_info(), ScanInfo, scans_are_reconciled_stored_and_pruned(), Store (+1 more)

### Community 18 - "facts.rs"
Cohesion: 0.10
Nodes (35): EventData, NetConnect, NetListen, ProcessExec, ProcessExit, normalize_path(), baseline_differences_are_reported_once(), baseline_facts() (+27 more)

### Community 19 - "art_render.py"
Cohesion: 0.08
Nodes (24): lint(), load_curated(), log(), main(), Refused, render(), render_one(), safe_join() (+16 more)

### Community 20 - "network.rs"
Cohesion: 0.22
Nodes (16): collect(), decode_address(), decodes_ipv4_and_ipv6_addresses(), HEADER, no_tables_is_unavailable(), non_hex_addresses_are_rejected_without_panicking(), parse_table(), parses_tcp_table() (+8 more)

### Community 21 - "cli.rs"
Cohesion: 0.06
Nodes (31): Command, Alerts, AlertShow, Changes, ConfigInit, ConfigPath, ConfigShow, ConfigValidate (+23 more)

### Community 23 - "rules"
Cohesion: 0.10
Nodes (20): cwe, metavariable, regex, exclude, include, pattern, metavariable-regex, pattern-either (+12 more)

### Community 24 - "packages.rs"
Cohesion: 0.21
Nodes (17): collect(), collect_dpkg(), collect_pacman(), collect_rpm(), collects_pacman_fixture_and_reports_bad_entries(), detect_managers(), DPKG_STATUS, multi_arch_packages_get_distinct_keys() (+9 more)

### Community 25 - "cli.rs"
Cohesion: 0.19
Nodes (21): basic_commands(), check_rule_id(), cmd(), detection_commands_and_flags(), events_commands_and_options(), FAILURE, invalid_usage_is_rejected(), inventory_sources_are_parsed_and_deduplicated() (+13 more)

### Community 26 - "rust/src/main.rs"
Cohesion: 0.13
Nodes (10): EXIT_FAILURE, EXIT_UNSUPPORTED, EXIT_USAGE, main(), probe(), probe_plan(), probe_rendering_lists_blockers(), render_probe() (+2 more)

### Community 27 - "commands.rs"
Cohesion: 0.15
Nodes (34): Invocation, PHASE, VERSION, atala_protocol_probe(), collect_cmd(), config_init(), config_path(), config_show() (+26 more)

### Community 28 - "detect_store.rs"
Cohesion: 0.10
Nodes (28): a_burst_from_a_shell_script_is_one_alert(), add_snapshot(), baseline_facts_since(), every_new_snapshot_is_compared_and_pruned_previous_is_replaced(), exec(), gather_facts(), ids_are_not_reused_after_retention_and_gaps_are_noted(), MAX_LINEAGE_EVENTS (+20 more)

### Community 29 - "scenario.rs"
Cohesion: 0.21
Nodes (18): severity(), severity_name(), Alert, benign_scenarios_raise_only_known_alerts(), check(), check_reports_missing_and_unexpected_alerts(), corpus(), engine() (+10 more)

### Community 30 - "detect/mod.rs"
Cohesion: 0.13
Nodes (29): builtin_rules(), clamp(), correlate_rule(), correlation_pairs_signals_within_the_window_once(), Detection, disabled_rules_do_not_match(), Engine, engine() (+21 more)

### Community 31 - "Source"
Cohesion: 0.18
Nodes (9): Source, .ALL, Files, Groups, Packages, Processes, Services, Sockets (+1 more)

### Community 32 - "4. Security Model"
Cohesion: 0.13
Nodes (15): 4.1 Security goals, 4.2 Non-goals and honest limits, 4.3 Threat model (summary), 4.4 Privilege separation [Implemented, Phase 7], 4.5.1 Privilege review (Phase 6) [Implemented], 4.5.2 Deployment privileges (Phase 7) [Implemented], 4.5 Permitted privileged operations, 4.6 IPC security [Proposed] (+7 more)

### Community 33 - "7. Detection Strategy"
Cohesion: 0.18
Nodes (11): 7.1 Philosophy, 7.2 Signal sources, 7.3 Rule model, 7.4 Risk scoring, 7.5 Alerts, 7.6 Known limitations, 7.7 Evaluation, 7. Detection Strategy (+3 more)

### Community 34 - "test-sensor-vm.sh"
Cohesion: 0.12
Nodes (10): check(), copy_with_libs(), drops_counted(), every_record_accounted(), losses_explained(), section(), section_matches(), test-sensor-vm.sh script (+2 more)

### Community 35 - "2.1 Functional requirements"
Cohesion: 0.22
Nodes (9): 2.1 Functional requirements, 2.2 Non-functional requirements, 2.3 Constraints, 2. Requirements, CLI, Detection and alerts (Phases 4–5), Inventory (Phase 1), Persistence and integrity (Phase 3) (+1 more)

### Community 36 - "10.3 M1 — Personal EDR foundation"
Cohesion: 0.11
Nodes (19): 10.1 Milestones at a glance, 10.2 How a milestone evolves, 10.3 M1 — Personal EDR foundation, 10.4 Candidate milestones, 10.5 Template for a new candidate milestone, 10.6 CLI direction, 10. Development Roadmap, Candidate: Deception (honeypots and canaries) (+11 more)

### Community 37 - "load"
Cohesion: 0.27
Nodes (11): ConfigSource, Defaults, Explicit, System, User, invalid_file_is_an_error_not_a_fallback(), load(), load_prefers_user_file_then_system_then_defaults() (+3 more)

### Community 38 - "appsec.sh"
Cohesion: 0.18
Nodes (7): appsec_annotate(), appsec_finish(), _appsec_gh_escape(), _appsec_in_ci(), _appsec_step_summary(), APPSEC_SUMMARY_MAX, appsec.sh script

### Community 39 - "[Unreleased]"
Cohesion: 0.05
Nodes (43): [0.1.0] - 2026-12-12, [0.1.1] - 2026-12-12, [0.1.2] - 2026-12-12, Added — 12 more curated ART atomics (ADR 0007), Added — application security baseline (ADR 0013), Added — Atomic Red Team atomics in a KVM guest (ADR 0007), Added — Atomic Red Team rendering (ADR 0007), Added — CLI colour (+35 more)

### Community 40 - "loadgen/src/main.rs"
Cohesion: 0.11
Nodes (13): civil_from_days(), formats_known_instants(), rfc3339_utc(), args(), event(), main(), now_ns(), Options (+5 more)

### Community 41 - "Contributing to Atala Linux"
Cohesion: 0.17
Nodes (12): Bash, Coding conventions, Commits, Contributing to Atala Linux, Documentation, Ground rules, Reporting security issues, Roadmap and milestones (+4 more)

### Community 42 - "sensor/"
Cohesion: 0.22
Nodes (9): Building the eBPF object, Forbidden, Layout, License, Requirements, Running, sensor/, Testing in a VM (+1 more)

### Community 43 - "git-hooks.sh"
Cohesion: 0.30
Nodes (13): cmd_install(), cmd_status(), cmd_uninstall(), hook_pre_commit(), hook_pre_push(), HOOKS, hooks_dir(), is_ours() (+5 more)

### Community 44 - "jobs"
Cohesion: 0.18
Nodes (11): needs, uses, needs, runs-on, timeout-minutes, needs, uses, jobs (+3 more)

### Community 45 - "guest-run.sh"
Cohesion: 0.36
Nodes (10): append_out(), as_atomic(), as_cli(), as_user(), emit(), LC_ALL, PATH, refuse() (+2 more)

### Community 46 - "ADR 0001: Implementation language strategy"
Cohesion: 0.22
Nodes (9): ADR 0001: Implementation language strategy, Consequences, Considered options, Context, Decision, Evaluation criteria, Review after Phase 5, Risks (+1 more)

### Community 47 - "run-atomics.sh"
Cohesion: 0.60
Nodes (3): section(), run-atomics.sh script, usage()

### Community 48 - "measure-process.sh"
Cohesion: 0.39
Nodes (7): cpu_ticks(), page_rss_kb(), measure-process.sh script, TARGET_IDLE_CPU_PERCENT, TARGET_IDLE_RSS_MAX_MB, uptime_s(), usage()

### Community 49 - "rule.rs"
Cohesion: 0.08
Nodes (37): every_rule_file_is_embedded_and_named_after_its_id(), FILES, load(), rules!, attack_ids_must_be_technique_ids(), BASELINE_FIELDS, CHANGE_FIELDS, COMMON_FIELDS (+29 more)

### Community 50 - "Event"
Cohesion: 0.13
Nodes (17): detail_formats_sockets(), Event, EVENT_SCHEMA, exec_event(), exec_path_needs_resolving(), exec_paths_are_normalized_lexically(), json_shape_is_stable(), KINDS (+9 more)

### Community 51 - "6. Performance Requirements"
Cohesion: 0.15
Nodes (13): 6.1 Targets, 6.2 Design rules for staying lightweight [Proposed], 6.3 Measurement methodology [Implemented: tooling], 6.4 Results (Phase 6, 2026-12-07), 6.5 Reporting rules, 6. Performance Requirements, Collector ingest (host, 50,000 events per rate, default queue 8,192), CPU and memory (+5 more)

### Community 52 - "SourceReport"
Cohesion: 0.13
Nodes (22): collect_groups(), collect_users(), Group, group_members_are_split(), is_skippable(), NSS_NOTE, parse_group(), parse_passwd() (+14 more)

### Community 53 - "devtools.sh"
Cohesion: 0.20
Nodes (7): GITLEAKS_IMAGE, OSV_SCANNER_IMAGE, SEMGREP_IMAGE, devtools.sh script, SHELLCHECK_IMAGE, SHFMT_FLAGS, SHFMT_IMAGE

### Community 54 - "1. Project Overview"
Cohesion: 0.29
Nodes (7): 1.1 Purpose, 1.2 Scope, 1.3 Principles, 1.4 Current state (Phase 1), 1.5 Users and environment, 1.6 Naming, 1. Project Overview

### Community 55 - "health.rs"
Cohesion: 0.19
Nodes (19): Check, check(), CheckStatus, Degraded, Error, Ok, Unavailable, collector_listening() (+11 more)

### Community 56 - "Atala Linux"
Cohesion: 0.12
Nodes (16): 1. Prerequisites (once), 2. Install, 3. Verify, 4. Configure (optional), Alternative: Arch Linux / Manjaro package, Atala Linux, Documentation, Install (+8 more)

### Community 57 - "run-tests.sh"
Cohesion: 0.35
Nodes (13): cargo_suite(), record(), run_automation(), run_integration(), run_performance(), run_quality(), run_security_ipc(), run_security_static() (+5 more)

### Community 58 - "pkgdb.rs"
Cohesion: 0.09
Nodes (31): Algorithm, Md5, Sha256, database_mtime(), DB_MARKERS, DbKind, Dpkg, Pacman (+23 more)

### Community 59 - "fuzz_target"
Cohesion: 0.14
Nodes (6): ExeStatus, Available, Deleted, KernelThread, PermissionDenied, Unavailable

### Community 60 - "atala-protocol"
Cohesion: 0.32
Nodes (8): atala, atala-core, atala-fuzz, atala-loadgen, atala-protocol, atala-sensor, atala-sensor-common, atala-sensor-ebpf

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
Cohesion: 0.28
Nodes (14): ConfigShowJson, Config, build_report(), detection_section(), diagnostics_cmd(), os_release(), redact(), redact_str() (+6 more)

### Community 65 - "aggregate-results.sh"
Cohesion: 0.70
Nodes (4): collect(), render(), aggregate-results.sh script, usage()

### Community 66 - "ADR 0004: Storage engine"
Cohesion: 0.22
Nodes (8): ADR 0004: Storage engine, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 67 - "ADR 0010: CLI inspection, rule management, diagnostics and notifications (Phase 5)"
Cohesion: 0.22
Nodes (9): ADR 0010: CLI inspection, rule management, diagnostics and notifications (Phase 5), Amendment (2026-12-12): high alerts always notify, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks (+1 more)

### Community 68 - "ADR 0013: Application security baseline (secrets, SAST, SCA, fuzzing)"
Cohesion: 0.22
Nodes (9): ADR 0013: Application security baseline (secrets, SAST, SCA, fuzzing), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Technology map (+1 more)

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
Nodes (30): colour_error_prefix(), main(), cell(), cell_style(), COLOR, color_on(), color_wanted(), colour_keeps_alignment_and_styles_only_status_columns() (+22 more)

### Community 82 - "watch/mod.rs"
Cohesion: 0.17
Nodes (22): added_or_removed(), aliased_locations_are_scanned_once(), Change, detects_added_removed_and_modified_files(), diff_group(), Entry, entry_limit_truncates_without_false_removals(), FieldChange (+14 more)

### Community 83 - "scan.rs"
Cohesion: 0.21
Nodes (12): TargetState, Error, Missing, PermissionDenied, Present, Truncated, Unavailable, inspect() (+4 more)

### Community 84 - "integrity/mod.rs"
Cohesion: 0.15
Nodes (19): cfg(), Checker, dpkg_md5_and_unsupported_databases(), file_limit_marks_directory_truncated(), Integrity, IntegrityScan, pacman_fixture(), pacman_verdicts_and_cache() (+11 more)

### Community 85 - "ChangeKind"
Cohesion: 0.25
Nodes (6): ChangeKind, Added, CoverageLost, CoverageRestored, Modified, Removed

### Community 86 - "compatibility/README.md"
Cohesion: 0.25
Nodes (6): Distribution Matrix, Planned test distributions, Kernel Matrix, Planned test kernels (Phase 2), docs/compatibility/, Rules

### Community 87 - "Config"
Cohesion: 0.10
Nodes (10): Collector, Config, Integrity, Inventory, Ipc, Privacy, Retention, Sensor (+2 more)

### Community 88 - "Category"
Cohesion: 0.11
Nodes (22): Category, .ALL, Autostart, Cron, Executables, .PERSISTENCE, SensitiveConfig, ShellStartup (+14 more)

### Community 89 - "sshkeys.rs"
Cohesion: 0.21
Nodes (12): B64, base64_decode(), base64_encode_unpadded(), base64_round_trip(), fingerprints_options_and_no_comments(), FP, is_key_type(), KEY (+4 more)

### Community 90 - "Glob"
Cohesion: 0.17
Nodes (11): Glob, literal_and_wildcards(), m(), MAX_PATTERN_BYTES, rejects_bad_patterns_and_stays_fast(), Token, Any, Char (+3 more)

### Community 91 - "deserialize"
Cohesion: 0.25
Nodes (4): DEFAULT_MAX_FRAME_BYTES, PROTOCOL_VERSION, Stats, stats_round_trip()

### Community 92 - "hashing.rs"
Cohesion: 0.24
Nodes (14): digest_file(), fifos_devices_and_links_are_refused_without_blocking(), Follow, No, Yes, HashError, Other, PermissionDenied (+6 more)

### Community 93 - "StorageError"
Cohesion: 0.10
Nodes (13): json(), parse(), severity_rank(), Store, to_u64(), io_err(), StorageError, Full (+5 more)

### Community 94 - "protocol/src/lib.rs"
Cohesion: 0.53
Nodes (3): peer_cred(), PeerCred, socketpair_peer_is_this_process()

### Community 95 - "RuleCategory"
Cohesion: 0.18
Nodes (10): RuleCategory, .ALL, Baseline, Correlation, Filesystem, Integrity, Monitoring, Network (+2 more)

### Community 96 - "9. Privacy Policy"
Cohesion: 0.25
Nodes (7): 9.1 Commitments, 9.2 Never collected by default, 9.3 Collected, 9.4 Retention, 9.5 Diagnostics and notifications [Implemented], 9.6 Development automation, 9. Privacy Policy

### Community 97 - "detect_cmds.rs"
Cohesion: 0.14
Nodes (27): alert_show_cmd(), alerts_cmd(), alerts_table(), correlations_using(), DetectJson, Disabled, RulesDisable, disabled_text() (+19 more)

### Community 98 - "internal/README.md"
Cohesion: 0.10
Nodes (17): automation/, Conventions, Environment variables, Exit codes, Scripts, 3.1 Overview, 3.2 Components, 3.3 Data flow and backpressure (+9 more)

### Community 99 - "notify/dbus.rs"
Cohesion: 0.07
Nodes (42): addresses(), BusAddress, Abstract, Path, Call, CALL_TIMEOUT, clip(), Connection (+34 more)

### Community 100 - "ADR 0002: eBPF framework"
Cohesion: 0.25
Nodes (8): ADR 0002: eBPF framework, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 101 - "watch_cmds.rs"
Cohesion: 0.13
Nodes (25): open_store(), detect_cmd(), detect_json(), detection_summary(), DetectionResult, run_detection(), opt(), changes_cmd() (+17 more)

### Community 102 - "install.sh"
Cohesion: 0.17
Nodes (23): act(), build_binaries(), die(), do_install(), do_status(), do_uninstall(), elevate_if_needed(), EXIT_FAILURE (+15 more)

### Community 103 - "measure-footprint.sh"
Cohesion: 0.67
Nodes (3): measure-footprint.sh script, TARGET_INSTALL_MB, usage()

### Community 104 - "notify/mod.rs"
Cohesion: 0.09
Nodes (44): Alerts, ALERT_COLUMNS, AlertSummary, after_run(), after_run_with(), again_due(), alert(), Candidate (+36 more)

### Community 105 - "rules/"
Cohesion: 0.40
Nodes (5): ATT&CK ids, Fields, Requirements for every rule, Rule format, rules/

### Community 106 - "ADR 0006: Sensor design for Phase 2"
Cohesion: 0.25
Nodes (8): ADR 0006: Sensor design for Phase 2, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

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

### Community 111 - "ADR 0007: Atomic Red Team as a source of test scenarios"
Cohesion: 0.25
Nodes (8): ADR 0007: Atomic Red Team as a source of test scenarios, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 112 - "FactSource"
Cohesion: 0.16
Nodes (15): FactSource, Baseline, Change, Event, compile_conditions(), Condition, Exception, expand() (+7 more)

### Community 113 - "ADR 0008: Persistence and integrity monitoring (Phase 3)"
Cohesion: 0.25
Nodes (8): ADR 0008: Persistence and integrity monitoring (Phase 3), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 114 - "ADR 0009: Detection engine (Phase 4)"
Cohesion: 0.25
Nodes (8): ADR 0009: Detection engine (Phase 4), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 115 - "check-units.sh"
Cohesion: 0.22
Nodes (12): exposure(), hardened(), HARDENING_KEYS, not_ok(), ok(), SENSOR_CAPS, SENSOR_MAX_EXPOSURE, check-units.sh script (+4 more)

### Community 116 - "ADR 0011: Security and performance validation (Phase 6)"
Cohesion: 0.25
Nodes (8): ADR 0011: Security and performance validation (Phase 6), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 117 - "ADR 0012: Per-user deployment with systemd (Phase 7)"
Cohesion: 0.25
Nodes (8): ADR 0012: Per-user deployment with systemd (Phase 7), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 118 - "Severity"
Cohesion: 0.29
Nodes (5): Severity, High, Info, Low, Medium

### Community 119 - "11 — Installation and Operations"
Cohesion: 0.13
Nodes (15): 11.1 What runs where, 11.2 Requirements, 11.3 Install, 11.4 Configuration, 11.5 Upgrade, 11.6 Uninstall, 11.7 Recovery, 11.8 Hardening summary (+7 more)

### Community 120 - "ADR 0014: Semantic versioning and tag-triggered binary releases"
Cohesion: 0.25
Nodes (8): ADR 0014: Semantic versioning and tag-triggered binary releases, Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 121 - "milestone-proposal.md"
Cohesion: 0.25
Nodes (7): Goal, Ground rules touched, Non-goals, Open questions, Scope, Who can help, Why

### Community 122 - "atala"
Cohesion: 0.17
Nodes (12): atala(), test_cli_config_init_path_show(), test_cli_config_validate(), test_cli_detect_raises_explained_alerts(), test_cli_events_collect_with_synthetic_sensor(), test_cli_inventory_excludes_command_lines(), test_cli_inventory_json(), test_cli_reconcile_detects_persistence_changes() (+4 more)

### Community 123 - "KernelCapabilities"
Cohesion: 0.24
Nodes (7): KernelCapabilities, Tracepoint, TracepointState, Available, Missing, NoTracefs, Unreadable

### Community 124 - "collector.rs"
Cohesion: 0.09
Nodes (26): ACCEPT_POLL, bind(), CollectorError, Setup, Storage, DeadlineReader, exec_paths_are_resolved_from_proc(), frame_reason() (+18 more)

### Community 125 - "release.yml"
Cohesion: 0.25
Nodes (7): concurrency, cancel-in-progress, group, name, on, push, tags

### Community 126 - "with"
Cohesion: 0.25
Nodes (8): with, components, name, path, persist-credentials, retention-days, tool, toolchain

### Community 127 - "inspect_cmds.rs"
Cohesion: 0.52
Nodes (5): euid(), event_show_cmd(), event_time(), events_table(), exec_path()

### Community 128 - "Coverage"
Cohesion: 0.25
Nodes (5): Coverage, Complete, Partial, Unavailable, SourceReport<T>

### Community 129 - "test-automation.sh script"
Cohesion: 0.33
Nodes (6): have(), test-automation.sh script, skip(), t(), test_vm_lifecycle(), usage()

### Community 130 - "sca.sh"
Cohesion: 0.38
Nodes (4): lock_path(), sca.sh script, TARGETS, usage()

### Community 131 - "deployments/"
Cohesion: 0.67
Nodes (3): deployments/, systemd [Implemented], virtualization [Implemented: tooling]

### Community 132 - "8. Testing Strategy"
Cohesion: 0.25
Nodes (8): 8.1 Test levels, 8.2 Isolation rules, 8.3 VM workflow [Implemented: tooling], 8.4 Evidence conventions [Implemented], 8.5 Writing tests, 8. Testing Strategy, Atomic Red Team guest, ATT&CK mapping of the curated atomics

### Community 133 - "steps"
Cohesion: 0.48
Nodes (7): steps, steps, name, run, uses, working-directory, steps

### Community 134 - "publish"
Cohesion: 0.29
Nodes (7): publish, permissions, contents, needs, permissions, runs-on, timeout-minutes

### Community 135 - "fuzz.sh"
Cohesion: 0.50
Nodes (3): ALL_TARGETS, fuzz.sh script, usage()

### Community 136 - "sast.sh"
Cohesion: 0.50
Nodes (4): SECURITY_CRATES, SECURITY_LINTS, sast.sh script, usage()

### Community 137 - "scan.rs"
Cohesion: 0.17
Nodes (15): CacheEntry, IntegritySummary, TargetReport, CategoryCoverage, coverage(), listing_is_bounded_by_the_budget(), MAX_KEYS_FILE_BYTES, MAX_LISTED (+7 more)

### Community 138 - "fuzz"
Cohesion: 0.40
Nodes (5): needs, uses, with, fuzz, smoke

### Community 139 - "check-version.sh"
Cohesion: 0.83
Nodes (3): fail(), check-version.sh script, usage()

### Community 140 - "scan-secrets.sh"
Cohesion: 0.83
Nodes (3): gitleaks_scan(), scan-secrets.sh script, usage()

### Community 141 - "Architecture Decision Records"
Cohesion: 0.50
Nodes (4): Adding an ADR, Architecture Decision Records, Index, Statuses

### Community 143 - "Dependency advisories"
Cohesion: 0.67
Nodes (3): Dependency advisories, How to add a row, Log

### Community 144 - "env"
Cohesion: 0.67
Nodes (3): GH_TOKEN, TAG, env

### Community 145 - "version"
Cohesion: 0.67
Nodes (3): version, runs-on, timeout-minutes

### Community 146 - "tracefs.rs"
Cohesion: 0.24
Nodes (11): Field, Format, format_path(), garbage_is_ignored(), locate(), Location, Readable, Unreadable (+3 more)

### Community 148 - "src/config.rs"
Cohesion: 0.20
Nodes (7): Allow, Detection, EXAMPLE, EXAMPLE_CONFIG, MAX_CONFIG_BYTES, SENSOR_SOURCES, SYSTEM_CONFIG

### Community 149 - ".validate"
Cohesion: 0.25
Nodes (8): check_range(), defaults_are_valid(), detection_allowlist_is_validated(), example_config_parses_and_is_valid(), load_file(), range_and_path_problems_are_all_reported(), unknown_keys_are_rejected(), unsupported_privacy_settings_are_refused()

### Community 150 - "ConfigError"
Cohesion: 0.22
Nodes (5): ConfigError, Invalid, Io, Parse, TooLarge

### Community 151 - "ADR 0005: On-demand inventory without a daemon (Phase 1)"
Cohesion: 0.25
Nodes (8): ADR 0005: On-demand inventory without a daemon (Phase 1), Consequences, Considered options, Context, Decision, Evaluation criteria, Risks, Validation still required

### Community 152 - "HashStatus"
Cohesion: 0.25
Nodes (8): HashStatus, Computed, Disabled, Error, NotApplicable, NotRegularFile, PermissionDenied, TooLarge

### Community 153 - "test-vm.sh"
Cohesion: 0.83
Nodes (3): require_disk(), test-vm.sh script, usage()

### Community 154 - "tests/"
Cohesion: 0.50
Nodes (4): Conventions, Layout, Running, tests/

## Knowledge Gaps
- **230 isolated node(s):** `PATH`, `LC_ALL`, `Fork`, `Procfs`, `Unknown` (+225 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 1046 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **13 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `StorageError` connect `StorageError` to `notify/mod.rs`, `scan.rs`, `rule_state.rs`, `storage.rs`, `detect_store.rs`, `event_store.rs`, `StorageError`, `facts.rs`, `collector.rs`?**
  _High betweenness centrality (0.069) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `HostPaths` (e.g. with `builtin_rules()` and `load_engine()`) actually correct?**
  _`HostPaths` has 2 INFERRED edges - model-reasoned connections that need verification._
- **What connects `PATH`, `LC_ALL`, `Fork` to the rest of the system?**
  _230 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `steps` be split into smaller, more focused modules?**
  _Cohesion score 0.05128205128205128 - nodes in this community are weakly interconnected._
- **Why does `HostPaths` connect `watch_cmds.rs` to `services.rs`, `files.rs`, `scan.rs`, `storage.rs`, `platform.rs`, `src/config.rs`, `network.rs`, `packages.rs`, `commands.rs`, `detect/mod.rs`, `load`, `SourceReport`, `health.rs`, `pkgdb.rs`, `diag_cmds.rs`, `output.rs`, `watch/mod.rs`, `scan.rs`, `integrity/mod.rs`, `Config`, `detect_cmds.rs`, `inspect_cmds.rs`?**
  _High betweenness centrality (0.043) - this node is a cross-community bridge._
- **Should `with` be split into smaller, more focused modules?**
  _Cohesion score 0.07142857142857142 - nodes in this community are weakly interconnected._
- **Why does `Config` connect `Config` to `watch_cmds.rs`, `notify/mod.rs`, `scan.rs`, `ebpf/src/main.rs`, `storage.rs`, `kernel.rs`, `LogLevel`, `src/config.rs`, `.validate`, `SourceReport`, `health.rs`, `fuzz_target`, `detect_store.rs`, `detect/mod.rs`?**
  _High betweenness centrality (0.035) - this node is a cross-community bridge._