//! Command implementations. Each returns an [`Outcome`] (text and exit code)
//! so `main` stays trivial and behaviour is testable.

use std::path::Path;
use std::time::Duration;

use atala_core::collector::{self, SOCKET_FILE};
use atala_core::config::{self, LoadedConfig};
use atala_core::event_store::EventFilter;
use atala_core::health::{self, CheckStatus};
use atala_core::inventory::{self, Inventory, Source, SourceReport};
use atala_core::platform::{self, HostPaths};
use atala_core::storage::{Baseline, Store};
use serde::Serialize;

use crate::cli::{Command, Invocation, PHASE, VERSION, exit, help_text};
use crate::output::{Style, check_style, heading, opt, paint, sanitize, table};
use crate::{detect_cmds, diag_cmds, inspect_cmds, watch_cmds};

/// What to print and how to exit.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub code: u8,
    pub stdout: String,
    pub stderr: String,
}

impl Outcome {
    pub(crate) fn ok(stdout: String) -> Self {
        Self {
            code: exit::OK,
            stdout,
            stderr: String::new(),
        }
    }

    pub(crate) fn fail(code: u8, message: impl std::fmt::Display) -> Self {
        Self {
            code,
            stdout: String::new(),
            stderr: format!(
                "atala: {}\n",
                crate::output::sanitize_lines(&message.to_string())
            ),
        }
    }
}

pub(crate) fn to_json<T: Serialize>(value: &T) -> Outcome {
    match serde_json::to_string_pretty(value) {
        Ok(s) => Outcome::ok(s + "\n"),
        Err(e) => Outcome::fail(exit::FAILURE, format!("cannot encode JSON: {e}")),
    }
}

pub fn run(inv: &Invocation, paths: &HostPaths) -> Outcome {
    match &inv.command {
        Command::Help => Outcome::ok(help_text()),
        Command::Version => Outcome::ok(format!("atala {VERSION} ({PHASE})\n")),
        Command::NotImplemented { name, phase } => Outcome::fail(
            exit::NOT_IMPLEMENTED,
            format!(
                "{name}: not implemented yet (planned for {phase}). See docs/10-development-roadmap.md."
            ),
        ),
        Command::Status => status(inv, paths),
        Command::Health => health_cmd(inv, paths),
        Command::ConfigValidate => config_validate(inv, paths),
        Command::ConfigInit { force } => config_init(inv, paths, *force),
        Command::ConfigPath => config_path(inv, paths),
        Command::ConfigShow => with_config(inv, paths, |c| config_show(inv, c)),
        Command::Inventory { sources } => {
            with_config(inv, paths, |c| inventory_cmd(inv, paths, c, sources))
        }
        Command::Snapshot { baseline } => {
            with_config(inv, paths, |c| snapshot(inv, paths, c, *baseline))
        }
        Command::Snapshots => with_config(inv, paths, |c| snapshots(inv, paths, c)),
        Command::Events { kinds, pid, limit } => with_config(inv, paths, |c| {
            events_cmd(
                inv,
                paths,
                c,
                &EventFilter {
                    kinds: kinds.clone(),
                    pid: *pid,
                    limit: *limit,
                },
            )
        }),
        Command::EventsCollect {
            sensor_uid,
            duration,
        } => with_config(inv, paths, |c| {
            collect_cmd(paths, c, *sensor_uid, *duration)
        }),
        Command::EventsSessions => with_config(inv, paths, |c| sessions_cmd(inv, paths, c)),
        Command::Reconcile {
            full,
            watch,
            interval,
            duration,
        } => with_config(inv, paths, |c| {
            watch_cmds::reconcile_cmd(inv, paths, c, *full, *watch, *interval, *duration)
        }),
        Command::Changes { categories, limit } => with_config(inv, paths, |c| {
            watch_cmds::changes_cmd(inv, paths, c, categories, *limit)
        }),
        Command::Integrity { all } => with_config(inv, paths, |c| {
            watch_cmds::integrity_cmd(inv, paths, c, *all)
        }),
        Command::Detect => with_config(inv, paths, |c| detect_cmds::detect_cmd(inv, paths, c)),
        Command::Alerts {
            min_severity,
            rule,
            since_s,
            limit,
        } => with_config(inv, paths, |c| {
            detect_cmds::alerts_cmd(
                inv,
                paths,
                c,
                *min_severity,
                rule.as_deref(),
                *since_s,
                *limit,
            )
        }),
        Command::AlertShow { id } => with_config(inv, paths, |c| {
            detect_cmds::alert_show_cmd(inv, paths, c, *id)
        }),
        Command::RulesList => {
            with_config(inv, paths, |c| detect_cmds::rules_list_cmd(inv, paths, c))
        }
        Command::RuleShow { id } => with_config(inv, paths, |c| {
            detect_cmds::rule_show_cmd(inv, paths, c, id)
        }),
        Command::RulesTest => {
            with_config(inv, paths, |c| detect_cmds::rules_test_cmd(inv, paths, c))
        }
        Command::RuleDisable { id, reason } => with_config(inv, paths, |c| {
            detect_cmds::rule_disable_cmd(inv, paths, c, id, reason.as_deref())
        }),
        Command::RuleEnable { id } => with_config(inv, paths, |c| {
            detect_cmds::rule_enable_cmd(inv, paths, c, id)
        }),
        Command::EventShow { id } => with_config(inv, paths, |c| {
            inspect_cmds::event_show_cmd(inv, paths, c, *id)
        }),
        Command::Notifications => with_config(inv, paths, |c| diag_cmds::notifications_cmd(inv, c)),
        Command::NotificationsTest => {
            with_config(inv, paths, |c| diag_cmds::notifications_test_cmd(inv, c))
        }
        Command::Diagnostics => diag_cmds::diagnostics_cmd(inv, paths),
    }
}

pub(crate) fn euid() -> Option<u32> {
    platform::current_uids().map(|(_, e)| e)
}

/// Load configuration or fail: commands never run on an invalid config.
fn with_config(
    inv: &Invocation,
    paths: &HostPaths,
    f: impl FnOnce(&LoadedConfig) -> Outcome,
) -> Outcome {
    match config::load(inv.config.as_deref(), paths) {
        Ok(c) => f(&c),
        Err(e) => Outcome::fail(exit::FAILURE, e),
    }
}

// --- status -------------------------------------------------------------------

#[derive(Serialize)]
struct StatusJson {
    version: &'static str,
    phase: &'static str,
    monitoring: String,
    persistence: String,
    inventory: &'static str,
    kernel_sensor: String,
    detection_engine: String,
    storage: String,
    configuration: String,
}

fn storage_summary(state_dir: Option<&Path>) -> String {
    let Some(dir) = state_dir else {
        return "unavailable (home directory unknown)".into();
    };
    match Store::open_read_only(dir) {
        Ok(None) => format!(
            "{}: empty (no snapshots or events yet)",
            Store::db_path(dir).display()
        ),
        Ok(Some(store)) => match store.list_snapshots() {
            Ok(snaps) => {
                let baseline = snaps
                    .iter()
                    .find(|s| s.is_baseline)
                    .map(|s| format!(", baseline #{} ({})", s.id, s.created_at))
                    .unwrap_or_default();
                format!(
                    "{}: {} snapshots{baseline}, {} events",
                    store.path().display(),
                    snaps.len(),
                    store.event_count().unwrap_or(0)
                )
            }
            Err(e) => format!("error: {e}"),
        },
        Err(e) => format!("error: {e}"),
    }
}

/// Last reconciliation and the number of recorded changes.
fn persistence_summary(state_dir: Option<&Path>) -> String {
    let store = state_dir.and_then(|d| Store::open_read_only(d).ok().flatten());
    let Some(store) = store else {
        return "no reconciliation recorded ('atala reconcile')".into();
    };
    match store.last_scan() {
        Ok(Some(s)) => format!(
            "last reconciliation #{} at {} ({} changes; {} recorded in total)",
            s.id,
            s.started_at,
            s.changes,
            store.change_count().unwrap_or(0)
        ),
        Ok(None) => "no reconciliation recorded ('atala reconcile')".into(),
        Err(e) => format!("error: {e}"),
    }
}

/// `(active, description)` of the most recent sensor session.
fn monitoring_summary(state_dir: Option<&Path>) -> (bool, String) {
    let session = state_dir
        .and_then(|d| Store::open_read_only(d).ok().flatten())
        .and_then(|s| s.list_sessions(1).ok())
        .and_then(|mut l| l.pop());
    match session {
        Some(s) if s.ended_at.is_none() => (
            true,
            format!(
                "ACTIVE: sensor session #{} since {} ({} events stored)",
                s.id, s.started_at, s.counters.events_stored
            ),
        ),
        Some(s) => (
            false,
            format!(
                "INACTIVE: last sensor session #{} ended {}",
                s.id,
                s.ended_at.as_deref().unwrap_or("?")
            ),
        ),
        None => (false, "INACTIVE: no sensor session recorded".into()),
    }
}

fn status(inv: &Invocation, paths: &HostPaths) -> Outcome {
    let loaded = config::load(inv.config.as_deref(), paths);
    let (configuration, state_dir) = match &loaded {
        Ok(c) => (c.source.to_string(), c.config.state_dir(paths, euid())),
        Err(e) => (
            format!("INVALID: {e}"),
            config::Config::default().state_dir(paths, euid()),
        ),
    };
    let (active, mut monitoring) = monitoring_summary(state_dir.as_deref());
    if !active {
        let defaults = config::Config::default();
        let effective = loaded.as_ref().map_or(&defaults, |c| &c.config);
        monitoring = format!("{monitoring}; {}", health::no_sensor_hint(paths, effective));
    }
    let sensor = health::sensor_check(&atala_protocol_probe(paths));
    let s = StatusJson {
        version: VERSION,
        phase: PHASE,
        monitoring,
        persistence: persistence_summary(state_dir.as_deref()),
        inventory: "available on demand",
        kernel_sensor: format!("{}: {}", sensor.status.label(), sensor.detail),
        detection_engine: detect_cmds::detection_summary(
            state_dir.as_deref(),
            loaded.as_ref().ok(),
        ),
        storage: storage_summary(state_dir.as_deref()),
        configuration,
    };
    if inv.json {
        return to_json(&s);
    }
    let footer = if active {
        "Runtime events are being recorded. Rules evaluate them when 'atala detect' or\n\
         'atala reconcile' runs, not in real time.\n"
    } else {
        "No runtime events are being recorded right now (see Monitoring above;\n\
         docs/11-installation-and-operations.md §11.7). 'atala detect' evaluates them.\n"
    };
    let row = |label: &str, value: String| format!("{}{value}\n", heading(&format!("{label:<19}")));
    let mut t = format!(
        "{}\n\n",
        heading(&format!("Atala Linux {VERSION} - {PHASE}"))
    );
    t.push_str(&row("Monitoring:", lead_word(&sanitize(&s.monitoring))));
    t.push_str(&row("Persistence:", sanitize(&s.persistence)));
    t.push_str(&row(
        "Inventory:",
        "available on demand ('atala inventory')".into(),
    ));
    t.push_str(&row(
        "Kernel sensor:",
        lead_word(&sanitize(&s.kernel_sensor)),
    ));
    t.push_str(&row("Detection engine:", sanitize(&s.detection_engine)));
    t.push_str(&row("Storage:", sanitize(&s.storage)));
    t.push_str(&row(
        "Configuration:",
        lead_word(&sanitize(&s.configuration)),
    ));
    t.push('\n');
    t.push_str(footer);
    t.push_str(&paint(
        Style::Dim,
        "Atala detects and reports only; it does not block or repair anything.",
    ));
    t.push('\n');
    Outcome::ok(t)
}

/// Colour the leading status word of a `WORD: detail` status value
/// (`ACTIVE`, `INACTIVE`, `INVALID`, or a health status such as `ok`).
fn lead_word(value: &str) -> String {
    let Some((word, rest)) = value.split_once(':') else {
        return value.to_owned();
    };
    let style = match word {
        "ACTIVE" => Some(Style::Green),
        "INACTIVE" => Some(Style::Yellow),
        "INVALID" => Some(Style::BoldRed),
        w => check_style(w),
    };
    match style {
        Some(st) => format!("{}:{rest}", paint(st, word)),
        None => value.to_owned(),
    }
}

fn atala_protocol_probe(paths: &HostPaths) -> atala_core::health::KernelCapabilities {
    atala_core::health::probe_kernel(paths)
}

// --- health -------------------------------------------------------------------

fn health_cmd(inv: &Invocation, paths: &HostPaths) -> Outcome {
    let loaded = config::load(inv.config.as_deref(), paths);
    let report = health::run(paths, &loaded);
    let mut out = if inv.json {
        to_json(&report)
    } else {
        let rows: Vec<Vec<String>> = report
            .checks
            .iter()
            .map(|c| {
                vec![
                    c.name.to_owned(),
                    c.status.label().to_owned(),
                    c.detail.clone(),
                ]
            })
            .collect();
        let mut text = table(&["CHECK", "STATUS", "DETAIL"], &rows);
        let overall = report.overall.label();
        text.push_str(&format!(
            "\n{} {}\n",
            heading("Overall:"),
            check_style(overall).map_or_else(|| overall.to_owned(), |st| paint(st, overall))
        ));
        if report.overall != CheckStatus::Error {
            text.push_str("(degraded is expected while no sensor is connected)\n");
        }
        Outcome::ok(text)
    };
    if report.has_errors() {
        out.code = exit::FAILURE;
    }
    out
}

// --- config validate --------------------------------------------------------------

#[derive(Serialize)]
struct ValidateJson {
    valid: bool,
    source: String,
    problems: Vec<String>,
}

fn config_validate(inv: &Invocation, paths: &HostPaths) -> Outcome {
    match config::load(inv.config.as_deref(), paths) {
        Ok(c) => {
            if inv.json {
                return to_json(&ValidateJson {
                    valid: true,
                    source: c.source.to_string(),
                    problems: vec![],
                });
            }
            Outcome::ok(format!(
                "Configuration is valid: {}\n",
                sanitize(&c.source.to_string())
            ))
        }
        Err(e) => {
            if inv.json {
                let mut out = to_json(&ValidateJson {
                    valid: false,
                    source: inv
                        .config
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                    problems: vec![e.to_string()],
                });
                out.code = exit::FAILURE;
                return out;
            }
            Outcome::fail(exit::FAILURE, e)
        }
    }
}

// --- config init / path / show ------------------------------------------------------

/// The file `config init` writes: `--config PATH`, else the per-user file.
fn config_target(inv: &Invocation, paths: &HostPaths) -> Option<std::path::PathBuf> {
    inv.config
        .clone()
        .or_else(|| config::user_config_path(paths))
}

/// Write the documented example (every setting at its default) with mode
/// 0600 in a 0700 directory. An existing file is kept unless `force`; then
/// it is replaced atomically, so a failed write never leaves half a file.
fn config_init(inv: &Invocation, paths: &HostPaths, force: bool) -> Outcome {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    let Some(target) = config_target(inv, paths) else {
        return Outcome::fail(
            exit::FAILURE,
            "home directory unknown; give the file with --config PATH",
        );
    };
    let shown = sanitize(&target.display().to_string());
    if target.symlink_metadata().is_ok() && !force {
        return Outcome::fail(
            exit::FAILURE,
            format!("{shown} already exists; keep it, or replace it with --force"),
        );
    }
    let Some(dir) = target.parent().filter(|d| !d.as_os_str().is_empty()) else {
        return Outcome::fail(exit::FAILURE, format!("{shown}: no parent directory"));
    };
    if let Err(e) = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
    {
        return Outcome::fail(exit::FAILURE, format!("{}: {e}", dir.display()));
    }
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temp = dir.join(format!(".{name}.{}.new", std::process::id()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .and_then(|mut f| {
            f.write_all(config::EXAMPLE_CONFIG.as_bytes())?;
            f.sync_all()
        });
    let placed = written.and_then(|()| {
        if force {
            std::fs::rename(&temp, &target)
        } else {
            // Refuses to replace a file created meanwhile.
            std::fs::hard_link(&temp, &target).and_then(|()| std::fs::remove_file(&temp))
        }
    });
    if let Err(e) = placed {
        let _ = std::fs::remove_file(&temp);
        return Outcome::fail(exit::FAILURE, format!("{shown}: {e}"));
    }
    Outcome::ok(format!(
        "Wrote {shown} (mode 0600): every setting at its default.\n\
         Edit it, then check it with: atala config validate\n"
    ))
}

#[derive(Serialize)]
struct ConfigPathJson {
    searched: Vec<ConfigPlace>,
    in_use: String,
}

#[derive(Serialize)]
struct ConfigPlace {
    scope: &'static str,
    path: String,
    exists: bool,
}

/// Where configuration is looked for and which file the next command uses.
/// The file is not parsed: `config validate` checks it.
fn config_path(inv: &Invocation, paths: &HostPaths) -> Outcome {
    let mut places = Vec::new();
    if let Some(p) = &inv.config {
        places.push(("--config", p.clone()));
    }
    for source in config::search_paths(paths) {
        match source {
            config::ConfigSource::User(p) => places.push(("user", p)),
            config::ConfigSource::System(p) => places.push(("system", p)),
            _ => {}
        }
    }
    let places: Vec<ConfigPlace> = places
        .into_iter()
        .map(|(scope, p)| ConfigPlace {
            scope,
            exists: p.exists(),
            path: if scope == "system" {
                paths.host_display(&p)
            } else {
                p.display().to_string()
            },
        })
        .collect();
    // `--config` is used whether or not it exists (a missing one is an error).
    let in_use = places
        .iter()
        .find(|p| p.exists || p.scope == "--config")
        .map(|p| p.path.clone())
        .unwrap_or_else(|| "built-in defaults (no configuration file found)".into());
    if inv.json {
        return to_json(&ConfigPathJson {
            searched: places,
            in_use,
        });
    }
    let rows: Vec<Vec<String>> = places
        .iter()
        .enumerate()
        .map(|(i, p)| {
            vec![
                (i + 1).to_string(),
                p.scope.to_owned(),
                sanitize(&p.path),
                if p.exists { "present" } else { "missing" }.to_owned(),
            ]
        })
        .collect();
    Outcome::ok(format!(
        "Configuration is looked for in this order; the first file present is used.\n{}\nIn use: {}\n",
        table(&["#", "SCOPE", "PATH", "STATE"], &rows),
        sanitize(&in_use)
    ))
}

#[derive(Serialize)]
struct ConfigShowJson<'a> {
    source: String,
    config: &'a config::Config,
}

/// The effective configuration, every setting spelled out (defaults filled
/// in), so a reader sees what applies without knowing the defaults.
fn config_show(inv: &Invocation, c: &LoadedConfig) -> Outcome {
    if inv.json {
        return to_json(&ConfigShowJson {
            source: c.source.to_string(),
            config: &c.config,
        });
    }
    Outcome::ok(format!(
        "# Effective configuration from: {}\n\n{}",
        sanitize(&c.source.to_string()),
        c.config.to_toml()
    ))
}

// --- inventory --------------------------------------------------------------------

fn summary_table(inventory: &Inventory) -> String {
    let rows: Vec<Vec<String>> = inventory
        .summaries()
        .iter()
        .map(|s| {
            vec![
                s.source.name().to_owned(),
                s.coverage.label().to_owned(),
                s.records.to_string(),
                s.coverage.reason().unwrap_or("").to_owned(),
            ]
        })
        .collect();
    table(&["SOURCE", "COVERAGE", "RECORDS", "DETAIL"], &rows)
}

fn section<T>(
    name: Source,
    report: &Option<SourceReport<T>>,
    headers: &[&str],
    row: impl Fn(&T) -> Vec<String>,
) -> String {
    let Some(r) = report else {
        return String::new();
    };
    let mut out = format!("\n== {name}: {}", r.coverage.label());
    if let Some(reason) = r.coverage.reason() {
        out.push_str(&format!(" ({})", sanitize(reason)));
    }
    out.push_str(&format!(", {} records ==\n", r.records.len()));
    for n in &r.notes {
        out.push_str(&format!("note: {}\n", sanitize(n)));
    }
    if !r.records.is_empty() {
        let rows: Vec<Vec<String>> = r.records.iter().map(row).collect();
        out.push_str(&table(headers, &rows));
    }
    out
}

fn record_tables(i: &Inventory) -> String {
    let mut out = String::new();
    out += &section(
        Source::Processes,
        &i.processes,
        &["PID", "PPID", "UID", "NAME", "EXE"],
        |p| {
            vec![
                p.pid.to_string(),
                p.ppid.to_string(),
                opt(&p.uid),
                p.name.clone(),
                p.exe
                    .clone()
                    .unwrap_or_else(|| format!("[{:?}]", p.exe_status).to_lowercase()),
            ]
        },
    );
    out += &section(
        Source::Users,
        &i.users,
        &["NAME", "UID", "GID", "HOME", "SHELL"],
        |u| {
            vec![
                u.name.clone(),
                u.uid.to_string(),
                u.gid.to_string(),
                u.home.clone(),
                u.shell.clone(),
            ]
        },
    );
    out += &section(
        Source::Groups,
        &i.groups,
        &["NAME", "GID", "MEMBERS"],
        |g| vec![g.name.clone(), g.gid.to_string(), g.members.join(",")],
    );
    out += &section(
        Source::Services,
        &i.services,
        &["SCOPE", "UNIT", "FILE-STATE", "ACTIVE", "SUB"],
        |s| {
            vec![
                format!("{:?}", s.scope).to_lowercase(),
                s.unit.clone(),
                opt(&s.unit_file_state),
                opt(&s.active),
                opt(&s.sub),
            ]
        },
    );
    out += &section(
        Source::Packages,
        &i.packages,
        &["MANAGER", "NAME", "VERSION"],
        |p| vec![p.manager.clone(), p.name.clone(), p.version.clone()],
    );
    out += &section(
        Source::Sockets,
        &i.sockets,
        &["PROTO", "LOCAL", "REMOTE", "STATE", "UID", "PID", "PROCESS"],
        |s| {
            vec![
                s.protocol.clone(),
                format!("{}:{}", s.local_address, s.local_port),
                format!("{}:{}", s.remote_address, s.remote_port),
                s.state.clone(),
                s.uid.to_string(),
                opt(&s.pid),
                opt(&s.process),
            ]
        },
    );
    out += &section(
        Source::Files,
        &i.files,
        &["PATH", "STATUS", "MODE", "UID", "GID", "SIZE", "SHA256"],
        |f| {
            vec![
                f.path.clone(),
                format!("{:?}", f.status).to_lowercase(),
                opt(&f.mode),
                opt(&f.uid),
                opt(&f.gid),
                opt(&f.size),
                f.sha256
                    .as_ref()
                    .map(|h| h[..16].to_owned() + "…")
                    .unwrap_or_else(|| format!("[{:?}]", f.hash_status).to_lowercase()),
            ]
        },
    );
    out
}

fn inventory_cmd(
    inv: &Invocation,
    paths: &HostPaths,
    cfg: &LoadedConfig,
    sources: &[Source],
) -> Outcome {
    let inventory = inventory::collect(paths, &cfg.config, sources);
    if inv.json {
        return to_json(&inventory);
    }
    let mut text = format!(
        "Inventory collected at {} (kernel {})\n\n",
        inventory.collected_at,
        sanitize(&inventory.kernel)
    );
    text.push_str(&summary_table(&inventory));
    if sources.is_empty() {
        text.push_str("\nShow records with: atala inventory <source>...   Store with: atala inventory snapshot\n");
    } else {
        text.push_str(&record_tables(&inventory));
    }
    Outcome::ok(text)
}

// --- snapshots ----------------------------------------------------------------------

#[derive(Serialize)]
struct SnapshotJson<'a> {
    snapshot: &'a atala_core::storage::SnapshotInfo,
    database: String,
    pruned: usize,
    sources: Vec<inventory::SourceSummary>,
}

pub(crate) fn open_store(paths: &HostPaths, cfg: &LoadedConfig) -> Result<Store, String> {
    let dir = cfg.config.state_dir(paths, euid()).ok_or(
        "cannot determine a state directory (home directory unknown); set general.state_dir",
    )?;
    Store::open(&dir).map_err(|e| e.to_string())
}

fn snapshot(inv: &Invocation, paths: &HostPaths, cfg: &LoadedConfig, baseline: bool) -> Outcome {
    let mut store = match open_store(paths, cfg) {
        Ok(s) => s,
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    let inventory = inventory::collect(paths, &cfg.config, &[]);
    let mode = if baseline {
        Baseline::Replace
    } else {
        Baseline::IfMissing
    };
    let info = match store.save_snapshot(&inventory, mode, cfg.config.retention.max_database_mb) {
        Ok(i) => i,
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    let pruned = match store.prune(cfg.config.retention.snapshots_keep) {
        Ok(n) => n,
        Err(e) => {
            return Outcome::fail(
                exit::FAILURE,
                format!("snapshot #{} stored, but pruning failed: {e}", info.id),
            );
        }
    };
    if inv.json {
        return to_json(&SnapshotJson {
            snapshot: &info,
            database: store.path().display().to_string(),
            pruned,
            sources: inventory.summaries(),
        });
    }
    let mut text = format!(
        "Stored snapshot #{}{} with {} records in {}\n",
        info.id,
        if info.is_baseline { " (baseline)" } else { "" },
        info.record_count,
        sanitize(&store.path().display().to_string())
    );
    if pruned > 0 {
        text.push_str(&format!(
            "Pruned {pruned} old snapshots (retention.snapshots_keep = {})\n",
            cfg.config.retention.snapshots_keep
        ));
    }
    text.push('\n');
    text.push_str(&summary_table(&inventory));
    Outcome::ok(text)
}

fn snapshots(inv: &Invocation, paths: &HostPaths, cfg: &LoadedConfig) -> Outcome {
    let Some(dir) = cfg.config.state_dir(paths, euid()) else {
        return Outcome::fail(exit::FAILURE, "cannot determine a state directory");
    };
    let list = match Store::open_read_only(&dir) {
        Ok(None) => Vec::new(),
        Ok(Some(store)) => match store.list_snapshots() {
            Ok(l) => l,
            Err(e) => return Outcome::fail(exit::FAILURE, e),
        },
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    if inv.json {
        return to_json(&list);
    }
    if list.is_empty() {
        return Outcome::ok(
            "No snapshots stored yet. Create one with: atala inventory snapshot\n".into(),
        );
    }
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|s| {
            vec![
                s.id.to_string(),
                s.created_at.clone(),
                if s.is_baseline {
                    "yes".into()
                } else {
                    "".into()
                },
                s.record_count.to_string(),
                s.kernel.clone(),
            ]
        })
        .collect();
    Outcome::ok(table(
        &["ID", "CREATED", "BASELINE", "RECORDS", "KERNEL"],
        &rows,
    ))
}

// --- events -------------------------------------------------------------------------

fn events_cmd(
    inv: &Invocation,
    paths: &HostPaths,
    cfg: &LoadedConfig,
    filter: &EventFilter,
) -> Outcome {
    let Some(dir) = cfg.config.state_dir(paths, euid()) else {
        return Outcome::fail(exit::FAILURE, "cannot determine a state directory");
    };
    let events = match Store::open_read_only(&dir) {
        Ok(None) => Vec::new(),
        Ok(Some(store)) => match store.query_stored_events(filter) {
            Ok(e) => e,
            Err(e) => return Outcome::fail(exit::FAILURE, e),
        },
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    if inv.json {
        // Same shape as before Phase 5: the events without ids.
        return to_json(&events.iter().map(|e| &e.event).collect::<Vec<_>>());
    }
    if events.is_empty() {
        let (active, _) = monitoring_summary(Some(&dir));
        let why = if active {
            "a sensor is connected; events appear as processes start and connect".to_owned()
        } else {
            health::no_sensor_hint(paths, &cfg.config)
        };
        return Outcome::ok(format!(
            "No events stored{}: {}.\n",
            if filter.kinds.is_empty() && filter.pid.is_none() {
                ""
            } else {
                " that match"
            },
            sanitize(&why)
        ));
    }
    let rows: Vec<Vec<String>> = events
        .iter()
        .map(|stored| {
            let e = &stored.event;
            vec![
                stored.id.to_string(),
                crate::inspect_cmds::event_time(e.time_unix_ns),
                e.kind().to_owned(),
                e.process.pid.to_string(),
                opt(&e.process.ppid),
                e.process.uid.to_string(),
                e.process.comm.clone(),
                e.detail(),
            ]
        })
        .collect();
    let mut text = table(
        &["ID", "TIME", "KIND", "PID", "PPID", "UID", "COMM", "DETAIL"],
        &rows,
    );
    text.push_str("\nOne event with its process context: atala events show ID\n");
    Outcome::ok(text)
}

fn sessions_cmd(inv: &Invocation, paths: &HostPaths, cfg: &LoadedConfig) -> Outcome {
    let Some(dir) = cfg.config.state_dir(paths, euid()) else {
        return Outcome::fail(exit::FAILURE, "cannot determine a state directory");
    };
    let sessions = match Store::open_read_only(&dir) {
        Ok(None) => Vec::new(),
        Ok(Some(store)) => match store.list_sessions(50) {
            Ok(s) => s,
            Err(e) => return Outcome::fail(exit::FAILURE, e),
        },
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    if inv.json {
        return to_json(&sessions);
    }
    if sessions.is_empty() {
        return Outcome::ok("No sensor sessions recorded.\n".into());
    }
    let unknown = || "?".to_owned();
    let rows: Vec<Vec<String>> = sessions
        .iter()
        .map(|s| {
            let sensor = s.sensor.as_ref();
            vec![
                s.id.to_string(),
                s.started_at.clone(),
                s.ended_at.clone().unwrap_or_else(|| "(active)".into()),
                s.counters.events_stored.to_string(),
                sensor
                    .and_then(|x| x.ring_drops)
                    .map(|d| d.to_string())
                    .unwrap_or_else(unknown),
                sensor
                    .map(|x| x.queue_drops.to_string())
                    .unwrap_or_else(unknown),
                s.counters.collector_drops.to_string(),
                s.counters.storage_drops.to_string(),
                s.counters.rejected.to_string(),
                s.end_reason.clone().unwrap_or_default(),
            ]
        })
        .collect();
    let mut text = table(
        &[
            "ID",
            "STARTED",
            "ENDED",
            "STORED",
            "RING-DROPS",
            "SENSOR-DROPS",
            "COLLECTOR-DROPS",
            "STORAGE-DROPS",
            "REJECTED",
            "END",
        ],
        &rows,
    );
    text.push_str(
        "\nRING-DROPS: kernel ring buffer full. SENSOR-DROPS: sensor queue full.\n\
         COLLECTOR-DROPS: collector queue full. STORAGE-DROPS: database size cap reached.\n",
    );
    Outcome::ok(text)
}

fn collect_cmd(
    paths: &HostPaths,
    cfg: &LoadedConfig,
    sensor_uid: Option<u32>,
    duration: Option<u64>,
) -> Outcome {
    let c = &cfg.config;
    let Some(runtime) = c.runtime_dir(paths, euid()) else {
        return Outcome::fail(
            exit::FAILURE,
            "no runtime directory: XDG_RUNTIME_DIR is not set; set general.runtime_dir",
        );
    };
    let socket = runtime.join(SOCKET_FILE);
    let mut store = match open_store(paths, cfg) {
        Ok(s) => s,
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    let listener = match collector::bind(&socket) {
        Ok(l) => l,
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    let settings = collector::Settings {
        socket: socket.clone(),
        sensor_uid: sensor_uid.unwrap_or(c.collector.sensor_uid),
        max_frame_bytes: c.ipc.max_frame_bytes,
        queue_capacity: c.sensor.queue_capacity as usize,
        batch_size: c.collector.batch_size as usize,
        batch_max_delay: Duration::from_millis(u64::from(c.collector.batch_max_delay_ms)),
        events_days: c.retention.events_days,
        max_database_mb: c.retention.max_database_mb,
        duration: duration.map(Duration::from_secs),
        max_sessions: None,
        proc_root: Some(paths.path("/proc")),
    };
    let me = euid()
        .map(|u| u.to_string())
        .unwrap_or_else(|| "UID".into());
    // systemd sets INVOCATION_ID for every unit it starts.
    let under_systemd = std::env::var_os("INVOCATION_ID").is_some();
    let next = if under_systemd {
        format!(
            "atala: waiting for the sensor (atala-sensor@{me}.service; \
             'journalctl -u atala-sensor@{me}.service' if it does not connect)"
        )
    } else {
        format!(
            "atala: start the sensor in another terminal:\n\
             \x20   sudo atala-sensor run --socket {} --collector-uid {me} --sources {} --ring-buffer-kib {} --queue {}",
            sanitize(&socket.display().to_string()),
            c.sensor.sources.join(","),
            c.sensor.ring_buffer_kib,
            c.sensor.queue_capacity
        )
    };
    eprintln!(
        "atala: collecting into {}\n\
         atala: listening on {} (accepting uid {}){}\n{next}",
        sanitize(&store.path().display().to_string()),
        sanitize(&socket.display().to_string()),
        settings.sensor_uid,
        match (duration, under_systemd) {
            (Some(d), _) => format!(" for {d} s"),
            (None, true) => String::new(),
            (None, false) => "; stop with Ctrl-C".into(),
        },
    );
    let result = collector::run(&mut store, &listener, &settings, &mut |m| {
        eprintln!("atala: {}", sanitize(m));
    });
    drop(listener);
    let _ = std::fs::remove_file(&socket);
    match result {
        Ok(summary) => Outcome::ok(format!(
            "Sessions: {}, rejected connections: {}\n\
             Events stored: {}, collector drops: {}, storage drops: {}, rejected: {}\n\
             Sensor ring drops: {}, sensor queue drops: {}\n",
            summary.sessions,
            summary.rejected_connections,
            summary.counters.events_stored,
            summary.counters.collector_drops,
            summary.counters.storage_drops,
            summary.counters.rejected,
            summary.ring_drops,
            summary.sensor_queue_drops
        )),
        Err(e) => Outcome::fail(exit::FAILURE, e),
    }
}
