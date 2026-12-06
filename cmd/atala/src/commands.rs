//! Command implementations. Each returns an [`Outcome`] (text and exit code)
//! so `main` stays trivial and behaviour is testable.

use std::path::Path;

use atala_core::config::{self, LoadedConfig};
use atala_core::health::{self, CheckStatus};
use atala_core::inventory::{self, Inventory, Source, SourceReport};
use atala_core::platform::{self, HostPaths};
use atala_core::storage::{Baseline, Store};
use serde::Serialize;

use crate::cli::{Command, Invocation, PHASE, VERSION, exit, help_text};
use crate::output::{opt, sanitize, table};

/// What to print and how to exit.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub code: u8,
    pub stdout: String,
    pub stderr: String,
}

impl Outcome {
    fn ok(stdout: String) -> Self {
        Self {
            code: exit::OK,
            stdout,
            stderr: String::new(),
        }
    }

    fn fail(code: u8, message: impl std::fmt::Display) -> Self {
        Self {
            code,
            stdout: String::new(),
            stderr: format!("atala: {message}\n"),
        }
    }
}

fn to_json<T: Serialize>(value: &T) -> Outcome {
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
        Command::Inventory { sources } => {
            with_config(inv, paths, |c| inventory_cmd(inv, paths, c, sources))
        }
        Command::Snapshot { baseline } => {
            with_config(inv, paths, |c| snapshot(inv, paths, c, *baseline))
        }
        Command::Snapshots => with_config(inv, paths, |c| snapshots(inv, paths, c)),
    }
}

fn euid() -> Option<u32> {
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
    monitoring: &'static str,
    inventory: &'static str,
    kernel_sensor: &'static str,
    detection_engine: &'static str,
    storage: String,
    configuration: String,
}

fn storage_summary(state_dir: Option<&Path>) -> String {
    let Some(dir) = state_dir else {
        return "unavailable (home directory unknown)".into();
    };
    match Store::open_read_only(dir) {
        Ok(None) => format!("{}: no snapshots yet", Store::db_path(dir).display()),
        Ok(Some(store)) => match store.list_snapshots() {
            Ok(snaps) => {
                let baseline = snaps
                    .iter()
                    .find(|s| s.is_baseline)
                    .map(|s| format!(", baseline #{} ({})", s.id, s.created_at))
                    .unwrap_or_default();
                format!(
                    "{}: {} snapshots{baseline}",
                    store.path().display(),
                    snaps.len()
                )
            }
            Err(e) => format!("error: {e}"),
        },
        Err(e) => format!("error: {e}"),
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
    let s = StatusJson {
        version: VERSION,
        phase: PHASE,
        monitoring: "inactive",
        inventory: "available on demand",
        kernel_sensor: "not implemented (Phase 2)",
        detection_engine: "not implemented (Phase 4)",
        storage: storage_summary(state_dir.as_deref()),
        configuration,
    };
    if inv.json {
        return to_json(&s);
    }
    Outcome::ok(format!(
        "Atala Linux {VERSION} - {PHASE}\n\
         \n\
         Monitoring:        INACTIVE (no continuous monitoring)\n\
         Inventory:         available on demand ('atala inventory')\n\
         Kernel sensor:     {}\n\
         Detection engine:  {}\n\
         Storage:           {}\n\
         Configuration:     {}\n\
         \n\
         No system activity is observed continuously and no alerts are produced.\n\
         Atala does not protect this system yet.\n",
        s.kernel_sensor,
        s.detection_engine,
        sanitize(&s.storage),
        sanitize(&s.configuration)
    ))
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
        text.push_str(&format!("\nOverall: {}\n", report.overall.label()));
        if report.overall != CheckStatus::Error {
            text.push_str(
                "(degraded is expected: monitoring components are not implemented yet)\n",
            );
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

fn open_store(paths: &HostPaths, cfg: &LoadedConfig) -> Result<Store, String> {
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
