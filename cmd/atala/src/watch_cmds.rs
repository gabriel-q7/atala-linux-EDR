//! `atala reconcile`, `atala changes` and `atala integrity` (Phase 3).

use std::io::Write;
use std::time::{Duration, Instant};

use atala_core::config::LoadedConfig;
use atala_core::integrity::{IntegritySummary, Verdict};
use atala_core::platform::HostPaths;
use atala_core::storage::Store;
use atala_core::watch::{self, Category, Change, ChangeKind};
use atala_core::watch_store::{ChangeFilter, ScanInfo};
use serde::Serialize;

use crate::cli::exit;
use crate::commands::{Outcome, euid, open_store, to_json};
use crate::output::{Style, heading, opt, paint, sanitize, table};

/// Most changes printed in full after one reconciliation.
const MAX_PRINTED_CHANGES: usize = 200;

#[derive(Serialize)]
struct ReconcileJson<'a> {
    scan: &'a ScanInfo,
    changes: &'a [Change],
    pruned_changes: usize,
    database: String,
    /// Detection run that followed (detection.after_reconcile).
    #[serde(skip_serializing_if = "Option::is_none")]
    detection: Option<serde_json::Value>,
}

enum Detected {
    Skipped,
    Ran(Box<crate::detect_cmds::DetectionResult>),
    Failed(String),
}

/// Detection after a reconciliation, when configured.
fn detect_after(paths: &HostPaths, cfg: &LoadedConfig, store: &mut Store) -> Detected {
    let d = &cfg.config.detection;
    if !d.enabled || !d.after_reconcile {
        return Detected::Skipped;
    }
    match crate::detect_cmds::run_detection(paths, cfg, store) {
        Ok(r) => Detected::Ran(Box::new(r)),
        Err(e) => Detected::Failed(e),
    }
}

fn render_detected(d: &Detected) -> String {
    match d {
        Detected::Skipped => String::new(),
        Detected::Ran(r) => format!("\n{}", crate::detect_cmds::render_run(r)),
        Detected::Failed(e) => format!(
            "\nDetection failed (the reconciliation was stored): {}\n",
            sanitize(e)
        ),
    }
}

/// One reconciliation: scan, compare, store, prune.
fn reconcile_once(
    paths: &HostPaths,
    cfg: &LoadedConfig,
    store: &mut Store,
    full: bool,
) -> Result<(ScanInfo, Vec<Change>, usize), String> {
    let c = &cfg.config;
    let cache = store.integrity_cache().map_err(|e| e.to_string())?;
    let scan = watch::scan(paths, c, &cache, full);
    // Prune before storing: a database at its size cap must be able to
    // drop expired changes, or every later reconciliation fails as full.
    let cutoff =
        atala_core::time::now_unix().saturating_sub(u64::from(c.retention.changes_days) * 86_400);
    let pruned = store
        .prune_changes(cutoff)
        .map_err(|e| format!("pruning expired changes failed: {e}"))?;
    let (info, changes) = store
        .apply_scan(&scan, c.retention.max_database_mb)
        .map_err(|e| e.to_string())?;
    Ok((info, changes, pruned))
}

fn integrity_line(i: &IntegritySummary) -> String {
    if !i.available {
        return format!("Integrity: unavailable ({})\n", sanitize(&i.database));
    }
    format!(
        "Integrity ({}, {} packages): {} files: {} verified, {} modified, {} unowned, \
         {} unverifiable, {} unreadable, {} too large, {} missing; {} set-id; \
         {} hashed, {} from cache\n",
        i.database,
        i.packages,
        i.files,
        i.verified,
        i.modified,
        i.unowned,
        i.unverifiable,
        i.unreadable,
        i.too_large,
        i.missing,
        i.setid,
        i.hashed,
        i.cached
    )
}

fn changes_table(changes: &[(String, &Change)]) -> String {
    let rows: Vec<Vec<String>> = changes
        .iter()
        .map(|(when, c)| {
            let mut r = Vec::new();
            if !when.is_empty() {
                r.push(when.clone());
            }
            r.extend([
                c.category.name().to_owned(),
                c.kind.name().to_owned(),
                c.path.clone(),
                c.detail(),
            ]);
            r
        })
        .collect();
    let with_time = changes.first().is_some_and(|(w, _)| !w.is_empty());
    let headers: &[&str] = if with_time {
        &["DETECTED", "CATEGORY", "CHANGE", "PATH", "DETAIL"]
    } else {
        &["CATEGORY", "CHANGE", "PATH", "DETAIL"]
    };
    table(headers, &rows)
}

fn render(info: &ScanInfo, changes: &[Change], pruned: usize, cfg: &LoadedConfig) -> String {
    let mut t = format!(
        "{} at {} ({} s): {} entries, {} changes\n\n",
        heading(&format!(
            "Reconciliation #{}{}",
            info.id,
            if info.is_initial { " (initial)" } else { "" }
        )),
        info.started_at,
        info.duration_s,
        info.entries,
        info.changes
    );
    let rows: Vec<Vec<String>> = info
        .coverage
        .iter()
        .map(|c| {
            vec![
                c.category.name().to_owned(),
                c.coverage.label().to_owned(),
                c.locations.to_string(),
                c.entries.to_string(),
                c.coverage.reason().unwrap_or("").to_owned(),
            ]
        })
        .collect();
    t.push_str(&table(
        &["CATEGORY", "COVERAGE", "LOCATIONS", "ENTRIES", "REASON"],
        &rows,
    ));
    t.push('\n');
    if let Some(i) = &info.integrity {
        t.push_str(&integrity_line(i));
    }
    for n in &info.notes {
        t.push_str(&format!(
            "{} {}\n",
            paint(Style::Yellow, "Note:"),
            sanitize(n)
        ));
    }
    if pruned > 0 {
        t.push_str(&format!(
            "Pruned {pruned} changes older than retention.changes_days = {}\n",
            cfg.config.retention.changes_days
        ));
    }
    t.push('\n');
    if info.is_initial {
        t.push_str(
            "Initial scan: the current state is now the reference. Later runs of\n\
             'atala reconcile' report what changed.\n",
        );
    } else if changes.is_empty() {
        t.push_str(&format!(
            "{}\n",
            paint(
                Style::Green,
                "No changes since the previous reconciliation."
            )
        ));
    } else {
        let shown: Vec<(String, &Change)> = changes
            .iter()
            .take(MAX_PRINTED_CHANGES)
            .map(|c| (String::new(), c))
            .collect();
        t.push_str(&changes_table(&shown));
        if changes.len() > MAX_PRINTED_CHANGES {
            t.push_str(&format!(
                "... and {} more: atala changes --limit {}\n",
                changes.len() - MAX_PRINTED_CHANGES,
                changes.len()
            ));
        }
    }
    t
}

pub fn reconcile_cmd(
    inv: &crate::cli::Invocation,
    paths: &HostPaths,
    cfg: &LoadedConfig,
    full: bool,
    watch_mode: bool,
    interval: Option<u64>,
    duration: Option<u64>,
) -> Outcome {
    let mut store = match open_store(paths, cfg) {
        Ok(s) => s,
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    if !watch_mode {
        return match reconcile_once(paths, cfg, &mut store, full) {
            Ok((info, changes, pruned)) => {
                let detected = detect_after(paths, cfg, &mut store);
                if inv.json {
                    to_json(&ReconcileJson {
                        scan: &info,
                        changes: &changes,
                        pruned_changes: pruned,
                        database: store.path().display().to_string(),
                        detection: match &detected {
                            Detected::Ran(r) => Some(crate::detect_cmds::detect_json(r)),
                            Detected::Failed(e) => Some(serde_json::json!({ "error": e })),
                            Detected::Skipped => None,
                        },
                    })
                } else {
                    Outcome::ok(render(&info, &changes, pruned, cfg) + &render_detected(&detected))
                }
            }
            Err(e) => Outcome::fail(exit::FAILURE, e),
        };
    }

    let every = Duration::from_secs(
        interval.unwrap_or(u64::from(cfg.config.inventory.reconcile_interval_s)),
    );
    let deadline = duration.map(|d| Instant::now() + Duration::from_secs(d));
    eprintln!(
        "atala: reconciling every {} s into {}{}",
        every.as_secs(),
        sanitize(&store.path().display().to_string()),
        match duration {
            Some(d) => format!(" for {d} s"),
            None => "; stop with Ctrl-C".into(),
        }
    );
    let (mut runs, mut total) = (0u64, 0u64);
    let mut first = true;
    loop {
        // Only the first pass honours --full; later passes use the cache.
        match reconcile_once(paths, cfg, &mut store, full && first) {
            Ok((info, changes, pruned)) => {
                runs += 1;
                total += changes.len() as u64;
                let detected = detect_after(paths, cfg, &mut store);
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(render(&info, &changes, pruned, cfg).as_bytes());
                let _ = out.write_all(render_detected(&detected).as_bytes());
                let _ = out.write_all(b"\n");
                let _ = out.flush();
            }
            // A failed pass (e.g. database full) is reported; the loop goes on.
            Err(e) => eprintln!("atala: {}", sanitize(&e)),
        }
        first = false;
        let next = Instant::now() + every;
        let wake = match deadline {
            Some(d) if d <= next => {
                std::thread::sleep(d.saturating_duration_since(Instant::now()));
                break;
            }
            _ => next,
        };
        std::thread::sleep(wake.saturating_duration_since(Instant::now()));
    }
    Outcome::ok(format!(
        "Reconciliations: {runs}, changes recorded: {total}\n"
    ))
}

fn read_store(paths: &HostPaths, cfg: &LoadedConfig) -> Result<Option<Store>, String> {
    let dir = cfg
        .config
        .state_dir(paths, euid())
        .ok_or("cannot determine a state directory")?;
    Store::open_read_only(&dir).map_err(|e| e.to_string())
}

pub fn changes_cmd(
    inv: &crate::cli::Invocation,
    paths: &HostPaths,
    cfg: &LoadedConfig,
    categories: &[Category],
    limit: u32,
) -> Outcome {
    let filter = ChangeFilter {
        categories: categories.to_vec(),
        limit,
    };
    let changes = match read_store(paths, cfg) {
        Ok(None) => Vec::new(),
        Ok(Some(store)) => match store.list_changes(&filter) {
            Ok(c) => c,
            Err(e) => return Outcome::fail(exit::FAILURE, e),
        },
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    if inv.json {
        return to_json(&changes);
    }
    if changes.is_empty() {
        return Outcome::ok(
            "No changes recorded. 'atala reconcile' records the current state on its first\n\
             run and reports changes on later runs.\n"
                .into(),
        );
    }
    let rows: Vec<(String, &Change)> = changes
        .iter()
        .map(|c| (c.detected_at.clone(), &c.change))
        .collect();
    let mut text = changes_table(&rows);
    let lost = changes
        .iter()
        .filter(|c| c.change.kind == ChangeKind::CoverageLost)
        .count();
    if lost > 0 {
        text.push_str(
            "\ncoverage_lost: a location could no longer be read; changes there are not\n\
             visible until it can be read again.\n",
        );
    }
    Outcome::ok(text)
}

#[derive(Serialize)]
struct IntegrityJson {
    scan: Option<ScanInfo>,
    entries: Vec<atala_core::watch::Entry>,
}

pub fn integrity_cmd(
    inv: &crate::cli::Invocation,
    paths: &HostPaths,
    cfg: &LoadedConfig,
    all: bool,
) -> Outcome {
    let (scan, entries) = match read_store(paths, cfg) {
        Ok(None) => (None, Vec::new()),
        Ok(Some(store)) => {
            let scan = match store.last_scan() {
                Ok(s) => s,
                Err(e) => return Outcome::fail(exit::FAILURE, e),
            };
            match store.watch_entries(Some(Category::Executables)) {
                Ok(e) => (scan, e),
                Err(e) => return Outcome::fail(exit::FAILURE, e),
            }
        }
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    let entries: Vec<_> = entries
        .into_iter()
        .filter(|e| {
            all || e
                .integrity
                .as_ref()
                .is_some_and(|i| i.verdict != Verdict::Verified)
        })
        .collect();
    if inv.json {
        return to_json(&IntegrityJson { scan, entries });
    }
    let Some(scan) = scan else {
        return Outcome::ok("No reconciliation recorded yet. Run: atala reconcile\n".into());
    };
    let mut text = format!("From reconciliation #{} at {}\n", scan.id, scan.started_at);
    match &scan.integrity {
        Some(i) => text.push_str(&integrity_line(i)),
        None => text.push_str("Integrity was not checked in that reconciliation.\n"),
    }
    text.push('\n');
    if entries.is_empty() {
        text.push_str(if all {
            "No executables recorded.\n"
        } else {
            "Every checked executable matches the package database.\n"
        });
        return Outcome::ok(text);
    }
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            let i = e.integrity.as_ref();
            vec![
                i.map(|i| i.verdict.name()).unwrap_or("?").to_owned(),
                e.path.clone(),
                opt(&i.and_then(|i| i.package.clone())),
                opt(&e.mode),
                e.link_target
                    .as_ref()
                    .map(|t| format!("-> {t}"))
                    .or_else(|| {
                        i.and_then(|i| i.expected.clone())
                            .map(|x| format!("expected {x}"))
                    })
                    .unwrap_or_default(),
            ]
        })
        .collect();
    text.push_str(&table(
        &["VERDICT", "PATH", "PACKAGE", "MODE", "DETAIL"],
        &rows,
    ));
    text.push_str(
        "\nmodified: differs from what the package installed (changed outside the package\n\
         manager). unowned: no package owns it (normal in /usr/local). Atala reports only;\n\
         it never repairs or reinstalls.\n",
    );
    Outcome::ok(text)
}
