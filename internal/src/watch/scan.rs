//! Scanning the persistence catalogue and assembling a full [`Scan`].

use std::collections::HashMap;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::sshkeys;
use super::targets::{self, Kind, Target};
use super::{Category, Entry, TargetReport, TargetState};
use crate::config::Config;
use crate::hashing::{self, HashError};
use crate::integrity::{self, CacheEntry, IntegritySummary};
use crate::inventory::Coverage;
use crate::inventory::files::{HashStatus, file_type_name};
use crate::platform::HostPaths;

/// `authorized_keys` files larger than this are hashed but not parsed.
const MAX_KEYS_FILE_BYTES: u64 = 1024 * 1024;
/// Most locations listed per coverage reason.
const MAX_LISTED: usize = 5;

/// Limits for one scan.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_entries: usize,
    pub max_hash_bytes: u64,
}

fn state_from_io(e: &std::io::Error) -> TargetState {
    match e.kind() {
        ErrorKind::NotFound => TargetState::Missing,
        ErrorKind::PermissionDenied => TargetState::PermissionDenied,
        _ => TargetState::Error(e.to_string()),
    }
}

/// Inspect one file. `follow` makes a symbolic link report (and hash) the
/// file it points to, keeping the link target.
fn inspect(
    paths: &HostPaths,
    category: Category,
    target: &str,
    path: &Path,
    follow: bool,
    limits: Limits,
) -> std::io::Result<Entry> {
    let lmeta = std::fs::symlink_metadata(path)?;
    let is_link = lmeta.file_type().is_symlink();
    let link_target = if is_link {
        std::fs::read_link(path)
            .ok()
            .map(|t| t.to_string_lossy().into_owned())
    } else {
        None
    };
    // A dangling link is reported as the link itself.
    let meta = if is_link && follow {
        std::fs::metadata(path).unwrap_or_else(|_| lmeta.clone())
    } else {
        lmeta
    };
    let link_only = meta.file_type().is_symlink();
    let mut e = Entry {
        category,
        target: target.to_owned(),
        path: paths.host_display(path),
        file_type: file_type_name(meta.file_type()).to_owned(),
        link_target,
        mode: (!link_only).then(|| format!("{:04o}", meta.mode() & 0o7777)),
        uid: Some(meta.uid()),
        gid: Some(meta.gid()),
        size: (!link_only).then_some(meta.len()),
        modified_unix: (!link_only).then(|| meta.mtime()),
        sha256: None,
        hash_status: HashStatus::NotApplicable,
        ssh_keys: None,
        integrity: None,
    };
    if !meta.is_file() {
        e.hash_status = if link_only {
            HashStatus::NotApplicable
        } else {
            HashStatus::NotRegularFile
        };
        return Ok(e);
    }
    let keep = category == Category::SshKeys && meta.len() <= MAX_KEYS_FILE_BYTES;
    match hashing::digest_file::<sha2::Sha256>(
        path,
        hashing::Follow::No,
        limits.max_hash_bytes,
        keep,
    ) {
        Ok((digest, content)) => {
            e.sha256 = Some(digest);
            e.hash_status = HashStatus::Computed;
            e.ssh_keys = content.map(|c| sshkeys::summarize(&c));
        }
        Err(HashError::PermissionDenied) => e.hash_status = HashStatus::PermissionDenied,
        Err(HashError::TooLarge) => e.hash_status = HashStatus::TooLarge,
        Err(HashError::Other(_)) => e.hash_status = HashStatus::Error,
    }
    Ok(e)
}

struct Walker<'a> {
    paths: &'a HostPaths,
    category: Category,
    target: String,
    limits: Limits,
    budget: &'a mut usize,
    out: Vec<Entry>,
}

impl Walker<'_> {
    /// Walk `dir`. A subdirectory (`top` false) removed while scanning is
    /// skipped; only the target itself going missing makes it Missing.
    fn walk(&mut self, dir: &Path, depth: u8, top: bool) -> Result<(), TargetState> {
        let gone = |e: &std::io::Error| !top && e.kind() == ErrorKind::NotFound;
        let list = match std::fs::read_dir(dir) {
            Ok(l) => l,
            Err(e) if gone(&e) => return Ok(()),
            Err(e) => return Err(state_from_io(&e)),
        };
        let mut children = Vec::new();
        for c in list {
            match c {
                Ok(c) => children.push(c),
                Err(e) if gone(&e) => return Ok(()),
                Err(e) => return Err(state_from_io(&e)),
            }
            // Bounded by the entry budget: a directory with millions of
            // entries is not listed into memory.
            if children.len() > *self.budget {
                return Err(TargetState::Truncated);
            }
        }
        children.sort_by_key(|c| c.file_name());
        for child in children {
            let path = child.path();
            let lmeta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                // Removed while listing: it is simply not there.
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(state_from_io(&e)),
            };
            if lmeta.is_dir() {
                if depth > 1 {
                    self.walk(&path, depth - 1, false)?;
                }
                continue;
            }
            if *self.budget == 0 {
                return Err(TargetState::Truncated);
            }
            *self.budget -= 1;
            match inspect(
                self.paths,
                self.category,
                &self.target,
                &path,
                false,
                self.limits,
            ) {
                Ok(e) => self.out.push(e),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(state_from_io(&e)),
            }
        }
        Ok(())
    }
}

/// Inspect one target. Returns its report and the entries found.
fn scan_target(
    paths: &HostPaths,
    t: &Target,
    limits: Limits,
    budget: &mut usize,
) -> (TargetState, Vec<Entry>) {
    let Some(resolved) = paths.resolve(&t.path) else {
        return (
            TargetState::Unavailable("home directory unknown; cannot resolve '~/'".into()),
            Vec::new(),
        );
    };
    let display = paths.host_display(&resolved);
    match t.kind {
        Kind::File => {
            if *budget == 0 {
                return (TargetState::Truncated, Vec::new());
            }
            match inspect(paths, t.category, &display, &resolved, true, limits) {
                Ok(e) => {
                    *budget -= 1;
                    (TargetState::Present, vec![e])
                }
                Err(e) => (state_from_io(&e), Vec::new()),
            }
        }
        Kind::Dir { depth } => {
            match std::fs::metadata(&resolved) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => {
                    return (TargetState::Error("not a directory".into()), Vec::new());
                }
                Err(e) => return (state_from_io(&e), Vec::new()),
            }
            let mut w = Walker {
                paths,
                category: t.category,
                target: display,
                limits,
                budget,
                out: Vec::new(),
            };
            match w.walk(&resolved, depth, true) {
                Ok(()) => (TargetState::Present, w.out),
                // Partial listings are discarded: they would look like removals.
                Err(state) => (state, Vec::new()),
            }
        }
    }
}

/// Result of scanning the persistence catalogue.
#[derive(Debug, Clone, Default)]
pub struct PersistenceScan {
    pub targets: Vec<TargetReport>,
    pub entries: Vec<Entry>,
    pub notes: Vec<String>,
}

/// Scan the catalogue plus `sensitive_paths`. Targets that resolve to a
/// location already scanned (for example `/lib` linked to `/usr/lib`) are
/// skipped with a note.
pub fn scan_persistence(
    paths: &HostPaths,
    sensitive_paths: &[String],
    limits: Limits,
) -> PersistenceScan {
    let mut out = PersistenceScan::default();
    let mut seen: HashMap<std::path::PathBuf, String> = HashMap::new();
    let mut budget = limits.max_entries;
    for t in targets::catalogue(sensitive_paths) {
        if let Some(resolved) = paths.resolve(&t.path) {
            if let Ok(canonical) = std::fs::canonicalize(&resolved) {
                let display = paths.host_display(&resolved);
                if let Some(first) = seen.get(&canonical) {
                    out.notes.push(format!(
                        "{display} is the same location as {first}; skipped"
                    ));
                    continue;
                }
                seen.insert(canonical, display);
            }
        }
        let (state, entries) = scan_target(paths, &t, limits, &mut budget);
        let target = paths
            .resolve(&t.path)
            .map(|r| paths.host_display(&r))
            .unwrap_or_else(|| t.path.clone());
        out.targets.push(TargetReport {
            category: t.category,
            target,
            state,
        });
        out.entries.extend(entries);
    }
    if budget == 0
        || out
            .targets
            .iter()
            .any(|t| t.state == TargetState::Truncated)
    {
        out.notes.push(format!(
            "watch.max_entries = {} reached; some locations were not inspected",
            limits.max_entries
        ));
    }
    out
}

/// Coverage of one category in a scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryCoverage {
    pub category: Category,
    pub coverage: Coverage,
    pub locations: usize,
    pub entries: usize,
}

/// Per-category coverage, in [`Category::ALL`] order (categories without
/// targets are omitted).
pub fn coverage(targets: &[TargetReport], entries: &[Entry]) -> Vec<CategoryCoverage> {
    Category::ALL
        .into_iter()
        .filter_map(|c| {
            let ts: Vec<&TargetReport> = targets.iter().filter(|t| t.category == c).collect();
            if ts.is_empty() {
                return None;
            }
            let blind: Vec<&&TargetReport> = ts.iter().filter(|t| !t.state.observable()).collect();
            let listed = blind
                .iter()
                .take(MAX_LISTED)
                .map(|t| format!("{} ({})", t.target, t.state.describe()))
                .collect::<Vec<_>>()
                .join(", ");
            let more = blind.len().saturating_sub(MAX_LISTED);
            let more = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            let coverage = if blind.is_empty() {
                Coverage::Complete
            } else if blind.len() == ts.len() {
                Coverage::Unavailable(format!("not observable: {listed}{more}"))
            } else {
                Coverage::Partial(format!(
                    "{} of {} locations not observable: {listed}{more}",
                    blind.len(),
                    ts.len()
                ))
            };
            Some(CategoryCoverage {
                category: c,
                coverage,
                locations: ts.len(),
                entries: entries.iter().filter(|e| e.category == c).count(),
            })
        })
        .collect()
}

/// A complete scan: persistence catalogue plus executable integrity.
#[derive(Debug, Clone)]
pub struct Scan {
    pub started_at: u64,
    pub finished_at: u64,
    pub targets: Vec<TargetReport>,
    pub entries: Vec<Entry>,
    pub notes: Vec<String>,
    pub integrity: Option<IntegritySummary>,
    /// Digests to remember for the next scan (integrity hash cache).
    pub cache: Vec<CacheEntry>,
    /// Newest modification time (Unix seconds) of the package databases,
    /// sampled at the start and again at the end of the scan (an upgrade
    /// running during the scan counts); `None` when none was found.
    pub package_db_mtime: Option<u64>,
}

/// Run a scan. `cache` holds digests from earlier scans keyed by host path;
/// `full` ignores it and re-hashes every executable.
pub fn scan(
    paths: &HostPaths,
    config: &Config,
    cache: &HashMap<String, CacheEntry>,
    full: bool,
) -> Scan {
    let started_at = crate::time::now_unix();
    let package_db_mtime = integrity::pkgdb::database_mtime(paths);
    let p = scan_persistence(
        paths,
        &config.inventory.sensitive_paths,
        Limits {
            max_entries: config.watch.max_entries as usize,
            max_hash_bytes: config.inventory.max_hash_bytes,
        },
    );
    let mut s = Scan {
        started_at,
        finished_at: started_at,
        targets: p.targets,
        entries: p.entries,
        notes: p.notes,
        integrity: None,
        cache: Vec::new(),
        package_db_mtime,
    };
    if config.integrity.enabled {
        let r = integrity::scan(paths, &config.integrity, cache, full);
        s.targets.extend(r.targets);
        s.entries.extend(r.entries);
        s.notes.extend(r.notes);
        s.integrity = Some(r.summary);
        s.cache = r.cache;
    } else {
        s.notes
            .push("integrity.enabled = false: executables are not checked".into());
    }
    s.finished_at = crate::time::now_unix();
    s.package_db_mtime = s
        .package_db_mtime
        .max(integrity::pkgdb::database_mtime(paths));
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    fn walker<'a>(paths: &'a HostPaths, budget: &'a mut usize) -> Walker<'a> {
        Walker {
            paths,
            category: Category::Autostart,
            target: "/t".into(),
            limits: Limits {
                max_entries: 10,
                max_hash_bytes: 1024,
            },
            budget,
            out: Vec::new(),
        }
    }

    #[test]
    fn vanished_subdirectory_is_skipped_but_missing_target_is_not() {
        let tmp = TempDir::new("walk-gone");
        let paths = HostPaths::fixture(tmp.path(), None);
        let gone = tmp.path().join("gone");
        let mut budget = 10;
        assert!(walker(&paths, &mut budget).walk(&gone, 2, false).is_ok());
        assert!(matches!(
            walker(&paths, &mut budget).walk(&gone, 2, true),
            Err(TargetState::Missing)
        ));
    }

    #[test]
    fn listing_is_bounded_by_the_budget() {
        let tmp = TempDir::new("walk-many");
        for i in 0..5 {
            tmp.write(&format!("/d/f{i}"), "x");
        }
        let paths = HostPaths::fixture(tmp.path(), None);
        let mut budget = 3;
        assert!(matches!(
            walker(&paths, &mut budget).walk(&tmp.path().join("d"), 1, true),
            Err(TargetState::Truncated)
        ));
    }
}
