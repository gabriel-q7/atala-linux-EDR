//! Storage of persistence and integrity monitoring (schema v3): scans, the
//! latest observed state, recorded changes and the integrity digest cache.

use std::collections::HashMap;

use rusqlite::{TransactionBehavior, params, params_from_iter};
use serde::{Deserialize, Serialize};

use crate::integrity::{CacheEntry, IntegritySummary};
use crate::storage::{StorageError, Store};
use crate::watch::{self, Category, CategoryCoverage, Change, Entry, Scan};

/// One stored reconciliation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanInfo {
    pub id: i64,
    pub started_at: String,
    pub started_at_unix: u64,
    pub duration_s: u64,
    pub atala_version: String,
    /// The first scan: its state was adopted without reporting changes.
    pub is_initial: bool,
    pub entries: u64,
    pub changes: u64,
    pub coverage: Vec<CategoryCoverage>,
    pub integrity: Option<IntegritySummary>,
    pub notes: Vec<String>,
}

/// A recorded change.
#[derive(Debug, Clone, Serialize)]
pub struct StoredChange {
    pub id: i64,
    pub scan_id: i64,
    pub detected_at: String,
    pub detected_at_unix: u64,
    #[serde(flatten)]
    pub change: Change,
}

#[derive(Debug, Clone, Default)]
pub struct ChangeFilter {
    pub categories: Vec<Category>,
    /// Newest N (0 = no limit).
    pub limit: u32,
}

fn to_u64(v: i64) -> u64 {
    v.max(0) as u64
}

fn json<T: Serialize>(v: &T) -> Result<String, StorageError> {
    serde_json::to_string(v).map_err(StorageError::Serialize)
}

fn parse<T: for<'de> Deserialize<'de>>(text: &str, what: &str) -> Result<T, StorageError> {
    serde_json::from_str(text)
        .map_err(|e| StorageError::Schema(format!("cannot decode stored {what}: {e}")))
}

const SCAN_COLUMNS: &str = "id, started_at, finished_at, atala_version, is_initial, entries, \
                            changes, coverage, integrity, notes";

type ScanRow = (
    i64,
    i64,
    i64,
    String,
    bool,
    i64,
    i64,
    String,
    Option<String>,
    String,
);

fn scan_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ScanRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
    ))
}

fn scan_info(row: ScanRow) -> Result<ScanInfo, StorageError> {
    let (id, started, finished, version, initial, entries, changes, coverage, integrity, notes) =
        row;
    Ok(ScanInfo {
        id,
        started_at: crate::time::rfc3339_utc(to_u64(started)),
        started_at_unix: to_u64(started),
        duration_s: to_u64(finished.saturating_sub(started)),
        atala_version: version,
        is_initial: initial,
        entries: to_u64(entries),
        changes: to_u64(changes),
        coverage: parse(&coverage, "coverage")?,
        integrity: integrity
            .map(|i| parse(&i, "integrity summary"))
            .transpose()?,
        notes: parse(&notes, "notes")?,
    })
}

impl Store {
    fn has_watch(&self) -> bool {
        self.version >= 3
    }

    /// Digests remembered by earlier scans, keyed by host path.
    pub fn integrity_cache(&self) -> Result<HashMap<String, CacheEntry>, StorageError> {
        if !self.has_watch() {
            return Ok(HashMap::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT path, dev, ino, size, mtime_ns, ctime_ns, algorithm, digest FROM integrity_cache",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(CacheEntry {
                path: r.get(0)?,
                dev: to_u64(r.get(1)?),
                ino: to_u64(r.get(2)?),
                size: to_u64(r.get(3)?),
                mtime_ns: r.get(4)?,
                ctime_ns: r.get(5)?,
                algorithm: r.get(6)?,
                digest: r.get(7)?,
            })
        })?;
        let mut out = HashMap::new();
        for c in rows {
            let c = c?;
            out.insert(c.path.clone(), c);
        }
        Ok(out)
    }

    /// Reconcile a scan with the stored state and store the result in one
    /// transaction. Returns the scan record and the changes found.
    pub fn apply_scan(
        &mut self,
        scan: &Scan,
        max_database_mb: u32,
    ) -> Result<(ScanInfo, Vec<Change>), StorageError> {
        let size_mb = self.size_bytes()? / (1024 * 1024);
        if size_mb >= u64::from(max_database_mb) {
            return Err(StorageError::Full {
                size_mb,
                max_mb: max_database_mb,
            });
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let initial: bool =
            tx.query_row("SELECT NOT EXISTS(SELECT 1 FROM watch_scans)", [], |r| {
                r.get(0)
            })?;
        let prev_targets: HashMap<String, bool> = {
            let mut stmt = tx.prepare("SELECT key, observable FROM watch_targets")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        let prev_entries: Vec<Entry> = {
            let mut stmt = tx.prepare("SELECT data FROM watch_state")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut v = Vec::new();
            for d in rows {
                v.push(parse(&d?, "state entry")?);
            }
            v
        };
        let r = watch::reconcile(
            &prev_targets,
            prev_entries,
            &scan.targets,
            scan.entries.clone(),
        );
        let coverage = watch::coverage(&scan.targets, &scan.entries);
        // Package activity: the package database changed after the previous
        // reconciliation started.
        let prev_start: Option<i64> =
            tx.query_row("SELECT MAX(started_at) FROM watch_scans", [], |r| r.get(0))?;
        let package_activity = match (prev_start, scan.package_db_mtime) {
            (Some(p), Some(m)) => Some(m as i64 >= p),
            _ => None,
        };
        tx.execute(
            "INSERT INTO watch_scans (started_at, finished_at, atala_version, is_initial, entries, \
             changes, coverage, integrity, notes, package_activity) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                scan.started_at as i64,
                scan.finished_at as i64,
                crate::VERSION,
                initial,
                r.state.len() as i64,
                r.changes.len() as i64,
                json(&coverage)?,
                scan.integrity.as_ref().map(json).transpose()?,
                json(&scan.notes)?,
                package_activity,
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute("DELETE FROM watch_state", [])?;
        tx.execute("DELETE FROM watch_targets", [])?;
        {
            let mut ins =
                tx.prepare("INSERT INTO watch_state (category, path, data) VALUES (?1, ?2, ?3)")?;
            for e in &r.state {
                ins.execute(params![e.category.name(), e.path, json(e)?])?;
            }
            let mut ins = tx.prepare(
                "INSERT OR REPLACE INTO watch_targets (key, category, target, observable, state) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for t in &scan.targets {
                ins.execute(params![
                    t.key(),
                    t.category.name(),
                    t.target,
                    t.state.observable(),
                    json(&t.state)?
                ])?;
            }
            let mut ins = tx.prepare(
                "INSERT INTO changes (scan_id, detected_at, category, path, kind, data) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for c in &r.changes {
                ins.execute(params![
                    id,
                    scan.finished_at as i64,
                    c.category.name(),
                    c.path,
                    c.kind.name(),
                    json(c)?
                ])?;
            }
        }
        // Replace the cache only when integrity actually ran.
        if scan.integrity.as_ref().is_some_and(|i| i.available) {
            tx.execute("DELETE FROM integrity_cache", [])?;
            let mut ins = tx.prepare(
                "INSERT OR REPLACE INTO integrity_cache \
                 (path, dev, ino, size, mtime_ns, ctime_ns, algorithm, digest) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for c in &scan.cache {
                ins.execute(params![
                    c.path,
                    c.dev as i64,
                    c.ino as i64,
                    c.size as i64,
                    c.mtime_ns,
                    c.ctime_ns,
                    c.algorithm,
                    c.digest
                ])?;
            }
        }
        tx.commit()?;
        let info = ScanInfo {
            id,
            started_at: crate::time::rfc3339_utc(scan.started_at),
            started_at_unix: scan.started_at,
            duration_s: scan.finished_at.saturating_sub(scan.started_at),
            atala_version: crate::VERSION.to_owned(),
            is_initial: initial,
            entries: r.state.len() as u64,
            changes: r.changes.len() as u64,
            coverage,
            integrity: scan.integrity.clone(),
            notes: scan.notes.clone(),
        };
        Ok((info, r.changes))
    }

    /// Delete changes older than `cutoff` (Unix seconds) and scans older than
    /// it that recorded no change, always keeping the newest scan.
    pub fn prune_changes(&mut self, cutoff: u64) -> Result<usize, StorageError> {
        if !self.has_watch() {
            return Ok(0);
        }
        let cutoff = i64::try_from(cutoff).unwrap_or(i64::MAX);
        let deleted = self.conn.execute(
            "DELETE FROM changes WHERE detected_at < ?1",
            params![cutoff],
        )?;
        self.conn.execute(
            "DELETE FROM watch_scans WHERE finished_at < ?1 \
             AND id <> (SELECT MAX(id) FROM watch_scans) \
             AND id NOT IN (SELECT scan_id FROM changes)",
            params![cutoff],
        )?;
        if deleted > 0 {
            self.conn.execute_batch("PRAGMA incremental_vacuum;")?;
        }
        Ok(deleted)
    }

    /// Recorded changes, oldest first (the newest `limit` when set).
    pub fn list_changes(&self, filter: &ChangeFilter) -> Result<Vec<StoredChange>, StorageError> {
        if !self.has_watch() {
            return Ok(Vec::new());
        }
        let mut sql = String::from("SELECT id, scan_id, detected_at, data FROM changes");
        let names: Vec<&str> = filter.categories.iter().map(|c| c.name()).collect();
        if !names.is_empty() {
            let marks = vec!["?"; names.len()].join(", ");
            sql.push_str(&format!(" WHERE category IN ({marks})"));
        }
        sql.push_str(" ORDER BY id DESC");
        if filter.limit > 0 {
            sql.push_str(&format!(" LIMIT {}", filter.limit));
        }
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(names.iter()), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, scan_id, at, data) = row?;
            out.push(StoredChange {
                id,
                scan_id,
                detected_at: crate::time::rfc3339_utc(to_u64(at)),
                detected_at_unix: to_u64(at),
                change: parse(&data, "change")?,
            });
        }
        out.reverse();
        Ok(out)
    }

    pub fn change_count(&self) -> Result<u64, StorageError> {
        if !self.has_watch() {
            return Ok(0);
        }
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM changes", [], |r| r.get(0))?;
        Ok(to_u64(n))
    }

    /// Newest scans first.
    pub fn list_scans(&self, limit: u32) -> Result<Vec<ScanInfo>, StorageError> {
        if !self.has_watch() {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {SCAN_COLUMNS} FROM watch_scans ORDER BY id DESC LIMIT ?1"
        ))?;
        let rows = stmt.query_map(params![i64::from(limit)], scan_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(scan_info(r?)?);
        }
        Ok(out)
    }

    pub fn last_scan(&self) -> Result<Option<ScanInfo>, StorageError> {
        Ok(self.list_scans(1)?.pop())
    }

    /// The latest known state, optionally of one category.
    pub fn watch_entries(&self, category: Option<Category>) -> Result<Vec<Entry>, StorageError> {
        if !self.has_watch() {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT data FROM watch_state WHERE ?1 IS NULL OR category = ?1 ORDER BY category, path",
        )?;
        let rows = stmt.query_map(params![category.map(|c| c.name())], |r| {
            r.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for d in rows {
            out.push(parse(&d?, "state entry")?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::platform::HostPaths;
    use crate::testutil::TempDir;
    use crate::watch::ChangeKind;

    fn config() -> Config {
        let mut c = Config::default();
        c.integrity.paths = vec!["/usr/bin".into()];
        c
    }

    #[test]
    fn scans_are_reconciled_stored_and_pruned() {
        let tmp = TempDir::new("watch-store");
        tmp.write("/etc/cron.d/a", "x");
        tmp.write("/usr/bin/tool", "v1");
        tmp.write(
            "/var/lib/pacman/local/t-1-1/files",
            "%FILES%\nusr/bin/other\n",
        );
        let paths = HostPaths::fixture(tmp.path(), None);
        let mut store = Store::open(&tmp.path().join("state")).unwrap();
        let c = config();

        let s1 = watch::scan(&paths, &c, &store.integrity_cache().unwrap(), false);
        let (info, changes) = store.apply_scan(&s1, 256).unwrap();
        assert!(info.is_initial);
        assert!(changes.is_empty());
        assert_eq!(store.integrity_cache().unwrap().len(), 1);

        tmp.write("/etc/cron.d/b", "y");
        tmp.write("/usr/bin/tool", "v2");
        let s2 = watch::scan(&paths, &c, &store.integrity_cache().unwrap(), false);
        let (info2, changes) = store.apply_scan(&s2, 256).unwrap();
        assert!(!info2.is_initial);
        let got: Vec<(Category, &str, ChangeKind)> = changes
            .iter()
            .map(|c| (c.category, c.path.as_str(), c.kind))
            .collect();
        assert_eq!(
            got,
            vec![
                (Category::Cron, "/etc/cron.d/b", ChangeKind::Added),
                (Category::Executables, "/usr/bin/tool", ChangeKind::Modified),
            ]
        );

        let all = store.list_changes(&ChangeFilter::default()).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].scan_id, info2.id);
        let cron = store
            .list_changes(&ChangeFilter {
                categories: vec![Category::Cron],
                limit: 10,
            })
            .unwrap();
        assert_eq!(cron.len(), 1);
        let last = store.last_scan().unwrap().unwrap();
        assert_eq!(last.id, info2.id);
        assert_eq!(last.changes, 2);
        assert!(last.integrity.unwrap().available);
        let exe = store.watch_entries(Some(Category::Executables)).unwrap();
        assert_eq!(exe.len(), 1);

        assert_eq!(store.prune_changes(u64::MAX).unwrap(), 2);
        assert_eq!(store.list_scans(10).unwrap().len(), 1, "newest scan kept");
        assert!(matches!(
            store.apply_scan(&s2, 0),
            Err(StorageError::Full { .. })
        ));
    }
}
