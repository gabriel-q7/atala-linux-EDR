//! SQLite persistence (ADR 0004): inventory snapshots here, runtime events
//! in [`crate::event_store`].
//!
//! - The state directory is created `0700` and the database `0600`.
//! - WAL journal, `synchronous=NORMAL`, foreign keys on, incremental vacuum.
//! - Every snapshot is written in one transaction with bound parameters.
//! - The first snapshot becomes the baseline; later ones only if requested.
//! - Retention keeps the baseline plus the newest N snapshots.
//! - Writing stops with [`StorageError::Full`] when the size cap is reached.

use std::fs::{DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, params};
use serde::Serialize;

use crate::inventory::Inventory;

pub const DB_FILE: &str = "atala.db";
pub const SCHEMA_VERSION: i64 = 7;

const SCHEMA_V1: &str = "
CREATE TABLE snapshots (
    id            INTEGER PRIMARY KEY,
    created_at    INTEGER NOT NULL,
    atala_version TEXT    NOT NULL,
    kernel        TEXT    NOT NULL,
    is_baseline   INTEGER NOT NULL DEFAULT 0 CHECK (is_baseline IN (0, 1))
);
CREATE UNIQUE INDEX snapshots_one_baseline ON snapshots(is_baseline) WHERE is_baseline = 1;
CREATE TABLE source_status (
    snapshot_id  INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    source       TEXT    NOT NULL,
    coverage     TEXT    NOT NULL,
    detail       TEXT,
    record_count INTEGER NOT NULL,
    PRIMARY KEY (snapshot_id, source)
);
CREATE TABLE records (
    snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    source      TEXT    NOT NULL,
    key         TEXT    NOT NULL,
    data        TEXT    NOT NULL
);
CREATE INDEX records_by_snapshot ON records(snapshot_id, source, key);
";

/// Phase 2: runtime events received from the sensor.
const SCHEMA_V2: &str = "
CREATE TABLE sensor_sessions (
    id              INTEGER PRIMARY KEY,
    started_at      INTEGER NOT NULL,
    ended_at        INTEGER,
    end_reason      TEXT,
    sensor_version  TEXT    NOT NULL,
    peer_uid        INTEGER NOT NULL,
    peer_pid        INTEGER NOT NULL,
    sources         TEXT    NOT NULL,
    capabilities    TEXT    NOT NULL,
    events_received INTEGER NOT NULL DEFAULT 0,
    events_stored   INTEGER NOT NULL DEFAULT 0,
    rejected        INTEGER NOT NULL DEFAULT 0,
    collector_drops INTEGER NOT NULL DEFAULT 0,
    storage_drops   INTEGER NOT NULL DEFAULT 0,
    sensor_stats    TEXT
);
CREATE TABLE events (
    id         INTEGER PRIMARY KEY,
    session_id INTEGER NOT NULL REFERENCES sensor_sessions(id) ON DELETE CASCADE,
    seq        INTEGER NOT NULL,
    time_ns    INTEGER NOT NULL,
    kind       TEXT    NOT NULL,
    pid        INTEGER NOT NULL,
    data       TEXT    NOT NULL
);
CREATE INDEX events_by_time ON events(time_ns);
CREATE INDEX events_by_kind_time ON events(kind, time_ns);
CREATE INDEX events_by_session ON events(session_id);
";

/// Phase 3: persistence and integrity monitoring. Only the latest observed
/// state is kept (`watch_state`, `watch_targets`); history lives in
/// `changes`.
pub(crate) const SCHEMA_V3: &str = "
CREATE TABLE watch_scans (
    id            INTEGER PRIMARY KEY,
    started_at    INTEGER NOT NULL,
    finished_at   INTEGER NOT NULL,
    atala_version TEXT    NOT NULL,
    is_initial    INTEGER NOT NULL CHECK (is_initial IN (0, 1)),
    entries       INTEGER NOT NULL,
    changes       INTEGER NOT NULL,
    coverage      TEXT    NOT NULL,
    integrity     TEXT,
    notes         TEXT    NOT NULL
);
CREATE TABLE watch_targets (
    key        TEXT PRIMARY KEY,
    category   TEXT NOT NULL,
    target     TEXT NOT NULL,
    observable INTEGER NOT NULL CHECK (observable IN (0, 1)),
    state      TEXT NOT NULL
);
CREATE TABLE watch_state (
    category TEXT NOT NULL,
    path     TEXT NOT NULL,
    data     TEXT NOT NULL,
    PRIMARY KEY (category, path)
);
CREATE TABLE changes (
    id          INTEGER PRIMARY KEY,
    scan_id     INTEGER NOT NULL REFERENCES watch_scans(id) ON DELETE CASCADE,
    detected_at INTEGER NOT NULL,
    category    TEXT    NOT NULL,
    path        TEXT    NOT NULL,
    kind        TEXT    NOT NULL,
    data        TEXT    NOT NULL
);
CREATE INDEX changes_by_time ON changes(detected_at);
CREATE INDEX changes_by_category ON changes(category, detected_at);
CREATE TABLE integrity_cache (
    path      TEXT PRIMARY KEY,
    dev       INTEGER NOT NULL,
    ino       INTEGER NOT NULL,
    size      INTEGER NOT NULL,
    mtime_ns  INTEGER NOT NULL,
    ctime_ns  INTEGER NOT NULL,
    algorithm TEXT    NOT NULL,
    digest    TEXT    NOT NULL
);
";

/// Phase 4: detection. `package_activity` records whether the package
/// database changed since the previous reconciliation (NULL: unknown).
pub(crate) const SCHEMA_V4: &str = "
ALTER TABLE watch_scans ADD COLUMN package_activity INTEGER;
CREATE TABLE detection_state (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
CREATE TABLE detection_runs (
    id             INTEGER PRIMARY KEY,
    started_at     INTEGER NOT NULL,
    finished_at    INTEGER NOT NULL,
    atala_version  TEXT    NOT NULL,
    rules          INTEGER NOT NULL,
    facts          INTEGER NOT NULL,
    signals        INTEGER NOT NULL,
    suppressed     INTEGER NOT NULL,
    alerts_new     INTEGER NOT NULL,
    alerts_updated INTEGER NOT NULL,
    notes          TEXT    NOT NULL
);
CREATE TABLE signals (
    id      INTEGER PRIMARY KEY,
    rule_id TEXT    NOT NULL,
    time    INTEGER NOT NULL,
    subject TEXT    NOT NULL,
    score   INTEGER NOT NULL,
    data    TEXT    NOT NULL
);
CREATE INDEX signals_by_time ON signals(time);
CREATE TABLE alerts (
    id         INTEGER PRIMARY KEY,
    rule_id    TEXT    NOT NULL,
    subject    TEXT    NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    count      INTEGER NOT NULL,
    score      INTEGER NOT NULL,
    severity   TEXT    NOT NULL,
    title      TEXT    NOT NULL,
    data       TEXT    NOT NULL
);
CREATE INDEX alerts_by_rule_subject ON alerts(rule_id, subject, last_seen);
CREATE INDEX alerts_by_last_seen ON alerts(last_seen);
";

/// Phase 5: rules disabled with `atala rules disable` (ADR 0010). A row
/// means the rule is disabled; `atala rules enable` deletes it.
pub(crate) const SCHEMA_V5: &str = "
CREATE TABLE rule_overrides (
    rule_id    TEXT    PRIMARY KEY,
    reason     TEXT    NOT NULL,
    changed_at INTEGER NOT NULL
);
";

/// Ids of `events`, `changes` and `alerts` are never reused (AUTOINCREMENT).
/// Without it SQLite restarts at 1 once retention empties a table, and the
/// detection cursor (the highest evaluated id) would skip every new record.
/// A cursor already ahead of the newest id (ids were reused before this
/// migration) is reset, so the records that are there get evaluated.
pub(crate) const SCHEMA_V6: &str = "
CREATE TABLE events_v6 (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sensor_sessions(id) ON DELETE CASCADE,
    seq        INTEGER NOT NULL,
    time_ns    INTEGER NOT NULL,
    kind       TEXT    NOT NULL,
    pid        INTEGER NOT NULL,
    data       TEXT    NOT NULL
);
INSERT INTO events_v6 SELECT id, session_id, seq, time_ns, kind, pid, data FROM events;
DROP TABLE events;
ALTER TABLE events_v6 RENAME TO events;
CREATE INDEX events_by_time ON events(time_ns);
CREATE INDEX events_by_kind_time ON events(kind, time_ns);
CREATE INDEX events_by_session ON events(session_id);

CREATE TABLE changes_v6 (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES watch_scans(id) ON DELETE CASCADE,
    detected_at INTEGER NOT NULL,
    category    TEXT    NOT NULL,
    path        TEXT    NOT NULL,
    kind        TEXT    NOT NULL,
    data        TEXT    NOT NULL
);
INSERT INTO changes_v6 SELECT id, scan_id, detected_at, category, path, kind, data FROM changes;
DROP TABLE changes;
ALTER TABLE changes_v6 RENAME TO changes;
CREATE INDEX changes_by_time ON changes(detected_at);
CREATE INDEX changes_by_category ON changes(category, detected_at);

CREATE TABLE alerts_v6 (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id    TEXT    NOT NULL,
    subject    TEXT    NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    count      INTEGER NOT NULL,
    score      INTEGER NOT NULL,
    severity   TEXT    NOT NULL,
    title      TEXT    NOT NULL,
    data       TEXT    NOT NULL
);
INSERT INTO alerts_v6 SELECT id, rule_id, subject, first_seen, last_seen, created_at, updated_at,
    count, score, severity, title, data FROM alerts;
DROP TABLE alerts;
ALTER TABLE alerts_v6 RENAME TO alerts;
CREATE INDEX alerts_by_rule_subject ON alerts(rule_id, subject, last_seen);
CREATE INDEX alerts_by_last_seen ON alerts(last_seen);

UPDATE detection_state SET value = 0
    WHERE key = 'event' AND value > (SELECT coalesce(max(id), 0) FROM events);
UPDATE detection_state SET value = 0
    WHERE key = 'change' AND value > (SELECT coalesce(max(id), 0) FROM changes);
DELETE FROM sqlite_sequence WHERE name IN ('events', 'changes', 'alerts');
INSERT INTO sqlite_sequence (name, seq) VALUES
    ('events', max((SELECT coalesce(max(id), 0) FROM events),
                   (SELECT coalesce(max(value), 0) FROM detection_state WHERE key = 'event'))),
    ('changes', max((SELECT coalesce(max(id), 0) FROM changes),
                    (SELECT coalesce(max(value), 0) FROM detection_state WHERE key = 'change'))),
    ('alerts', (SELECT coalesce(max(id), 0) FROM alerts));
";

/// Desktop notification state per alert (ADR 0010 amendment): when one
/// was last delivered, at which match count, and whether one is owed
/// because sending failed. Rows go with their alert.
pub(crate) const SCHEMA_V7: &str = "
CREATE TABLE alert_notifications (
    alert_id       INTEGER PRIMARY KEY REFERENCES alerts(id) ON DELETE CASCADE,
    notified_at    INTEGER NOT NULL,
    notified_count INTEGER NOT NULL,
    pending        INTEGER NOT NULL
);
CREATE INDEX alert_notifications_pending ON alert_notifications(pending);
";

#[derive(Debug)]
pub enum StorageError {
    Io {
        path: PathBuf,
        error: std::io::Error,
    },
    Insecure(String),
    Sqlite(rusqlite::Error),
    Schema(String),
    Full {
        size_mb: u64,
        max_mb: u32,
    },
    Serialize(serde_json::Error),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, error } => write!(f, "{}: {error}", path.display()),
            Self::Insecure(m) | Self::Schema(m) => f.write_str(m),
            Self::Sqlite(e) => write!(f, "database error: {e}"),
            Self::Full { size_mb, max_mb } => write!(
                f,
                "database is {size_mb} MB, at or above retention.max_database_mb = {max_mb}; \
                 not writing (raise the limit or delete old snapshots)"
            ),
            Self::Serialize(e) => write!(f, "cannot serialize record: {e}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<rusqlite::Error> for StorageError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotInfo {
    pub id: i64,
    pub created_at: String,
    pub created_at_unix: u64,
    pub atala_version: String,
    pub kernel: String,
    pub is_baseline: bool,
    pub record_count: u64,
}

/// Whether a new snapshot should become the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Baseline {
    /// Only if no baseline exists yet.
    IfMissing,
    /// Replace the current baseline.
    Replace,
}

pub struct Store {
    pub(crate) conn: Connection,
    path: PathBuf,
    /// Schema version of the opened database (older versions are only
    /// opened read-only).
    pub(crate) version: i64,
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> StorageError + '_ {
    move |error| StorageError::Io {
        path: path.to_owned(),
        error,
    }
}

impl Store {
    pub fn db_path(state_dir: &Path) -> PathBuf {
        state_dir.join(DB_FILE)
    }

    /// Open (creating if needed) the database in `state_dir`.
    pub fn open(state_dir: &Path) -> Result<Store, StorageError> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state_dir)
            .map_err(io_err(state_dir))?;
        let dir_meta = std::fs::metadata(state_dir).map_err(io_err(state_dir))?;
        let euid = rustix::process::geteuid().as_raw();
        if dir_meta.uid() != euid {
            return Err(StorageError::Insecure(format!(
                "state directory {} is owned by uid {}, not by this user (uid {euid}); refusing \
                 to use it",
                state_dir.display(),
                dir_meta.uid()
            )));
        }
        let dir_mode = dir_meta.permissions().mode();
        if dir_mode & 0o077 != 0 {
            return Err(StorageError::Insecure(format!(
                "state directory {} is accessible by other users (mode {:o}); refusing to store \
                 inventory there (run: chmod 700 {})",
                state_dir.display(),
                dir_mode & 0o7777,
                state_dir.display()
            )));
        }

        let path = Self::db_path(state_dir);
        // Created exclusively, or opened without following a symbolic link,
        // so the checks and the chmod below apply to Atala's own file and
        // never to a link target.
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .map_err(|error| {
                if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
                    StorageError::Insecure(format!(
                        "{} is a symbolic link; refusing to open it",
                        path.display()
                    ))
                } else {
                    io_err(&path)(error)
                }
            })?;
        let meta = file.metadata().map_err(io_err(&path))?;
        if !meta.is_file() || meta.uid() != euid {
            return Err(StorageError::Insecure(format!(
                "{} is not a regular file owned by this user; refusing to open it",
                path.display()
            )));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            // Atala's own file: tighten instead of failing.
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(io_err(&path))?;
        }
        drop(file);

        let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let mut store = Store {
            conn,
            path,
            version: 0,
        };
        store.migrate()?;
        store.version = SCHEMA_VERSION;
        let mode: String = store
            .conn
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StorageError::Schema(format!(
                "cannot enable WAL journal (got {mode})"
            )));
        }
        store
            .conn
            .execute_batch("PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;")?;
        Ok(store)
    }

    /// Open an existing database read-only. `Ok(None)` if it does not exist.
    pub fn open_read_only(state_dir: &Path) -> Result<Option<Store>, StorageError> {
        let path = Self::db_path(state_dir);
        if !path.exists() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let mut store = Store {
            conn,
            path,
            version: 0,
        };
        let version = store.user_version()?;
        if !(1..=SCHEMA_VERSION).contains(&version) {
            return Err(StorageError::Schema(format!(
                "database schema version {version}, this version of atala reads 1..={SCHEMA_VERSION}"
            )));
        }
        store.version = version;
        Ok(Some(store))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn user_version(&self) -> Result<i64, StorageError> {
        Ok(self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?)
    }

    fn migrate(&self) -> Result<(), StorageError> {
        if self.user_version()? == 0 {
            // auto_vacuum must be set before the first table is created.
            self.conn.execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")?;
        }
        // IMMEDIATE takes the write lock before the version is read, so two
        // processes opening an old database at once migrate it only once.
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let result = self.migrate_locked();
        match result {
            Ok(()) => self.conn.execute_batch("COMMIT;")?,
            Err(_) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
            }
        }
        result
    }

    fn migrate_locked(&self) -> Result<(), StorageError> {
        const STEPS: [&str; SCHEMA_VERSION as usize] = [
            SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
        ];
        let v = self.user_version()?;
        if !(0..=SCHEMA_VERSION).contains(&v) {
            return Err(StorageError::Schema(format!(
                "database schema version {v} is newer than this version of atala supports \
                 ({SCHEMA_VERSION})"
            )));
        }
        for step in &STEPS[v as usize..] {
            self.conn.execute_batch(step)?;
        }
        if v < SCHEMA_VERSION {
            self.conn
                .execute_batch(&format!("PRAGMA user_version={SCHEMA_VERSION};"))?;
        }
        Ok(())
    }

    /// Schema version of the open database (older for a read-only open of
    /// a database that has not been migrated yet).
    pub fn schema_version(&self) -> i64 {
        self.version
    }

    /// Row counts of Atala's tables, for `atala diagnostics`. Tables that
    /// the database's schema version does not have are left out.
    pub fn table_counts(&self) -> Result<Vec<(&'static str, u64)>, StorageError> {
        const TABLES: &[(&str, i64)] = &[
            ("snapshots", 1),
            ("records", 1),
            ("sensor_sessions", 2),
            ("events", 2),
            ("watch_scans", 3),
            ("changes", 3),
            ("detection_runs", 4),
            ("signals", 4),
            ("alerts", 4),
            ("rule_overrides", 5),
            ("alert_notifications", 7),
        ];
        let mut out = Vec::new();
        for (table, since) in TABLES {
            if self.version < *since {
                continue;
            }
            let n: i64 =
                self.conn
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
            out.push((*table, n.max(0) as u64));
        }
        Ok(out)
    }

    /// Current database size in bytes.
    pub fn size_bytes(&self) -> Result<u64, StorageError> {
        let pages: i64 = self.conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let size: i64 = self.conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        Ok((pages.max(0) as u64) * (size.max(0) as u64))
    }

    /// `PRAGMA quick_check` result ("ok" when healthy).
    pub fn quick_check(&self) -> Result<String, StorageError> {
        Ok(self
            .conn
            .query_row("PRAGMA quick_check", [], |r| r.get(0))?)
    }

    /// Store an inventory as a new snapshot.
    pub fn save_snapshot(
        &mut self,
        inventory: &Inventory,
        baseline: Baseline,
        max_database_mb: u32,
    ) -> Result<SnapshotInfo, StorageError> {
        let size_mb = self.size_bytes()? / (1024 * 1024);
        if size_mb >= u64::from(max_database_mb) {
            return Err(StorageError::Full {
                size_mb,
                max_mb: max_database_mb,
            });
        }
        let records = inventory
            .stored_records()
            .map_err(StorageError::Serialize)?;

        let tx = self.conn.transaction()?;
        let has_baseline: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM snapshots WHERE is_baseline = 1)",
            [],
            |r| r.get(0),
        )?;
        let is_baseline = baseline == Baseline::Replace || !has_baseline;
        if is_baseline {
            tx.execute(
                "UPDATE snapshots SET is_baseline = 0 WHERE is_baseline = 1",
                [],
            )?;
        }
        tx.execute(
            "INSERT INTO snapshots (created_at, atala_version, kernel, is_baseline) VALUES (?1, ?2, ?3, ?4)",
            params![
                inventory.collected_at_unix as i64,
                inventory.atala_version,
                inventory.kernel,
                is_baseline
            ],
        )?;
        let id = tx.last_insert_rowid();
        {
            let mut status = tx.prepare(
                "INSERT INTO source_status (snapshot_id, source, coverage, detail, record_count) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for s in inventory.summaries() {
                status.execute(params![
                    id,
                    s.source.name(),
                    s.coverage.label(),
                    s.coverage.reason(),
                    s.records as i64
                ])?;
            }
            let mut insert = tx.prepare(
                "INSERT INTO records (snapshot_id, source, key, data) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for r in &records {
                insert.execute(params![id, r.source.name(), r.key, r.data])?;
            }
        }
        tx.commit()?;

        Ok(SnapshotInfo {
            id,
            created_at: inventory.collected_at.clone(),
            created_at_unix: inventory.collected_at_unix,
            atala_version: inventory.atala_version.to_owned(),
            kernel: inventory.kernel.clone(),
            is_baseline,
            record_count: records.len() as u64,
        })
    }

    /// All snapshots, oldest first.
    pub fn list_snapshots(&self) -> Result<Vec<SnapshotInfo>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT s.id, s.created_at, s.atala_version, s.kernel, s.is_baseline, \
                    (SELECT COUNT(*) FROM records r WHERE r.snapshot_id = s.id) \
             FROM snapshots s ORDER BY s.id",
        )?;
        let rows = stmt.query_map([], |r| {
            let created: i64 = r.get(1)?;
            let created = created.max(0) as u64;
            Ok(SnapshotInfo {
                id: r.get(0)?,
                created_at: crate::time::rfc3339_utc(created),
                created_at_unix: created,
                atala_version: r.get(2)?,
                kernel: r.get(3)?,
                is_baseline: r.get(4)?,
                record_count: r.get::<_, i64>(5)?.max(0) as u64,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Delete all but the newest `keep` non-baseline snapshots. Returns the
    /// number of deleted snapshots.
    pub fn prune(&mut self, keep: u32) -> Result<usize, StorageError> {
        let deleted = self.conn.execute(
            "DELETE FROM snapshots WHERE is_baseline = 0 AND id NOT IN \
             (SELECT id FROM snapshots WHERE is_baseline = 0 ORDER BY id DESC LIMIT ?1)",
            params![i64::from(keep)],
        )?;
        if deleted > 0 {
            self.conn.execute_batch("PRAGMA incremental_vacuum;")?;
        }
        Ok(deleted)
    }

    /// Number of records per source in a snapshot (for tests and diagnostics).
    pub fn record_count(&self, snapshot_id: i64, source: &str) -> Result<u64, StorageError> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM records WHERE snapshot_id = ?1 AND source = ?2",
            params![snapshot_id, source],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::inventory::{self, Source};
    use crate::platform::HostPaths;
    use crate::testutil::TempDir;

    fn fixture_inventory(tmp: &TempDir) -> Inventory {
        tmp.write(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\nu:x:1000:1000::/home/u:/bin/sh\n",
        );
        tmp.write("/etc/group", "root:x:0:\n");
        let paths = HostPaths::fixture(tmp.path().join(""), None);
        inventory::collect(&paths, &Config::default(), &[Source::Users, Source::Groups])
    }

    #[test]
    fn creates_private_files_and_first_snapshot_is_baseline() {
        let tmp = TempDir::new("store");
        let inv = fixture_inventory(&tmp);
        let state = tmp.path().join("state/atala");
        let mut store = Store::open(&state).unwrap();

        let dir_mode = std::fs::metadata(&state).unwrap().permissions().mode() & 0o777;
        let db_mode = std::fs::metadata(store.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(db_mode, 0o600);

        let first = store.save_snapshot(&inv, Baseline::IfMissing, 256).unwrap();
        let second = store.save_snapshot(&inv, Baseline::IfMissing, 256).unwrap();
        assert!(first.is_baseline);
        assert!(!second.is_baseline);
        assert_eq!(first.record_count, 3);
        assert_eq!(store.record_count(second.id, "users").unwrap(), 2);

        let third = store.save_snapshot(&inv, Baseline::Replace, 256).unwrap();
        let list = store.list_snapshots().unwrap();
        assert_eq!(list.iter().filter(|s| s.is_baseline).count(), 1);
        assert!(list.iter().find(|s| s.id == third.id).unwrap().is_baseline);
        assert_eq!(store.quick_check().unwrap(), "ok");
    }

    #[test]
    fn prune_keeps_baseline_and_newest() {
        let tmp = TempDir::new("store-prune");
        let inv = fixture_inventory(&tmp);
        let mut store = Store::open(&tmp.path().join("s")).unwrap();
        let ids: Vec<i64> = (0..5)
            .map(|_| {
                store
                    .save_snapshot(&inv, Baseline::IfMissing, 256)
                    .unwrap()
                    .id
            })
            .collect();
        assert_eq!(store.prune(2).unwrap(), 2);
        let left: Vec<i64> = store
            .list_snapshots()
            .unwrap()
            .iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(left, vec![ids[0], ids[3], ids[4]]);
        assert_eq!(
            store.record_count(ids[1], "users").unwrap(),
            0,
            "records cascade"
        );
    }

    #[test]
    fn refuses_shared_state_dir_and_newer_schema() {
        let tmp = TempDir::new("store-insecure");
        let dir = tmp.path().join("shared");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(Store::open(&dir), Err(StorageError::Insecure(_))));

        let ok = tmp.path().join("ok");
        drop(Store::open(&ok).unwrap());
        let conn = Connection::open(Store::db_path(&ok)).unwrap();
        conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        drop(conn);
        assert!(matches!(Store::open(&ok), Err(StorageError::Schema(_))));
    }

    #[test]
    fn refuses_a_symlinked_database_without_touching_its_target() {
        let tmp = TempDir::new("store-symlink");
        let dir = tmp.path().join("s");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let target = tmp.write("/victim", "data");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&target, Store::db_path(&dir)).unwrap();
        assert!(matches!(Store::open(&dir), Err(StorageError::Insecure(_))));
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644, "the link target is not chmodded");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "data");
    }

    #[test]
    fn size_cap_stops_writes() {
        let tmp = TempDir::new("store-full");
        let inv = fixture_inventory(&tmp);
        let mut store = Store::open(&tmp.path().join("s")).unwrap();
        assert!(matches!(
            store.save_snapshot(&inv, Baseline::IfMissing, 0),
            Err(StorageError::Full { .. })
        ));
    }

    #[test]
    fn version_1_database_is_migrated() {
        let tmp = TempDir::new("store-migrate");
        let dir = tmp.path().join("s");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let conn = Connection::open(Store::db_path(&dir)).unwrap();
        conn.execute_batch(&format!("{SCHEMA_V1} PRAGMA user_version = 1;"))
            .unwrap();
        drop(conn);
        std::fs::set_permissions(Store::db_path(&dir), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let ro = Store::open_read_only(&dir).unwrap().unwrap();
        assert_eq!(ro.version, 1);
        assert!(
            ro.query_events(&crate::event_store::EventFilter::default())
                .unwrap()
                .is_empty()
        );
        drop(ro);
        let store = Store::open(&dir).unwrap();
        assert_eq!(store.user_version().unwrap(), SCHEMA_VERSION);
        assert!(store.last_scan().unwrap().is_none());
    }

    #[test]
    fn version_3_database_is_migrated_to_detection_schema() {
        let tmp = TempDir::new("store-migrate3");
        let dir = tmp.path().join("s");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let conn = Connection::open(Store::db_path(&dir)).unwrap();
        conn.execute_batch(&format!(
            "{SCHEMA_V1} {SCHEMA_V2} {SCHEMA_V3} PRAGMA user_version = 3;"
        ))
        .unwrap();
        drop(conn);
        std::fs::set_permissions(Store::db_path(&dir), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let ro = Store::open_read_only(&dir).unwrap().unwrap();
        assert!(!ro.has_detection());
        assert!(ro.list_alerts(&Default::default()).unwrap().is_empty());
        drop(ro);
        let store = Store::open(&dir).unwrap();
        assert_eq!(store.user_version().unwrap(), SCHEMA_VERSION);
        assert!(store.has_detection());
        assert!(store.rule_overrides().unwrap().is_empty());
        assert!(store.last_detection_run().unwrap().is_none());
        assert!(store.scan_package_activity().unwrap().is_empty());
    }

    #[test]
    fn version_4_database_is_migrated_to_rule_overrides() {
        let tmp = TempDir::new("store-migrate4");
        let dir = tmp.path().join("s");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let conn = Connection::open(Store::db_path(&dir)).unwrap();
        conn.execute_batch(&format!(
            "{SCHEMA_V1} {SCHEMA_V2} {SCHEMA_V3} {SCHEMA_V4} PRAGMA user_version = 4;"
        ))
        .unwrap();
        drop(conn);
        std::fs::set_permissions(Store::db_path(&dir), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let ro = Store::open_read_only(&dir).unwrap().unwrap();
        assert_eq!(ro.schema_version(), 4);
        assert!(ro.rule_overrides().unwrap().is_empty());
        assert!(
            !ro.table_counts()
                .unwrap()
                .iter()
                .any(|(t, _)| *t == "rule_overrides")
        );
        drop(ro);
        let mut store = Store::open(&dir).unwrap();
        assert_eq!(store.schema_version(), SCHEMA_VERSION);
        store
            .disable_rule("process.exec-from-temp", "test", 1)
            .unwrap();
        assert_eq!(store.rule_overrides().unwrap().len(), 1);
        assert!(
            store
                .table_counts()
                .unwrap()
                .contains(&("rule_overrides", 1))
        );
    }

    /// A v5 database whose ids were already reused below the detection
    /// cursor gets its cursor reset, and later ids stay above it.
    #[test]
    fn version_5_database_with_reused_ids_is_repaired() {
        let tmp = TempDir::new("store-migrate5");
        let dir = tmp.path().join("s");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let conn = Connection::open(Store::db_path(&dir)).unwrap();
        conn.execute_batch(&format!(
            "{SCHEMA_V1} {SCHEMA_V2} {SCHEMA_V3} {SCHEMA_V4} {SCHEMA_V5} PRAGMA user_version = 5;
             INSERT INTO sensor_sessions (id, started_at, sensor_version, peer_uid, peer_pid,
                 sources, capabilities) VALUES (1, 1, 't', 0, 1, '[]', '{{}}');
             INSERT INTO events (id, session_id, seq, time_ns, kind, pid, data)
                 VALUES (1, 1, 1, 1, 'process_exit', 1, '{{}}');
             INSERT INTO detection_state (key, value) VALUES ('event', 500), ('change', 0);"
        ))
        .unwrap();
        drop(conn);
        std::fs::set_permissions(Store::db_path(&dir), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let store = Store::open(&dir).unwrap();
        assert_eq!(store.schema_version(), SCHEMA_VERSION);
        assert_eq!(store.detection_cursor().unwrap().event, 0, "cursor reset");
        store
            .conn
            .execute(
                "INSERT INTO events (session_id, seq, time_ns, kind, pid, data) \
                 VALUES (1, 2, 2, 'process_exit', 1, '{}')",
                [],
            )
            .unwrap();
        store.conn.execute("DELETE FROM events", []).unwrap();
        store
            .conn
            .execute(
                "INSERT INTO events (session_id, seq, time_ns, kind, pid, data) \
                 VALUES (1, 3, 3, 'process_exit', 1, '{}')",
                [],
            )
            .unwrap();
        let id: i64 = store
            .conn
            .query_row("SELECT max(id) FROM events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(id, 3, "ids continue after the table was emptied");
    }

    #[test]
    fn read_only_open_of_missing_db_is_none() {
        let tmp = TempDir::new("store-ro");
        assert!(Store::open_read_only(tmp.path()).unwrap().is_none());
    }
}
