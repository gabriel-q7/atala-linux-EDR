//! Storage for the detection engine (schema v4): per-source cursors,
//! detection runs, recent signals (for correlation) and alerts.

use std::collections::HashMap;

use atala_protocol::event::Event;
use rusqlite::{OptionalExtension, TransactionBehavior, params, params_from_iter};
use serde::{Deserialize, Serialize};

use crate::config::Severity;
use crate::detect::facts::SnapshotRecords;
use crate::detect::rule::RuleInfo;
use crate::detect::{self, Detection, Evidence, Signal, Term};
use crate::storage::{StorageError, Store};
use crate::watch_store::StoredChange;

/// Highest record id already evaluated, per source.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Cursor {
    pub event: i64,
    pub change: i64,
    pub snapshot: i64,
}

/// Counters of one detection run, as stored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewRun {
    pub started_at: u64,
    pub finished_at: u64,
    pub rules: u64,
    pub facts: u64,
    pub signals: u64,
    pub suppressed: u64,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunInfo {
    pub id: i64,
    pub started_at: String,
    pub started_at_unix: u64,
    pub duration_s: u64,
    pub rules: u64,
    pub facts: u64,
    pub signals: u64,
    pub suppressed: u64,
    pub alerts_new: u64,
    pub alerts_updated: u64,
    pub notes: Vec<String>,
}

/// Result of storing a run.
#[derive(Debug, Clone, Serialize)]
pub struct Committed {
    pub run: RunInfo,
    /// Ids of alerts created by this run.
    pub new_alerts: Vec<i64>,
    /// Ids of existing alerts this run added evidence to.
    pub updated_alerts: Vec<i64>,
}

/// Most evidence items kept per alert; later ones are counted only.
pub const MAX_EVIDENCE: usize = 20;

/// Explanation and evidence of an alert.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertData {
    /// The rule as it was when the alert was raised.
    pub rule: RuleInfo,
    /// Score terms of the highest-scoring match.
    pub terms: Vec<Term>,
    pub evidence: Vec<Evidence>,
    #[serde(default)]
    pub evidence_omitted: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertSummary {
    pub id: i64,
    pub rule_id: String,
    pub title: String,
    pub subject: String,
    pub severity: String,
    pub score: u8,
    /// Matches merged into this alert.
    pub count: u64,
    pub first_seen: String,
    pub first_seen_unix: u64,
    pub last_seen: String,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    #[serde(flatten)]
    pub summary: AlertSummary,
    #[serde(flatten)]
    pub data: AlertData,
}

#[derive(Debug, Clone, Default)]
pub struct AlertFilter {
    pub min_severity: Option<Severity>,
    /// Rule id, or a prefix ending in `*` (`persistence.*`).
    pub rule: Option<String>,
    /// Only alerts whose last match is at or after this Unix time.
    pub since: Option<u64>,
    /// Newest N by last match (0 = 50).
    pub limit: u32,
}

pub const DEFAULT_ALERT_LIMIT: u32 = 50;

fn to_u64(v: i64) -> u64 {
    v.max(0) as u64
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn json<T: Serialize>(v: &T) -> Result<String, StorageError> {
    serde_json::to_string(v).map_err(StorageError::Serialize)
}

fn parse<T: for<'de> Deserialize<'de>>(text: &str, what: &str) -> Result<T, StorageError> {
    serde_json::from_str(text)
        .map_err(|e| StorageError::Schema(format!("cannot decode stored {what}: {e}")))
}

fn severity_rank(name: &str) -> u8 {
    match name {
        "info" => 0,
        "low" => 1,
        "medium" => 2,
        _ => 3,
    }
}

pub(crate) const ALERT_COLUMNS: &str =
    "id, rule_id, title, subject, severity, score, count, first_seen, last_seen";

pub(crate) fn alert_summary(r: &rusqlite::Row<'_>) -> rusqlite::Result<AlertSummary> {
    let first: i64 = r.get(7)?;
    let last: i64 = r.get(8)?;
    Ok(AlertSummary {
        id: r.get(0)?,
        rule_id: r.get(1)?,
        title: r.get(2)?,
        subject: r.get(3)?,
        severity: r.get(4)?,
        score: r.get::<_, i64>(5)?.clamp(0, 100) as u8,
        count: to_u64(r.get(6)?),
        first_seen: crate::time::rfc3339_utc(to_u64(first)),
        first_seen_unix: to_u64(first),
        last_seen: crate::time::rfc3339_utc(to_u64(last)),
        last_seen_unix: to_u64(last),
    })
}

const RUN_COLUMNS: &str = "id, started_at, finished_at, rules, facts, signals, suppressed, \
                           alerts_new, alerts_updated, notes";

fn run_info(r: &rusqlite::Row<'_>) -> rusqlite::Result<(RunInfo, String)> {
    let started: i64 = r.get(1)?;
    let finished: i64 = r.get(2)?;
    Ok((
        RunInfo {
            id: r.get(0)?,
            started_at: crate::time::rfc3339_utc(to_u64(started)),
            started_at_unix: to_u64(started),
            duration_s: to_u64(finished.saturating_sub(started)),
            rules: to_u64(r.get(3)?),
            facts: to_u64(r.get(4)?),
            signals: to_u64(r.get(5)?),
            suppressed: to_u64(r.get(6)?),
            alerts_new: to_u64(r.get(7)?),
            alerts_updated: to_u64(r.get(8)?),
            notes: Vec::new(),
        },
        r.get(9)?,
    ))
}

fn read_cursor(conn: &rusqlite::Connection) -> Result<Cursor, StorageError> {
    let mut c = Cursor::default();
    let mut stmt = conn.prepare("SELECT key, value FROM detection_state")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    for row in rows {
        let (k, v) = row?;
        match k.as_str() {
            "event" => c.event = v,
            "change" => c.change = v,
            "snapshot" => c.snapshot = v,
            _ => {}
        }
    }
    Ok(c)
}

impl Store {
    /// Whether the database has the detection tables (schema v4).
    pub fn has_detection(&self) -> bool {
        self.version >= 4
    }

    pub fn detection_cursor(&self) -> Result<Cursor, StorageError> {
        if !self.has_detection() {
            return Ok(Cursor::default());
        }
        read_cursor(&self.conn)
    }

    /// Events with id greater than `after`, in id order, at most `limit`.
    pub fn events_after(
        &self,
        after: i64,
        limit: u32,
    ) -> Result<Vec<(i64, i64, Event)>, StorageError> {
        if self.version < 2 {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT id, session_id, data FROM events WHERE id > ?1 ORDER BY id LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after, i64::from(limit)], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, session, data) = row?;
            out.push((id, session, parse(&data, "event")?));
        }
        Ok(out)
    }

    /// Exec and exit events of `sessions` up to id `up_to`, in id order, to
    /// rebuild process lineage for events evaluated later. At most `limit`
    /// (the newest are kept).
    pub fn lineage_events(
        &self,
        sessions: &[i64],
        up_to: i64,
        limit: u32,
    ) -> Result<Vec<(i64, i64, Event)>, StorageError> {
        if self.version < 2 || sessions.is_empty() {
            return Ok(Vec::new());
        }
        let marks = vec!["?"; sessions.len()].join(", ");
        let sql = format!(
            "SELECT id, session_id, data FROM (SELECT id, session_id, data FROM events \
             WHERE kind IN ('process_exec', 'process_exit') AND id <= ? AND session_id IN ({marks}) \
             ORDER BY id DESC LIMIT ?) ORDER BY id"
        );
        let mut args: Vec<i64> = vec![up_to];
        args.extend(sessions);
        args.push(i64::from(limit));
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(args), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, session, data) = row?;
            out.push((id, session, parse(&data, "event")?));
        }
        Ok(out)
    }

    /// Changes with id greater than `after`, in id order.
    pub fn changes_after(&self, after: i64) -> Result<Vec<StoredChange>, StorageError> {
        if self.version < 3 {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT id, scan_id, detected_at, data FROM changes WHERE id > ?1 ORDER BY id",
        )?;
        let rows = stmt.query_map(params![after], |r| {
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
        Ok(out)
    }

    /// Package activity per reconciliation (`None`: unknown).
    pub fn scan_package_activity(&self) -> Result<HashMap<i64, Option<bool>>, StorageError> {
        if !self.has_detection() {
            return Ok(HashMap::new());
        }
        let mut stmt = self
            .conn
            .prepare("SELECT id, package_activity FROM watch_scans")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Option<bool>>(1)?))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Id and creation time of the newest snapshot, if newer than `after`.
    /// Snapshots newer than `after`, oldest first. At most `limit`: when
    /// there are more, the newest are returned.
    pub fn snapshots_after(&self, after: i64, limit: u32) -> Result<Vec<(i64, u64)>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, created_at FROM \
               (SELECT id, created_at FROM snapshots WHERE id > ?1 ORDER BY id DESC LIMIT ?2) \
             ORDER BY id",
        )?;
        let rows = stmt.query_map(params![after, i64::from(limit)], |r| {
            Ok((r.get::<_, i64>(0)?, to_u64(r.get(1)?)))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Number of snapshots newer than `after`.
    pub fn count_snapshots_after(&self, after: i64) -> Result<u64, StorageError> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM snapshots WHERE id > ?1",
            params![after],
            |r| r.get(0),
        )?;
        Ok(to_u64(n))
    }

    /// The newest snapshot older than `before`, other than `except`.
    pub fn snapshot_before(&self, before: i64, except: i64) -> Result<Option<i64>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT id FROM snapshots WHERE id < ?1 AND id != ?2 ORDER BY id DESC LIMIT 1",
                params![before, except],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn baseline_snapshot_id(&self) -> Result<Option<i64>, StorageError> {
        Ok(self
            .conn
            .query_row("SELECT id FROM snapshots WHERE is_baseline = 1", [], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn snapshot_exists(&self, id: i64) -> Result<bool, StorageError> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM snapshots WHERE id = ?1)",
            params![id],
            |r| r.get(0),
        )?)
    }

    /// All records of a snapshot keyed by (source, key).
    pub fn snapshot_records(&self, id: i64) -> Result<SnapshotRecords, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT source, key, data FROM records WHERE snapshot_id = ?1")?;
        let rows = stmt.query_map(params![id], |r| {
            Ok((
                (r.get::<_, String>(0)?, r.get::<_, String>(1)?),
                r.get::<_, String>(2)?,
            ))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Stored (unsuppressed) signals at or after `since`, for correlation.
    pub fn signals_since(&self, since: u64) -> Result<Vec<Signal>, StorageError> {
        if !self.has_detection() {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare("SELECT data FROM signals WHERE time >= ?1 ORDER BY time")?;
        let rows = stmt.query_map(params![to_i64(since)], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for d in rows {
            out.push(parse(&d?, "signal")?);
        }
        Ok(out)
    }

    /// Store one detection run in a single transaction: advance cursors
    /// from `expected` to `next`, keep unsuppressed `signals` for
    /// correlation, and turn `detections` into new or updated alerts.
    /// Fails without writing if another run moved the cursors meanwhile.
    pub fn commit_detection(
        &mut self,
        expected: &Cursor,
        next: &Cursor,
        run: &NewRun,
        signals: &[Signal],
        detections: &[Detection],
        dedup_window_s: u64,
    ) -> Result<Committed, StorageError> {
        if !self.has_detection() {
            return Err(StorageError::Schema(
                "the database is opened read-only at an older schema".into(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if read_cursor(&tx)? != *expected {
            return Err(StorageError::Schema(
                "another detection run finished first; nothing was stored (run again)".into(),
            ));
        }
        let now = to_i64(run.finished_at);
        tx.execute(
            "INSERT INTO detection_runs (started_at, finished_at, atala_version, rules, facts, \
             signals, suppressed, alerts_new, alerts_updated, notes) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, ?8)",
            params![
                to_i64(run.started_at),
                now,
                crate::VERSION,
                to_i64(run.rules),
                to_i64(run.facts),
                to_i64(run.signals),
                to_i64(run.suppressed),
                json(&run.notes)?
            ],
        )?;
        let run_id = tx.last_insert_rowid();
        {
            let mut ins = tx.prepare(
                "INSERT INTO signals (rule_id, time, subject, score, data) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for s in signals.iter().filter(|s| !s.suppressed()) {
                ins.execute(params![
                    s.rule_id,
                    to_i64(s.time),
                    s.subject,
                    i64::from(s.score),
                    json(s)?
                ])?;
            }
        }
        let (mut new_alerts, mut updated_alerts) = (Vec::new(), Vec::new());
        // Alerts touched in this run, by (rule, subject): the newest alert of
        // that key, kept in memory and written once at the end, so a burst
        // of detections on one alert costs one UPDATE instead of one per
        // detection. The newest alert is the one the query below returns, so
        // deduplication is unchanged.
        let mut open: HashMap<(String, String), OpenAlert> = HashMap::new();
        for d in detections {
            let since = to_i64(d.time.saturating_sub(dedup_window_s));
            let key = (d.rule.id.clone(), d.subject.clone());
            let reuse = match open.get(&key) {
                Some(o) => o.last >= since,
                None => {
                    let existing: Option<(i64, String, i64, i64, i64, i64)> = tx
                        .query_row(
                            "SELECT id, data, count, score, first_seen, last_seen FROM alerts \
                             WHERE rule_id = ?1 AND subject = ?2 AND last_seen >= ?3 \
                             ORDER BY last_seen DESC LIMIT 1",
                            params![d.rule.id, d.subject, since],
                            |r| {
                                Ok((
                                    r.get(0)?,
                                    r.get(1)?,
                                    r.get(2)?,
                                    r.get(3)?,
                                    r.get(4)?,
                                    r.get(5)?,
                                ))
                            },
                        )
                        .optional()?;
                    match existing {
                        Some((id, data, count, score, first, last)) => {
                            open.insert(
                                key.clone(),
                                OpenAlert {
                                    id,
                                    data: parse(&data, "alert")?,
                                    count,
                                    score: score.clamp(0, 100) as u8,
                                    first,
                                    last,
                                    dirty: false,
                                },
                            );
                            true
                        }
                        None => false,
                    }
                }
            };
            if reuse {
                let Some(o) = open.get_mut(&key) else {
                    continue;
                };
                let fresh: Vec<&Evidence> = d
                    .evidence
                    .iter()
                    .filter(|e| {
                        !o.data
                            .evidence
                            .iter()
                            .any(|x| x.reference == e.reference && x.rule_id == e.rule_id)
                    })
                    .collect();
                if fresh.is_empty() {
                    continue;
                }
                for e in fresh {
                    if o.data.evidence.len() < MAX_EVIDENCE {
                        o.data.evidence.push(e.clone());
                    } else {
                        o.data.evidence_omitted += 1;
                    }
                }
                if d.score > o.score {
                    o.score = d.score;
                    o.data.terms = d.terms.clone();
                }
                o.count += 1;
                o.first = o.first.min(to_i64(d.time));
                o.last = o.last.max(to_i64(d.time));
                o.dirty = true;
                if !updated_alerts.contains(&o.id) && !new_alerts.contains(&o.id) {
                    updated_alerts.push(o.id);
                }
            } else {
                if let Some(old) = open.remove(&key) {
                    write_alert(&tx, &old, now)?;
                }
                let a = AlertData {
                    rule: d.rule.clone(),
                    terms: d.terms.clone(),
                    evidence: d.evidence.iter().take(MAX_EVIDENCE).cloned().collect(),
                    evidence_omitted: d.evidence.len().saturating_sub(MAX_EVIDENCE) as u64,
                };
                tx.execute(
                    "INSERT INTO alerts (rule_id, subject, first_seen, last_seen, created_at, \
                     updated_at, count, score, severity, title, data) \
                     VALUES (?1, ?2, ?3, ?3, ?4, ?4, 1, ?5, ?6, ?7, ?8)",
                    params![
                        d.rule.id,
                        d.subject,
                        to_i64(d.time),
                        now,
                        i64::from(d.score),
                        detect::severity_name(detect::severity(d.score)),
                        d.rule.title,
                        json(&a)?
                    ],
                )?;
                let id = tx.last_insert_rowid();
                new_alerts.push(id);
                open.insert(
                    key,
                    OpenAlert {
                        id,
                        data: a,
                        count: 1,
                        score: d.score,
                        first: to_i64(d.time),
                        last: to_i64(d.time),
                        dirty: false,
                    },
                );
            }
        }
        for o in open.values() {
            write_alert(&tx, o, now)?;
        }
        tx.execute(
            "UPDATE detection_runs SET alerts_new = ?2, alerts_updated = ?3 WHERE id = ?1",
            params![run_id, new_alerts.len() as i64, updated_alerts.len() as i64],
        )?;
        for (k, v) in [
            ("event", next.event),
            ("change", next.change),
            ("snapshot", next.snapshot),
        ] {
            tx.execute(
                "INSERT INTO detection_state (key, value) VALUES (?1, ?2) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![k, v],
            )?;
        }
        tx.commit()?;
        Ok(Committed {
            run: RunInfo {
                id: run_id,
                started_at: crate::time::rfc3339_utc(run.started_at),
                started_at_unix: run.started_at,
                duration_s: run.finished_at.saturating_sub(run.started_at),
                rules: run.rules,
                facts: run.facts,
                signals: run.signals,
                suppressed: run.suppressed,
                alerts_new: new_alerts.len() as u64,
                alerts_updated: updated_alerts.len() as u64,
                notes: run.notes.clone(),
            },
            new_alerts,
            updated_alerts,
        })
    }

    /// Delete alerts last seen before `alert_cutoff`, detection runs older
    /// than it, and signals older than `signal_cutoff`. Returns the number
    /// of alerts deleted.
    pub fn prune_detection(
        &mut self,
        alert_cutoff: u64,
        signal_cutoff: u64,
    ) -> Result<usize, StorageError> {
        if !self.has_detection() {
            return Ok(0);
        }
        let a = self.conn.execute(
            "DELETE FROM alerts WHERE last_seen < ?1",
            params![to_i64(alert_cutoff)],
        )?;
        self.conn.execute(
            "DELETE FROM detection_runs WHERE finished_at < ?1 \
             AND id <> (SELECT MAX(id) FROM detection_runs)",
            params![to_i64(alert_cutoff)],
        )?;
        let s = self.conn.execute(
            "DELETE FROM signals WHERE time < ?1",
            params![to_i64(signal_cutoff)],
        )?;
        if a + s > 0 {
            self.conn.execute_batch("PRAGMA incremental_vacuum;")?;
        }
        Ok(a)
    }

    /// Alerts, newest last match first.
    pub fn list_alerts(&self, filter: &AlertFilter) -> Result<Vec<AlertSummary>, StorageError> {
        if !self.has_detection() {
            return Ok(Vec::new());
        }
        let limit = if filter.limit == 0 {
            DEFAULT_ALERT_LIMIT
        } else {
            filter.limit
        };
        let min = filter
            .min_severity
            .map(|s| severity_rank(detect::severity_name(s)))
            .unwrap_or(0);
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {ALERT_COLUMNS} FROM alerts ORDER BY last_seen DESC, id DESC"
        ))?;
        let rows = stmt.query_map([], alert_summary)?;
        let mut out = Vec::new();
        for row in rows {
            let a = row?;
            let rule_ok = match filter.rule.as_deref() {
                None => true,
                Some(p) => match p.strip_suffix('*') {
                    Some(prefix) => a.rule_id.starts_with(prefix),
                    None => a.rule_id == p,
                },
            };
            let since_ok = filter.since.is_none_or(|t| a.last_seen_unix >= t);
            if severity_rank(&a.severity) >= min && rule_ok && since_ok {
                out.push(a);
                if out.len() >= limit as usize {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Alerts whose evidence references `reference` (for example
    /// `event #12`), newest first, at most 50.
    pub fn alerts_referencing(&self, reference: &str) -> Result<Vec<AlertSummary>, StorageError> {
        if !self.has_detection() {
            return Ok(Vec::new());
        }
        let needle = serde_json::to_string(reference).map_err(StorageError::Serialize)?;
        let pattern = format!(
            "%\"reference\":{}%",
            needle
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {ALERT_COLUMNS} FROM alerts WHERE data LIKE ?1 ESCAPE '\\' \
             ORDER BY last_seen DESC, id DESC LIMIT 50"
        ))?;
        let rows = stmt.query_map(params![pattern], alert_summary)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn get_alert(&self, id: i64) -> Result<Option<Alert>, StorageError> {
        if !self.has_detection() {
            return Ok(None);
        }
        let row = self
            .conn
            .query_row(
                &format!("SELECT {ALERT_COLUMNS}, data FROM alerts WHERE id = ?1"),
                params![id],
                |r| Ok((alert_summary(r)?, r.get::<_, String>(9)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((summary, data)) => Ok(Some(Alert {
                summary,
                data: parse(&data, "alert")?,
            })),
        }
    }

    /// Alert count per severity name.
    pub fn alert_counts(&self) -> Result<Vec<(String, u64)>, StorageError> {
        if !self.has_detection() {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare("SELECT severity, COUNT(*) FROM alerts GROUP BY severity")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, to_u64(r.get(1)?))))?;
        let mut v: Vec<(String, u64)> = rows.collect::<Result<_, _>>()?;
        v.sort_by_key(|(s, _)| std::cmp::Reverse(severity_rank(s)));
        Ok(v)
    }

    pub fn last_detection_run(&self) -> Result<Option<RunInfo>, StorageError> {
        if !self.has_detection() {
            return Ok(None);
        }
        let row = self
            .conn
            .query_row(
                &format!("SELECT {RUN_COLUMNS} FROM detection_runs ORDER BY id DESC LIMIT 1"),
                [],
                run_info,
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((mut info, notes)) => {
                info.notes = parse(&notes, "notes")?;
                Ok(Some(info))
            }
        }
    }
}

/// An alert loaded or created during one detection run (see
/// [`Store::commit_detection`]).
struct OpenAlert {
    id: i64,
    data: AlertData,
    count: i64,
    score: u8,
    first: i64,
    last: i64,
    /// Changed since it was read or inserted.
    dirty: bool,
}

fn write_alert(
    tx: &rusqlite::Transaction<'_>,
    o: &OpenAlert,
    now: i64,
) -> Result<(), StorageError> {
    if !o.dirty {
        return Ok(());
    }
    tx.execute(
        "UPDATE alerts SET data = ?2, count = ?3, score = ?4, severity = ?5, \
         first_seen = ?6, last_seen = ?7, updated_at = ?8 WHERE id = ?1",
        params![
            o.id,
            json(&o.data)?,
            o.count,
            i64::from(o.score),
            detect::severity_name(detect::severity(o.score)),
            o.first,
            o.last,
            now
        ],
    )?;
    Ok(())
}
