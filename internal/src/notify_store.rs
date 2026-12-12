//! Desktop notification state per alert (schema v7, ADR 0010 amendment).
//!
//! A row records when a notification about the alert was last delivered
//! and at which match count, or that one is owed (`pending`) because
//! sending failed. Rows are deleted with their alert.

use std::collections::HashMap;

use rusqlite::{TransactionBehavior, params};

use crate::detect_store::{ALERT_COLUMNS, AlertSummary, alert_summary};
use crate::storage::{StorageError, Store};

/// Most owed notifications read per run.
const MAX_PENDING: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotifyState {
    /// Unix time of the last delivered notification (0: never delivered).
    pub notified_at: u64,
    /// Match count the last delivered notification reported.
    pub notified_count: u64,
    /// A notification is owed: the last attempt failed.
    pub pending: bool,
}

/// What one detection run did with its notifications.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotifyOutcome {
    /// Delivered: alert id and the match count reported.
    pub delivered: Vec<(i64, u64)>,
    /// Owed: sending failed or was not reached.
    pub failed: Vec<i64>,
    /// Owed before, no longer eligible under the current settings.
    pub dropped: Vec<i64>,
}

fn to_u64(v: i64) -> u64 {
    v.max(0) as u64
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl Store {
    /// Whether the database keeps notification state (schema v7).
    pub fn has_notification_state(&self) -> bool {
        self.version >= 7
    }

    /// Notification state of the given alerts; alerts without a row are
    /// left out.
    pub fn notification_states(
        &self,
        ids: &[i64],
    ) -> Result<HashMap<i64, NotifyState>, StorageError> {
        let mut out = HashMap::new();
        if !self.has_notification_state() {
            return Ok(out);
        }
        let mut stmt = self.conn.prepare(
            "SELECT notified_at, notified_count, pending FROM alert_notifications \
             WHERE alert_id = ?1",
        )?;
        for id in ids {
            let mut rows = stmt.query(params![id])?;
            if let Some(r) = rows.next()? {
                out.insert(
                    *id,
                    NotifyState {
                        notified_at: to_u64(r.get(0)?),
                        notified_count: to_u64(r.get(1)?),
                        pending: r.get::<_, i64>(2)? != 0,
                    },
                );
            }
        }
        Ok(out)
    }

    /// Alerts owed a notification, oldest first, at most [`MAX_PENDING`].
    pub fn pending_notifications(&self) -> Result<Vec<AlertSummary>, StorageError> {
        if !self.has_notification_state() {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {ALERT_COLUMNS} FROM alerts WHERE id IN \
             (SELECT alert_id FROM alert_notifications WHERE pending = 1) \
             ORDER BY id LIMIT {MAX_PENDING}"
        ))?;
        let rows = stmt.query_map([], alert_summary)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Record a run's notifications in one transaction. Alerts deleted
    /// meanwhile are skipped.
    pub fn record_notifications(
        &mut self,
        outcome: &NotifyOutcome,
        now: u64,
    ) -> Result<(), StorageError> {
        if !self.has_notification_state() {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut delivered = tx.prepare(
                "INSERT INTO alert_notifications (alert_id, notified_at, notified_count, pending) \
                 SELECT ?1, ?2, ?3, 0 WHERE EXISTS (SELECT 1 FROM alerts WHERE id = ?1) \
                 ON CONFLICT(alert_id) DO UPDATE SET notified_at = excluded.notified_at, \
                 notified_count = excluded.notified_count, pending = 0",
            )?;
            for (id, count) in &outcome.delivered {
                delivered.execute(params![id, to_i64(now), to_i64(*count)])?;
            }
            let mut failed = tx.prepare(
                "INSERT INTO alert_notifications (alert_id, notified_at, notified_count, pending) \
                 SELECT ?1, 0, 0, 1 WHERE EXISTS (SELECT 1 FROM alerts WHERE id = ?1) \
                 ON CONFLICT(alert_id) DO UPDATE SET pending = 1",
            )?;
            for id in &outcome.failed {
                failed.execute(params![id])?;
            }
            let mut dropped =
                tx.prepare("UPDATE alert_notifications SET pending = 0 WHERE alert_id = ?1")?;
            for id in &outcome.dropped {
                dropped.execute(params![id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::testutil::TempDir;

    /// A store under `tmp` with alerts of the given ids and severities.
    pub(crate) fn store_with_alerts(tmp: &TempDir, alerts: &[(i64, &str, u64)]) -> Store {
        let dir = tmp.path().join("s");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = Store::open(&dir).unwrap();
        for (id, severity, count) in alerts {
            store
                .conn
                .execute(
                    "INSERT INTO alerts (id, rule_id, subject, first_seen, last_seen, created_at, \
                     updated_at, count, score, severity, title, data) \
                     VALUES (?1, 'r.x', '/tmp/x', 1, 1, 1, 1, ?2, 80, ?3, 'T', '{}')",
                    params![id, to_i64(*count), severity],
                )
                .unwrap();
        }
        store
    }

    #[test]
    fn records_delivered_failed_and_dropped() {
        let tmp = TempDir::new("notify-store");
        let mut store =
            store_with_alerts(&tmp, &[(1, "high", 3), (2, "medium", 1), (3, "high", 1)]);
        assert!(store.pending_notifications().unwrap().is_empty());

        store
            .record_notifications(
                &NotifyOutcome {
                    delivered: vec![(1, 3)],
                    failed: vec![2, 3, 99],
                    dropped: vec![],
                },
                1_000,
            )
            .unwrap();
        let st = store.notification_states(&[1, 2, 99]).unwrap();
        assert_eq!(
            st[&1],
            NotifyState {
                notified_at: 1_000,
                notified_count: 3,
                pending: false
            }
        );
        assert!(st[&2].pending);
        assert!(!st.contains_key(&99), "rows need their alert");
        let ids: Vec<i64> = store
            .pending_notifications()
            .unwrap()
            .iter()
            .map(|a| a.id)
            .collect();
        assert_eq!(ids, vec![2, 3]);

        // A failed re-notification keeps the last delivery.
        store
            .record_notifications(
                &NotifyOutcome {
                    delivered: vec![(3, 1)],
                    failed: vec![1],
                    dropped: vec![2],
                },
                2_000,
            )
            .unwrap();
        let st = store.notification_states(&[1, 2, 3]).unwrap();
        assert_eq!((st[&1].notified_at, st[&1].pending), (1_000, true));
        assert!(!st[&2].pending);
        assert_eq!((st[&3].notified_at, st[&3].pending), (2_000, false));

        // Rows go with their alert.
        store
            .conn
            .execute("DELETE FROM alerts WHERE id = 1", [])
            .unwrap();
        assert!(store.notification_states(&[1]).unwrap().is_empty());
    }
}
