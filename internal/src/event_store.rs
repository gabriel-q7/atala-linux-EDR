//! Runtime event persistence (schema v2): sensor sessions with their drop
//! counters, and normalized events stored as JSON with indexed columns.

use atala_protocol::event::Event;
use atala_protocol::message::SensorStats;
use rusqlite::{OptionalExtension, params, params_from_iter};
use serde::Serialize;

use crate::storage::{StorageError, Store};

/// Identity of a sensor connection, from its `Hello` and `SO_PEERCRED`.
#[derive(Debug, Clone)]
pub struct SessionStart<'a> {
    pub started_at: u64,
    pub sensor_version: &'a str,
    pub peer_uid: u32,
    pub peer_pid: i32,
    pub sources: &'a [String],
    /// `KernelCapabilities` as JSON.
    pub capabilities_json: &'a str,
}

/// Collector-side counters for one session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SessionCounters {
    /// Events received and valid.
    pub events_received: u64,
    pub events_stored: u64,
    /// Messages that failed validation.
    pub rejected: u64,
    /// Events dropped because the collector queue was full.
    pub collector_drops: u64,
    /// Events not stored because the database reached its size cap.
    pub storage_drops: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionInfo {
    pub id: i64,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub end_reason: Option<String>,
    pub sensor_version: String,
    pub peer_uid: u32,
    pub sources: Vec<String>,
    pub counters: SessionCounters,
    /// Last counters reported by the sensor.
    pub sensor: Option<SensorStats>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventFilter {
    /// Event kinds to include; all when empty.
    pub kinds: Vec<String>,
    pub pid: Option<u32>,
    /// Maximum number of (newest) events; 0 means the default of 50.
    pub limit: u32,
}

pub const DEFAULT_EVENT_LIMIT: u32 = 50;

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

impl Store {
    fn has_events(&self) -> bool {
        self.version >= 2
    }

    pub fn begin_session(&mut self, s: &SessionStart<'_>) -> Result<i64, StorageError> {
        let sources = serde_json::to_string(s.sources).map_err(StorageError::Serialize)?;
        self.conn.execute(
            "INSERT INTO sensor_sessions (started_at, sensor_version, peer_uid, peer_pid, sources, capabilities) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                to_i64(s.started_at),
                s.sensor_version,
                s.peer_uid,
                s.peer_pid,
                sources,
                s.capabilities_json
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Insert events in one transaction. Fails with [`StorageError::Full`]
    /// (nothing written) when the database is at its size cap.
    pub fn insert_events(
        &mut self,
        session: i64,
        events: &[Event],
        max_database_mb: u32,
    ) -> Result<usize, StorageError> {
        if events.is_empty() {
            return Ok(0);
        }
        let size_mb = self.size_bytes()? / (1024 * 1024);
        if size_mb >= u64::from(max_database_mb) {
            return Err(StorageError::Full {
                size_mb,
                max_mb: max_database_mb,
            });
        }
        let tx = self.conn.transaction()?;
        {
            let mut insert = tx.prepare(
                "INSERT INTO events (session_id, seq, time_ns, kind, pid, data) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for e in events {
                let data = serde_json::to_string(e).map_err(StorageError::Serialize)?;
                insert.execute(params![
                    session,
                    to_i64(e.seq),
                    to_i64(e.time_unix_ns),
                    e.kind(),
                    e.process.pid,
                    data
                ])?;
            }
        }
        tx.commit()?;
        Ok(events.len())
    }

    pub fn update_session(
        &mut self,
        session: i64,
        c: &SessionCounters,
        sensor: Option<&SensorStats>,
    ) -> Result<(), StorageError> {
        let stats = sensor
            .map(serde_json::to_string)
            .transpose()
            .map_err(StorageError::Serialize)?;
        self.conn.execute(
            "UPDATE sensor_sessions SET events_received = ?2, events_stored = ?3, rejected = ?4, \
             collector_drops = ?5, storage_drops = ?6, sensor_stats = COALESCE(?7, sensor_stats) \
             WHERE id = ?1",
            params![
                session,
                to_i64(c.events_received),
                to_i64(c.events_stored),
                to_i64(c.rejected),
                to_i64(c.collector_drops),
                to_i64(c.storage_drops),
                stats
            ],
        )?;
        Ok(())
    }

    pub fn end_session(
        &mut self,
        session: i64,
        ended_at: u64,
        reason: &str,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE sensor_sessions SET ended_at = ?2, end_reason = ?3 WHERE id = ?1",
            params![session, to_i64(ended_at), reason],
        )?;
        Ok(())
    }

    /// Newest events matching `filter`, returned oldest first.
    pub fn query_events(&self, filter: &EventFilter) -> Result<Vec<Event>, StorageError> {
        if !self.has_events() {
            return Ok(Vec::new());
        }
        let mut sql = String::from("SELECT data FROM events WHERE 1=1");
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if !filter.kinds.is_empty() {
            sql.push_str(" AND kind IN (");
            for (i, k) in filter.kinds.iter().enumerate() {
                sql.push_str(if i == 0 { "?" } else { ", ?" });
                args.push(k.clone().into());
            }
            sql.push(')');
        }
        if let Some(pid) = filter.pid {
            sql.push_str(" AND pid = ?");
            args.push(i64::from(pid).into());
        }
        let limit = if filter.limit == 0 {
            DEFAULT_EVENT_LIMIT
        } else {
            filter.limit
        };
        sql.push_str(" ORDER BY time_ns DESC, id DESC LIMIT ?");
        args.push(i64::from(limit).into());

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(args), |r| r.get::<_, String>(0))?;
        let mut events = Vec::new();
        for row in rows {
            let data = row?;
            // Rows were validated before insertion; a row that no longer
            // parses (e.g. edited by hand) is skipped rather than fatal.
            if let Ok(e) = serde_json::from_str::<Event>(&data) {
                events.push(e);
            }
        }
        events.reverse();
        Ok(events)
    }

    pub fn event_count(&self) -> Result<u64, StorageError> {
        if !self.has_events() {
            return Ok(0);
        }
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        Ok(to_u64(n))
    }

    /// Newest sessions first.
    pub fn list_sessions(&self, limit: u32) -> Result<Vec<SessionInfo>, StorageError> {
        if !self.has_events() {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT id, started_at, ended_at, end_reason, sensor_version, peer_uid, sources, \
                    events_received, events_stored, rejected, collector_drops, storage_drops, sensor_stats \
             FROM sensor_sessions ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![i64::from(limit)], |r| {
            let started: i64 = r.get(1)?;
            let ended: Option<i64> = r.get(2)?;
            let sources: String = r.get(6)?;
            let stats: Option<String> = r.get(12)?;
            Ok(SessionInfo {
                id: r.get(0)?,
                started_at: crate::time::rfc3339_utc(to_u64(started)),
                ended_at: ended.map(|e| crate::time::rfc3339_utc(to_u64(e))),
                end_reason: r.get(3)?,
                sensor_version: r.get(4)?,
                peer_uid: r.get(5)?,
                sources: serde_json::from_str(&sources).unwrap_or_default(),
                counters: SessionCounters {
                    events_received: to_u64(r.get(7)?),
                    events_stored: to_u64(r.get(8)?),
                    rejected: to_u64(r.get(9)?),
                    collector_drops: to_u64(r.get(10)?),
                    storage_drops: to_u64(r.get(11)?),
                },
                sensor: stats.and_then(|s| serde_json::from_str(&s).ok()),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Delete events older than `cutoff_ns` (Unix nanoseconds) and ended
    /// sessions that no longer have events. Returns deleted events.
    pub fn prune_events(&mut self, cutoff_ns: u64) -> Result<usize, StorageError> {
        let deleted = self.conn.execute(
            "DELETE FROM events WHERE time_ns < ?1",
            params![to_i64(cutoff_ns)],
        )?;
        self.conn.execute(
            "DELETE FROM sensor_sessions WHERE ended_at IS NOT NULL AND ended_at < ?1 \
             AND NOT EXISTS (SELECT 1 FROM events e WHERE e.session_id = sensor_sessions.id)",
            params![to_i64(cutoff_ns / 1_000_000_000)],
        )?;
        if deleted > 0 {
            self.conn.execute_batch("PRAGMA incremental_vacuum;")?;
        }
        Ok(deleted)
    }

    /// Mark sessions left open by a collector that did not exit cleanly.
    pub fn close_stale_sessions(&mut self, now: u64) -> Result<usize, StorageError> {
        Ok(self.conn.execute(
            "UPDATE sensor_sessions SET ended_at = ?1, end_reason = 'collector stopped unexpectedly' \
             WHERE ended_at IS NULL",
            params![to_i64(now)],
        )?)
    }

    /// Time of the newest event, if any.
    pub fn newest_event_ns(&self) -> Result<Option<u64>, StorageError> {
        if !self.has_events() {
            return Ok(None);
        }
        let v: Option<Option<i64>> = self
            .conn
            .query_row("SELECT MAX(time_ns) FROM events", [], |r| r.get(0))
            .optional()?;
        Ok(v.flatten().map(to_u64))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use atala_protocol::event::{EventData, ParentSource, Process};

    pub(crate) fn event(seq: u64, kind: &str, time_s: u64) -> Event {
        Event {
            seq,
            time_unix_ns: time_s * 1_000_000_000,
            boot_ns: seq,
            process: Process {
                pid: 100 + seq as u32,
                tid: 100 + seq as u32,
                uid: 1000,
                gid: 1000,
                comm: "sh".into(),
                ppid: Some(1),
                parent_source: ParentSource::Fork,
            },
            data: match kind {
                "process_exit" => EventData::ProcessExit {},
                _ => EventData::ProcessExec {
                    path: "/usr/bin/true".into(),
                    path_truncated: false,
                },
            },
        }
    }

    fn start() -> SessionStart<'static> {
        SessionStart {
            started_at: 1_000,
            sensor_version: "0.1.0",
            peer_uid: 0,
            peer_pid: 42,
            sources: &[],
            capabilities_json: "{}",
        }
    }

    #[test]
    fn events_round_trip_filter_and_limit() {
        let tmp = TempDir::new("events");
        let mut store = Store::open(&tmp.path().join("s")).unwrap();
        let session = store.begin_session(&start()).unwrap();
        let events: Vec<Event> = (1..=5)
            .map(|i| {
                event(
                    i,
                    if i % 2 == 0 {
                        "process_exit"
                    } else {
                        "process_exec"
                    },
                    2_000 + i,
                )
            })
            .collect();
        assert_eq!(store.insert_events(session, &events, 256).unwrap(), 5);

        let all = store.query_events(&EventFilter::default()).unwrap();
        assert_eq!(all, events, "oldest first");
        let exits = store
            .query_events(&EventFilter {
                kinds: vec!["process_exit".into()],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(exits.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![2, 4]);
        let newest = store
            .query_events(&EventFilter {
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(newest.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![4, 5]);
        let by_pid = store
            .query_events(&EventFilter {
                pid: Some(103),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_pid.len(), 1);
        assert_eq!(store.newest_event_ns().unwrap(), Some(2_005_000_000_000));
    }

    #[test]
    fn sessions_record_counters_and_prune() {
        let tmp = TempDir::new("sessions");
        let mut store = Store::open(&tmp.path().join("s")).unwrap();
        let session = store.begin_session(&start()).unwrap();
        store
            .insert_events(
                session,
                &[
                    event(1, "process_exec", 10),
                    event(2, "process_exec", 5_000),
                ],
                256,
            )
            .unwrap();
        let counters = SessionCounters {
            events_received: 7,
            events_stored: 2,
            rejected: 1,
            collector_drops: 3,
            storage_drops: 1,
        };
        let stats = SensorStats {
            ring_drops: Some(9),
            ..Default::default()
        };
        store
            .update_session(session, &counters, Some(&stats))
            .unwrap();
        store.update_session(session, &counters, None).unwrap();
        store
            .end_session(session, 6_000, "sensor said goodbye")
            .unwrap();

        let list = store.list_sessions(10).unwrap();
        assert_eq!(list[0].counters, counters);
        assert_eq!(list[0].sensor.as_ref().unwrap().ring_drops, Some(9), "kept");
        assert_eq!(list[0].end_reason.as_deref(), Some("sensor said goodbye"));

        assert_eq!(store.prune_events(1_000 * 1_000_000_000).unwrap(), 1);
        assert_eq!(store.event_count().unwrap(), 1);
        assert_eq!(
            store.list_sessions(10).unwrap().len(),
            1,
            "session still has events"
        );
        assert_eq!(store.prune_events(u64::MAX / 2).unwrap(), 1);
        assert!(store.list_sessions(10).unwrap().is_empty());
    }

    #[test]
    fn full_database_refuses_events() {
        let tmp = TempDir::new("events-full");
        let mut store = Store::open(&tmp.path().join("s")).unwrap();
        let session = store.begin_session(&start()).unwrap();
        assert!(matches!(
            store.insert_events(session, &[event(1, "process_exec", 1)], 0),
            Err(StorageError::Full { .. })
        ));
        assert_eq!(store.close_stale_sessions(5).unwrap(), 1);
    }
}
