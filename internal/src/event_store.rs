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
    /// The sensor's process id (health checks only; not shown).
    #[serde(skip)]
    pub peer_pid: i32,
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

/// An event with its database id and sensor session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoredEvent {
    pub id: i64,
    pub session: i64,
    #[serde(flatten)]
    pub event: Event,
}

/// Most events of one process listed by [`Store::process_events`].
pub const MAX_PROCESS_EVENTS: u32 = 50;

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
        Ok(self
            .query_stored_events(filter)?
            .into_iter()
            .map(|e| e.event)
            .collect())
    }

    /// Like [`Store::query_events`], with ids and sessions.
    pub fn query_stored_events(
        &self,
        filter: &EventFilter,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        if !self.has_events() {
            return Ok(Vec::new());
        }
        let mut sql = String::from("SELECT id, session_id, data FROM events WHERE 1=1");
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

        let mut events = self.stored_events(&sql, params_from_iter(args))?;
        events.reverse();
        Ok(events)
    }

    fn stored_events<P: rusqlite::Params>(
        &self,
        sql: &str,
        args: P,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(args, |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut events = Vec::new();
        for row in rows {
            let (id, session, data) = row?;
            // Rows were validated before insertion; a row that no longer
            // parses (e.g. edited by hand) is skipped rather than fatal.
            if let Ok(event) = serde_json::from_str::<Event>(&data) {
                events.push(StoredEvent { id, session, event });
            }
        }
        Ok(events)
    }

    /// One event by id.
    pub fn get_event(&self, id: i64) -> Result<Option<StoredEvent>, StorageError> {
        if !self.has_events() {
            return Ok(None);
        }
        Ok(self
            .stored_events(
                "SELECT id, session_id, data FROM events WHERE id = ?1",
                params![id],
            )?
            .pop())
    }

    /// The newest exec of `pid` in `session` before event `before`: the
    /// program a later event of that process belongs to. PIDs can be reused,
    /// so an exit of `pid` after that exec (and before `before`) means the
    /// program is not known.
    pub fn exec_before(
        &self,
        session: i64,
        pid: u32,
        before: i64,
    ) -> Result<Option<StoredEvent>, StorageError> {
        if !self.has_events() {
            return Ok(None);
        }
        let last = self
            .stored_events(
                "SELECT id, session_id, data FROM events WHERE session_id = ?1 AND pid = ?2 \
                 AND id < ?3 AND kind IN ('process_exec', 'process_exit') \
                 ORDER BY id DESC LIMIT 1",
                params![session, i64::from(pid), before],
            )?
            .pop();
        Ok(last.filter(|e| e.event.kind() == "process_exec"))
    }

    /// Id of the first exec or exit of `pid` in `session` after event
    /// `after`: where the program started by the exec `after` ends.
    pub fn program_end(
        &self,
        session: i64,
        pid: u32,
        after: i64,
    ) -> Result<Option<i64>, StorageError> {
        if !self.has_events() {
            return Ok(None);
        }
        Ok(self
            .conn
            .query_row(
                "SELECT id FROM events WHERE session_id = ?1 AND pid = ?2 AND id > ?3 \
                 AND kind IN ('process_exec', 'process_exit') ORDER BY id LIMIT 1",
                params![session, i64::from(pid), after],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Programs started by `pid` in `session` between events `after` and
    /// `until` (exclusive; `None`: no upper bound), at most 20.
    pub fn child_execs(
        &self,
        session: i64,
        pid: u32,
        after: i64,
        until: Option<i64>,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        if !self.has_events() {
            return Ok(Vec::new());
        }
        self.stored_events(
            "SELECT id, session_id, data FROM events WHERE session_id = ?1 \
             AND kind = 'process_exec' AND id > ?2 AND id < ?3 \
             AND json_extract(data, '$.process.ppid') = ?4 ORDER BY id LIMIT 20",
            params![session, after, until.unwrap_or(i64::MAX), i64::from(pid)],
        )
    }

    /// Events of `pid` in `session` from event `from` on, until the
    /// process exits (oldest first, at most [`MAX_PROCESS_EVENTS`]).
    pub fn process_events(
        &self,
        session: i64,
        pid: u32,
        from: i64,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        if !self.has_events() {
            return Ok(Vec::new());
        }
        let all = self.stored_events(
            "SELECT id, session_id, data FROM events WHERE session_id = ?1 AND pid = ?2 \
             AND id >= ?3 ORDER BY id LIMIT ?4",
            params![session, i64::from(pid), from, i64::from(MAX_PROCESS_EVENTS)],
        )?;
        let mut out = Vec::new();
        for (i, e) in all.into_iter().enumerate() {
            // A later exec is a new program in the same process; stop there.
            if i > 0 && e.event.kind() == "process_exec" {
                break;
            }
            let exit = e.event.kind() == "process_exit";
            out.push(e);
            if exit {
                break;
            }
        }
        Ok(out)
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
                    events_received, events_stored, rejected, collector_drops, storage_drops, sensor_stats, \
                    peer_pid \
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
                peer_pid: r.get(13)?,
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
                    resolved_path: None,
                    interpreter: None,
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
    fn event_lookup_lineage_and_children() {
        let tmp = TempDir::new("events-lineage");
        let mut store = Store::open(&tmp.path().join("s")).unwrap();
        let session = store.begin_session(&start()).unwrap();
        let with = |seq: u64, pid: u32, ppid: u32, data: EventData| {
            let mut e = event(seq, "process_exec", 100 + seq);
            e.process.pid = pid;
            e.process.ppid = Some(ppid);
            e.data = data;
            e
        };
        let exec = |p: &str| EventData::ProcessExec {
            path: p.into(),
            path_truncated: false,
            resolved_path: None,
            interpreter: None,
        };
        let connect = EventData::NetConnect {
            local_addr: "10.0.0.2".parse().unwrap(),
            local_port: 40000,
            remote_addr: "1.1.1.1".parse().unwrap(),
            remote_port: 443,
        };
        let events = vec![
            with(1, 50, 1, exec("/usr/bin/bash")),      // id 1
            with(2, 60, 50, exec("/tmp/x")),            // id 2: child of 50
            with(3, 60, 50, connect.clone()),           // id 3
            with(4, 60, 50, EventData::ProcessExit {}), // id 4
            with(5, 60, 50, connect),                   // id 5: pid reused
            with(6, 70, 50, exec("/usr/bin/ls")),       // id 6: child of 50
        ];
        store.insert_events(session, &events, 256).unwrap();

        let e3 = store.get_event(3).unwrap().unwrap();
        assert_eq!((e3.id, e3.session), (3, session));
        assert!(store.get_event(99).unwrap().is_none());
        assert_eq!(store.exec_before(session, 60, 3).unwrap().unwrap().id, 2);
        assert!(
            store.exec_before(session, 60, 5).unwrap().is_none(),
            "exited"
        );
        assert!(store.exec_before(session + 1, 60, 3).unwrap().is_none());
        let life: Vec<i64> = store
            .process_events(session, 60, 2)
            .unwrap()
            .iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(life, vec![2, 3, 4], "stops at the exit");
        let kids: Vec<i64> = store
            .child_execs(session, 50, 1, None)
            .unwrap()
            .iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(kids, vec![2, 6]);
        assert_eq!(store.child_execs(session, 50, 1, Some(6)).unwrap().len(), 1);
        assert_eq!(store.program_end(session, 60, 2).unwrap(), Some(4));
        assert_eq!(store.program_end(session, 50, 1).unwrap(), None);
        let stored = store
            .query_stored_events(&EventFilter {
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(stored.iter().map(|e| e.id).collect::<Vec<_>>(), vec![5, 6]);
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
