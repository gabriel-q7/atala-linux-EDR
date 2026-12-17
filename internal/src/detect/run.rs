//! One detection run: read new records since the stored cursors, evaluate
//! rules, correlate, and store signals and alerts.

use std::collections::{BTreeSet, HashMap};

use super::facts::{self, Lineage};
use super::{Detection, Engine, Fact, Signal};
use crate::config::Config;
use crate::detect_store::{Committed, Cursor, NewRun};
use crate::storage::{StorageError, Store};
use crate::watch::{Category, Entry};

/// Exec/exit events loaded to rebuild lineage for the first new events.
const MAX_LINEAGE_EVENTS: u32 = 200_000;
/// Inventory snapshots compared with the baseline in one run.
const MAX_SNAPSHOTS_PER_RUN: u32 = 20;

/// Signals stay available for correlation this long (the largest allowed
/// correlation window).
pub const SIGNAL_RETENTION_S: u64 = super::rule::MAX_WINDOW_S as u64;

#[derive(Debug, Clone)]
pub struct Outcome {
    pub committed: Committed,
    pub cursor_before: Cursor,
    /// Alerts deleted by retention.
    pub pruned_alerts: usize,
    /// More events are waiting than one run evaluates.
    pub events_pending: bool,
}

fn gather_facts(
    store: &Store,
    cfg: &Config,
    cursor: &Cursor,
    next: &mut Cursor,
    notes: &mut Vec<String>,
    pending: &mut bool,
) -> Result<Vec<Fact>, StorageError> {
    let mut out = Vec::new();
    let state = store.watch_entries(None)?;
    let exe = facts::executable_state(&state);

    // Runtime events.
    let max = cfg.detection.max_events_per_run;
    let events = store.events_after(cursor.event, max)?;
    if events.len() as u64 >= u64::from(max) {
        *pending = true;
        notes.push(format!(
            "detection.max_events_per_run = {max} reached; the remaining events are evaluated by the next run"
        ));
    }
    // Ids are never reused (schema v6), so a gap after the cursor means
    // retention deleted events before any run evaluated them.
    if let Some((first, _, _)) = events.first() {
        let lost = first - cursor.event - 1;
        if lost > 0 {
            notes.push(format!(
                "{lost} events were deleted by retention (retention.events_days) before \
                 detection evaluated them; run 'atala detect' more often than that"
            ));
        }
    }
    if let Some((last, _, _)) = events.last() {
        next.event = *last;
        let sessions: Vec<i64> = events
            .iter()
            .map(|(_, s, _)| *s)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut lineage = Lineage::default();
        for (_, s, e) in store.lineage_events(&sessions, cursor.event, MAX_LINEAGE_EVENTS)? {
            lineage.observe(s, &e);
        }
        for (id, s, e) in &events {
            out.push(facts::event_fact(*id, *s, e, &mut lineage, &exe));
        }
    }

    // Persistence and integrity changes.
    let changes = store.changes_after(cursor.change)?;
    if let Some(first) = changes.first() {
        let lost = first.id - cursor.change - 1;
        if lost > 0 {
            notes.push(format!(
                "{lost} changes were deleted by retention (retention.changes_days) before \
                 detection evaluated them"
            ));
        }
    }
    if let Some(last) = changes.last() {
        next.change = last.id;
        let activity = store.scan_package_activity()?;
        let current: HashMap<(Category, &str), &Entry> = state
            .iter()
            .map(|e| ((e.category, e.path.as_str()), e))
            .collect();
        for c in &changes {
            let pa = activity.get(&c.scan_id).copied().flatten();
            let cur = current
                .get(&(c.change.category, c.change.path.as_str()))
                .copied();
            out.push(facts::change_fact(c, pa, cur));
        }
    }

    // Every new inventory snapshot against the baseline, oldest first, each
    // compared with the one before it: a difference that came and went
    // between two detection runs is still reported.
    let new = store.snapshots_after(cursor.snapshot, MAX_SNAPSHOTS_PER_RUN)?;
    if let Some(&(last, _)) = new.last() {
        next.snapshot = last;
    }
    let total = store.count_snapshots_after(cursor.snapshot)?;
    if total > new.len() as u64 {
        notes.push(format!(
            "{} older snapshots were not compared with the baseline (at most {MAX_SNAPSHOTS_PER_RUN} per run)",
            total - new.len() as u64
        ));
    }
    if let (Some(b), Some(&(first, _))) = (store.baseline_snapshot_id()?, new.first()) {
        let baseline = store.snapshot_records(b)?;
        // The last snapshot evaluated, or the newest older one left after
        // retention: without it every difference would be reported again.
        let mut previous = match cursor.snapshot {
            0 => None,
            c if c == b => None,
            c => {
                if !store.snapshot_exists(c)? {
                    notes.push(format!(
                        "snapshot #{c}, evaluated by the last detection run, was deleted; \
                         compared with the newest older snapshot instead"
                    ));
                }
                match store.snapshot_before(first, b)? {
                    Some(p) => Some(store.snapshot_records(p)?),
                    None => None,
                }
            }
        };
        for (id, created) in new {
            if id == b {
                previous = None;
                continue;
            }
            let latest = store.snapshot_records(id)?;
            out.extend(facts::baseline_facts(
                id,
                created,
                &baseline,
                previous.as_ref(),
                &latest,
            ));
            previous = Some(latest);
        }
    }
    Ok(out)
}

/// Evaluate everything recorded since the last run and store the result.
pub fn run(store: &mut Store, engine: &Engine, cfg: &Config) -> Result<Outcome, StorageError> {
    let started_at = crate::time::now_unix();
    let cursor = store.detection_cursor()?;
    let mut next = cursor;
    let mut notes = Vec::new();
    let mut pending = false;
    let facts = gather_facts(store, cfg, &cursor, &mut next, &mut notes, &mut pending)?;

    if store.baseline_snapshot_id()?.is_none() {
        notes.push(
            "no baseline inventory snapshot: baseline rules have nothing to compare (atala inventory snapshot)"
                .into(),
        );
    }
    if store.last_scan()?.is_none() {
        notes.push(
            "no reconciliation recorded: change rules have nothing to evaluate (atala reconcile)"
                .into(),
        );
    }

    let signals: Vec<Signal> = facts.iter().flat_map(|f| engine.evaluate(f)).collect();
    let suppressed = signals.iter().filter(|s| s.suppressed()).count();
    let mut detections: Vec<Detection> =
        signals.iter().filter_map(|s| engine.detection(s)).collect();
    let window = engine.max_window_s();
    if window > 0 && signals.iter().any(|s| !s.suppressed()) {
        let earliest = signals.iter().map(|s| s.time).min().unwrap_or(started_at);
        let prior = store.signals_since(earliest.saturating_sub(window))?;
        let (corr, dropped) = engine.correlate(&signals, &prior);
        if dropped > 0 {
            notes.push(format!(
                "{dropped} correlation pairs not stored (limit {} per rule and run)",
                super::MAX_PAIRS_PER_RULE
            ));
        }
        detections.extend(corr);
    }
    detections.sort_by_key(|d| d.time);

    let run = NewRun {
        started_at,
        finished_at: crate::time::now_unix(),
        rules: engine.rules().len() as u64,
        facts: facts.len() as u64,
        signals: signals.len() as u64,
        suppressed: suppressed as u64,
        notes,
    };
    let committed = store.commit_detection(
        &cursor,
        &next,
        &run,
        &signals,
        &detections,
        u64::from(cfg.detection.dedup_window_s),
    )?;
    let now = crate::time::now_unix();
    let pruned_alerts = store.prune_detection(
        now.saturating_sub(u64::from(cfg.retention.alerts_days) * 86_400),
        now.saturating_sub(SIGNAL_RETENTION_S),
    )?;
    Ok(Outcome {
        committed,
        cursor_before: cursor,
        pruned_alerts,
        events_pending: pending,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::detect_store::AlertFilter;
    use crate::event_store::SessionStart;
    use crate::testutil::TempDir;
    use atala_protocol::event::{Event, EventData, ParentSource, Process};

    fn add_snapshot(store: &Store, id: i64, baseline: bool, users: &[(&str, u32)]) {
        store
            .conn
            .execute(
                "INSERT INTO snapshots (id, created_at, atala_version, kernel, is_baseline) \
                 VALUES (?1, ?1, 'test', 'test', ?2)",
                rusqlite::params![id, i64::from(baseline)],
            )
            .unwrap();
        for (name, uid) in users {
            store
                .conn
                .execute(
                    "INSERT INTO records (snapshot_id, source, key, data) VALUES (?1, 'users', ?2, ?3)",
                    rusqlite::params![
                        id,
                        format!("user:{name}"),
                        format!(r#"{{"name":"{name}","uid":{uid},"gid":{uid},"home":"/h","shell":"/bin/sh"}}"#)
                    ],
                )
                .unwrap();
        }
    }

    fn baseline_facts_since(store: &Store, snapshot: i64) -> (Vec<(String, String)>, Vec<String>) {
        let cursor = Cursor {
            snapshot,
            ..Default::default()
        };
        let (mut next, mut notes, mut pending) = (cursor, Vec::new(), false);
        let facts = gather_facts(
            store,
            &Config::default(),
            &cursor,
            &mut next,
            &mut notes,
            &mut pending,
        )
        .unwrap();
        let found = facts
            .iter()
            .filter(|f| f.source == crate::detect::FactSource::Baseline)
            .map(|f| (f.subject.clone(), f.get("kind").unwrap().to_owned()))
            .collect();
        (found, notes)
    }

    #[test]
    fn every_new_snapshot_is_compared_and_pruned_previous_is_replaced() {
        let tmp = TempDir::new("detect-snapshots");
        let store = Store::open(&tmp.path().join("s")).unwrap();
        add_snapshot(&store, 1, true, &[("a", 1000)]);
        // A uid 0 account appears in snapshot 2 and is gone by snapshot 3.
        add_snapshot(&store, 2, false, &[("a", 1000), ("evil", 0)]);
        add_snapshot(&store, 3, false, &[("a", 1000)]);
        let (found, _) = baseline_facts_since(&store, 1);
        assert_eq!(found, vec![("user:evil".to_owned(), "added".to_owned())]);

        // The snapshot the last run evaluated (#4) was deleted; #2 stands in
        // for it, so 'evil' is not reported again.
        add_snapshot(&store, 5, false, &[("a", 1000), ("evil", 0)]);
        store
            .conn
            .execute("DELETE FROM snapshots WHERE id = 3", [])
            .unwrap();
        let (found, notes) = baseline_facts_since(&store, 4);
        assert!(found.is_empty(), "{found:?}");
        assert!(notes.iter().any(|n| n.contains("was deleted")), "{notes:?}");
    }

    fn exec(seq: u64, pid: u32, ppid: u32, path: &str, t: u64) -> Event {
        Event {
            seq,
            time_unix_ns: t * 1_000_000_000,
            boot_ns: seq,
            process: Process {
                pid,
                tid: pid,
                uid: 1000,
                gid: 1000,
                comm: path.rsplit('/').next().unwrap().chars().take(15).collect(),
                ppid: Some(ppid),
                parent_source: ParentSource::Fork,
            },
            data: EventData::ProcessExec {
                path: path.into(),
                path_truncated: false,
                resolved_path: None,
                interpreter: None,
            },
        }
    }

    #[test]
    fn a_burst_from_a_shell_script_is_one_alert() {
        let tmp = TempDir::new("detect-burst");
        let mut store = Store::open(&tmp.path().join("s")).unwrap();
        let cfg = Config::default();
        let engine = Engine::new(
            super::super::builtin::load(Some("/home/u")).unwrap(),
            &cfg.detection,
            Some("/home/u"),
        )
        .unwrap();
        let session = store
            .begin_session(&SessionStart {
                started_at: 1,
                sensor_version: "t",
                peer_uid: 0,
                peer_pid: 1,
                sources: &[],
                capabilities_json: "{}",
            })
            .unwrap();
        let t0 = crate::time::now_unix() - 100;
        // A script run directly: the path is the script, the collector
        // recorded bash as its interpreter. Its subshells connect out.
        let mut script = exec(1, 20, 1, "/home/u/scan.sh", t0);
        if let EventData::ProcessExec { interpreter, .. } = &mut script.data {
            *interpreter = Some("/usr/bin/bash".into());
        }
        let connect = |seq: u64, pid: u32| Event {
            seq,
            time_unix_ns: (t0 + 1) * 1_000_000_000 + seq,
            boot_ns: seq,
            process: Process {
                pid,
                tid: pid,
                uid: 1000,
                gid: 1000,
                comm: "scan.sh".into(),
                ppid: Some(20),
                parent_source: ParentSource::Fork,
            },
            data: EventData::NetConnect {
                local_addr: "192.0.2.10".parse().unwrap(),
                local_port: 0,
                remote_addr: "192.0.2.10".parse().unwrap(),
                remote_port: u16::try_from(seq).unwrap(),
            },
        };
        let burst = |from: u64, n: u64| -> Vec<Event> {
            (from..from + n)
                .map(|i| connect(i, 1000 + u32::try_from(i).unwrap()))
                .collect()
        };
        let mut first = vec![script];
        first.extend(burst(2, 3000));
        store.insert_events(session, &first, 1 << 20).unwrap();
        let o = run(&mut store, &engine, &cfg).unwrap();
        assert_eq!(o.committed.new_alerts.len(), 1, "{o:#?}");
        let a = store.get_alert(o.committed.new_alerts[0]).unwrap().unwrap();
        assert_eq!(a.summary.rule_id, "network.shell-outbound");
        assert_eq!(a.summary.subject, "/home/u/scan.sh");
        assert_eq!(a.summary.count, 3000);
        assert_eq!(
            a.data.evidence[0]
                .fields
                .get("interpreter_name")
                .map(String::as_str),
            Some("bash")
        );
        // A later burst updates the stored alert: one write, every connect counted.
        store
            .insert_events(session, &burst(3002, 500), 1 << 20)
            .unwrap();
        let o = run(&mut store, &engine, &cfg).unwrap();
        assert!(o.committed.new_alerts.is_empty());
        assert_eq!(o.committed.updated_alerts, vec![a.summary.id]);
        let a = store.get_alert(a.summary.id).unwrap().unwrap();
        assert_eq!(a.summary.count, 3500);
    }

    #[test]
    fn runs_are_incremental_deduplicated_and_lineage_spans_runs() {
        let tmp = TempDir::new("detect-run");
        let mut store = Store::open(&tmp.path().join("s")).unwrap();
        let cfg = Config::default();
        let engine = Engine::new(
            super::super::builtin::load(Some("/home/u")).unwrap(),
            &cfg.detection,
            Some("/home/u"),
        )
        .unwrap();
        let session = store
            .begin_session(&SessionStart {
                started_at: 1,
                sensor_version: "t",
                peer_uid: 0,
                peer_pid: 1,
                sources: &[],
                capabilities_json: "{}",
            })
            .unwrap();
        let t0 = crate::time::now_unix() - 100;
        store
            .insert_events(
                session,
                &[
                    exec(1, 10, 1, "/usr/lib/firefox/firefox", t0),
                    exec(2, 11, 10, "/tmp/payload", t0 + 1),
                ],
                1024,
            )
            .unwrap();
        let o = run(&mut store, &engine, &cfg).unwrap();
        assert_eq!(o.committed.run.facts, 2);
        assert_eq!(o.committed.new_alerts.len(), 1, "{o:#?}");
        let a = store.get_alert(o.committed.new_alerts[0]).unwrap().unwrap();
        assert_eq!(a.summary.rule_id, "process.exec-from-temp");
        assert_eq!(a.summary.subject, "/tmp/payload");
        assert_eq!(a.data.evidence[0].reference, "event #2");
        assert_eq!(
            a.data.evidence[0]
                .fields
                .get("parent_path")
                .map(String::as_str),
            Some("/usr/lib/firefox/firefox")
        );

        // Nothing new: no facts, no alerts.
        let o = run(&mut store, &engine, &cfg).unwrap();
        assert_eq!(o.committed.run.facts, 0);
        assert!(o.committed.new_alerts.is_empty() && o.committed.updated_alerts.is_empty());

        // Same rule and subject again: the alert is updated, not duplicated.
        // The parent (pid 10) was seen in the previous run.
        store
            .insert_events(
                session,
                &[
                    exec(3, 12, 10, "/tmp/payload", t0 + 5),
                    exec(4, 13, 10, "/usr/bin/bash", t0 + 6),
                ],
                1024,
            )
            .unwrap();
        let o = run(&mut store, &engine, &cfg).unwrap();
        assert_eq!(o.committed.run.facts, 2);
        assert_eq!(o.committed.updated_alerts, vec![a.summary.id]);
        assert_eq!(o.committed.new_alerts.len(), 1);
        let shell = store.get_alert(o.committed.new_alerts[0]).unwrap().unwrap();
        assert_eq!(shell.summary.rule_id, "process.shell-from-document-app");
        let a = store.get_alert(a.summary.id).unwrap().unwrap();
        assert_eq!(a.summary.count, 2);
        assert_eq!(a.data.evidence.len(), 2);
        assert_eq!(store.list_alerts(&Default::default()).unwrap().len(), 2);
        assert!(store.last_detection_run().unwrap().is_some());

        // Evidence lookup by reference, and list filters.
        let refs: Vec<i64> = store
            .alerts_referencing("event #2")
            .unwrap()
            .iter()
            .map(|x| x.id)
            .collect();
        assert_eq!(refs, vec![a.summary.id]);
        assert!(store.alerts_referencing("event #20").unwrap().is_empty());
        assert!(store.alerts_referencing("event #").unwrap().is_empty());
        let by_rule = |rule: &str| {
            store
                .list_alerts(&AlertFilter {
                    rule: Some(rule.into()),
                    ..Default::default()
                })
                .unwrap()
                .len()
        };
        assert_eq!(by_rule("process.exec-from-temp"), 1);
        assert_eq!(by_rule("process.*"), 2);
        assert_eq!(by_rule("process.exec"), 0);
        let since = store
            .list_alerts(&AlertFilter {
                since: Some(u64::MAX),
                ..Default::default()
            })
            .unwrap();
        assert!(since.is_empty());
    }

    /// Retention that empties the events table must not let ids restart
    /// below the cursor (schema v6), and deleted unevaluated events are noted.
    #[test]
    fn ids_are_not_reused_after_retention_and_gaps_are_noted() {
        let tmp = TempDir::new("detect-ids");
        let mut store = Store::open(&tmp.path().join("s")).unwrap();
        let cfg = Config::default();
        let engine = Engine::new(
            super::super::builtin::load(Some("/home/u")).unwrap(),
            &cfg.detection,
            Some("/home/u"),
        )
        .unwrap();
        let start = SessionStart {
            started_at: 1,
            sensor_version: "t",
            peer_uid: 0,
            peer_pid: 1,
            sources: &[],
            capabilities_json: "{}",
        };
        let session = store.begin_session(&start).unwrap();
        let t0 = crate::time::now_unix() - 100;
        let batch: Vec<Event> = (1..=3)
            .map(|i| exec(i, 10 + i as u32, 1, "/usr/bin/true", t0))
            .collect();
        store.insert_events(session, &batch, 1024).unwrap();
        let o = run(&mut store, &engine, &cfg).unwrap();
        assert_eq!(o.committed.run.facts, 3);
        // Retention deletes everything, including the session.
        assert_eq!(store.prune_events(u64::MAX / 2).unwrap(), 3);
        let session = store.begin_session(&start).unwrap();
        store.insert_events(session, &batch, 1024).unwrap();
        let o = run(&mut store, &engine, &cfg).unwrap();
        assert_eq!(o.committed.run.facts, 3, "new ids are above the cursor");
        assert!(
            o.committed
                .run
                .notes
                .iter()
                .all(|n| !n.contains("deleted by retention"))
        );
        // Two unevaluated events deleted, one left: the gap is noted.
        let more: Vec<Event> = (4..=6)
            .map(|i| exec(i, 10 + i as u32, 1, "/usr/bin/true", t0))
            .collect();
        store.insert_events(session, &more, 1024).unwrap();
        store
            .conn
            .execute("DELETE FROM events WHERE id IN (7, 8)", [])
            .unwrap();
        let o = run(&mut store, &engine, &cfg).unwrap();
        assert_eq!(o.committed.run.facts, 1);
        assert!(
            o.committed
                .run
                .notes
                .iter()
                .any(|n| n.starts_with("2 events were deleted by retention")),
            "{:?}",
            o.committed.run.notes
        );
    }

    #[test]
    fn concurrent_run_is_refused() {
        let tmp = TempDir::new("detect-conflict");
        let mut store = Store::open(&tmp.path().join("s")).unwrap();
        let stale = Cursor {
            event: 5,
            ..Cursor::default()
        };
        let err = store
            .commit_detection(&stale, &stale, &NewRun::default(), &[], &[], 60)
            .unwrap_err();
        assert!(err.to_string().contains("another detection run"));
    }
}
