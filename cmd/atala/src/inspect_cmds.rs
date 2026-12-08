//! `atala events show ID` (Phase 5): one stored event with the context
//! Atala has for it: the program the process was running, its parent
//! program, the other events of that program, the programs it started, and
//! the alerts whose evidence cites the event.
//!
//! Context is limited to one sensor session: a process exec'd before the
//! session started has no known program.

use atala_core::config::LoadedConfig;
use atala_core::detect_store::AlertSummary;
use atala_core::event_store::StoredEvent;
use atala_core::platform::HostPaths;
use atala_core::storage::Store;
use serde::Serialize;

use crate::cli::exit;
use crate::commands::{Outcome, euid, to_json};
use crate::output::{Style, heading, paint, sanitize, table};

/// `2026-12-06T10:00:00.123Z` from nanoseconds since the epoch.
pub(crate) fn event_time(ns: u64) -> String {
    let time = atala_core::time::rfc3339_utc(ns / 1_000_000_000);
    format!(
        "{}.{:03}Z",
        time.trim_end_matches('Z'),
        (ns / 1_000_000) % 1000
    )
}

#[derive(Serialize)]
struct EventShowJson<'a> {
    event: &'a StoredEvent,
    /// The exec of the program this process was running.
    program: Option<&'a StoredEvent>,
    /// The exec of the parent's program.
    parent_program: Option<&'a StoredEvent>,
    /// Events of the same program, from its exec to its exit.
    process_events: &'a [StoredEvent],
    /// Programs this process started while running that program.
    child_programs: &'a [StoredEvent],
    alerts: &'a [AlertSummary],
}

fn exec_path(e: &StoredEvent) -> String {
    sanitize(&e.event.detail())
}

fn events_table(events: &[StoredEvent], mark: i64) -> String {
    let rows: Vec<Vec<String>> = events
        .iter()
        .map(|e| {
            vec![
                if e.id == mark {
                    format!("{} *", e.id)
                } else {
                    e.id.to_string()
                },
                event_time(e.event.time_unix_ns),
                e.event.kind().to_owned(),
                e.event.process.pid.to_string(),
                e.event.detail(),
            ]
        })
        .collect();
    table(&["ID", "TIME", "KIND", "PID", "DETAIL"], &rows)
}

pub fn event_show_cmd(
    inv: &crate::cli::Invocation,
    paths: &HostPaths,
    cfg: &LoadedConfig,
    id: i64,
) -> Outcome {
    let Some(dir) = cfg.config.state_dir(paths, euid()) else {
        return Outcome::fail(exit::FAILURE, "cannot determine a state directory");
    };
    let store = match Store::open_read_only(&dir) {
        Ok(Some(s)) => s,
        Ok(None) => return Outcome::fail(exit::FAILURE, format!("no event #{id}")),
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    let gather = || -> Result<_, atala_core::storage::StorageError> {
        let Some(ev) = store.get_event(id)? else {
            return Ok(None);
        };
        let p = &ev.event.process;
        let program = if ev.event.kind() == "process_exec" {
            Some(ev.clone())
        } else {
            store.exec_before(ev.session, p.pid, ev.id)?
        };
        let parent_from = program.as_ref().map_or(ev.id, |x| x.id);
        let parent_program = match p.ppid {
            Some(ppid) => store.exec_before(ev.session, ppid, parent_from)?,
            None => None,
        };
        let life = match &program {
            Some(x) => store.process_events(ev.session, p.pid, x.id)?,
            None => Vec::new(),
        };
        let children = match &program {
            Some(x) => {
                // The program ends at the next exec (a new program in the
                // same process) or the exit, whether or not `life` got
                // that far.
                let until = store.program_end(ev.session, p.pid, x.id)?;
                store.child_execs(ev.session, p.pid, x.id, until)?
            }
            None => Vec::new(),
        };
        let alerts = store.alerts_referencing(&format!("event #{id}"))?;
        Ok(Some((ev, program, parent_program, life, children, alerts)))
    };
    let (ev, program, parent_program, life, children, alerts) = match gather() {
        Ok(Some(x)) => x,
        Ok(None) => return Outcome::fail(exit::FAILURE, format!("no event #{id}")),
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    if inv.json {
        return to_json(&EventShowJson {
            event: &ev,
            program: program.as_ref(),
            parent_program: parent_program.as_ref(),
            process_events: &life,
            child_programs: &children,
            alerts: &alerts,
        });
    }

    let p = &ev.event.process;
    let row = |label: &str, value: String| format!("{}{value}\n", heading(&format!("{label:<16}")));
    let mut t = format!(
        "{}\n\n",
        heading(&format!(
            "Event #{}: {} at {}",
            ev.id,
            ev.event.kind(),
            event_time(ev.event.time_unix_ns)
        ))
    );
    t.push_str(&row(
        "Session:",
        format!("#{} (sequence {})", ev.session, ev.event.seq),
    ));
    t.push_str(&row(
        "Process:",
        format!(
            "pid {} (tid {}), uid {}, gid {}, comm {}",
            p.pid,
            p.tid,
            p.uid,
            p.gid,
            sanitize(&p.comm)
        ),
    ));
    t.push_str(&row(
        "Parent:",
        match p.ppid {
            Some(pp) => format!(
                "pid {pp} ({})",
                match p.parent_source {
                    atala_core::protocol::event::ParentSource::Fork => "seen at fork",
                    atala_core::protocol::event::ParentSource::Procfs => "read from /proc",
                    atala_core::protocol::event::ParentSource::Unknown => "unknown source",
                }
            ),
            None => "unknown".into(),
        },
    ));
    let detail = ev.event.detail();
    if !detail.is_empty() {
        t.push_str(&row("Detail:", sanitize(&detail)));
    }
    t.push_str(&row(
        "Program:",
        match &program {
            Some(x) if x.id == ev.id => "this exec".into(),
            Some(x) => format!("{} (event #{})", exec_path(x), x.id),
            None => paint(
                Style::Dim,
                "unknown (its exec was not recorded in this sensor session)",
            ),
        },
    ));
    t.push_str(&row(
        "Parent program:",
        match &parent_program {
            Some(x) => format!("{} (event #{})", exec_path(x), x.id),
            None => paint(Style::Dim, "unknown"),
        },
    ));
    if life.len() > 1 {
        t.push_str(&format!(
            "\n{}\n",
            heading("Events of this program (* = this event):")
        ));
        t.push_str(&events_table(&life, ev.id));
    }
    if !children.is_empty() {
        t.push_str(&format!("\n{}\n", heading("Programs it started:")));
        t.push_str(&events_table(&children, 0));
    }
    t.push_str(&format!("\n{}\n", heading("Alerts citing this event:")));
    if alerts.is_empty() {
        t.push_str("  none\n");
    } else {
        let rows: Vec<Vec<String>> = alerts
            .iter()
            .map(|a| {
                vec![
                    a.id.to_string(),
                    a.severity.clone(),
                    a.rule_id.clone(),
                    a.subject.clone(),
                ]
            })
            .collect();
        t.push_str(&table(&["ID", "SEVERITY", "RULE", "SUBJECT"], &rows));
        t.push_str(&format!(
            "\n{}\n",
            paint(Style::Dim, "Explain an alert: atala alerts show ID")
        ));
    }
    t.push_str(&format!(
        "\n{}\n",
        paint(
            Style::Dim,
            "Context is limited to one sensor session. Command lines are never recorded."
        )
    ));
    Outcome::ok(t)
}
