//! Optional desktop notifications for new alerts (FR-ALR-3, ADR 0010).
//!
//! Each detection run notifies `org.freedesktop.Notifications` on the
//! invoking user's session bus about:
//! - new alerts at or above `alerts.notify_min_severity`, when
//!   `alerts.desktop_notifications` is on (off by default);
//! - new high alerts, whatever that setting, when `alerts.always_notify_high`
//!   is on (on by default);
//! - high alerts whose match count grew, at most once per
//!   `alerts.renotify_high_interval_s`;
//! - alerts whose notification failed in an earlier run.
//!
//! The most severe go first, at most [`MAX_PER_RUN`] per run. Failures are
//! recorded for the next run, reported in the run's output and never stop
//! detection.
//!
//! A notification shows the alert id, severity, rule title and subject (a
//! path or an inventory key). Notification servers may keep a history.

pub mod dbus;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use crate::config::{Alerts, Severity};
use crate::detect_store::AlertSummary;
use crate::notify_store::{NotifyOutcome, NotifyState};
use crate::storage::Store;

pub use dbus::BusAddress;

/// Most notifications sent per detection run; the rest are summarized in
/// one more notification.
pub const MAX_PER_RUN: usize = 5;
/// Longest summary or body line, in characters.
const MAX_FIELD_CHARS: usize = 160;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Urgency {
    Low = 0,
    Normal = 1,
    Critical = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub summary: String,
    pub body: String,
    pub urgency: Urgency,
    /// Alerts it reports, with the match count shown (id, count).
    pub alerts: Vec<(i64, u64)>,
}

/// Result of notifying about one run's new alerts.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Report {
    /// Alerts notified about in this run.
    pub eligible: usize,
    /// Of them: raised by this run.
    pub new: usize,
    /// Of them: high alerts notified again because their count grew.
    pub again: usize,
    /// Of them: owed from an earlier failure.
    pub delayed: usize,
    /// Notifications to send for them (at most [`MAX_PER_RUN`]).
    pub notifications: usize,
    /// Notifications the notification server accepted.
    pub sent: usize,
    pub error: Option<String>,
}

/// The session bus address: `DBUS_SESSION_BUS_ADDRESS`, else
/// `$XDG_RUNTIME_DIR/bus`. A socket file must be owned by the effective
/// user.
pub fn session_bus_address() -> Result<BusAddress, String> {
    let addr = match std::env::var("DBUS_SESSION_BUS_ADDRESS") {
        Ok(v) if !v.is_empty() => dbus::parse_address(&v)
            .ok_or_else(|| "DBUS_SESSION_BUS_ADDRESS has no supported unix: address".to_owned())?,
        _ => {
            let dir = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .ok_or("no session bus (DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR are unset)")?;
            BusAddress::Path(dir.join("bus"))
        }
    };
    if let BusAddress::Path(p) = &addr {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let meta =
            std::fs::metadata(p).map_err(|e| format!("no session bus at {}: {e}", p.display()))?;
        if !meta.file_type().is_socket() {
            return Err(format!("{} is not a socket", p.display()));
        }
        let euid = crate::platform::current_uids().map(|(_, e)| e);
        if euid.is_some_and(|u| u != meta.uid()) {
            return Err(format!(
                "session bus socket {} is owned by uid {}, not by this user",
                p.display(),
                meta.uid()
            ));
        }
    }
    Ok(addr)
}

/// Make collected text safe for a notification: control and bidirectional
/// characters become `?`, markup characters are escaped (servers may
/// interpret a subset of HTML in the body), and the length is capped.
pub fn clean(s: &str) -> String {
    let mut out = String::new();
    // Counted in output characters, so escaping cannot grow past the cap.
    let mut len = 0;
    for c in s.chars() {
        let bidi = matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
        let piece = match c {
            '&' => "&amp;".to_owned(),
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            c if c.is_control() || bidi => "?".to_owned(),
            c => c.to_string(),
        };
        let n = piece.chars().count();
        if len + n > MAX_FIELD_CHARS {
            out.push('…');
            break;
        }
        out.push_str(&piece);
        len += n;
    }
    out
}

/// Why an alert is notified in this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Reason {
    /// Raised by this run.
    New,
    /// A high alert whose match count grew since its last notification.
    Again,
    /// Owed: an earlier attempt failed.
    Delayed,
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub alert: AlertSummary,
    pub reason: Reason,
}

/// Whether alerts of `severity` notify under `cfg`: at or above the
/// minimum when notifications are on, and high ones when
/// `always_notify_high` is set.
pub fn eligible(cfg: &Alerts, severity: &str) -> bool {
    Severity::parse(severity).is_some_and(|s| {
        (cfg.desktop_notifications && s >= cfg.notify_min_severity)
            || (cfg.always_notify_high && s == Severity::High)
    })
}

/// Whether an updated alert is due another notification: high, eligible,
/// re-notification on, its count grew since the last one, and the
/// interval has passed. A high alert never notified before is due.
fn again_due(cfg: &Alerts, a: &AlertSummary, state: Option<&NotifyState>, now: u64) -> bool {
    if a.severity != "high" || cfg.renotify_high_interval_s == 0 || !eligible(cfg, &a.severity) {
        return false;
    }
    match state {
        None => true,
        // Owed alerts are notified as delayed.
        Some(s) if s.pending => false,
        Some(s) => {
            a.count > s.notified_count
                && now >= s.notified_at.saturating_add(cfg.renotify_high_interval_s)
        }
    }
}

/// The alerts to notify about in one run, most severe first (then oldest
/// first), and the owed alerts no longer eligible.
pub fn plan(
    cfg: &Alerts,
    new: &[AlertSummary],
    updated: &[AlertSummary],
    owed: &[AlertSummary],
    states: &HashMap<i64, NotifyState>,
    now: u64,
) -> (Vec<Candidate>, Vec<i64>) {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut dropped = Vec::new();
    for a in new {
        if eligible(cfg, &a.severity) && seen.insert(a.id) {
            out.push(Candidate {
                alert: a.clone(),
                reason: Reason::New,
            });
        }
    }
    for a in owed {
        if seen.contains(&a.id) {
            continue;
        }
        if eligible(cfg, &a.severity) {
            seen.insert(a.id);
            // The current count, if this run also updated it.
            let current = updated.iter().find(|u| u.id == a.id).unwrap_or(a);
            out.push(Candidate {
                alert: current.clone(),
                reason: Reason::Delayed,
            });
        } else {
            dropped.push(a.id);
        }
    }
    for a in updated {
        if !seen.contains(&a.id) && again_due(cfg, a, states.get(&a.id), now) {
            seen.insert(a.id);
            out.push(Candidate {
                alert: a.clone(),
                reason: Reason::Again,
            });
        }
    }
    out.sort_by_key(|c| {
        (
            std::cmp::Reverse(Severity::parse(&c.alert.severity)),
            c.alert.id,
        )
    });
    (out, dropped)
}

/// Notifications for `candidates` (in order): one per alert up to
/// [`MAX_PER_RUN`], then one summary for the rest.
pub fn for_candidates(candidates: &[Candidate]) -> Vec<Notification> {
    let individual = if candidates.len() > MAX_PER_RUN {
        MAX_PER_RUN - 1
    } else {
        candidates.len()
    };
    let urgency = |high: bool| {
        if high {
            Urgency::Critical
        } else {
            Urgency::Normal
        }
    };
    let mut out: Vec<Notification> = candidates[..individual]
        .iter()
        .map(|c| {
            let a = &c.alert;
            let summary = match c.reason {
                Reason::New => format!("Atala: {} alert #{}", a.severity, a.id),
                Reason::Again => {
                    format!(
                        "Atala: {} alert #{} again ({} matches)",
                        a.severity, a.id, a.count
                    )
                }
                Reason::Delayed => format!("Atala: {} alert #{} (delayed)", a.severity, a.id),
            };
            Notification {
                summary: clean(&summary),
                body: format!("{}\n{}", clean(&a.title), clean(&a.subject)),
                urgency: urgency(a.severity == "high"),
                alerts: vec![(a.id, a.count)],
            }
        })
        .collect();
    let rest = &candidates[individual..];
    if !rest.is_empty() {
        out.push(Notification {
            summary: format!("Atala: {} more alerts", rest.len()),
            body: "Run 'atala alerts' to see them.".into(),
            urgency: urgency(rest.iter().any(|c| c.alert.severity == "high")),
            alerts: rest.iter().map(|c| (c.alert.id, c.alert.count)).collect(),
        });
    }
    out
}

/// Send notifications on the session bus. Stops at the first failure and
/// returns how many were sent before it.
pub fn send(notifications: &[Notification]) -> Result<usize, (usize, String)> {
    if notifications.is_empty() {
        return Ok(0);
    }
    let addr = session_bus_address().map_err(|e| (0, e))?;
    let uid = crate::platform::current_uids().map(|(_, e)| e).ok_or((
        0,
        "cannot determine the user id for session bus authentication".to_owned(),
    ))?;
    let mut conn = dbus::Connection::open(&addr, uid).map_err(|e| (0, e))?;
    let mut sent = 0;
    for n in notifications {
        let icon = match n.urgency {
            Urgency::Critical => "dialog-warning",
            _ => "dialog-information",
        };
        let body = dbus::notify_body("Atala", icon, &n.summary, &n.body, n.urgency as u8, -1);
        conn.call(
            &dbus::Call {
                destination: "org.freedesktop.Notifications",
                path: "/org/freedesktop/Notifications",
                interface: "org.freedesktop.Notifications",
                member: "Notify",
                signature: dbus::NOTIFY_SIGNATURE,
            },
            &body,
        )
        .map_err(|e| (sent, e))?;
        sent += 1;
    }
    Ok(sent)
}

/// Notify about one detection run's alerts: new eligible ones, high ones
/// whose count grew (see [`Alerts::renotify_high_interval_s`]) and those
/// owed from earlier failures. Delivery is recorded in `store`, so a
/// failed notification is retried by the next run. `None` when nothing is
/// enabled or nothing is due.
pub fn after_run(
    cfg: &Alerts,
    store: &mut Store,
    new: &[AlertSummary],
    updated: &[AlertSummary],
    now: u64,
) -> Option<Report> {
    after_run_with(cfg, store, new, updated, now, send)
}

fn after_run_with(
    cfg: &Alerts,
    store: &mut Store,
    new: &[AlertSummary],
    updated: &[AlertSummary],
    now: u64,
    sender: impl FnOnce(&[Notification]) -> Result<usize, (usize, String)>,
) -> Option<Report> {
    if !cfg.desktop_notifications && !cfg.always_notify_high {
        return None;
    }
    let mut errors = Vec::new();
    let owed = store.pending_notifications().unwrap_or_else(|e| {
        errors.push(format!("cannot read owed notifications: {e}"));
        Vec::new()
    });
    let ids: Vec<i64> = updated.iter().map(|a| a.id).collect();
    let states = store.notification_states(&ids).unwrap_or_else(|e| {
        errors.push(format!("cannot read notification state: {e}"));
        HashMap::new()
    });
    let (candidates, dropped) = plan(cfg, new, updated, &owed, &states, now);
    let list = for_candidates(&candidates);
    let (sent, send_error) = if list.is_empty() {
        (0, None)
    } else {
        match sender(&list) {
            Ok(n) => (n, None),
            Err((n, e)) => (n, Some(e)),
        }
    };
    let mut outcome = NotifyOutcome {
        dropped,
        ..NotifyOutcome::default()
    };
    for (i, n) in list.iter().enumerate() {
        if i < sent {
            outcome.delivered.extend(&n.alerts);
        } else {
            outcome.failed.extend(n.alerts.iter().map(|(id, _)| *id));
        }
    }
    if let Err(e) = store.record_notifications(&outcome, now) {
        errors.push(format!("cannot record notifications: {e}"));
    }
    errors.extend(send_error);
    if candidates.is_empty() && errors.is_empty() {
        return None;
    }
    let count = |r: Reason| candidates.iter().filter(|c| c.reason == r).count();
    Some(Report {
        eligible: candidates.len(),
        new: count(Reason::New),
        again: count(Reason::Again),
        delayed: count(Reason::Delayed),
        notifications: list.len(),
        sent,
        error: (!errors.is_empty()).then(|| errors.join("; ")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(id: i64, severity: &str) -> AlertSummary {
        AlertSummary {
            id,
            rule_id: "r.x".into(),
            title: "Title <b>".into(),
            subject: "/tmp/a\u{1b}[2J".into(),
            severity: severity.into(),
            score: 80,
            count: 1,
            first_seen: String::new(),
            first_seen_unix: 0,
            last_seen: String::new(),
            last_seen_unix: 0,
        }
    }

    #[test]
    fn cleans_markup_controls_and_length() {
        assert_eq!(clean("a<b>&c"), "a&lt;b&gt;&amp;c");
        assert_eq!(clean("x\ny\u{202E}"), "x?y?");
        let long = clean(&"z".repeat(500));
        assert_eq!(long.chars().count(), MAX_FIELD_CHARS + 1);
        assert!(long.ends_with('…'));
        let amps = clean(&"&".repeat(500));
        assert!(amps.chars().count() <= MAX_FIELD_CHARS + 1);
    }

    fn counted(id: i64, severity: &str, count: u64) -> AlertSummary {
        AlertSummary {
            count,
            ..alert(id, severity)
        }
    }

    fn cfg(enabled: bool, min: Severity) -> Alerts {
        Alerts {
            desktop_notifications: enabled,
            notify_min_severity: min,
            ..Alerts::default()
        }
    }

    fn ids(c: &[Candidate]) -> Vec<(i64, Reason)> {
        c.iter().map(|c| (c.alert.id, c.reason)).collect()
    }

    #[test]
    fn selects_by_severity_and_caps_per_run() {
        let alerts = vec![alert(1, "low"), alert(2, "medium"), alert(3, "high")];
        let none = HashMap::new();
        let (c, _) = plan(&cfg(true, Severity::Medium), &alerts, &[], &[], &none, 0);
        let n = for_candidates(&c);
        assert_eq!(n.len(), 2);
        // Most severe first.
        assert_eq!(n[0].summary, "Atala: high alert #3");
        assert_eq!(n[0].urgency, Urgency::Critical);
        assert_eq!(n[0].body, "Title &lt;b&gt;\n/tmp/a?[2J");
        assert_eq!(n[0].alerts, vec![(3, 1)]);
        assert_eq!(n[1].summary, "Atala: medium alert #2");
        assert_eq!(n[1].urgency, Urgency::Normal);

        let many: Vec<_> = (1..=9).map(|i| alert(i, "high")).collect();
        let (c, _) = plan(&cfg(true, Severity::Info), &many, &[], &[], &none, 0);
        let n = for_candidates(&c);
        assert_eq!(n.len(), MAX_PER_RUN);
        assert_eq!(n[MAX_PER_RUN - 1].summary, "Atala: 5 more alerts");
        assert_eq!(n[MAX_PER_RUN - 1].alerts.len(), 5);
        assert_eq!(n[MAX_PER_RUN - 1].urgency, Urgency::Critical);
        let exact: Vec<_> = (1..=5).map(|i| alert(i, "low")).collect();
        let (c, _) = plan(&cfg(true, Severity::Low), &exact, &[], &[], &none, 0);
        assert_eq!(for_candidates(&c).len(), 5);
    }

    #[test]
    fn high_alerts_are_never_folded_behind_lower_ones() {
        let mut alerts: Vec<_> = (1..=6).map(|i| alert(i, "medium")).collect();
        alerts.push(alert(7, "high"));
        let (c, _) = plan(
            &cfg(true, Severity::Medium),
            &alerts,
            &[],
            &[],
            &HashMap::new(),
            0,
        );
        let n = for_candidates(&c);
        assert_eq!(n[0].summary, "Atala: high alert #7");
        assert_eq!(n[MAX_PER_RUN - 1].summary, "Atala: 3 more alerts");
    }

    #[test]
    fn high_alerts_notify_even_when_notifications_are_off() {
        let off = cfg(false, Severity::Medium);
        assert!(eligible(&off, "high"));
        assert!(!eligible(&off, "medium"));
        let none = HashMap::new();
        let alerts = [alert(1, "medium"), alert(2, "high")];
        let (c, _) = plan(&off, &alerts, &[], &[], &none, 0);
        assert_eq!(ids(&c), vec![(2, Reason::New)]);
        let never = Alerts {
            always_notify_high: false,
            ..off
        };
        assert!(!eligible(&never, "high"));
        assert!(plan(&never, &alerts, &[], &[], &none, 0).0.is_empty());
    }

    #[test]
    fn high_alerts_notify_again_when_their_count_grows() {
        let c = cfg(false, Severity::Medium);
        let state = |at, count, pending| NotifyState {
            notified_at: at,
            notified_count: count,
            pending,
        };
        let mut states = HashMap::new();
        states.insert(1, state(1_000, 3, false));
        let grown = [counted(1, "high", 5)];
        // Within the interval: not yet.
        assert!(
            plan(&c, &[], &grown, &[], &states, 1_000 + 3_599)
                .0
                .is_empty()
        );
        let (due, _) = plan(&c, &[], &grown, &[], &states, 1_000 + 3_600);
        assert_eq!(ids(&due), vec![(1, Reason::Again)]);
        assert_eq!(
            for_candidates(&due)[0].summary,
            "Atala: high alert #1 again (5 matches)"
        );
        // Same count: nothing new to say.
        assert!(
            plan(&c, &[], &[counted(1, "high", 3)], &[], &states, 99_999)
                .0
                .is_empty()
        );
        // Never notified (older than the state table): due now.
        assert_eq!(
            ids(&plan(&c, &[], &[counted(2, "high", 1)], &[], &states, 0).0).len(),
            1
        );
        // Medium alerts and a zero interval never repeat.
        assert!(
            plan(&c, &[], &[counted(3, "medium", 9)], &[], &HashMap::new(), 0)
                .0
                .is_empty()
        );
        let off = Alerts {
            renotify_high_interval_s: 0,
            ..c.clone()
        };
        assert!(plan(&off, &[], &grown, &[], &states, 99_999).0.is_empty());
        // An owed alert is retried as delayed, with its current count.
        states.insert(1, state(1_000, 3, true));
        let (due, _) = plan(&c, &[], &grown, &[counted(1, "high", 3)], &states, 1_001);
        assert_eq!(ids(&due), vec![(1, Reason::Delayed)]);
        assert_eq!(due[0].alert.count, 5);
    }

    #[test]
    fn owed_alerts_no_longer_eligible_are_dropped() {
        let (c, dropped) = plan(
            &cfg(false, Severity::Medium),
            &[],
            &[],
            &[alert(4, "medium"), alert(5, "high")],
            &HashMap::new(),
            0,
        );
        assert_eq!(ids(&c), vec![(5, Reason::Delayed)]);
        assert_eq!(dropped, vec![4]);
    }

    #[test]
    fn failed_notifications_are_retried_next_run() {
        let tmp = crate::testutil::TempDir::new("notify-retry");
        let mut store = crate::notify_store::tests::store_with_alerts(
            &tmp,
            &[(1, "high", 1), (2, "high", 1), (3, "medium", 1)],
        );
        let c = cfg(false, Severity::Medium);
        let new = [
            counted(1, "high", 1),
            counted(2, "high", 1),
            counted(3, "medium", 1),
        ];

        // The bus accepts one notification, then fails.
        let r = after_run_with(&c, &mut store, &new, &[], 100, |n| {
            assert_eq!(n.len(), 2);
            Err((1, "bus gone".into()))
        })
        .unwrap();
        assert_eq!((r.eligible, r.new, r.sent), (2, 2, 1));
        assert_eq!(r.error.as_deref(), Some("bus gone"));

        // The next run retries the one that failed.
        let r = after_run_with(&c, &mut store, &[], &[], 200, |n| {
            assert_eq!(n.len(), 1);
            assert_eq!(n[0].summary, "Atala: high alert #2 (delayed)");
            Ok(1)
        })
        .unwrap();
        assert_eq!((r.delayed, r.sent, r.error), (1, 1, None));

        // Then nothing is owed.
        assert_eq!(
            after_run_with(&c, &mut store, &[], &[], 300, |_| panic!("nothing to send")),
            None
        );
    }

    #[test]
    fn nothing_enabled_or_eligible_sends_nothing() {
        let tmp = crate::testutil::TempDir::new("notify-off");
        let mut store = crate::notify_store::tests::store_with_alerts(&tmp, &[]);
        let off = Alerts {
            always_notify_high: false,
            ..Alerts::default()
        };
        assert!(!off.desktop_notifications);
        let panics = |_: &[Notification]| -> Result<usize, (usize, String)> { panic!("sent") };
        assert_eq!(
            after_run_with(&off, &mut store, &[alert(1, "high")], &[], 0, panics),
            None
        );
        let on = cfg(true, Severity::High);
        assert_eq!(
            after_run_with(&on, &mut store, &[alert(1, "medium")], &[], 0, panics),
            None
        );
    }

    #[test]
    fn defaults_notify_high_alerts_only() {
        let d = Alerts::default();
        assert!(!d.desktop_notifications);
        assert!(d.always_notify_high);
        assert_eq!(d.renotify_high_interval_s, 3_600);
    }
}
