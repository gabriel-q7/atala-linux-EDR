//! Optional desktop notifications for new alerts (FR-ALR-3, ADR 0010).
//!
//! Off by default (`alerts.desktop_notifications`). When on, each detection
//! run sends one notification per new alert at or above
//! `alerts.notify_min_severity` to `org.freedesktop.Notifications` on the
//! invoking user's session bus, at most [`MAX_PER_RUN`] per run. Failures are
//! reported in the run's output and never stop detection.
//!
//! A notification shows the alert id, severity, rule title and subject (a
//! path or an inventory key). Notification servers may keep a history.

pub mod dbus;

use std::path::PathBuf;

use crate::config::{Alerts, Severity};
use crate::detect_store::AlertSummary;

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
}

/// Result of notifying about one run's new alerts.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Report {
    /// New alerts at or above the minimum severity.
    pub eligible: usize,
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

/// Notifications for `alerts` (new alerts of one run) at or above `min`:
/// one per alert up to [`MAX_PER_RUN`], then one summary for the rest.
pub fn for_alerts(alerts: &[AlertSummary], min: Severity) -> Vec<Notification> {
    let eligible: Vec<&AlertSummary> = alerts
        .iter()
        .filter(|a| Severity::parse(&a.severity).is_some_and(|s| s >= min))
        .collect();
    let individual = if eligible.len() > MAX_PER_RUN {
        MAX_PER_RUN - 1
    } else {
        eligible.len()
    };
    let mut out: Vec<Notification> = eligible[..individual]
        .iter()
        .map(|a| Notification {
            summary: clean(&format!("Atala: {} alert #{}", a.severity, a.id)),
            body: format!("{}\n{}", clean(&a.title), clean(&a.subject)),
            urgency: if a.severity == "high" {
                Urgency::Critical
            } else {
                Urgency::Normal
            },
        })
        .collect();
    let rest = &eligible[individual..];
    if !rest.is_empty() {
        let high = rest.iter().any(|a| a.severity == "high");
        out.push(Notification {
            summary: format!("Atala: {} more new alerts", rest.len()),
            body: "Run 'atala alerts' to see them.".into(),
            urgency: if high {
                Urgency::Critical
            } else {
                Urgency::Normal
            },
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

/// Notify about the new alerts of one run, if enabled. `None` when
/// notifications are off or no new alert reaches the minimum severity.
pub fn new_alerts(cfg: &Alerts, new: &[AlertSummary]) -> Option<Report> {
    if !cfg.desktop_notifications {
        return None;
    }
    let eligible = new
        .iter()
        .filter(|a| Severity::parse(&a.severity).is_some_and(|s| s >= cfg.notify_min_severity))
        .count();
    if eligible == 0 {
        return None;
    }
    let list = for_alerts(new, cfg.notify_min_severity);
    let (sent, error) = match send(&list) {
        Ok(n) => (n, None),
        Err((n, e)) => (n, Some(e)),
    };
    Some(Report {
        eligible,
        notifications: list.len(),
        sent,
        error,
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

    #[test]
    fn selects_by_severity_and_caps_per_run() {
        let alerts = vec![alert(1, "low"), alert(2, "medium"), alert(3, "high")];
        let n = for_alerts(&alerts, Severity::Medium);
        assert_eq!(n.len(), 2);
        assert_eq!(n[0].summary, "Atala: medium alert #2");
        assert_eq!(n[0].urgency, Urgency::Normal);
        assert_eq!(n[1].urgency, Urgency::Critical);
        assert_eq!(n[1].body, "Title &lt;b&gt;\n/tmp/a?[2J");
        assert!(for_alerts(&alerts, Severity::High).len() == 1);

        let many: Vec<_> = (1..=9).map(|i| alert(i, "high")).collect();
        let n = for_alerts(&many, Severity::Info);
        assert_eq!(n.len(), MAX_PER_RUN);
        assert_eq!(n[MAX_PER_RUN - 1].summary, "Atala: 5 more new alerts");
        let exact: Vec<_> = (1..=5).map(|i| alert(i, "low")).collect();
        assert_eq!(for_alerts(&exact, Severity::Low).len(), 5);
    }

    #[test]
    fn disabled_or_nothing_eligible_sends_nothing() {
        let off = Alerts::default();
        assert!(!off.desktop_notifications);
        assert_eq!(new_alerts(&off, &[alert(1, "high")]), None);
        let on = Alerts {
            desktop_notifications: true,
            notify_min_severity: Severity::High,
        };
        assert_eq!(new_alerts(&on, &[alert(1, "medium")]), None);
    }
}
