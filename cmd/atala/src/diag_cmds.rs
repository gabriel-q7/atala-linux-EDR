//! `atala diagnostics` and `atala notifications` (Phase 5, ADR 0010).
//!
//! Diagnostics is a local troubleshooting report meant to be read, and
//! shared only after review. It holds versions, settings, counts, run
//! times, drop counters and health checks. It never holds event contents,
//! alert subjects, file paths from inventories, allowlist subjects, command
//! lines, the hostname or user names, and every path under the user's home
//! is shown as `~`.

use atala_core::config::{self, LoadedConfig};
use atala_core::health;
use atala_core::notify;
use atala_core::platform::{self, HostPaths};
use atala_core::storage::Store;
use serde_json::{Map, Value, json};

use crate::cli::{PHASE, VERSION, exit};
use crate::commands::{Outcome, euid, to_json};
use crate::output::{Style, check_style, heading, paint, sanitize};

// --- notifications -----------------------------------------------------------

pub fn notifications_cmd(inv: &crate::cli::Invocation, cfg: &LoadedConfig) -> Outcome {
    let a = &cfg.config.alerts;
    let check = health::notifications_check(&cfg.config);
    let bus = notify::session_bus_address();
    if inv.json {
        return to_json(&json!({
            "enabled": a.desktop_notifications,
            "min_severity": a.notify_min_severity.name(),
            "always_notify_high": a.always_notify_high,
            "renotify_high_interval_s": a.renotify_high_interval_s,
            "max_per_run": notify::MAX_PER_RUN,
            "session_bus": bus.as_ref().map(|b| b.describe()).ok(),
            "session_bus_error": bus.as_ref().err(),
            "status": check.status,
            "detail": check.detail,
        }));
    }
    let mut t = format!(
        "{} {}\n",
        heading("Desktop notifications:"),
        if a.desktop_notifications {
            paint(Style::Green, "enabled")
        } else {
            paint(Style::Yellow, "disabled")
        }
    );
    t.push_str(&format!(
        "{} {} or higher, new alerts, at most {} per detection run\n",
        heading("Minimum severity:     "),
        crate::output::severity(a.notify_min_severity.name()),
        notify::MAX_PER_RUN
    ));
    t.push_str(&format!(
        "{} {}\n",
        heading("High alerts:          "),
        if a.always_notify_high {
            paint(Style::Green, "always notified, most severe first")
        } else {
            paint(Style::Yellow, "only when notifications are enabled")
        }
    ));
    t.push_str(&format!(
        "{} {}\n",
        heading("High alerts again:    "),
        if a.renotify_high_interval_s == 0 {
            "never".to_owned()
        } else {
            format!(
                "when their match count grows, at most every {} s",
                a.renotify_high_interval_s
            )
        }
    ));
    t.push_str(&format!(
        "{} {}\n",
        heading("Session bus:          "),
        match &bus {
            Ok(b) => sanitize(&b.describe()),
            Err(e) => paint(Style::Yellow, &sanitize(e)),
        }
    ));
    t.push_str(&format!(
        "{} configuration ({})\n",
        heading("Settings from:        "),
        cfg.source
    ));
    t.push_str(
        "\nNotifications go to org.freedesktop.Notifications on your session bus and show\n\
         the alert id, severity, rule title and subject (usually a path). Your desktop may\n\
         keep a notification history. A notification that fails is retried by the next\n\
         detection run. Turn them on for every severity with [alerts]\n\
         desktop_notifications = true; try them with 'atala notifications test'.\n",
    );
    Outcome::ok(t)
}

pub fn notifications_test_cmd(inv: &crate::cli::Invocation, cfg: &LoadedConfig) -> Outcome {
    let n = notify::Notification {
        summary: "Atala: test notification".into(),
        body: "Desktop notifications work. Atala only reports; it never changes the system.".into(),
        urgency: notify::Urgency::Normal,
        alerts: Vec::new(),
    };
    let result = notify::send(std::slice::from_ref(&n));
    let enabled = cfg.config.alerts.desktop_notifications;
    if inv.json {
        let mut o = to_json(&json!({
            "sent": result.is_ok(),
            "error": result.as_ref().err().map(|(_, e)| e),
            "enabled_for_alerts": enabled,
        }));
        if result.is_err() {
            o.code = exit::FAILURE;
        }
        return o;
    }
    match result {
        Ok(_) => {
            let mut t = format!(
                "{} Check your desktop for it.\n",
                paint(Style::Green, "Test notification sent.")
            );
            if !enabled {
                t.push_str(if cfg.config.alerts.always_notify_high {
                    "Only high alerts notify: set [alerts] desktop_notifications = true for the \
                     other severities.\n"
                } else {
                    "Alerts do not notify yet: set [alerts] desktop_notifications = true.\n"
                });
            }
            Outcome::ok(t)
        }
        Err((_, e)) => Outcome::fail(
            exit::FAILURE,
            format!("cannot send a desktop notification: {e}"),
        ),
    }
}

// --- diagnostics -------------------------------------------------------------

/// Replace every occurrence of `home` (followed by `/` or the end) with `~`
/// in all strings of `v`.
fn redact(v: &mut Value, home: &str) {
    match v {
        Value::String(s) => *s = redact_str(s, home),
        Value::Array(a) => a.iter_mut().for_each(|x| redact(x, home)),
        Value::Object(o) => o.values_mut().for_each(|x| redact(x, home)),
        _ => {}
    }
}

fn redact_str(s: &str, home: &str) -> String {
    let home = home.trim_end_matches('/');
    if home.len() < 2 {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(home) {
        let after = &rest[i + home.len()..];
        out.push_str(&rest[..i]);
        if after.is_empty() || after.starts_with('/') {
            out.push('~');
        } else {
            out.push_str(home);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

fn os_release(paths: &HostPaths) -> Value {
    let text = std::fs::read_to_string(paths.path("/etc/os-release"))
        .or_else(|_| std::fs::read_to_string(paths.path("/usr/lib/os-release")))
        .unwrap_or_default();
    let mut m = Map::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if matches!(k, "ID" | "ID_LIKE" | "VERSION_ID" | "PRETTY_NAME") {
                m.insert(
                    k.to_lowercase(),
                    Value::String(v.trim_matches('"').to_owned()),
                );
            }
        }
    }
    Value::Object(m)
}

fn storage_section(dir: Option<&std::path::Path>) -> Value {
    let Some(dir) = dir else {
        return json!({ "error": "cannot determine a state directory" });
    };
    let path = Store::db_path(dir);
    let store = match Store::open_read_only(dir) {
        Ok(Some(s)) => s,
        Ok(None) => return json!({ "database": path.display().to_string(), "exists": false }),
        Err(e) => return json!({ "database": path.display().to_string(), "error": e.to_string() }),
    };
    let tables: Map<String, Value> = store
        .table_counts()
        .unwrap_or_default()
        .into_iter()
        .map(|(t, n)| (t.to_owned(), json!(n)))
        .collect();
    let snapshots = store.list_snapshots().unwrap_or_default();
    let last_scan = store.last_scan().ok().flatten();
    let last_run = store.last_detection_run().ok().flatten();
    let sessions = store.list_sessions(5).unwrap_or_default();
    json!({
        "database": path.display().to_string(),
        "exists": true,
        "size_bytes": store.size_bytes().ok(),
        "schema_version": store.schema_version(),
        "supported_schema_version": atala_core::storage::SCHEMA_VERSION,
        "quick_check": store.quick_check().unwrap_or_else(|e| e.to_string()),
        "rows": tables,
        "newest_snapshot": snapshots.last().map(|s| json!({ "id": s.id, "created_at": s.created_at })),
        "baseline_snapshot": snapshots.iter().find(|s| s.is_baseline).map(|s| s.id),
        "last_reconciliation": last_scan.map(|s| json!({
            "id": s.id, "started_at": s.started_at, "duration_s": s.duration_s,
            "entries": s.entries, "changes": s.changes,
        })),
        "last_detection_run": last_run.map(|r| json!({
            "id": r.id, "started_at": r.started_at, "duration_s": r.duration_s,
            "facts": r.facts, "signals": r.signals, "alerts_new": r.alerts_new,
            "alerts_updated": r.alerts_updated, "notes": r.notes,
        })),
        "alerts_by_severity": store.alert_counts().unwrap_or_default()
            .into_iter().map(|(s, n)| (s, json!(n))).collect::<Map<_, _>>(),
        "sensor_sessions": sessions.iter().map(|s| json!({
            "id": s.id, "started_at": s.started_at, "ended_at": s.ended_at,
            "end_reason": s.end_reason, "sensor_version": s.sensor_version,
            "sources": s.sources, "counters": s.counters, "sensor": s.sensor,
        })).collect::<Vec<_>>(),
    })
}

fn detection_section(paths: &HostPaths, cfg: &config::Config) -> Value {
    let rules = match atala_core::detect::builtin_rules(paths) {
        Ok(r) => r,
        Err(e) => return json!({ "error": e }),
    };
    let stored = health::stored_disabled_rules(paths, cfg);
    let disabled_config = &cfg.detection.disabled_rules;
    let disabled_stored: Vec<&String> = stored
        .iter()
        .filter(|id| !disabled_config.contains(id) && rules.iter().any(|r| &r.info.id == *id))
        .collect();
    let tests: usize = rules.iter().map(|r| r.tests.len()).sum();
    let failures = rules
        .iter()
        .flat_map(atala_core::detect::run_rule_tests)
        .count();
    json!({
        "enabled": cfg.detection.enabled,
        "after_reconcile": cfg.detection.after_reconcile,
        "rules": rules.len(),
        "rules_enabled": rules
            .iter()
            .filter(|r| !disabled_config.contains(&r.info.id) && !stored.contains(&r.info.id))
            .count(),
        "disabled_by_config": disabled_config,
        "disabled_by_rules_disable": disabled_stored,
        "allowlist_entries": cfg.detection.allow.len(),
        "dedup_window_s": cfg.detection.dedup_window_s,
        "max_events_per_run": cfg.detection.max_events_per_run,
        "fixtures": { "tests": tests, "failures": failures },
    })
}

fn build_report(inv: &crate::cli::Invocation, paths: &HostPaths) -> Value {
    let loaded = config::load(inv.config.as_deref(), paths);
    let cfg = loaded
        .as_ref()
        .map(|c| c.config.clone())
        .unwrap_or_default();
    let state_dir = cfg.state_dir(paths, euid());
    let report = health::run(paths, &loaded);
    let uid = euid();
    json!({
        "schema": "atala.cli-diagnostics/v1",
        "generated_at": atala_core::time::rfc3339_utc(atala_core::time::now_unix()),
        "atala": {
            "version": VERSION,
            "phase": PHASE,
            "build": if cfg!(debug_assertions) { "debug" } else { "release" },
            "target": format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        },
        "host": {
            "kernel": platform::kernel_release(paths),
            "os": os_release(paths),
        },
        "user": {
            "euid": uid,
            "privileged": uid == Some(0),
        },
        "configuration": {
            "source": loaded.as_ref().map(|c| c.source.to_string()).ok(),
            "valid": loaded.is_ok(),
            // Not the full error: it quotes the configuration file.
            "error": loaded.as_ref().err().map(|e| format!(
                "{}; details: atala config validate", e.summary()
            )),
            "retention": cfg.retention,
            "alerts": cfg.alerts,
        },
        "storage": storage_section(state_dir.as_deref()),
        "detection": detection_section(paths, &cfg),
        "health": {
            "overall": report.overall,
            "checks": report.checks.iter().map(|c| json!({
                "name": c.name, "status": c.status,
                "detail": match (&loaded, c.name) {
                    (Err(e), "configuration") => e.summary(),
                    _ => c.detail.clone(),
                },
            })).collect::<Vec<_>>(),
        },
        "privacy": "No event contents, alert subjects, inventory records, allowlist subjects, \
                    command lines, hostname or user names. Paths under your home are shown as ~. \
                    Review before sharing.",
    })
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::Null => Some("-".into()),
        Value::Bool(b) => Some(if *b { "yes" } else { "no" }.into()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(sanitize(s)),
        Value::Object(o) if o.is_empty() => Some("-".into()),
        Value::Array(a) if a.iter().all(|x| !x.is_object() && !x.is_array()) => {
            Some(if a.is_empty() {
                "-".into()
            } else {
                a.iter().filter_map(scalar).collect::<Vec<_>>().join(", ")
            })
        }
        _ => None,
    }
}

/// Indented `key: value` text for a JSON value.
fn render(v: &Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                match scalar(x) {
                    Some(s) => {
                        let s = match (k.as_str(), x) {
                            ("status" | "overall", Value::String(st)) => {
                                check_style(st).map_or(s.clone(), |style| paint(style, &s))
                            }
                            _ => s,
                        };
                        out.push_str(&format!("{pad}{k}: {s}\n"));
                    }
                    None => {
                        out.push_str(&format!("{pad}{k}:\n"));
                        render(x, indent + 2, out);
                    }
                }
            }
        }
        Value::Array(a) => {
            for x in a {
                out.push_str(&format!("{pad}-\n"));
                render(x, indent + 2, out);
            }
        }
        x => out.push_str(&format!("{pad}{}\n", scalar(x).unwrap_or_default())),
    }
}

pub fn diagnostics_cmd(inv: &crate::cli::Invocation, paths: &HostPaths) -> Outcome {
    let mut report = build_report(inv, paths);
    if let Some(home) = paths.home() {
        redact(&mut report, &paths.host_display(home));
        redact(&mut report, &home.display().to_string());
        // A home reached through a link (/home -> /var/home on Fedora
        // Silverblue) appears in canonical form in some paths.
        if let Ok(canonical) = std::fs::canonicalize(home) {
            redact(&mut report, &paths.host_display(&canonical));
            redact(&mut report, &canonical.display().to_string());
        }
    }
    if inv.json {
        return to_json(&report);
    }
    let mut t = format!(
        "{} {}\n",
        heading("Atala diagnostics"),
        scalar(&report["generated_at"]).unwrap_or_default()
    );
    for key in [
        "atala",
        "host",
        "user",
        "configuration",
        "storage",
        "detection",
    ] {
        t.push_str(&format!("\n{}\n", heading(&format!("{key}:"))));
        render(&report[key], 2, &mut t);
    }
    let health = &report["health"];
    t.push_str(&format!(
        "\n{} {}\n",
        heading("health:"),
        scalar(&health["overall"])
            .map(|o| check_style(&o).map_or(o.clone(), |st| paint(st, &o)))
            .unwrap_or_default()
    ));
    let rows: Vec<Vec<String>> = health["checks"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|c| {
                    ["name", "status", "detail"]
                        .iter()
                        .map(|k| c[*k].as_str().unwrap_or("").to_owned())
                        .collect()
                })
                .collect()
        })
        .unwrap_or_default();
    for line in crate::output::table(&["CHECK", "STATUS", "DETAIL"], &rows).lines() {
        t.push_str(&format!("  {line}\n"));
    }
    t.push_str(&format!(
        "\n{}\n",
        paint(
            Style::Dim,
            "No event contents, alert subjects, inventory records, allowlist subjects, command\n\
             lines, hostname or user names are included; paths under your home are shown as ~.\n\
             Review before sharing. Machine-readable: atala diagnostics --json"
        )
    ));
    Outcome::ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_home_only_at_path_boundaries() {
        let h = "/home/ana";
        assert_eq!(redact_str("/home/ana/.config/x", h), "~/.config/x");
        assert_eq!(redact_str("/home/ana", h), "~");
        assert_eq!(redact_str("/home/anabel/x", h), "/home/anabel/x");
        assert_eq!(
            redact_str("a /home/ana/b and /home/ana/c", h),
            "a ~/b and ~/c"
        );
        assert_eq!(redact_str("/x", "/"), "/x");
        let mut v = json!({ "a": ["/home/ana/db", { "b": "/home/ana" }], "n": 1 });
        redact(&mut v, h);
        assert_eq!(v, json!({ "a": ["~/db", { "b": "~" }], "n": 1 }));
    }

    #[test]
    fn renders_nested_values() {
        let mut out = String::new();
        render(
            &json!({ "a": 1, "b": { "c": [1, 2], "d": null }, "e": [{ "f": true }] }),
            0,
            &mut out,
        );
        assert_eq!(out, "a: 1\nb:\n  c: 1, 2\n  d: -\ne:\n  -\n    f: yes\n");
    }
}
