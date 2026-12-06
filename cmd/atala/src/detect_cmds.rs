//! `atala detect`, `atala alerts` and `atala rules` (Phase 4).

use std::path::Path;

use atala_core::config::{LoadedConfig, Severity};
use atala_core::detect::rule::{Op, Rule, RuleKind};
use atala_core::detect::run::{self, Outcome as RunOutcome};
use atala_core::detect::{self, Engine};
use atala_core::detect_store::{AlertFilter, AlertSummary};
use atala_core::platform::HostPaths;
use atala_core::storage::Store;
use serde::Serialize;

use crate::cli::exit;
use crate::commands::{Outcome, euid, open_store, to_json};
use crate::output::{Style, heading, paint, sanitize, severity, table};

fn engine(paths: &HostPaths, cfg: &LoadedConfig) -> Result<Engine, String> {
    detect::load_engine(paths, &cfg.config)
}

/// One detection run on an open store.
pub(crate) fn run_detection(
    paths: &HostPaths,
    cfg: &LoadedConfig,
    store: &mut Store,
) -> Result<(RunOutcome, Vec<AlertSummary>), String> {
    let engine = engine(paths, cfg)?;
    let o = run::run(store, &engine, &cfg.config).map_err(|e| e.to_string())?;
    let mut touched = Vec::new();
    for id in o
        .committed
        .new_alerts
        .iter()
        .chain(&o.committed.updated_alerts)
    {
        if let Ok(Some(a)) = store.get_alert(*id) {
            touched.push(a.summary);
        }
    }
    Ok((o, touched))
}

fn alerts_table(alerts: &[AlertSummary], new: &[i64]) -> String {
    let rows: Vec<Vec<String>> = alerts
        .iter()
        .map(|a| {
            vec![
                a.id.to_string(),
                a.last_seen.clone(),
                a.severity.clone(),
                a.score.to_string(),
                if new.is_empty() {
                    a.count.to_string()
                } else if new.contains(&a.id) {
                    "new".into()
                } else {
                    format!("+1 ({})", a.count)
                },
                a.rule_id.clone(),
                a.subject.clone(),
            ]
        })
        .collect();
    table(
        &[
            "ID",
            "LAST SEEN",
            "SEVERITY",
            "SCORE",
            if new.is_empty() { "COUNT" } else { "STATUS" },
            "RULE",
            "SUBJECT",
        ],
        &rows,
    )
}

/// Text summary of one run, also printed after `atala reconcile`.
pub(crate) fn render_run(o: &RunOutcome, touched: &[AlertSummary]) -> String {
    let r = &o.committed.run;
    let mut t = format!(
        "{} ({} s): {} rules, {} facts, {} signals",
        heading(&format!("Detection run #{}", r.id)),
        r.duration_s,
        r.rules,
        r.facts,
        r.signals
    );
    if r.suppressed > 0 {
        t.push_str(&format!(
            " ({} suppressed by detection.allow)",
            r.suppressed
        ));
    }
    let new_alerts = format!("{} new alerts", r.alerts_new);
    t.push_str(&format!(
        "; {}, {} updated\n",
        if r.alerts_new > 0 {
            paint(Style::BoldMagenta, &new_alerts)
        } else {
            new_alerts
        },
        r.alerts_updated
    ));
    for n in &r.notes {
        t.push_str(&format!(
            "{} {}\n",
            paint(Style::Yellow, "Note:"),
            sanitize(n)
        ));
    }
    if o.pruned_alerts > 0 {
        t.push_str(&format!(
            "Pruned {} alerts older than retention.alerts_days\n",
            o.pruned_alerts
        ));
    }
    if !touched.is_empty() {
        t.push('\n');
        t.push_str(&alerts_table(touched, &o.committed.new_alerts));
        t.push_str(&format!(
            "\n{}\n",
            paint(Style::Dim, "Explain an alert: atala alerts show ID")
        ));
    }
    t
}

#[derive(Serialize)]
struct DetectJson<'a> {
    run: &'a atala_core::detect_store::RunInfo,
    new_alerts: &'a [i64],
    updated_alerts: &'a [i64],
    alerts: &'a [AlertSummary],
    pruned_alerts: usize,
    events_pending: bool,
}

pub(crate) fn detect_json(o: &RunOutcome, touched: &[AlertSummary]) -> serde_json::Value {
    serde_json::to_value(DetectJson {
        run: &o.committed.run,
        new_alerts: &o.committed.new_alerts,
        updated_alerts: &o.committed.updated_alerts,
        alerts: touched,
        pruned_alerts: o.pruned_alerts,
        events_pending: o.events_pending,
    })
    .unwrap_or(serde_json::Value::Null)
}

pub fn detect_cmd(inv: &crate::cli::Invocation, paths: &HostPaths, cfg: &LoadedConfig) -> Outcome {
    if !cfg.config.detection.enabled {
        return Outcome::fail(
            exit::FAILURE,
            "detection is disabled (detection.enabled = false)",
        );
    }
    let mut store = match open_store(paths, cfg) {
        Ok(s) => s,
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    match run_detection(paths, cfg, &mut store) {
        Ok((o, touched)) if inv.json => to_json(&detect_json(&o, &touched)),
        Ok((o, touched)) => {
            let mut text = render_run(&o, &touched);
            if touched.is_empty() {
                text.push_str("No new alerts.\n");
            }
            Outcome::ok(text)
        }
        Err(e) => Outcome::fail(exit::FAILURE, e),
    }
}

fn read_store(paths: &HostPaths, cfg: &LoadedConfig) -> Result<Option<Store>, String> {
    let dir = cfg
        .config
        .state_dir(paths, euid())
        .ok_or("cannot determine a state directory")?;
    Store::open_read_only(&dir).map_err(|e| e.to_string())
}

pub fn alerts_cmd(
    inv: &crate::cli::Invocation,
    paths: &HostPaths,
    cfg: &LoadedConfig,
    min_severity: Option<Severity>,
    limit: u32,
) -> Outcome {
    let filter = AlertFilter {
        min_severity,
        limit,
    };
    let alerts = match read_store(paths, cfg) {
        Ok(None) => Vec::new(),
        Ok(Some(s)) => match s.list_alerts(&filter) {
            Ok(a) => a,
            Err(e) => return Outcome::fail(exit::FAILURE, e),
        },
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    if inv.json {
        return to_json(&alerts);
    }
    if alerts.is_empty() {
        return Outcome::ok(
            "No alerts. 'atala detect' (also run by 'atala reconcile') evaluates the rules on\n\
             recorded events, changes and snapshots.\n"
                .into(),
        );
    }
    let mut text = alerts_table(&alerts, &[]);
    text.push_str(
        "\nExplain an alert: atala alerts show ID. Alerts are reports: Atala never blocks,\n\
         deletes or repairs anything.\n",
    );
    Outcome::ok(text)
}

fn fields_line(fields: &std::collections::BTreeMap<String, String>) -> String {
    fields
        .iter()
        .map(|(k, v)| format!("{k}={}", sanitize(v)))
        .collect::<Vec<_>>()
        .join(" ")
}

fn wrap(text: &str, indent: &str) -> String {
    let mut out = String::new();
    let mut line = String::new();
    for w in text.split_whitespace() {
        if !line.is_empty() && line.len() + w.len() + 1 > 76 {
            out.push_str(indent);
            out.push_str(&line);
            out.push('\n');
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(w);
    }
    if !line.is_empty() {
        out.push_str(indent);
        out.push_str(&line);
        out.push('\n');
    }
    out
}

pub fn alert_show_cmd(
    inv: &crate::cli::Invocation,
    paths: &HostPaths,
    cfg: &LoadedConfig,
    id: i64,
) -> Outcome {
    let alert = match read_store(paths, cfg) {
        Ok(Some(s)) => match s.get_alert(id) {
            Ok(a) => a,
            Err(e) => return Outcome::fail(exit::FAILURE, e),
        },
        Ok(None) => None,
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    let Some(a) = alert else {
        return Outcome::fail(exit::FAILURE, format!("no alert #{id}"));
    };
    if inv.json {
        return to_json(&a);
    }
    let s = &a.summary;
    let r = &a.data.rule;
    let mut t = format!(
        "{}\n\n\
         {}    {} (score {} of 100)\n\
         {}        {} ({}{})\n\
         {}     {}\n\
         {}  {}\n\
         {}   {} ({} matches)\n\n",
        heading(&format!("Alert #{}: {}", s.id, sanitize(&s.title))),
        heading("Severity:"),
        severity(&s.severity),
        s.score,
        heading("Rule:"),
        r.id,
        r.category.name(),
        if r.attack.is_empty() {
            String::new()
        } else {
            format!(", ATT&CK {}", r.attack.join(" "))
        },
        heading("Subject:"),
        sanitize(&s.subject),
        heading("First seen:"),
        s.first_seen,
        heading("Last seen:"),
        s.last_seen,
        s.count
    );
    t.push_str(&format!("{}\n", heading("What happened:")));
    t.push_str(&wrap(&r.description, "  "));
    t.push_str(&format!("\n{}\n", heading("Why it matters:")));
    t.push_str(&wrap(&r.rationale, "  "));
    t.push_str(&format!("\n{}\n", heading("Score:")));
    for term in &a.data.terms {
        let value = format!("{:>+4}", term.value);
        let value = match term.value {
            v if v > 0 => paint(Style::Red, &value),
            v if v < 0 => paint(Style::Green, &value),
            _ => value,
        };
        t.push_str(&format!(
            "  {value}  {:<17} {}\n",
            term.name,
            sanitize(&term.reason)
        ));
    }
    t.push_str(&format!(
        "  {}  total (0 to 100), {}\n",
        heading(&format!("{:>4}", s.score)),
        severity(&s.severity)
    ));
    t.push_str(&format!("\n{}\n", heading("Evidence:")));
    for e in &a.data.evidence {
        t.push_str(&format!(
            "  {} {} {}\n    {}\n",
            paint(Style::Dim, &atala_core::time::rfc3339_utc(e.time)),
            paint(Style::Cyan, &e.reference),
            paint(Style::Dim, &format!("[{}]", e.rule_id)),
            sanitize(&e.summary)
        ));
        t.push_str(&wrap(&fields_line(&e.fields), "    "));
    }
    if a.data.evidence_omitted > 0 {
        t.push_str(&format!(
            "  ... {} more matches not kept (at most {} evidence items per alert)\n",
            a.data.evidence_omitted,
            atala_core::detect_store::MAX_EVIDENCE
        ));
    }
    t.push_str(&format!("\n{}\n", heading("Common benign causes:")));
    for fp in &r.false_positives {
        t.push_str(&wrap(&format!("- {fp}"), "  "));
    }
    t.push_str(&format!(
        "\n{}\n",
        paint(
            Style::Dim,
            "If this is expected, add a [[detection.allow]] entry (rule, subject, reason) to\n\
             the configuration; later matches are then scored 0 and raise no alert.\n\
             Atala only reports: it has not blocked, deleted or changed anything."
        )
    ));
    Outcome::ok(t)
}

fn rule_conditions(r: &Rule) -> String {
    let mut t = String::new();
    if let Some(m) = &r.matcher {
        t.push_str(&format!("  source = {}\n", m.source.name()));
        for (label, list) in [("all of", &m.all), ("any of", &m.any), ("none of", &m.none)] {
            if list.is_empty() {
                continue;
            }
            t.push_str(&format!("  {label}:\n"));
            for c in list {
                let op = match &c.op {
                    Op::In(v) => format!("in [{}]", v.join(", ")),
                    Op::Glob(g) => format!(
                        "glob [{}]",
                        g.iter().map(|g| g.as_str()).collect::<Vec<_>>().join(", ")
                    ),
                    Op::Present(p) => format!("present = {p}"),
                };
                t.push_str(&wrap(&format!("{} {op}", c.field), "    "));
            }
        }
    }
    if let Some(s) = &r.sequence {
        t.push_str(&format!(
            "  {} {} {} within {} s{}\n",
            s.steps[0],
            if s.ordered { "then" } else { "and" },
            s.steps[1],
            s.within_s,
            if s.join.is_empty() {
                String::new()
            } else {
                format!(", same {}", s.join.join(", "))
            }
        ));
    }
    t
}

#[derive(Serialize)]
struct RuleJson<'a> {
    #[serde(flatten)]
    info: &'a atala_core::detect::rule::RuleInfo,
    score: u8,
    package_activity: i8,
    origin: &'a str,
    tests: usize,
}

fn rule_json(r: &Rule) -> RuleJson<'_> {
    RuleJson {
        info: &r.info,
        score: r.score,
        package_activity: r.package_activity,
        origin: &r.origin,
        tests: r.tests.len(),
    }
}

pub fn rules_list_cmd(
    inv: &crate::cli::Invocation,
    paths: &HostPaths,
    cfg: &LoadedConfig,
) -> Outcome {
    let e = match engine(paths, cfg) {
        Ok(e) => e,
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    if inv.json {
        return to_json(&e.rules().iter().map(rule_json).collect::<Vec<_>>());
    }
    let rows: Vec<Vec<String>> = e
        .rules()
        .iter()
        .map(|r| {
            vec![
                r.info.id.clone(),
                match r.info.kind {
                    RuleKind::Signal => format!("{}", r.score),
                    RuleKind::Correlation => format!("+{}", r.score),
                },
                r.info.title.clone(),
            ]
        })
        .collect();
    let mut t = table(&["RULE", "SCORE", "TITLE"], &rows);
    let disabled = &cfg.config.detection.disabled_rules;
    t.push_str(&format!(
        "\n{} rules enabled{}. SCORE is the base score (+bonus for correlations);\n\
         severity: info < 25 <= low < 50 <= medium < 75 <= high. Details: atala rules show ID\n",
        e.rules().len(),
        if disabled.is_empty() {
            String::new()
        } else {
            format!(", disabled: {}", disabled.join(", "))
        }
    ));
    Outcome::ok(t)
}

pub fn rule_show_cmd(
    inv: &crate::cli::Invocation,
    paths: &HostPaths,
    cfg: &LoadedConfig,
    id: &str,
) -> Outcome {
    let e = match engine(paths, cfg) {
        Ok(e) => e,
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    let Some(r) = e.rule(id) else {
        let hint = if cfg.config.detection.disabled_rules.iter().any(|d| d == id) {
            " (it is listed in detection.disabled_rules)"
        } else {
            ""
        };
        return Outcome::fail(
            exit::FAILURE,
            format!("no enabled rule '{}'{hint}", sanitize(id)),
        );
    };
    if inv.json {
        return to_json(&rule_json(r));
    }
    let i = &r.info;
    let mut t = format!(
        "{}\n\nCategory: {}   Kind: {}   {}: {}{}\nFile:     {}\n",
        heading(&format!("{}: {}", i.id, i.title)),
        i.category.name(),
        match i.kind {
            RuleKind::Signal => "signal",
            RuleKind::Correlation => "correlation",
        },
        match i.kind {
            RuleKind::Signal => "Base score",
            RuleKind::Correlation => "Bonus",
        },
        r.score,
        if r.package_activity != 0 {
            format!(" ({} with package activity)", r.package_activity)
        } else {
            String::new()
        },
        r.origin
    );
    if !i.attack.is_empty() {
        t.push_str(&format!("ATT&CK:   {}\n", i.attack.join(" ")));
    }
    t.push_str(&format!("\n{}\n", heading("What it detects:")));
    t.push_str(&wrap(&i.description, "  "));
    t.push_str(&format!("\n{}\n", heading("Why it matters:")));
    t.push_str(&wrap(&i.rationale, "  "));
    t.push_str(&format!("\n{}\n", heading("Matches:")));
    t.push_str(&rule_conditions(r));
    t.push_str(&format!("\n{}\n", heading("Common benign causes:")));
    for fp in &i.false_positives {
        t.push_str(&wrap(&format!("- {fp}"), "  "));
    }
    t.push_str(&format!("\nTest fixtures: {}\n", r.tests.len()));
    Outcome::ok(t)
}

pub fn rules_test_cmd(
    inv: &crate::cli::Invocation,
    paths: &HostPaths,
    cfg: &LoadedConfig,
) -> Outcome {
    let e = match engine(paths, cfg) {
        Ok(e) => e,
        Err(e) => return Outcome::fail(exit::FAILURE, e),
    };
    let tests: usize = e.rules().iter().map(|r| r.tests.len()).sum();
    let failures: Vec<String> = e.rules().iter().flat_map(detect::run_rule_tests).collect();
    if inv.json {
        #[derive(Serialize)]
        struct J<'a> {
            rules: usize,
            tests: usize,
            failures: &'a [String],
        }
        let mut o = to_json(&J {
            rules: e.rules().len(),
            tests,
            failures: &failures,
        });
        if !failures.is_empty() {
            o.code = exit::FAILURE;
        }
        return o;
    }
    if failures.is_empty() {
        Outcome::ok(format!(
            "{} rules, {tests} fixtures: {} (synthetic fixtures only, not a detection rate)\n",
            e.rules().len(),
            paint(Style::Green, "all passed")
        ))
    } else {
        let mut o = Outcome::fail(
            exit::FAILURE,
            format!("{} of {tests} fixtures failed", failures.len()),
        );
        o.stdout = failures
            .iter()
            .map(|f| format!("{} {f}\n", paint(Style::Red, "FAIL")))
            .collect();
        o
    }
}

/// One line for `atala status`.
pub(crate) fn detection_summary(state_dir: Option<&Path>, cfg: Option<&LoadedConfig>) -> String {
    if cfg.is_some_and(|c| !c.config.detection.enabled) {
        return "disabled (detection.enabled = false)".into();
    }
    let store = state_dir.and_then(|d| Store::open_read_only(d).ok().flatten());
    let Some(store) = store else {
        return "no detection run yet ('atala detect')".into();
    };
    match store.last_detection_run() {
        Ok(Some(r)) => {
            let counts = store.alert_counts().unwrap_or_default();
            let total: u64 = counts.iter().map(|(_, n)| n).sum();
            let by = counts
                .iter()
                .map(|(s, n)| format!("{n} {s}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "last run #{} at {}; {total} alerts{}",
                r.id,
                r.started_at,
                if by.is_empty() {
                    String::new()
                } else {
                    format!(" ({by})")
                }
            )
        }
        Ok(None) => "no detection run yet ('atala detect')".into(),
        Err(e) => format!("error: {e}"),
    }
}
