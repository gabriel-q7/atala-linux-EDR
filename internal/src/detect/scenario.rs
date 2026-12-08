//! Benign scenarios for measuring false positives (Phase 6, ADR 0011).
//!
//! A scenario is the sequence of facts that ordinary activity on a desktop
//! produces: a package upgrade, a software build, a login. It is run
//! through the built-in rules the way `atala detect` runs stored data:
//! signal rules, scoring, then correlation. Every alert it produces is a
//! false positive by construction.
//!
//! Each scenario lists the alerts it is known to produce, with a reason.
//! The unit test fails when an unlisted alert appears or a listed one no
//! longer does, so the false-positive table in
//! `docs/07-detection-strategy.md` cannot silently go stale.
//!
//! Scenarios are written at the level of facts, the input of the rules.
//! They do not exercise the collector, reconciliation or the fact builders,
//! and they are synthetic: they measure the rules' behaviour on known
//! benign patterns, not a false-positive rate on real machines.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::{Engine, Fact, FactSource, Signal, rule, severity, severity_name};

/// Most facts in one scenario.
pub const MAX_FACTS: usize = 1000;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    pub description: String,
    /// Alerts this benign activity is known to raise.
    #[serde(default, rename = "known_alert")]
    pub known_alerts: Vec<KnownAlert>,
    #[serde(rename = "fact")]
    pub facts: Vec<FactSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownAlert {
    pub rule: String,
    pub subject: String,
    /// Why this benign activity matches the rule.
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactSpec {
    pub source: FactSource,
    /// Seconds from the start of the scenario.
    #[serde(default)]
    pub time: u64,
    /// Defaults to the `path` field.
    pub subject: Option<String>,
    pub fields: BTreeMap<String, String>,
}

/// One alert, after deduplication by rule and subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub rule: String,
    pub subject: String,
    pub score: u8,
}

#[derive(Debug, Clone, Default)]
pub struct Outcome {
    pub facts: usize,
    /// Signals with a score above zero.
    pub signals: usize,
    /// Signals reduced to zero (allowlist or package activity).
    pub suppressed: usize,
    pub alerts: Vec<Alert>,
}

/// Parse and validate a scenario file.
pub fn parse(origin: &str, text: &str) -> Result<Scenario, String> {
    let s: Scenario = toml::from_str(text).map_err(|e| format!("{origin}: {e}"))?;
    let mut errors = Vec::new();
    if s.name.trim().is_empty() || s.description.trim().is_empty() {
        errors.push("name and description must not be empty".to_owned());
    }
    if s.facts.is_empty() || s.facts.len() > MAX_FACTS {
        errors.push(format!("between 1 and {MAX_FACTS} facts are required"));
    }
    for (i, f) in s.facts.iter().enumerate() {
        for name in f.fields.keys() {
            if name == "source" || name == "subject" || !rule::known_field(f.source, name) {
                errors.push(format!(
                    "fact {i}: field '{name}' is not a {} field",
                    f.source.name()
                ));
            }
        }
    }
    for k in &s.known_alerts {
        if k.reason.trim().is_empty() {
            errors.push(format!("known alert {}: reason is empty", k.rule));
        }
    }
    if errors.is_empty() {
        Ok(s)
    } else {
        Err(format!("{origin}: {}", errors.join("; ")))
    }
}

/// Run a scenario through `engine`, as one detection run over all facts.
pub fn evaluate(engine: &Engine, s: &Scenario) -> Outcome {
    let mut signals: Vec<Signal> = Vec::new();
    for (i, spec) in s.facts.iter().enumerate() {
        let subject = spec
            .subject
            .clone()
            .or_else(|| spec.fields.get("path").cloned())
            .unwrap_or_default();
        let fact = Fact {
            source: spec.source,
            time: spec.time,
            subject,
            reference: format!("scenario fact {i}"),
            summary: String::new(),
            fields: spec.fields.clone(),
        };
        signals.extend(engine.evaluate(&fact));
    }
    let mut detections: Vec<_> = signals.iter().filter_map(|s| engine.detection(s)).collect();
    detections.extend(engine.correlate(&signals, &[]).0);
    let mut alerts: Vec<Alert> = Vec::new();
    for d in detections {
        match alerts
            .iter_mut()
            .find(|a| a.rule == d.rule.id && a.subject == d.subject)
        {
            Some(a) => a.score = a.score.max(d.score),
            None => alerts.push(Alert {
                rule: d.rule.id.clone(),
                subject: d.subject.clone(),
                score: d.score,
            }),
        }
    }
    alerts.sort_by(|a, b| (&a.rule, &a.subject).cmp(&(&b.rule, &b.subject)));
    Outcome {
        facts: s.facts.len(),
        signals: signals.iter().filter(|s| !s.suppressed()).count(),
        suppressed: signals.iter().filter(|s| s.suppressed()).count(),
        alerts,
    }
}

/// Differences between the alerts raised and the known ones.
pub fn check(s: &Scenario, o: &Outcome) -> Vec<String> {
    let mut out = Vec::new();
    for a in &o.alerts {
        if !s
            .known_alerts
            .iter()
            .any(|k| k.rule == a.rule && k.subject == a.subject)
        {
            out.push(format!(
                "{}: unexpected alert {} on {} (score {})",
                s.name, a.rule, a.subject, a.score
            ));
        }
    }
    for k in &s.known_alerts {
        if !o
            .alerts
            .iter()
            .any(|a| k.rule == a.rule && k.subject == a.subject)
        {
            out.push(format!(
                "{}: known alert {} on {} was not raised",
                s.name, k.rule, k.subject
            ));
        }
    }
    out
}

/// One Markdown table row per alert, or one row saying there were none.
pub fn report_rows(s: &Scenario, o: &Outcome) -> Vec<String> {
    if o.alerts.is_empty() {
        return vec![format!("| {} | {} | — | — | — |", s.name, o.facts)];
    }
    o.alerts
        .iter()
        .map(|a| {
            format!(
                "| {} | {} | `{}` | {} | {} |",
                s.name,
                o.facts,
                a.rule,
                a.score,
                severity_name(severity(a.score))
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;
    use crate::detect::builtin;

    const HOME: &str = "/home/u";

    fn engine() -> Engine {
        Engine::new(
            builtin::load(Some(HOME)).unwrap(),
            &config::Detection::default(),
            Some(HOME),
        )
        .unwrap()
    }

    fn corpus() -> Vec<(String, Scenario)> {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/scenarios/benign");
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .collect();
        files.sort();
        files
            .into_iter()
            .map(|p| {
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                let text = std::fs::read_to_string(&p).unwrap();
                let s = parse(&name, &text).unwrap_or_else(|e| panic!("{e}"));
                (name, s)
            })
            .collect()
    }

    /// The benign corpus raises exactly the documented alerts. Run with
    /// `--nocapture` to print the table for docs/07-detection-strategy.md.
    #[test]
    fn benign_scenarios_raise_only_known_alerts() {
        let engine = engine();
        let corpus = corpus();
        assert!(
            corpus.len() >= 5,
            "the corpus has {} scenarios",
            corpus.len()
        );
        let mut failures = Vec::new();
        let mut rows = vec![
            "| Scenario | Facts | Alert | Score | Severity |".to_owned(),
            "|---|---:|---|---:|---|".to_owned(),
        ];
        let (mut facts, mut alerts) = (0, 0);
        for (_, s) in &corpus {
            let o = evaluate(&engine, s);
            facts += o.facts;
            alerts += o.alerts.len();
            failures.extend(check(s, &o));
            rows.extend(report_rows(s, &o));
        }
        eprintln!("{}", rows.join("\n"));
        eprintln!("{} scenarios, {facts} facts, {alerts} alerts", corpus.len());
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn unknown_fields_and_empty_reasons_are_rejected() {
        let bad_field = r#"
            name = "x"
            description = "y"
            [[fact]]
            source = "event"
            fields = { kind = "process_exec", cmdline = "rm -rf /" }
        "#;
        assert!(parse("t", bad_field).unwrap_err().contains("cmdline"));
        let no_reason = r#"
            name = "x"
            description = "y"
            [[known_alert]]
            rule = "process.exec-from-temp"
            subject = "/tmp/x"
            reason = " "
            [[fact]]
            source = "event"
            fields = { kind = "process_exec", path = "/tmp/x" }
        "#;
        assert!(parse("t", no_reason).unwrap_err().contains("reason"));
    }

    #[test]
    fn check_reports_missing_and_unexpected_alerts() {
        let s = parse(
            "t",
            r#"
            name = "s"
            description = "d"
            [[known_alert]]
            rule = "process.exec-from-memory"
            subject = "/memfd:x (deleted)"
            reason = "listed but not raised"
            [[fact]]
            source = "event"
            fields = { kind = "process_exec", path = "/tmp/build/a.out", name = "a.out" }
            "#,
        )
        .unwrap();
        let o = evaluate(&engine(), &s);
        let diff = check(&s, &o);
        assert_eq!(diff.len(), 2, "{diff:?}");
        assert!(diff[0].contains("unexpected alert process.exec-from-temp"));
        assert!(diff[1].contains("was not raised"));
    }
}
