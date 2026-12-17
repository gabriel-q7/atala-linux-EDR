//! Deterministic detection engine (Phase 4, ADR 0009).
//!
//! Data flow:
//!
//! 1. Stored data is turned into [`Fact`]s ([`facts`]): runtime events,
//!    persistence and integrity changes, and differences between the latest
//!    inventory snapshot and the baseline.
//! 2. Signal rules match single facts and produce [`Signal`]s with an
//!    explainable score: base, package-activity reduction, allowlist.
//! 3. Correlation rules pair signals from other rules within a time window.
//! 4. Each signal or correlation with a score above zero becomes a
//!    [`Detection`], which storage turns into a new or updated alert.
//!
//! Nothing here acts on the system: the output is data.

pub mod builtin;
pub mod facts;
pub mod glob;
pub mod rule;
pub mod run;
pub mod scenario;

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::config::{self, Severity};
use glob::Glob;
use rule::{Rule, RuleInfo, RuleKind, step_matches};

/// Built-in rules plus the configured allowlist and disabled rules. `~/`
/// in rules and allowlist entries is the invoking user's home.
///
/// `also_disabled` are rules disabled with `atala rules disable` (stored in
/// Atala's database). Ids that no built-in rule has are ignored there, so a
/// rule removed in a later version does not break detection; in the
/// configuration file they are an error.
pub fn load_engine(
    paths: &crate::platform::HostPaths,
    cfg: &config::Config,
    also_disabled: &[String],
) -> Result<Engine, String> {
    let rules = builtin_rules(paths)?;
    for id in &cfg.detection.disabled_rules {
        if !rules.iter().any(|r| &r.info.id == id) {
            return Err(format!("detection.disabled_rules: unknown rule '{id}'"));
        }
    }
    let mut detection = cfg.detection.clone();
    for id in also_disabled {
        if rules.iter().any(|r| &r.info.id == id) && !detection.disabled_rules.contains(id) {
            detection.disabled_rules.push(id.clone());
        }
    }
    let home = paths.home().map(|h| paths.host_display(h));
    Engine::new(rules, &detection, home.as_deref())
}

/// Every built-in rule, enabled or not, with `~/` resolved.
pub fn builtin_rules(paths: &crate::platform::HostPaths) -> Result<Vec<Rule>, String> {
    let home = paths.home().map(|h| paths.host_display(h));
    builtin::load(home.as_deref())
}

/// Where a fact comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FactSource {
    /// A runtime event recorded by `atala events collect`.
    Event,
    /// A change recorded by `atala reconcile`.
    Change,
    /// A difference between the latest inventory snapshot and the baseline.
    Baseline,
}

impl FactSource {
    pub fn name(self) -> &'static str {
        match self {
            FactSource::Event => "event",
            FactSource::Change => "change",
            FactSource::Baseline => "baseline",
        }
    }
}

/// One normalized observation that rules can match. Every value is a
/// string; absent values are absent, not empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fact {
    pub source: FactSource,
    /// Unix seconds: event time, reconciliation time or snapshot time.
    pub time: u64,
    /// What the fact is about: a path, or an inventory key.
    pub subject: String,
    /// Where the underlying record is stored, e.g. `event #12`.
    pub reference: String,
    /// One-line human description.
    pub summary: String,
    pub fields: BTreeMap<String, String>,
}

impl Fact {
    pub fn get(&self, field: &str) -> Option<&str> {
        match field {
            "source" => Some(self.source.name()),
            "subject" => Some(&self.subject),
            f => self.fields.get(f).map(String::as_str),
        }
    }
}

/// One contribution to a score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Term {
    pub name: String,
    pub value: i32,
    pub reason: String,
}

/// A fact matched by a signal rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signal {
    pub rule_id: String,
    pub time: u64,
    pub subject: String,
    pub score: u8,
    pub terms: Vec<Term>,
    pub fact: Fact,
}

impl Signal {
    pub fn suppressed(&self) -> bool {
        self.score == 0
    }
}

/// Evidence attached to an alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Rule whose match produced this evidence.
    pub rule_id: String,
    pub source: FactSource,
    pub reference: String,
    pub time: u64,
    pub summary: String,
    pub fields: BTreeMap<String, String>,
}

impl Evidence {
    fn of(s: &Signal) -> Evidence {
        Evidence {
            rule_id: s.rule_id.clone(),
            source: s.fact.source,
            reference: s.fact.reference.clone(),
            time: s.time,
            summary: s.fact.summary.clone(),
            fields: s.fact.fields.clone(),
        }
    }
}

/// Something that should become (or update) an alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    pub rule: RuleInfo,
    pub subject: String,
    pub time: u64,
    pub score: u8,
    pub terms: Vec<Term>,
    pub evidence: Vec<Evidence>,
}

/// Severity bands for a 0–100 score.
pub fn severity(score: u8) -> Severity {
    match score {
        0..=24 => Severity::Info,
        25..=49 => Severity::Low,
        50..=74 => Severity::Medium,
        _ => Severity::High,
    }
}

pub fn severity_name(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
    }
}

fn clamp(sum: i32) -> u8 {
    sum.clamp(0, 100) as u8
}

#[derive(Debug, Clone)]
struct Allow {
    rule: String,
    subject: Glob,
    reason: String,
}

/// Most correlation pairs produced per rule and run.
pub const MAX_PAIRS_PER_RULE: usize = 200;

/// Compiled rules plus the user's allowlist.
#[derive(Debug, Clone)]
pub struct Engine {
    rules: Vec<Rule>,
    allow: Vec<Allow>,
}

impl Engine {
    /// `rules` are all loaded rules; those in `detection.disabled_rules`
    /// are dropped here.
    pub fn new(
        rules: Vec<Rule>,
        cfg: &config::Detection,
        home: Option<&str>,
    ) -> Result<Engine, String> {
        let mut allow = Vec::new();
        for (i, a) in cfg.allow.iter().enumerate() {
            let pattern = match a.subject.strip_prefix("~/") {
                Some(rest) => match home {
                    Some(h) => format!("{}/{rest}", h.trim_end_matches('/')),
                    None => {
                        return Err(format!(
                            "detection.allow[{i}]: '~/' used but no home directory is known"
                        ));
                    }
                },
                None => a.subject.clone(),
            };
            allow.push(Allow {
                rule: a.rule.clone(),
                subject: Glob::new(&pattern).map_err(|e| format!("detection.allow[{i}]: {e}"))?,
                reason: a.reason.clone(),
            });
        }
        let rules = rules
            .into_iter()
            .filter(|r| !cfg.disabled_rules.contains(&r.info.id))
            .collect();
        Ok(Engine { rules, allow })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn rule(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.info.id == id)
    }

    /// Longest correlation window among enabled rules (seconds).
    pub fn max_window_s(&self) -> u64 {
        self.rules
            .iter()
            .filter_map(|r| r.sequence.as_ref().map(|s| s.within_s))
            .max()
            .unwrap_or(0)
    }

    /// Signals for every signal rule that matches `fact`, including
    /// suppressed ones (score 0).
    pub fn evaluate(&self, fact: &Fact) -> Vec<Signal> {
        self.rules
            .iter()
            .filter(|r| r.info.kind == RuleKind::Signal && matches(r, fact))
            .map(|r| self.score_signal(r, fact))
            .collect()
    }

    fn score_signal(&self, r: &Rule, fact: &Fact) -> Signal {
        let mut terms = vec![Term {
            name: "base".into(),
            value: i32::from(r.score),
            reason: format!("rule {}", r.info.id),
        }];
        if r.package_activity != 0 && fact.get("package_activity") == Some("true") {
            terms.push(Term {
                name: "package_activity".into(),
                value: i32::from(r.package_activity),
                reason: "the package database changed since the previous reconciliation".into(),
            });
        }
        let mut sum: i32 = terms.iter().map(|t| t.value).sum();
        if let Some(a) = self
            .allow
            .iter()
            .find(|a| step_matches(&a.rule, &r.info.id) && a.subject.matches(&fact.subject))
        {
            if sum > 0 {
                terms.push(Term {
                    name: "allowlist".into(),
                    value: -sum,
                    reason: format!("detection.allow '{}': {}", a.subject.as_str(), a.reason),
                });
                sum = 0;
            }
        }
        Signal {
            rule_id: r.info.id.clone(),
            time: fact.time,
            subject: fact.subject.clone(),
            score: clamp(sum),
            terms,
            fact: fact.clone(),
        }
    }

    /// Detection for one unsuppressed signal.
    pub fn detection(&self, s: &Signal) -> Option<Detection> {
        let r = self.rule(&s.rule_id)?;
        (!s.suppressed()).then(|| Detection {
            rule: r.info.clone(),
            subject: s.subject.clone(),
            time: s.time,
            score: s.score,
            terms: s.terms.clone(),
            evidence: vec![Evidence::of(s)],
        })
    }

    /// Correlations involving at least one signal from `new`; partners come
    /// from `new` or `prior`. Suppressed signals never correlate.
    /// The second value counts pairs dropped by [`MAX_PAIRS_PER_RULE`].
    pub fn correlate(&self, new: &[Signal], prior: &[Signal]) -> (Vec<Detection>, usize) {
        let mut out = Vec::new();
        let mut dropped = 0;
        for r in self
            .rules
            .iter()
            .filter(|r| r.info.kind == RuleKind::Correlation)
        {
            let (d, n) = correlate_rule(r, new, prior);
            out.extend(d);
            dropped += n;
        }
        (out, dropped)
    }
}

/// Whether a signal rule's conditions hold for `fact` (allowlist ignored).
pub fn matches(r: &Rule, fact: &Fact) -> bool {
    let Some(m) = &r.matcher else {
        return false;
    };
    m.source == fact.source
        && m.all.iter().all(|c| c.holds(fact.get(&c.field)))
        && (m.any.is_empty() || m.any.iter().any(|c| c.holds(fact.get(&c.field))))
        && !m.none.iter().any(|c| c.holds(fact.get(&c.field)))
        && !m.except.iter().any(|x| x.applies(fact))
}

fn signal_key(s: &Signal) -> (String, String) {
    (s.rule_id.clone(), s.fact.reference.clone())
}

fn same_signal(a: &Signal, b: &Signal) -> bool {
    a.rule_id == b.rule_id && a.fact.reference == b.fact.reference
}

/// Candidate partners for one step of a sequence: the signals matching the
/// step, grouped by their `join` values (a signal lacking one can never
/// join). Built once per rule and direction, so a burst of signals on one
/// step costs one pass instead of a pass per signal; the order of `all` is
/// kept within each group.
struct Partners<'a> {
    by_join: HashMap<Vec<&'a str>, Vec<&'a Signal>>,
}

impl<'a> Partners<'a> {
    fn new(step: &str, join: &[String], all: &[&'a Signal]) -> Self {
        let mut by_join: HashMap<Vec<&'a str>, Vec<&'a Signal>> = HashMap::new();
        for &s in all.iter().filter(|s| step_matches(step, &s.rule_id)) {
            if let Some(key) = join_key(join, s) {
                by_join.entry(key).or_default().push(s);
            }
        }
        Self { by_join }
    }

    fn of(&self, join: &[String], a: &'a Signal) -> &[&'a Signal] {
        join_key(join, a)
            .and_then(|k| self.by_join.get(&k))
            .map_or(&[], Vec::as_slice)
    }
}

fn join_key<'s>(join: &[String], s: &'s Signal) -> Option<Vec<&'s str>> {
    join.iter().map(|f| s.fact.get(f)).collect()
}

fn correlate_rule(r: &Rule, new: &[Signal], prior: &[Signal]) -> (Vec<Detection>, usize) {
    let Some(seq) = &r.sequence else {
        return (Vec::new(), 0);
    };
    let mut seen: HashSet<((String, String), (String, String))> = HashSet::new();
    let mut out = Vec::new();
    let mut dropped = 0;
    let all: Vec<&Signal> = new
        .iter()
        .chain(prior)
        .filter(|s| !s.suppressed())
        .collect();
    // partners[mine]: signals that can fill the other step.
    let partners = [
        Partners::new(&seq.steps[1], &seq.join, &all),
        Partners::new(&seq.steps[0], &seq.join, &all),
    ];
    for a in new.iter().filter(|s| !s.suppressed()) {
        for mine in [0usize, 1] {
            if !step_matches(&seq.steps[mine], &a.rule_id) {
                continue;
            }
            for &b in partners[mine].of(&seq.join, a) {
                if same_signal(a, b) {
                    continue;
                }
                let (first, second) = if mine == 0 { (a, b) } else { (b, a) };
                if first.time.abs_diff(second.time) > seq.within_s
                    || (seq.ordered && first.time > second.time)
                {
                    continue;
                }
                let mut joined = Vec::new();
                let ok = seq
                    .join
                    .iter()
                    .all(|f| match (first.fact.get(f), second.fact.get(f)) {
                        (Some(x), Some(y)) if x == y => {
                            joined.push(format!("{f}={x}"));
                            true
                        }
                        _ => false,
                    });
                if !ok || !seen.insert((signal_key(first), signal_key(second))) {
                    continue;
                }
                if out.len() >= MAX_PAIRS_PER_RULE {
                    dropped += 1;
                    continue;
                }
                let base = first.score.max(second.score);
                let higher = if first.score >= second.score {
                    first
                } else {
                    second
                };
                let mut terms = vec![
                    Term {
                        name: "base".into(),
                        value: i32::from(base),
                        reason: format!("higher signal score (rule {})", higher.rule_id),
                    },
                    Term {
                        name: "correlation".into(),
                        value: i32::from(r.score),
                        reason: format!(
                            "{} and {} within {} s{}",
                            first.rule_id,
                            second.rule_id,
                            seq.within_s,
                            if joined.is_empty() {
                                String::new()
                            } else {
                                format!(", same {}", joined.join(", "))
                            }
                        ),
                    },
                ];
                let sum = i32::from(base) + i32::from(r.score);
                if sum > 100 {
                    terms.push(Term {
                        name: "cap".into(),
                        value: 100 - sum,
                        reason: "scores are capped at 100".into(),
                    });
                }
                let subject = if joined.is_empty() {
                    format!("{} + {}", first.subject, second.subject)
                } else {
                    joined.join(", ")
                };
                out.push(Detection {
                    rule: r.info.clone(),
                    subject,
                    time: first.time.max(second.time),
                    score: clamp(sum),
                    terms,
                    evidence: vec![Evidence::of(first), Evidence::of(second)],
                });
            }
        }
    }
    (out, dropped)
}

/// Run a rule's shipped fixtures. Returns one message per failed test.
pub fn run_rule_tests(r: &Rule) -> Vec<String> {
    let mut failures = Vec::new();
    for t in &r.tests {
        let got = match r.info.kind {
            RuleKind::Signal => {
                let source = r
                    .matcher
                    .as_ref()
                    .map(|m| m.source)
                    .unwrap_or(FactSource::Event);
                let source = match t.fields.get("source").map(String::as_str) {
                    Some("event") => FactSource::Event,
                    Some("change") => FactSource::Change,
                    Some("baseline") => FactSource::Baseline,
                    _ => source,
                };
                let mut fields = t.fields.clone();
                fields.remove("source");
                let subject = fields
                    .remove("subject")
                    .or_else(|| fields.get("path").cloned())
                    .unwrap_or_default();
                let fact = Fact {
                    source,
                    time: 0,
                    subject,
                    reference: "test".into(),
                    summary: t.name.clone(),
                    fields,
                };
                matches(r, &fact)
            }
            RuleKind::Correlation => {
                let sig: Vec<Signal> = t
                    .signals
                    .iter()
                    .enumerate()
                    .map(|(i, s)| Signal {
                        rule_id: s.rule.clone(),
                        time: s.time,
                        subject: s.fields.get("path").cloned().unwrap_or_default(),
                        score: 50,
                        terms: Vec::new(),
                        fact: Fact {
                            source: FactSource::Event,
                            time: s.time,
                            subject: String::new(),
                            reference: format!("test signal {i}"),
                            summary: String::new(),
                            fields: s.fields.clone(),
                        },
                    })
                    .collect();
                if sig.len() == 2 {
                    !correlate_rule(r, &sig[..1], &sig[1..]).0.is_empty()
                } else {
                    false
                }
            }
        };
        if got != t.expect {
            failures.push(format!(
                "{}: test '{}' expected {} but got {}",
                r.info.id,
                t.name,
                if t.expect { "a match" } else { "no match" },
                if got { "a match" } else { "no match" }
            ));
        }
    }
    failures
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(cfg: &config::Detection) -> Engine {
        Engine::new(
            builtin::load(Some("/home/u")).unwrap(),
            cfg,
            Some("/home/u"),
        )
        .unwrap()
    }

    fn fact(source: FactSource, subject: &str, fields: &[(&str, &str)]) -> Fact {
        Fact {
            source,
            time: 1000,
            subject: subject.into(),
            reference: format!("{} {subject}", source.name()),
            summary: String::new(),
            fields: fields
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    fn exec(path: &str, time: u64) -> Fact {
        let mut f = fact(
            FactSource::Event,
            path,
            &[("kind", "process_exec"), ("path", path), ("uid", "1000")],
        );
        f.time = time;
        f.reference = format!("event {path} {time}");
        f
    }

    #[test]
    fn every_builtin_rule_passes_its_fixtures() {
        let rules = builtin::load(Some("/home/u")).unwrap();
        let failures: Vec<String> = rules.iter().flat_map(run_rule_tests).collect();
        assert!(failures.is_empty(), "{failures:#?}");
        for r in &rules {
            assert!(
                r.tests.iter().any(|t| t.expect) && r.tests.iter().any(|t| !t.expect),
                "{} needs a test that matches and one that must not",
                r.info.id
            );
        }
    }

    #[test]
    fn scores_are_explained_and_reduced_by_package_activity_and_allowlist() {
        let e = engine(&config::Detection::default());
        let mut f = fact(
            FactSource::Change,
            "/etc/systemd/system/x.service",
            &[
                ("category", "systemd_system"),
                ("kind", "added"),
                ("path", "/etc/systemd/system/x.service"),
                ("package_activity", "true"),
            ],
        );
        let s = e.evaluate(&f);
        assert_eq!(s.len(), 1);
        let s = &s[0];
        assert_eq!(s.rule_id, "persistence.system-systemd-unit");
        assert_eq!(s.terms.len(), 2);
        assert_eq!(
            i32::from(s.score),
            s.terms.iter().map(|t| t.value).sum::<i32>()
        );
        f.fields.insert("package_activity".into(), "false".into());
        let full = e.evaluate(&f)[0].score;
        assert!(full > s.score);

        let cfg = config::Detection {
            allow: vec![config::Allow {
                rule: "persistence.*".into(),
                subject: "/etc/systemd/system/x.*".into(),
                reason: "my own unit".into(),
            }],
            ..config::Detection::default()
        };
        let s = engine(&cfg).evaluate(&f).remove(0);
        assert!(s.suppressed());
        assert_eq!(s.terms.last().unwrap().name, "allowlist");
        assert!(engine(&cfg).detection(&s).is_none());
    }

    #[test]
    fn disabled_rules_do_not_match() {
        let cfg = config::Detection {
            disabled_rules: vec!["process.exec-from-temp".into()],
            ..config::Detection::default()
        };
        assert!(
            !engine(&config::Detection::default())
                .evaluate(&exec("/tmp/x", 1))
                .is_empty()
        );
        assert!(engine(&cfg).evaluate(&exec("/tmp/x", 1)).is_empty());
    }

    #[test]
    fn correlation_pairs_signals_within_the_window_once() {
        let e = engine(&config::Detection::default());
        let temp = e.evaluate(&exec("/tmp/dropper", 1000)).remove(0);
        let mut ch = fact(
            FactSource::Change,
            "/home/u/.config/autostart/x.desktop",
            &[
                ("category", "autostart"),
                ("kind", "added"),
                ("path", "/home/u/.config/autostart/x.desktop"),
            ],
        );
        ch.time = 1600;
        let persist = e.evaluate(&ch).remove(0);
        let (d, dropped) = e.correlate(&[temp.clone(), persist.clone()], &[]);
        assert_eq!(dropped, 0);
        let d: Vec<_> = d
            .into_iter()
            .filter(|d| d.rule.id == "correlation.temp-exec-then-persistence")
            .collect();
        assert_eq!(d.len(), 1, "{d:#?}");
        assert_eq!(d[0].evidence.len(), 2);
        assert!(d[0].score > temp.score.max(persist.score));
        // Prior signal as partner.
        let (d2, _) = e.correlate(std::slice::from_ref(&persist), std::slice::from_ref(&temp));
        assert!(
            d2.iter()
                .any(|d| d.rule.id == "correlation.temp-exec-then-persistence")
        );
        // Outside the window.
        let mut late = persist.clone();
        late.time = 1000 + 100_000;
        let (d3, _) = e.correlate(&[late], &[temp]);
        assert!(
            !d3.iter()
                .any(|d| d.rule.id == "correlation.temp-exec-then-persistence")
        );
    }

    #[test]
    fn severity_bands() {
        assert_eq!(severity(0), Severity::Info);
        assert_eq!(severity(24), Severity::Info);
        assert_eq!(severity(25), Severity::Low);
        assert_eq!(severity(50), Severity::Medium);
        assert_eq!(severity(75), Severity::High);
        assert_eq!(severity(100), Severity::High);
    }
}
