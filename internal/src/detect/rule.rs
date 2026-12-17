//! The declarative rule format (ADR 0009).
//!
//! A rule file is TOML data: it cannot run code, read files, call commands
//! or reach the network. Two kinds exist:
//!
//! - `signal` rules match one fact (an event, a change or a baseline
//!   difference) with field conditions and give it a base score.
//! - `correlation` rules match two signals from other rules that occur
//!   within a time window, optionally sharing field values, and add a
//!   bonus.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::FactSource;
use super::glob::Glob;

/// Fields every fact has.
pub const COMMON_FIELDS: &[&str] = &["source", "subject"];

/// Fields of `event` facts (runtime events from the sensor).
pub const EVENT_FIELDS: &[&str] = &[
    "kind",
    "session",
    "pid",
    "ppid",
    "uid",
    "gid",
    "comm",
    "path",
    "name",
    "dir",
    "path_truncated",
    "path_raw",
    "path_unresolved",
    "path_inherited",
    "interpreter",
    "interpreter_name",
    "parent_path",
    "parent_name",
    "integrity",
    "package",
    "local_addr",
    "local_port",
    "remote_addr",
    "remote_port",
    "local_scope",
    "remote_scope",
];

/// Fields of `change` facts (persistence and integrity changes).
pub const CHANGE_FIELDS: &[&str] = &[
    "kind",
    "category",
    "path",
    "name",
    "dir",
    "changed",
    "reason",
    "type",
    "type_before",
    "link_target",
    "link_target_before",
    "mode",
    "mode_before",
    "owner",
    "owner_before",
    "owner_uid",
    "package",
    "package_before",
    "verdict",
    "verdict_before",
    "setid",
    "setid_before",
    "keys_added",
    "keys_removed",
    "package_activity",
];

/// Fields of `baseline` facts (latest inventory snapshot against the
/// baseline snapshot). Record fields depend on `inventory`.
pub const BASELINE_FIELDS: &[&str] = &[
    "kind",
    "inventory",
    "key",
    "changed",
    // users, groups
    "name",
    "uid",
    "gid",
    "home",
    "shell",
    "members",
    // services
    "scope",
    "unit",
    "unit_file_state",
    "load",
    "active",
    "sub",
    "path",
    // sockets
    "protocol",
    "local_address",
    "local_port",
    "remote_address",
    "remote_port",
    "state",
    "process",
    "pid",
    "local_scope",
    // packages
    "manager",
    "version",
    // files
    "status",
    "file_type",
    "is_symlink",
    "mode",
    "size",
];

pub fn fields_for(source: FactSource) -> &'static [&'static str] {
    match source {
        FactSource::Event => EVENT_FIELDS,
        FactSource::Change => CHANGE_FIELDS,
        FactSource::Baseline => BASELINE_FIELDS,
    }
}

pub(crate) fn known_field(source: FactSource, f: &str) -> bool {
    COMMON_FIELDS.contains(&f) || fields_for(source).contains(&f)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    Process,
    Network,
    Persistence,
    Filesystem,
    Integrity,
    Baseline,
    Monitoring,
    Correlation,
}

impl RuleCategory {
    pub const ALL: [RuleCategory; 8] = [
        RuleCategory::Process,
        RuleCategory::Network,
        RuleCategory::Persistence,
        RuleCategory::Filesystem,
        RuleCategory::Integrity,
        RuleCategory::Baseline,
        RuleCategory::Monitoring,
        RuleCategory::Correlation,
    ];

    pub fn name(self) -> &'static str {
        match self {
            RuleCategory::Process => "process",
            RuleCategory::Network => "network",
            RuleCategory::Persistence => "persistence",
            RuleCategory::Filesystem => "filesystem",
            RuleCategory::Integrity => "integrity",
            RuleCategory::Baseline => "baseline",
            RuleCategory::Monitoring => "monitoring",
            RuleCategory::Correlation => "correlation",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    #[default]
    Signal,
    Correlation,
}

/// One field condition: exactly one of `in`, `glob` or `present`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionSpec {
    pub field: String,
    #[serde(rename = "in")]
    pub values: Option<Vec<String>>,
    pub glob: Option<Vec<String>>,
    pub present: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchSpec {
    pub source: FactSource,
    /// Every condition must hold.
    #[serde(default)]
    pub all: Vec<ConditionSpec>,
    /// At least one condition must hold (ignored when empty).
    #[serde(default)]
    pub any: Vec<ConditionSpec>,
    /// No condition may hold.
    #[serde(default)]
    pub none: Vec<ConditionSpec>,
    /// Narrow exceptions: a fact is excluded when every condition of one
    /// group holds (unlike `none`, which excludes on any single condition).
    #[serde(default)]
    pub except: Vec<ExceptSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExceptSpec {
    /// Why this case is excluded (shown by `atala rules show`).
    pub reason: String,
    /// Every condition must hold for the exception to apply.
    pub all: Vec<ConditionSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequenceSpec {
    /// Two rule ids; a trailing `*` matches every rule id with that prefix.
    pub steps: Vec<String>,
    pub within_s: u32,
    /// The first step must not be later than the second.
    #[serde(default)]
    pub ordered: bool,
    /// Fields whose values must be present and equal in both signals.
    #[serde(default)]
    pub join: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoreSpec {
    /// Signal rules: score of a match.
    pub base: Option<u8>,
    /// Correlation rules: added to the higher of the two signal scores.
    pub bonus: Option<u8>,
    /// Added (zero or negative) when the package database changed since
    /// the previous reconciliation (`change` facts only).
    #[serde(default)]
    pub package_activity: i8,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestSignal {
    pub rule: String,
    pub time: u64,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

/// A synthetic fixture shipped with the rule.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTest {
    pub name: String,
    pub expect: bool,
    /// Signal rules: the fact's fields.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    /// Correlation rules: two signals.
    #[serde(default)]
    pub signals: Vec<TestSignal>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    pub id: String,
    pub title: String,
    pub category: RuleCategory,
    #[serde(default)]
    pub kind: RuleKind,
    pub description: String,
    pub rationale: String,
    pub false_positives: Vec<String>,
    /// MITRE ATT&CK technique ids, for reference only.
    #[serde(default)]
    pub attack: Vec<String>,
    #[serde(rename = "match")]
    pub matcher: Option<MatchSpec>,
    pub sequence: Option<SequenceSpec>,
    pub score: ScoreSpec,
    #[serde(default, rename = "test")]
    pub tests: Vec<RuleTest>,
}

/// Operation of a compiled condition.
#[derive(Debug, Clone)]
pub enum Op {
    In(Vec<String>),
    Glob(Vec<Glob>),
    Present(bool),
}

#[derive(Debug, Clone)]
pub struct Condition {
    pub field: String,
    pub op: Op,
}

impl Condition {
    pub fn holds(&self, value: Option<&str>) -> bool {
        match (&self.op, value) {
            (Op::Present(p), v) => v.is_some() == *p,
            (_, None) => false,
            (Op::In(list), Some(v)) => list.iter().any(|x| x == v),
            (Op::Glob(list), Some(v)) => list.iter().any(|g| g.matches(v)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Matcher {
    pub source: FactSource,
    pub all: Vec<Condition>,
    pub any: Vec<Condition>,
    pub none: Vec<Condition>,
    pub except: Vec<Exception>,
}

/// A conjunction of conditions that excludes a fact from a rule.
#[derive(Debug, Clone)]
pub struct Exception {
    pub reason: String,
    pub all: Vec<Condition>,
}

impl Exception {
    pub fn applies(&self, fact: &super::Fact) -> bool {
        self.all.iter().all(|c| c.holds(fact.get(&c.field)))
    }
}

#[derive(Debug, Clone)]
pub struct Sequence {
    pub steps: [String; 2],
    pub within_s: u64,
    pub ordered: bool,
    pub join: Vec<String>,
}

/// Whether a step pattern (`persistence.*` or an exact id) names `id`.
pub fn step_matches(pattern: &str, id: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => id.starts_with(prefix),
        None => pattern == id,
    }
}

/// Descriptive part of a rule, copied into every alert it raises.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleInfo {
    pub id: String,
    pub title: String,
    pub category: RuleCategory,
    pub kind: RuleKind,
    pub description: String,
    pub rationale: String,
    pub false_positives: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub info: RuleInfo,
    /// File it was loaded from (for messages).
    pub origin: String,
    pub matcher: Option<Matcher>,
    pub sequence: Option<Sequence>,
    /// Base score (signal) or bonus (correlation).
    pub score: u8,
    pub package_activity: i8,
    pub tests: Vec<RuleTest>,
}

/// Longest id, title and text fields.
const MAX_ID: usize = 96;
const MAX_TEXT: usize = 2000;
const MAX_LIST: usize = 64;
/// Largest correlation window: 7 days.
pub const MAX_WINDOW_S: u32 = 7 * 86_400;

fn valid_id(id: &str) -> bool {
    let mut parts = id.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let rest: Vec<&str> = parts.collect();
    id.len() <= MAX_ID
        && !first.is_empty()
        && first.bytes().all(|b| b.is_ascii_lowercase())
        && !rest.is_empty()
        && rest.iter().all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Expand a leading `~/` to the invoking user's home.
fn expand(pattern: &str, home: Option<&str>) -> Result<String, String> {
    match pattern.strip_prefix("~/") {
        Some(rest) => match home {
            Some(h) => Ok(format!("{}/{rest}", h.trim_end_matches('/'))),
            None => Err(format!(
                "glob '{pattern}' uses '~/' but no home directory is known"
            )),
        },
        None => Ok(pattern.to_owned()),
    }
}

fn compile_conditions(
    specs: &[ConditionSpec],
    source: FactSource,
    home: Option<&str>,
    errors: &mut Vec<String>,
) -> Vec<Condition> {
    let mut out = Vec::new();
    if specs.len() > MAX_LIST {
        errors.push(format!("at most {MAX_LIST} conditions per list"));
    }
    for c in specs {
        if !known_field(source, &c.field) {
            errors.push(format!(
                "unknown field '{}' for source '{}' (fields: {}, {})",
                c.field,
                source.name(),
                COMMON_FIELDS.join(", "),
                fields_for(source).join(", ")
            ));
            continue;
        }
        let ops = usize::from(c.values.is_some())
            + usize::from(c.glob.is_some())
            + usize::from(c.present.is_some());
        if ops != 1 {
            errors.push(format!(
                "condition on '{}' needs exactly one of 'in', 'glob' or 'present'",
                c.field
            ));
            continue;
        }
        let op = if let Some(v) = &c.values {
            if v.is_empty() || v.len() > MAX_LIST {
                errors.push(format!(
                    "'in' on '{}' needs 1 to {MAX_LIST} values",
                    c.field
                ));
                continue;
            }
            Op::In(v.clone())
        } else if let Some(g) = &c.glob {
            if g.is_empty() || g.len() > MAX_LIST {
                errors.push(format!(
                    "'glob' on '{}' needs 1 to {MAX_LIST} patterns",
                    c.field
                ));
                continue;
            }
            let mut globs = Vec::new();
            for p in g {
                match expand(p, home).and_then(|p| Glob::new(&p)) {
                    Ok(g) => globs.push(g),
                    Err(e) => errors.push(e),
                }
            }
            Op::Glob(globs)
        } else {
            Op::Present(c.present.unwrap_or(true))
        };
        out.push(Condition {
            field: c.field.clone(),
            op,
        });
    }
    out
}

fn text(errors: &mut Vec<String>, name: &str, v: &str, max: usize) {
    if v.trim().is_empty() {
        errors.push(format!("'{name}' must not be empty"));
    } else if v.len() > max {
        errors.push(format!("'{name}' is longer than {max} bytes"));
    }
}

/// Parse and validate a rule file. `home` expands `~/` in globs.
pub fn compile(origin: &str, toml_text: &str, home: Option<&str>) -> Result<Rule, String> {
    let f: RuleFile =
        toml::from_str(toml_text).map_err(|e| format!("{origin}: {}", e.message()))?;
    let mut e = Vec::new();
    if !valid_id(&f.id) {
        e.push(format!(
            "id '{}' must look like 'category.name' (lowercase letters, digits, '-')",
            f.id
        ));
    }
    if !f.id.starts_with(&format!("{}.", f.category.name())) {
        e.push(format!(
            "id '{}' must start with its category '{}.'",
            f.id,
            f.category.name()
        ));
    }
    text(&mut e, "title", &f.title, 120);
    text(&mut e, "description", &f.description, MAX_TEXT);
    text(&mut e, "rationale", &f.rationale, MAX_TEXT);
    if f.false_positives.is_empty() || f.false_positives.len() > MAX_LIST {
        e.push(format!(
            "'false_positives' needs 1 to {MAX_LIST} entries (say what is normal)"
        ));
    }
    for fp in &f.false_positives {
        text(&mut e, "false_positives entry", fp, MAX_TEXT);
    }
    if f.attack.len() > MAX_LIST || f.attack.iter().any(|a| !is_attack_id(a)) {
        e.push("'attack' entries must be ATT&CK technique ids such as T1543.002".into());
    }
    if f.score.package_activity > 0 || f.score.package_activity < -100 {
        e.push("score.package_activity must be between -100 and 0".into());
    }

    let mut matcher = None;
    let mut sequence = None;
    let score;
    match f.kind {
        RuleKind::Signal => {
            if f.category == RuleCategory::Correlation {
                e.push("category 'correlation' is only for kind = \"correlation\"".into());
            }
            if f.sequence.is_some() || f.score.bonus.is_some() {
                e.push(
                    "signal rules take [match] and score.base, not [sequence] or score.bonus"
                        .into(),
                );
            }
            score = match f.score.base {
                Some(b @ 1..=100) => b,
                _ => {
                    e.push("score.base must be between 1 and 100".into());
                    0
                }
            };
            match &f.matcher {
                None => e.push("signal rules need a [match] table".into()),
                Some(m) => {
                    if m.all.is_empty() && m.any.is_empty() {
                        e.push("[match] needs at least one 'all' or 'any' condition".into());
                    }
                    if f.score.package_activity != 0 && m.source != FactSource::Change {
                        e.push("score.package_activity applies to source = \"change\" only".into());
                    }
                    if m.except.len() > MAX_LIST {
                        e.push(format!("at most {MAX_LIST} 'except' groups"));
                    }
                    let mut except = Vec::new();
                    for (i, x) in m.except.iter().enumerate() {
                        text(&mut e, &format!("except[{i}].reason"), &x.reason, MAX_TEXT);
                        if x.all.len() < 2 {
                            // One condition is what `none` is for.
                            e.push(format!(
                                "except[{i}] needs at least two conditions (use 'none' for one)"
                            ));
                        }
                        except.push(Exception {
                            reason: x.reason.clone(),
                            all: compile_conditions(&x.all, m.source, home, &mut e),
                        });
                    }
                    matcher = Some(Matcher {
                        source: m.source,
                        all: compile_conditions(&m.all, m.source, home, &mut e),
                        any: compile_conditions(&m.any, m.source, home, &mut e),
                        none: compile_conditions(&m.none, m.source, home, &mut e),
                        except,
                    });
                }
            }
        }
        RuleKind::Correlation => {
            if f.category != RuleCategory::Correlation {
                e.push("correlation rules use category = \"correlation\"".into());
            }
            if f.matcher.is_some() || f.score.base.is_some() || f.score.package_activity != 0 {
                e.push("correlation rules take [sequence] and score.bonus only".into());
            }
            score = match f.score.bonus {
                Some(b @ 1..=100) => b,
                _ => {
                    e.push("score.bonus must be between 1 and 100".into());
                    0
                }
            };
            match &f.sequence {
                None => e.push("correlation rules need a [sequence] table".into()),
                Some(s) => {
                    if s.steps.len() != 2 {
                        e.push("sequence.steps must name exactly two rules".into());
                    }
                    for st in &s.steps {
                        let base = st.strip_suffix('*').unwrap_or(st);
                        if base.is_empty()
                            || base.contains('*')
                            || step_matches(st, &f.id)
                            || base.starts_with("correlation.")
                        {
                            e.push(format!(
                                "sequence step '{st}' must name signal rules (a trailing '*' is allowed)"
                            ));
                        }
                    }
                    if !(60..=MAX_WINDOW_S).contains(&s.within_s) {
                        e.push(format!(
                            "sequence.within_s must be between 60 and {MAX_WINDOW_S}"
                        ));
                    }
                    if s.join.len() > 8 || s.join.iter().any(|j| j.is_empty() || j.len() > 64) {
                        e.push("sequence.join takes at most 8 field names".into());
                    }
                    if s.steps.len() == 2 {
                        sequence = Some(Sequence {
                            steps: [s.steps[0].clone(), s.steps[1].clone()],
                            within_s: u64::from(s.within_s),
                            ordered: s.ordered,
                            join: s.join.clone(),
                        });
                    }
                }
            }
        }
    }
    for t in &f.tests {
        text(&mut e, "test name", &t.name, 200);
        match f.kind {
            RuleKind::Signal if !t.signals.is_empty() => {
                e.push(format!("test '{}': signal rule tests use 'fields'", t.name))
            }
            RuleKind::Correlation if t.signals.len() != 2 || !t.fields.is_empty() => {
                e.push(format!(
                    "test '{}': correlation rule tests need two 'signals'",
                    t.name
                ))
            }
            _ => {}
        }
    }
    if !e.is_empty() {
        return Err(format!("{origin}: {}", e.join("; ")));
    }
    Ok(Rule {
        info: RuleInfo {
            id: f.id,
            title: f.title,
            category: f.category,
            kind: f.kind,
            description: f.description.trim().to_owned(),
            rationale: f.rationale.trim().to_owned(),
            false_positives: f.false_positives,
            attack: f.attack,
        },
        origin: origin.to_owned(),
        matcher,
        sequence,
        score,
        package_activity: f.score.package_activity,
        tests: f.tests,
    })
}

/// ATT&CK Enterprise technique id: `T` and four digits, optionally `.`
/// and a three-digit sub-technique (`T1543`, `T1543.002`). The form only;
/// whether the id exists is checked against the ATT&CK release named in
/// docs/08-testing-strategy.md.
fn is_attack_id(id: &str) -> bool {
    let b = id.as_bytes();
    let digits = |r: &[u8]| r.iter().all(u8::is_ascii_digit);
    match b.len() {
        5 => b[0] == b'T' && digits(&b[1..5]),
        9 => b[0] == b'T' && digits(&b[1..5]) && b[5] == b'.' && digits(&b[6..9]),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
id = "process.exec-from-temp"
title = "Execution from a temporary directory"
category = "process"
description = "A program was executed from /tmp."
rationale = "Droppers stage payloads in world-writable directories."
false_positives = ["Build systems that run test binaries from /tmp"]
attack = ["T1059"]
[match]
source = "event"
all = [ { field = "kind", in = ["process_exec"] }, { field = "path", glob = ["/tmp/**", "~/tmp/**"] } ]
none = [ { field = "path", glob = ["/tmp/.mount_*/**"] } ]
[score]
base = 45
[[test]]
name = "binary in /tmp"
expect = true
fields = { source = "event", kind = "process_exec", path = "/tmp/x" }
"#;

    #[test]
    fn compiles_a_valid_rule_and_expands_home() {
        let r = compile("t.toml", GOOD, Some("/home/u")).unwrap();
        assert_eq!(r.info.id, "process.exec-from-temp");
        assert_eq!(r.score, 45);
        let m = r.matcher.unwrap();
        let Op::Glob(g) = &m.all[1].op else { panic!() };
        assert_eq!(g[1].as_str(), "/home/u/tmp/**");
        assert!(
            compile("t.toml", GOOD, None)
                .unwrap_err()
                .contains("no home")
        );
    }

    #[test]
    fn rejects_unknown_fields_keys_and_ops() {
        let bad = GOOD.replace("field = \"kind\"", "field = \"argv\"");
        assert!(
            compile("t", &bad, Some("/h"))
                .unwrap_err()
                .contains("unknown field 'argv'")
        );
        let bad = GOOD.replace("base = 45", "base = 45\nshell = \"rm -rf /\"");
        assert!(compile("t", &bad, Some("/h")).is_err());
        let bad = GOOD.replace(
            "{ field = \"kind\", in = [\"process_exec\"] }",
            "{ field = \"kind\", in = [\"process_exec\"], present = true }",
        );
        assert!(
            compile("t", &bad, Some("/h"))
                .unwrap_err()
                .contains("exactly one")
        );
        let bad = GOOD.replace("base = 45", "base = 0");
        assert!(compile("t", &bad, Some("/h")).is_err());
        let bad = GOOD.replace("id = \"process.", "id = \"network.");
        assert!(
            compile("t", &bad, Some("/h"))
                .unwrap_err()
                .contains("category")
        );
        let bad = GOOD.replace(
            "false_positives = [\"Build systems that run test binaries from /tmp\"]",
            "false_positives = []",
        );
        assert!(compile("t", &bad, Some("/h")).is_err());
    }

    #[test]
    fn attack_ids_must_be_technique_ids() {
        for ok in ["T1059", "T1543.002"] {
            assert!(is_attack_id(ok), "{ok}");
        }
        for bad in [
            "T1",
            "T1.2.3",
            "T15430",
            "T1543.02",
            "T1543.0021",
            "t1543",
            "TA0003",
            "T1543.",
            "",
        ] {
            assert!(!is_attack_id(bad), "{bad}");
        }
        let bad = GOOD.replace("attack = [\"T1059\"]", "attack = [\"T1059.4\"]");
        assert!(
            compile("t", &bad, Some("/h"))
                .unwrap_err()
                .contains("ATT&CK technique ids")
        );
    }

    const EXCEPT: &str = r#"
[[match.except]]
reason = "service manager"
all = [ { field = "ppid", in = ["1"] }, { field = "uid", in = ["0"] } ]
"#;

    fn exec_fact(pairs: &[(&str, &str)]) -> super::super::Fact {
        super::super::Fact {
            source: FactSource::Event,
            time: 0,
            subject: "/tmp/x".into(),
            reference: "event #1".into(),
            summary: String::new(),
            fields: pairs
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
        }
    }

    #[test]
    fn except_excludes_only_when_every_condition_holds() {
        // [[match.except]] must follow [match]'s keys but precede [score].
        let text = GOOD.replace("[score]", &format!("{EXCEPT}[score]"));
        let r = compile("t.toml", &text, Some("/home/u")).unwrap();
        let m = r.matcher.as_ref().unwrap();
        assert_eq!(m.except.len(), 1);
        assert_eq!(m.except[0].reason, "service manager");
        let base = [("kind", "process_exec"), ("path", "/tmp/x")];
        let with = |extra: &[(&'static str, &'static str)]| exec_fact(&[&base[..], extra].concat());
        assert!(!super::super::matches(
            &r,
            &with(&[("ppid", "1"), ("uid", "0")])
        ));
        assert!(super::super::matches(
            &r,
            &with(&[("ppid", "1"), ("uid", "1000")])
        ));
        assert!(super::super::matches(
            &r,
            &with(&[("ppid", "7"), ("uid", "0")])
        ));
        // A missing field fails its condition, so the exception does not apply.
        assert!(super::super::matches(&r, &with(&[("ppid", "1")])));
    }

    #[test]
    fn except_groups_are_validated() {
        let one = GOOD.replace(
            "[score]",
            "[[match.except]]\nreason = \"x\"\nall = [ { field = \"uid\", in = [\"0\"] } ]\n[score]",
        );
        let err = compile("t", &one, Some("/h")).unwrap_err();
        assert!(err.contains("at least two conditions"), "{err}");

        let unknown = GOOD.replace(
            "[score]",
            &format!("{}[score]", EXCEPT.replace("\"uid\"", "\"argv\"")),
        );
        let err = compile("t", &unknown, Some("/h")).unwrap_err();
        assert!(err.contains("unknown field 'argv'"), "{err}");

        let no_reason = GOOD.replace(
            "[score]",
            &format!(
                "{}[score]",
                EXCEPT.replace("reason = \"service manager\"\n", "")
            ),
        );
        assert!(compile("t", &no_reason, Some("/h")).is_err());

        let empty_reason = GOOD.replace(
            "[score]",
            &format!("{}[score]", EXCEPT.replace("service manager", " ")),
        );
        let err = compile("t", &empty_reason, Some("/h")).unwrap_err();
        assert!(err.contains("except[0].reason"), "{err}");
    }

    #[test]
    fn correlation_rules_are_validated() {
        let c = r#"
id = "correlation.a-then-b"
title = "A then B"
category = "correlation"
kind = "correlation"
description = "d"
rationale = "r"
false_positives = ["f"]
[sequence]
steps = ["process.exec-from-temp", "persistence.*"]
within_s = 3600
[score]
bonus = 25
"#;
        let r = compile("c", c, None).unwrap();
        let s = r.sequence.unwrap();
        assert!(step_matches(&s.steps[1], "persistence.autostart"));
        assert!(!step_matches(&s.steps[0], "process.exec-from-temp-2"));
        let bad = c.replace("\"persistence.*\"", "\"correlation.*\"");
        assert!(compile("c", &bad, None).is_err());
        let bad = c.replace("within_s = 3600", "within_s = 10");
        assert!(compile("c", &bad, None).is_err());
    }
}
