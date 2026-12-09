//! Argument parsing for the `atala` CLI, free of I/O so it can be tested.

use std::path::PathBuf;

use atala_core::config::Severity;
use atala_core::inventory::Source;
use atala_core::watch::Category;

/// Exit codes of the `atala` CLI.
pub mod exit {
    pub const OK: u8 = 0;
    pub const FAILURE: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const NOT_IMPLEMENTED: u8 = 3;
}

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PHASE: &str = "Phase 5: CLI and notifications";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Status,
    Health,
    /// Live collection of the given sources (all when empty).
    Inventory {
        sources: Vec<Source>,
    },
    /// Collect everything and store a snapshot.
    Snapshot {
        baseline: bool,
    },
    /// List stored snapshots.
    Snapshots,
    ConfigValidate,
    /// Write the documented example configuration to the per-user file
    /// (or `--config PATH`); `force` replaces an existing file.
    ConfigInit {
        force: bool,
    },
    /// Show where configuration is looked for and which file is used.
    ConfigPath,
    /// Show the effective configuration with every setting spelled out.
    ConfigShow,
    /// Show stored runtime events.
    Events {
        kinds: Vec<String>,
        pid: Option<u32>,
        limit: u32,
    },
    /// Run the unprivileged collector in the foreground.
    EventsCollect {
        sensor_uid: Option<u32>,
        duration: Option<u64>,
    },
    /// List sensor sessions and their drop counters.
    EventsSessions,
    /// Show one event with its process context and the alerts citing it.
    EventShow {
        id: i64,
    },
    /// Scan persistence locations and executables and record changes;
    /// repeatedly with `watch`.
    Reconcile {
        full: bool,
        watch: bool,
        interval: Option<u64>,
        duration: Option<u64>,
    },
    /// Show recorded persistence and integrity changes.
    Changes {
        categories: Vec<Category>,
        limit: u32,
    },
    /// Show the integrity state of executables from the last scan.
    Integrity {
        all: bool,
    },
    /// Evaluate detection rules on data recorded since the last run.
    Detect,
    /// List alerts.
    Alerts {
        min_severity: Option<Severity>,
        /// Rule id or prefix ending in `*`.
        rule: Option<String>,
        /// Only alerts with a match in the last this-many seconds.
        since_s: Option<u64>,
        limit: u32,
    },
    /// Show one alert with its explanation and evidence.
    AlertShow {
        id: i64,
    },
    /// List detection rules.
    RulesList,
    /// Show one rule.
    RuleShow {
        id: String,
    },
    /// Run the fixtures shipped with every rule.
    RulesTest,
    /// Stop evaluating a rule (recorded in Atala's database).
    RuleDisable {
        id: String,
        reason: Option<String>,
    },
    /// Undo `rules disable`.
    RuleEnable {
        id: String,
    },
    /// Show the desktop notification settings and whether a bus is there.
    Notifications,
    /// Send one test notification.
    NotificationsTest,
    /// Local troubleshooting report.
    Diagnostics,
    NotImplemented {
        name: &'static str,
        phase: &'static str,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub command: Command,
    pub json: bool,
    pub config: Option<PathBuf>,
}

/// Commands from the CLI direction that are not implemented yet.
/// Every command of the CLI direction is implemented; the mechanism stays
/// for commands of later phases.
pub const PLANNED: &[(&str, &str, &str)] = &[];

fn parse_severity(v: &str) -> Option<Severity> {
    Severity::parse(v)
}

/// `90`, `90s`, `30m`, `24h`, `7d` → seconds (1 second to 365 days).
fn parse_duration(v: &str) -> Option<u64> {
    let (num, unit) = match v.char_indices().last()? {
        (i, c) if c.is_ascii_alphabetic() => (&v[..i], c),
        _ => (v, 's'),
    };
    let n: u64 = num.parse().ok()?;
    let secs = n.checked_mul(match unit {
        's' => 1,
        'm' => 60,
        'h' => 3_600,
        'd' => 86_400,
        _ => return None,
    })?;
    (1..=365 * 86_400).contains(&secs).then_some(secs)
}

/// Rule ids are `category.name`: lowercase letters, digits, `-`, `.`, and a
/// trailing `*` where a prefix is allowed.
fn check_rule_id(id: &str, prefix_ok: bool) -> Result<String, String> {
    let body = if prefix_ok {
        id.strip_suffix('*').unwrap_or(id)
    } else {
        id
    };
    let valid = id.len() <= 96
        && body
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.' | '_'));
    if valid && !id.is_empty() {
        Ok(id.to_owned())
    } else {
        Err(format!(
            "invalid rule id '{}' (expected category.name{})",
            id.escape_default(),
            if prefix_ok {
                ", or a prefix ending in *"
            } else {
                ""
            }
        ))
    }
}

pub fn parse(args: &[String]) -> Result<Invocation, String> {
    let mut json = false;
    let mut config = None;
    let mut baseline = false;
    let mut words: Vec<&str> = Vec::new();
    // Options that take a value; validated per command below.
    let mut kinds: Vec<String> = Vec::new();
    let mut pid = None;
    let mut limit = None;
    let mut sensor_uid = None;
    let mut duration = None;
    let mut interval = None;
    let mut categories: Vec<Category> = Vec::new();
    let mut full = false;
    let mut watch = false;
    let mut all = false;
    let mut force = false;
    let mut severity = None;
    let mut rule = None;
    let mut since_s = None;
    let mut reason = None;
    let number = |flag: &str, v: Option<&String>| -> Result<u64, String> {
        v.ok_or_else(|| format!("{flag} requires a value"))?
            .parse::<u64>()
            .map_err(|_| format!("{flag} must be a non-negative integer"))
    };

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--baseline" => baseline = true,
            "--full" => full = true,
            "--watch" => watch = true,
            "--all" => all = true,
            "--force" => force = true,
            "--category" => {
                let c = it.next().ok_or("--category requires a value")?;
                let c = Category::parse(c).ok_or_else(|| {
                    format!(
                        "unknown category '{c}' (categories: {})",
                        Category::ALL.map(Category::name).join(", ")
                    )
                })?;
                if !categories.contains(&c) {
                    categories.push(c);
                }
            }
            "--severity" => {
                let v = it.next().ok_or("--severity requires a value")?;
                severity = Some(parse_severity(v).ok_or_else(|| {
                    format!("unknown severity '{v}' (severities: info, low, medium, high)")
                })?);
            }
            "--rule" => {
                let v = it.next().ok_or("--rule requires a value")?;
                rule = Some(check_rule_id(v, true)?);
            }
            "--since" => {
                let v = it.next().ok_or("--since requires a value")?;
                since_s = Some(parse_duration(v).ok_or_else(|| {
                    format!(
                        "--since must be a duration such as 90s, 30m, 24h or 7d, not '{}'",
                        v.escape_default()
                    )
                })?);
            }
            "--reason" => {
                let v = it.next().ok_or("--reason requires a value")?;
                if v.trim().is_empty() || v.len() > atala_core::rule_state::MAX_REASON_BYTES {
                    return Err(format!(
                        "--reason must be 1 to {} bytes",
                        atala_core::rule_state::MAX_REASON_BYTES
                    ));
                }
                reason = Some(v.clone());
            }
            "--interval" => {
                let n = number("--interval", it.next())?;
                if !(60..=86_400).contains(&n) {
                    return Err("--interval must be between 60 and 86400 seconds".into());
                }
                interval = Some(n);
            }
            "--kind" => {
                let k = it.next().ok_or("--kind requires a value")?;
                if !atala_core::event_kinds().contains(&k.as_str()) {
                    return Err(format!(
                        "unknown event kind '{k}' (kinds: {})",
                        atala_core::event_kinds().join(", ")
                    ));
                }
                if !kinds.contains(k) {
                    kinds.push(k.clone());
                }
            }
            "--pid" => {
                pid = Some(
                    u32::try_from(number("--pid", it.next())?).map_err(|_| "--pid is too large")?,
                )
            }
            "--limit" => {
                let n = number("--limit", it.next())?;
                if !(1..=100_000).contains(&n) {
                    return Err("--limit must be between 1 and 100000".into());
                }
                limit = Some(n as u32);
            }
            "--sensor-uid" => {
                sensor_uid = Some(
                    u32::try_from(number("--sensor-uid", it.next())?)
                        .map_err(|_| "--sensor-uid is too large")?,
                )
            }
            "--duration" => {
                let n = number("--duration", it.next())?;
                if n == 0 {
                    return Err("--duration must be at least 1 second".into());
                }
                duration = Some(n);
            }
            "--config" => {
                let value = it.next().ok_or("--config requires a path")?;
                config = Some(PathBuf::from(value));
            }
            a if a.starts_with("--config=") => {
                let value = &a["--config=".len()..];
                if value.is_empty() {
                    return Err("--config requires a path".into());
                }
                config = Some(PathBuf::from(value));
            }
            "-h" | "--help" | "-V" | "--version" => words.push(arg),
            a if a.starts_with('-') => return Err(format!("unknown option '{a}'")),
            a => words.push(a),
        }
    }

    // `--help` anywhere (`atala alerts --help`) or `atala help TOPIC` shows
    // the usage, whatever else is on the line.
    if words.iter().any(|w| matches!(*w, "-h" | "--help")) || words.first() == Some(&"help") {
        return Ok(Invocation {
            command: Command::Help,
            json: false,
            config: None,
        });
    }
    let command = match words.as_slice() {
        [] => Command::Help,
        ["version"] | ["-V"] | ["--version"] => Command::Version,
        ["status"] => Command::Status,
        ["health"] => Command::Health,
        ["inventory", "snapshot"] => Command::Snapshot { baseline },
        ["inventory", "snapshots"] => Command::Snapshots,
        ["inventory", rest @ ..] => {
            let mut sources = Vec::new();
            for name in rest {
                let s = Source::parse(name).ok_or_else(|| {
                    format!(
                        "unknown inventory source '{name}' (sources: {}; or 'snapshot', 'snapshots')",
                        Source::ALL.map(Source::name).join(", ")
                    )
                })?;
                if !sources.contains(&s) {
                    sources.push(s);
                }
            }
            Command::Inventory { sources }
        }
        ["config", "validate"] => Command::ConfigValidate,
        ["config", "init"] => Command::ConfigInit { force },
        ["config", "path"] => Command::ConfigPath,
        ["config", "show"] => Command::ConfigShow,
        ["events"] => Command::Events {
            kinds: kinds.clone(),
            pid,
            limit: limit.unwrap_or(0),
        },
        ["events", "collect"] => Command::EventsCollect {
            sensor_uid,
            duration,
        },
        ["events", "sessions"] => Command::EventsSessions,
        ["events", "show", id] => Command::EventShow {
            id: positive_id("event", id)?,
        },
        ["reconcile"] => Command::Reconcile {
            full,
            watch,
            interval,
            duration,
        },
        ["changes"] => Command::Changes {
            categories: categories.clone(),
            limit: limit.unwrap_or(0),
        },
        ["integrity"] => Command::Integrity { all },
        ["detect"] => Command::Detect,
        ["alerts"] => Command::Alerts {
            min_severity: severity,
            rule: rule.clone(),
            since_s,
            limit: limit.unwrap_or(0),
        },
        ["alerts", "show", id] => Command::AlertShow {
            id: positive_id("alert", id)?,
        },
        ["rules"] | ["rules", "list"] => Command::RulesList,
        ["rules", "show", id] => {
            if id.len() > 96 {
                return Err("rule id is too long".into());
            }
            Command::RuleShow {
                id: (*id).to_owned(),
            }
        }
        ["rules", "test"] => Command::RulesTest,
        ["rules", "disable", id] => Command::RuleDisable {
            id: check_rule_id(id, false)?,
            reason: reason.clone(),
        },
        ["rules", "enable", id] => Command::RuleEnable {
            id: check_rule_id(id, false)?,
        },
        ["notifications"] | ["notifications", "status"] => Command::Notifications,
        ["notifications", "test"] => Command::NotificationsTest,
        ["diagnostics"] => Command::Diagnostics,
        ["notifications", ..] => {
            return Err("usage: atala notifications [status] | notifications test".into());
        }
        ["alerts", ..] => {
            return Err(
                "usage: atala alerts [--severity LEVEL] [--rule ID] [--since DURATION] [--limit N] | alerts show ID"
                    .into(),
            );
        }
        ["rules", ..] => {
            return Err(
                "usage: atala rules [list] | rules show ID | rules test | rules disable ID [--reason TEXT] | rules enable ID"
                    .into(),
            );
        }
        ["events", ..] => {
            return Err(
                "usage: atala events [--kind KIND]... [--pid PID] [--limit N] | events show ID | events collect | events sessions"
                    .into(),
            );
        }
        ["config", ..] => {
            return Err(
                "usage: atala config validate | config init [--force] | config path | config show [--config PATH]"
                    .into(),
            );
        }
        [name, ..] => match PLANNED.iter().find(|(n, _, _)| n == name) {
            Some((n, phase, _)) => Command::NotImplemented { name: n, phase },
            None => return Err(format!("unknown command '{name}'")),
        },
    };

    let is_events = matches!(command, Command::Events { .. });
    let is_changes = matches!(command, Command::Changes { .. });
    let is_reconcile = matches!(command, Command::Reconcile { .. });
    let is_alerts = matches!(command, Command::Alerts { .. });
    if (!kinds.is_empty() || pid.is_some()) && !is_events {
        return Err("--kind and --pid are only valid with 'atala events'".into());
    }
    if limit.is_some() && !is_events && !is_changes && !is_alerts {
        return Err(
            "--limit is only valid with 'atala events', 'atala changes' and 'atala alerts'".into(),
        );
    }
    if severity.is_some() && !is_alerts {
        return Err("--severity is only valid with 'atala alerts'".into());
    }
    if (rule.is_some() || since_s.is_some()) && !is_alerts {
        return Err("--rule and --since are only valid with 'atala alerts'".into());
    }
    if reason.is_some() && !matches!(command, Command::RuleDisable { .. }) {
        return Err("--reason is only valid with 'atala rules disable'".into());
    }
    if !categories.is_empty() && !is_changes {
        return Err("--category is only valid with 'atala changes'".into());
    }
    if sensor_uid.is_some() && !matches!(command, Command::EventsCollect { .. }) {
        return Err("--sensor-uid is only valid with 'atala events collect'".into());
    }
    if duration.is_some()
        && !matches!(command, Command::EventsCollect { .. })
        && !(is_reconcile && watch)
    {
        return Err(
            "--duration is only valid with 'atala events collect' and 'atala reconcile --watch'"
                .into(),
        );
    }
    if (full || watch) && !is_reconcile {
        return Err("--full and --watch are only valid with 'atala reconcile'".into());
    }
    if interval.is_some() && !(is_reconcile && watch) {
        return Err("--interval is only valid with 'atala reconcile --watch'".into());
    }
    if all && !matches!(command, Command::Integrity { .. }) {
        return Err("--all is only valid with 'atala integrity'".into());
    }
    if force && !matches!(command, Command::ConfigInit { .. }) {
        return Err("--force is only valid with 'atala config init'".into());
    }
    if json && matches!(command, Command::ConfigInit { .. }) {
        return Err("--json is not supported by 'atala config init'".into());
    }
    if json && matches!(command, Command::EventsCollect { .. }) {
        return Err("--json is not supported by 'atala events collect'".into());
    }
    if json && is_reconcile && watch {
        return Err("--json is not supported by 'atala reconcile --watch'".into());
    }
    if baseline && !matches!(command, Command::Snapshot { .. }) {
        return Err("--baseline is only valid with 'atala inventory snapshot'".into());
    }
    if json
        && matches!(
            command,
            Command::Help | Command::Version | Command::NotImplemented { .. }
        )
    {
        return Err("--json is not supported by this command".into());
    }
    if config.is_some() && matches!(command, Command::Help | Command::Version) {
        return Err("--config is not used by this command".into());
    }
    Ok(Invocation {
        command,
        json,
        config,
    })
}

fn positive_id(what: &str, v: &str) -> Result<i64, String> {
    v.parse::<i64>().ok().filter(|n| *n > 0).ok_or_else(|| {
        format!(
            "{what} id must be a positive integer, not '{}'",
            v.escape_default()
        )
    })
}

pub fn help_text() -> String {
    let mut text = format!(
        "atala {VERSION} - Lightweight Personal Endpoint Detection and Response for Linux\n\
         \n\
         Usage: atala <command> [--json] [--config PATH]\n\
         \n\
         Commands:\n\
         \x20 status                       Show which Atala components are active\n\
         \x20 health                       Check which capabilities work on this host\n\
         \x20 inventory [SOURCE...]        Collect a read-only inventory now\n\
         \x20                              sources: {}\n\
         \x20 inventory snapshot [--baseline]\n\
         \x20                              Collect all sources and store a snapshot\n\
         \x20 inventory snapshots          List stored snapshots\n\
         \x20 events [--kind KIND]... [--pid PID] [--limit N]\n\
         \x20                              Show stored runtime events (newest last)\n\
         \x20                              kinds: {}\n\
         \x20 events collect [--sensor-uid UID] [--duration SECONDS]\n\
         \x20                              Receive events from atala-sensor (foreground)\n\
         \x20 events sessions              List sensor sessions and dropped-event counters\n\
         \x20 events show ID               Show one event, its process and the alerts citing it\n\
         \x20 reconcile [--full]           Scan persistence locations and executables now and\n\
         \x20                              record what changed since the last scan\n\
         \x20 reconcile --watch [--interval SECONDS] [--duration SECONDS]\n\
         \x20                              Reconcile periodically (foreground)\n\
         \x20 changes [--category CATEGORY]... [--limit N]\n\
         \x20                              Show recorded changes (newest last)\n\
         \x20                              categories: {}\n\
         \x20 integrity [--all]            Show executables that do not match the package\n\
         \x20                              database (all executables with --all)\n\
         \x20 detect                       Evaluate detection rules on events, changes and\n\
         \x20                              snapshots recorded since the last run\n\
         \x20 alerts [--severity LEVEL] [--rule ID] [--since DURATION] [--limit N]\n\
         \x20                              List alerts (newest first); LEVEL is the minimum\n\
         \x20                              severity: info, low, medium, high; ID may end in *;\n\
         \x20                              DURATION such as 30m, 24h, 7d\n\
         \x20 alerts show ID               Explain one alert: rule, evidence, score terms\n\
         \x20 rules [list]                 List detection rules\n\
         \x20 rules show ID                Show one rule: what it matches and why\n\
         \x20 rules test                   Run the test fixtures shipped with every rule\n\
         \x20 rules disable ID [--reason TEXT]\n\
         \x20                              Stop evaluating a rule (stored in Atala's database)\n\
         \x20 rules enable ID              Evaluate a rule disabled with 'rules disable' again\n\
         \x20 notifications [status]       Show desktop notification settings\n\
         \x20 notifications test           Send one test desktop notification\n\
         \x20 diagnostics                  Troubleshooting report to review before sharing\n\
         \x20 config validate              Validate the configuration file\n\
         \x20 config init [--force]        Write the documented example to the per-user file\n\
         \x20 config path                  Show where configuration is looked for\n\
         \x20 config show                  Show the effective configuration\n\
         \x20 version                      Show the version\n\
         \x20 help                         Show this help\n",
        Source::ALL.map(Source::name).join(", "),
        atala_core::event_kinds().join(", "),
        Category::ALL.map(Category::name).join(", ")
    );
    if !PLANNED.is_empty() {
        text.push_str("\nPlanned commands (not implemented):\n");
        for (name, phase, summary) in PLANNED {
            text.push_str(&format!("  {name:<28} {summary} [{phase}]\n"));
        }
    }
    text.push_str(
        "\nOptions:\n  --json         Machine-readable output\n  --config PATH  Use this configuration file\n\
         \nAtala is read-only: it observes and reports, and never changes the system.\n\
         Inventory runs on demand. Runtime events are recorded only while\n\
         'atala events collect' and atala-sensor are running. Persistence and\n\
         integrity changes are recorded by 'atala reconcile', which also runs\n\
         'atala detect'. Alerts are reports only.\n",
    );
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(list: &[&str]) -> Result<Invocation, String> {
        parse(&list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    fn cmd(list: &[&str]) -> Command {
        p(list).unwrap().command
    }

    #[test]
    fn basic_commands() {
        assert_eq!(cmd(&[]), Command::Help);
        assert_eq!(cmd(&["alerts", "--help"]), Command::Help);
        assert_eq!(cmd(&["rules", "disable", "-h"]), Command::Help);
        assert_eq!(cmd(&["help", "alerts"]), Command::Help);
        assert_eq!(cmd(&["events", "--json", "--help"]), Command::Help);
        assert_eq!(cmd(&["--version"]), Command::Version);
        assert_eq!(cmd(&["status"]), Command::Status);
        assert_eq!(cmd(&["health"]), Command::Health);
        assert_eq!(cmd(&["config", "validate"]), Command::ConfigValidate);
        assert_eq!(
            cmd(&["config", "init"]),
            Command::ConfigInit { force: false }
        );
        assert_eq!(
            cmd(&["config", "init", "--force"]),
            Command::ConfigInit { force: true }
        );
        assert_eq!(cmd(&["config", "path"]), Command::ConfigPath);
        assert_eq!(cmd(&["config", "show", "--json"]), Command::ConfigShow);
    }

    #[test]
    fn inventory_sources_are_parsed_and_deduplicated() {
        assert_eq!(cmd(&["inventory"]), Command::Inventory { sources: vec![] });
        assert_eq!(
            cmd(&["inventory", "users", "sockets", "users"]),
            Command::Inventory {
                sources: vec![Source::Users, Source::Sockets]
            }
        );
        assert!(
            p(&["inventory", "passwords"])
                .unwrap_err()
                .contains("unknown inventory source")
        );
    }

    #[test]
    fn snapshot_and_flags() {
        assert_eq!(
            cmd(&["inventory", "snapshot"]),
            Command::Snapshot { baseline: false }
        );
        let inv = p(&[
            "--json",
            "inventory",
            "snapshot",
            "--baseline",
            "--config",
            "/x.toml",
        ])
        .unwrap();
        assert_eq!(inv.command, Command::Snapshot { baseline: true });
        assert!(inv.json);
        assert_eq!(inv.config, Some(PathBuf::from("/x.toml")));
        assert_eq!(
            p(&["health", "--config=/y.toml"]).unwrap().config,
            Some(PathBuf::from("/y.toml"))
        );
    }

    #[test]
    fn invalid_usage_is_rejected() {
        assert!(p(&["health", "--baseline"]).is_err());
        assert!(p(&["version", "--json"]).is_err());
        assert!(p(&["status", "--all"]).is_err());
        assert!(p(&["--config"]).is_err());
        assert!(p(&["config"]).is_err());
        assert!(p(&["config", "show", "--force"]).is_err());
        assert!(p(&["config", "init", "--json"]).is_err());
        assert!(p(&["kill"]).unwrap_err().contains("unknown command 'kill'"));
    }

    #[test]
    fn events_commands_and_options() {
        assert_eq!(
            cmd(&[
                "events",
                "--kind",
                "process_exec",
                "--kind",
                "net_connect",
                "--limit",
                "5"
            ]),
            Command::Events {
                kinds: vec!["process_exec".into(), "net_connect".into()],
                pid: None,
                limit: 5
            }
        );
        assert_eq!(
            cmd(&[
                "events",
                "collect",
                "--sensor-uid",
                "1000",
                "--duration",
                "3"
            ]),
            Command::EventsCollect {
                sensor_uid: Some(1000),
                duration: Some(3)
            }
        );
        assert_eq!(
            cmd(&["events", "sessions", "--json"]),
            Command::EventsSessions
        );
        assert!(p(&["events", "--kind", "bogus"]).is_err());
        assert!(p(&["events", "--limit", "0"]).is_err());
        assert!(p(&["events", "--pid", "x"]).is_err());
        assert!(p(&["status", "--kind", "process_exec"]).is_err());
        assert!(p(&["events", "--duration", "5"]).is_err());
        assert!(p(&["events", "collect", "--json"]).is_err());
        assert!(p(&["events", "replay"]).is_err());
    }

    #[test]
    fn reconcile_changes_and_integrity() {
        assert_eq!(
            cmd(&["reconcile"]),
            Command::Reconcile {
                full: false,
                watch: false,
                interval: None,
                duration: None
            }
        );
        assert_eq!(
            cmd(&[
                "reconcile",
                "--watch",
                "--interval",
                "600",
                "--duration",
                "5",
                "--full"
            ]),
            Command::Reconcile {
                full: true,
                watch: true,
                interval: Some(600),
                duration: Some(5)
            }
        );
        assert_eq!(
            cmd(&[
                "changes",
                "--category",
                "cron",
                "--category",
                "ssh_keys",
                "--limit",
                "3"
            ]),
            Command::Changes {
                categories: vec![Category::Cron, Category::SshKeys],
                limit: 3
            }
        );
        assert_eq!(
            cmd(&["integrity", "--all", "--json"]),
            Command::Integrity { all: true }
        );
        assert!(
            p(&["reconcile", "--interval", "600"]).is_err(),
            "needs --watch"
        );
        assert!(
            p(&["reconcile", "--duration", "5"]).is_err(),
            "needs --watch"
        );
        assert!(p(&["reconcile", "--watch", "--interval", "5"]).is_err());
        assert!(p(&["reconcile", "--watch", "--json"]).is_err());
        assert!(p(&["changes", "--category", "kernel"]).is_err());
        assert!(p(&["events", "--category", "cron"]).is_err());
        assert!(p(&["status", "--full"]).is_err());
        assert!(p(&["changes", "--all"]).is_err());
    }

    #[test]
    fn planned_commands_are_recognized() {
        for (name, phase, _) in PLANNED {
            assert_eq!(cmd(&[name]), Command::NotImplemented { name, phase });
        }
    }

    #[test]
    fn detection_commands_and_flags() {
        assert_eq!(cmd(&["detect"]), Command::Detect);
        assert_eq!(
            cmd(&["alerts", "--severity", "medium", "--limit", "5"]),
            Command::Alerts {
                min_severity: Some(Severity::Medium),
                rule: None,
                since_s: None,
                limit: 5
            }
        );
        assert_eq!(cmd(&["alerts", "show", "7"]), Command::AlertShow { id: 7 });
        assert!(p(&["alerts", "show", "0"]).is_err());
        assert!(p(&["alerts", "show", "x"]).is_err());
        assert!(p(&["alerts", "--severity", "critical"]).is_err());
        assert!(p(&["events", "--severity", "low"]).is_err());
        assert_eq!(cmd(&["rules"]), Command::RulesList);
        assert_eq!(cmd(&["rules", "list"]), Command::RulesList);
        assert_eq!(cmd(&["rules", "test"]), Command::RulesTest);
        assert_eq!(
            cmd(&["rules", "show", "process.exec-from-temp"]),
            Command::RuleShow {
                id: "process.exec-from-temp".into()
            }
        );
        assert!(p(&["rules", "edit"]).is_err());
        assert!(p(&["detect", "--limit", "3"]).is_err());
    }

    #[test]
    fn phase5_commands_and_flags() {
        assert_eq!(
            cmd(&["events", "show", "12"]),
            Command::EventShow { id: 12 }
        );
        assert!(p(&["events", "show", "-1"]).is_err());
        assert_eq!(
            cmd(&["alerts", "--rule", "persistence.*", "--since", "24h"]),
            Command::Alerts {
                min_severity: None,
                rule: Some("persistence.*".into()),
                since_s: Some(86_400),
                limit: 0
            }
        );
        assert!(p(&["alerts", "--since", "0"]).is_err());
        assert!(p(&["alerts", "--since", "2w"]).is_err());
        assert!(p(&["alerts", "--since", "400d"]).is_err());
        assert!(p(&["alerts", "--rule", "Bad Rule"]).is_err());
        assert!(p(&["events", "--rule", "x.y"]).is_err());
        assert_eq!(
            cmd(&[
                "rules",
                "disable",
                "process.exec-from-temp",
                "--reason",
                "noisy"
            ]),
            Command::RuleDisable {
                id: "process.exec-from-temp".into(),
                reason: Some("noisy".into())
            }
        );
        assert!(p(&["rules", "disable", "process.*"]).is_err());
        assert!(p(&["rules", "disable", "x.y", "--reason", " "]).is_err());
        assert!(p(&["rules", "enable", "x.y", "--reason", "r"]).is_err());
        assert_eq!(
            cmd(&["rules", "enable", "x.y"]),
            Command::RuleEnable { id: "x.y".into() }
        );
        assert_eq!(cmd(&["notifications"]), Command::Notifications);
        assert_eq!(cmd(&["notifications", "status"]), Command::Notifications);
        assert_eq!(cmd(&["notifications", "test"]), Command::NotificationsTest);
        assert!(p(&["notifications", "send"]).is_err());
        assert_eq!(cmd(&["diagnostics"]), Command::Diagnostics);
        assert!(p(&["diagnostics", "--json"]).is_ok());
        assert_eq!(parse_duration("90"), Some(90));
        assert_eq!(parse_duration("30m"), Some(1_800));
        assert_eq!(parse_duration("7d"), Some(604_800));
        assert_eq!(parse_duration("h"), None);
        assert_eq!(parse_duration(""), None);
    }

    #[test]
    fn help_lists_no_remediation_commands() {
        let help = help_text();
        for word in ["kill", "block", "quarantine", "remediate", "delete"] {
            assert!(!help.contains(word), "help mentions '{word}'");
        }
    }
}
