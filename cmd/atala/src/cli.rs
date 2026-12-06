//! Argument parsing for the `atala` CLI, free of I/O so it can be tested.

use std::path::PathBuf;

use atala_core::inventory::Source;

/// Exit codes of the `atala` CLI.
pub mod exit {
    pub const OK: u8 = 0;
    pub const FAILURE: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const NOT_IMPLEMENTED: u8 = 3;
}

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PHASE: &str = "Phase 2: runtime event collection";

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
pub const PLANNED: &[(&str, &str, &str)] = &[
    (
        "alerts",
        "Phase 4",
        "List alerts; `alerts show <id>` for detail",
    ),
    ("rules", "Phase 4", "List and inspect detection rules"),
    ("diagnostics", "Phase 5", "Collect local diagnostics"),
];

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

    let command = match words.as_slice() {
        [] | ["help"] | ["-h"] | ["--help"] => Command::Help,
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
        ["events", ..] => {
            return Err(
                "usage: atala events [--kind KIND]... [--pid PID] [--limit N] | events collect | events sessions"
                    .into(),
            );
        }
        ["config", ..] => return Err("usage: atala config validate [--config PATH]".into()),
        [name, ..] => match PLANNED.iter().find(|(n, _, _)| n == name) {
            Some((n, phase, _)) => Command::NotImplemented { name: n, phase },
            None => return Err(format!("unknown command '{name}'")),
        },
    };

    let is_events = matches!(command, Command::Events { .. });
    if (!kinds.is_empty() || pid.is_some() || limit.is_some()) && !is_events {
        return Err("--kind, --pid and --limit are only valid with 'atala events'".into());
    }
    if (sensor_uid.is_some() || duration.is_some())
        && !matches!(command, Command::EventsCollect { .. })
    {
        return Err(
            "--sensor-uid and --duration are only valid with 'atala events collect'".into(),
        );
    }
    if json && matches!(command, Command::EventsCollect { .. }) {
        return Err("--json is not supported by 'atala events collect'".into());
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
         \x20 config validate              Validate the configuration file\n\
         \x20 version                      Show the version\n\
         \x20 help                         Show this help\n\
         \n\
         Planned commands (not implemented):\n",
        Source::ALL.map(Source::name).join(", "),
        atala_core::event_kinds().join(", ")
    );
    for (name, phase, summary) in PLANNED {
        text.push_str(&format!("  {name:<28} {summary} [{phase}]\n"));
    }
    text.push_str(
        "\nOptions:\n  --json         Machine-readable output\n  --config PATH  Use this configuration file\n\
         \nAtala is read-only: it observes and reports, and never changes the system.\n\
         Inventory runs on demand. Runtime events are recorded only while\n\
         'atala events collect' and atala-sensor are running.\n",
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
        assert_eq!(cmd(&["--version"]), Command::Version);
        assert_eq!(cmd(&["status"]), Command::Status);
        assert_eq!(cmd(&["health"]), Command::Health);
        assert_eq!(cmd(&["config", "validate"]), Command::ConfigValidate);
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
    fn planned_commands_are_recognized() {
        for (name, phase, _) in PLANNED {
            assert_eq!(cmd(&[name]), Command::NotImplemented { name, phase });
        }
    }

    #[test]
    fn help_lists_no_remediation_commands() {
        let help = help_text();
        for word in ["kill", "block", "quarantine", "remediate", "delete"] {
            assert!(!help.contains(word), "help mentions '{word}'");
        }
    }
}
