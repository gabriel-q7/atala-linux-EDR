//! Argument handling for the `atala` CLI, kept free of I/O so it can be tested.

/// Exit codes of the `atala` CLI.
pub mod exit {
    pub const OK: u8 = 0;
    pub const USAGE: u8 = 2;
    pub const NOT_IMPLEMENTED: u8 = 3;
}

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PHASE: &str = "Phase 0: repository foundation";

/// Result of running a command: what to print and how to exit.
#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    pub code: u8,
    pub stdout: String,
    pub stderr: String,
}

impl Outcome {
    fn ok(stdout: String) -> Self {
        Self {
            code: exit::OK,
            stdout,
            stderr: String::new(),
        }
    }

    fn err(code: u8, stderr: String) -> Self {
        Self {
            code,
            stdout: String::new(),
            stderr,
        }
    }
}

/// Commands from the documented CLI direction that are not implemented yet,
/// with the roadmap phase expected to deliver them.
const PLANNED: &[(&str, &str, &str)] = &[
    ("health", "Phase 1", "Report health of Atala components"),
    (
        "inventory",
        "Phase 1",
        "Show the read-only system inventory",
    ),
    ("events", "Phase 2", "Inspect collected runtime events"),
    (
        "alerts",
        "Phase 4",
        "List alerts; `alerts show <id>` for detail",
    ),
    ("rules", "Phase 4", "List and inspect detection rules"),
    ("diagnostics", "Phase 5", "Collect local diagnostics"),
    (
        "config",
        "Phase 1",
        "Validate configuration (`config validate`)",
    ),
];

pub fn run(args: &[String]) -> Outcome {
    let Some(command) = args.first().map(String::as_str) else {
        return Outcome::ok(help_text());
    };
    let rest = &args[1..];

    match command {
        "help" | "-h" | "--help" => Outcome::ok(help_text()),
        "version" | "-V" | "--version" => no_extra_args(command, rest, version_text),
        "status" => no_extra_args(command, rest, status_text),
        other => match PLANNED.iter().find(|(name, _, _)| *name == other) {
            Some((name, phase, _)) => Outcome::err(
                exit::NOT_IMPLEMENTED,
                format!(
                    "atala {name}: not implemented yet (planned for {phase}).\n\
                     See docs/10-development-roadmap.md.\n"
                ),
            ),
            None => Outcome::err(
                exit::USAGE,
                format!("atala: unknown command '{other}'. Run 'atala help'.\n"),
            ),
        },
    }
}

fn no_extra_args(command: &str, rest: &[String], render: fn() -> String) -> Outcome {
    if rest.is_empty() {
        Outcome::ok(render())
    } else {
        Outcome::err(
            exit::USAGE,
            format!("atala {command}: unexpected argument '{}'.\n", rest[0]),
        )
    }
}

fn version_text() -> String {
    format!("atala {VERSION} ({PHASE})\n")
}

fn status_text() -> String {
    format!(
        "Atala Linux {VERSION} - {PHASE}\n\
         \n\
         Monitoring:        INACTIVE\n\
         Kernel sensor:     not implemented\n\
         Inventory:         not implemented\n\
         Detection engine:  not implemented\n\
         Storage:           not implemented\n\
         \n\
         No system activity is being observed. Atala currently provides\n\
         repository tooling only; it does not protect this system.\n"
    )
}

fn help_text() -> String {
    let mut text = format!(
        "atala {VERSION} - Lightweight Personal Endpoint Detection and Response for Linux\n\
         \n\
         Usage: atala <command>\n\
         \n\
         Implemented commands:\n\
         \x20 status       Show which Atala components are active\n\
         \x20 version      Show the version\n\
         \x20 help         Show this help\n\
         \n\
         Planned commands (not implemented):\n"
    );
    for (name, phase, summary) in PLANNED {
        text.push_str(&format!("  {name:<12} {summary} [{phase}]\n"));
    }
    text.push_str("\nAtala is read-only: it observes and reports, and never changes the system.\n");
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn no_arguments_prints_help() {
        let out = run(&[]);
        assert_eq!(out.code, exit::OK);
        assert!(out.stdout.contains("Usage: atala"));
    }

    #[test]
    fn version_reports_package_version() {
        for flag in ["version", "--version", "-V"] {
            let out = run(&args(&[flag]));
            assert_eq!(out.code, exit::OK);
            assert!(out.stdout.starts_with(&format!("atala {VERSION}")));
        }
    }

    #[test]
    fn status_states_monitoring_is_inactive() {
        let out = run(&args(&["status"]));
        assert_eq!(out.code, exit::OK);
        assert!(out.stdout.contains("Monitoring:        INACTIVE"));
        assert!(out.stdout.contains("does not protect this system"));
    }

    #[test]
    fn planned_commands_are_reported_as_not_implemented() {
        for (name, phase, _) in PLANNED {
            let out = run(&args(&[name]));
            assert_eq!(out.code, exit::NOT_IMPLEMENTED, "command {name}");
            assert!(out.stderr.contains(phase));
            assert!(out.stdout.is_empty());
        }
    }

    #[test]
    fn unknown_command_is_a_usage_error() {
        let out = run(&args(&["kill"]));
        assert_eq!(out.code, exit::USAGE);
        assert!(out.stderr.contains("unknown command 'kill'"));
    }

    #[test]
    fn extra_arguments_are_rejected() {
        let out = run(&args(&["status", "--all"]));
        assert_eq!(out.code, exit::USAGE);
    }

    #[test]
    fn help_lists_no_remediation_commands() {
        let help = help_text();
        for word in ["kill", "block", "quarantine", "remediate", "delete"] {
            assert!(!help.contains(word), "help mentions '{word}'");
        }
    }
}
