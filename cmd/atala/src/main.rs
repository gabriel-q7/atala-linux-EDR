//! `atala` command-line interface.
//!
//! Commands: `status`, `health`, `inventory` (Phase 1), `events` (Phase 2),
//! `reconcile`, `changes`, `integrity` (Phase 3), `config validate`,
//! `version`, `help`. Everything is read-only with respect to the system;
//! the only writes are Atala's own database in its state directory and the
//! collector's socket in its runtime directory.

mod cli;
mod commands;
mod detect_cmds;
mod diag_cmds;
mod inspect_cmds;
mod output;
mod watch_cmds;

use std::io::{IsTerminal, Write};
use std::process::ExitCode;

use atala_core::platform::HostPaths;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let outcome = match cli::parse(&args) {
        Ok(invocation) => {
            output::init_color(invocation.json);
            commands::run(&invocation, &HostPaths::live())
        }
        Err(message) => commands::Outcome {
            code: cli::exit::USAGE,
            stdout: String::new(),
            stderr: format!(
                "atala: {}\nRun 'atala help' for usage.\n",
                output::sanitize_lines(&message)
            ),
        },
    };

    // Write errors (e.g. a closed pipe) are not actionable for the user.
    if !outcome.stdout.is_empty() {
        let _ = std::io::stdout().write_all(outcome.stdout.as_bytes());
    }
    if !outcome.stderr.is_empty() {
        let mut stderr = std::io::stderr();
        let text = if output::color_wanted(stderr.is_terminal()) {
            colour_error_prefix(&outcome.stderr)
        } else {
            outcome.stderr
        };
        let _ = stderr.write_all(text.as_bytes());
    }
    ExitCode::from(outcome.code)
}

/// Make the `atala:` prefix of error lines bold red. The message itself is
/// already sanitized and stays unchanged.
fn colour_error_prefix(stderr: &str) -> String {
    stderr
        .split_inclusive('\n')
        .map(|l| match l.strip_prefix("atala:") {
            Some(rest) => format!("\x1b[1;31matala:\x1b[0m{rest}"),
            None => l.to_owned(),
        })
        .collect()
}
