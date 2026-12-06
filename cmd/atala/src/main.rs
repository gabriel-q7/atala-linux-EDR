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
mod output;
mod watch_cmds;

use std::io::Write;
use std::process::ExitCode;

use atala_core::platform::HostPaths;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let outcome = match cli::parse(&args) {
        Ok(invocation) => commands::run(&invocation, &HostPaths::live()),
        Err(message) => commands::Outcome {
            code: cli::exit::USAGE,
            stdout: String::new(),
            stderr: format!("atala: {message}\nRun 'atala help' for usage.\n"),
        },
    };

    // Write errors (e.g. a closed pipe) are not actionable for the user.
    if !outcome.stdout.is_empty() {
        let _ = std::io::stdout().write_all(outcome.stdout.as_bytes());
    }
    if !outcome.stderr.is_empty() {
        let _ = std::io::stderr().write_all(outcome.stderr.as_bytes());
    }
    ExitCode::from(outcome.code)
}
