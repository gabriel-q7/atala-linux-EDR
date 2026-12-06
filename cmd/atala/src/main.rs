//! `atala` command-line interface.
//!
//! Phase 0 scope: only `version`, `status` and `help` are implemented.
//! Every other command from the documented CLI direction is recognized and
//! reported as not implemented, with the roadmap phase that will deliver it.
//! No command performs any monitoring, privileged operation or system change.

mod cli;

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let outcome = cli::run(&args);

    // Write errors (e.g. a closed pipe) are not actionable for the user.
    if !outcome.stdout.is_empty() {
        let _ = std::io::stdout().write_all(outcome.stdout.as_bytes());
    }
    if !outcome.stderr.is_empty() {
        let _ = std::io::stderr().write_all(outcome.stderr.as_bytes());
    }
    ExitCode::from(outcome.code)
}
