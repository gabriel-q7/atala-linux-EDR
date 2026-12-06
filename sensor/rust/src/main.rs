//! `atala-sensor`: loads Atala's observation-only eBPF programs and forwards
//! normalized events to the unprivileged collector (`atala events collect`)
//! or, for tests, to standard output.
//!
//! The sensor stores nothing, evaluates no rules and opens no network
//! sockets. After attaching its programs and connecting to the collector it
//! drops to an unprivileged user (default `nobody`). When it exits the kernel
//! detaches the programs: nothing is pinned or left behind.

mod run;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atala_protocol::kernel::{self, KernelCapabilities, TracepointState};

mod bpf {
    include!(concat!(env!("OUT_DIR"), "/bpf_object.rs"));
}

const USAGE: &str = "\
atala-sensor: observation-only eBPF sensor for Atala Linux

USAGE:
    atala-sensor probe [--json]
    atala-sensor run --socket PATH --collector-uid UID [OPTIONS]
    atala-sensor run --stdout [OPTIONS]
    atala-sensor version | help

COMMANDS:
    probe      Report kernel capabilities. Reads files only; needs no privileges
               and loads nothing.
    run        Load and attach the eBPF programs (needs CAP_BPF + CAP_PERFMON or
               root) and forward events until stopped.

RUN OPTIONS:
    --socket PATH          Collector socket printed by `atala events collect`
    --collector-uid UID    Required with --socket: the collector's user ID; the
                           sensor refuses to send anything to another peer
    --stdout               Write messages as JSON lines to standard output
    --sources LIST         Comma-separated: process_exec,process_exit,network
                           (default: process_exec,process_exit)
    --ring-buffer-kib N    Kernel ring buffer size, power of two (default 1024)
    --queue N              User-space queue capacity (default 8192)
    --user NAME            Unprivileged user to switch to after setup
                           (default nobody; ignored when not running as root)
    --duration SECONDS     Stop after this many seconds (default: run until stopped)

EXIT CODES: 0 ok, 1 failure, 2 usage error, 4 unsupported kernel or build
";

const EXIT_FAILURE: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_UNSUPPORTED: u8 = 4;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("help" | "--help" | "-h") => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("version" | "--version") => {
            println!(
                "atala-sensor {} (eBPF object: {}, protocol {})",
                env!("CARGO_PKG_VERSION"),
                if bpf::object().is_some() {
                    "embedded"
                } else {
                    "not built"
                },
                atala_protocol::PROTOCOL_VERSION
            );
            ExitCode::SUCCESS
        }
        Some("probe") => probe(&args[1..]),
        Some("run") => match run::Options::parse(&args[1..]) {
            Ok(opts) => match run::run(&opts, bpf::object()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(run::RunError::Unsupported(m)) => {
                    eprintln!("atala-sensor: {m}");
                    ExitCode::from(EXIT_UNSUPPORTED)
                }
                Err(run::RunError::Failed(m)) => {
                    eprintln!("atala-sensor: {m}");
                    ExitCode::from(EXIT_FAILURE)
                }
            },
            Err(m) => {
                eprintln!("atala-sensor: {m}\n\n{USAGE}");
                ExitCode::from(EXIT_USAGE)
            }
        },
        Some(other) => {
            eprintln!("atala-sensor: unknown command '{other}'\n\n{USAGE}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn probe(args: &[String]) -> ExitCode {
    let json = match args {
        [] => false,
        [a] if a == "--json" => true,
        _ => {
            eprintln!("atala-sensor: usage: atala-sensor probe [--json]");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let caps = kernel::probe(Path::new("/"));
    let plan = probe_plan(&caps);
    if json {
        let report = serde_json::json!({
            "capabilities": caps,
            "plan": plan.as_ref().map(|p| serde_json::json!({
                "enabled": p.enabled,
                "disabled": p.disabled.iter()
                    .map(|(s, r)| serde_json::json!({"source": s, "reason": r}))
                    .collect::<Vec<_>>(),
                "config": p.config.to_vec(),
            })),
        });
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("atala-sensor: {e}");
                return ExitCode::from(EXIT_FAILURE);
            }
        }
    } else {
        print!("{}", render_probe(&caps, bpf::object().is_some()));
        match &plan {
            Some(p) => {
                println!("tracepoint offsets resolved for: {}", p.enabled.join(", "));
                for (source, reason) in &p.disabled {
                    println!("  {source} unavailable: {reason}");
                }
            }
            None => println!("tracepoint offsets: not checked (tracefs not readable)"),
        }
    }
    ExitCode::SUCCESS
}

/// Resolve tracepoint offsets for every source when tracefs is readable.
fn probe_plan(caps: &KernelCapabilities) -> Option<kernel::Plan> {
    let tracefs = caps.tracefs.clone()?;
    let all: Vec<String> = kernel::SOURCES
        .iter()
        .map(|(n, _)| (*n).to_owned())
        .collect();
    Some(kernel::plan(&kernel::LiveFormats(tracefs), &all))
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn render_probe(c: &KernelCapabilities, embedded: bool) -> String {
    let mut s = String::new();
    let tracefs = match (&c.tracefs, &c.tracefs_unreadable) {
        (Some(p), _) => p.display().to_string(),
        (None, Some(p)) => format!("{} (not readable by this process)", p.display()),
        (None, None) => "not found".into(),
    };
    s.push_str(&format!(
        "kernel:                    {} (supported: {})\n",
        c.kernel_release.as_deref().unwrap_or("unknown"),
        c.kernel_supported.map(yes_no).unwrap_or("unknown")
    ));
    s.push_str(&format!("btf (/sys/kernel/btf):     {}\n", yes_no(c.btf)));
    s.push_str(&format!("tracefs:                   {tracefs}\n"));
    s.push_str(&format!(
        "unprivileged_bpf_disabled: {}\n",
        c.unprivileged_bpf_disabled
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".into())
    ));
    s.push_str(&format!(
        "lockdown:                  {}\n",
        c.lockdown.as_deref().unwrap_or("unknown")
    ));
    s.push_str(&format!(
        "this process:              euid {}, CAP_BPF {}, CAP_PERFMON {}, CAP_SYS_ADMIN {}\n",
        c.euid.map(|u| u.to_string()).unwrap_or_else(|| "?".into()),
        yes_no(c.capabilities.bpf),
        yes_no(c.capabilities.perfmon),
        yes_no(c.capabilities.sys_admin)
    ));
    s.push_str(&format!(
        "eBPF object embedded:      {}\n",
        yes_no(embedded)
    ));
    s.push_str("tracepoints:\n");
    for t in &c.tracepoints {
        let state = match t.state {
            TracepointState::Available => "available",
            TracepointState::Missing => "missing",
            TracepointState::Unreadable => "unreadable (needs privileges)",
            TracepointState::NoTracefs => "unknown (no tracefs)",
        };
        s.push_str(&format!("  {}/{}: {state}\n", t.category, t.name));
    }
    let blockers = c.blockers();
    if blockers.is_empty() && embedded {
        s.push_str("result: the sensor can run here\n");
    } else {
        s.push_str("result: the sensor cannot run in this context:\n");
        for b in blockers {
            s.push_str(&format!("  - {b}\n"));
        }
        if !embedded {
            s.push_str("  - this binary has no eBPF object (build with `make sensor`)\n");
        }
    }
    s
}

/// Default tracefs-independent location of procfs, for parent lookups.
pub(crate) fn procfs() -> PathBuf {
    PathBuf::from("/proc")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_rendering_lists_blockers() {
        let caps = kernel::probe(Path::new("/nonexistent-root"));
        let text = render_probe(&caps, false);
        assert!(text.contains("cannot run"));
        assert!(text.contains("make sensor"));
        assert!(text.contains("sched/sched_process_exec"));
    }

    #[test]
    fn usage_mentions_no_remediation() {
        for word in ["kill", "block", "quarantine", "delete"] {
            assert!(!USAGE.contains(word), "usage advertises '{word}'");
        }
    }
}
