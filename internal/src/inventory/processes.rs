//! Process inventory from `/proc`.
//!
//! Collected: PID, PPID, UID, process name (comm), state, executable path and
//! start time. NOT collected: command line, environment, memory, open files.

use std::io::ErrorKind;

use serde::Serialize;

use super::{Coverage, Record, SourceReport};
use crate::platform::{self, HostPaths, USER_HZ};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExeStatus {
    /// Executable path read successfully.
    Available,
    /// The executable was deleted or replaced after the process started.
    Deleted,
    /// Kernel thread (no user-space executable).
    KernelThread,
    /// Process belongs to another user; reading needs privileges.
    PermissionDenied,
    /// Not readable for another reason (e.g. zombie, exited while reading).
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Process {
    pub pid: u32,
    pub ppid: u32,
    pub uid: Option<u32>,
    /// Kernel `comm` name (max 15 bytes, chosen by the process: untrusted).
    pub name: String,
    pub state: String,
    pub exe: Option<String>,
    pub exe_status: ExeStatus,
    /// Start time in clock ticks after boot (stable identity with the PID).
    pub start_ticks: u64,
    pub start_time_unix: Option<u64>,
}

impl Record for Process {
    fn key(&self) -> String {
        format!("{}:{}", self.pid, self.start_ticks)
    }
}

/// Fields parsed from `/proc/<pid>/stat`.
#[derive(Debug, PartialEq, Eq)]
pub struct StatFields {
    pub name: String,
    pub state: String,
    pub ppid: u32,
    pub start_ticks: u64,
}

/// Parse `/proc/<pid>/stat`. The name may contain spaces and parentheses, so
/// fields are counted after the last `)`.
pub fn parse_stat(content: &str) -> Option<StatFields> {
    let open = content.find('(')?;
    let close = content.rfind(')')?;
    if close < open {
        return None;
    }
    let rest: Vec<&str> = content[close + 1..].split_whitespace().collect();
    Some(StatFields {
        name: content[open + 1..close].to_owned(),
        state: (*rest.first()?).to_owned(),
        ppid: rest.get(1)?.parse().ok()?,
        // Field 22 (starttime); field 3 (state) is rest[0].
        start_ticks: rest.get(19)?.parse().ok()?,
    })
}

/// Real UID from `/proc/<pid>/status`.
pub fn parse_status_uid(content: &str) -> Option<u32> {
    content
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

pub fn collect(paths: &HostPaths) -> SourceReport<Process> {
    let proc_dir = paths.path("/proc");
    let entries = match std::fs::read_dir(&proc_dir) {
        Ok(e) => e,
        Err(e) => return SourceReport::unavailable(format!("cannot read /proc: {e}")),
    };
    let boot = platform::boot_time(paths);

    let mut records = Vec::new();
    let mut denied = 0usize;
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let dir = entry.path();
        // Processes may exit at any moment; a vanished process is skipped.
        let Ok(stat) = std::fs::read_to_string(dir.join("stat")) else {
            continue;
        };
        let Some(fields) = parse_stat(&stat) else {
            continue;
        };
        let uid = std::fs::read_to_string(dir.join("status"))
            .ok()
            .and_then(|s| parse_status_uid(&s));
        let kernel_thread = pid == 2 || fields.ppid == 2;

        let (exe, exe_status) = match std::fs::read_link(dir.join("exe")) {
            Ok(target) => {
                let text = target.to_string_lossy().into_owned();
                match text.strip_suffix(" (deleted)") {
                    Some(path) => (Some(path.to_owned()), ExeStatus::Deleted),
                    None => (Some(text), ExeStatus::Available),
                }
            }
            // Kernel threads have no executable; reading their link can
            // also fail with EACCES, which is not a visibility gap.
            Err(_) if kernel_thread => (None, ExeStatus::KernelThread),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                denied += 1;
                (None, ExeStatus::PermissionDenied)
            }
            Err(_) => (None, ExeStatus::Unavailable),
        };

        records.push(Process {
            pid,
            ppid: fields.ppid,
            uid,
            name: fields.name,
            state: fields.state,
            exe,
            exe_status,
            start_ticks: fields.start_ticks,
            start_time_unix: boot.map(|b| b + fields.start_ticks / USER_HZ),
        });
    }
    records.sort_by_key(|p| p.pid);

    let hidepid = platform::proc_hidepid(paths).filter(|v| platform::hidepid_restricts(v));
    let coverage = if let Some(v) = hidepid {
        Coverage::Partial(format!(
            "/proc is mounted with hidepid={v}; processes of other users are hidden"
        ))
    } else if denied > 0 {
        Coverage::Partial(format!(
            "executable path unavailable for {denied} processes owned by other users (requires privileges)"
        ))
    } else {
        Coverage::Complete
    };

    SourceReport {
        coverage,
        notes: vec![
            "Command-line arguments and environment variables are not collected (privacy policy)."
                .into(),
        ],
        records,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    fn stat_line(pid: u32, name: &str, ppid: u32, start: u64) -> String {
        format!(
            "{pid} ({name}) S {ppid} 1 1 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 {start} 1000 200 \
             18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"
        )
    }

    #[test]
    fn parses_stat_with_hostile_names() {
        let f = parse_stat(&stat_line(42, "evil) S 1 (x", 7, 12345)).unwrap();
        assert_eq!(f.name, "evil) S 1 (x");
        assert_eq!(f.ppid, 7);
        assert_eq!(f.start_ticks, 12345);
        assert_eq!(f.state, "S");
        assert_eq!(parse_stat("garbage"), None);
        assert_eq!(parse_stat("1 (short) S 0"), None);
    }

    #[test]
    fn parses_real_uid() {
        let status = "Name:\tbash\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n";
        assert_eq!(parse_status_uid(status), Some(1000));
        assert_eq!(parse_status_uid("Name:\tx\n"), None);
    }

    #[test]
    fn collects_from_fixture_without_command_lines() {
        let tmp = TempDir::new("proc");
        tmp.write("/proc/stat", "cpu 1 2 3\nbtime 1700000000\n");
        tmp.write("/proc/1/stat", &stat_line(1, "systemd", 0, 100));
        tmp.write("/proc/1/status", "Uid:\t0\t0\t0\t0\n");
        tmp.write("/proc/1/cmdline", "/sbin/init\0secret-token\0");
        std::os::unix::fs::symlink("/usr/lib/systemd/systemd", tmp.path().join("proc/1/exe"))
            .unwrap();
        tmp.write("/proc/2/stat", &stat_line(2, "kthreadd", 0, 101));
        tmp.write("/proc/77/stat", &stat_line(77, "gone", 1, 500));
        std::os::unix::fs::symlink("/tmp/x (deleted)", tmp.path().join("proc/77/exe")).unwrap();
        tmp.write(
            "/proc/self/mountinfo",
            "23 1 0:21 / /proc rw - proc proc rw\n",
        );
        tmp.write("/proc/notapid/stat", "ignored");

        let report = collect(&HostPaths::fixture(tmp.path(), None));
        assert_eq!(report.coverage, Coverage::Complete);
        assert_eq!(report.records.len(), 3);
        let init = &report.records[0];
        assert_eq!(init.exe.as_deref(), Some("/usr/lib/systemd/systemd"));
        assert_eq!(init.uid, Some(0));
        assert_eq!(init.start_time_unix, Some(1_700_000_001));
        assert_eq!(init.key(), "1:100");
        assert_eq!(report.records[1].exe_status, ExeStatus::KernelThread);
        assert_eq!(report.records[2].exe_status, ExeStatus::Deleted);
        assert_eq!(report.records[2].exe.as_deref(), Some("/tmp/x"));

        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("secret-token"));
        assert!(!json.contains("cmdline"));
    }

    #[test]
    fn hidepid_makes_coverage_partial() {
        let tmp = TempDir::new("proc-hidepid");
        tmp.write(
            "/proc/self/mountinfo",
            "23 1 0:21 / /proc rw - proc proc rw,hidepid=2\n",
        );
        let report = collect(&HostPaths::fixture(tmp.path(), None));
        assert!(matches!(report.coverage, Coverage::Partial(r) if r.contains("hidepid=2")));
    }
}
