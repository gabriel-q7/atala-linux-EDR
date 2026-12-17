//! Normalized event schema `atala.event/v1`.
//!
//! Every string field is bounded and validated by [`Event::validate`] on the
//! receiving side; events that fail validation are rejected, not stored.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

pub const EVENT_SCHEMA: &str = "atala.event/v1";

/// Upper bound for `comm` after lossy UTF-8 conversion (16 bytes of input,
/// each possibly expanded to a 3-byte replacement character).
pub const MAX_COMM_BYTES: usize = 64;
/// Upper bound for an executable path.
pub const MAX_PATH_BYTES: usize = 4096;

/// How the parent PID was determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParentSource {
    /// Seen in a `sched_process_fork` record while the sensor was running.
    Fork,
    /// Read from `/proc/<pid>/stat` (process started before the sensor).
    Procfs,
    /// Not known (process exited before it could be looked up, or the
    /// lineage table was full).
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Process {
    pub pid: u32,
    pub tid: u32,
    pub uid: u32,
    pub gid: u32,
    /// Kernel task name (`comm`), at most 15 bytes from the kernel.
    pub comm: String,
    pub ppid: Option<u32>,
    pub parent_source: ParentSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EventData {
    /// A successful `execve`. Arguments and environment are never captured.
    ProcessExec {
        /// The path as passed to `execve`: may be relative (`./x`) or a
        /// descriptor (`/dev/fd/3`).
        path: String,
        path_truncated: bool,
        /// Absolute path filled in by the collector when `path` is not one:
        /// relative paths joined to the process's working directory,
        /// descriptor paths read from `/proc/<pid>/exe`. Absent when not
        /// needed or not resolvable (process gone, another user's).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resolved_path: Option<String>,
        /// The program the kernel runs for the executed file when that file
        /// is a script (`#!`): `/proc/<pid>/exe` read by the collector, when
        /// it differs from the canonical program path. Best effort: absent
        /// when the process is gone or belongs to another user, and it names
        /// the running program, which may already be a later exec's.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interpreter: Option<String>,
    },
    /// A thread-group leader exited. The exit code is not available in
    /// Phase 2 (needs kernel structure offsets).
    ProcessExit {},
    /// A TCP connection attempt (`CLOSE` → `SYN_SENT`) by this process.
    NetConnect {
        local_addr: IpAddr,
        local_port: u16,
        remote_addr: IpAddr,
        remote_port: u16,
    },
    /// A TCP socket entered `LISTEN`.
    NetListen { local_addr: IpAddr, local_port: u16 },
}

impl EventData {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::ProcessExec { .. } => "process_exec",
            Self::ProcessExit {} => "process_exit",
            Self::NetConnect { .. } => "net_connect",
            Self::NetListen { .. } => "net_listen",
        }
    }
}

/// Whether an exec path needs resolving to name the program: relative
/// paths, and descriptor or `/proc` paths (`fexecve`, `/proc/self/fd/3`).
pub fn exec_path_needs_resolving(path: &str) -> bool {
    !path.starts_with('/') || path.starts_with("/dev/fd/") || path.starts_with("/proc/")
}

/// Lexically normalize an absolute path: collapse `//`, drop `.`, resolve
/// `..` (never above `/`). Symbolic links are not followed. A relative path
/// is returned unchanged.
pub fn normalize_path(path: &str) -> String {
    if !path.starts_with('/') {
        return path.to_owned();
    }
    let mut parts: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Event kinds accepted by filters (`atala events --kind`).
pub const KINDS: &[&str] = &["process_exec", "process_exit", "net_connect", "net_listen"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// Sensor-assigned sequence number, increasing per sensor session.
    pub seq: u64,
    /// Wall-clock time (derived from the boot clock and the offset sampled
    /// by the sensor).
    pub time_unix_ns: u64,
    /// `CLOCK_BOOTTIME` nanoseconds from the kernel record.
    pub boot_ns: u64,
    pub process: Process,
    pub data: EventData,
}

impl Event {
    pub fn kind(&self) -> &'static str {
        self.data.kind()
    }

    /// Checks bounds on strings received from another process.
    pub fn validate(&self) -> Result<(), String> {
        let p = &self.process;
        if p.comm.len() > MAX_COMM_BYTES {
            return Err(format!(
                "comm is {} bytes (max {MAX_COMM_BYTES})",
                p.comm.len()
            ));
        }
        if p.comm.contains('\0') {
            return Err("comm contains NUL".into());
        }
        if let EventData::ProcessExec {
            path,
            resolved_path,
            interpreter,
            ..
        } = &self.data
        {
            for p in std::iter::once(path)
                .chain(resolved_path)
                .chain(interpreter)
            {
                if p.len() > MAX_PATH_BYTES {
                    return Err(format!("path is {} bytes (max {MAX_PATH_BYTES})", p.len()));
                }
                if p.contains('\0') {
                    return Err("path contains NUL".into());
                }
            }
        }
        Ok(())
    }

    /// The executable path, PID of the peer, etc. as a short human summary.
    pub fn detail(&self) -> String {
        match &self.data {
            EventData::ProcessExec {
                path,
                path_truncated,
                resolved_path,
                interpreter,
            } => {
                let shown = if let Some(r) = resolved_path {
                    format!("{path} ({r})")
                } else if *path_truncated {
                    format!("{path}…")
                } else {
                    path.clone()
                };
                match interpreter {
                    Some(i) => format!("{shown} via {i}"),
                    None => shown,
                }
            }
            EventData::ProcessExit {} => String::new(),
            EventData::NetConnect {
                local_addr,
                local_port,
                remote_addr,
                remote_port,
            } => format!(
                "{} -> {}",
                sock(*local_addr, *local_port),
                sock(*remote_addr, *remote_port)
            ),
            EventData::NetListen {
                local_addr,
                local_port,
            } => sock(*local_addr, *local_port),
        }
    }
}

fn sock(addr: IpAddr, port: u16) -> String {
    match addr {
        IpAddr::V4(a) => format!("{a}:{port}"),
        IpAddr::V6(a) => format!("[{a}]:{port}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_paths_are_normalized_lexically() {
        assert_eq!(normalize_path("/tmp/../tmp//x"), "/tmp/x");
        assert_eq!(normalize_path("/./a/./b/"), "/a/b");
        assert_eq!(normalize_path("/../../etc/x"), "/etc/x");
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path("./x"), "./x", "relative paths are kept");
        assert!(exec_path_needs_resolving("./x"));
        assert!(exec_path_needs_resolving("x"));
        assert!(exec_path_needs_resolving("/dev/fd/3"));
        assert!(exec_path_needs_resolving("/proc/self/fd/3"));
        assert!(!exec_path_needs_resolving("/usr/bin/true"));
    }

    pub(crate) fn exec_event() -> Event {
        Event {
            seq: 1,
            time_unix_ns: 1_700_000_000_000_000_000,
            boot_ns: 10,
            process: Process {
                pid: 10,
                tid: 10,
                uid: 1000,
                gid: 1000,
                comm: "true".into(),
                ppid: Some(1),
                parent_source: ParentSource::Fork,
            },
            data: EventData::ProcessExec {
                path: "/usr/bin/true".into(),
                path_truncated: false,
                resolved_path: None,
                interpreter: None,
            },
        }
    }

    #[test]
    fn json_shape_is_stable() {
        let v = serde_json::to_value(exec_event()).unwrap();
        assert_eq!(v["data"]["kind"], "process_exec");
        assert_eq!(v["process"]["parent_source"], "fork");
        let back: Event = serde_json::from_value(v).unwrap();
        assert_eq!(back, exec_event());
    }

    #[test]
    fn unknown_fields_and_oversized_strings_are_rejected() {
        let mut v = serde_json::to_value(exec_event()).unwrap();
        v["process"]["cmdline"] = "secret".into();
        assert!(serde_json::from_value::<Event>(v).is_err());

        let mut e = exec_event();
        e.data = EventData::ProcessExec {
            path: "a".repeat(MAX_PATH_BYTES + 1),
            path_truncated: false,
            resolved_path: None,
            interpreter: None,
        };
        assert!(e.validate().is_err());
        let mut e = exec_event();
        e.process.comm = "x\0y".into();
        assert!(e.validate().is_err());
    }

    #[test]
    fn detail_formats_sockets() {
        let mut e = exec_event();
        e.data = EventData::NetConnect {
            local_addr: "10.0.0.2".parse().unwrap(),
            local_port: 40000,
            remote_addr: "::1".parse().unwrap(),
            remote_port: 443,
        };
        assert_eq!(e.detail(), "10.0.0.2:40000 -> [::1]:443");
        assert_eq!(e.kind(), "net_connect");
    }
}
