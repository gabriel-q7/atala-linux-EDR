//! Kernel capability discovery for the sensor.
//!
//! [`probe`] only reads files (procfs, sysfs, tracefs); it never calls
//! `bpf()` and needs no privileges. Without privileges tracefs is usually
//! unreadable, which is reported as such.

use std::path::{Path, PathBuf};

use atala_sensor_common::{MAX_FIELD_OFFSET, config, source};
use serde::{Deserialize, Serialize};

use crate::tracefs::{self, Format};

/// Event sources the sensor can attach, with their tracepoints.
pub const SOURCES: &[(&str, &[(&str, &str)])] = &[
    (
        "process_exec",
        &[
            ("sched", "sched_process_exec"),
            ("sched", "sched_process_fork"),
        ],
    ),
    ("process_exit", &[("sched", "sched_process_exit")]),
    ("network", &[("sock", "inet_sock_set_state")]),
];

/// Oldest kernel with BPF ring buffers and `bpf_ktime_get_boot_ns`.
pub const MIN_KERNEL: (u32, u32) = (5, 8);

const CAP_SYS_ADMIN: u32 = 21;
const CAP_PERFMON: u32 = 38;
const CAP_BPF: u32 = 39;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TracepointState {
    Available,
    Missing,
    /// tracefs exists but the format file cannot be read (usually needs root).
    Unreadable,
    /// No tracefs mount was found.
    NoTracefs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tracepoint {
    pub category: String,
    pub name: String,
    pub state: TracepointState,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    pub bpf: bool,
    pub perfmon: bool,
    pub sys_admin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelCapabilities {
    pub kernel_release: Option<String>,
    /// Kernel is at least [`MIN_KERNEL`]. `None` if the release is unparsable.
    pub kernel_supported: Option<bool>,
    /// `/sys/kernel/btf/vmlinux` exists (informational; not required).
    pub btf: bool,
    /// Readable tracefs mount point.
    pub tracefs: Option<PathBuf>,
    /// A tracefs mount point exists but this process cannot read it.
    pub tracefs_unreadable: Option<PathBuf>,
    pub tracepoints: Vec<Tracepoint>,
    /// `kernel.unprivileged_bpf_disabled`.
    pub unprivileged_bpf_disabled: Option<u32>,
    /// Active lockdown mode (`none`, `integrity`, `confidentiality`).
    pub lockdown: Option<String>,
    /// Effective capabilities of the probing process.
    pub capabilities: Capabilities,
    pub euid: Option<u32>,
}

fn read(root: &Path, abs: &str) -> Option<String> {
    std::fs::read_to_string(root.join(abs.trim_start_matches('/')))
        .ok()
        .map(|s| s.trim().to_owned())
}

/// `major.minor` from a release string such as `6.12.117-1-MANJARO`.
pub fn parse_release(release: &str) -> Option<(u32, u32)> {
    let mut it = release.split(['.', '-']);
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    Some((major, minor))
}

/// Selected mode in `/sys/kernel/security/lockdown` (`[none] integrity ...`).
pub fn parse_lockdown(text: &str) -> Option<String> {
    let start = text.find('[')? + 1;
    let end = start + text[start..].find(']')?;
    Some(text[start..end].to_owned())
}

/// `(CapEff, euid)` from `/proc/self/status`.
fn parse_status(text: &str) -> (Capabilities, Option<u32>) {
    let mut caps = Capabilities::default();
    let mut euid = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("CapEff:") {
            if let Ok(bits) = u64::from_str_radix(v.trim(), 16) {
                caps = Capabilities {
                    bpf: bits & (1 << CAP_BPF) != 0,
                    perfmon: bits & (1 << CAP_PERFMON) != 0,
                    sys_admin: bits & (1 << CAP_SYS_ADMIN) != 0,
                };
            }
        } else if let Some(v) = line.strip_prefix("Uid:") {
            euid = v.split_whitespace().nth(1).and_then(|s| s.parse().ok());
        }
    }
    (caps, euid)
}

/// Probe the running kernel (`root` is `/` on a live system).
pub fn probe(root: &Path) -> KernelCapabilities {
    let kernel_release = read(root, "/proc/sys/kernel/osrelease");
    let kernel_supported = kernel_release
        .as_deref()
        .and_then(parse_release)
        .map(|v| v >= MIN_KERNEL);
    let (tracefs, tracefs_unreadable) = match tracefs::locate(root) {
        Some(tracefs::Location::Readable(p)) => (Some(p), None),
        Some(tracefs::Location::Unreadable(p)) => (None, Some(p)),
        None => (None, None),
    };
    let mut tracepoints = Vec::new();
    for (_, tps) in SOURCES {
        for (category, name) in *tps {
            let state = match &tracefs {
                None if tracefs_unreadable.is_some() => TracepointState::Unreadable,
                None => TracepointState::NoTracefs,
                Some(t) => {
                    let fmt = tracefs::format_path(t, category, name);
                    match std::fs::read_to_string(&fmt) {
                        Ok(_) => TracepointState::Available,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            if fmt
                                .parent()
                                .is_some_and(|d| d.parent().is_some_and(Path::is_dir))
                            {
                                TracepointState::Missing
                            } else {
                                // Category directory not visible: either it
                                // does not exist or tracefs hides it from us.
                                TracepointState::Unreadable
                            }
                        }
                        Err(_) => TracepointState::Unreadable,
                    }
                }
            };
            tracepoints.push(Tracepoint {
                category: (*category).into(),
                name: (*name).into(),
                state,
            });
        }
    }
    let (capabilities, euid) = read(root, "/proc/self/status")
        .map(|s| parse_status(&s))
        .unwrap_or_default();
    KernelCapabilities {
        kernel_release,
        kernel_supported,
        btf: root.join("sys/kernel/btf/vmlinux").exists(),
        tracefs,
        tracefs_unreadable,
        tracepoints,
        unprivileged_bpf_disabled: read(root, "/proc/sys/kernel/unprivileged_bpf_disabled")
            .and_then(|s| s.parse().ok()),
        lockdown: read(root, "/sys/kernel/security/lockdown")
            .as_deref()
            .and_then(parse_lockdown),
        capabilities,
        euid,
    }
}

impl KernelCapabilities {
    /// Whether this process could load the sensor.
    pub fn can_load_bpf(&self) -> bool {
        let c = &self.capabilities;
        (c.bpf && c.perfmon) || c.sys_admin
    }

    /// Reasons the sensor cannot run here. Empty when nothing is known to
    /// block it.
    pub fn blockers(&self) -> Vec<String> {
        let mut out = Vec::new();
        match self.kernel_supported {
            Some(false) => out.push(format!(
                "kernel {} is older than {}.{} (no BPF ring buffer)",
                self.kernel_release.as_deref().unwrap_or("?"),
                MIN_KERNEL.0,
                MIN_KERNEL.1
            )),
            None => out.push("kernel version unknown".into()),
            Some(true) => {}
        }
        match (&self.tracefs, &self.tracefs_unreadable) {
            (Some(_), _) => {}
            (None, Some(p)) => out.push(format!(
                "tracefs at {} is not readable by this process (run as root)",
                p.display()
            )),
            (None, None) => out.push("tracefs is not mounted".into()),
        }
        if !self.can_load_bpf() {
            out.push("missing CAP_BPF + CAP_PERFMON (or CAP_SYS_ADMIN)".into());
        }
        if self.lockdown.as_deref() == Some("confidentiality") {
            out.push(
                "kernel lockdown=confidentiality blocks reading kernel memory from BPF".into(),
            );
        }
        out
    }

    pub fn tracepoint_state(&self, category: &str, name: &str) -> Option<TracepointState> {
        self.tracepoints
            .iter()
            .find(|t| t.category == category && t.name == name)
            .map(|t| t.state)
    }
}

/// Values for the `CONFIG` map and which sources can be enabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub config: [u64; config::LEN as usize],
    pub enabled: Vec<String>,
    /// `(source, reason)` for requested sources that cannot be enabled.
    pub disabled: Vec<(String, String)>,
}

/// Tracepoint formats, looked up by `(category, name)`.
pub trait Formats {
    fn format(&self, category: &str, name: &str) -> Result<Format, String>;
}

/// Formats read from a live tracefs.
pub struct LiveFormats(pub PathBuf);

impl Formats for LiveFormats {
    fn format(&self, category: &str, name: &str) -> Result<Format, String> {
        let p = tracefs::format_path(&self.0, category, name);
        std::fs::read_to_string(&p)
            .map(|t| tracefs::parse_format(&t))
            .map_err(|e| format!("{}: {e}", p.display()))
    }
}

fn offset_of(f: &Format, name: &str, size: u32, data_loc: bool) -> Result<u64, String> {
    let field = f
        .field(name)
        .ok_or_else(|| format!("field '{name}' not found"))?;
    if field.data_loc != data_loc || (!data_loc && field.size != size) {
        return Err(format!(
            "field '{name}' has unexpected layout (size {}, data_loc {})",
            field.size, field.data_loc
        ));
    }
    if field.offset == 0 {
        return Err(format!("field '{name}' at offset 0"));
    }
    if u64::from(field.offset) + u64::from(field.size) > MAX_FIELD_OFFSET {
        return Err(format!(
            "field '{name}' at offset {} is beyond the supported {MAX_FIELD_OFFSET} bytes",
            field.offset
        ));
    }
    Ok(u64::from(field.offset))
}

/// Resolve offsets for the requested sources. A source whose fields cannot be
/// resolved is disabled with a reason; the others are still enabled.
pub fn plan(formats: &dyn Formats, requested: &[String]) -> Plan {
    let mut cfg = [0u64; config::LEN as usize];
    let mut enabled = Vec::new();
    let mut disabled = Vec::new();
    for src in requested {
        let result: Result<Vec<(u32, u64)>, String> = match src.as_str() {
            "process_exec" => (|| {
                let exec = formats.format("sched", "sched_process_exec")?;
                let fork = formats.format("sched", "sched_process_fork")?;
                Ok(vec![
                    (
                        config::EXEC_FILENAME,
                        offset_of(&exec, "filename", 4, true)?,
                    ),
                    (
                        config::FORK_CHILD_PID,
                        offset_of(&fork, "child_pid", 4, false)?,
                    ),
                ])
            })(),
            "process_exit" => formats
                .format("sched", "sched_process_exit")
                .map(|_| Vec::new()),
            "network" => (|| {
                let f = formats.format("sock", "inet_sock_set_state")?;
                Ok(vec![
                    (config::NET_OLDSTATE, offset_of(&f, "oldstate", 4, false)?),
                    (config::NET_NEWSTATE, offset_of(&f, "newstate", 4, false)?),
                    (config::NET_SPORT, offset_of(&f, "sport", 2, false)?),
                    (config::NET_DPORT, offset_of(&f, "dport", 2, false)?),
                    (config::NET_FAMILY, offset_of(&f, "family", 2, false)?),
                    (config::NET_PROTOCOL, offset_of(&f, "protocol", 2, false)?),
                    (config::NET_SADDR, offset_of(&f, "saddr", 4, false)?),
                    (config::NET_DADDR, offset_of(&f, "daddr", 4, false)?),
                    (config::NET_SADDR_V6, offset_of(&f, "saddr_v6", 16, false)?),
                    (config::NET_DADDR_V6, offset_of(&f, "daddr_v6", 16, false)?),
                ])
            })(),
            other => Err(format!("unknown source '{other}'")),
        };
        match result {
            Ok(values) => {
                for (idx, v) in values {
                    cfg[idx as usize] = v;
                }
                cfg[config::SOURCES as usize] |= match src.as_str() {
                    "process_exec" => source::EXEC,
                    "process_exit" => source::EXIT,
                    _ => source::NETWORK,
                };
                enabled.push(src.clone());
            }
            Err(reason) => disabled.push((src.clone(), reason)),
        }
    }
    Plan {
        config: cfg,
        enabled,
        disabled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracefs::{EXEC_FORMAT, INET_FORMAT, parse_format};

    struct Fixture;
    impl Formats for Fixture {
        fn format(&self, category: &str, name: &str) -> Result<Format, String> {
            match (category, name) {
                ("sched", "sched_process_exec") => Ok(parse_format(EXEC_FORMAT)),
                ("sched", "sched_process_fork") => Ok(parse_format(
                    "\tfield:pid_t parent_pid;\toffset:24;\tsize:4;\tsigned:1;\n\
                     \tfield:pid_t child_pid;\toffset:44;\tsize:4;\tsigned:1;",
                )),
                ("sock", "inet_sock_set_state") => Ok(parse_format(INET_FORMAT)),
                _ => Err("missing".into()),
            }
        }
    }

    #[test]
    fn plan_resolves_offsets_and_disables_missing_sources() {
        let p = plan(
            &Fixture,
            &[
                "process_exec".into(),
                "process_exit".into(),
                "network".into(),
            ],
        );
        assert_eq!(p.enabled, vec!["process_exec", "network"]);
        assert_eq!(p.disabled.len(), 1);
        assert_eq!(p.disabled[0].0, "process_exit");
        assert_eq!(p.config[config::EXEC_FILENAME as usize], 8);
        assert_eq!(p.config[config::FORK_CHILD_PID as usize], 44);
        assert_eq!(p.config[config::NET_DADDR_V6 as usize], 56);
        assert_eq!(
            p.config[config::SOURCES as usize],
            source::EXEC | source::NETWORK
        );
    }

    #[test]
    fn layout_mismatch_disables_source() {
        struct Odd;
        impl Formats for Odd {
            fn format(&self, _: &str, _: &str) -> Result<Format, String> {
                Ok(parse_format(
                    "\tfield:u64 oldstate;\toffset:16;\tsize:8;\tsigned:0;",
                ))
            }
        }
        let p = plan(&Odd, &["network".into()]);
        assert!(p.enabled.is_empty());
        assert!(p.disabled[0].1.contains("unexpected layout"));

        struct Far;
        impl Formats for Far {
            fn format(&self, _: &str, _: &str) -> Result<Format, String> {
                Ok(parse_format(
                    "\tfield:int oldstate;\toffset:2000;\tsize:4;\tsigned:1;",
                ))
            }
        }
        let p = plan(&Far, &["network".into()]);
        assert!(p.disabled[0].1.contains("beyond the supported"));
    }

    #[test]
    fn parses_release_lockdown_and_status() {
        assert_eq!(parse_release("6.12.117-1-MANJARO"), Some((6, 12)));
        assert_eq!(parse_release("5.4.0-150-generic"), Some((5, 4)));
        assert_eq!(parse_release("garbage"), None);
        assert_eq!(
            parse_lockdown("none [integrity] confidentiality").as_deref(),
            Some("integrity")
        );
        let (caps, euid) = parse_status("Uid:\t1000\t0\t0\t0\nCapEff:\t000001c000200000\n");
        assert_eq!(euid, Some(0));
        assert!(caps.bpf && caps.perfmon && caps.sys_admin);
        let (caps, _) = parse_status("CapEff:\t0000000000000000\n");
        assert_eq!(caps, Capabilities::default());
    }

    #[test]
    fn probe_of_empty_root_reports_blockers() {
        let dir = std::env::temp_dir().join(format!("atala-probe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let k = probe(&dir);
        assert!(k.tracefs.is_none());
        assert!(
            k.tracepoints
                .iter()
                .all(|t| t.state == TracepointState::NoTracefs)
        );
        assert!(!k.blockers().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
