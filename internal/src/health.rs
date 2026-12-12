//! Health checks: which Atala capabilities work on this host right now.
//!
//! Unimplemented components are reported as `unavailable`, never as `ok`.

use std::path::Path;
use std::time::Duration;

use serde::Serialize;

use atala_protocol::kernel;

use crate::config::{ConfigError, LoadedConfig};
use crate::inventory::packages;
use crate::platform::{self, HostPaths};
use crate::storage::Store;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Degraded,
    Unavailable,
    Error,
}

impl CheckStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthReport {
    /// `error` if any check failed; `degraded` if anything is degraded or
    /// unavailable (including components that are not implemented yet).
    pub overall: CheckStatus,
    pub checks: Vec<Check>,
}

impl HealthReport {
    pub fn has_errors(&self) -> bool {
        self.overall == CheckStatus::Error
    }
}

fn check(name: &'static str, status: CheckStatus, detail: impl Into<String>) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
    }
}

fn storage_check(state_dir: Option<&Path>, max_mb: u32) -> Check {
    let Some(dir) = state_dir else {
        return check(
            "storage",
            CheckStatus::Error,
            "no state directory: home directory unknown",
        );
    };
    match Store::open_read_only(dir) {
        Ok(None) => check(
            "storage",
            CheckStatus::Ok,
            format!(
                "{}: no database yet (run 'atala inventory snapshot')",
                Store::db_path(dir).display()
            ),
        ),
        Ok(Some(store)) => match (
            store.quick_check(),
            store.size_bytes(),
            store.list_snapshots(),
        ) {
            (Ok(qc), Ok(size), Ok(snaps)) if qc == "ok" => {
                let events = store.event_count().unwrap_or(0);
                let size_mb = size / (1024 * 1024);
                let status = if size_mb >= u64::from(max_mb) {
                    CheckStatus::Degraded
                } else {
                    CheckStatus::Ok
                };
                let baseline = snaps
                    .iter()
                    .find(|s| s.is_baseline)
                    .map(|s| format!("baseline #{} ({})", s.id, s.created_at))
                    .unwrap_or_else(|| "no baseline".into());
                check(
                    "storage",
                    status,
                    format!(
                        "{}: {} snapshots, {baseline}, {events} events, {size_mb} of {max_mb} MB",
                        store.path().display(),
                        snaps.len()
                    ),
                )
            }
            (Ok(qc), _, _) if qc != "ok" => check(
                "storage",
                CheckStatus::Error,
                format!("integrity check failed: {qc}"),
            ),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                check("storage", CheckStatus::Error, e.to_string())
            }
            _ => check("storage", CheckStatus::Error, "unexpected storage state"),
        },
        Err(e) => check("storage", CheckStatus::Error, e.to_string()),
    }
}

pub use atala_protocol::kernel::KernelCapabilities;

/// Probe the kernel for sensor support (reads files only).
pub fn probe_kernel(paths: &HostPaths) -> KernelCapabilities {
    kernel::probe(&paths.path("/"))
}

/// Kernel support for the sensor, as far as an unprivileged probe can tell.
pub fn sensor_check(k: &kernel::KernelCapabilities) -> Check {
    let release = k.kernel_release.as_deref().unwrap_or("unknown");
    match k.kernel_supported {
        Some(false) => {
            return check(
                "kernel_sensor",
                CheckStatus::Unavailable,
                format!(
                    "kernel {release} is older than {}.{} (no BPF ring buffer)",
                    kernel::MIN_KERNEL.0,
                    kernel::MIN_KERNEL.1
                ),
            );
        }
        None => {
            return check(
                "kernel_sensor",
                CheckStatus::Unavailable,
                "kernel version unknown",
            );
        }
        Some(true) => {}
    }
    if k.tracefs.is_none() && k.tracefs_unreadable.is_none() {
        return check(
            "kernel_sensor",
            CheckStatus::Unavailable,
            format!("kernel {release}: tracefs is not mounted"),
        );
    }
    let mut detail = format!("kernel {release} supports the sensor");
    if k.lockdown.as_deref() == Some("confidentiality") {
        return check(
            "kernel_sensor",
            CheckStatus::Degraded,
            format!("{detail}, but lockdown=confidentiality blocks reading exec paths"),
        );
    }
    if k.can_load_bpf() {
        detail.push_str("; this process could load it");
    } else {
        detail.push_str("; loading needs root (sudo atala-sensor probe for details)");
    }
    check("kernel_sensor", CheckStatus::Ok, detail)
}

/// Whether a process listens on the Unix socket `socket`, from
/// `/proc/net/unix`. Connects to nothing, so a running collector never sees
/// (or counts) the check.
pub fn collector_listening(paths: &HostPaths, socket: &Path) -> bool {
    // Flags 00010000 = __SO_ACCEPTCON: a listening socket.
    const ACCEPTCON: u32 = 0x0001_0000;
    let Ok(text) = std::fs::read_to_string(paths.path("/proc/net/unix")) else {
        return false;
    };
    let wanted = socket.to_string_lossy();
    text.lines().skip(1).any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.len() >= 8
            && fields[7..].join(" ") == wanted
            && u32::from_str_radix(fields[3], 16).is_ok_and(|f| f & ACCEPTCON != 0)
    })
}

/// What to do when no sensor is connected: whether the collector runs
/// decides whether the sensor or the collector needs attention.
pub fn no_sensor_hint(paths: &HostPaths, config: &crate::config::Config) -> String {
    let euid = platform::current_uids().map(|(_, e)| e);
    let uid = euid.map_or_else(|| "UID".to_owned(), |u| u.to_string());
    let socket = config
        .runtime_dir(paths, euid)
        .map(|d| d.join(crate::collector::SOCKET_FILE));
    match socket {
        Some(s) if collector_listening(paths, &s) => format!(
            "the collector is listening on {}, but no sensor is connected; check the sensor \
             with 'systemctl status atala-sensor@{uid}.service' and \
             'journalctl -u atala-sensor@{uid}.service'",
            s.display()
        ),
        _ => "no collector is running; start it with 'systemctl --user start \
              atala-collector.service' (installed) or 'atala events collect' (development)"
            .to_owned(),
    }
}

/// Whether a sensor is currently connected to a collector.
fn monitoring_check(paths: &HostPaths, state_dir: Option<&Path>, hint: &str) -> Check {
    let sessions = state_dir
        .and_then(|d| Store::open_read_only(d).ok().flatten())
        .and_then(|s| s.list_sessions(1).ok())
        .unwrap_or_default();
    match sessions.first() {
        // An open session whose sensor is gone: the collector stopped
        // without closing it (killed, crash, power loss).
        Some(s)
            if s.ended_at.is_none()
                && paths.path("/proc/self").exists()
                && !paths.path(&format!("/proc/{}", s.peer_pid)).exists() =>
        {
            check(
                "monitoring",
                CheckStatus::Unavailable,
                format!(
                    "sensor session #{} started {} was not closed and its sensor is no longer \
                     running; no events are being collected",
                    s.id, s.started_at
                ),
            )
        }
        Some(s) if s.ended_at.is_none() => check(
            "monitoring",
            CheckStatus::Ok,
            format!(
                "sensor session #{} active since {} ({} events stored)",
                s.id, s.started_at, s.counters.events_stored
            ),
        ),
        Some(s) => check(
            "monitoring",
            CheckStatus::Unavailable,
            format!(
                "no sensor connected (last session #{} ended {}: {}); {hint}",
                s.id,
                s.ended_at.as_deref().unwrap_or("?"),
                s.end_reason.as_deref().unwrap_or("unknown reason")
            ),
        ),
        None => check(
            "monitoring",
            CheckStatus::Unavailable,
            format!("no sensor session recorded; {hint}"),
        ),
    }
}

/// Run all checks. `config` is the result of loading configuration.
/// Rules disabled with `atala rules disable`, from the database (empty if
/// there is none yet or it cannot be read).
pub fn stored_disabled_rules(paths: &HostPaths, cfg: &crate::config::Config) -> Vec<String> {
    let euid = platform::current_uids().map(|(_, e)| e);
    cfg.state_dir(paths, euid)
        .and_then(|d| Store::open_read_only(&d).ok().flatten())
        .and_then(|s| s.disabled_rule_ids().ok())
        .unwrap_or_default()
}

/// Desktop notifications (ADR 0010): off by default; when on, whether a
/// session bus socket is there. Nothing is sent.
pub fn notifications_check(cfg: &crate::config::Config) -> Check {
    let a = &cfg.alerts;
    let scope = match (a.desktop_notifications, a.always_notify_high) {
        (false, false) => {
            return check(
                "notifications",
                CheckStatus::Ok,
                "disabled (alerts.desktop_notifications and alerts.always_notify_high are false)",
            );
        }
        (true, _) => format!(
            "enabled for alerts of severity {} or higher",
            a.notify_min_severity.name()
        ),
        (false, true) => "enabled for high alerts only".to_owned(),
    };
    match crate::notify::session_bus_address() {
        Ok(addr) => check(
            "notifications",
            CheckStatus::Ok,
            format!("{scope}; session bus {}", addr.describe()),
        ),
        Err(e) => check(
            "notifications",
            CheckStatus::Degraded,
            format!("{scope}, but {e}"),
        ),
    }
}

pub fn run(paths: &HostPaths, config: &Result<LoadedConfig, ConfigError>) -> HealthReport {
    let mut checks = Vec::new();
    let euid = platform::current_uids().map(|(_, e)| e);

    checks.push(match config {
        Ok(c) => check(
            "configuration",
            CheckStatus::Ok,
            format!("valid; source: {}", c.source),
        ),
        Err(e) => check("configuration", CheckStatus::Error, e.to_string()),
    });

    checks.push(match euid {
        Some(0) => check(
            "privileges",
            CheckStatus::Ok,
            "running as root; inventory does not require it",
        ),
        Some(uid) => check(
            "privileges",
            CheckStatus::Ok,
            format!(
                "running unprivileged (uid {uid}); details of other users' processes are limited"
            ),
        ),
        None => check(
            "privileges",
            CheckStatus::Degraded,
            "cannot determine current UID",
        ),
    });

    checks.push(match std::fs::read_dir(paths.path("/proc")) {
        Err(e) => check(
            "procfs",
            CheckStatus::Error,
            format!("cannot read /proc: {e}"),
        ),
        Ok(_) => match platform::proc_hidepid(paths).filter(|v| platform::hidepid_restricts(v)) {
            Some(v) => check(
                "procfs",
                CheckStatus::Degraded,
                format!("mounted with hidepid={v}; other users' processes are hidden"),
            ),
            None => check("procfs", CheckStatus::Ok, "readable"),
        },
    });

    // sd_booted(3): without /run/systemd/system the host was not booted with
    // systemd, and `systemctl` would answer "offline".
    checks.push(if !paths.path("/run/systemd/system").is_dir() {
        check(
            "services",
            CheckStatus::Unavailable,
            "not booted with systemd; service inventory is unavailable",
        )
    } else {
        match platform::run_command("systemctl", &["is-system-running"], Duration::from_secs(5)) {
            Ok(state) => check(
                "services",
                CheckStatus::Ok,
                format!("systemd: {}", state.trim()),
            ),
            // is-system-running exits non-zero for "degraded" and similar.
            Err(platform::CommandError::Failed { .. }) => check(
                "services",
                CheckStatus::Ok,
                "systemd reachable (system state is not 'running')",
            ),
            Err(e) => check(
                "services",
                CheckStatus::Unavailable,
                format!("systemctl: {e}"),
            ),
        }
    });

    let managers = packages::detect_managers(paths);
    checks.push(if managers.is_empty() {
        check(
            "packages",
            CheckStatus::Unavailable,
            "no supported package database (pacman, dpkg, rpm)",
        )
    } else {
        check("packages", CheckStatus::Ok, managers.join(", "))
    });

    checks.push(match crate::integrity::pkgdb::detect(paths) {
        Ok(kind) => check(
            "integrity",
            CheckStatus::Ok,
            format!(
                "{} database: executables can be verified ({})",
                kind.name(),
                match kind {
                    crate::integrity::pkgdb::DbKind::Pacman => "SHA-256",
                    crate::integrity::pkgdb::DbKind::Dpkg => "MD5, as recorded by dpkg",
                }
            ),
        ),
        Err(reason) => check("integrity", CheckStatus::Unavailable, reason),
    });

    checks.push(match config {
        Ok(c) if !c.config.detection.enabled => {
            check("detection", CheckStatus::Ok, "disabled (detection.enabled = false)")
        }
        Ok(c) => match crate::detect::load_engine(
            paths,
            &c.config,
            &stored_disabled_rules(paths, &c.config),
        ) {
            Ok(engine) => {
                let corr = engine
                    .rules()
                    .iter()
                    .filter(|r| r.info.kind == crate::detect::rule::RuleKind::Correlation)
                    .count();
                check(
                    "detection",
                    CheckStatus::Ok,
                    format!(
                        "{} rules loaded ({} signal, {corr} correlation; {} disabled, {} allowlist entries)",
                        engine.rules().len(),
                        engine.rules().len() - corr,
                        crate::detect::builtin_rules(paths).map_or(0, |all| all.len())
                            - engine.rules().len(),
                        c.config.detection.allow.len()
                    ),
                )
            }
            Err(e) => check("detection", CheckStatus::Error, e),
        },
        Err(_) => check(
            "detection",
            CheckStatus::Unavailable,
            "configuration is invalid",
        ),
    });

    if let Ok(c) = config {
        checks.push(notifications_check(&c.config));
    }

    checks.push(match std::fs::metadata(paths.path("/proc/net/tcp")) {
        Ok(_) => check("sockets", CheckStatus::Ok, "/proc/net readable"),
        Err(e) => check(
            "sockets",
            CheckStatus::Unavailable,
            format!("/proc/net/tcp: {e}"),
        ),
    });

    let defaults = crate::config::Config::default();
    let effective = config.as_ref().map_or(&defaults, |c| &c.config);
    let (state_dir, max_mb) = (
        effective.state_dir(paths, euid),
        effective.retention.max_database_mb,
    );
    checks.push(storage_check(state_dir.as_deref(), max_mb));

    checks.push(sensor_check(&probe_kernel(paths)));
    checks.push(monitoring_check(
        paths,
        state_dir.as_deref(),
        &no_sensor_hint(paths, effective),
    ));

    let overall = checks
        .iter()
        .map(|c| match c.status {
            CheckStatus::Unavailable => CheckStatus::Degraded,
            s => s,
        })
        .max()
        .unwrap_or(CheckStatus::Ok);
    HealthReport { overall, checks }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    const NET_UNIX: &str = "\
Num       RefCount Protocol Flags    Type St Inode Path
0000000000000000: 00000002 00000000 00010000 0001 01 144595 /run/user/1000/atala/sensor.sock
0000000000000000: 00000003 00000000 00000000 0001 03 144596 /run/user/1000/other.sock
0000000000000000: 00000002 00000000 00010000 0001 01 144597 /run/user/1000/with space.sock
";

    #[test]
    fn collector_listening_reads_only_listening_sockets() {
        let tmp = TempDir::new("health-net-unix");
        tmp.write("/proc/net/unix", NET_UNIX);
        let paths = HostPaths::fixture(tmp.path(), Some("/home/u"));
        assert!(collector_listening(
            &paths,
            Path::new("/run/user/1000/atala/sensor.sock")
        ));
        // Connected, not listening.
        assert!(!collector_listening(
            &paths,
            Path::new("/run/user/1000/other.sock")
        ));
        assert!(collector_listening(
            &paths,
            Path::new("/run/user/1000/with space.sock")
        ));
        assert!(!collector_listening(
            &paths,
            Path::new("/run/user/1000/missing.sock")
        ));
        let empty = HostPaths::fixture(tmp.path().join("none"), None);
        assert!(!collector_listening(
            &empty,
            Path::new("/run/user/1000/atala/sensor.sock")
        ));
    }
}
