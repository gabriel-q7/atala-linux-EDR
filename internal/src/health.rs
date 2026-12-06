//! Health checks: which Atala capabilities work on this host right now.
//!
//! Unimplemented components are reported as `unavailable`, never as `ok`.

use std::path::Path;
use std::time::Duration;

use serde::Serialize;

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
                        "{}: {} snapshots, {baseline}, {size_mb} of {max_mb} MB",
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

/// Run all checks. `config` is the result of loading configuration.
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

    checks.push(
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
        },
    );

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

    checks.push(match std::fs::metadata(paths.path("/proc/net/tcp")) {
        Ok(_) => check("sockets", CheckStatus::Ok, "/proc/net readable"),
        Err(e) => check(
            "sockets",
            CheckStatus::Unavailable,
            format!("/proc/net/tcp: {e}"),
        ),
    });

    let (state_dir, max_mb) = match config {
        Ok(c) => (
            c.config.state_dir(paths, euid),
            c.config.retention.max_database_mb,
        ),
        Err(_) => {
            let d = crate::config::Config::default();
            (d.state_dir(paths, euid), d.retention.max_database_mb)
        }
    };
    checks.push(storage_check(state_dir.as_deref(), max_mb));

    checks.push(check(
        "kernel_sensor",
        CheckStatus::Unavailable,
        "not implemented (planned for Phase 2)",
    ));
    checks.push(check(
        "monitoring",
        CheckStatus::Unavailable,
        "no continuous monitoring; inventory runs only on demand",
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
