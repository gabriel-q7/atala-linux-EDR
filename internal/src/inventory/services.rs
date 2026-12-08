//! systemd unit inventory (services, sockets, timers and path units, which
//! are the unit types relevant to persistence).
//!
//! Uses read-only `systemctl list-unit-files` / `list-units` with fixed
//! arguments, plus a scan of the standard unit directories to find unit file
//! paths. Unit descriptions are not collected.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;

use super::{Coverage, Record, SourceReport};
use crate::platform::{self, CommandError, HostPaths};

const UNIT_TYPES: &str = "--type=service,socket,timer,path";
const SUFFIXES: [&str; 4] = [".service", ".socket", ".timer", ".path"];
const TIMEOUT: Duration = Duration::from_secs(15);

const SYSTEM_DIRS: [&str; 5] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];
/// User unit directories in systemd's search order (systemd.unit(5)), so
/// the first file found for a unit is the one systemd loads. `~/` is the
/// user's home; runtime and generator directories are left out.
const USER_DIRS: [&str; 9] = [
    "~/.config/systemd/user",
    "/etc/xdg/systemd/user",
    "/etc/systemd/user",
    "/run/systemd/user",
    "~/.local/share/systemd/user",
    "/usr/local/share/systemd/user",
    "/usr/share/systemd/user",
    "/usr/local/lib/systemd/user",
    "/usr/lib/systemd/user",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    System,
    User,
}

impl Scope {
    fn name(self) -> &'static str {
        match self {
            Scope::System => "system",
            Scope::User => "user",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Service {
    pub scope: Scope,
    pub unit: String,
    /// enabled, disabled, static, masked, ... (from list-unit-files)
    pub unit_file_state: Option<String>,
    pub load: Option<String>,
    pub active: Option<String>,
    pub sub: Option<String>,
    pub path: Option<String>,
}

impl Record for Service {
    fn key(&self) -> String {
        format!("unit:{}:{}", self.scope.name(), self.unit)
    }
}

fn relevant(unit: &str) -> bool {
    SUFFIXES.iter().any(|s| unit.ends_with(s))
}

/// Parse `systemctl list-unit-files --no-legend --plain` output.
pub fn parse_unit_files(output: &str) -> Vec<(String, String)> {
    output
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            Some((f.next()?.to_owned(), f.next()?.to_owned()))
        })
        .filter(|(u, _)| relevant(u))
        .collect()
}

/// Parse `systemctl list-units --all --no-legend --plain` output into
/// (unit, load, active, sub). The description column is ignored.
pub fn parse_units(output: &str) -> Vec<(String, String, String, String)> {
    output
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let unit = f.next()?.to_owned();
            Some((
                unit,
                f.next()?.to_owned(),
                f.next()?.to_owned(),
                f.next()?.to_owned(),
            ))
        })
        .filter(|(u, ..)| relevant(u))
        .collect()
}

/// Map unit name -> first unit file found in precedence order.
fn scan_unit_dirs(dirs: &[&Path]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_file_like = entry.file_type().map(|t| !t.is_dir()).unwrap_or(false);
            if is_file_like && relevant(&name) {
                map.entry(name)
                    .or_insert_with(|| entry.path().to_string_lossy().into_owned());
            }
        }
    }
    map
}

/// Merge systemctl output and unit-file paths into records.
pub fn merge(
    scope: Scope,
    unit_files: Vec<(String, String)>,
    units: Vec<(String, String, String, String)>,
    paths: &BTreeMap<String, String>,
) -> Vec<Service> {
    let mut map: BTreeMap<String, Service> = BTreeMap::new();
    let blank = |unit: &str| Service {
        scope,
        unit: unit.to_owned(),
        unit_file_state: None,
        load: None,
        active: None,
        sub: None,
        path: paths.get(unit).cloned(),
    };
    for (unit, state) in unit_files {
        map.entry(unit.clone())
            .or_insert_with(|| blank(&unit))
            .unit_file_state = Some(state);
    }
    for (unit, load, active, sub) in units {
        let svc = map.entry(unit.clone()).or_insert_with(|| blank(&unit));
        svc.load = Some(load);
        svc.active = Some(active);
        svc.sub = Some(sub);
    }
    map.into_values().collect()
}

fn systemctl(scope: Scope, args: &[&str]) -> Result<String, CommandError> {
    let mut full: Vec<&str> = Vec::with_capacity(args.len() + 4);
    if scope == Scope::User {
        full.push("--user");
    }
    full.extend_from_slice(args);
    full.extend_from_slice(&["--no-legend", "--no-pager", "--plain"]);
    platform::run_command("systemctl", &full, TIMEOUT)
}

fn collect_scope(paths: &HostPaths, scope: Scope) -> Result<Vec<Service>, CommandError> {
    let unit_files = parse_unit_files(&systemctl(scope, &["list-unit-files", UNIT_TYPES])?);
    let units = parse_units(&systemctl(scope, &["list-units", "--all", UNIT_TYPES])?);
    let dirs: Vec<std::path::PathBuf> = match scope {
        Scope::System => SYSTEM_DIRS.iter().map(|d| paths.path(d)).collect(),
        Scope::User => USER_DIRS.iter().filter_map(|d| paths.resolve(d)).collect(),
    };
    let dir_refs: Vec<&Path> = dirs.iter().map(|p| p.as_path()).collect();
    Ok(merge(scope, unit_files, units, &scan_unit_dirs(&dir_refs)))
}

pub fn collect(paths: &HostPaths, euid: Option<u32>) -> SourceReport<Service> {
    if !paths.is_live() {
        return SourceReport::unavailable("service inventory requires the live system (systemctl)");
    }
    if platform::read_trimmed(&paths.path("/proc/1/comm"))
        .ok()
        .as_deref()
        != Some("systemd")
    {
        return SourceReport::unavailable(
            "PID 1 is not systemd; non-systemd init systems are not supported yet",
        );
    }
    let mut records = match collect_scope(paths, Scope::System) {
        Ok(r) => r,
        Err(e) => return SourceReport::unavailable(format!("systemctl (system): {e}")),
    };
    let mut notes = vec![
        "Unit types: service, socket, timer, path. Descriptions are not collected.".to_owned(),
    ];
    let coverage = if euid == Some(0) {
        notes.push("Running as root: per-user units of desktop users are not listed.".into());
        Coverage::Complete
    } else {
        match collect_scope(paths, Scope::User) {
            Ok(user) => {
                records.extend(user);
                Coverage::Complete
            }
            Err(e) => Coverage::Partial(format!("user units not listed: systemctl --user: {e}")),
        }
    };
    SourceReport {
        coverage,
        notes,
        records,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn parses_systemctl_outputs_and_ignores_irrelevant_units() {
        let files = "sshd.service disabled disabled\nfstrim.timer enabled enabled\n\
                     dev-sda.device static -\n";
        assert_eq!(
            parse_unit_files(files),
            vec![
                ("sshd.service".to_owned(), "disabled".to_owned()),
                ("fstrim.timer".to_owned(), "enabled".to_owned())
            ]
        );
        let units = "cups.service loaded active running CUPS Scheduler with spaces\n\
                     dev-disk-by\\x2dlabel.device loaded active plugged Disk Model XYZ\n";
        let parsed = parse_units(units);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].3, "running");
    }

    #[test]
    fn merge_combines_states_and_paths() {
        let tmp = TempDir::new("units");
        tmp.write("/etc/systemd/system/cups.service", "[Unit]\n");
        tmp.write("/usr/lib/systemd/system/cups.service", "[Unit]\n");
        tmp.write("/usr/lib/systemd/system/fstrim.timer", "[Unit]\n");
        let etc = tmp.path().join("etc/systemd/system");
        let usr = tmp.path().join("usr/lib/systemd/system");
        let paths = scan_unit_dirs(&[etc.as_path(), usr.as_path()]);
        assert!(paths["cups.service"].ends_with("etc/systemd/system/cups.service"));

        let merged = merge(
            Scope::System,
            vec![
                ("cups.service".into(), "enabled".into()),
                ("fstrim.timer".into(), "enabled".into()),
            ],
            vec![(
                "cups.service".into(),
                "loaded".into(),
                "active".into(),
                "running".into(),
            )],
            &paths,
        );
        assert_eq!(merged.len(), 2);
        let cups = &merged[0];
        assert_eq!(cups.unit_file_state.as_deref(), Some("enabled"));
        assert_eq!(cups.active.as_deref(), Some("active"));
        assert_eq!(cups.key(), "unit:system:cups.service");
        assert_eq!(merged[1].active, None);
    }

    #[test]
    fn fixture_is_reported_unavailable() {
        let report = collect(&HostPaths::fixture("/nonexistent", None), Some(1000));
        assert!(matches!(report.coverage, Coverage::Unavailable(_)));
    }
}
