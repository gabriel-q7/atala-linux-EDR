//! Installed package inventory from the distribution package database.
//!
//! Supported: pacman (local database files), dpkg (status file) and rpm (via
//! `rpm -qa` with a fixed query format). Flatpak, Snap, language package
//! managers and manually installed software are not covered.

use std::time::Duration;

use serde::Serialize;

use super::{Coverage, Record, SourceReport};
use crate::platform::{self, HostPaths};

const PACMAN_DB: &str = "/var/lib/pacman/local";
const DPKG_STATUS: &str = "/var/lib/dpkg/status";
const RPM_DBS: [&str; 2] = ["/var/lib/rpm", "/usr/lib/sysimage/rpm"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Package {
    pub manager: String,
    pub name: String,
    pub version: String,
    /// Architecture, kept only when the same name is installed for more
    /// than one architecture (dpkg multi-arch, rpm multilib), where it
    /// tells the records apart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
}

impl Record for Package {
    fn key(&self) -> String {
        match &self.arch {
            Some(a) => format!("pkg:{}:{}:{a}", self.manager, self.name),
            None => format!("pkg:{}:{}", self.manager, self.name),
        }
    }
}

/// Keep `arch` only on packages whose name is installed more than once, so
/// keys stay unique and unchanged for everything else.
fn qualify_duplicates(records: &mut [Package]) {
    let mut count: std::collections::HashMap<(String, String), usize> = Default::default();
    for p in records.iter() {
        *count
            .entry((p.manager.clone(), p.name.clone()))
            .or_default() += 1;
    }
    for p in records.iter_mut() {
        if count[&(p.manager.clone(), p.name.clone())] < 2 {
            p.arch = None;
        }
    }
}

/// Package managers whose database is present.
pub fn detect_managers(paths: &HostPaths) -> Vec<&'static str> {
    let mut found = Vec::new();
    if paths.path(PACMAN_DB).is_dir() {
        found.push("pacman");
    }
    if paths.path(DPKG_STATUS).is_file() {
        found.push("dpkg");
    }
    if RPM_DBS.iter().any(|d| paths.path(d).is_dir()) {
        found.push("rpm");
    }
    found
}

/// Parse a pacman `desc` file into (name, version).
pub fn parse_pacman_desc(content: &str) -> Option<(String, String)> {
    let mut name = None;
    let mut version = None;
    let mut lines = content.lines();
    while let Some(line) = lines.next() {
        match line.trim() {
            "%NAME%" => name = lines.next().map(|v| v.trim().to_owned()),
            "%VERSION%" => version = lines.next().map(|v| v.trim().to_owned()),
            _ => {}
        }
    }
    Some((name.filter(|n| !n.is_empty())?, version?))
}

/// Parse dpkg's status file; only packages in state "installed" are returned.
pub fn parse_dpkg_status(content: &str) -> Vec<(String, String, Option<String>)> {
    content
        .split("\n\n")
        .filter_map(|stanza| {
            let field = |key: &str| {
                stanza
                    .lines()
                    .find_map(|l| l.strip_prefix(key).map(|v| v.trim().to_owned()))
            };
            let status = field("Status:")?;
            if status.split_whitespace().last() != Some("installed") {
                return None;
            }
            Some((
                field("Package:")?,
                field("Version:")?,
                field("Architecture:"),
            ))
        })
        .collect()
}

fn collect_pacman(paths: &HostPaths, out: &mut Vec<Package>) -> Result<usize, String> {
    let entries = std::fs::read_dir(paths.path(PACMAN_DB)).map_err(|e| format!("pacman: {e}"))?;
    let mut bad = 0;
    for entry in entries.flatten() {
        if !entry.path().is_dir() {
            continue;
        }
        match std::fs::read_to_string(entry.path().join("desc"))
            .ok()
            .and_then(|d| parse_pacman_desc(&d))
        {
            Some((name, version)) => out.push(Package {
                manager: "pacman".into(),
                name,
                version,
                arch: None,
            }),
            None => bad += 1,
        }
    }
    Ok(bad)
}

fn collect_dpkg(paths: &HostPaths, out: &mut Vec<Package>) -> Result<usize, String> {
    let text =
        std::fs::read_to_string(paths.path(DPKG_STATUS)).map_err(|e| format!("dpkg: {e}"))?;
    out.extend(
        parse_dpkg_status(&text)
            .into_iter()
            .map(|(name, version, arch)| Package {
                manager: "dpkg".into(),
                name,
                version,
                arch,
            }),
    );
    Ok(0)
}

fn collect_rpm(paths: &HostPaths, out: &mut Vec<Package>) -> Result<usize, String> {
    if !paths.is_live() {
        return Err("rpm: requires the live system".into());
    }
    let text = platform::run_command(
        "rpm",
        &[
            "-qa",
            "--qf",
            "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\n",
        ],
        Duration::from_secs(60),
    )
    .map_err(|e| format!("rpm: {e}"))?;
    out.extend(text.lines().filter_map(|l| {
        let mut f = l.split('\t');
        let (name, version, arch) = (f.next()?, f.next()?, f.next());
        Some(Package {
            manager: "rpm".into(),
            name: name.to_owned(),
            version: version.to_owned(),
            arch: arch
                .filter(|a| !a.is_empty() && *a != "(none)")
                .map(str::to_owned),
        })
    }));
    Ok(0)
}

pub fn collect(paths: &HostPaths) -> SourceReport<Package> {
    let managers = detect_managers(paths);
    if managers.is_empty() {
        return SourceReport::unavailable(
            "no supported package database found (pacman, dpkg, rpm)",
        );
    }
    let mut records = Vec::new();
    let mut problems = Vec::new();
    for m in &managers {
        let result = match *m {
            "pacman" => collect_pacman(paths, &mut records),
            "dpkg" => collect_dpkg(paths, &mut records),
            _ => collect_rpm(paths, &mut records),
        };
        match result {
            Ok(0) => {}
            Ok(bad) => problems.push(format!("{m}: {bad} unreadable package entries")),
            Err(e) => problems.push(e),
        }
    }
    qualify_duplicates(&mut records);
    records.sort_by(|a, b| (&a.manager, &a.name, &a.arch).cmp(&(&b.manager, &b.name, &b.arch)));
    let coverage = match (problems.is_empty(), records.is_empty()) {
        (true, _) => Coverage::Complete,
        (false, true) => Coverage::Unavailable(problems.join("; ")),
        (false, false) => Coverage::Partial(problems.join("; ")),
    };
    SourceReport {
        coverage,
        notes: vec![format!(
            "Package managers read: {}. Flatpak, Snap and manually installed software are not covered.",
            managers.join(", ")
        )],
        records,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn parses_pacman_desc() {
        let desc = "%NAME%\nbash\n\n%VERSION%\n5.3.020-1\n\n%DESC%\nThe GNU Bourne Again shell\n";
        assert_eq!(
            parse_pacman_desc(desc),
            Some(("bash".into(), "5.3.020-1".into()))
        );
        assert_eq!(parse_pacman_desc("%DESC%\nx\n"), None);
    }

    #[test]
    fn parses_only_installed_dpkg_packages() {
        let status = "Package: bash\nStatus: install ok installed\nVersion: 5.2-1\n\n\
                      Package: old\nStatus: deinstall ok config-files\nVersion: 1.0\n\n\
                      Package: coreutils\nStatus: install ok installed\nVersion: 9.4-2\n";
        let parsed = parse_dpkg_status(status);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1], ("coreutils".into(), "9.4-2".into(), None));
    }

    #[test]
    fn multi_arch_packages_get_distinct_keys() {
        let status = "Package: libc6\nStatus: install ok installed\nVersion: 2.39\nArchitecture: amd64\n\n\
                      Package: libc6\nStatus: install ok installed\nVersion: 2.39\nArchitecture: i386\n\n\
                      Package: bash\nStatus: install ok installed\nVersion: 5.2\nArchitecture: amd64\n";
        let tmp = TempDir::new("dpkg-multiarch");
        tmp.write("/var/lib/dpkg/status", status);
        std::fs::create_dir_all(tmp.path().join("var/lib/dpkg/info")).unwrap();
        let report = collect(&HostPaths::fixture(tmp.path(), None));
        let keys: Vec<String> = report.records.iter().map(|r| r.key()).collect();
        assert_eq!(
            keys,
            [
                "pkg:dpkg:bash",
                "pkg:dpkg:libc6:amd64",
                "pkg:dpkg:libc6:i386"
            ]
        );
    }

    #[test]
    fn collects_pacman_fixture_and_reports_bad_entries() {
        let tmp = TempDir::new("pacman");
        tmp.write(
            "/var/lib/pacman/local/bash-5.3-1/desc",
            "%NAME%\nbash\n\n%VERSION%\n5.3-1\n",
        );
        tmp.write("/var/lib/pacman/local/broken-1/desc", "nonsense\n");
        tmp.write("/var/lib/pacman/local/ALPM_DB_VERSION", "9\n");
        let report = collect(&HostPaths::fixture(tmp.path(), None));
        assert_eq!(report.records.len(), 1);
        assert_eq!(report.records[0].key(), "pkg:pacman:bash");
        assert!(matches!(report.coverage, Coverage::Partial(_)));
    }

    #[test]
    fn no_database_is_unavailable() {
        let tmp = TempDir::new("nopkg");
        let report = collect(&HostPaths::fixture(tmp.path(), None));
        assert!(matches!(report.coverage, Coverage::Unavailable(_)));
    }
}
