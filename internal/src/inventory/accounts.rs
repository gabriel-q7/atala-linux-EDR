//! Local user and group inventory from `/etc/passwd` and `/etc/group`.
//!
//! `/etc/shadow` is never read. The GECOS field (often a person's real name)
//! is not collected.

use serde::Serialize;

use super::{Coverage, Record, SourceReport};
use crate::platform::HostPaths;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

impl Record for User {
    fn key(&self) -> String {
        format!("user:{}", self.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Group {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

impl Record for Group {
    fn key(&self) -> String {
        format!("group:{}", self.name)
    }
}

fn is_skippable(line: &str) -> bool {
    let t = line.trim();
    t.is_empty() || t.starts_with('#')
}

/// Parse `/etc/passwd`. Returns users and the number of malformed or
/// unsupported (NIS `+`/`-`) lines.
pub fn parse_passwd(content: &str) -> (Vec<User>, usize) {
    let mut users = Vec::new();
    let mut bad = 0;
    for line in content.lines().filter(|l| !is_skippable(l)) {
        let f: Vec<&str> = line.split(':').collect();
        let parsed = (f.len() == 7 && !f[0].starts_with(['+', '-']))
            .then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?)))
            .flatten();
        match parsed {
            Some((uid, gid)) => users.push(User {
                name: f[0].to_owned(),
                uid,
                gid,
                home: f[5].to_owned(),
                shell: f[6].to_owned(),
            }),
            None => bad += 1,
        }
    }
    (users, bad)
}

/// Parse `/etc/group`. Returns groups and the number of malformed lines.
pub fn parse_group(content: &str) -> (Vec<Group>, usize) {
    let mut groups = Vec::new();
    let mut bad = 0;
    for line in content.lines().filter(|l| !is_skippable(l)) {
        let f: Vec<&str> = line.split(':').collect();
        match (f.len() == 4 && !f[0].starts_with(['+', '-']))
            .then(|| f[2].parse::<u32>().ok())
            .flatten()
        {
            Some(gid) => groups.push(Group {
                name: f[0].to_owned(),
                gid,
                members: f[3]
                    .split(',')
                    .filter(|m| !m.is_empty())
                    .map(str::to_owned)
                    .collect(),
            }),
            None => bad += 1,
        }
    }
    (groups, bad)
}

const NSS_NOTE: &str = "Only local account files are read; accounts from other NSS sources \
                        (LDAP, SSSD, systemd-homed, DynamicUser) are not included.";

fn report<T>(records: Vec<T>, bad: usize, file: &str, extra_note: Option<&str>) -> SourceReport<T> {
    let mut notes = vec![NSS_NOTE.to_owned()];
    notes.extend(extra_note.map(str::to_owned));
    SourceReport {
        coverage: if bad == 0 {
            Coverage::Complete
        } else {
            Coverage::Partial(format!(
                "{bad} malformed or unsupported lines in {file} were skipped"
            ))
        },
        notes,
        records,
    }
}

pub fn collect_users(paths: &HostPaths) -> SourceReport<User> {
    match std::fs::read_to_string(paths.path("/etc/passwd")) {
        Ok(text) => {
            let (users, bad) = parse_passwd(&text);
            report(
                users,
                bad,
                "/etc/passwd",
                Some("Password hashes and GECOS (real name) fields are not collected."),
            )
        }
        Err(e) => SourceReport::unavailable(format!("cannot read /etc/passwd: {e}")),
    }
}

pub fn collect_groups(paths: &HostPaths) -> SourceReport<Group> {
    match std::fs::read_to_string(paths.path("/etc/group")) {
        Ok(text) => {
            let (groups, bad) = parse_group(&text);
            report(groups, bad, "/etc/group", None)
        }
        Err(e) => SourceReport::unavailable(format!("cannot read /etc/group: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwd_excludes_gecos_and_counts_bad_lines() {
        let text = "# comment\nroot:x:0:0:root:/root:/bin/bash\n\
                    alice:x:1000:1000:Alice Real Name,,,:/home/alice:/bin/zsh\n\
                    broken:x:notanumber:0::/:/bin/sh\n+nisuser::::::\n\n";
        let (users, bad) = parse_passwd(text);
        assert_eq!(users.len(), 2);
        assert_eq!(bad, 2);
        assert_eq!(users[1].home, "/home/alice");
        let json = serde_json::to_string(&users).unwrap();
        assert!(!json.contains("Alice Real Name"));
    }

    #[test]
    fn group_members_are_split() {
        let (groups, bad) = parse_group("wheel:x:998:alice,bob\nempty:x:5:\nbad:x\n");
        assert_eq!(bad, 1);
        assert_eq!(groups[0].members, vec!["alice", "bob"]);
        assert!(groups[1].members.is_empty());
        assert_eq!(groups[0].key(), "group:wheel");
    }
}
