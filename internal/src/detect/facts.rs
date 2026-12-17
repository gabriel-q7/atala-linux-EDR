//! Turning stored records into [`Fact`]s.
//!
//! Facts carry only data Atala already stores: executable paths, task
//! names, IDs, addresses and ports for events; metadata and verdicts for
//! changes; inventory fields for baseline differences. No command lines,
//! environment or file contents.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use atala_protocol::event::{Event, EventData, normalize_path};

use super::{Fact, FactSource};
use crate::watch::{Category, ChangeKind, Entry};
use crate::watch_store::StoredChange;

fn file_name(path: &str) -> Option<&str> {
    path.rsplit('/').next().filter(|n| !n.is_empty())
}

fn dir_name(path: &str) -> Option<&str> {
    match path.rfind('/') {
        Some(0) => Some("/"),
        Some(i) => Some(&path[..i]),
        None => None,
    }
}

fn put_path(fields: &mut BTreeMap<String, String>, prefix: &str, path: &str) {
    fields.insert(format!("{prefix}path"), path.to_owned());
    if let Some(n) = file_name(path) {
        fields.insert(format!("{prefix}name"), n.to_owned());
    }
    if prefix.is_empty() {
        if let Some(d) = dir_name(path) {
            fields.insert("dir".into(), d.to_owned());
        }
    }
}

/// Coarse address class used by network rules.
pub fn ip_scope(ip: IpAddr) -> &'static str {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            if a.is_loopback() {
                "loopback"
            } else if a.is_unspecified() {
                "unspecified"
            } else if a.is_link_local() {
                "link_local"
            } else if a.is_multicast() || a.is_broadcast() {
                "multicast"
            } else if a.is_private() || (o[0] == 100 && (64..128).contains(&o[1])) {
                "private"
            } else {
                "public"
            }
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            if a.is_loopback() {
                "loopback"
            } else if a.is_unspecified() {
                "unspecified"
            } else if s[0] & 0xffc0 == 0xfe80 {
                "link_local"
            } else if a.is_multicast() {
                "multicast"
            } else if s[0] & 0xfe00 == 0xfc00 {
                "private"
            } else {
                "public"
            }
        }
    }
}

/// Executable path per process, learned from exec events of the same
/// sensor session (PIDs are only meaningful within one session).
#[derive(Debug, Default)]
pub struct Lineage {
    /// Program path and, for a script, its interpreter.
    paths: HashMap<(i64, u32), (String, Option<String>)>,
}

/// Most processes remembered; beyond this, lineage is cleared and rebuilt.
const MAX_LINEAGE: usize = 200_000;

impl Lineage {
    pub fn observe(&mut self, session: i64, e: &Event) {
        match &e.data {
            EventData::ProcessExec { .. } => {
                if self.paths.len() >= MAX_LINEAGE {
                    self.paths.clear();
                }
                if let Some((path, _)) = exec_path(&e.data) {
                    self.paths
                        .insert((session, e.process.pid), (path, exec_interpreter(&e.data)));
                }
            }
            EventData::ProcessExit {} => {
                self.paths.remove(&(session, e.process.pid));
            }
            _ => {}
        }
    }

    pub fn path_of(&self, session: i64, pid: u32) -> Option<&str> {
        self.paths.get(&(session, pid)).map(|(p, _)| p.as_str())
    }

    /// The interpreter of the process's program when it is a script.
    pub fn interpreter_of(&self, session: i64, pid: u32) -> Option<&str> {
        self.paths
            .get(&(session, pid))
            .and_then(|(_, i)| i.as_deref())
    }
}

/// The interpreter the collector recorded for a script exec, normalized.
pub fn exec_interpreter(data: &EventData) -> Option<String> {
    match data {
        EventData::ProcessExec {
            interpreter: Some(i),
            ..
        } => Some(normalize_path(i)),
        _ => None,
    }
}

/// The program path of an exec event: the collector's resolved path, else
/// the given path normalized (`/tmp/../tmp//x` → `/tmp/x`). The flag is
/// true when the path is relative or a descriptor and could not be
/// resolved: rules then see the raw text.
pub fn exec_path(data: &EventData) -> Option<(String, bool)> {
    let EventData::ProcessExec {
        path,
        resolved_path,
        ..
    } = data
    else {
        return None;
    };
    Some(match resolved_path {
        Some(r) => (normalize_path(r), false),
        None => (
            normalize_path(path),
            atala_protocol::event::exec_path_needs_resolving(path),
        ),
    })
}

/// Executable paths in merged-/usr top-level directories (`/bin/sudo`,
/// `/sbin/x`, `/usr/sbin/x` on Arch) are not the paths integrity recorded;
/// try the canonical path of those.
fn integrity_of<'a>(exe: &'a ExecutableState, path: &str) -> Option<&'a (String, Option<String>)> {
    if let Some(v) = exe.get(path) {
        return Some(v);
    }
    let aliased = [
        "/bin/",
        "/sbin/",
        "/lib/",
        "/lib64/",
        "/lib32/",
        "/usr/sbin/",
    ]
    .iter()
    .any(|p| path.starts_with(p));
    if !aliased {
        return None;
    }
    let canonical = std::fs::canonicalize(path).ok()?;
    exe.get(canonical.to_str()?)
}

/// Integrity verdict and owning package per executable path, from the
/// latest reconciliation.
pub type ExecutableState = HashMap<String, (String, Option<String>)>;

pub fn executable_state(entries: &[Entry]) -> ExecutableState {
    entries
        .iter()
        .filter(|e| e.category == Category::Executables)
        .filter_map(|e| {
            e.integrity.as_ref().map(|i| {
                (
                    e.path.clone(),
                    (i.verdict.name().to_owned(), i.package.clone()),
                )
            })
        })
        .collect()
}

/// Build the fact for one event and update `lineage`. The parent is
/// looked up before this event is recorded.
pub fn event_fact(
    id: i64,
    session: i64,
    e: &Event,
    lineage: &mut Lineage,
    exe: &ExecutableState,
) -> Fact {
    let p = &e.process;
    let mut f = BTreeMap::new();
    f.insert("kind".into(), e.kind().to_owned());
    f.insert("session".into(), session.to_string());
    f.insert("pid".into(), p.pid.to_string());
    f.insert("uid".into(), p.uid.to_string());
    f.insert("gid".into(), p.gid.to_string());
    f.insert("comm".into(), p.comm.clone());
    if let Some(pp) = p.ppid {
        f.insert("ppid".into(), pp.to_string());
        if let Some(parent) = lineage.path_of(session, pp) {
            let parent = parent.to_owned();
            put_path(&mut f, "parent_", &parent);
        }
    }
    let path = match &e.data {
        EventData::ProcessExec {
            path: raw,
            path_truncated,
            ..
        } => {
            f.insert("path_truncated".into(), path_truncated.to_string());
            let (path, unresolved) = exec_path(&e.data).unwrap_or_default();
            if &path != raw {
                f.insert("path_raw".into(), raw.clone());
            }
            if unresolved {
                f.insert("path_unresolved".into(), "true".into());
            }
            Some((path, exec_interpreter(&e.data)))
        }
        _ => {
            let program = |pid: u32| {
                lineage.path_of(session, pid).map(|path| {
                    (
                        path.to_owned(),
                        lineage.interpreter_of(session, pid).map(str::to_owned),
                    )
                })
            };
            match program(p.pid) {
                Some(own) => Some(own),
                // Forked during this session without an exec of its own: it
                // still runs its parent's program.
                None if p.parent_source == atala_protocol::event::ParentSource::Fork => {
                    let inherited = p.ppid.and_then(program);
                    if inherited.is_some() {
                        f.insert("path_inherited".into(), "true".into());
                    }
                    inherited
                }
                None => None,
            }
        }
    };
    let (path, interpreter) = match path {
        Some((path, interpreter)) => (Some(path), interpreter),
        None => (None, None),
    };
    if let Some(i) = &interpreter {
        f.insert("interpreter".into(), i.clone());
        if let Some(n) = file_name(i) {
            f.insert("interpreter_name".into(), n.to_owned());
        }
    }
    if let Some(path) = &path {
        put_path(&mut f, "", path);
        if let Some((verdict, package)) = integrity_of(exe, path) {
            f.insert("integrity".into(), verdict.clone());
            if let Some(pkg) = package {
                f.insert("package".into(), pkg.clone());
            }
        }
    }
    match &e.data {
        EventData::NetConnect {
            local_addr,
            local_port,
            remote_addr,
            remote_port,
        } => {
            f.insert("local_addr".into(), local_addr.to_string());
            f.insert("local_port".into(), local_port.to_string());
            f.insert("local_scope".into(), ip_scope(*local_addr).into());
            f.insert("remote_addr".into(), remote_addr.to_string());
            f.insert("remote_port".into(), remote_port.to_string());
            f.insert("remote_scope".into(), ip_scope(*remote_addr).into());
        }
        EventData::NetListen {
            local_addr,
            local_port,
        } => {
            f.insert("local_addr".into(), local_addr.to_string());
            f.insert("local_port".into(), local_port.to_string());
            f.insert("local_scope".into(), ip_scope(*local_addr).into());
        }
        _ => {}
    }
    lineage.observe(session, e);
    let who = path.clone().unwrap_or_else(|| p.comm.clone());
    let mut summary = format!("{} {} (pid {}, uid {})", e.kind(), e.detail(), p.pid, p.uid);
    if !matches!(e.data, EventData::ProcessExec { .. }) {
        summary = format!("{} by {who} (pid {}, uid {})", e.kind(), p.pid, p.uid);
        let d = e.detail();
        if !d.is_empty() {
            summary.push_str(&format!(": {d}"));
        }
    } else if let Some(parent) = f.get("parent_path") {
        summary.push_str(&format!(", parent {parent}"));
    }
    Fact {
        source: FactSource::Event,
        time: e.time_unix_ns / 1_000_000_000,
        subject: who,
        reference: format!("event #{id}"),
        summary,
        fields: f,
    }
}

/// Attributes of a change exposed to rules, before and after.
const CHANGE_ATTRS: &[&str] = &["type", "link_target", "mode", "owner", "package", "verdict"];

fn setid(mode: &str) -> bool {
    u32::from_str_radix(mode, 8).is_ok_and(|m| m & 0o6000 != 0)
}

/// Build the fact for one recorded change. `current` is the latest stored
/// state of the same path (fills attributes the change did not touch);
/// `package_activity` says whether the package database changed since the
/// reconciliation before the one that found the change.
pub fn change_fact(
    c: &StoredChange,
    package_activity: Option<bool>,
    current: Option<&Entry>,
) -> Fact {
    let ch = &c.change;
    let mut f = BTreeMap::new();
    f.insert("kind".into(), ch.kind.name().to_owned());
    f.insert("category".into(), ch.category.name().to_owned());
    put_path(&mut f, "", &ch.path);
    if let Some(r) = &ch.reason {
        f.insert("reason".into(), r.clone());
    }
    let mut changed: Vec<&str> = Vec::new();
    let (mut added, mut removed) = (0u32, 0u32);
    for fc in &ch.fields {
        if fc.field == "ssh_key" {
            added += u32::from(fc.after.is_some());
            removed += u32::from(fc.before.is_some());
        } else if CHANGE_ATTRS.contains(&fc.field.as_str()) {
            if let Some(a) = &fc.after {
                f.insert(fc.field.clone(), a.clone());
            }
            if let Some(b) = &fc.before {
                f.insert(format!("{}_before", fc.field), b.clone());
            }
        }
        if !changed.contains(&fc.field.as_str()) {
            changed.push(&fc.field);
        }
    }
    if !changed.is_empty() && ch.kind == ChangeKind::Modified {
        changed.sort_unstable();
        f.insert("changed".into(), changed.join(","));
    }
    if ch.category == Category::SshKeys {
        f.insert("keys_added".into(), added.to_string());
        f.insert("keys_removed".into(), removed.to_string());
    }
    if ch.kind != ChangeKind::Removed {
        if let Some(e) = current.filter(|e| e.path == ch.path && e.category == ch.category) {
            let mut fill = |k: &str, v: Option<String>| {
                if let Some(v) = v {
                    f.entry(k.to_owned()).or_insert(v);
                }
            };
            fill("type", Some(e.file_type.clone()));
            fill("link_target", e.link_target.clone());
            fill("mode", e.mode.clone());
            fill("owner", e.uid.zip(e.gid).map(|(u, g)| format!("{u}:{g}")));
            if let Some(i) = &e.integrity {
                fill("verdict", Some(i.verdict.name().to_owned()));
                fill("package", i.package.clone());
            }
        }
    }
    if let Some(owner) = f.get("owner").cloned() {
        if let Some(uid) = owner.split(':').next() {
            f.insert("owner_uid".into(), uid.to_owned());
        }
    }
    if let Some(m) = f.get("mode").cloned() {
        f.insert("setid".into(), setid(&m).to_string());
    }
    if let Some(m) = f.get("mode_before").cloned() {
        f.insert("setid_before".into(), setid(&m).to_string());
    }
    if let Some(p) = package_activity {
        f.insert("package_activity".into(), p.to_string());
    }
    let detail = ch.detail();
    let summary = format!(
        "{} {} {}{}",
        ch.category.name(),
        ch.kind.name(),
        ch.path,
        if detail.is_empty() {
            String::new()
        } else {
            format!(" ({detail})")
        }
    );
    Fact {
        source: FactSource::Change,
        time: c.detected_at_unix,
        subject: ch.path.clone(),
        reference: format!("change #{}", c.id),
        summary,
        fields: f,
    }
}

/// Inventory record identity and its stored JSON.
pub type SnapshotRecords = BTreeMap<(String, String), String>;

/// Inventory sources compared with the baseline. Processes change all the
/// time and are left out.
pub const BASELINE_SOURCES: &[&str] = &[
    "users", "groups", "services", "sockets", "packages", "files",
];

fn flatten(source: &str, data: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(data) else {
        return out;
    };
    for (k, v) in map {
        if !super::rule::BASELINE_FIELDS.contains(&k.as_str())
            || matches!(k.as_str(), "kind" | "inventory" | "key" | "changed")
        {
            continue;
        }
        let s = match v {
            serde_json::Value::String(s) => s,
            serde_json::Value::Bool(b) => b.to_string(),
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::Array(a) => a
                .iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(","),
            _ => continue,
        };
        out.insert(k, s);
    }
    if source == "sockets" {
        if let Some(ip) = out
            .get("local_address")
            .and_then(|a| a.parse::<IpAddr>().ok())
        {
            out.insert("local_scope".into(), ip_scope(ip).into());
        }
    }
    out
}

/// Differences between `latest` and `baseline` that are new since
/// `previous` (the snapshot evaluated by the last detection run), so the
/// same difference is reported once, not on every snapshot.
pub fn baseline_facts(
    snapshot_id: i64,
    time: u64,
    baseline: &SnapshotRecords,
    previous: Option<&SnapshotRecords>,
    latest: &SnapshotRecords,
) -> Vec<Fact> {
    let mut out = Vec::new();
    let mk = |kind: &str, (src, key): &(String, String), data: &str, changed: Option<String>| {
        let mut f = flatten(src, data);
        f.insert("kind".into(), kind.to_owned());
        f.insert("inventory".into(), src.clone());
        f.insert("key".into(), key.clone());
        if let Some(c) = changed {
            f.insert("changed".into(), c);
        }
        Fact {
            source: FactSource::Baseline,
            time,
            subject: key.clone(),
            reference: format!("snapshot #{snapshot_id} {key}"),
            summary: format!("{src} {key} {kind} relative to the baseline snapshot"),
            fields: f,
        }
    };
    for (id, data) in latest {
        if !BASELINE_SOURCES.contains(&id.0.as_str()) {
            continue;
        }
        let prev = previous.map(|p| p.get(id));
        match baseline.get(id) {
            None if prev.is_none_or(|p| p.is_none()) => out.push(mk("added", id, data, None)),
            Some(b) if b != data && prev.is_none_or(|p| p != Some(data)) => {
                let (fb, fa) = (flatten(&id.0, b), flatten(&id.0, data));
                // Only fields that differ from the baseline *and* changed
                // since the previous snapshot: a difference already
                // reported is not reported again when another field moves.
                let fp = prev.flatten().map(|p| flatten(&id.0, p));
                let mut names: Vec<&str> = fa
                    .keys()
                    .chain(fb.keys())
                    .filter(|k| fa.get(*k) != fb.get(*k))
                    .filter(|k| fp.as_ref().is_none_or(|fp| fp.get(*k) != fa.get(*k)))
                    .map(String::as_str)
                    .collect();
                names.sort_unstable();
                names.dedup();
                if !names.is_empty() {
                    out.push(mk("changed", id, data, Some(names.join(","))));
                }
            }
            _ => {}
        }
    }
    for (id, data) in baseline {
        if !BASELINE_SOURCES.contains(&id.0.as_str()) || latest.contains_key(id) {
            continue;
        }
        if previous.is_none_or(|p| p.contains_key(id)) {
            out.push(mk("removed", id, data, None));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use atala_protocol::event::{ParentSource, Process};

    fn ev(pid: u32, ppid: u32, data: EventData) -> Event {
        Event {
            seq: 1,
            time_unix_ns: 5_000_000_000,
            boot_ns: 1,
            process: Process {
                pid,
                tid: pid,
                uid: 1000,
                gid: 1000,
                comm: "x".into(),
                ppid: Some(ppid),
                parent_source: ParentSource::Fork,
            },
            data,
        }
    }

    fn exec(path: &str, resolved: Option<&str>) -> EventData {
        EventData::ProcessExec {
            path: path.into(),
            path_truncated: false,
            resolved_path: resolved.map(Into::into),
            interpreter: None,
        }
    }

    #[test]
    fn exec_paths_use_resolution_and_flag_the_rest() {
        let mut l = Lineage::default();
        let exe = ExecutableState::default();
        let f = event_fact(
            1,
            1,
            &ev(20, 1, exec("./run", Some("/tmp/w/run"))),
            &mut l,
            &exe,
        );
        assert_eq!(f.get("path"), Some("/tmp/w/run"));
        assert_eq!(f.get("dir"), Some("/tmp/w"));
        assert_eq!(f.get("path_raw"), Some("./run"));
        assert_eq!(f.get("path_unresolved"), None);

        let f = event_fact(2, 1, &ev(21, 1, exec("./run", None)), &mut l, &exe);
        assert_eq!(f.get("path"), Some("./run"));
        assert_eq!(f.get("path_unresolved"), Some("true"));

        let f = event_fact(3, 1, &ev(22, 1, exec("/tmp/../tmp//x", None)), &mut l, &exe);
        assert_eq!(f.get("path"), Some("/tmp/x"));
        assert_eq!(f.get("path_raw"), Some("/tmp/../tmp//x"));
        assert_eq!(f.get("path_unresolved"), None);

        let f = event_fact(
            4,
            1,
            &ev(23, 1, exec("/dev/fd/3", Some("/memfd:p (deleted)"))),
            &mut l,
            &exe,
        );
        assert_eq!(f.get("path"), Some("/memfd:p (deleted)"));
    }

    #[test]
    fn forked_children_inherit_the_parent_program() {
        let mut l = Lineage::default();
        let exe = ExecutableState::default();
        event_fact(1, 1, &ev(30, 1, exec("/tmp/x", None)), &mut l, &exe);
        // pid 31 forked from 30 and connects without exec'ing.
        let connect = EventData::NetListen {
            local_addr: "127.0.0.1".parse().unwrap(),
            local_port: 4444,
        };
        let f = event_fact(2, 1, &ev(31, 30, connect.clone()), &mut l, &exe);
        assert_eq!(f.get("path"), Some("/tmp/x"));
        assert_eq!(f.get("path_inherited"), Some("true"));
        // A parent read from /proc is not proof the child runs its program.
        let mut e = ev(32, 30, connect);
        e.process.parent_source = ParentSource::Procfs;
        let f = event_fact(3, 1, &e, &mut l, &exe);
        assert_eq!(f.get("path"), None);
    }

    #[test]
    fn event_facts_carry_lineage_and_scopes() {
        let mut l = Lineage::default();
        let exe: ExecutableState = [(
            "/usr/bin/firefox".to_owned(),
            ("verified".to_owned(), Some("firefox".to_owned())),
        )]
        .into_iter()
        .collect();
        let parent = event_fact(
            1,
            7,
            &ev(
                10,
                1,
                EventData::ProcessExec {
                    path: "/usr/bin/firefox".into(),
                    path_truncated: false,
                    resolved_path: None,
                    interpreter: None,
                },
            ),
            &mut l,
            &exe,
        );
        assert_eq!(parent.get("integrity"), Some("verified"));
        assert_eq!(parent.get("package"), Some("firefox"));
        let child = event_fact(
            2,
            7,
            &ev(
                11,
                10,
                EventData::ProcessExec {
                    path: "/usr/bin/bash".into(),
                    path_truncated: false,
                    resolved_path: None,
                    interpreter: None,
                },
            ),
            &mut l,
            &exe,
        );
        assert_eq!(child.get("parent_path"), Some("/usr/bin/firefox"));
        assert_eq!(child.get("parent_name"), Some("firefox"));
        assert_eq!(child.get("name"), Some("bash"));
        assert_eq!(child.get("dir"), Some("/usr/bin"));
        assert_eq!(child.time, 5);
        // Another session does not share PIDs.
        let other = event_fact(
            3,
            8,
            &ev(
                12,
                10,
                EventData::ProcessExec {
                    path: "/usr/bin/sh".into(),
                    path_truncated: false,
                    resolved_path: None,
                    interpreter: None,
                },
            ),
            &mut l,
            &exe,
        );
        assert_eq!(other.get("parent_path"), None);
        let net = event_fact(
            4,
            7,
            &ev(
                11,
                10,
                EventData::NetConnect {
                    local_addr: "10.0.0.2".parse().unwrap(),
                    local_port: 40000,
                    remote_addr: "203.0.113.9".parse().unwrap(),
                    remote_port: 4444,
                },
            ),
            &mut l,
            &exe,
        );
        assert_eq!(net.subject, "/usr/bin/bash");
        assert_eq!(net.get("remote_scope"), Some("public"));
        assert_eq!(net.get("local_scope"), Some("private"));
        assert_eq!(ip_scope("::1".parse().unwrap()), "loopback");
        assert_eq!(ip_scope("::ffff:127.0.0.1".parse().unwrap()), "loopback");
        assert_eq!(ip_scope("fd00::1".parse().unwrap()), "private");
        assert_eq!(ip_scope("0.0.0.0".parse().unwrap()), "unspecified");
    }

    #[test]
    fn script_interpreter_follows_the_process_and_its_forks() {
        let mut l = Lineage::default();
        let exe = ExecutableState::default();
        let script = event_fact(
            1,
            7,
            &ev(
                20,
                1,
                EventData::ProcessExec {
                    path: "/home/u/scan.sh".into(),
                    path_truncated: false,
                    resolved_path: None,
                    interpreter: Some("/usr/bin/bash".into()),
                },
            ),
            &mut l,
            &exe,
        );
        assert_eq!(script.get("name"), Some("scan.sh"));
        assert_eq!(script.get("interpreter"), Some("/usr/bin/bash"));
        assert_eq!(script.get("interpreter_name"), Some("bash"));
        let connect = || EventData::NetConnect {
            local_addr: "192.0.2.10".parse().unwrap(),
            local_port: 0,
            remote_addr: "192.0.2.10".parse().unwrap(),
            remote_port: 80,
        };
        // The script's own connection, then one from a forked subshell.
        let own = event_fact(2, 7, &ev(20, 1, connect()), &mut l, &exe);
        assert_eq!(own.get("interpreter_name"), Some("bash"));
        let sub = event_fact(3, 7, &ev(21, 20, connect()), &mut l, &exe);
        assert_eq!(sub.get("path"), Some("/home/u/scan.sh"));
        assert_eq!(sub.get("path_inherited"), Some("true"));
        assert_eq!(sub.get("interpreter_name"), Some("bash"));
        // A later exec of a binary replaces the program and its interpreter.
        event_fact(4, 7, &ev(20, 1, exec("/usr/bin/curl", None)), &mut l, &exe);
        let after = event_fact(5, 7, &ev(20, 1, connect()), &mut l, &exe);
        assert_eq!(after.get("name"), Some("curl"));
        assert_eq!(after.get("interpreter"), None);
    }

    fn recs(items: &[(&str, &str, &str)]) -> SnapshotRecords {
        items
            .iter()
            .map(|(s, k, d)| (((*s).to_owned(), (*k).to_owned()), (*d).to_owned()))
            .collect()
    }

    #[test]
    fn baseline_differences_are_reported_once() {
        let base = recs(&[
            (
                "users",
                "user:a",
                r#"{"name":"a","uid":1000,"gid":1000,"home":"/home/a","shell":"/bin/bash"}"#,
            ),
            (
                "users",
                "user:old",
                r#"{"name":"old","uid":1001,"gid":1001,"home":"/h","shell":"/bin/sh"}"#,
            ),
        ]);
        let latest = recs(&[
            (
                "users",
                "user:a",
                r#"{"name":"a","uid":1000,"gid":1000,"home":"/home/a","shell":"/bin/zsh"}"#,
            ),
            (
                "users",
                "user:evil",
                r#"{"name":"evil","uid":0,"gid":0,"home":"/","shell":"/bin/sh"}"#,
            ),
            ("processes", "1:1", r#"{"pid":1}"#),
        ]);
        let f = baseline_facts(5, 99, &base, None, &latest);
        let kinds: Vec<(&str, &str)> = f
            .iter()
            .map(|f| (f.subject.as_str(), f.get("kind").unwrap()))
            .collect();
        assert!(kinds.contains(&("user:evil", "added")));
        assert!(kinds.contains(&("user:a", "changed")));
        assert!(kinds.contains(&("user:old", "removed")));
        assert_eq!(f.len(), 3);
        let evil = f.iter().find(|f| f.subject == "user:evil").unwrap();
        assert_eq!(evil.get("uid"), Some("0"));
        let a = f.iter().find(|f| f.subject == "user:a").unwrap();
        assert_eq!(a.get("changed"), Some("shell"));
        // Already seen in the previous snapshot: nothing new.
        assert!(baseline_facts(6, 100, &base, Some(&latest), &latest).is_empty());

        // Another field moves later: only that field is reported.
        let mut later = latest.clone();
        later.insert(
            ("users".into(), "user:a".into()),
            r#"{"name":"a","uid":1000,"gid":1000,"home":"/srv/a","shell":"/bin/zsh"}"#.into(),
        );
        let f = baseline_facts(7, 101, &base, Some(&latest), &later);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].get("changed"), Some("home"));
    }

    #[test]
    fn setid_from_mode() {
        assert!(setid("4755"));
        assert!(setid("2755"));
        assert!(!setid("0755"));
        assert!(!setid("zz"));
    }
}
