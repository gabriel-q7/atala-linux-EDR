//! Raw kernel records to [`Event`]s.
//!
//! Parent tracking: `sched_process_fork` records fill a bounded
//! `child → parent PID` table; exec and exit events take their parent from
//! it. Processes started before the sensor fall back to `/proc/<pid>/stat`.
//! Reparenting after a parent exits is not tracked.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use atala_sensor_common::{AF_INET, AF_INET6, IPPROTO_TCP, flag, kind, tcp};

use crate::event::{Event, EventData, ParentSource, Process};
use crate::raw::RawRecord;

pub struct Normalizer {
    lineage: HashMap<u32, u32>,
    capacity: usize,
    seq: u64,
    /// `CLOCK_REALTIME - CLOCK_BOOTTIME`, in nanoseconds.
    clock_offset_ns: i128,
    /// procfs root for parent fallback; `None` disables it.
    procfs: Option<PathBuf>,
    pub lineage_overflow: u64,
    /// When dead processes were last swept from a full lineage table. A
    /// sweep checks `/proc` once per entry, so it runs at most once per
    /// [`SWEEP_INTERVAL`]; a fork storm on a full table would otherwise
    /// sweep on every fork.
    last_sweep: Option<std::time::Instant>,
}

const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

impl Normalizer {
    pub fn new(capacity: usize, procfs: Option<PathBuf>) -> Self {
        Self {
            lineage: HashMap::new(),
            capacity,
            seq: 0,
            clock_offset_ns: 0,
            procfs,
            lineage_overflow: 0,
            last_sweep: None,
        }
    }

    pub fn set_clock_offset(&mut self, offset_ns: i128) {
        self.clock_offset_ns = offset_ns;
    }

    pub fn lineage_len(&self) -> usize {
        self.lineage.len()
    }

    fn procfs_ppid(&self, pid: u32) -> Option<u32> {
        let root = self.procfs.as_ref()?;
        let stat = std::fs::read_to_string(root.join(pid.to_string()).join("stat")).ok()?;
        // Fields after the last ')' (comm may contain spaces and parens).
        let rest = &stat[stat.rfind(')')? + 1..];
        rest.split_whitespace().nth(1)?.parse().ok()
    }

    fn parent(&self, pid: u32) -> (Option<u32>, ParentSource) {
        if let Some(&p) = self.lineage.get(&pid) {
            return (Some(p), ParentSource::Fork);
        }
        match self.procfs_ppid(pid) {
            Some(p) => (Some(p), ParentSource::Procfs),
            None => (None, ParentSource::Unknown),
        }
    }

    fn remember(&mut self, child: u32, parent: u32) {
        if self.lineage.len() >= self.capacity && !self.lineage.contains_key(&child) {
            // Drop entries for processes that no longer exist before giving up.
            let due = self
                .last_sweep
                .is_none_or(|t| t.elapsed() >= SWEEP_INTERVAL);
            if let (Some(root), true) = (&self.procfs, due) {
                self.lineage
                    .retain(|pid, _| root.join(pid.to_string()).exists());
                self.last_sweep = Some(std::time::Instant::now());
            }
            if self.lineage.len() >= self.capacity {
                self.lineage_overflow += 1;
                return;
            }
        }
        self.lineage.insert(child, parent);
    }

    /// Normalize one record. Fork records and network transitions that are
    /// not reported return `None`.
    pub fn handle(&mut self, r: &RawRecord) -> Option<Event> {
        let data = match r.kind {
            kind::FORK => {
                self.remember(r.aux, r.tgid);
                return None;
            }
            kind::EXEC => EventData::ProcessExec {
                path: String::from_utf8_lossy(&r.path).into_owned(),
                // A path the kernel probe could not read is sent empty and
                // marked incomplete; the collector may resolve it.
                path_truncated: r.flags & (flag::PATH_TRUNCATED | flag::PATH_ERROR) != 0,
                resolved_path: None,
                interpreter: None,
            },
            kind::EXIT => EventData::ProcessExit {},
            kind::INET_STATE => net_data(r)?,
            _ => return None,
        };
        let (ppid, parent_source) = self.parent(r.tgid);
        if r.kind == kind::EXIT {
            self.lineage.remove(&r.tgid);
        }
        self.seq += 1;
        let time = i128::from(r.boot_ns) + self.clock_offset_ns;
        Some(Event {
            seq: self.seq,
            time_unix_ns: u64::try_from(time.max(0)).unwrap_or(u64::MAX),
            boot_ns: r.boot_ns,
            process: Process {
                pid: r.tgid,
                tid: r.tid,
                uid: r.uid,
                gid: r.gid,
                comm: String::from_utf8_lossy(&r.comm).into_owned(),
                ppid,
                parent_source,
            },
            data,
        })
    }
}

fn addr(family: u16, bytes: &[u8; 16]) -> Option<IpAddr> {
    match family {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(*bytes))),
        _ => None,
    }
}

fn net_data(r: &RawRecord) -> Option<EventData> {
    if r.protocol != IPPROTO_TCP {
        return None;
    }
    let local = addr(r.family, &r.saddr)?;
    if r.oldstate == tcp::CLOSE && r.newstate == tcp::SYN_SENT {
        Some(EventData::NetConnect {
            local_addr: local,
            local_port: r.sport,
            remote_addr: addr(r.family, &r.daddr)?,
            remote_port: r.dport,
        })
    } else if r.newstate == tcp::LISTEN {
        Some(EventData::NetListen {
            local_addr: local,
            local_port: r.sport,
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raw::sample;

    #[test]
    fn fork_then_exec_then_exit_tracks_parent() {
        let mut n = Normalizer::new(16, None);
        n.set_clock_offset(1_000);
        let mut fork = sample(kind::FORK);
        fork.tgid = 50;
        fork.aux = 51;
        assert!(n.handle(&fork).is_none());

        let mut exec = sample(kind::EXEC);
        exec.tgid = 51;
        exec.tid = 51;
        exec.path = b"/usr/bin/true".to_vec();
        let e = n.handle(&exec).unwrap();
        assert_eq!(e.process.ppid, Some(50));
        assert_eq!(e.process.parent_source, ParentSource::Fork);
        assert_eq!(e.seq, 1);
        assert_eq!(e.time_unix_ns, 5_000_001_000);
        assert_eq!(e.detail(), "/usr/bin/true");

        let mut exit = sample(kind::EXIT);
        exit.tgid = 51;
        let e = n.handle(&exit).unwrap();
        assert_eq!(e.kind(), "process_exit");
        assert_eq!(e.process.ppid, Some(50));
        assert_eq!(n.lineage_len(), 0);
    }

    #[test]
    fn unknown_parent_without_procfs() {
        let mut n = Normalizer::new(16, None);
        let e = n.handle(&sample(kind::EXEC)).unwrap();
        assert_eq!(e.process.ppid, None);
        assert_eq!(e.process.parent_source, ParentSource::Unknown);
    }

    #[test]
    fn procfs_fallback_parses_stat_with_parens() {
        let dir = std::env::temp_dir().join(format!("atala-norm-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("100")).unwrap();
        std::fs::write(dir.join("100/stat"), "100 (a) b) S 77 100 100 0").unwrap();
        let mut n = Normalizer::new(16, Some(dir.clone()));
        let e = n.handle(&sample(kind::EXEC)).unwrap();
        assert_eq!(e.process.ppid, Some(77));
        assert_eq!(e.process.parent_source, ParentSource::Procfs);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn lineage_table_is_bounded() {
        let mut n = Normalizer::new(2, None);
        for child in 1..=5 {
            let mut f = sample(kind::FORK);
            f.aux = child;
            n.handle(&f);
        }
        assert_eq!(n.lineage_len(), 2);
        assert_eq!(n.lineage_overflow, 3);
    }

    #[test]
    fn network_transitions() {
        let mut n = Normalizer::new(16, None);
        let mut r = sample(kind::INET_STATE);
        r.protocol = IPPROTO_TCP;
        r.family = AF_INET;
        r.saddr[..4].copy_from_slice(&[127, 0, 0, 1]);
        r.daddr[..4].copy_from_slice(&[127, 0, 0, 1]);
        r.sport = 40000;
        r.dport = 8080;
        r.oldstate = tcp::CLOSE;
        r.newstate = tcp::SYN_SENT;
        assert_eq!(
            n.handle(&r).unwrap().detail(),
            "127.0.0.1:40000 -> 127.0.0.1:8080"
        );

        r.oldstate = tcp::CLOSE;
        r.newstate = tcp::LISTEN;
        r.family = AF_INET6;
        r.saddr = [0; 16];
        assert_eq!(n.handle(&r).unwrap().detail(), "[::]:40000");

        r.oldstate = tcp::SYN_SENT;
        r.newstate = tcp::ESTABLISHED;
        assert!(n.handle(&r).is_none(), "only connect attempts and listens");
        r.protocol = 17;
        r.newstate = tcp::LISTEN;
        assert!(n.handle(&r).is_none(), "TCP only");
    }
}
