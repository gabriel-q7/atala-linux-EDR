//! TCP/UDP socket inventory from `/proc/net/{tcp,tcp6,udp,udp6}`.
//!
//! Collected: protocol, addresses, ports, state, owning UID and, where the
//! current user may inspect the process, the owning PID and process name.
//! No traffic or payload is observed.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use super::{Coverage, Record, SourceReport};
use crate::platform::HostPaths;

const TABLES: [(&str, &str); 4] = [
    ("tcp", "/proc/net/tcp"),
    ("tcp6", "/proc/net/tcp6"),
    ("udp", "/proc/net/udp"),
    ("udp6", "/proc/net/udp6"),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Socket {
    pub protocol: String,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    pub uid: u32,
    pub inode: u64,
    pub pid: Option<u32>,
    pub process: Option<String>,
    /// Tells apart sockets with the same addresses (`SO_REUSEPORT`
    /// listeners, one UDP port shared by several programs); set only for
    /// those, so other keys do not change.
    #[serde(skip)]
    pub key_qualifier: Option<String>,
}

impl Socket {
    fn base_key(&self) -> String {
        format!(
            "sock:{}:{}:{}:{}:{}",
            self.protocol,
            self.local_address,
            self.local_port,
            self.remote_address,
            self.remote_port
        )
    }
}

impl Record for Socket {
    fn key(&self) -> String {
        match &self.key_qualifier {
            Some(q) => format!("{}:{q}", self.base_key()),
            None => self.base_key(),
        }
    }
}

/// Make keys unique: sockets sharing addresses are qualified by owner uid
/// and program name, then by position (ordered by inode) if still equal.
fn qualify_duplicates(records: &mut [Socket]) {
    records.sort_by_key(|s| (s.base_key(), s.uid, s.process.clone(), s.inode));
    let mut count: HashMap<String, usize> = HashMap::new();
    for s in records.iter() {
        *count.entry(s.base_key()).or_default() += 1;
    }
    let mut seen: HashMap<String, usize> = HashMap::new();
    for s in records.iter_mut() {
        if count[&s.base_key()] < 2 {
            continue;
        }
        let q = format!("{}:{}", s.uid, s.process.as_deref().unwrap_or("?"));
        let n = seen.entry(format!("{}:{q}", s.base_key())).or_default();
        *n += 1;
        s.key_qualifier = Some(if *n == 1 { q } else { format!("{q}:{n}") });
    }
}

/// Decode an address as printed by the kernel: each 32-bit word is printed
/// as a hexadecimal number in host byte order.
pub fn decode_address(hex: &str) -> Option<IpAddr> {
    // Hex digits only: the IPv6 branch slices by byte offset, which would
    // panic inside a multi-byte character (found by the fuzz target
    // `inventory`, ADR 0013).
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let word = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    match hex.len() {
        8 => Some(IpAddr::V4(Ipv4Addr::from(word(hex)?))),
        32 => {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word(&hex[i * 8..i * 8 + 8])?);
            }
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn state_name(protocol: &str, code: &str) -> String {
    let tcp = protocol.starts_with("tcp");
    let name = match (tcp, code) {
        (true, "01") => "ESTABLISHED",
        (true, "02") => "SYN_SENT",
        (true, "03") => "SYN_RECV",
        (true, "04") => "FIN_WAIT1",
        (true, "05") => "FIN_WAIT2",
        (true, "06") => "TIME_WAIT",
        (true, "07") => "CLOSE",
        (true, "08") => "CLOSE_WAIT",
        (true, "09") => "LAST_ACK",
        (true, "0A") => "LISTEN",
        (true, "0B") => "CLOSING",
        (false, "01") => "ESTABLISHED",
        (false, "07") => "UNCONN",
        _ => return format!("UNKNOWN({code})"),
    };
    name.to_owned()
}

fn split_endpoint(s: &str) -> Option<(IpAddr, u16)> {
    let (addr, port) = s.split_once(':')?;
    Some((decode_address(addr)?, u16::from_str_radix(port, 16).ok()?))
}

/// Parse one `/proc/net/*` table. Malformed lines are skipped.
pub fn parse_table(content: &str, protocol: &str) -> Vec<Socket> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (local, local_port) = split_endpoint(f.get(1)?)?;
            let (remote, remote_port) = split_endpoint(f.get(2)?)?;
            Some(Socket {
                protocol: protocol.to_owned(),
                local_address: local.to_string(),
                local_port,
                remote_address: remote.to_string(),
                remote_port,
                state: state_name(protocol, f.get(3)?),
                uid: f.get(7)?.parse().ok()?,
                inode: f.get(9)?.parse().ok()?,
                pid: None,
                process: None,
                key_qualifier: None,
            })
        })
        .collect()
}

/// Map socket inode -> PID for every process whose `fd` directory is readable
/// by the current user.
fn socket_owners(paths: &HostPaths) -> HashMap<u64, u32> {
    let mut owners = HashMap::new();
    let Ok(procs) = std::fs::read_dir(paths.path("/proc")) else {
        return owners;
    };
    for p in procs.flatten() {
        let Some(pid) = p.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path()) {
                let t = target.to_string_lossy();
                if let Some(inode) = t
                    .strip_prefix("socket:[")
                    .and_then(|r| r.strip_suffix(']'))
                    .and_then(|n| n.parse::<u64>().ok())
                {
                    owners.entry(inode).or_insert(pid);
                }
            }
        }
    }
    owners
}

pub fn collect(paths: &HostPaths) -> SourceReport<Socket> {
    let mut records = Vec::new();
    let mut missing = Vec::new();
    for (protocol, file) in TABLES {
        match std::fs::read_to_string(paths.path(file)) {
            Ok(text) => records.extend(parse_table(&text, protocol)),
            Err(_) => missing.push(file),
        }
    }
    if missing.len() == TABLES.len() {
        return SourceReport::unavailable("no /proc/net socket table is readable");
    }

    let owners = socket_owners(paths);
    let mut unknown = 0usize;
    for s in &mut records {
        if s.inode == 0 {
            continue; // e.g. TIME_WAIT: no owning file descriptor exists
        }
        match owners.get(&s.inode) {
            Some(&pid) => {
                s.pid = Some(pid);
                s.process = std::fs::read_to_string(paths.path(&format!("/proc/{pid}/comm")))
                    .ok()
                    .map(|c| c.trim().to_owned());
            }
            None => unknown += 1,
        }
    }
    qualify_duplicates(&mut records);
    records.sort_by_key(|s| s.key());

    let mut notes = vec!["Unix domain, raw and packet sockets are not inventoried.".to_owned()];
    if !missing.is_empty() {
        notes.push(format!("Not present on this host: {}", missing.join(", ")));
    }
    SourceReport {
        coverage: if unknown == 0 {
            Coverage::Complete
        } else {
            Coverage::Partial(format!(
                "owning process unknown for {unknown} sockets (processes of other users require privileges)"
            ))
        },
        notes,
        records,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    #[test]
    fn sockets_sharing_addresses_get_distinct_keys() {
        let row = |uid: u32, inode: u64| {
            format!(
                "   0: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  {uid}        0 {inode}\n"
            )
        };
        let text = format!(
            "{HEADER}{}{}{}{}",
            row(1000, 11),
            row(1000, 12),
            row(0, 13),
            row(1000, 14).replace("14E9", "0035")
        );
        let mut recs = parse_table(&text, "udp");
        qualify_duplicates(&mut recs);
        let mut keys: Vec<String> = recs.iter().map(Record::key).collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "sock:udp:0.0.0.0:5353:0.0.0.0:0:0:?",
                "sock:udp:0.0.0.0:5353:0.0.0.0:0:1000:?",
                "sock:udp:0.0.0.0:5353:0.0.0.0:0:1000:?:2",
                "sock:udp:0.0.0.0:53:0.0.0.0:0",
            ]
        );
    }

    #[test]
    fn decodes_ipv4_and_ipv6_addresses() {
        if cfg!(target_endian = "little") {
            assert_eq!(
                decode_address("0100007F"),
                Some("127.0.0.1".parse().unwrap())
            );
            assert_eq!(
                decode_address("00000000000000000000000001000000"),
                Some("::1".parse().unwrap())
            );
        }
        assert_eq!(decode_address("XYZ"), None);
    }

    #[test]
    fn non_hex_addresses_are_rejected_without_panicking() {
        // 32 bytes with a two-byte character across the first word boundary.
        let odd = format!("{}\u{1b0}{}", "0".repeat(7), "0".repeat(23));
        assert_eq!(odd.len(), 32);
        assert_eq!(decode_address(&odd), None);
        assert_eq!(decode_address("+0000000"), None);
        let line = format!("   0: {odd}:0050 {odd}:0000 0A 0 0 0 0 0 1");
        assert!(parse_table(&line, "tcp6").is_empty());
    }

    #[test]
    fn parses_tcp_table() {
        let table = format!(
            "{HEADER}   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n\
             garbage line\n"
        );
        let s = parse_table(&table, "tcp");
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].local_port, 631);
        assert_eq!(s[0].state, "LISTEN");
        assert_eq!(s[0].inode, 12345);
        assert_eq!(state_name("udp", "07"), "UNCONN");
    }

    #[test]
    fn resolves_owner_from_fd_links() {
        let tmp = TempDir::new("net");
        tmp.write(
            "/proc/net/tcp",
            &format!("{HEADER}   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 999 1\n   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 555 1\n"),
        );
        tmp.write("/proc/42/comm", "sshd\n");
        std::fs::create_dir_all(tmp.path().join("proc/42/fd")).unwrap();
        std::os::unix::fs::symlink("socket:[999]", tmp.path().join("proc/42/fd/3")).unwrap();
        let report = collect(&HostPaths::fixture(tmp.path(), None));
        let ssh = report.records.iter().find(|s| s.local_port == 22).unwrap();
        assert_eq!(ssh.pid, Some(42));
        assert_eq!(ssh.process.as_deref(), Some("sshd"));
        assert!(matches!(report.coverage, Coverage::Partial(r) if r.contains("1 sockets")));
    }

    #[test]
    fn no_tables_is_unavailable() {
        let tmp = TempDir::new("nonet");
        let report = collect(&HostPaths::fixture(tmp.path(), None));
        assert!(matches!(report.coverage, Coverage::Unavailable(_)));
    }
}
