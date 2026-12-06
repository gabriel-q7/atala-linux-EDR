//! Decoding of [`RawEvent`](atala_sensor_common::RawEvent) records from the
//! ring buffer. Bytes are read at fixed offsets; nothing is cast.

use atala_sensor_common::{COMM_LEN, PATH_LEN, RAW_EVENT_SIZE, kind, offset};

/// A decoded kernel record. Strings are still raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRecord {
    pub kind: u32,
    pub tgid: u32,
    pub tid: u32,
    pub uid: u32,
    pub gid: u32,
    pub aux: u32,
    pub boot_ns: u64,
    pub comm: Vec<u8>,
    pub family: u16,
    pub protocol: u16,
    pub sport: u16,
    pub dport: u16,
    pub oldstate: u8,
    pub newstate: u8,
    pub flags: u16,
    pub saddr: [u8; 16],
    pub daddr: [u8; 16],
    pub path: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Short(usize),
    UnknownKind(u32),
    BadPathLen(u16),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Short(n) => write!(f, "record of {n} bytes, expected {RAW_EVENT_SIZE}"),
            Self::UnknownKind(k) => write!(f, "unknown record kind {k}"),
            Self::BadPathLen(n) => write!(f, "path length {n} exceeds {PATH_LEN}"),
        }
    }
}

impl std::error::Error for DecodeError {}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(a)
}

fn addr_at(b: &[u8], at: usize) -> [u8; 16] {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[at..at + 16]);
    a
}

/// Bytes up to the first NUL.
fn until_nul(b: &[u8]) -> Vec<u8> {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    b[..end].to_vec()
}

pub fn decode(b: &[u8]) -> Result<RawRecord, DecodeError> {
    if b.len() < RAW_EVENT_SIZE {
        return Err(DecodeError::Short(b.len()));
    }
    let k = u32_at(b, offset::KIND);
    if !matches!(k, kind::EXEC | kind::FORK | kind::EXIT | kind::INET_STATE) {
        return Err(DecodeError::UnknownKind(k));
    }
    let path_len = u16_at(b, offset::PATH_LEN);
    if usize::from(path_len) > PATH_LEN {
        return Err(DecodeError::BadPathLen(path_len));
    }
    let path = &b[offset::PATH..offset::PATH + usize::from(path_len)];
    Ok(RawRecord {
        kind: k,
        tgid: u32_at(b, offset::TGID),
        tid: u32_at(b, offset::TID),
        uid: u32_at(b, offset::UID),
        gid: u32_at(b, offset::GID),
        aux: u32_at(b, offset::AUX),
        boot_ns: u64_at(b, offset::BOOT_NS),
        comm: until_nul(&b[offset::COMM..offset::COMM + COMM_LEN]),
        family: u16_at(b, offset::FAMILY),
        protocol: u16_at(b, offset::PROTOCOL),
        sport: u16_at(b, offset::SPORT),
        dport: u16_at(b, offset::DPORT),
        oldstate: b[offset::OLDSTATE],
        newstate: b[offset::NEWSTATE],
        flags: u16_at(b, offset::FLAGS),
        saddr: addr_at(b, offset::SADDR),
        daddr: addr_at(b, offset::DADDR),
        path: until_nul(path),
    })
}

/// Build record bytes (tests and the synthetic fixtures of the collector).
#[cfg(test)]
pub(crate) fn encode(r: &RawRecord) -> Vec<u8> {
    let mut b = vec![0u8; RAW_EVENT_SIZE];
    let put32 =
        |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    let put16 =
        |b: &mut Vec<u8>, at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    put32(&mut b, offset::KIND, r.kind);
    put32(&mut b, offset::TGID, r.tgid);
    put32(&mut b, offset::TID, r.tid);
    put32(&mut b, offset::UID, r.uid);
    put32(&mut b, offset::GID, r.gid);
    put32(&mut b, offset::AUX, r.aux);
    b[offset::BOOT_NS..offset::BOOT_NS + 8].copy_from_slice(&r.boot_ns.to_le_bytes());
    b[offset::COMM..offset::COMM + r.comm.len()].copy_from_slice(&r.comm);
    put16(&mut b, offset::FAMILY, r.family);
    put16(&mut b, offset::PROTOCOL, r.protocol);
    put16(&mut b, offset::SPORT, r.sport);
    put16(&mut b, offset::DPORT, r.dport);
    b[offset::OLDSTATE] = r.oldstate;
    b[offset::NEWSTATE] = r.newstate;
    put16(&mut b, offset::FLAGS, r.flags);
    put16(&mut b, offset::PATH_LEN, r.path.len() as u16);
    b[offset::SADDR..offset::SADDR + 16].copy_from_slice(&r.saddr);
    b[offset::DADDR..offset::DADDR + 16].copy_from_slice(&r.daddr);
    b[offset::PATH..offset::PATH + r.path.len()].copy_from_slice(&r.path);
    b
}

#[cfg(test)]
pub(crate) fn sample(kind: u32) -> RawRecord {
    RawRecord {
        kind,
        tgid: 100,
        tid: 100,
        uid: 1000,
        gid: 1000,
        aux: 0,
        boot_ns: 5_000_000_000,
        comm: b"bash".to_vec(),
        family: 0,
        protocol: 0,
        sport: 0,
        dport: 0,
        oldstate: 0,
        newstate: 0,
        flags: 0,
        saddr: [0; 16],
        daddr: [0; 16],
        path: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut r = sample(kind::EXEC);
        r.path = b"/usr/bin/true".to_vec();
        r.flags = 1;
        assert_eq!(decode(&encode(&r)).unwrap(), r);
    }

    #[test]
    fn rejects_short_unknown_and_bad_length() {
        assert_eq!(decode(&[0; 10]), Err(DecodeError::Short(10)));
        let mut b = encode(&sample(kind::EXIT));
        b[0] = 99;
        assert_eq!(decode(&b), Err(DecodeError::UnknownKind(99)));
        let mut b = encode(&sample(kind::EXIT));
        b[offset::PATH_LEN..offset::PATH_LEN + 2].copy_from_slice(&999u16.to_le_bytes());
        assert_eq!(decode(&b), Err(DecodeError::BadPathLen(999)));
    }

    #[test]
    fn comm_stops_at_nul_even_without_terminator() {
        let mut r = sample(kind::EXIT);
        r.comm = b"0123456789abcdef".to_vec();
        assert_eq!(decode(&encode(&r)).unwrap().comm.len(), 16);
    }
}
