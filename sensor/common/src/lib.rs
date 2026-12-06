//! Binary layout shared by the eBPF programs (`sensor/ebpf`) and user space.
//!
//! The kernel side writes one fixed-size [`RawEvent`] per observation into
//! the `EVENTS` ring buffer. User space never casts bytes to this struct; it
//! decodes fields at the offsets in [`offset`], which are checked against the
//! struct layout at compile time below. All integers are little-endian
//! (`bpfel` target, x86_64 and aarch64 hosts).

#![no_std]

/// Ring buffer map with [`RawEvent`] records.
pub const MAP_EVENTS: &str = "EVENTS";
/// Per-CPU `u64` counter of records lost because the ring buffer was full.
pub const MAP_DROPS: &str = "DROPS";
/// `u64` array with tracepoint field offsets and enabled sources ([`config`]).
pub const MAP_CONFIG: &str = "CONFIG";

/// Program names (functions in `sensor/ebpf`) and their tracepoints.
pub const PROGRAMS: &[(&str, &str, &str)] = &[
    ("atala_exec", "sched", "sched_process_exec"),
    ("atala_fork", "sched", "sched_process_fork"),
    ("atala_exit", "sched", "sched_process_exit"),
    ("atala_inet_state", "sock", "inet_sock_set_state"),
];

/// Record kinds ([`RawEvent::kind`]).
pub mod kind {
    pub const EXEC: u32 = 1;
    pub const FORK: u32 = 2;
    pub const EXIT: u32 = 3;
    pub const INET_STATE: u32 = 4;
}

/// Bits of `config[SOURCES]`.
pub mod source {
    /// `sched_process_exec` and `sched_process_fork` (lineage).
    pub const EXEC: u64 = 1 << 0;
    /// `sched_process_exit` (thread-group leaders only).
    pub const EXIT: u64 = 1 << 1;
    /// `inet_sock_set_state`: TCP connect attempts and listens.
    pub const NETWORK: u64 = 1 << 2;
}

/// Indexes into the `CONFIG` map. Offsets are byte offsets into the
/// tracepoint record, read by user space from tracefs `format` files.
/// A value of 0 means "unknown"; no field used here lives at offset 0.
pub mod config {
    pub const SOURCES: u32 = 0;
    pub const EXEC_FILENAME: u32 = 1;
    pub const FORK_CHILD_PID: u32 = 2;
    pub const NET_OLDSTATE: u32 = 3;
    pub const NET_NEWSTATE: u32 = 4;
    pub const NET_SPORT: u32 = 5;
    pub const NET_DPORT: u32 = 6;
    pub const NET_FAMILY: u32 = 7;
    pub const NET_PROTOCOL: u32 = 8;
    pub const NET_SADDR: u32 = 9;
    pub const NET_DADDR: u32 = 10;
    pub const NET_SADDR_V6: u32 = 11;
    pub const NET_DADDR_V6: u32 = 12;
    /// Number of entries in the map.
    pub const LEN: u32 = 16;
}

/// Tracepoint field offsets must be below this value. The eBPF programs mask
/// every offset with `MAX_FIELD_OFFSET - 1` so the verifier sees a bounded
/// value (it rejects `ctx + unbounded`); user space refuses larger offsets.
pub const MAX_FIELD_OFFSET: u64 = 1024;

pub const COMM_LEN: usize = 16;
/// Executable path bytes captured per exec; longer paths are truncated and
/// flagged.
pub const PATH_LEN: usize = 256;

/// `RawEvent::flags` bits.
pub mod flag {
    /// The executable path did not fit in `PATH_LEN` bytes.
    pub const PATH_TRUNCATED: u16 = 1 << 0;
    /// Reading the executable path failed.
    pub const PATH_ERROR: u16 = 1 << 1;
}

/// TCP states as defined in `include/net/tcp_states.h`.
pub mod tcp {
    pub const ESTABLISHED: u8 = 1;
    pub const SYN_SENT: u8 = 2;
    pub const CLOSE: u8 = 7;
    pub const LISTEN: u8 = 10;
}

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const IPPROTO_TCP: u16 = 6;

/// One observation. Fixed size so the ring buffer reservation never depends
/// on event data.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawEvent {
    pub kind: u32,
    /// Thread-group id (the user-visible PID) of the current task.
    pub tgid: u32,
    /// Thread id of the current task.
    pub tid: u32,
    pub uid: u32,
    pub gid: u32,
    /// Kind-specific: FORK = child PID.
    pub aux: u32,
    /// `bpf_ktime_get_boot_ns()`.
    pub boot_ns: u64,
    pub comm: [u8; COMM_LEN],
    pub family: u16,
    pub protocol: u16,
    pub sport: u16,
    pub dport: u16,
    pub oldstate: u8,
    pub newstate: u8,
    pub flags: u16,
    pub path_len: u16,
    pub _pad: u16,
    pub saddr: [u8; 16],
    pub daddr: [u8; 16],
    pub path: [u8; PATH_LEN],
}

/// Byte offsets of [`RawEvent`] fields.
pub mod offset {
    pub const KIND: usize = 0;
    pub const TGID: usize = 4;
    pub const TID: usize = 8;
    pub const UID: usize = 12;
    pub const GID: usize = 16;
    pub const AUX: usize = 20;
    pub const BOOT_NS: usize = 24;
    pub const COMM: usize = 32;
    pub const FAMILY: usize = 48;
    pub const PROTOCOL: usize = 50;
    pub const SPORT: usize = 52;
    pub const DPORT: usize = 54;
    pub const OLDSTATE: usize = 56;
    pub const NEWSTATE: usize = 57;
    pub const FLAGS: usize = 58;
    pub const PATH_LEN: usize = 60;
    pub const SADDR: usize = 64;
    pub const DADDR: usize = 80;
    pub const PATH: usize = 96;
}

pub const RAW_EVENT_SIZE: usize = core::mem::size_of::<RawEvent>();

const _: () = {
    use core::mem::offset_of;
    assert!(offset_of!(RawEvent, kind) == offset::KIND);
    assert!(offset_of!(RawEvent, tgid) == offset::TGID);
    assert!(offset_of!(RawEvent, tid) == offset::TID);
    assert!(offset_of!(RawEvent, uid) == offset::UID);
    assert!(offset_of!(RawEvent, gid) == offset::GID);
    assert!(offset_of!(RawEvent, aux) == offset::AUX);
    assert!(offset_of!(RawEvent, boot_ns) == offset::BOOT_NS);
    assert!(offset_of!(RawEvent, comm) == offset::COMM);
    assert!(offset_of!(RawEvent, family) == offset::FAMILY);
    assert!(offset_of!(RawEvent, protocol) == offset::PROTOCOL);
    assert!(offset_of!(RawEvent, sport) == offset::SPORT);
    assert!(offset_of!(RawEvent, dport) == offset::DPORT);
    assert!(offset_of!(RawEvent, oldstate) == offset::OLDSTATE);
    assert!(offset_of!(RawEvent, newstate) == offset::NEWSTATE);
    assert!(offset_of!(RawEvent, flags) == offset::FLAGS);
    assert!(offset_of!(RawEvent, path_len) == offset::PATH_LEN);
    assert!(offset_of!(RawEvent, saddr) == offset::SADDR);
    assert!(offset_of!(RawEvent, daddr) == offset::DADDR);
    assert!(offset_of!(RawEvent, path) == offset::PATH);
    assert!(RAW_EVENT_SIZE == offset::PATH + PATH_LEN);
};
