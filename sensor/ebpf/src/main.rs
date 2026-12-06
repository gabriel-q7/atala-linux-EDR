//! Atala's eBPF programs. Observation only.
//!
//! Each program reads its tracepoint record, writes one fixed-size
//! [`RawEvent`] into the `EVENTS` ring buffer and returns. When the ring
//! buffer is full the record is dropped and the per-CPU `DROPS` counter is
//! incremented; nothing ever blocks or changes kernel behaviour.
//!
//! Tracepoint field offsets come from user space (`CONFIG` map), which reads
//! them from tracefs. No helper that modifies state is used: no
//! `bpf_send_signal`, `bpf_override_return` or `bpf_probe_write_user`.
//!
//! `unsafe` is unavoidable here (helpers, raw pointers into the ring
//! buffer); it is confined to this crate, which is not a workspace member.

#![no_std]
#![no_main]

use atala_sensor_common::{
    AF_INET, AF_INET6, IPPROTO_TCP, MAX_FIELD_OFFSET, PATH_LEN, RawEvent, config, flag, kind,
    source, tcp,
};
use aya_ebpf::EbpfContext;
use aya_ebpf::helpers::{
    bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_boot_ns,
    bpf_probe_read_kernel_str_bytes,
};
use aya_ebpf::macros::{map, tracepoint};
use aya_ebpf::maps::{Array, PerCpuArray, RingBuf};
use aya_ebpf::programs::TracePointContext;

/// Default 1 MiB; user space overrides the size from `sensor.ring_buffer_kib`.
#[map(name = "EVENTS")]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

#[map(name = "DROPS")]
static DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[map(name = "CONFIG")]
static CONFIG: Array<u64> = Array::with_max_entries(config::LEN, 0);

#[inline(always)]
fn cfg(index: u32) -> u64 {
    CONFIG.get(index).copied().unwrap_or(0)
}

/// Field offset from `CONFIG`, masked so the verifier can bound
/// `ctx + offset` (user space guarantees offsets < MAX_FIELD_OFFSET).
#[inline(always)]
fn field_offset(index: u32) -> usize {
    (cfg(index) & (MAX_FIELD_OFFSET - 1)) as usize
}

#[inline(always)]
fn enabled(bit: u64) -> bool {
    cfg(config::SOURCES) & bit != 0
}

#[inline(always)]
fn count_drop() {
    if let Some(counter) = DROPS.get_ptr_mut(0) {
        // SAFETY: per-CPU slot owned by this CPU while the program runs.
        unsafe { *counter += 1 };
    }
}

/// Fill the fields common to every record. `ev` points into a reserved ring
/// buffer slot.
#[inline(always)]
unsafe fn header(ev: *mut RawEvent, k: u32) {
    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();
    unsafe {
        (*ev).kind = k;
        (*ev).tgid = (pid_tgid >> 32) as u32;
        (*ev).tid = pid_tgid as u32;
        (*ev).uid = uid_gid as u32;
        (*ev).gid = (uid_gid >> 32) as u32;
        (*ev).aux = 0;
        (*ev).boot_ns = bpf_ktime_get_boot_ns();
        (*ev).comm = bpf_get_current_comm().unwrap_or([0; 16]);
        (*ev).family = 0;
        (*ev).protocol = 0;
        (*ev).sport = 0;
        (*ev).dport = 0;
        (*ev).oldstate = 0;
        (*ev).newstate = 0;
        (*ev).flags = 0;
        (*ev).path_len = 0;
        (*ev)._pad = 0;
        (*ev).saddr = [0; 16];
        (*ev).daddr = [0; 16];
    }
}

/// Emit a record with only the common header (EXIT) or header + `aux` (FORK).
#[inline(always)]
fn emit_simple(k: u32, aux: u32) {
    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        count_drop();
        return;
    };
    let ev = entry.as_mut_ptr();
    unsafe {
        header(ev, k);
        (*ev).aux = aux;
    }
    entry.submit(0);
}

#[tracepoint]
pub fn atala_exec(ctx: TracePointContext) -> u32 {
    let off = field_offset(config::EXEC_FILENAME);
    if !enabled(source::EXEC) || off == 0 {
        return 0;
    }
    // SAFETY: offset of a __data_loc u32 taken from the tracefs format.
    let Ok(loc) = (unsafe { ctx.read_at::<u32>(off) }) else {
        return 0;
    };
    let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
        count_drop();
        return 0;
    };
    let ev = entry.as_mut_ptr();
    unsafe {
        header(ev, kind::EXEC);
        let data = (ctx.as_ptr() as *const u8).add((loc & 0xFFFF) as usize);
        let stored_len = (loc >> 16) as usize; // includes the trailing NUL
        match bpf_probe_read_kernel_str_bytes(data, &mut *core::ptr::addr_of_mut!((*ev).path)) {
            Ok(s) => {
                (*ev).path_len = s.len() as u16;
                if stored_len > PATH_LEN {
                    (*ev).flags = flag::PATH_TRUNCATED;
                }
            }
            Err(_) => (*ev).flags = flag::PATH_ERROR,
        }
    }
    entry.submit(0);
    0
}

#[tracepoint]
pub fn atala_fork(ctx: TracePointContext) -> u32 {
    let off = field_offset(config::FORK_CHILD_PID);
    if !enabled(source::EXEC) || off == 0 {
        return 0;
    }
    // SAFETY: offset of `pid_t child_pid` from the tracefs format.
    if let Ok(child) = unsafe { ctx.read_at::<u32>(off) } {
        emit_simple(kind::FORK, child);
    }
    0
}

#[tracepoint]
pub fn atala_exit(_ctx: TracePointContext) -> u32 {
    if !enabled(source::EXIT) {
        return 0;
    }
    let pid_tgid = bpf_get_current_pid_tgid();
    // Thread-group leaders only: one record per process.
    if (pid_tgid >> 32) as u32 == pid_tgid as u32 {
        emit_simple(kind::EXIT, 0);
    }
    0
}

#[inline(always)]
unsafe fn read_u16(ctx: &TracePointContext, index: u32) -> Option<u16> {
    let off = field_offset(index);
    if off == 0 {
        return None;
    }
    unsafe { ctx.read_at::<u16>(off) }.ok()
}

#[inline(always)]
unsafe fn read_i32(ctx: &TracePointContext, index: u32) -> Option<i32> {
    let off = field_offset(index);
    if off == 0 {
        return None;
    }
    unsafe { ctx.read_at::<i32>(off) }.ok()
}

#[tracepoint]
pub fn atala_inet_state(ctx: TracePointContext) -> u32 {
    if !enabled(source::NETWORK) {
        return 0;
    }
    let _ = unsafe { try_inet_state(&ctx) };
    0
}

unsafe fn try_inet_state(ctx: &TracePointContext) -> Option<()> {
    unsafe {
        if read_u16(ctx, config::NET_PROTOCOL)? != IPPROTO_TCP {
            return None;
        }
        let old = read_i32(ctx, config::NET_OLDSTATE)? as u8;
        let new = read_i32(ctx, config::NET_NEWSTATE)? as u8;
        let connect = old == tcp::CLOSE && new == tcp::SYN_SENT;
        if !connect && new != tcp::LISTEN {
            return None;
        }
        let family = read_u16(ctx, config::NET_FAMILY)?;
        let (s_idx, d_idx) = match family {
            AF_INET => (config::NET_SADDR, config::NET_DADDR),
            AF_INET6 => (config::NET_SADDR_V6, config::NET_DADDR_V6),
            _ => return None,
        };
        let (s_off, d_off) = (field_offset(s_idx), field_offset(d_idx));
        if s_off == 0 || d_off == 0 {
            return None;
        }
        let sport = read_u16(ctx, config::NET_SPORT)?;
        let dport = read_u16(ctx, config::NET_DPORT)?;

        let Some(mut entry) = EVENTS.reserve::<RawEvent>(0) else {
            count_drop();
            return None;
        };
        let ev = entry.as_mut_ptr();
        header(ev, kind::INET_STATE);
        (*ev).family = family;
        (*ev).protocol = IPPROTO_TCP;
        (*ev).sport = sport;
        (*ev).dport = dport;
        (*ev).oldstate = old;
        (*ev).newstate = new;
        if family == AF_INET {
            let s = ctx.read_at::<[u8; 4]>(s_off).unwrap_or([0; 4]);
            let d = ctx.read_at::<[u8; 4]>(d_off).unwrap_or([0; 4]);
            (*ev).saddr = [s[0], s[1], s[2], s[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            (*ev).daddr = [d[0], d[1], d[2], d[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        } else {
            (*ev).saddr = ctx.read_at::<[u8; 16]>(s_off).unwrap_or([0; 16]);
            (*ev).daddr = ctx.read_at::<[u8; 16]>(d_off).unwrap_or([0; 16]);
        }
        entry.submit(0);
        Some(())
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// GPL-compatible license string required by the GPL-only helpers above.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
