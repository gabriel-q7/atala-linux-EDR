//! `atala-sensor run`: load, attach, drain, forward.
//!
//! Data path: kernel ring buffer → decode/normalize (this thread) → bounded
//! queue → writer thread → collector socket or stdout. A full queue drops
//! the event and counts it; it never blocks the ring buffer reader. Counters
//! are sent as `Stats` messages every second.

use std::io::{BufWriter, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::time::{Duration, Instant};

use atala_protocol::kernel::{self, LiveFormats};
use atala_protocol::message::{Message, SensorStats};
use atala_protocol::normalize::Normalizer;
use atala_protocol::{DEFAULT_MAX_FRAME_BYTES, PROTOCOL_VERSION, frame, peer, raw};
use atala_sensor_common::{MAP_CONFIG, MAP_DROPS, MAP_EVENTS, PROGRAMS};
use aya::maps::{Array, PerCpuArray, RingBuf};
use aya::programs::TracePoint;
use aya::{Ebpf, EbpfLoader};

const LINEAGE_CAPACITY: usize = 65_536;
const IDLE_SLEEP: Duration = Duration::from_millis(20);
const STATS_INTERVAL: Duration = Duration::from_secs(1);
/// How long one write to the collector may block before the sensor stops.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Ring buffer records handled before the loop checks its timers again.
const MAX_RECORDS_PER_PASS: usize = 4096;

#[derive(Debug)]
pub enum RunError {
    /// Kernel, privileges or build do not allow running here.
    Unsupported(String),
    Failed(String),
}

fn failed<E: std::fmt::Display>(context: &str) -> impl FnOnce(E) -> RunError + '_ {
    move |e| RunError::Failed(format!("{context}: {e}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    Stdout,
    Socket { path: PathBuf, collector_uid: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub output: Output,
    pub sources: Vec<String>,
    pub ring_buffer_kib: u32,
    pub queue: usize,
    pub user: String,
    pub duration: Option<Duration>,
}

impl Options {
    pub fn parse(args: &[String]) -> Result<Options, String> {
        let mut stdout = false;
        let mut socket = None;
        let mut uid = None;
        let mut sources = vec!["process_exec".to_owned(), "process_exit".to_owned()];
        let mut ring = 1024u32;
        let mut queue = 8192usize;
        let mut user = "nobody".to_owned();
        let mut duration = None;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let mut value = |name: &str| {
                it.next()
                    .cloned()
                    .ok_or_else(|| format!("{name} needs a value"))
            };
            match a.as_str() {
                "--stdout" => stdout = true,
                "--socket" => socket = Some(PathBuf::from(value("--socket")?)),
                "--collector-uid" => {
                    uid = Some(
                        value("--collector-uid")?
                            .parse::<u32>()
                            .map_err(|_| "--collector-uid must be a number")?,
                    )
                }
                "--sources" => {
                    sources = value("--sources")?
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect();
                }
                "--ring-buffer-kib" => {
                    ring = value("--ring-buffer-kib")?
                        .parse()
                        .map_err(|_| "--ring-buffer-kib must be a number")?
                }
                "--queue" => {
                    queue = value("--queue")?
                        .parse()
                        .map_err(|_| "--queue must be a number")?
                }
                "--user" => user = value("--user")?,
                "--duration" => {
                    let secs: u64 = value("--duration")?
                        .parse()
                        .map_err(|_| "--duration must be a number of seconds")?;
                    duration = Some(Duration::from_secs(secs));
                }
                other => return Err(format!("unknown option '{other}'")),
            }
        }
        let output = match (stdout, socket, uid) {
            (true, None, None) => Output::Stdout,
            (false, Some(path), Some(collector_uid)) => Output::Socket {
                path,
                collector_uid,
            },
            (false, Some(_), None) => return Err("--socket needs --collector-uid".into()),
            _ => return Err("choose exactly one of --stdout or --socket".into()),
        };
        if sources.is_empty() {
            return Err("--sources is empty".into());
        }
        for s in &sources {
            if !kernel::SOURCES.iter().any(|(n, _)| n == s) {
                return Err(format!("unknown source '{s}'"));
            }
        }
        if !(4..=262_144).contains(&ring) || !ring.is_power_of_two() {
            return Err("--ring-buffer-kib must be a power of two between 4 and 262144".into());
        }
        if !(64..=1_048_576).contains(&queue) {
            return Err("--queue must be between 64 and 1048576".into());
        }
        Ok(Options {
            output,
            sources,
            ring_buffer_kib: ring,
            queue,
            user,
            duration,
        })
    }
}

/// Connect to the collector and verify it is who we expect before sending
/// anything (a symlinked or replaced socket path must not receive events).
fn connect(path: &Path, collector_uid: u32) -> Result<UnixStream, RunError> {
    let stream = UnixStream::connect(path).map_err(failed("cannot connect to collector socket"))?;
    // A collector that stops reading must not hold the sensor forever: the
    // writer gives up, and the sensor stops and detaches.
    stream
        .set_write_timeout(Some(WRITE_TIMEOUT))
        .map_err(failed("cannot set a write timeout"))?;
    let cred = peer::peer_cred(&stream).map_err(failed("cannot read collector credentials"))?;
    if cred.uid != collector_uid {
        return Err(RunError::Failed(format!(
            "collector socket {} is owned by a process with uid {}, expected {collector_uid}; \
             refusing to send events",
            path.display(),
            cred.uid
        )));
    }
    Ok(stream)
}

/// Clear every capability of this thread (the only thread at this point,
/// so later threads inherit the empty sets) and check that none is left.
/// Covers a sensor started as a non-root user with file capabilities
/// (`setcap cap_bpf,cap_perfmon+ep`) or ambient capabilities.
fn drop_capabilities() -> Result<(), RunError> {
    use rustix::thread::{CapabilitySet, CapabilitySets, capabilities, set_capabilities};
    set_capabilities(
        None,
        CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::empty(),
            inheritable: CapabilitySet::empty(),
        },
    )
    .map_err(failed("capset"))?;
    let left = capabilities(None).map_err(failed("capget"))?;
    if !left.effective.is_empty() || !left.permitted.is_empty() {
        return Err(RunError::Failed(
            "capabilities are still held after dropping them".into(),
        ));
    }
    Ok(())
}

/// Switch to an unprivileged user and drop every capability. The loaded
/// programs, ring buffer and socket stay usable through their file
/// descriptors.
fn drop_privileges(user: &str) -> Result<Option<u32>, RunError> {
    use nix::unistd::{Gid, Uid, User, geteuid, setgid, setgroups, setuid};
    if !geteuid().is_root() {
        // Not root, but possibly holding CAP_BPF/CAP_PERFMON: keep none.
        drop_capabilities()?;
        rustix::thread::set_no_new_privs(true).map_err(failed("PR_SET_NO_NEW_PRIVS"))?;
        return Ok(None);
    }
    let u = User::from_name(user)
        .map_err(failed("cannot look up the unprivileged user"))?
        .ok_or_else(|| RunError::Failed(format!("user '{user}' does not exist")))?;
    if u.uid.is_root() {
        return Err(RunError::Failed(format!("--user {user} is root")));
    }
    setgroups(&[]).map_err(failed("setgroups"))?;
    setgid(u.gid).map_err(failed("setgid"))?;
    setuid(u.uid).map_err(failed("setuid"))?;
    if setuid(Uid::from_raw(0)).is_ok() || setgid(Gid::from_raw(0)).is_ok() {
        return Err(RunError::Failed(
            "privileges could be regained after dropping".into(),
        ));
    }
    // setuid from root clears the permitted set; verify rather than assume.
    drop_capabilities()?;
    rustix::thread::set_no_new_privs(true).map_err(failed("PR_SET_NO_NEW_PRIVS"))?;
    Ok(Some(u.uid.as_raw()))
}

/// `CLOCK_REALTIME - CLOCK_BOOTTIME` in nanoseconds.
fn clock_offset() -> i128 {
    use rustix::time::{ClockId, clock_gettime};
    let ns =
        |t: rustix::time::Timespec| i128::from(t.tv_sec) * 1_000_000_000 + i128::from(t.tv_nsec);
    ns(clock_gettime(ClockId::Realtime)) - ns(clock_gettime(ClockId::Boottime))
}

fn load(opts: &Options, object: &[u8]) -> Result<(Ebpf, Vec<String>), RunError> {
    let caps = kernel::probe(Path::new("/"));
    let blockers = caps.blockers();
    if !blockers.is_empty() {
        return Err(RunError::Unsupported(format!(
            "cannot run here: {}",
            blockers.join("; ")
        )));
    }
    let tracefs = caps
        .tracefs
        .clone()
        .ok_or_else(|| RunError::Unsupported("tracefs not found".into()))?;
    let plan = kernel::plan(&LiveFormats(tracefs), &opts.sources);
    for (source, reason) in &plan.disabled {
        eprintln!("atala-sensor: source {source} unavailable: {reason}");
    }
    if plan.enabled.is_empty() {
        return Err(RunError::Unsupported(
            "no requested source is available".into(),
        ));
    }
    // Kernels before 5.11 charge BPF memory to RLIMIT_MEMLOCK.
    if caps
        .kernel_release
        .as_deref()
        .and_then(kernel::parse_release)
        .is_some_and(|v| v < (5, 11))
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let unlimited = Rlimit {
            current: None,
            maximum: None,
        };
        if let Err(e) = setrlimit(Resource::Memlock, unlimited) {
            eprintln!("atala-sensor: cannot raise RLIMIT_MEMLOCK: {e}");
        }
    }

    let mut ebpf = EbpfLoader::new()
        .set_max_entries(MAP_EVENTS, opts.ring_buffer_kib * 1024)
        .load(object)
        .map_err(failed("loading eBPF object"))?;
    {
        let map = ebpf
            .map_mut(MAP_CONFIG)
            .ok_or_else(|| RunError::Failed("CONFIG map missing from object".into()))?;
        let mut config: Array<_, u64> = Array::try_from(map).map_err(failed("CONFIG map"))?;
        for (i, v) in plan.config.iter().enumerate() {
            config
                .set(i as u32, v, 0)
                .map_err(failed("writing CONFIG"))?;
        }
    }
    for (program, category, tracepoint) in PROGRAMS {
        let source = match *tracepoint {
            "sched_process_exec" | "sched_process_fork" => "process_exec",
            "sched_process_exit" => "process_exit",
            _ => "network",
        };
        if !plan.enabled.iter().any(|s| s == source) {
            continue;
        }
        let prog: &mut TracePoint = ebpf
            .program_mut(program)
            .ok_or_else(|| RunError::Failed(format!("program {program} missing from object")))?
            .try_into()
            .map_err(failed(program))?;
        prog.load().map_err(failed(program))?;
        prog.attach(category, tracepoint)
            .map_err(failed(tracepoint))?;
    }
    Ok((ebpf, plan.enabled))
}

fn writer(
    rx: Receiver<Message>,
    out: Box<dyn Write + Send>,
    json_lines: bool,
    sent: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
) {
    let mut out = BufWriter::new(out);
    while let Ok(msg) = rx.recv() {
        let is_event = matches!(msg, Message::Event(_));
        let result = if json_lines {
            serde_json::to_writer(&mut out, &msg)
                .map_err(|e| e.to_string())
                .and_then(|()| out.write_all(b"\n").map_err(|e| e.to_string()))
        } else {
            frame::send(&mut out, &msg, DEFAULT_MAX_FRAME_BYTES).map_err(|e| e.to_string())
        };
        let result = result.and_then(|()| out.flush().map_err(|e| e.to_string()));
        match result {
            Ok(()) => {
                if is_event {
                    sent.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(e) => {
                eprintln!("atala-sensor: output failed: {e}");
                stop.store(true, Ordering::Relaxed);
                return;
            }
        }
    }
    let _ = out.flush();
}

fn offer(tx: &SyncSender<Message>, msg: Message, drops: &mut u64) {
    match tx.try_send(msg) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => *drops += 1,
        Err(TrySendError::Disconnected(_)) => {}
    }
}

pub fn run(opts: &Options, object: Option<&[u8]>) -> Result<(), RunError> {
    let object = object.ok_or_else(|| {
        RunError::Unsupported(
            "this binary was built without the eBPF object; build it with `make sensor` \
             (needs nightly Rust and bpf-linker)"
                .into(),
        )
    })?;

    // Connect first so a wrong socket fails before anything is loaded.
    let (out, json_lines): (Box<dyn Write + Send>, bool) = match &opts.output {
        Output::Stdout => (Box::new(std::io::stdout()), true),
        Output::Socket {
            path,
            collector_uid,
        } => (Box::new(connect(path, *collector_uid)?), false),
    };

    let (mut ebpf, enabled) = load(opts, object)?;
    let mut ring = RingBuf::try_from(
        ebpf.take_map(MAP_EVENTS)
            .ok_or_else(|| RunError::Failed("EVENTS map missing".into()))?,
    )
    .map_err(failed("EVENTS map"))?;
    let drops_map: Option<PerCpuArray<_, u64>> = ebpf
        .take_map(MAP_DROPS)
        .and_then(|m| PerCpuArray::try_from(m).ok());

    let caps = kernel::probe(Path::new("/"));
    let dropped_to = drop_privileges(&opts.user)?;
    if let Some(uid) = dropped_to {
        eprintln!("atala-sensor: running as uid {uid} ({})", opts.user);
    }

    let (tx, rx) = sync_channel::<Message>(opts.queue);
    let sent = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let (sent, stop) = (Arc::clone(&sent), Arc::clone(&stop));
        std::thread::spawn(move || writer(rx, out, json_lines, sent, stop))
    };

    tx.send(Message::Hello {
        protocol: PROTOCOL_VERSION,
        sensor_version: env!("CARGO_PKG_VERSION").into(),
        sources: enabled.clone(),
        capabilities: Box::new(caps),
    })
    .map_err(failed("queue"))?;
    eprintln!("atala-sensor: attached sources: {}", enabled.join(", "));

    let mut normalizer = Normalizer::new(LINEAGE_CAPACITY, Some(crate::procfs()));
    normalizer.set_clock_offset(clock_offset());
    let mut stats = SensorStats::default();
    let started = Instant::now();
    let mut last_stats = Instant::now();

    let stats_now = |stats: &SensorStats, n: &Normalizer| -> SensorStats {
        let ring_drops = drops_map
            .as_ref()
            .and_then(|m| m.get(&0, 0).ok())
            .map(|v| v.iter().sum());
        SensorStats {
            ring_drops,
            events_sent: sent.load(Ordering::Relaxed),
            lineage_entries: n.lineage_len() as u64,
            lineage_overflow: n.lineage_overflow,
            ..stats.clone()
        }
    };

    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if opts.duration.is_some_and(|d| started.elapsed() >= d) {
            break;
        }
        let mut busy = false;
        // Bounded per pass, so a flood of records cannot keep the loop from
        // checking for stop, the duration and the stats interval.
        let mut drained = 0;
        while drained < MAX_RECORDS_PER_PASS {
            let Some(item) = ring.next() else { break };
            drained += 1;
            busy = true;
            stats.records_read += 1;
            match raw::decode(&item) {
                Ok(record) => {
                    if let Some(event) = normalizer.handle(&record) {
                        offer(&tx, Message::Event(Box::new(event)), &mut stats.queue_drops);
                    }
                }
                Err(_) => stats.decode_errors += 1,
            }
        }
        if last_stats.elapsed() >= STATS_INTERVAL {
            last_stats = Instant::now();
            normalizer.set_clock_offset(clock_offset());
            let s = stats_now(&stats, &normalizer);
            let mut ignored = 0;
            offer(&tx, Message::Stats(s), &mut ignored);
        }
        if !busy {
            std::thread::sleep(IDLE_SLEEP);
        }
    }

    let final_stats = stats_now(&stats, &normalizer);
    let mut ignored = 0;
    offer(&tx, Message::Stats(final_stats.clone()), &mut ignored);
    offer(
        &tx,
        Message::Goodbye {
            reason: "stopped".into(),
        },
        &mut ignored,
    );
    drop(tx);
    let _ = handle.join();
    eprintln!(
        "atala-sensor: records {}, events sent {}, queue drops {}, ring drops {}, decode errors {}",
        final_stats.records_read,
        sent.load(Ordering::Relaxed),
        final_stats.queue_drops,
        final_stats
            .ring_drops
            .map(|d| d.to_string())
            .unwrap_or_else(|| "unavailable".into()),
        final_stats.decode_errors
    );
    drop(ebpf);
    if stop.load(Ordering::Relaxed) {
        return Err(RunError::Failed("output closed".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parse_requires_one_output_and_uid_for_socket() {
        assert!(Options::parse(&args("")).is_err());
        assert!(Options::parse(&args("--stdout --socket /x --collector-uid 1")).is_err());
        assert!(Options::parse(&args("--socket /x")).is_err());
        let o =
            Options::parse(&args("--socket /x --collector-uid 1000 --sources network")).unwrap();
        assert_eq!(
            o.output,
            Output::Socket {
                path: "/x".into(),
                collector_uid: 1000
            }
        );
        assert_eq!(o.sources, vec!["network"]);
    }

    #[test]
    fn parse_validates_ranges_and_sources() {
        assert!(Options::parse(&args("--stdout --ring-buffer-kib 1000")).is_err());
        assert!(Options::parse(&args("--stdout --queue 1")).is_err());
        assert!(Options::parse(&args("--stdout --sources bogus")).is_err());
        let o = Options::parse(&args("--stdout --duration 3")).unwrap();
        assert_eq!(o.duration, Some(Duration::from_secs(3)));
        assert_eq!(o.user, "nobody");
    }

    #[test]
    fn run_without_object_is_unsupported() {
        let o = Options::parse(&args("--stdout")).unwrap();
        assert!(matches!(run(&o, None), Err(RunError::Unsupported(_))));
    }

    #[test]
    fn connect_refuses_unexpected_peer_uid() {
        let dir = std::env::temp_dir().join(format!("atala-sensor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let me = rustix::process::geteuid().as_raw();
        assert!(connect(&path, me).is_ok());
        let err = connect(&path, me.wrapping_add(1)).unwrap_err();
        assert!(matches!(err, RunError::Failed(m) if m.contains("refusing")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
