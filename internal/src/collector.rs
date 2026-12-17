//! Unprivileged receiver for the sensor's event stream (ADR 0003, ADR 0006).
//!
//! - The socket lives in a private runtime directory (`0700`, owned by the
//!   collector's user) and is created `0600`.
//! - Every connection is checked with `SO_PEERCRED` against
//!   `collector.sensor_uid` before anything is read from it.
//! - Frames above `ipc.max_frame_bytes` and unknown or invalid messages end
//!   the connection; the first message must be a matching `Hello`.
//! - A reader thread feeds a bounded queue (`sensor.queue_capacity`); when it
//!   is full, events are dropped and counted, so a slow database never makes
//!   the sensor block. The main thread writes batches.
//! - One sensor connection is served at a time.

use std::fs::DirBuilder;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atala_protocol::event::Event;
use atala_protocol::frame::{self, FrameError};
use atala_protocol::message::{Message, SensorStats};
use atala_protocol::{PROTOCOL_VERSION, peer};

use crate::event_store::{SessionCounters, SessionStart};
use crate::storage::{StorageError, Store};

pub const SOCKET_FILE: &str = "sensor.sock";
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_POLL: Duration = Duration::from_millis(100);
const RETENTION_INTERVAL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone)]
pub struct Settings {
    pub socket: PathBuf,
    pub sensor_uid: u32,
    pub max_frame_bytes: u32,
    pub queue_capacity: usize,
    pub batch_size: usize,
    pub batch_max_delay: Duration,
    pub events_days: u32,
    pub max_database_mb: u32,
    /// Stop after this long (tests, bounded runs). `None`: run until killed.
    pub duration: Option<Duration>,
    /// Stop after this many sessions ended (tests).
    pub max_sessions: Option<u32>,
    /// `/proc` used to resolve relative and descriptor exec paths
    /// (`None`: do not resolve).
    pub proc_root: Option<PathBuf>,
}

/// Complete an exec event from `/proc/<pid>` while the process lives.
/// Readable only for the collector user's own processes; otherwise the
/// event is stored as received. Nothing but these links and the program
/// path's own symbolic links is read.
///
/// - `resolved_path`, when the path does not name the program (`./x`,
///   `/dev/fd/3`) or is incomplete (truncated, or unreadable by the
///   sensor): the working directory joined with a relative path, or
///   `/proc/<pid>/exe` otherwise.
/// - `interpreter`, when the executed file is a script: the kernel then
///   runs its `#!` interpreter, and `/proc/<pid>/exe` names that program
///   instead of the script. Set when `exe` differs from the program path
///   with its symbolic links resolved (`/bin/sh` is `/usr/bin/dash`, not a
///   script). The value from the sensor is never kept: only the collector
///   fills it.
pub fn resolve_exec(proc_root: &Path, e: &mut Event) {
    use atala_protocol::event::{
        EventData, MAX_PATH_BYTES, exec_path_needs_resolving, normalize_path,
    };
    let pid = e.process.pid;
    let EventData::ProcessExec {
        path,
        path_truncated,
        resolved_path,
        interpreter,
    } = &mut e.data
    else {
        return;
    };
    *interpreter = None;
    let dir = proc_root.join(pid.to_string());
    let usable = |t: &Path| -> Option<String> {
        let t = normalize_path(t.to_str()?);
        (t.starts_with('/') && t.len() <= MAX_PATH_BYTES && !t.contains('\0')).then_some(t)
    };
    let exe = std::fs::read_link(dir.join("exe")).ok();
    let incomplete = path.is_empty() || *path_truncated;
    if resolved_path.is_none() && (incomplete || exec_path_needs_resolving(path)) {
        let target = if incomplete || path.starts_with('/') {
            exe.clone()
        } else {
            std::fs::read_link(dir.join("cwd"))
                .ok()
                .map(|cwd| cwd.join(&*path))
        };
        *resolved_path = target.as_deref().and_then(usable);
    }
    // The program path; a descriptor or unresolved path cannot be compared.
    let program = match resolved_path {
        Some(r) => r.clone(),
        None if !incomplete && !exec_path_needs_resolving(path) => normalize_path(path),
        None => return,
    };
    let Some(exe) = exe.as_deref().and_then(usable) else {
        return;
    };
    if exe == program || exe.ends_with(" (deleted)") {
        return;
    }
    let canonical = std::fs::canonicalize(&program)
        .ok()
        .and_then(|c| usable(&c));
    if canonical.as_deref() != Some(exe.as_str()) {
        *interpreter = Some(exe);
    }
}

#[derive(Debug)]
pub enum CollectorError {
    Setup(String),
    Storage(StorageError),
}

impl std::fmt::Display for CollectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Setup(m) => f.write_str(m),
            Self::Storage(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CollectorError {}

impl From<StorageError> for CollectorError {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}

/// Totals over all sessions of one collector run.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Summary {
    pub sessions: u32,
    pub rejected_connections: u32,
    pub counters: SessionCounters,
    /// Sum of the last `ring_drops` reported by each sensor session.
    pub ring_drops: u64,
    /// Sum of the last `queue_drops` reported by each sensor session.
    pub sensor_queue_drops: u64,
}

/// Create the private runtime directory and a fresh socket in it.
pub fn bind(socket: &Path) -> Result<UnixListener, CollectorError> {
    let setup = |m: String| CollectorError::Setup(m);
    let dir = socket
        .parent()
        .ok_or_else(|| setup(format!("{} has no parent directory", socket.display())))?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| setup(format!("{}: {e}", dir.display())))?;
    let meta =
        std::fs::symlink_metadata(dir).map_err(|e| setup(format!("{}: {e}", dir.display())))?;
    let euid = rustix::process::geteuid().as_raw();
    if !meta.is_dir() || meta.uid() != euid || meta.permissions().mode() & 0o077 != 0 {
        return Err(setup(format!(
            "runtime directory {} must be a directory owned by uid {euid} with mode 0700 \
             (found uid {}, mode {:o})",
            dir.display(),
            meta.uid(),
            meta.permissions().mode() & 0o7777
        )));
    }
    match std::fs::symlink_metadata(socket) {
        Ok(m) if m.file_type().is_socket() && m.uid() == euid => {
            // A socket someone answers on belongs to a running collector:
            // replacing it would silently take its sensor connections.
            if UnixStream::connect(socket).is_ok() {
                return Err(setup(format!(
                    "another collector is already listening on {}; only one collector per \
                     user can run. If Atala is installed, it is atala-collector.service \
                     ('systemctl --user status atala-collector.service'): there is no need \
                     to run 'atala events collect'. Read stored events with 'atala events'",
                    socket.display()
                )));
            }
            // A stale socket from an earlier run; nobody else can create
            // files in this directory.
            std::fs::remove_file(socket)
                .map_err(|e| setup(format!("{}: {e}", socket.display())))?;
        }
        Ok(_) => {
            return Err(setup(format!(
                "{} exists and is not this user's socket; refusing to replace it",
                socket.display()
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(setup(format!("{}: {e}", socket.display()))),
    }
    // The directory is 0700 and ours, so nobody else can reach the socket in
    // the moment between bind() and chmod(). (umask is process-wide and is
    // deliberately not touched.)
    let listener = UnixListener::bind(socket)
        .map_err(|e| setup(format!("cannot bind {}: {e}", socket.display())))?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| setup(format!("{}: {e}", socket.display())))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| setup(format!("{}: {e}", socket.display())))?;
    Ok(listener)
}

enum Item {
    Hello {
        sensor_version: String,
        sources: Vec<String>,
        capabilities_json: String,
    },
    Event(Box<Event>),
    End(String),
}

#[derive(Default)]
struct Shared {
    received: AtomicU64,
    rejected: AtomicU64,
    collector_drops: AtomicU64,
    sensor: Mutex<Option<SensorStats>>,
}

fn frame_reason(e: &FrameError) -> String {
    match e {
        FrameError::Closed => "sensor disconnected".into(),
        other => format!("protocol error: {other}"),
    }
}

/// Reads from a stream until a fixed deadline: the timeout of each read is
/// the time left, so a peer sending one byte at a time cannot stretch it.
struct DeadlineReader<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl io::Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        io::Read::read(&mut self.stream, buf)
    }
}

/// Reader thread: validates frames and feeds the bounded queue.
fn reader(
    mut stream: UnixStream,
    max: u32,
    proc_root: Option<PathBuf>,
    tx: SyncSender<Item>,
    shared: Arc<Shared>,
) {
    let end = |tx: &SyncSender<Item>, reason: String| {
        let _ = tx.send(Item::End(reason));
    };
    let mut hello = DeadlineReader {
        stream: &stream,
        deadline: Instant::now() + HELLO_TIMEOUT,
    };
    match frame::recv(&mut hello, max) {
        Ok(Message::Hello {
            protocol,
            sensor_version,
            sources,
            capabilities,
        }) if protocol == PROTOCOL_VERSION => {
            let capabilities_json =
                serde_json::to_string(&capabilities).unwrap_or_else(|_| "{}".into());
            if sensor_version.len() > 64
                || sources.len() > 16
                || sources.iter().any(|s| s.len() > 32)
            {
                return end(&tx, "protocol error: oversized hello".into());
            }
            if tx
                .send(Item::Hello {
                    sensor_version,
                    sources,
                    capabilities_json,
                })
                .is_err()
            {
                return;
            }
        }
        Ok(Message::Hello { protocol, .. }) => {
            return end(
                &tx,
                format!(
                    "protocol error: sensor speaks version {protocol}, expected {PROTOCOL_VERSION}"
                ),
            );
        }
        Ok(_) => return end(&tx, "protocol error: first message was not hello".into()),
        Err(FrameError::Io(e))
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            return end(&tx, "protocol error: no hello within 5 s".into());
        }
        Err(e) => return end(&tx, frame_reason(&e)),
    }
    let _ = stream.set_read_timeout(None);
    loop {
        match frame::recv(&mut stream, max) {
            Ok(Message::Event(mut event)) => {
                if event.validate().is_err() {
                    shared.rejected.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if let Some(root) = &proc_root {
                    resolve_exec(root, &mut event);
                }
                shared.received.fetch_add(1, Ordering::Relaxed);
                match tx.try_send(Item::Event(event)) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        shared.collector_drops.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(TrySendError::Disconnected(_)) => return,
                }
            }
            Ok(Message::Stats(stats)) => {
                if let Ok(mut s) = shared.sensor.lock() {
                    *s = Some(stats);
                }
            }
            Ok(Message::Goodbye { reason }) => {
                let reason: String = reason.chars().take(128).collect();
                return end(&tx, format!("sensor stopped: {reason}"));
            }
            Ok(Message::Hello { .. }) => return end(&tx, "protocol error: repeated hello".into()),
            Err(e) => return end(&tx, frame_reason(&e)),
        }
    }
}

struct Session<'a> {
    store: &'a mut Store,
    settings: &'a Settings,
    id: Option<i64>,
    batch: Vec<Event>,
    stored: u64,
    storage_drops: u64,
    full_reported: bool,
}

impl Session<'_> {
    fn flush(&mut self, shared: &Shared, log: &mut dyn FnMut(&str)) -> Result<(), CollectorError> {
        let Some(id) = self.id else {
            return Ok(());
        };
        match self
            .store
            .insert_events(id, &self.batch, self.settings.max_database_mb)
        {
            Ok(n) => self.stored += n as u64,
            Err(StorageError::Full { size_mb, max_mb }) => {
                self.storage_drops += self.batch.len() as u64;
                if !self.full_reported {
                    self.full_reported = true;
                    log(&format!(
                        "database is {size_mb} MB (limit {max_mb} MB): events are counted as \
                         storage drops and not stored"
                    ));
                }
            }
            Err(e) => return Err(e.into()),
        }
        self.batch.clear();
        let counters = self.counters(shared);
        let sensor = shared.sensor.lock().ok().and_then(|s| s.clone());
        self.store.update_session(id, &counters, sensor.as_ref())?;
        Ok(())
    }

    fn counters(&self, shared: &Shared) -> SessionCounters {
        SessionCounters {
            events_received: shared.received.load(Ordering::Relaxed),
            events_stored: self.stored,
            rejected: shared.rejected.load(Ordering::Relaxed),
            collector_drops: shared.collector_drops.load(Ordering::Relaxed),
            storage_drops: self.storage_drops,
        }
    }
}

fn prune(
    store: &mut Store,
    settings: &Settings,
    log: &mut dyn FnMut(&str),
) -> Result<(), CollectorError> {
    let now_ns = crate::time::now_unix().saturating_mul(1_000_000_000);
    let keep_ns = u64::from(settings.events_days) * 86_400 * 1_000_000_000;
    let n = store.prune_events(now_ns.saturating_sub(keep_ns))?;
    if n > 0 {
        log(&format!(
            "retention: deleted {n} events older than {} days",
            settings.events_days
        ));
    }
    Ok(())
}

/// Serve one accepted connection until it ends or `deadline` passes.
fn serve(
    stream: UnixStream,
    peer: peer::PeerCred,
    store: &mut Store,
    settings: &Settings,
    deadline: Option<Instant>,
    summary: &mut Summary,
    log: &mut dyn FnMut(&str),
) -> Result<(), CollectorError> {
    let control = stream
        .try_clone()
        .map_err(|e| CollectorError::Setup(format!("cannot clone socket: {e}")))?;
    let shared = Arc::new(Shared::default());
    let (tx, rx): (SyncSender<Item>, Receiver<Item>) = sync_channel(settings.queue_capacity);
    let handle = {
        let shared = Arc::clone(&shared);
        let max = settings.max_frame_bytes;
        let proc_root = settings.proc_root.clone();
        std::thread::spawn(move || reader(stream, max, proc_root, tx, shared))
    };
    let mut session = Session {
        store,
        settings,
        id: None,
        batch: Vec::with_capacity(settings.batch_size),
        stored: 0,
        storage_drops: 0,
        full_reported: false,
    };
    let mut last_flush = Instant::now();
    let mut shutting_down = false;
    let reason = loop {
        if !shutting_down && deadline.is_some_and(|d| Instant::now() >= d) {
            // Unblock the reader; it reports the end through the queue.
            let _ = control.shutdown(std::net::Shutdown::Both);
            shutting_down = true;
        }
        let wait = settings
            .batch_max_delay
            .saturating_sub(last_flush.elapsed())
            .max(Duration::from_millis(1));
        match rx.recv_timeout(wait) {
            Ok(Item::Hello {
                sensor_version,
                sources,
                capabilities_json,
            }) => {
                let id = session.store.begin_session(&SessionStart {
                    started_at: crate::time::now_unix(),
                    sensor_version: &sensor_version,
                    peer_uid: peer.uid,
                    peer_pid: peer.pid,
                    sources: &sources,
                    capabilities_json: &capabilities_json,
                })?;
                session.id = Some(id);
                log(&format!(
                    "sensor connected (pid {}, version {}, sources: {}); session #{id}",
                    peer.pid,
                    sensor_version,
                    sources.join(", ")
                ));
            }
            Ok(Item::Event(e)) => {
                session.batch.push(*e);
                if session.batch.len() >= settings.batch_size {
                    session.flush(&shared, log)?;
                    last_flush = Instant::now();
                }
            }
            Ok(Item::End(reason)) => break reason,
            Err(RecvTimeoutError::Timeout) => {
                session.flush(&shared, log)?;
                last_flush = Instant::now();
            }
            Err(RecvTimeoutError::Disconnected) => break "reader stopped".into(),
        }
    };
    // Events queued before the end marker were already received in order.
    session.flush(&shared, log)?;
    let _ = control.shutdown(std::net::Shutdown::Both);
    let _ = handle.join();
    let reason = if shutting_down {
        "collector stopped".to_owned()
    } else {
        reason
    };
    let counters = session.counters(&shared);
    if let Some(id) = session.id {
        session
            .store
            .end_session(id, crate::time::now_unix(), &reason)?;
        summary.sessions += 1;
    } else {
        summary.rejected_connections += 1;
    }
    let sensor = shared.sensor.lock().ok().and_then(|s| s.clone());
    summary.counters.events_received += counters.events_received;
    summary.counters.events_stored += counters.events_stored;
    summary.counters.rejected += counters.rejected;
    summary.counters.collector_drops += counters.collector_drops;
    summary.counters.storage_drops += counters.storage_drops;
    if let Some(s) = &sensor {
        summary.ring_drops += s.ring_drops.unwrap_or(0);
        summary.sensor_queue_drops += s.queue_drops;
    }
    log(&format!(
        "session ended ({reason}): stored {}, collector drops {}, rejected {}, storage drops {}, \
         sensor ring drops {}, sensor queue drops {}",
        counters.events_stored,
        counters.collector_drops,
        counters.rejected,
        counters.storage_drops,
        sensor
            .as_ref()
            .and_then(|s| s.ring_drops)
            .map(|d| d.to_string())
            .unwrap_or_else(|| "unknown".into()),
        sensor
            .as_ref()
            .map(|s| s.queue_drops.to_string())
            .unwrap_or_else(|| "unknown".into()),
    ));
    Ok(())
}

/// Accept sensor connections until the duration or session limit is reached.
pub fn run(
    store: &mut Store,
    listener: &UnixListener,
    settings: &Settings,
    log: &mut dyn FnMut(&str),
) -> Result<Summary, CollectorError> {
    let started = Instant::now();
    let deadline = settings.duration.map(|d| started + d);
    let mut summary = Summary::default();
    let stale = store.close_stale_sessions(crate::time::now_unix())?;
    if stale > 0 {
        log(&format!(
            "closed {stale} sessions left open by an earlier collector"
        ));
    }
    prune(store, settings, log)?;
    let mut last_prune = Instant::now();
    loop {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            break;
        }
        if settings
            .max_sessions
            .is_some_and(|m| summary.sessions + summary.rejected_connections >= m)
        {
            break;
        }
        if last_prune.elapsed() >= RETENTION_INTERVAL {
            prune(store, settings, log)?;
            last_prune = Instant::now();
        }
        let stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(ACCEPT_POLL);
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CollectorError::Setup(format!("accept failed: {e}"))),
        };
        let _ = stream.set_nonblocking(false);
        let cred = match peer::peer_cred(&stream) {
            Ok(c) => c,
            Err(e) => {
                log(&format!(
                    "rejected connection: cannot read peer credentials: {e}"
                ));
                summary.rejected_connections += 1;
                continue;
            }
        };
        if cred.uid != settings.sensor_uid {
            log(&format!(
                "rejected connection from uid {} (pid {}): only uid {} may connect",
                cred.uid, cred.pid, settings.sensor_uid
            ));
            summary.rejected_connections += 1;
            continue;
        }
        serve(stream, cred, store, settings, deadline, &mut summary, log)?;
    }
    Ok(summary)
}

#[cfg(test)]
#[path = "collector_security_tests.rs"]
mod security_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_store::EventFilter;
    use crate::event_store::tests::event;
    use crate::testutil::TempDir;
    use atala_protocol::kernel;

    pub(super) fn settings(socket: PathBuf, uid: u32) -> Settings {
        Settings {
            socket,
            sensor_uid: uid,
            max_frame_bytes: 65_536,
            queue_capacity: 1024,
            batch_size: 2,
            batch_max_delay: Duration::from_millis(20),
            events_days: 7,
            max_database_mb: 256,
            duration: Some(Duration::from_secs(10)),
            max_sessions: Some(1),
            proc_root: None,
        }
    }

    #[test]
    fn exec_paths_are_resolved_from_proc() {
        use atala_protocol::event::EventData;
        let tmp = TempDir::new("resolve-exec");
        let proc = tmp.path().join("proc");
        std::fs::create_dir_all(proc.join("100")).unwrap();
        std::os::unix::fs::symlink("/tmp/work", proc.join("100/cwd")).unwrap();
        std::os::unix::fs::symlink("/memfd:x (deleted)", proc.join("100/exe")).unwrap();
        let with_path = |p: &str| {
            let mut e = event(1, "process_exec", 1);
            e.process.pid = 100;
            e.data = EventData::ProcessExec {
                path: p.into(),
                path_truncated: false,
                resolved_path: None,
                interpreter: None,
            };
            e
        };
        let resolved = |p: &str| {
            let mut e = with_path(p);
            resolve_exec(&proc, &mut e);
            match e.data {
                EventData::ProcessExec { resolved_path, .. } => resolved_path,
                _ => unreachable!(),
            }
        };
        assert_eq!(resolved("./payload").as_deref(), Some("/tmp/work/payload"));
        assert_eq!(resolved("../x").as_deref(), Some("/tmp/x"));
        assert_eq!(resolved("/dev/fd/3").as_deref(), Some("/memfd:x (deleted)"));
        assert_eq!(resolved("/usr/bin/true"), None, "absolute paths are kept");
        assert_eq!(
            resolved("").as_deref(),
            Some("/memfd:x (deleted)"),
            "a path the sensor could not read comes from exe"
        );
        let mut gone = with_path("./x");
        gone.process.pid = 999;
        resolve_exec(&proc, &mut gone);
        assert!(matches!(
            gone.data,
            EventData::ProcessExec {
                resolved_path: None,
                interpreter: None,
                ..
            }
        ));
    }

    #[test]
    fn script_execs_get_their_interpreter_from_proc() {
        use atala_protocol::event::EventData;
        let tmp = TempDir::new("interpreter");
        let proc = tmp.path().join("proc");
        let script = tmp.path().join("scan.sh");
        std::fs::write(&script, "#!/bin/bash\n").unwrap();
        let binary = tmp.path().join("tool");
        std::fs::write(&binary, "").unwrap();
        let link = tmp.path().join("tool-link");
        std::os::unix::fs::symlink(&binary, &link).unwrap();
        let canonical = |p: &Path| std::fs::canonicalize(p).unwrap();
        // pid 1: runs a script (exe is the interpreter); pid 2: runs a
        // binary through a symbolic link (exe is the link's target).
        for (pid, exe) in [(1, PathBuf::from("/usr/bin/bash")), (2, canonical(&binary))] {
            std::fs::create_dir_all(proc.join(pid.to_string())).unwrap();
            std::os::unix::fs::symlink(exe, proc.join(format!("{pid}/exe"))).unwrap();
        }
        let interpreter = |pid: u32, path: &Path, from_sensor: Option<&str>| {
            let mut e = event(1, "process_exec", 1);
            e.process.pid = pid;
            e.data = EventData::ProcessExec {
                path: path.to_str().unwrap().into(),
                path_truncated: false,
                resolved_path: None,
                interpreter: from_sensor.map(Into::into),
            };
            resolve_exec(&proc, &mut e);
            match e.data {
                EventData::ProcessExec { interpreter, .. } => interpreter,
                _ => unreachable!(),
            }
        };
        assert_eq!(
            interpreter(1, &script, None).as_deref(),
            Some("/usr/bin/bash")
        );
        assert_eq!(
            interpreter(2, &link, None),
            None,
            "a symbolic link is not a script"
        );
        assert_eq!(interpreter(2, &canonical(&binary), None), None);
        assert_eq!(
            interpreter(3, &script, Some("/usr/bin/bash")),
            None,
            "only the collector fills it; a gone process has none"
        );
    }

    pub(super) fn hello() -> Message {
        Message::Hello {
            protocol: PROTOCOL_VERSION,
            sensor_version: "test".into(),
            sources: vec!["process_exec".into()],
            capabilities: Box::new(kernel::probe(Path::new("/nonexistent"))),
        }
    }

    pub(super) fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// Run the collector in this thread while `client` talks to it.
    fn collect(
        tag: &str,
        uid: u32,
        client: impl FnOnce(&Path) + Send + 'static,
    ) -> (Summary, Store, Vec<String>) {
        collect_with(tag, uid, |_| {}, client)
    }

    /// [`collect`] with adjusted settings.
    pub(super) fn collect_with(
        tag: &str,
        uid: u32,
        adjust: impl FnOnce(&mut Settings),
        client: impl FnOnce(&Path) + Send + 'static,
    ) -> (Summary, Store, Vec<String>) {
        let tmp = TempDir::new(tag);
        let sock = tmp.path().join("run/atala").join(SOCKET_FILE);
        let listener = bind(&sock).unwrap();
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let mut store = Store::open(&tmp.path().join("state")).unwrap();
        let mut s = settings(sock.clone(), uid);
        adjust(&mut s);
        let t = std::thread::spawn(move || client(&sock));
        let mut logs = Vec::new();
        let summary = run(&mut store, &listener, &s, &mut |m| logs.push(m.to_owned())).unwrap();
        t.join().unwrap();
        drop(tmp); // unlinked files stay readable through the open connection
        (summary, store, logs)
    }

    #[test]
    fn stores_events_and_sensor_stats() {
        let (summary, store, _) = collect("collector-ok", me(), |sock| {
            let mut s = UnixStream::connect(sock).unwrap();
            frame::send(&mut s, &hello(), 65_536).unwrap();
            for i in 1..=5 {
                frame::send(
                    &mut s,
                    &Message::Event(Box::new(event(i, "process_exec", 100 + i))),
                    65_536,
                )
                .unwrap();
            }
            let stats = SensorStats {
                ring_drops: Some(4),
                queue_drops: 2,
                ..Default::default()
            };
            frame::send(&mut s, &Message::Stats(stats), 65_536).unwrap();
            frame::send(
                &mut s,
                &Message::Goodbye {
                    reason: "done".into(),
                },
                65_536,
            )
            .unwrap();
        });
        assert_eq!(summary.sessions, 1);
        assert_eq!(summary.counters.events_stored, 5);
        assert_eq!(summary.ring_drops, 4);
        assert_eq!(summary.sensor_queue_drops, 2);
        assert_eq!(
            store.query_events(&EventFilter::default()).unwrap().len(),
            5
        );
        let sessions = store.list_sessions(5).unwrap();
        assert_eq!(
            sessions[0].end_reason.as_deref(),
            Some("sensor stopped: done")
        );
        assert_eq!(sessions[0].sensor.as_ref().unwrap().ring_drops, Some(4));
    }

    #[test]
    fn wrong_peer_uid_is_rejected_before_reading() {
        let (summary, store, logs) = collect("collector-uid", me().wrapping_add(1), |sock| {
            let mut s = UnixStream::connect(sock).unwrap();
            let _ = frame::send(&mut s, &hello(), 65_536);
        });
        assert_eq!(summary.rejected_connections, 1);
        assert_eq!(summary.sessions, 0);
        assert!(
            logs.iter()
                .any(|l| l.contains("rejected connection from uid"))
        );
        assert!(store.list_sessions(5).unwrap().is_empty());
    }

    #[test]
    fn oversized_frame_and_missing_hello_end_the_connection() {
        let (summary, _, logs) = collect("collector-big", me(), |sock| {
            let mut s = UnixStream::connect(sock).unwrap();
            use std::io::Write;
            s.write_all(&(1u32 << 30).to_le_bytes()).unwrap();
        });
        assert_eq!(summary.rejected_connections, 1);
        assert!(logs.iter().any(|l| l.contains("exceeds limit")), "{logs:?}");

        let (summary, _, logs) = collect("collector-nohello", me(), |sock| {
            let mut s = UnixStream::connect(sock).unwrap();
            frame::send(
                &mut s,
                &Message::Event(Box::new(event(1, "process_exec", 1))),
                65_536,
            )
            .unwrap();
        });
        assert_eq!(summary.counters.events_stored, 0);
        assert!(
            logs.iter()
                .any(|l| l.contains("first message was not hello"))
        );
    }

    #[test]
    fn invalid_events_are_counted_not_stored() {
        let (summary, store, _) = collect("collector-invalid", me(), |sock| {
            let mut s = UnixStream::connect(sock).unwrap();
            frame::send(&mut s, &hello(), 65_536).unwrap();
            let mut bad = event(1, "process_exec", 1);
            bad.process.comm = "x".repeat(500);
            frame::send(&mut s, &Message::Event(Box::new(bad)), 65_536).unwrap();
            frame::send(
                &mut s,
                &Message::Event(Box::new(event(2, "process_exec", 2))),
                65_536,
            )
            .unwrap();
        });
        assert_eq!(summary.counters.rejected, 1);
        assert_eq!(summary.counters.events_stored, 1);
        assert_eq!(store.event_count().unwrap(), 1);
    }

    #[test]
    fn full_queue_drops_and_counts() {
        let tmp = TempDir::new("collector-queue");
        let (tx, rx) = sync_channel::<Item>(2);
        let shared = Arc::new(Shared::default());
        let (mut a, b) = UnixStream::pair().unwrap();
        frame::send(&mut a, &hello(), 65_536).unwrap();
        for i in 1..=10 {
            frame::send(
                &mut a,
                &Message::Event(Box::new(event(i, "process_exec", i))),
                65_536,
            )
            .unwrap();
        }
        drop(a);
        // Nobody drains the queue except for the hello: 2 slots for events.
        let h = {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || reader(b, 65_536, None, tx, shared))
        };
        assert!(matches!(rx.recv().unwrap(), Item::Hello { .. }));
        std::thread::sleep(Duration::from_millis(200));
        let mut drained = 0;
        while let Ok(item) = rx.recv_timeout(Duration::from_millis(200)) {
            if matches!(item, Item::Event(_)) {
                drained += 1;
            }
        }
        h.join().unwrap();
        let drops = shared.collector_drops.load(Ordering::Relaxed);
        assert_eq!(drained + drops, 10);
        assert!(
            drops >= 7,
            "queue of 2 must drop most of 10 events (dropped {drops})"
        );
        drop(tmp);
    }

    #[test]
    fn refuses_foreign_files_and_shared_dirs() {
        let tmp = TempDir::new("collector-bind");
        let dir = tmp.path().join("open");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(bind(&dir.join(SOCKET_FILE)).is_err());

        let private = tmp.path().join("private");
        std::fs::create_dir(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(private.join(SOCKET_FILE), "not a socket").unwrap();
        assert!(bind(&private.join(SOCKET_FILE)).is_err());

        // A stale socket of our own is replaced.
        std::fs::remove_file(private.join(SOCKET_FILE)).unwrap();
        drop(bind(&private.join(SOCKET_FILE)).unwrap());
        let live = bind(&private.join(SOCKET_FILE)).unwrap();
        // A socket a collector is listening on is not taken over.
        match bind(&private.join(SOCKET_FILE)) {
            Err(e) => assert!(e.to_string().contains("already listening"), "{e}"),
            Ok(_) => panic!("a live collector socket was replaced"),
        }
        drop(live);
    }

    #[test]
    fn hello_deadline_is_total_not_per_read() {
        use std::io::{Read, Write};
        let (a, mut b) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            // One byte every 50 ms: each read finishes in time, the whole
            // message never does.
            for _ in 0..40 {
                if b.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let started = Instant::now();
        let mut r = DeadlineReader {
            stream: &a,
            deadline: Instant::now() + Duration::from_millis(300),
        };
        let mut buf = [0u8; 1024];
        let err = r.read_exact(&mut buf).unwrap_err();
        assert!(matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(a);
        writer.join().unwrap();
    }
}
