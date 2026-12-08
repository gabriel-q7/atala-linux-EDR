//! Minimal D-Bus client: just enough of the protocol to call one method on
//! the session bus (`Hello`, then `org.freedesktop.Notifications.Notify`).
//!
//! - Transport: Unix socket only (`unix:path=` and `unix:abstract=`).
//! - Authentication: `EXTERNAL` with the effective uid; no file descriptor
//!   passing.
//! - Marshalling: little-endian, the types `y u i s o g as a{sv} v` only.
//!
//! Replies are read with a size cap and a total deadline per call. Anything unexpected is an
//! error; nothing here is retried.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Largest reply accepted (header plus body).
const MAX_MESSAGE: usize = 64 * 1024;
/// Messages read while waiting for a reply (signals such as `NameAcquired`
/// may arrive first).
const MAX_MESSAGES: usize = 32;
/// Total time allowed for authentication plus `Hello`, and for each call
/// (not per read: a peer that trickles bytes cannot extend it).
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest error name or message kept from a reply, in characters.
const MAX_ERROR_CHARS: usize = 200;

const METHOD_CALL: u8 = 1;
const METHOD_RETURN: u8 = 2;
const ERROR: u8 = 3;

const FIELD_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_ERROR_NAME: u8 = 4;
const FIELD_REPLY_SERIAL: u8 = 5;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SIGNATURE: u8 = 8;

/// Where the session bus listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BusAddress {
    Path(PathBuf),
    Abstract(Vec<u8>),
}

impl BusAddress {
    pub fn describe(&self) -> String {
        match self {
            BusAddress::Path(p) => format!("unix:path={}", p.display()),
            BusAddress::Abstract(n) => format!("unix:abstract={}", String::from_utf8_lossy(n)),
        }
    }
}

fn unescape(v: &str) -> Option<Vec<u8>> {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(out)
}

/// Parse a D-Bus address list (`unix:path=/run/user/1000/bus;...`) and
/// return the first Unix address.
pub fn parse_address(list: &str) -> Option<BusAddress> {
    for addr in list.split(';') {
        let Some(params) = addr.strip_prefix("unix:") else {
            continue;
        };
        for kv in params.split(',') {
            if let Some(v) = kv.strip_prefix("path=") {
                let bytes = unescape(v)?;
                let path = PathBuf::from(String::from_utf8(bytes).ok()?);
                if path.is_absolute() {
                    return Some(BusAddress::Path(path));
                }
            } else if let Some(v) = kv.strip_prefix("abstract=") {
                return Some(BusAddress::Abstract(unescape(v)?));
            }
        }
    }
    None
}

// --- marshalling -------------------------------------------------------------

#[derive(Default)]
struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn align(&mut self, n: usize) {
        while self.buf.len() % n != 0 {
            self.buf.push(0);
        }
    }
    fn byte(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.align(4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn i32(&mut self, v: i32) {
        self.align(4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn string(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
    }
    fn signature(&mut self, s: &str) {
        self.buf.push(s.len() as u8);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
    }
    /// Start an array whose elements align to `elem_align`; returns the
    /// position of the length word and of the first element.
    fn begin_array(&mut self, elem_align: usize) -> (usize, usize) {
        self.u32(0);
        let len_at = self.buf.len() - 4;
        self.align(elem_align);
        (len_at, self.buf.len())
    }
    fn end_array(&mut self, (len_at, start): (usize, usize)) {
        let len = (self.buf.len() - start) as u32;
        self.buf[len_at..len_at + 4].copy_from_slice(&len.to_le_bytes());
    }
}

/// A value in a header field or hint variant.
enum Var<'a> {
    Str(&'a str),
    Path(&'a str),
    Sig(&'a str),
    Byte(u8),
}

fn variant(w: &mut Writer, v: &Var<'_>) {
    match v {
        Var::Str(s) => {
            w.signature("s");
            w.string(s);
        }
        Var::Path(s) => {
            w.signature("o");
            w.string(s);
        }
        Var::Sig(s) => {
            w.signature("g");
            w.signature(s);
        }
        Var::Byte(b) => {
            w.signature("y");
            w.byte(*b);
        }
    }
}

/// A method call: destination, path, interface, member, body signature.
pub struct Call<'a> {
    pub destination: &'a str,
    pub path: &'a str,
    pub interface: &'a str,
    pub member: &'a str,
    pub signature: &'a str,
}

fn message(call: &Call<'_>, serial: u32, body: &[u8]) -> Vec<u8> {
    let mut w = Writer::default();
    w.byte(b'l');
    w.byte(METHOD_CALL);
    w.byte(0);
    w.byte(1);
    w.u32(body.len() as u32);
    w.u32(serial);
    let mut fields = vec![
        (FIELD_PATH, Var::Path(call.path)),
        (FIELD_DESTINATION, Var::Str(call.destination)),
        (FIELD_INTERFACE, Var::Str(call.interface)),
        (FIELD_MEMBER, Var::Str(call.member)),
    ];
    if !call.signature.is_empty() {
        fields.push((FIELD_SIGNATURE, Var::Sig(call.signature)));
    }
    let arr = w.begin_array(8);
    for (code, v) in &fields {
        w.align(8);
        w.byte(*code);
        variant(&mut w, v);
    }
    w.end_array(arr);
    w.align(8);
    w.buf.extend_from_slice(body);
    w.buf
}

/// Body of `Notify` (signature `susssasa{sv}i`).
pub fn notify_body(
    app: &str,
    icon: &str,
    summary: &str,
    body: &str,
    urgency: u8,
    timeout_ms: i32,
) -> Vec<u8> {
    let mut w = Writer::default();
    w.string(app);
    w.u32(0); // replaces_id
    w.string(icon);
    w.string(summary);
    w.string(body);
    let actions = w.begin_array(4);
    w.end_array(actions);
    let hints = w.begin_array(8);
    w.align(8);
    w.string("urgency");
    variant(&mut w, &Var::Byte(urgency));
    w.end_array(hints);
    w.i32(timeout_ms);
    w.buf
}

pub const NOTIFY_SIGNATURE: &str = "susssasa{sv}i";

// --- reading -----------------------------------------------------------------

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    big: bool,
}

impl Reader<'_> {
    fn align(&mut self, n: usize) -> Option<()> {
        let to = self.pos.div_ceil(n) * n;
        (to <= self.buf.len()).then(|| self.pos = to)
    }
    fn byte(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }
    fn u32(&mut self) -> Option<u32> {
        self.align(4)?;
        let b: [u8; 4] = self.buf.get(self.pos..self.pos + 4)?.try_into().ok()?;
        self.pos += 4;
        Some(if self.big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    }
    fn string(&mut self) -> Option<String> {
        let len = self.u32()? as usize;
        let s = self.buf.get(self.pos..self.pos.checked_add(len)?)?;
        self.pos += len + 1;
        Some(String::from_utf8_lossy(s).into_owned())
    }
    fn signature(&mut self) -> Option<String> {
        let len = self.byte()? as usize;
        let s = self.buf.get(self.pos..self.pos + len)?;
        self.pos += len + 1;
        Some(String::from_utf8_lossy(s).into_owned())
    }
}

/// The parts of a received message this client needs.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reply {
    pub kind: u8,
    pub reply_serial: Option<u32>,
    pub error_name: Option<String>,
    /// First body argument when it is a string (an error's message).
    pub error_message: Option<String>,
}

/// Parse one complete message.
pub fn parse_message(msg: &[u8]) -> Option<Reply> {
    let big = match msg.first()? {
        b'l' => false,
        b'B' => true,
        _ => return None,
    };
    let mut r = Reader {
        buf: msg,
        pos: 1,
        big,
    };
    let kind = r.byte()?;
    r.byte()?;
    r.byte()?;
    let body_len = r.u32()? as usize;
    r.u32()?;
    let fields_len = r.u32()? as usize;
    let fields_end = r.pos.checked_add(fields_len)?;
    let mut reply = Reply {
        kind,
        ..Reply::default()
    };
    let mut signature = String::new();
    while r.pos < fields_end {
        r.align(8)?;
        let code = r.byte()?;
        let sig = r.signature()?;
        match sig.as_str() {
            "u" => {
                let v = r.u32()?;
                if code == FIELD_REPLY_SERIAL {
                    reply.reply_serial = Some(v);
                }
            }
            "s" | "o" => {
                let v = r.string()?;
                if code == FIELD_ERROR_NAME {
                    reply.error_name = Some(v);
                }
            }
            "g" => {
                let v = r.signature()?;
                if code == FIELD_SIGNATURE {
                    signature = v;
                }
            }
            // Fields this client does not use are skipped (the spec says
            // unknown fields must be ignored); only basic types can be.
            "y" => {
                r.byte()?;
            }
            "n" | "q" => {
                r.align(2)?;
                r.pos = r.pos.checked_add(2).filter(|p| *p <= r.buf.len())?;
            }
            "b" | "i" | "h" => {
                r.u32()?;
            }
            "x" | "t" | "d" => {
                r.align(8)?;
                r.pos = r.pos.checked_add(8).filter(|p| *p <= r.buf.len())?;
            }
            _ => return None,
        }
    }
    r.pos = fields_end;
    r.align(8)?;
    if body_len > 0 && signature.starts_with('s') && kind == ERROR {
        reply.error_message = r.string();
    }
    Some(reply)
}

// --- connection --------------------------------------------------------------

pub struct Connection {
    stream: UnixStream,
    serial: u32,
    deadline: Instant,
}

/// Control characters become `?`, and the text is cut to
/// [`MAX_ERROR_CHARS`]: it comes from another program on the bus.
fn clip(s: &str) -> String {
    let mut out: String = s
        .chars()
        .take(MAX_ERROR_CHARS)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if s.chars().count() > MAX_ERROR_CHARS {
        out.push('…');
    }
    out
}

fn io(context: &str) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("{context}: {e}")
}

impl Connection {
    /// Connect and authenticate as `uid`.
    pub fn open(addr: &BusAddress, uid: u32) -> Result<Connection, String> {
        let stream = match addr {
            BusAddress::Path(p) => {
                UnixStream::connect(p).map_err(io("cannot connect to the session bus"))?
            }
            BusAddress::Abstract(name) => {
                use std::os::linux::net::SocketAddrExt;
                let sa = std::os::unix::net::SocketAddr::from_abstract_name(name)
                    .map_err(io("invalid abstract bus address"))?;
                UnixStream::connect_addr(&sa).map_err(io("cannot connect to the session bus"))?
            }
        };
        stream
            .set_write_timeout(Some(CALL_TIMEOUT))
            .map_err(io("session bus"))?;
        let mut c = Connection {
            stream,
            serial: 0,
            deadline: Instant::now() + CALL_TIMEOUT,
        };
        let hex: String = uid
            .to_string()
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        c.stream
            .write_all(format!("\0AUTH EXTERNAL {hex}\r\n").as_bytes())
            .map_err(io("session bus authentication"))?;
        let line = c.read_line()?;
        if !line.starts_with("OK ") {
            return Err(format!(
                "session bus refused authentication ({})",
                line.split_whitespace().next().unwrap_or("no answer")
            ));
        }
        c.stream
            .write_all(b"BEGIN\r\n")
            .map_err(io("session bus authentication"))?;
        c.call(
            &Call {
                destination: "org.freedesktop.DBus",
                path: "/org/freedesktop/DBus",
                interface: "org.freedesktop.DBus",
                member: "Hello",
                signature: "",
            },
            &[],
        )?;
        Ok(c)
    }

    fn read_line(&mut self) -> Result<String, String> {
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while !line.ends_with(b"\r\n") {
            if line.len() > 512 {
                return Err("session bus sent an overlong authentication line".into());
            }
            self.read_full(&mut b, "session bus authentication")?;
            line.push(b[0]);
        }
        Ok(String::from_utf8_lossy(&line).trim_end().to_owned())
    }

    /// Fill `buf` before the deadline of the current operation.
    fn read_full(&mut self, buf: &mut [u8], context: &str) -> Result<(), String> {
        let mut done = 0;
        while done < buf.len() {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(format!(
                    "{context}: no answer within {} s",
                    CALL_TIMEOUT.as_secs()
                ));
            }
            self.stream
                .set_read_timeout(Some(left))
                .map_err(io(context))?;
            match self.stream.read(&mut buf[done..]) {
                Ok(0) => return Err(format!("{context}: the session bus closed the connection")),
                Ok(n) => done += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => return Err(format!("{context}: {e}")),
            }
        }
        Ok(())
    }

    fn read_message(&mut self) -> Result<Vec<u8>, String> {
        let mut head = [0u8; 16];
        self.read_full(&mut head, "reading from the session bus")?;
        let big = head[0] == b'B';
        let word = |b: &[u8]| {
            let b: [u8; 4] = b.try_into().unwrap_or_default();
            if big {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            }
        };
        let body = word(&head[4..8]) as usize;
        let fields = word(&head[12..16]) as usize;
        let total = (16 + fields).div_ceil(8) * 8 + body;
        if total > MAX_MESSAGE {
            return Err(format!(
                "session bus message larger than {MAX_MESSAGE} bytes"
            ));
        }
        let mut msg = head.to_vec();
        msg.resize(total, 0);
        self.read_full(&mut msg[16..], "reading from the session bus")?;
        Ok(msg)
    }

    /// Send a method call and wait for its reply.
    pub fn call(&mut self, call: &Call<'_>, body: &[u8]) -> Result<(), String> {
        self.serial += 1;
        let serial = self.serial;
        // `Hello` shares the deadline set for authentication in `open`.
        if serial > 1 {
            self.deadline = Instant::now() + CALL_TIMEOUT;
        }
        self.stream
            .write_all(&message(call, serial, body))
            .map_err(io("writing to the session bus"))?;
        for _ in 0..MAX_MESSAGES {
            let msg = self.read_message()?;
            let reply = parse_message(&msg).ok_or("malformed message from the session bus")?;
            if reply.reply_serial != Some(serial) {
                continue;
            }
            return match reply.kind {
                METHOD_RETURN => Ok(()),
                ERROR => Err(format!(
                    "{} failed: {}{}",
                    call.member,
                    clip(reply.error_name.as_deref().unwrap_or("error")),
                    reply
                        .error_message
                        .map(|m| format!(" ({})", clip(&m)))
                        .unwrap_or_default()
                )),
                _ => Err("unexpected reply from the session bus".into()),
            };
        }
        Err(format!("no reply to {} from the session bus", call.member))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(
            parse_address("unix:path=/run/user/1000/bus"),
            Some(BusAddress::Path("/run/user/1000/bus".into()))
        );
        assert_eq!(
            parse_address("tcp:host=x,port=1;unix:abstract=/tmp/dbus-X,guid=ab"),
            Some(BusAddress::Abstract(b"/tmp/dbus-X".to_vec()))
        );
        assert_eq!(
            parse_address("unix:path=/a%20b/bus,guid=1"),
            Some(BusAddress::Path("/a b/bus".into()))
        );
        assert_eq!(parse_address("unix:path=relative"), None);
        assert_eq!(parse_address("unix:path=/x%zz"), None);
        assert_eq!(parse_address("tcp:host=localhost"), None);
        assert_eq!(parse_address(""), None);
    }

    #[test]
    fn hello_message_layout() {
        let call = Call {
            destination: "org.freedesktop.DBus",
            path: "/org/freedesktop/DBus",
            interface: "org.freedesktop.DBus",
            member: "Hello",
            signature: "",
        };
        let m = message(&call, 1, &[]);
        assert_eq!(&m[..4], &[b'l', METHOD_CALL, 0, 1]);
        assert_eq!(&m[4..8], &0u32.to_le_bytes());
        assert_eq!(&m[8..12], &1u32.to_le_bytes());
        let fields = u32::from_le_bytes(m[12..16].try_into().unwrap()) as usize;
        assert_eq!(m.len(), (16 + fields).div_ceil(8) * 8);
        // First field: path, struct at offset 16, code 1, signature "o".
        assert_eq!(&m[16..20], &[FIELD_PATH, 1, b'o', 0]);
        assert_eq!(m.len() % 8, 0);
    }

    #[test]
    fn notify_body_layout() {
        let b = notify_body("A", "i", "S", "B", 2, -1);
        // s "A": len 1, 'A', NUL; pad to 4.
        assert_eq!(&b[..6], &[1, 0, 0, 0, b'A', 0]);
        // u replaces_id at 8.
        assert_eq!(&b[8..12], &[0, 0, 0, 0]);
        // icon, summary, body: each len + 1 char + NUL, 4-aligned.
        assert_eq!(&b[12..18], &[1, 0, 0, 0, b'i', 0]);
        assert_eq!(&b[20..26], &[1, 0, 0, 0, b'S', 0]);
        assert_eq!(&b[28..34], &[1, 0, 0, 0, b'B', 0]);
        // as actions: empty array at 36.
        assert_eq!(&b[36..40], &[0, 0, 0, 0]);
        // a{sv} hints at 40, entries 8-aligned at 48.
        let hints_len = u32::from_le_bytes(b[40..44].try_into().unwrap());
        // "urgency" (4 + 7 + 1 = 12) + sig "y" (3) + byte = 16.
        assert_eq!(hints_len, 16);
        assert_eq!(&b[48..52], &7u32.to_le_bytes());
        assert_eq!(&b[52..60], b"urgency\0");
        assert_eq!(&b[60..64], &[1, b'y', 0, 2]);
        // i timeout at 64.
        assert_eq!(&b[64..68], &(-1i32).to_le_bytes());
        assert_eq!(b.len(), 68);
    }

    fn reply(kind: u8, reply_serial: u32, error: Option<(&str, &str)>) -> Vec<u8> {
        let mut body = Writer::default();
        if let Some((_, msg)) = error {
            body.string(msg);
        }
        let mut w = Writer::default();
        w.byte(b'l');
        w.byte(kind);
        w.byte(0);
        w.byte(1);
        w.u32(body.buf.len() as u32);
        w.u32(7);
        let arr = w.begin_array(8);
        w.align(8);
        w.byte(FIELD_REPLY_SERIAL);
        w.signature("u");
        w.u32(reply_serial);
        if let Some((name, _)) = error {
            w.align(8);
            w.byte(FIELD_ERROR_NAME);
            variant(&mut w, &Var::Str(name));
            w.align(8);
            w.byte(FIELD_SIGNATURE);
            variant(&mut w, &Var::Sig("s"));
        }
        w.end_array(arr);
        w.align(8);
        w.buf.extend_from_slice(&body.buf);
        w.buf
    }

    /// A peer that sends one byte at a time, slower than the deadline
    /// allows in total, is cut off.
    #[test]
    fn trickling_peer_hits_the_total_deadline() {
        use std::os::unix::net::UnixListener;
        let tmp = crate::testutil::TempDir::new("slow-bus");
        let sock = tmp.path().join("bus");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let start = Instant::now();
            // "OK ..." never completes: one byte every 400 ms.
            while start.elapsed() < CALL_TIMEOUT + Duration::from_secs(2) {
                if s.write_all(b"O").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(400));
            }
        });
        let start = Instant::now();
        let err = match Connection::open(&BusAddress::Path(sock), 1000) {
            Ok(_) => panic!("authentication cannot succeed"),
            Err(e) => e,
        };
        assert!(err.contains("no answer within"), "{err}");
        assert!(start.elapsed() < CALL_TIMEOUT + Duration::from_secs(1));
        server.join().unwrap();
    }

    #[test]
    fn parses_replies_and_rejects_garbage() {
        let ok = parse_message(&reply(METHOD_RETURN, 3, None)).unwrap();
        assert_eq!(ok.kind, METHOD_RETURN);
        assert_eq!(ok.reply_serial, Some(3));
        let err = parse_message(&reply(
            ERROR,
            4,
            Some(("org.freedesktop.DBus.Error.ServiceUnknown", "no server")),
        ))
        .unwrap();
        assert_eq!(err.kind, ERROR);
        assert_eq!(
            err.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.ServiceUnknown")
        );
        assert_eq!(err.error_message.as_deref(), Some("no server"));
        assert_eq!(parse_message(b""), None);
        assert_eq!(parse_message(b"x\x02\x00\x01"), None);
        let mut truncated = reply(ERROR, 4, Some(("a.b", "c")));
        truncated.truncate(20);
        assert_eq!(parse_message(&truncated), None);
    }

    /// A fake bus: accepts EXTERNAL auth, answers each call with a method
    /// return (or an error for `Notify`), and sends a signal first to check
    /// that unrelated messages are skipped.
    #[test]
    fn talks_to_a_fake_bus() {
        use std::os::unix::net::UnixListener;
        let tmp = crate::testutil::TempDir::new("fake-bus");
        let sock = tmp.path().join("bus");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut auth = Vec::new();
            let mut b = [0u8; 1];
            while !auth.ends_with(b"\r\n") {
                s.read_exact(&mut b).unwrap();
                auth.push(b[0]);
            }
            assert!(auth.starts_with(b"\0AUTH EXTERNAL "));
            s.write_all(b"OK 0123456789abcdef\r\n").unwrap();
            let mut begin = [0u8; 7];
            s.read_exact(&mut begin).unwrap();
            assert_eq!(&begin, b"BEGIN\r\n");
            let mut members = Vec::new();
            for serial in 1..=2u32 {
                let mut head = [0u8; 16];
                s.read_exact(&mut head).unwrap();
                let body = u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize;
                let fields = u32::from_le_bytes(head[12..16].try_into().unwrap()) as usize;
                let mut rest = vec![0u8; (16 + fields).div_ceil(8) * 8 + body - 16];
                s.read_exact(&mut rest).unwrap();
                let mut whole = head.to_vec();
                whole.extend(&rest);
                members.push(whole);
                // An unrelated message first, then the reply.
                s.write_all(&reply(METHOD_RETURN, 999, None)).unwrap();
                let r = if serial == 2 {
                    reply(ERROR, serial, Some(("org.example.Denied", "nope")))
                } else {
                    reply(METHOD_RETURN, serial, None)
                };
                s.write_all(&r).unwrap();
            }
            members
        });
        let mut c = Connection::open(&BusAddress::Path(sock), 1000).unwrap();
        let err = c
            .call(
                &Call {
                    destination: "org.freedesktop.Notifications",
                    path: "/org/freedesktop/Notifications",
                    interface: "org.freedesktop.Notifications",
                    member: "Notify",
                    signature: NOTIFY_SIGNATURE,
                },
                &notify_body("Atala", "", "s", "b", 1, -1),
            )
            .unwrap_err();
        assert_eq!(err, "Notify failed: org.example.Denied (nope)");
        let msgs = server.join().unwrap();
        assert_eq!(clip("a\u{1b}[2Jb"), "a?[2Jb");
        assert_eq!(clip(&"x".repeat(300)).chars().count(), MAX_ERROR_CHARS + 1);
        assert!(msgs[0].windows(5).any(|w| w == b"Hello"));
        assert!(msgs[1].windows(6).any(|w| w == b"Notify"));
        assert!(
            msgs[1]
                .windows(13)
                .any(|w| w == NOTIFY_SIGNATURE.as_bytes())
        );
    }
}
