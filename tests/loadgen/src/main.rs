//! Synthetic sensor for collector load tests (Phase 6, ADR 0011).
//!
//! Connects to a collector socket like `atala-sensor run --socket` does and
//! sends a `Hello`, a stream of synthetic, valid events at a fixed rate (or
//! as fast as the socket accepts them), `Stats` and `Goodbye`. It loads
//! nothing, needs no privileges and runs nothing; the events describe
//! processes that do not exist. The collector must accept this user's UID
//! (`atala events collect --sensor-uid $(id -u)`).
//!
//! Prints one JSON object with what was sent and how fast.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atala_protocol::event::{Event, EventData, ParentSource, Process};
use atala_protocol::message::{Message, SensorStats};
use atala_protocol::{DEFAULT_MAX_FRAME_BYTES, PROTOCOL_VERSION, frame, kernel};

const USAGE: &str = "\
usage: atala-loadgen --socket PATH [--events N] [--rate EVENTS_PER_S] [--hold SECONDS]

  --socket PATH  collector socket (atala events collect)
  --events N     events to send (default 10000, max 100000000)
  --rate R       events per second; 0 sends as fast as possible (default 0)
  --hold S       keep the connection open S seconds after the last event,
                 before Stats and Goodbye (default 0)

Events cycle through process_exec, process_exit and, every tenth,
net_connect to 127.0.0.1:9. Writes time out after 10 s, as in the sensor.";

struct Options {
    socket: PathBuf,
    events: u64,
    rate: u64,
    hold: Duration,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut socket = None;
    let mut events = 10_000u64;
    let mut rate = 0u64;
    let mut hold = 0u64;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().ok_or(format!("{name} needs a value"));
        let number = |name: &str, v: &String| {
            v.parse::<u64>()
                .map_err(|_| format!("{name} must be a non-negative integer"))
        };
        match a.as_str() {
            "--socket" => socket = Some(PathBuf::from(value("--socket")?)),
            "--events" => events = number("--events", value("--events")?)?,
            "--rate" => rate = number("--rate", value("--rate")?)?,
            "--hold" => hold = number("--hold", value("--hold")?)?,
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    if !(1..=100_000_000).contains(&events) {
        return Err("--events must be between 1 and 100000000".into());
    }
    if hold > 3600 {
        return Err("--hold must be at most 3600".into());
    }
    Ok(Options {
        socket: socket.ok_or("--socket is required")?,
        events,
        rate,
        hold: Duration::from_secs(hold),
    })
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Event `seq` of the synthetic stream.
fn event(seq: u64) -> Event {
    let pid = 100_000 + (seq / 2 % 1_000_000) as u32;
    let data = if seq % 10 == 9 {
        EventData::NetConnect {
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 0,
            remote_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            remote_port: 9,
        }
    } else if seq % 2 == 0 {
        EventData::ProcessExec {
            path: "/usr/bin/true".into(),
            path_truncated: false,
            resolved_path: None,
            interpreter: None,
        }
    } else {
        EventData::ProcessExit {}
    };
    Event {
        seq,
        time_unix_ns: now_ns(),
        boot_ns: seq,
        process: Process {
            pid,
            tid: pid,
            uid: 1000,
            gid: 1000,
            comm: "loadgen-true".into(),
            ppid: Some(99_999),
            parent_source: ParentSource::Fork,
        },
        data,
    }
}

fn run(o: &Options) -> Result<serde_json::Value, String> {
    let mut s = UnixStream::connect(&o.socket)
        .map_err(|e| format!("cannot connect to {}: {e}", o.socket.display()))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let max = DEFAULT_MAX_FRAME_BYTES;
    let mut caps = kernel::probe(std::path::Path::new("/nonexistent"));
    caps.kernel_release = Some("loadgen".into());
    let hello = Message::Hello {
        protocol: PROTOCOL_VERSION,
        sensor_version: "loadgen".into(),
        sources: vec![
            "process_exec".into(),
            "process_exit".into(),
            "network".into(),
        ],
        capabilities: Box::new(caps),
    };
    frame::send(&mut s, &hello, max).map_err(|e| format!("hello: {e}"))?;

    let started = Instant::now();
    let mut sent = 0u64;
    let mut error = None;
    for seq in 1..=o.events {
        if o.rate > 0 {
            let due = Duration::from_secs_f64((seq - 1) as f64 / o.rate as f64);
            let elapsed = started.elapsed();
            if due > elapsed {
                std::thread::sleep(due - elapsed);
            }
        }
        if let Err(e) = frame::send(&mut s, &Message::Event(Box::new(event(seq))), max) {
            error = Some(e.to_string());
            break;
        }
        sent += 1;
    }
    let elapsed = started.elapsed().as_secs_f64();
    if error.is_none() {
        std::thread::sleep(o.hold);
        let stats = SensorStats {
            ring_drops: Some(0),
            records_read: sent,
            events_sent: sent,
            ..Default::default()
        };
        let end = frame::send(&mut s, &Message::Stats(stats), max).and_then(|()| {
            frame::send(
                &mut s,
                &Message::Goodbye {
                    reason: "loadgen done".into(),
                },
                max,
            )
        });
        if let Err(e) = end {
            error = Some(e.to_string());
        }
        let _ = s.flush();
    }
    Ok(serde_json::json!({
        "schema": "atala.loadgen/v1",
        "events_requested": o.events,
        "events_sent": sent,
        "rate_target_eps": o.rate,
        "elapsed_s": (elapsed * 1000.0).round() / 1000.0,
        "rate_achieved_eps": if elapsed > 0.0 { (sent as f64 / elapsed).round() } else { 0.0 },
        "error": error,
    }))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse(&args) {
        Ok(o) => o,
        Err(e) if e.is_empty() => {
            println!("{USAGE}");
            return;
        }
        Err(e) => {
            eprintln!("atala-loadgen: {e}\n\n{USAGE}");
            std::process::exit(2);
        }
    };
    match run(&opts) {
        Ok(v) => {
            println!("{v}");
            if !v["error"].is_null() {
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("atala-loadgen: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn options_are_validated() {
        assert!(parse(&args("")).is_err());
        assert!(parse(&args("--socket /s --events 0")).is_err());
        assert!(parse(&args("--socket /s --rate -1")).is_err());
        assert!(parse(&args("--socket /s --bogus")).is_err());
        let o = parse(&args("--socket /s --events 5 --rate 100 --hold 2")).unwrap();
        assert_eq!((o.events, o.rate, o.hold.as_secs()), (5, 100, 2));
    }

    #[test]
    fn synthetic_events_are_valid_and_mixed() {
        let kinds: Vec<&str> = (1..=20).map(|i| event(i).kind()).collect();
        assert!(kinds.contains(&"process_exec"));
        assert!(kinds.contains(&"process_exit"));
        assert!(kinds.contains(&"net_connect"));
        assert!((1..=1000).all(|i| event(i).validate().is_ok()));
    }
}
