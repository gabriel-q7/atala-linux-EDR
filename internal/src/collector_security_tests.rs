//! IPC security tests for the sensor socket (Phase 6, ADR 0011).
//!
//! Hostile and malformed input over a real Unix socket, a peer that stalls,
//! and exact accounting of every event under a flood. Every case must end
//! the connection without a panic, keep what was valid before the bad
//! input, and say why the session ended.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atala_protocol::frame;
use atala_protocol::message::{Message, SensorStats};

use super::tests::{collect_with, hello, me};
use super::*;
use crate::event_store::tests::event;

const MAX: u32 = 65_536;

/// Name, what the peer sends, and what the end reason must mention.
type Case = (&'static str, fn(&mut UnixStream), &'static str);

fn send(s: &mut UnixStream, m: &Message) {
    frame::send(s, m, MAX).unwrap();
}

/// A frame with any payload, bypassing the encoder's checks.
fn raw_frame(s: &mut UnixStream, len: u32, payload: &[u8]) {
    let _ = s.write_all(&len.to_le_bytes());
    let _ = s.write_all(payload);
}

fn valid_event(seq: u64) -> Message {
    Message::Event(Box::new(event(seq, "process_exec", 100 + seq)))
}

/// Hello, one valid event, then `hostile`; returns the session's end
/// reason and the number of stored events.
fn after_one_event(tag: &str, hostile: fn(&mut UnixStream)) -> (String, u64, Vec<String>) {
    let (summary, store, logs) = collect_with(
        tag,
        me(),
        |_| {},
        move |sock| {
            let mut s = UnixStream::connect(sock).unwrap();
            send(&mut s, &hello());
            send(&mut s, &valid_event(1));
            hostile(&mut s);
        },
    );
    assert_eq!(summary.sessions, 1, "{logs:?}");
    let sessions = store.list_sessions(5).unwrap();
    let reason = sessions[0].end_reason.clone().unwrap_or_default();
    (reason, store.event_count().unwrap(), logs)
}

#[test]
fn ipc_malformed_messages_mid_session_end_it_and_keep_earlier_events() {
    let cases: &[Case] = &[
        (
            "unknown message type",
            |s| {
                let p = br#"{"type":"exec_command","body":{"cmd":"id"}}"#;
                raw_frame(s, p.len() as u32, p);
            },
            "malformed message",
        ),
        (
            "unknown field in an event",
            |s| {
                let mut v = serde_json::to_value(valid_event(2)).unwrap();
                v["body"]["run"] = serde_json::json!("/bin/sh");
                let p = serde_json::to_vec(&v).unwrap();
                raw_frame(s, p.len() as u32, &p);
            },
            "malformed message",
        ),
        ("repeated hello", |s| send(s, &hello()), "repeated hello"),
        (
            "invalid JSON",
            |s| raw_frame(s, 9, b"\xff\xfenot jso"),
            "malformed message",
        ),
        ("empty frame", |s| raw_frame(s, 0, b""), "empty frame"),
        (
            "length above the limit",
            |s| raw_frame(s, MAX + 1, b"{}"),
            "exceeds limit",
        ),
        (
            "connection closed inside a frame",
            |s| raw_frame(s, 100, b"{\"t"),
            "closed inside a frame",
        ),
    ];
    for (i, (name, hostile, want)) in cases.iter().enumerate() {
        let (reason, stored, logs) = after_one_event(&format!("ipc-malformed-{i}"), *hostile);
        assert!(
            reason.starts_with("protocol error") && reason.contains(want),
            "{name}: end reason '{reason}' does not mention '{want}' ({logs:?})"
        );
        assert_eq!(stored, 1, "{name}: the valid event before it must be kept");
    }
}

#[test]
fn ipc_wrong_protocol_and_oversized_hello_open_no_session() {
    let bad_hellos: [fn() -> Message; 2] = [
        || match hello() {
            Message::Hello {
                sensor_version,
                sources,
                capabilities,
                ..
            } => Message::Hello {
                protocol: PROTOCOL_VERSION + 1,
                sensor_version,
                sources,
                capabilities,
            },
            _ => unreachable!(),
        },
        || match hello() {
            Message::Hello {
                protocol,
                sources,
                capabilities,
                ..
            } => Message::Hello {
                protocol,
                sensor_version: "v".repeat(65),
                sources,
                capabilities,
            },
            _ => unreachable!(),
        },
    ];
    for (i, make) in bad_hellos.into_iter().enumerate() {
        let (summary, store, logs) = collect_with(
            &format!("ipc-hello-{i}"),
            me(),
            |_| {},
            move |sock| {
                let mut s = UnixStream::connect(sock).unwrap();
                send(&mut s, &make());
                let _ = frame::send(&mut s, &valid_event(1), MAX);
            },
        );
        assert_eq!(summary.sessions, 0, "{logs:?}");
        assert_eq!(summary.rejected_connections, 1);
        assert!(store.list_sessions(5).unwrap().is_empty());
        assert!(
            logs.iter().any(|l| l.contains("protocol error")),
            "{logs:?}"
        );
    }
}

/// Pseudo-random byte streams, with and without a valid hello first, over
/// real sockets: every connection must end, none may panic the collector.
#[test]
fn ipc_random_input_never_panics_and_every_connection_ends() {
    const CONNECTIONS: u32 = 24;
    let (summary, store, logs) = collect_with(
        "ipc-random",
        me(),
        |s| s.max_sessions = Some(CONNECTIONS),
        |sock| {
            let mut seed: u64 = 0xA11A_1A5E_C0FF_EE01;
            let mut next = move || {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            };
            for i in 0..CONNECTIONS {
                let mut s = UnixStream::connect(sock).unwrap();
                if i % 2 == 0 {
                    send(&mut s, &hello());
                }
                let len = (next() % 4096) as usize;
                let mut data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                if i % 3 == 0 && data.len() >= 4 {
                    // A plausible small length prefix, so the JSON decoder
                    // sees random bytes too, not only the length check.
                    let n = (data.len() as u32 - 4).min(200);
                    data[..4].copy_from_slice(&n.to_le_bytes());
                }
                let _ = s.write_all(&data);
            }
        },
    );
    assert_eq!(
        summary.sessions + summary.rejected_connections,
        CONNECTIONS,
        "{logs:?}"
    );
    assert_eq!(store.event_count().unwrap(), 0);
    let ended = logs.iter().filter(|l| l.contains("session ended")).count();
    assert_eq!(ended as u32, CONNECTIONS, "{logs:?}");
}

/// A sensor that says hello and then goes quiet must not keep the
/// collector from stopping, and is disconnected by it.
#[test]
fn ipc_stalled_sensor_is_disconnected_at_the_deadline() {
    let started = Instant::now();
    let (summary, store, _) = collect_with(
        "ipc-stall",
        me(),
        |s| s.duration = Some(Duration::from_secs(1)),
        |sock| {
            let mut s = UnixStream::connect(sock).unwrap();
            send(&mut s, &hello());
            // Blocks until the collector closes the connection.
            s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let mut buf = [0u8; 1];
            let n = s.read(&mut buf).unwrap_or(0);
            assert_eq!(n, 0, "the collector never writes to the sensor");
        },
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "took {:?}",
        started.elapsed()
    );
    assert_eq!(summary.sessions, 1);
    let s = &store.list_sessions(5).unwrap()[0];
    assert_eq!(s.end_reason.as_deref(), Some("collector stopped"));
}

fn flood(sock: &std::path::Path, n: u64) {
    let mut s = UnixStream::connect(sock).unwrap();
    send(&mut s, &hello());
    for i in 1..=n {
        send(&mut s, &valid_event(i));
    }
    send(
        &mut s,
        &Message::Stats(SensorStats {
            events_sent: n,
            ..Default::default()
        }),
    );
    send(
        &mut s,
        &Message::Goodbye {
            reason: "flood done".into(),
        },
    );
}

/// Under a flood with a tiny queue every event is accounted for: stored,
/// dropped by the collector queue, or dropped at the storage cap. Nothing
/// is lost silently and the queue does not grow.
#[test]
fn ipc_flood_accounts_for_every_event() {
    const N: u64 = 20_000;
    let (summary, store, logs) = collect_with(
        "ipc-flood",
        me(),
        |s| {
            s.queue_capacity = 16;
            s.batch_size = 256;
            s.duration = Some(Duration::from_secs(60));
        },
        |sock| flood(sock, N),
    );
    let c = &summary.counters;
    assert_eq!(c.events_received, N, "{logs:?}");
    assert_eq!(
        c.events_stored + c.collector_drops + c.storage_drops,
        c.events_received
    );
    assert_eq!(c.events_stored, store.event_count().unwrap());
    let s = &store.list_sessions(5).unwrap()[0];
    assert_eq!(s.end_reason.as_deref(), Some("sensor stopped: flood done"));
    assert_eq!(&s.counters, c, "stored counters match the run summary");
}

#[test]
fn ipc_storage_cap_drops_are_counted_not_silent() {
    const N: u64 = 2_000;
    let (summary, store, logs) = collect_with(
        "ipc-cap",
        me(),
        |s| s.max_database_mb = 0,
        |sock| flood(sock, N),
    );
    let c = &summary.counters;
    assert_eq!(c.events_received, N);
    assert_eq!(c.events_stored, 0);
    assert_eq!(c.storage_drops + c.collector_drops, N);
    assert_eq!(store.event_count().unwrap(), 0);
    assert!(
        logs.iter()
            .filter(|l| l.contains("counted as storage drops"))
            .count()
            == 1,
        "the cap is reported once: {logs:?}"
    );
}
