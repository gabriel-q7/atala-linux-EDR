//! Messages from the sensor to the collector. The first message must be
//! [`Message::Hello`] with the same [`PROTOCOL_VERSION`](crate::PROTOCOL_VERSION).

use serde::{Deserialize, Serialize};

use crate::event::Event;
use crate::kernel::KernelCapabilities;

/// Counters reported by the sensor. Cumulative for one sensor session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorStats {
    /// Records the kernel could not write because the ring buffer was full.
    /// `None` when the counter could not be read.
    pub ring_drops: Option<u64>,
    /// Records read from the ring buffer.
    pub records_read: u64,
    /// Records that could not be decoded.
    pub decode_errors: u64,
    /// Events dropped because the sensor's bounded queue was full.
    pub queue_drops: u64,
    /// Events written to the collector socket.
    pub events_sent: u64,
    /// Entries in the PID → parent table.
    pub lineage_entries: u64,
    /// Fork records not tracked because the table was full.
    pub lineage_overflow: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Message {
    Hello {
        protocol: u32,
        sensor_version: String,
        /// Sources actually attached.
        sources: Vec<String>,
        capabilities: Box<KernelCapabilities>,
    },
    Event(Box<Event>),
    Stats(SensorStats),
    Goodbye {
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_message_type_is_rejected() {
        let json = r#"{"type":"exec_command","body":{"cmd":"rm -rf /"}}"#;
        assert!(serde_json::from_str::<Message>(json).is_err());
    }

    #[test]
    fn stats_round_trip() {
        let m = Message::Stats(SensorStats {
            ring_drops: Some(3),
            ..Default::default()
        });
        let s = serde_json::to_string(&m).unwrap();
        assert_eq!(serde_json::from_str::<Message>(&s).unwrap(), m);
    }
}
