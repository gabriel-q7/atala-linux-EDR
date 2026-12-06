//! Contract between `atala-sensor` and the unprivileged collector.
//!
//! - [`raw`]: decoding of fixed-size kernel records.
//! - [`event`]: the normalized, versioned event schema (`atala.event/v1`).
//! - [`normalize`]: raw records to events, including parent tracking.
//! - [`message`] and [`frame`]: length-prefixed JSON messages with a hard
//!   size limit.
//! - [`peer`]: `SO_PEERCRED` checks.
//! - [`tracefs`] and [`kernel`]: kernel capability discovery.
//!
//! Nothing here executes, interprets or formats event content as code.

pub mod event;
pub mod frame;
pub mod kernel;
pub mod message;
pub mod normalize;
pub mod peer;
pub mod raw;
pub mod tracefs;

/// Version of the sensor ↔ collector message protocol. A peer that sends a
/// different version is disconnected.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default and minimum hard limits for one frame (ADR 0003).
pub const DEFAULT_MAX_FRAME_BYTES: u32 = 65_536;
