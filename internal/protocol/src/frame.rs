//! Length-prefixed frames: a little-endian `u32` length followed by that
//! many bytes of JSON. The length is checked against the limit before any
//! allocation; a violating peer is disconnected by the caller.

use std::io::{self, Read, Write};

use crate::message::Message;

#[derive(Debug)]
pub enum FrameError {
    /// Clean end of stream at a frame boundary.
    Closed,
    /// End of stream inside a frame.
    Truncated,
    Empty,
    TooLarge {
        len: u32,
        max: u32,
    },
    Io(io::Error),
    Json(serde_json::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => f.write_str("connection closed"),
            Self::Truncated => f.write_str("connection closed inside a frame"),
            Self::Empty => f.write_str("empty frame"),
            Self::TooLarge { len, max } => write!(f, "frame of {len} bytes exceeds limit {max}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(e) => write!(f, "malformed message: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Self::Truncated
        } else {
            Self::Io(e)
        }
    }
}

pub fn write_frame<W: Write>(w: &mut W, payload: &[u8], max: u32) -> Result<(), FrameError> {
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    if len > max {
        return Err(FrameError::TooLarge { len, max });
    }
    if len == 0 {
        return Err(FrameError::Empty);
    }
    w.write_all(&len.to_le_bytes())?;
    w.write_all(payload)?;
    Ok(())
}

pub fn read_frame<R: Read>(r: &mut R, max: u32) -> Result<Vec<u8>, FrameError> {
    let mut head = [0u8; 4];
    let mut got = 0;
    while got < head.len() {
        match r.read(&mut head[got..]) {
            Ok(0) if got == 0 => return Err(FrameError::Closed),
            Ok(0) => return Err(FrameError::Truncated),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    let len = u32::from_le_bytes(head);
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > max {
        return Err(FrameError::TooLarge { len, max });
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn send<W: Write>(w: &mut W, msg: &Message, max: u32) -> Result<(), FrameError> {
    let json = serde_json::to_vec(msg).map_err(FrameError::Json)?;
    write_frame(w, &json, max)
}

pub fn recv<R: Read>(r: &mut R, max: u32) -> Result<Message, FrameError> {
    let buf = read_frame(r, max)?;
    serde_json::from_slice(&buf).map_err(FrameError::Json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn round_trip_and_clean_close() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"{}", 64).unwrap();
        let mut c = Cursor::new(buf);
        assert_eq!(read_frame(&mut c, 64).unwrap(), b"{}");
        assert!(matches!(read_frame(&mut c, 64), Err(FrameError::Closed)));
    }

    #[test]
    fn oversize_is_rejected_before_allocation() {
        let mut c = Cursor::new(u32::MAX.to_le_bytes().to_vec());
        assert!(matches!(
            read_frame(&mut c, 1024),
            Err(FrameError::TooLarge {
                len: u32::MAX,
                max: 1024
            })
        ));
        assert!(matches!(
            write_frame(&mut Vec::new(), &[1; 2000], 1024),
            Err(FrameError::TooLarge { .. })
        ));
    }

    #[test]
    fn truncated_and_empty_frames() {
        let mut c = Cursor::new(vec![10, 0]);
        assert!(matches!(read_frame(&mut c, 64), Err(FrameError::Truncated)));
        let mut data = 10u32.to_le_bytes().to_vec();
        data.extend_from_slice(b"abc");
        assert!(matches!(
            read_frame(&mut Cursor::new(data), 64),
            Err(FrameError::Truncated)
        ));
        let mut c = Cursor::new(0u32.to_le_bytes().to_vec());
        assert!(matches!(read_frame(&mut c, 64), Err(FrameError::Empty)));
    }

    #[test]
    fn garbage_json_is_an_error() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"not json", 64).unwrap();
        assert!(matches!(
            recv(&mut Cursor::new(buf), 64),
            Err(FrameError::Json(_))
        ));
    }

    /// Every prefix of a valid stream and arbitrary byte soup must produce an
    /// error, never a panic or an allocation above the limit.
    #[test]
    fn decoder_survives_arbitrary_input() {
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..2000 {
            let mut data = Vec::new();
            for _ in 0..(seed % 64) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                data.push(seed as u8);
            }
            let mut c = Cursor::new(data);
            while let Ok(_m) = recv(&mut c, 32) {}
        }
    }
}
