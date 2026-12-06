//! `authorized_keys` summaries: key type and OpenSSH SHA-256 fingerprint of
//! each key, and whether the line carries options (such as `command=`).
//!
//! Privacy: comments (often `user@host`) and option values are never kept.
//! A fingerprint identifies a public key; it reveals nothing secret.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Most keys summarized per file; the rest are counted, not listed.
pub const MAX_KEYS: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SshKey {
    pub key_type: String,
    /// `SHA256:<base64>` as printed by `ssh-keygen -l`.
    pub fingerprint: String,
    /// The line has options before the key (`command=`, `from=`, ...).
    pub has_options: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct KeySummary {
    pub keys: Vec<SshKey>,
    /// Non-comment lines that hold no recognizable key.
    pub unparsed_lines: u32,
    /// Keys beyond [`MAX_KEYS`].
    pub omitted: u32,
}

fn is_key_type(t: &str) -> bool {
    t.starts_with("ssh-")
        || t.starts_with("ecdsa-sha2-")
        || t.starts_with("sk-ssh-")
        || t.starts_with("sk-ecdsa-sha2-")
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 decoding (padding optional). `None` on invalid input.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = B64.iter().position(|&b| b == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // Leftover bits must be zero padding of fewer than 6 bits.
    (bits < 6 && acc == 0).then_some(out)
}

/// Standard base64 encoding without padding (OpenSSH fingerprint style).
pub fn base64_encode_unpadded(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk.len();
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let v = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=n {
            out.push(B64[((v >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// Summarize the keys in an `authorized_keys` file.
pub fn summarize(content: &[u8]) -> KeySummary {
    let text = String::from_utf8_lossy(content);
    let mut summary = KeySummary::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let found = tokens.iter().enumerate().find_map(|(i, t)| {
            if !is_key_type(t) {
                return None;
            }
            let blob = base64_decode(tokens.get(i + 1)?)?;
            Some((i, *t, blob))
        });
        let Some((index, key_type, blob)) = found else {
            summary.unparsed_lines = summary.unparsed_lines.saturating_add(1);
            continue;
        };
        if summary.keys.len() >= MAX_KEYS {
            summary.omitted = summary.omitted.saturating_add(1);
            continue;
        }
        summary.keys.push(SshKey {
            key_type: key_type.to_owned(),
            fingerprint: format!("SHA256:{}", base64_encode_unpadded(&Sha256::digest(&blob))),
            has_options: index > 0,
        });
    }
    summary.keys.sort();
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    // A throwaway public key (private half deleted); fingerprint from
    // `ssh-keygen -lf`.
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILLmRAut9IsoWTSPmiJwN/i+4ONxaEkS2V8Kej+MtQKx";
    const FP: &str = "SHA256:t2Dzqk6h8E3Rv9EVv1ez4uqZlnCmBMjp3jOcH3BGj5Q";

    #[test]
    fn base64_round_trip() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let enc = base64_encode_unpadded(data);
            assert_eq!(base64_decode(&enc).unwrap(), data);
        }
        assert_eq!(base64_encode_unpadded(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode("Zm9vYg==").unwrap(), b"foob");
        assert!(base64_decode("Zm9v!").is_none());
    }

    #[test]
    fn fingerprints_options_and_no_comments() {
        let content = format!(
            "# admin keys\n{KEY} alice@laptop\n\ncommand=\"/usr/bin/backup\",no-pty {KEY} backup\ngarbage line\n"
        );
        let s = summarize(content.as_bytes());
        assert_eq!(s.keys.len(), 2);
        assert!(s.keys.iter().all(|k| k.fingerprint == FP));
        assert!(s.keys.iter().all(|k| k.key_type == "ssh-ed25519"));
        assert_eq!(s.keys.iter().filter(|k| k.has_options).count(), 1);
        assert_eq!(s.unparsed_lines, 1);
        let json = serde_json::to_string(&s).unwrap();
        assert!(!json.contains("alice") && !json.contains("backup"));
    }
}
