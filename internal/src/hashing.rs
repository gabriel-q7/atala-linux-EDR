//! Bounded file hashing shared by inventory, persistence monitoring and
//! executable integrity checks. File contents are hashed, never stored.

use std::io::{ErrorKind, Read};
use std::path::Path;

use sha2::Digest;

/// Why a file could not be hashed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashError {
    PermissionDenied,
    /// Larger than the limit (possibly grown while reading).
    TooLarge,
    Other(String),
}

/// Lower-case hex of a byte slice.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Digest of a file read through `D`, reading at most `max` bytes. When
/// `keep` is set, the bytes read are also returned (for small files whose
/// structure is parsed, such as `authorized_keys`).
pub fn digest_file<D: Digest>(
    path: &Path,
    max: u64,
    keep: bool,
) -> Result<(String, Option<Vec<u8>>), HashError> {
    let file = std::fs::File::open(path).map_err(|e| match e.kind() {
        ErrorKind::PermissionDenied => HashError::PermissionDenied,
        _ => HashError::Other(e.to_string()),
    })?;
    let mut hasher = D::new();
    let mut kept = keep.then(Vec::new);
    let mut reader = file.take(max.saturating_add(1));
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                if total > max {
                    return Err(HashError::TooLarge);
                }
                hasher.update(&buf[..n]);
                if let Some(k) = kept.as_mut() {
                    k.extend_from_slice(&buf[..n]);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(HashError::Other(e.to_string())),
        }
    }
    Ok((hex(&hasher.finalize()), kept))
}

/// SHA-256 of a file (hex), reading at most `max` bytes.
pub fn sha256_file(path: &Path, max: u64) -> Result<String, HashError> {
    digest_file::<sha2::Sha256>(path, max, false).map(|(h, _)| h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn sha256_md5_and_limits() {
        let tmp = TempDir::new("hashing");
        let p = tmp.write("/f", "abc");
        assert_eq!(
            sha256_file(&p, 3).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let (md5, kept) = digest_file::<md5::Md5>(&p, 16, true).unwrap();
        assert_eq!(md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(kept.as_deref(), Some(&b"abc"[..]));
        assert_eq!(sha256_file(&p, 2), Err(HashError::TooLarge));
        assert!(matches!(
            sha256_file(&tmp.path().join("missing"), 2),
            Err(HashError::Other(_))
        ));
    }
}
