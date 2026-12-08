//! Bounded file hashing shared by inventory, persistence monitoring and
//! executable integrity checks. File contents are hashed, never stored.

use std::fs::File;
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

/// Whether the last component of a path may be a symbolic link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Follow {
    Yes,
    No,
}

/// Open a regular file for reading. The open never blocks, so a FIFO or
/// device put in place after a metadata check is refused instead of hanging
/// the scan; the type is checked on the open descriptor. With
/// [`Follow::No`], a symbolic link as the last component is refused too.
pub fn open_regular(path: &Path, follow: Follow) -> std::io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let mut flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    if follow == Follow::No {
        flags |= OFlags::NOFOLLOW;
    }
    let file = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

/// Read a regular file of at most `max` bytes (see [`open_regular`]).
pub fn read_regular(path: &Path, follow: Follow, max: u64) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    open_regular(path, follow)?
        .take(max.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(std::io::Error::new(
            ErrorKind::FileTooLarge,
            "file too large",
        ));
    }
    Ok(buf)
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
    follow: Follow,
    max: u64,
    keep: bool,
) -> Result<(String, Option<Vec<u8>>), HashError> {
    let file = open_regular(path, follow).map_err(|e| match e.kind() {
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
pub fn sha256_file(path: &Path, follow: Follow, max: u64) -> Result<String, HashError> {
    digest_file::<sha2::Sha256>(path, follow, max, false).map(|(h, _)| h)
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
            sha256_file(&p, Follow::No, 3).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let (md5, kept) = digest_file::<md5::Md5>(&p, Follow::No, 16, true).unwrap();
        assert_eq!(md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(kept.as_deref(), Some(&b"abc"[..]));
        assert_eq!(sha256_file(&p, Follow::No, 2), Err(HashError::TooLarge));
        assert!(matches!(
            sha256_file(&tmp.path().join("missing"), Follow::No, 2),
            Err(HashError::Other(_))
        ));
    }

    #[test]
    fn fifos_devices_and_links_are_refused_without_blocking() {
        use rustix::fs::{CWD, FileType, Mode, mknodat};
        let tmp = TempDir::new("hashing-special");
        let fifo = tmp.path().join("fifo");
        mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
        // Would block forever without O_NONBLOCK: no writer ever opens it.
        assert!(matches!(
            sha256_file(&fifo, Follow::Yes, 64),
            Err(HashError::Other(_))
        ));
        assert!(read_regular(Path::new("/dev/zero"), Follow::Yes, 64).is_err());
        let target = tmp.write("/t", "abc");
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(sha256_file(&link, Follow::Yes, 64).is_ok());
        assert!(matches!(
            sha256_file(&link, Follow::No, 64),
            Err(HashError::Other(_))
        ));
        assert_eq!(
            read_regular(&target, Follow::No, 2).unwrap_err().kind(),
            ErrorKind::FileTooLarge
        );
    }
}
