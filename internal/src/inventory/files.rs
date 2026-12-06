//! Metadata and SHA-256 of configured security-sensitive files.
//!
//! Only the configured paths are inspected (no filesystem scanning). File
//! contents are hashed, never stored. Hashing is skipped for files larger
//! than `inventory.max_hash_bytes`.

use std::io::{ErrorKind, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt};

use serde::Serialize;
use sha2::{Digest, Sha256};

use super::{Coverage, Record, SourceReport};
use crate::config::Inventory as InventoryConfig;
use crate::platform::HostPaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileStatus {
    Present,
    Missing,
    PermissionDenied,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HashStatus {
    Computed,
    Disabled,
    NotRegularFile,
    TooLarge,
    PermissionDenied,
    Error,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileRecord {
    /// Path as configured (may start with `~/`).
    pub path: String,
    pub status: FileStatus,
    pub file_type: Option<String>,
    pub is_symlink: bool,
    /// Permission bits in octal, e.g. "0644".
    pub mode: Option<String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub modified_unix: Option<i64>,
    pub sha256: Option<String>,
    pub hash_status: HashStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Record for FileRecord {
    fn key(&self) -> String {
        format!("file:{}", self.path)
    }
}

fn file_type_name(ft: std::fs::FileType) -> &'static str {
    if ft.is_file() {
        "file"
    } else if ft.is_dir() {
        "directory"
    } else if ft.is_symlink() {
        "symlink"
    } else if ft.is_fifo() {
        "fifo"
    } else if ft.is_socket() {
        "socket"
    } else if ft.is_block_device() {
        "block_device"
    } else if ft.is_char_device() {
        "char_device"
    } else {
        "other"
    }
}

/// SHA-256 of a file, reading at most `max` bytes.
fn hash_file(path: &std::path::Path, max: u64) -> (Option<String>, HashStatus) {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            return (None, HashStatus::PermissionDenied);
        }
        Err(_) => return (None, HashStatus::Error),
    };
    let mut hasher = Sha256::new();
    let mut reader = file.take(max + 1);
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                if total > max {
                    // The file grew past the limit while reading.
                    return (None, HashStatus::TooLarge);
                }
                hasher.update(&buf[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return (None, HashStatus::Error),
        }
    }
    let hex = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    (Some(hex), HashStatus::Computed)
}

fn inspect(paths: &HostPaths, configured: &str, cfg: &InventoryConfig) -> FileRecord {
    let mut rec = FileRecord {
        path: configured.to_owned(),
        status: FileStatus::Error,
        file_type: None,
        is_symlink: false,
        mode: None,
        uid: None,
        gid: None,
        size: None,
        modified_unix: None,
        sha256: None,
        hash_status: HashStatus::NotApplicable,
        error: None,
    };
    let Some(path) = paths.resolve(configured) else {
        rec.error = Some("home directory unknown; cannot resolve '~/'".into());
        return rec;
    };
    rec.is_symlink = std::fs::symlink_metadata(&path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) => {
            rec.status = match e.kind() {
                ErrorKind::NotFound => FileStatus::Missing,
                ErrorKind::PermissionDenied => FileStatus::PermissionDenied,
                _ => {
                    rec.error = Some(e.to_string());
                    FileStatus::Error
                }
            };
            return rec;
        }
    };
    rec.status = FileStatus::Present;
    rec.file_type = Some(file_type_name(meta.file_type()).to_owned());
    rec.mode = Some(format!("{:04o}", meta.mode() & 0o7777));
    rec.uid = Some(meta.uid());
    rec.gid = Some(meta.gid());
    rec.size = Some(meta.len());
    rec.modified_unix = Some(meta.mtime());
    (rec.sha256, rec.hash_status) = if !cfg.hash_sensitive_files {
        (None, HashStatus::Disabled)
    } else if !meta.is_file() {
        (None, HashStatus::NotRegularFile)
    } else if meta.len() > cfg.max_hash_bytes {
        (None, HashStatus::TooLarge)
    } else {
        hash_file(&path, cfg.max_hash_bytes)
    };
    rec
}

pub fn collect(paths: &HostPaths, cfg: &InventoryConfig) -> SourceReport<FileRecord> {
    let records: Vec<FileRecord> = cfg
        .sensitive_paths
        .iter()
        .map(|p| inspect(paths, p, cfg))
        .collect();
    let denied: Vec<&str> = records
        .iter()
        .filter(|r| {
            r.status == FileStatus::PermissionDenied
                || r.hash_status == HashStatus::PermissionDenied
        })
        .map(|r| r.path.as_str())
        .collect();
    let errors = records
        .iter()
        .filter(|r| r.status == FileStatus::Error)
        .count();
    let coverage = if !denied.is_empty() {
        Coverage::Partial(format!(
            "not fully readable without privileges: {}",
            denied.join(", ")
        ))
    } else if errors > 0 {
        Coverage::Partial(format!("{errors} paths could not be inspected"))
    } else {
        Coverage::Complete
    };
    SourceReport {
        coverage,
        notes: vec![
            "Only configured paths are inspected; contents are hashed, never stored.".into(),
        ],
        records,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    fn cfg(paths: &[&str], max: u64) -> InventoryConfig {
        InventoryConfig {
            sensitive_paths: paths.iter().map(|p| (*p).to_owned()).collect(),
            max_hash_bytes: max,
            ..InventoryConfig::default()
        }
    }

    #[test]
    fn hashes_present_files_and_reports_missing_ones() {
        let tmp = TempDir::new("files");
        tmp.write("/etc/passwd", "abc");
        tmp.write("/home/u/.ssh/authorized_keys", "");
        let paths = HostPaths::fixture(tmp.path(), Some("/home/u"));
        let report = collect(
            &paths,
            &cfg(
                &[
                    "/etc/passwd",
                    "/etc/missing",
                    "~/.ssh/authorized_keys",
                    "/etc",
                ],
                1024,
            ),
        );
        assert_eq!(report.coverage, Coverage::Complete);
        let r = &report.records;
        assert_eq!(
            r[0].sha256.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(r[0].size, Some(3));
        assert_eq!(r[1].status, FileStatus::Missing);
        assert_eq!(r[2].status, FileStatus::Present);
        assert_eq!(r[2].key(), "file:~/.ssh/authorized_keys");
        assert_eq!(r[3].hash_status, HashStatus::NotRegularFile);
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("\"abc\""));
    }

    #[test]
    fn large_files_are_not_hashed_and_hashing_can_be_disabled() {
        let tmp = TempDir::new("files-large");
        tmp.write("/big", "0123456789");
        let paths = HostPaths::fixture(tmp.path(), None);
        let report = collect(&paths, &cfg(&["/big"], 4));
        assert_eq!(report.records[0].hash_status, HashStatus::TooLarge);
        let mut disabled = cfg(&["/big"], 1024);
        disabled.hash_sensitive_files = false;
        assert_eq!(
            collect(&paths, &disabled).records[0].hash_status,
            HashStatus::Disabled
        );
    }

    #[test]
    fn unresolvable_home_path_is_an_error() {
        let paths = HostPaths::fixture("/nonexistent", None);
        let report = collect(&paths, &cfg(&["~/.bashrc"], 1024));
        assert_eq!(report.records[0].status, FileStatus::Error);
        assert!(matches!(report.coverage, Coverage::Partial(_)));
    }
}
