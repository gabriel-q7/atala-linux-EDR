//! Executable integrity (Phase 3): compare files directly inside the
//! configured directories (`integrity.paths`) with what the package manager
//! installed.
//!
//! Verdicts: `verified` (digest or link target matches), `modified` (it does
//! not: changed outside a package transaction), `unowned` (no package owns
//! it), `unverifiable` (owned, but the database records no reference),
//! `unreadable`, `too_large`, and `missing` (owned but absent).
//!
//! Digests are cached by device, inode, size, modification and change time,
//! so unchanged files are not re-read on every scan (`--full` ignores the
//! cache). Nothing is ever repaired, reinstalled or deleted.

pub mod pkgdb;

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;

use serde::{Deserialize, Serialize};

use crate::config::Integrity as IntegrityConfig;
use crate::hashing::{self, Follow, HashError};
use crate::inventory::files::{HashStatus, file_type_name};
use crate::platform::HostPaths;
use crate::watch::{Category, Entry, TargetReport, TargetState};
use pkgdb::{Algorithm, PackageDb, Reference};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Verified,
    Modified,
    Unowned,
    Unverifiable,
    Unreadable,
    TooLarge,
    Missing,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Verified => "verified",
            Verdict::Modified => "modified",
            Verdict::Unowned => "unowned",
            Verdict::Unverifiable => "unverifiable",
            Verdict::Unreadable => "unreadable",
            Verdict::TooLarge => "too_large",
            Verdict::Missing => "missing",
        }
    }
}

/// Integrity details of an executable [`Entry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Integrity {
    pub package: Option<String>,
    pub verdict: Verdict,
    /// Algorithm of `digest` (`sha256`, or `md5` to match dpkg).
    pub algorithm: Option<String>,
    /// Digest of the file as found.
    pub digest: Option<String>,
    /// What the package database expected, for `modified` entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
}

/// A remembered digest. Valid while every metadata field is unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheEntry {
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub algorithm: String,
    pub digest: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegritySummary {
    /// `pacman`, `dpkg`, or why no database could be used.
    pub database: String,
    pub available: bool,
    pub packages: usize,
    pub files: usize,
    pub verified: usize,
    pub modified: usize,
    pub unowned: usize,
    pub unverifiable: usize,
    pub unreadable: usize,
    pub too_large: usize,
    pub missing: usize,
    /// Files with the set-user-ID or set-group-ID bit.
    pub setid: usize,
    /// Files read and hashed in this scan (the rest came from the cache).
    pub hashed: usize,
    pub cached: usize,
}

impl IntegritySummary {
    fn count(&mut self, v: Verdict) {
        match v {
            Verdict::Verified => self.verified += 1,
            Verdict::Modified => self.modified += 1,
            Verdict::Unowned => self.unowned += 1,
            Verdict::Unverifiable => self.unverifiable += 1,
            Verdict::Unreadable => self.unreadable += 1,
            Verdict::TooLarge => self.too_large += 1,
            Verdict::Missing => self.missing += 1,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct IntegrityScan {
    pub targets: Vec<TargetReport>,
    pub entries: Vec<Entry>,
    pub notes: Vec<String>,
    pub summary: IntegritySummary,
    pub cache: Vec<CacheEntry>,
}

fn ns(secs: i64, nsec: i64) -> i64 {
    secs.saturating_mul(1_000_000_000).saturating_add(nsec)
}

struct Checker<'a> {
    db: &'a PackageDb,
    cache: &'a HashMap<String, CacheEntry>,
    full: bool,
    max_hash_bytes: u64,
    summary: IntegritySummary,
    new_cache: Vec<CacheEntry>,
}

impl Checker<'_> {
    /// Digest of a regular file, from the cache when its metadata is
    /// unchanged.
    fn digest(
        &mut self,
        host: &str,
        path: &std::path::Path,
        meta: &std::fs::Metadata,
        algorithm: Algorithm,
    ) -> Result<String, HashError> {
        let fresh = CacheEntry {
            path: host.to_owned(),
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_ns: ns(meta.mtime(), meta.mtime_nsec()),
            ctime_ns: ns(meta.ctime(), meta.ctime_nsec()),
            algorithm: algorithm.name().to_owned(),
            digest: String::new(),
        };
        if !self.full {
            if let Some(c) = self.cache.get(host) {
                let same = CacheEntry {
                    digest: c.digest.clone(),
                    ..fresh.clone()
                };
                if *c == same {
                    self.summary.cached += 1;
                    self.new_cache.push(same);
                    return Ok(c.digest.clone());
                }
            }
        }
        if meta.len() > self.max_hash_bytes {
            return Err(HashError::TooLarge);
        }
        let digest = match algorithm {
            Algorithm::Sha256 => hashing::sha256_file(path, Follow::No, self.max_hash_bytes)?,
            Algorithm::Md5 => {
                hashing::digest_file::<md5::Md5>(path, Follow::No, self.max_hash_bytes, false)?.0
            }
        };
        self.summary.hashed += 1;
        self.new_cache.push(CacheEntry {
            digest: digest.clone(),
            ..fresh
        });
        Ok(digest)
    }

    fn check(
        &mut self,
        paths: &HostPaths,
        target: &str,
        path: &std::path::Path,
        meta: &std::fs::Metadata,
    ) -> Entry {
        let host = paths.host_display(path);
        let expected = self.db.files.get(&host);
        let is_link = meta.file_type().is_symlink();
        let mut e = Entry {
            category: Category::Executables,
            target: target.to_owned(),
            path: host.clone(),
            file_type: file_type_name(meta.file_type()).to_owned(),
            link_target: None,
            mode: (!is_link).then(|| format!("{:04o}", meta.mode() & 0o7777)),
            uid: Some(meta.uid()),
            gid: Some(meta.gid()),
            size: (!is_link).then_some(meta.len()),
            modified_unix: (!is_link).then(|| meta.mtime()),
            sha256: None,
            hash_status: HashStatus::NotApplicable,
            ssh_keys: None,
            integrity: None,
        };
        let package = expected.map(|x| x.package.clone());
        let mut integ = Integrity {
            package,
            verdict: Verdict::Unowned,
            algorithm: None,
            digest: None,
            expected: None,
        };
        if is_link {
            let actual = std::fs::read_link(path)
                .map(|t| t.to_string_lossy().into_owned())
                .ok();
            e.link_target = actual.clone();
            integ.verdict = match expected.map(|x| &x.reference) {
                None => Verdict::Unowned,
                Some(Reference::Owned) => Verdict::Unverifiable,
                Some(Reference::Link { target }) if Some(target) == actual.as_ref() => {
                    Verdict::Verified
                }
                Some(Reference::Link { target }) => {
                    integ.expected = Some(format!("link to {target}"));
                    Verdict::Modified
                }
                Some(Reference::File { algorithm, digest }) => {
                    integ.expected = Some(format!("file {}:{digest}", algorithm.name()));
                    Verdict::Modified
                }
            };
        } else if meta.is_file() {
            let algorithm = match expected.map(|x| &x.reference) {
                Some(Reference::File { algorithm, .. }) => *algorithm,
                _ => Algorithm::Sha256,
            };
            match self.digest(&host, path, meta, algorithm) {
                Ok(d) => {
                    e.hash_status = HashStatus::Computed;
                    integ.algorithm = Some(algorithm.name().to_owned());
                    integ.verdict = match expected.map(|x| &x.reference) {
                        None => Verdict::Unowned,
                        Some(Reference::Owned) => Verdict::Unverifiable,
                        Some(Reference::File { digest, .. }) if *digest == d => Verdict::Verified,
                        Some(Reference::File { algorithm, digest }) => {
                            integ.expected = Some(format!("{}:{digest}", algorithm.name()));
                            Verdict::Modified
                        }
                        Some(Reference::Link { target }) => {
                            integ.expected = Some(format!("link to {target}"));
                            Verdict::Modified
                        }
                    };
                    integ.digest = Some(d);
                }
                Err(HashError::TooLarge) => {
                    e.hash_status = HashStatus::TooLarge;
                    integ.verdict = Verdict::TooLarge;
                }
                Err(HashError::PermissionDenied) => {
                    e.hash_status = HashStatus::PermissionDenied;
                    integ.verdict = Verdict::Unreadable;
                }
                Err(HashError::Other(_)) => {
                    e.hash_status = HashStatus::Error;
                    integ.verdict = Verdict::Unreadable;
                }
            }
            if meta.mode() & 0o6000 != 0 {
                self.summary.setid += 1;
            }
        } else {
            e.hash_status = HashStatus::NotRegularFile;
            integ.verdict = if expected.is_some() {
                Verdict::Unverifiable
            } else {
                Verdict::Unowned
            };
        }
        self.summary.count(integ.verdict);
        e.integrity = Some(integ);
        e
    }
}

/// Check the configured directories against the package database.
pub fn scan(
    paths: &HostPaths,
    cfg: &IntegrityConfig,
    cache: &HashMap<String, CacheEntry>,
    full: bool,
) -> IntegrityScan {
    let mut out = IntegrityScan::default();
    // Directories that are symbolic links (e.g. /usr/sbin -> bin on Arch)
    // are covered through their target.
    let mut dirs: Vec<String> = Vec::new();
    for d in &cfg.paths {
        let d = d.trim_end_matches('/').to_owned();
        match std::fs::symlink_metadata(paths.path(&d)) {
            Ok(m) if m.file_type().is_symlink() => {
                let to = std::fs::read_link(paths.path(&d))
                    .map(|t| t.to_string_lossy().into_owned())
                    .unwrap_or_default();
                out.notes.push(format!(
                    "{d} is a symbolic link to {to}; checked through its target"
                ));
            }
            _ => dirs.push(d),
        }
    }
    let unavailable = |out: &mut IntegrityScan, reason: String| {
        out.summary.database = reason.clone();
        out.targets = dirs
            .iter()
            .map(|d| TargetReport {
                category: Category::Executables,
                target: d.clone(),
                state: TargetState::Unavailable(reason.clone()),
            })
            .collect();
    };
    let db = match pkgdb::detect(paths).and_then(|k| pkgdb::load(paths, k, &dirs)) {
        Ok(db) => db,
        Err(reason) => {
            unavailable(&mut out, reason);
            return out;
        }
    };
    out.summary.database = db.kind.name().to_owned();
    out.summary.available = true;
    out.summary.packages = db.packages;
    out.notes.extend(db.notes.iter().cloned());

    let mut checker = Checker {
        db: &db,
        cache,
        full,
        max_hash_bytes: cfg.max_hash_bytes,
        summary: std::mem::take(&mut out.summary),
        new_cache: Vec::new(),
    };
    let mut budget = cfg.max_files as usize;
    let mut seen: HashSet<String> = HashSet::new();
    let mut observable_dirs: HashSet<String> = HashSet::new();
    for d in &dirs {
        let dir = paths.path(d);
        let listed = std::fs::read_dir(&dir)
            .and_then(|rd| rd.collect::<Result<Vec<_>, _>>())
            .map_err(|e| match e.kind() {
                ErrorKind::NotFound => TargetState::Missing,
                ErrorKind::PermissionDenied => TargetState::PermissionDenied,
                _ => TargetState::Error(e.to_string()),
            });
        let mut children = match listed {
            Ok(c) => c,
            Err(state) => {
                if state.observable() {
                    observable_dirs.insert(d.clone());
                }
                out.targets.push(TargetReport {
                    category: Category::Executables,
                    target: d.clone(),
                    state,
                });
                continue;
            }
        };
        children.sort_by_key(|c| c.file_name());
        let mut entries = Vec::new();
        let mut state = TargetState::Present;
        for child in children {
            let path = child.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                continue;
            }
            if budget == 0 {
                state = TargetState::Truncated;
                break;
            }
            budget -= 1;
            let e = checker.check(paths, d, &path, &meta);
            seen.insert(e.path.clone());
            entries.push(e);
        }
        if state == TargetState::Present {
            observable_dirs.insert(d.clone());
            out.entries.extend(entries);
        } else {
            out.notes.push(format!(
                "integrity.max_files = {} reached in {d}; it was not checked",
                cfg.max_files
            ));
        }
        out.targets.push(TargetReport {
            category: Category::Executables,
            target: d.clone(),
            state,
        });
    }

    // Owned files that are gone.
    let mut missing: Vec<(&String, &pkgdb::Expected)> = db
        .files
        .iter()
        .filter(|(p, x)| {
            !seen.contains(*p)
                && !matches!(x.reference, Reference::Owned)
                && std::path::Path::new(p)
                    .parent()
                    .and_then(|q| q.to_str())
                    .is_some_and(|q| observable_dirs.contains(q))
                && std::fs::symlink_metadata(paths.path(p)).is_err()
        })
        .collect();
    missing.sort_by(|a, b| a.0.cmp(b.0));
    for (p, x) in missing {
        checker.summary.count(Verdict::Missing);
        let parent = std::path::Path::new(p)
            .parent()
            .and_then(|q| q.to_str())
            .unwrap_or("/")
            .to_owned();
        out.entries.push(Entry {
            category: Category::Executables,
            target: parent,
            path: p.clone(),
            file_type: "missing".into(),
            link_target: None,
            mode: None,
            uid: None,
            gid: None,
            size: None,
            modified_unix: None,
            sha256: None,
            hash_status: HashStatus::NotApplicable,
            ssh_keys: None,
            integrity: Some(Integrity {
                package: Some(x.package.clone()),
                verdict: Verdict::Missing,
                algorithm: None,
                digest: None,
                expected: None,
            }),
        });
    }
    checker.summary.files = out.entries.len();
    out.summary = checker.summary;
    out.cache = checker.new_cache;
    if db.kind == pkgdb::DbKind::Dpkg {
        out.notes.push(
            "dpkg records MD5 digests only; MD5 detects accidental and casual changes, \
             not a deliberate collision"
                .into(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::io::Write;

    fn cfg() -> IntegrityConfig {
        IntegrityConfig {
            paths: vec![
                "/usr/bin".into(),
                "/usr/sbin".into(),
                "/usr/local/bin".into(),
            ],
            ..IntegrityConfig::default()
        }
    }

    fn sha(s: &str) -> String {
        use sha2::Digest;
        hashing::hex(&sha2::Sha256::digest(s.as_bytes()))
    }

    fn pacman_fixture(tmp: &TempDir) {
        tmp.write("/usr/bin/good", "good");
        tmp.write("/usr/bin/evil", "tampered");
        tmp.write("/usr/local/bin/mine", "mine");
        std::os::unix::fs::symlink("good", tmp.path().join("usr/bin/alias")).unwrap();
        std::os::unix::fs::symlink("bin", tmp.path().join("usr/sbin")).unwrap();
        let pkg = "/var/lib/pacman/local/demo-1.0-1";
        tmp.write(&format!("{pkg}/desc"), "%NAME%\ndemo\n\n%VERSION%\n1.0-1\n");
        tmp.write(
            &format!("{pkg}/files"),
            "%FILES%\nusr/\nusr/bin/\nusr/bin/good\nusr/bin/evil\nusr/bin/alias\nusr/bin/gone\n",
        );
        let mtree = format!(
            "#mtree\n/set type=file uid=0 gid=0 mode=755\n\
             ./usr/bin/good size=4 sha256digest={}\n\
             ./usr/bin/evil size=4 sha256digest={}\n\
             ./usr/bin/alias type=link link=good\n\
             ./usr/bin/gone size=1 sha256digest={}\n",
            sha("good"),
            sha("evil"),
            sha("x")
        );
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(mtree.as_bytes()).unwrap();
        let path = tmp.path().join(&pkg[1..]).join("mtree");
        std::fs::write(path, gz.finish().unwrap()).unwrap();
    }

    fn verdict(s: &IntegrityScan, path: &str) -> Verdict {
        s.entries
            .iter()
            .find(|e| e.path == path)
            .and_then(|e| e.integrity.as_ref())
            .map(|i| i.verdict)
            .unwrap_or_else(|| panic!("{path} not found"))
    }

    #[test]
    fn pacman_verdicts_and_cache() {
        let tmp = TempDir::new("integrity");
        pacman_fixture(&tmp);
        let paths = HostPaths::fixture(tmp.path(), None);
        let s = scan(&paths, &cfg(), &HashMap::new(), false);
        assert!(s.summary.available, "{:?}", s.summary);
        assert_eq!(verdict(&s, "/usr/bin/good"), Verdict::Verified);
        assert_eq!(verdict(&s, "/usr/bin/evil"), Verdict::Modified);
        assert_eq!(verdict(&s, "/usr/bin/alias"), Verdict::Verified);
        assert_eq!(verdict(&s, "/usr/local/bin/mine"), Verdict::Unowned);
        assert_eq!(verdict(&s, "/usr/bin/gone"), Verdict::Missing);
        let evil = s
            .entries
            .iter()
            .find(|e| e.path == "/usr/bin/evil")
            .unwrap();
        assert_eq!(
            evil.integrity.as_ref().unwrap().expected,
            Some(format!("sha256:{}", sha("evil")))
        );
        assert!(
            s.notes
                .iter()
                .any(|n| n.contains("/usr/sbin is a symbolic link"))
        );
        assert!(s.targets.iter().all(|t| t.target != "/usr/sbin"));
        assert_eq!(s.summary.hashed, 3);
        assert_eq!(s.summary.modified, 1);

        // Second scan: digests come from the cache.
        let cache: HashMap<String, CacheEntry> = s
            .cache
            .iter()
            .map(|c| (c.path.clone(), c.clone()))
            .collect();
        let again = scan(&paths, &cfg(), &cache, false);
        assert_eq!((again.summary.hashed, again.summary.cached), (0, 3));
        assert_eq!(verdict(&again, "/usr/bin/evil"), Verdict::Modified);
        // A changed file is re-hashed despite the cache; --full ignores it.
        tmp.write("/usr/bin/evil", "evil");
        let fixed = scan(&paths, &cfg(), &cache, false);
        assert_eq!(verdict(&fixed, "/usr/bin/evil"), Verdict::Verified);
        assert_eq!(fixed.summary.hashed, 1);
        assert_eq!(scan(&paths, &cfg(), &cache, true).summary.hashed, 3);
    }

    #[test]
    fn dpkg_md5_and_unsupported_databases() {
        let tmp = TempDir::new("integrity-dpkg");
        tmp.write("/usr/bin/ls", "abc");
        tmp.write("/usr/bin/cat", "zzz");
        std::os::unix::fs::symlink("usr/bin", tmp.path().join("bin")).unwrap();
        tmp.write(
            "/var/lib/dpkg/info/coreutils.list",
            "/.\n/bin\n/bin/ls\n/usr/bin/cat\n",
        );
        tmp.write(
            "/var/lib/dpkg/info/coreutils.md5sums",
            "900150983cd24fb0d6963f7d28e17f72  bin/ls\n00000000000000000000000000000000  usr/bin/cat\n",
        );
        let paths = HostPaths::fixture(tmp.path(), None);
        let s = scan(&paths, &cfg(), &HashMap::new(), false);
        assert_eq!(s.summary.database, "dpkg");
        assert_eq!(verdict(&s, "/usr/bin/ls"), Verdict::Verified);
        assert_eq!(verdict(&s, "/usr/bin/cat"), Verdict::Modified);
        let ls = s.entries.iter().find(|e| e.path == "/usr/bin/ls").unwrap();
        assert_eq!(
            ls.integrity.as_ref().unwrap().algorithm.as_deref(),
            Some("md5")
        );

        let rpm = TempDir::new("integrity-rpm");
        rpm.write("/usr/bin/x", "x");
        std::fs::create_dir_all(rpm.path().join("var/lib/rpm")).unwrap();
        let s = scan(
            &HostPaths::fixture(rpm.path(), None),
            &cfg(),
            &HashMap::new(),
            false,
        );
        assert!(!s.summary.available);
        assert!(s.summary.database.contains("rpm"));
        assert!(s.entries.is_empty());
        assert!(
            s.targets
                .iter()
                .all(|t| matches!(t.state, TargetState::Unavailable(_)))
        );
    }

    #[test]
    fn file_limit_marks_directory_truncated() {
        let tmp = TempDir::new("integrity-limit");
        pacman_fixture(&tmp);
        let paths = HostPaths::fixture(tmp.path(), None);
        let mut c = cfg();
        c.max_files = 2;
        let s = scan(&paths, &c, &HashMap::new(), false);
        let bin = s.targets.iter().find(|t| t.target == "/usr/bin").unwrap();
        assert_eq!(bin.state, TargetState::Truncated);
        assert!(s.entries.iter().all(|e| e.target != "/usr/bin"));
    }
}
