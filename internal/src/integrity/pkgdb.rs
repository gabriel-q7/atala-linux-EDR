//! Read-only access to package manager databases: which package owns a file
//! and the digest or link target it installed.
//!
//! - pacman: `/var/lib/pacman/local/<pkg>/files` (ownership) and the
//!   gzip-compressed `mtree` (SHA-256 digests, link targets).
//! - dpkg: `/var/lib/dpkg/info/<pkg>.list` (ownership) and `<pkg>.md5sums`
//!   (MD5 digests; symbolic links have no reference).
//! - rpm: detected and reported as unsupported.
//!
//! Only entries directly inside the watched directories are kept.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;

use crate::platform::HostPaths;

/// Largest decompressed `mtree` accepted (bytes).
const MAX_MTREE_BYTES: u64 = 64 * 1024 * 1024;
/// Largest `files`, `.list` or `.md5sums` file read (bytes).
const MAX_LIST_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbKind {
    Pacman,
    Dpkg,
}

impl DbKind {
    pub fn name(self) -> &'static str {
        match self {
            DbKind::Pacman => "pacman",
            DbKind::Dpkg => "dpkg",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha256,
    Md5,
}

impl Algorithm {
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Sha256 => "sha256",
            Algorithm::Md5 => "md5",
        }
    }
}

/// What the package database says a path should be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reference {
    File {
        algorithm: Algorithm,
        digest: String,
    },
    Link {
        target: String,
    },
    /// Owned, but no digest or link target is recorded.
    Owned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    pub package: String,
    pub reference: Reference,
}

#[derive(Debug, Clone)]
pub struct PackageDb {
    pub kind: DbKind,
    /// Keyed by host path (`/usr/bin/ls`).
    pub files: HashMap<String, Expected>,
    pub packages: usize,
    pub notes: Vec<String>,
}

/// Find the package database. `Err` explains why none can be used.
/// Locations that every package transaction updates: pacman's local
/// database directory (one subdirectory per installed package version),
/// dpkg's status file, and the rpm database.
const DB_MARKERS: &[&str] = &[
    "/var/lib/pacman/local",
    "/var/lib/dpkg/status",
    "/var/lib/rpm",
    "/usr/lib/sysimage/rpm",
];

/// Newest modification time (Unix seconds) among [`DB_MARKERS`]. Only
/// metadata is read.
pub fn database_mtime(paths: &HostPaths) -> Option<u64> {
    DB_MARKERS
        .iter()
        .filter_map(|m| std::fs::metadata(paths.path(m)).ok())
        .filter_map(|m| m.modified().ok())
        .filter_map(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .max()
}

pub fn detect(paths: &HostPaths) -> Result<DbKind, String> {
    if paths.path("/var/lib/pacman/local").is_dir() {
        return Ok(DbKind::Pacman);
    }
    if paths.path("/var/lib/dpkg/info").is_dir() {
        return Ok(DbKind::Dpkg);
    }
    if paths.path("/var/lib/rpm").is_dir() || paths.path("/usr/lib/sysimage/rpm").is_dir() {
        return Err("rpm database found; rpm verification is not implemented".into());
    }
    Err("no supported package database found (pacman, dpkg)".into())
}

/// Directories that are symbolic links into `/usr` (merged-usr, and
/// `/usr/sbin -> bin` on Arch), as `(alias, target)` host paths.
fn usr_aliases(paths: &HostPaths) -> Vec<(String, String)> {
    [
        "/bin",
        "/sbin",
        "/lib",
        "/lib32",
        "/lib64",
        "/libx32",
        "/usr/sbin",
    ]
    .iter()
    .filter_map(|top| {
        let t = std::fs::read_link(paths.path(top)).ok()?;
        let t = t.to_string_lossy();
        let abs = if t.starts_with('/') {
            t.trim_end_matches('/').to_owned()
        } else {
            // Relative to the link's own directory.
            let parent = Path::new(top).parent()?.to_str()?.trim_end_matches('/');
            format!("{parent}/{}", t.trim_end_matches('/'))
        };
        Some((
            (*top).to_owned(),
            atala_protocol::event::normalize_path(&abs),
        ))
    })
    .collect()
}

struct Filter {
    dirs: HashSet<String>,
    aliases: Vec<(String, String)>,
}

impl Filter {
    /// Normalized host path if it lies directly in a watched directory.
    fn accept(&self, path: &str) -> Option<String> {
        let mut p = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        for (alias, target) in &self.aliases {
            if let Some(rest) = p.strip_prefix(&format!("{alias}/")) {
                p = format!("{target}/{rest}");
                break;
            }
        }
        let parent = Path::new(&p).parent()?.to_str()?;
        self.dirs.contains(parent).then_some(p)
    }
}

fn read_bounded(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    crate::hashing::read_regular(path, crate::hashing::Follow::Yes, max)
}

/// Load ownership and references for files directly in `dirs`.
pub fn load(paths: &HostPaths, kind: DbKind, dirs: &[String]) -> Result<PackageDb, String> {
    let filter = Filter {
        dirs: dirs
            .iter()
            .map(|d| d.trim_end_matches('/').to_owned())
            .collect(),
        aliases: usr_aliases(paths),
    };
    match kind {
        DbKind::Pacman => load_pacman(paths, &filter),
        DbKind::Dpkg => load_dpkg(paths, &filter),
    }
}

fn load_pacman(paths: &HostPaths, filter: &Filter) -> Result<PackageDb, String> {
    let local = paths.path("/var/lib/pacman/local");
    let mut db = PackageDb {
        kind: DbKind::Pacman,
        files: HashMap::new(),
        packages: 0,
        notes: Vec::new(),
    };
    let mut unreadable = 0usize;
    let dir = std::fs::read_dir(&local).map_err(|e| format!("{}: {e}", local.display()))?;
    for pkg in dir.flatten() {
        let pkg_dir = pkg.path();
        if !pkg_dir.is_dir() {
            continue;
        }
        db.packages += 1;
        let Ok(files) = read_bounded(&pkg_dir.join("files"), MAX_LIST_BYTES) else {
            unreadable += 1;
            continue;
        };
        let files = String::from_utf8_lossy(&files);
        let owned: Vec<String> = section(&files, "%FILES%")
            .filter_map(|l| filter.accept(l))
            .collect();
        if owned.is_empty() {
            continue;
        }
        let name = std::fs::read_to_string(pkg_dir.join("desc"))
            .ok()
            .and_then(|d| section(&d, "%NAME%").next().map(str::to_owned))
            .unwrap_or_else(|| pkg.file_name().to_string_lossy().into_owned());
        for p in &owned {
            db.files.insert(
                p.clone(),
                Expected {
                    package: name.clone(),
                    reference: Reference::Owned,
                },
            );
        }
        let mtree = read_bounded(&pkg_dir.join("mtree"), MAX_LIST_BYTES).and_then(|gz| {
            let mut text = String::new();
            flate2::read::GzDecoder::new(&gz[..])
                .take(MAX_MTREE_BYTES)
                .read_to_string(&mut text)?;
            Ok(text)
        });
        let Ok(mtree) = mtree else {
            unreadable += 1;
            continue;
        };
        for (path, entry) in parse_mtree(&mtree) {
            let Some(p) = filter.accept(&path) else {
                continue;
            };
            let reference = match (entry.kind.as_str(), entry.sha256, entry.link) {
                ("file", Some(d), _) => Reference::File {
                    algorithm: Algorithm::Sha256,
                    digest: d,
                },
                ("link", _, Some(t)) => Reference::Link { target: t },
                _ => Reference::Owned,
            };
            db.files.insert(
                p,
                Expected {
                    package: name.clone(),
                    reference,
                },
            );
        }
    }
    if unreadable > 0 {
        db.notes.push(format!(
            "{unreadable} pacman package entries could not be read; their files show as unverifiable"
        ));
    }
    Ok(db)
}

/// Lines of a pacman database section (`%NAME%`, `%FILES%`).
fn section<'a>(text: &'a str, header: &'a str) -> impl Iterator<Item = &'a str> {
    text.lines()
        .skip_while(move |l| l.trim() != header)
        .skip(1)
        .take_while(|l| !l.trim().is_empty() && !l.starts_with('%'))
        .map(str::trim)
}

fn load_dpkg(paths: &HostPaths, filter: &Filter) -> Result<PackageDb, String> {
    let info = paths.path("/var/lib/dpkg/info");
    let mut db = PackageDb {
        kind: DbKind::Dpkg,
        files: HashMap::new(),
        packages: 0,
        notes: Vec::new(),
    };
    let mut names: Vec<_> = std::fs::read_dir(&info)
        .map_err(|e| format!("{}: {e}", info.display()))?
        .flatten()
        .map(|e| e.path())
        .collect();
    // `.list` first so that `.md5sums` refines ownership with digests.
    names.sort_by_key(|p| (p.extension().is_some_and(|x| x == "md5sums"), p.clone()));
    let mut unreadable = 0usize;
    for path in names {
        let (Some(stem), Some(ext)) = (
            path.file_stem().map(|s| s.to_string_lossy().into_owned()),
            path.extension().and_then(|x| x.to_str()),
        ) else {
            continue;
        };
        if ext != "list" && ext != "md5sums" {
            continue;
        }
        let Ok(bytes) = read_bounded(&path, MAX_LIST_BYTES) else {
            unreadable += 1;
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        if ext == "list" {
            db.packages += 1;
            for l in text.lines() {
                if let Some(p) = filter.accept(l.trim()) {
                    db.files.insert(
                        p,
                        Expected {
                            package: stem.clone(),
                            reference: Reference::Owned,
                        },
                    );
                }
            }
            continue;
        }
        for l in text.lines() {
            let Some((digest, file)) = l.split_once(char::is_whitespace) else {
                continue;
            };
            let digest = digest.trim();
            if digest.len() != 32 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            if let Some(p) = filter.accept(file.trim()) {
                db.files.insert(
                    p,
                    Expected {
                        package: stem.clone(),
                        reference: Reference::File {
                            algorithm: Algorithm::Md5,
                            digest: digest.to_ascii_lowercase(),
                        },
                    },
                );
            }
        }
    }
    if unreadable > 0 {
        db.notes
            .push(format!("{unreadable} dpkg info files could not be read"));
    }
    let diversions = std::fs::metadata(paths.path("/var/lib/dpkg/diversions"))
        .map(|m| m.len() > 0)
        .unwrap_or(false);
    if diversions {
        db.notes
            .push("dpkg diversions are not applied: a diverted file can show as modified".into());
    }
    Ok(db)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MtreeEntry {
    pub kind: String,
    pub sha256: Option<String>,
    pub link: Option<String>,
}

/// Decode mtree `\ooo` octal escapes.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..=i + 3].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = (b[i + 1] - b'0') as u32 * 64
                + (b[i + 2] - b'0') as u32 * 8
                + (b[i + 3] - b'0') as u32;
            out.push(v as u8);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse an mtree specification (the subset pacman writes): `/set` and
/// `/unset` defaults, one path per line with `key=value` attributes.
pub(crate) fn parse_mtree(text: &str) -> Vec<(String, MtreeEntry)> {
    let mut defaults: HashMap<String, String> = HashMap::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        match first {
            "/set" => {
                for kv in tokens {
                    if let Some((k, v)) = kv.split_once('=') {
                        defaults.insert(k.to_owned(), v.to_owned());
                    }
                }
                continue;
            }
            "/unset" => {
                for k in tokens {
                    if k == "all" {
                        defaults.clear();
                    } else {
                        defaults.remove(k);
                    }
                }
                continue;
            }
            _ => {}
        }
        let path = unescape(first);
        let Some(rel) = path.strip_prefix("./") else {
            continue;
        };
        let mut attrs = defaults.clone();
        for kv in tokens {
            if let Some((k, v)) = kv.split_once('=') {
                attrs.insert(k.to_owned(), v.to_owned());
            }
        }
        out.push((
            format!("/{rel}"),
            MtreeEntry {
                kind: attrs.get("type").cloned().unwrap_or_else(|| "file".into()),
                sha256: attrs.get("sha256digest").cloned(),
                link: attrs.get("link").map(|l| unescape(l)),
            },
        ));
    }
    out
}

/// Fuzzing entry point for [`parse_mtree`] (ADR 0013): returns the number of
/// entries so the crate-private types stay private. Built only with the
/// `fuzzing` feature, which the `fuzz/` crate enables.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_parse_mtree(text: &str) -> usize {
    parse_mtree(text).len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtree_defaults_escapes_and_links() {
        let text = "#mtree\n/set type=file uid=0 gid=0 mode=644\n\
            ./.PKGINFO time=1.0 size=594 sha256digest=aa\n\
            /set mode=755\n\
            ./usr/bin time=1.0 type=dir\n\
            ./usr/bin/\\133 time=1.0 size=5 sha256digest=bb\n\
            ./usr/bin/vi time=1.0 type=link link=vim\n\
            /unset all\n\
            ./usr/bin/x\\040y sha256digest=cc\n";
        let e = parse_mtree(text);
        let get = |p: &str| {
            e.iter()
                .find(|(q, _)| q == p)
                .map(|(_, x)| x.clone())
                .unwrap()
        };
        assert_eq!(get("/usr/bin/[").sha256.as_deref(), Some("bb"));
        assert_eq!(get("/usr/bin").kind, "dir");
        assert_eq!(get("/usr/bin/vi").link.as_deref(), Some("vim"));
        assert_eq!(get("/usr/bin/x y").kind, "file");
    }

    #[test]
    fn filter_applies_merged_usr_aliases_and_direct_children_only() {
        let f = Filter {
            dirs: ["/usr/bin".to_owned()].into_iter().collect(),
            aliases: vec![("/bin".into(), "/usr/bin".into())],
        };
        assert_eq!(f.accept("bin/ls").as_deref(), Some("/usr/bin/ls"));
        assert_eq!(f.accept("/usr/bin/ls").as_deref(), Some("/usr/bin/ls"));
        assert_eq!(f.accept("usr/bin/sub/x"), None);
        assert_eq!(f.accept("/usr/sbin/x"), None);
    }

    #[test]
    fn relative_alias_links_resolve_from_their_own_directory() {
        let tmp = crate::testutil::TempDir::new("pkgdb-alias");
        std::fs::create_dir_all(tmp.path().join("usr/bin")).unwrap();
        std::os::unix::fs::symlink("usr/bin", tmp.path().join("sbin")).unwrap();
        std::os::unix::fs::symlink("bin", tmp.path().join("usr/sbin")).unwrap();
        let paths = HostPaths::fixture(tmp.path(), None);
        let a = usr_aliases(&paths);
        assert!(a.contains(&("/sbin".into(), "/usr/bin".into())));
        assert!(a.contains(&("/usr/sbin".into(), "/usr/bin".into())));
    }

    #[test]
    fn pacman_section_parsing() {
        let desc = "%NAME%\ncoreutils\n\n%VERSION%\n9.5-1\n";
        assert_eq!(
            section(desc, "%NAME%").collect::<Vec<_>>(),
            vec!["coreutils"]
        );
        let files = "%FILES%\nusr/\nusr/bin/\nusr/bin/ls\n\n%BACKUP%\netc/x\n";
        assert_eq!(section(files, "%FILES%").count(), 3);
    }
}
