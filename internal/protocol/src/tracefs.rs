//! Tracepoint record layouts from tracefs `format` files.
//!
//! The eBPF programs do not use CO-RE. Instead the sensor reads the byte
//! offsets of the fields it needs from
//! `<tracefs>/events/<category>/<name>/format` and passes them to the
//! programs through the `CONFIG` map. Missing fields disable the source.

use std::path::{Path, PathBuf};

/// Candidate tracefs mount points, in order of preference.
pub const TRACEFS_ROOTS: &[&str] = &["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub offset: u32,
    pub size: u32,
    /// `__data_loc` field: a `u32` with the payload offset (low 16 bits) and
    /// length (high 16 bits).
    pub data_loc: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Format {
    pub fields: Vec<Field>,
}

impl Format {
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }
}

/// Parse a `format` file. Lines that do not describe a field are ignored.
pub fn parse_format(text: &str) -> Format {
    let mut fields = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("field:") else {
            continue;
        };
        let mut decl = None;
        let mut offset = None;
        let mut size = None;
        for (i, part) in rest.split(';').enumerate() {
            let part = part.trim();
            if i == 0 {
                decl = Some(part);
            } else if let Some(v) = part.strip_prefix("offset:") {
                offset = v.trim().parse().ok();
            } else if let Some(v) = part.strip_prefix("size:") {
                size = v.trim().parse().ok();
            }
        }
        let (Some(decl), Some(offset), Some(size)) = (decl, offset, size) else {
            continue;
        };
        let Some(last) = decl.split_whitespace().last() else {
            continue;
        };
        let name = last
            .split('[')
            .next()
            .unwrap_or(last)
            .trim_start_matches('*');
        if name.is_empty() {
            continue;
        }
        fields.push(Field {
            name: name.to_owned(),
            offset,
            size,
            data_loc: decl.starts_with("__data_loc"),
        });
    }
    Format { fields }
}

/// Where tracefs was found and whether this process can read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    Readable(PathBuf),
    /// The mount point exists but cannot be listed (tracefs is usually
    /// `0700 root`).
    Unreadable(PathBuf),
}

/// First tracefs root under `root`: a readable one if any, otherwise the
/// first existing mount point.
pub fn locate(root: &Path) -> Option<Location> {
    let candidates: Vec<PathBuf> = TRACEFS_ROOTS
        .iter()
        .map(|r| root.join(r.trim_start_matches('/')))
        .collect();
    if let Some(p) = candidates.iter().find(|p| p.join("events").is_dir()) {
        return Some(Location::Readable(p.clone()));
    }
    candidates
        .into_iter()
        .find(|p| p.is_dir() && std::fs::read_dir(p).is_err())
        .map(Location::Unreadable)
}

pub fn format_path(tracefs: &Path, category: &str, name: &str) -> PathBuf {
    tracefs
        .join("events")
        .join(category)
        .join(name)
        .join("format")
}

#[cfg(test)]
pub(crate) const EXEC_FORMAT: &str = "name: sched_process_exec
ID: 312
format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;
\tfield:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;
\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;

\tfield:__data_loc char[] filename;\toffset:8;\tsize:4;\tsigned:0;
\tfield:pid_t pid;\toffset:12;\tsize:4;\tsigned:1;
\tfield:pid_t old_pid;\toffset:16;\tsize:4;\tsigned:1;

print fmt: \"filename=%s pid=%d old_pid=%d\", __get_str(filename), REC->pid, REC->old_pid
";

#[cfg(test)]
pub(crate) const INET_FORMAT: &str = "name: inet_sock_set_state
format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:const void * skaddr;\toffset:8;\tsize:8;\tsigned:0;
\tfield:int oldstate;\toffset:16;\tsize:4;\tsigned:1;
\tfield:int newstate;\toffset:20;\tsize:4;\tsigned:1;
\tfield:__u16 sport;\toffset:24;\tsize:2;\tsigned:0;
\tfield:__u16 dport;\toffset:26;\tsize:2;\tsigned:0;
\tfield:__u16 family;\toffset:28;\tsize:2;\tsigned:0;
\tfield:__u16 protocol;\toffset:30;\tsize:2;\tsigned:0;
\tfield:__u8 saddr[4];\toffset:32;\tsize:4;\tsigned:0;
\tfield:__u8 daddr[4];\toffset:36;\tsize:4;\tsigned:0;
\tfield:__u8 saddr_v6[16];\toffset:40;\tsize:16;\tsigned:0;
\tfield:__u8 daddr_v6[16];\toffset:56;\tsize:16;\tsigned:0;
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_data_loc_arrays_and_pointers() {
        let f = parse_format(EXEC_FORMAT);
        let filename = f.field("filename").unwrap();
        assert_eq!(
            (filename.offset, filename.size, filename.data_loc),
            (8, 4, true)
        );
        assert_eq!(f.field("old_pid").unwrap().offset, 16);
        assert_eq!(f.field("common_pid").unwrap().offset, 4);

        let n = parse_format(INET_FORMAT);
        assert_eq!(n.field("skaddr").unwrap().offset, 8);
        assert_eq!(n.field("daddr_v6").unwrap().size, 16);
        assert!(!n.field("saddr").unwrap().data_loc);
    }

    #[test]
    fn garbage_is_ignored() {
        let f = parse_format("field:\nfield:int x;\toffset:abc;\tsize:4;\nrandom");
        assert!(f.fields.is_empty());
    }
}
