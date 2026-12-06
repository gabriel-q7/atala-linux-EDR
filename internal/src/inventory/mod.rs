//! Read-only host inventory (Phase 1).
//!
//! Each source returns a [`SourceReport`] that states its [`Coverage`]
//! explicitly: a source that could not be read is `Unavailable`, never an
//! empty "all clear" list.
//!
//! Privacy (docs/09-privacy-policy.md): no command-line arguments,
//! environment variables, process memory, file contents, password hashes or
//! GECOS (personal name) fields are collected.

pub mod accounts;
pub mod files;
pub mod network;
pub mod packages;
pub mod processes;
pub mod services;

use serde::Serialize;

use crate::config::Config;
use crate::platform::{self, HostPaths};

pub use accounts::{Group, User};
pub use files::FileRecord;
pub use network::Socket;
pub use packages::Package;
pub use processes::Process;
pub use services::Service;

/// Inventory sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Processes,
    Users,
    Groups,
    Services,
    Packages,
    Sockets,
    Files,
}

impl Source {
    pub const ALL: [Source; 7] = [
        Source::Processes,
        Source::Users,
        Source::Groups,
        Source::Services,
        Source::Packages,
        Source::Sockets,
        Source::Files,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Source::Processes => "processes",
            Source::Users => "users",
            Source::Groups => "groups",
            Source::Services => "services",
            Source::Packages => "packages",
            Source::Sockets => "sockets",
            Source::Files => "files",
        }
    }

    pub fn parse(name: &str) -> Option<Source> {
        Source::ALL.into_iter().find(|s| s.name() == name)
    }
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// How completely a source could be collected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(tag = "state", content = "reason", rename_all = "snake_case")]
pub enum Coverage {
    Complete,
    Partial(String),
    Unavailable(String),
}

impl Coverage {
    pub fn label(&self) -> &'static str {
        match self {
            Coverage::Complete => "complete",
            Coverage::Partial(_) => "partial",
            Coverage::Unavailable(_) => "unavailable",
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Coverage::Complete => None,
            Coverage::Partial(r) | Coverage::Unavailable(r) => Some(r),
        }
    }
}

/// Result of collecting one source.
#[derive(Debug, Clone, Serialize)]
pub struct SourceReport<T> {
    pub coverage: Coverage,
    /// Scope limitations that apply even when coverage is complete.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub records: Vec<T>,
}

impl<T> SourceReport<T> {
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            coverage: Coverage::Unavailable(reason.into()),
            notes: Vec::new(),
            records: Vec::new(),
        }
    }
}

/// A stored inventory record with a stable identity key, used to compare
/// snapshots (e.g. `unit:system:sshd.service`).
pub trait Record: Serialize {
    fn key(&self) -> String;
}

/// One collection run.
#[derive(Debug, Clone, Serialize)]
pub struct Inventory {
    pub schema: &'static str,
    pub atala_version: &'static str,
    pub collected_at: String,
    pub collected_at_unix: u64,
    pub kernel: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processes: Option<SourceReport<Process>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub users: Option<SourceReport<User>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub groups: Option<SourceReport<Group>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<SourceReport<Service>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packages: Option<SourceReport<Package>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sockets: Option<SourceReport<Socket>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<SourceReport<FileRecord>>,
}

/// Summary of one collected source.
#[derive(Debug, Clone, Serialize)]
pub struct SourceSummary {
    pub source: Source,
    pub coverage: Coverage,
    pub records: usize,
    pub notes: Vec<String>,
}

/// A record serialized for storage.
pub struct StoredRecord {
    pub source: Source,
    pub key: String,
    pub data: String,
}

fn summarize<T>(source: Source, report: &Option<SourceReport<T>>) -> Option<SourceSummary> {
    report.as_ref().map(|r| SourceSummary {
        source,
        coverage: r.coverage.clone(),
        records: r.records.len(),
        notes: r.notes.clone(),
    })
}

fn serialize_records<T: Record>(
    source: Source,
    report: &Option<SourceReport<T>>,
    out: &mut Vec<StoredRecord>,
) -> Result<(), serde_json::Error> {
    if let Some(r) = report {
        for rec in &r.records {
            out.push(StoredRecord {
                source,
                key: rec.key(),
                data: serde_json::to_string(rec)?,
            });
        }
    }
    Ok(())
}

impl Inventory {
    /// Summaries of the sources that were collected, in [`Source::ALL`] order.
    pub fn summaries(&self) -> Vec<SourceSummary> {
        [
            summarize(Source::Processes, &self.processes),
            summarize(Source::Users, &self.users),
            summarize(Source::Groups, &self.groups),
            summarize(Source::Services, &self.services),
            summarize(Source::Packages, &self.packages),
            summarize(Source::Sockets, &self.sockets),
            summarize(Source::Files, &self.files),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// All records as `(source, key, json)` for storage.
    pub fn stored_records(&self) -> Result<Vec<StoredRecord>, serde_json::Error> {
        let mut out = Vec::new();
        serialize_records(Source::Processes, &self.processes, &mut out)?;
        serialize_records(Source::Users, &self.users, &mut out)?;
        serialize_records(Source::Groups, &self.groups, &mut out)?;
        serialize_records(Source::Services, &self.services, &mut out)?;
        serialize_records(Source::Packages, &self.packages, &mut out)?;
        serialize_records(Source::Sockets, &self.sockets, &mut out)?;
        serialize_records(Source::Files, &self.files, &mut out)?;
        Ok(out)
    }
}

/// Collect the requested sources (all of them when `sources` is empty).
pub fn collect(paths: &HostPaths, config: &Config, sources: &[Source]) -> Inventory {
    let wanted = |s: Source| sources.is_empty() || sources.contains(&s);
    let now = crate::time::now_unix();
    let euid = if paths.is_live() {
        platform::current_uids().map(|(_, e)| e)
    } else {
        None
    };

    let (users, groups) = if wanted(Source::Users) || wanted(Source::Groups) {
        let (u, g) = (
            accounts::collect_users(paths),
            accounts::collect_groups(paths),
        );
        (
            wanted(Source::Users).then_some(u),
            wanted(Source::Groups).then_some(g),
        )
    } else {
        (None, None)
    };

    Inventory {
        schema: "atala.inventory/v1",
        atala_version: crate::VERSION,
        collected_at: crate::time::rfc3339_utc(now),
        collected_at_unix: now,
        kernel: platform::kernel_release(paths),
        processes: wanted(Source::Processes).then(|| processes::collect(paths)),
        users,
        groups,
        services: wanted(Source::Services).then(|| services::collect(paths, euid)),
        packages: wanted(Source::Packages).then(|| packages::collect(paths)),
        sockets: wanted(Source::Sockets).then(|| network::collect(paths)),
        files: wanted(Source::Files).then(|| files::collect(paths, &config.inventory)),
    }
}
