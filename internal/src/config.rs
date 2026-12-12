//! Configuration loading and validation.
//!
//! Unknown keys are rejected, every value is range-checked, and privacy
//! settings that the project does not support are refused rather than
//! silently ignored.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::platform::HostPaths;

/// Largest configuration file accepted.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// System-wide configuration path.
pub const SYSTEM_CONFIG: &str = "/etc/atala/atala.toml";

/// The documented example configuration (`configs/atala.example.toml`).
/// Every setting is at its default; `atala config init` writes it.
pub const EXAMPLE_CONFIG: &str = include_str!("../../configs/atala.example.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    #[default]
    Warn,
    Info,
    Debug,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    #[default]
    Medium,
    High,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }

    /// Parse a severity name.
    pub fn parse(v: &str) -> Option<Severity> {
        match v {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub general: General,
    pub privacy: Privacy,
    pub retention: Retention,
    pub sensor: Sensor,
    pub collector: Collector,
    pub inventory: Inventory,
    pub watch: Watch,
    pub integrity: Integrity,
    pub detection: Detection,
    pub alerts: Alerts,
    pub ipc: Ipc,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct General {
    pub log_level: LogLevel,
    /// Directory for Atala's database. Default depends on who runs Atala;
    /// see [`Config::state_dir`].
    pub state_dir: Option<PathBuf>,
    /// Directory for Unix domain sockets. Default depends on who runs Atala;
    /// see [`Config::runtime_dir`].
    pub runtime_dir: Option<PathBuf>,
}

impl Default for General {
    fn default() -> Self {
        Self {
            log_level: LogLevel::Warn,
            state_dir: None,
            runtime_dir: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Privacy {
    pub collect_command_line: bool,
    pub collect_environment: bool,
    pub collect_file_contents: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Retention {
    pub events_days: u32,
    pub alerts_days: u32,
    pub max_database_mb: u32,
    /// Number of non-baseline inventory snapshots to keep.
    pub snapshots_keep: u32,
    /// Days to keep persistence and integrity changes (`atala changes`).
    pub changes_days: u32,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            events_days: 7,
            alerts_days: 90,
            max_database_mb: 256,
            snapshots_keep: 30,
            changes_days: 90,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Sensor {
    pub enabled: bool,
    pub ring_buffer_kib: u32,
    pub queue_capacity: u32,
    pub sources: Vec<String>,
}

impl Default for Sensor {
    fn default() -> Self {
        Self {
            enabled: true,
            ring_buffer_kib: 1024,
            queue_capacity: 8192,
            sources: vec!["process_exec".into(), "process_exit".into()],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Collector {
    /// UID the sensor connects with (checked with `SO_PEERCRED`). The sensor
    /// connects before it drops privileges, so this is normally root.
    pub sensor_uid: u32,
    pub batch_size: u32,
    pub batch_max_delay_ms: u32,
    pub dedup_window_ms: u32,
}

impl Default for Collector {
    fn default() -> Self {
        Self {
            sensor_uid: 0,
            batch_size: 256,
            batch_max_delay_ms: 500,
            dedup_window_ms: 1000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Inventory {
    pub reconcile_interval_s: u32,
    pub sensitive_paths: Vec<String>,
    pub hash_sensitive_files: bool,
    /// Files larger than this are not hashed.
    pub max_hash_bytes: u64,
}

impl Default for Inventory {
    fn default() -> Self {
        Self {
            reconcile_interval_s: 900,
            sensitive_paths: [
                "/etc/passwd",
                "/etc/group",
                "/etc/sudoers",
                "/etc/ssh/sshd_config",
                "/etc/ld.so.preload",
                "~/.ssh/authorized_keys",
            ]
            .map(String::from)
            .to_vec(),
            hash_sensitive_files: true,
            max_hash_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Persistence monitoring (`atala reconcile`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Watch {
    /// Most files inspected per scan across all persistence locations.
    pub max_entries: u32,
}

impl Default for Watch {
    fn default() -> Self {
        Self {
            max_entries: 50_000,
        }
    }
}

/// Executable integrity checks against the package database.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Integrity {
    pub enabled: bool,
    /// Directories whose direct children are checked.
    pub paths: Vec<String>,
    /// Most files checked per scan.
    pub max_files: u32,
    /// Files larger than this are reported as too large, not hashed.
    pub max_hash_bytes: u64,
}

impl Default for Integrity {
    fn default() -> Self {
        Self {
            enabled: true,
            paths: ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"]
                .map(String::from)
                .to_vec(),
            max_files: 20_000,
            max_hash_bytes: 256 * 1024 * 1024,
        }
    }
}

/// One allowlist entry: matching signals get a score reduction equal to
/// their score, so they raise no alert.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Allow {
    /// Rule id, or a prefix ending in `*` (`persistence.*`, `*`).
    pub rule: String,
    /// Glob matched against the signal's subject (usually a path; `~/`
    /// is the invoking user's home).
    pub subject: String,
    /// Why this is expected; shown in the score explanation.
    pub reason: String,
}

/// Detection engine (`atala detect`, ADR 0009).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Detection {
    pub enabled: bool,
    /// Run detection after every `atala reconcile` pass.
    pub after_reconcile: bool,
    /// Rule ids that are not evaluated.
    pub disabled_rules: Vec<String>,
    /// A match of the same rule on the same subject within this many
    /// seconds of the alert's last match updates that alert.
    pub dedup_window_s: u32,
    /// Most events evaluated per run; the rest wait for the next run.
    pub max_events_per_run: u32,
    pub allow: Vec<Allow>,
}

impl Default for Detection {
    fn default() -> Self {
        Self {
            enabled: true,
            after_reconcile: true,
            disabled_rules: Vec::new(),
            dedup_window_s: 86_400,
            max_events_per_run: 500_000,
            allow: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Alerts {
    /// Notify about alerts at or above `notify_min_severity`.
    pub desktop_notifications: bool,
    pub notify_min_severity: Severity,
    /// Notify about high alerts even when `desktop_notifications` is false.
    pub always_notify_high: bool,
    /// Notify again about a high alert whose match count grew, at most once
    /// per this many seconds (0: never again).
    pub renotify_high_interval_s: u64,
}

impl Default for Alerts {
    fn default() -> Self {
        Self {
            desktop_notifications: false,
            notify_min_severity: Severity::Medium,
            always_notify_high: true,
            renotify_high_interval_s: 3_600,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Ipc {
    pub max_frame_bytes: u32,
}

impl Default for Ipc {
    fn default() -> Self {
        Self {
            max_frame_bytes: 65_536,
        }
    }
}

const SENSOR_SOURCES: &[&str] = &["process_exec", "process_exit", "network"];

fn check_range<T: PartialOrd + std::fmt::Display>(
    errors: &mut Vec<String>,
    key: &str,
    value: T,
    min: T,
    max: T,
) {
    if value < min || value > max {
        errors.push(format!(
            "{key}: {value} is outside the allowed range {min}..={max}"
        ));
    }
}

impl Config {
    /// Parse TOML text. Unknown keys and wrong types are errors.
    pub fn from_toml(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    /// The configuration as TOML, every setting spelled out.
    pub fn to_toml(&self) -> String {
        // Serializing plain structs of strings and numbers cannot fail.
        toml::to_string(self).unwrap_or_default()
    }

    /// Validate values. Returns every problem found, not only the first.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut e = Vec::new();

        if self.privacy.collect_command_line {
            e.push(
                "privacy.collect_command_line: command-line collection is not supported yet \
                 (no secret redaction exists); it must be false"
                    .into(),
            );
        }
        if self.privacy.collect_environment {
            e.push("privacy.collect_environment: environment collection is never supported; it must be false".into());
        }
        if self.privacy.collect_file_contents {
            e.push("privacy.collect_file_contents: file content collection is never supported; it must be false".into());
        }

        for (key, dir) in [
            ("general.state_dir", self.general.state_dir.as_deref()),
            ("general.runtime_dir", self.general.runtime_dir.as_deref()),
        ] {
            if let Some(d) = dir {
                if !d.is_absolute() {
                    e.push(format!("{key}: '{}' must be an absolute path", d.display()));
                }
            }
        }

        let r = &self.retention;
        check_range(&mut e, "retention.events_days", r.events_days, 1, 3650);
        check_range(&mut e, "retention.alerts_days", r.alerts_days, 1, 3650);
        check_range(
            &mut e,
            "retention.max_database_mb",
            r.max_database_mb,
            16,
            65_536,
        );
        check_range(
            &mut e,
            "retention.snapshots_keep",
            r.snapshots_keep,
            1,
            10_000,
        );
        check_range(&mut e, "retention.changes_days", r.changes_days, 1, 3650);

        let s = &self.sensor;
        check_range(
            &mut e,
            "sensor.ring_buffer_kib",
            s.ring_buffer_kib,
            4,
            262_144,
        );
        if !s.ring_buffer_kib.is_power_of_two() {
            e.push(format!(
                "sensor.ring_buffer_kib: {} must be a power of two",
                s.ring_buffer_kib
            ));
        }
        check_range(
            &mut e,
            "sensor.queue_capacity",
            s.queue_capacity,
            64,
            1_048_576,
        );
        for (i, src) in s.sources.iter().enumerate() {
            if !SENSOR_SOURCES.contains(&src.as_str()) {
                e.push(format!(
                    "sensor.sources: unknown source '{src}' (allowed: {})",
                    SENSOR_SOURCES.join(", ")
                ));
            } else if s.sources[..i].contains(src) {
                e.push(format!("sensor.sources: duplicate source '{src}'"));
            }
        }

        let c = &self.collector;
        check_range(&mut e, "collector.batch_size", c.batch_size, 1, 10_000);
        check_range(
            &mut e,
            "collector.batch_max_delay_ms",
            c.batch_max_delay_ms,
            1,
            60_000,
        );
        check_range(
            &mut e,
            "collector.dedup_window_ms",
            c.dedup_window_ms,
            0,
            60_000,
        );

        let inv = &self.inventory;
        check_range(
            &mut e,
            "inventory.reconcile_interval_s",
            inv.reconcile_interval_s,
            60,
            86_400,
        );
        check_range(
            &mut e,
            "inventory.max_hash_bytes",
            inv.max_hash_bytes,
            1,
            1 << 30,
        );
        if inv.sensitive_paths.len() > 256 {
            e.push("inventory.sensitive_paths: at most 256 entries are allowed".into());
        }
        for p in &inv.sensitive_paths {
            let ok_prefix = p.starts_with('/') || p.starts_with("~/");
            let has_parent = p.split('/').any(|c| c == "..");
            if !ok_prefix || has_parent || p.len() > 4096 || p.contains('\0') {
                e.push(format!(
                    "inventory.sensitive_paths: '{p}' must be absolute or start with '~/', without '..'"
                ));
            }
        }

        check_range(
            &mut e,
            "watch.max_entries",
            self.watch.max_entries,
            100,
            1_000_000,
        );
        let ig = &self.integrity;
        check_range(&mut e, "integrity.max_files", ig.max_files, 1, 1_000_000);
        check_range(
            &mut e,
            "integrity.max_hash_bytes",
            ig.max_hash_bytes,
            1,
            1 << 32,
        );
        if ig.paths.len() > 64 {
            e.push("integrity.paths: at most 64 entries are allowed".into());
        }
        for p in &ig.paths {
            let has_parent = p.split('/').any(|c| c == "..");
            if !p.starts_with('/') || has_parent || p.len() > 4096 || p.contains('\0') {
                e.push(format!(
                    "integrity.paths: '{p}' must be an absolute path without '..'"
                ));
            }
        }

        let r = self.alerts.renotify_high_interval_s;
        if r != 0 {
            check_range(&mut e, "alerts.renotify_high_interval_s", r, 60, 7 * 86_400);
        }

        let d = &self.detection;
        check_range(
            &mut e,
            "detection.dedup_window_s",
            d.dedup_window_s,
            60,
            30 * 86_400,
        );
        check_range(
            &mut e,
            "detection.max_events_per_run",
            d.max_events_per_run,
            1_000,
            10_000_000,
        );
        if d.disabled_rules.len() > 256 {
            e.push("detection.disabled_rules: at most 256 entries are allowed".into());
        }
        if d.allow.len() > 256 {
            e.push("detection.allow: at most 256 entries are allowed".into());
        }
        for (i, a) in d.allow.iter().enumerate() {
            let rule_ok = !a.rule.is_empty()
                && a.rule.len() <= 96
                && a.rule[..a.rule.len() - usize::from(a.rule.ends_with('*'))]
                    .bytes()
                    .all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'
                    });
            if !rule_ok {
                e.push(format!(
                    "detection.allow[{i}].rule: '{}' must be a rule id or a prefix ending in '*'",
                    a.rule
                ));
            }
            if let Err(err) = crate::detect::glob::Glob::new(&a.subject) {
                e.push(format!("detection.allow[{i}].subject: {err}"));
            }
            if a.reason.trim().is_empty() || a.reason.len() > 500 {
                e.push(format!(
                    "detection.allow[{i}].reason: say why this is expected (1 to 500 bytes)"
                ));
            }
        }

        check_range(
            &mut e,
            "ipc.max_frame_bytes",
            self.ipc.max_frame_bytes,
            1024,
            1 << 20,
        );

        if e.is_empty() { Ok(()) } else { Err(e) }
    }

    /// Directory for sockets: configured value, otherwise `/run/atala` for
    /// root and `$XDG_RUNTIME_DIR/atala` for users. `None` if a user has no
    /// runtime directory.
    pub fn runtime_dir(&self, paths: &HostPaths, euid: Option<u32>) -> Option<PathBuf> {
        if let Some(dir) = &self.general.runtime_dir {
            return Some(dir.clone());
        }
        if euid == Some(0) {
            return Some(PathBuf::from("/run/atala"));
        }
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && paths.is_live())
            .map(|p| p.join("atala"))
    }

    /// Directory for Atala's database: configured value, otherwise
    /// `/var/lib/atala` for root and the XDG state directory for users.
    pub fn state_dir(&self, paths: &HostPaths, euid: Option<u32>) -> Option<PathBuf> {
        if let Some(dir) = &self.general.state_dir {
            return Some(dir.clone());
        }
        if euid == Some(0) {
            return Some(PathBuf::from("/var/lib/atala"));
        }
        let xdg = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && paths.is_live());
        xdg.or_else(|| paths.home().map(|h| h.join(".local/state")))
            .map(|base| base.join("atala"))
    }
}

/// Where the configuration came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    /// `--config PATH`.
    Explicit(PathBuf),
    /// Per-user file (`$XDG_CONFIG_HOME/atala/atala.toml`).
    User(PathBuf),
    /// `/etc/atala/atala.toml`.
    System(PathBuf),
    /// No file found; built-in defaults.
    Defaults,
}

impl std::fmt::Display for ConfigSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Explicit(p) | Self::User(p) | Self::System(p) => write!(f, "{}", p.display()),
            Self::Defaults => write!(f, "built-in defaults (no configuration file found)"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: Config,
    pub source: ConfigSource,
}

#[derive(Debug)]
pub enum ConfigError {
    Io {
        path: PathBuf,
        error: std::io::Error,
    },
    TooLarge {
        path: PathBuf,
    },
    Parse {
        path: PathBuf,
        message: String,
    },
    Invalid {
        path: PathBuf,
        problems: Vec<String>,
    },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, error } => write!(f, "{}: {error}", path.display()),
            Self::TooLarge { path } => {
                write!(
                    f,
                    "{}: larger than {MAX_CONFIG_BYTES} bytes",
                    path.display()
                )
            }
            Self::Parse { path, message } => {
                write!(f, "{}: {}", path.display(), message.trim_end())
            }
            Self::Invalid { path, problems } => {
                write!(f, "{}: invalid configuration:", path.display())?;
                for p in problems {
                    write!(f, "\n  - {p}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ConfigError {}

impl ConfigError {
    /// What went wrong without quoting the file: parse errors include the
    /// offending line, which can hold paths and allowlist subjects. Used
    /// where output may be shared (`atala diagnostics`).
    pub fn summary(&self) -> String {
        match self {
            Self::Io { error, .. } => format!("unreadable ({})", error.kind()),
            Self::TooLarge { .. } => format!("larger than {MAX_CONFIG_BYTES} bytes"),
            Self::Parse { .. } => "not valid TOML or has unknown keys".into(),
            Self::Invalid { problems, .. } => {
                format!("{} invalid settings", problems.len())
            }
        }
    }
}

/// Per-user configuration path, if a home or XDG directory is known.
pub fn user_config_path(paths: &HostPaths) -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && paths.is_live());
    xdg.or_else(|| paths.home().map(|h| h.join(".config")))
        .map(|base| base.join("atala/atala.toml"))
}

/// Read and validate one configuration file.
pub fn load_file(path: &Path) -> Result<Config, ConfigError> {
    // A symbolic link is followed (dotfile managers link configuration
    // files); FIFOs and devices (`--config /dev/zero`) are refused.
    let bytes = crate::hashing::read_regular(path, crate::hashing::Follow::Yes, MAX_CONFIG_BYTES)
        .map_err(|error| match error.kind() {
        std::io::ErrorKind::FileTooLarge => ConfigError::TooLarge {
            path: path.to_owned(),
        },
        _ => ConfigError::Io {
            path: path.to_owned(),
            error,
        },
    })?;
    let text = String::from_utf8(bytes).map_err(|_| ConfigError::Io {
        path: path.to_owned(),
        error: std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8"),
    })?;
    let config = Config::from_toml(&text).map_err(|message| ConfigError::Parse {
        path: path.to_owned(),
        message,
    })?;
    config.validate().map_err(|problems| ConfigError::Invalid {
        path: path.to_owned(),
        problems,
    })?;
    Ok(config)
}

/// Where configuration is looked for, in order: the per-user file (when a
/// home or XDG directory is known), then the system file.
pub fn search_paths(paths: &HostPaths) -> Vec<ConfigSource> {
    let mut out = Vec::new();
    if let Some(p) = user_config_path(paths) {
        out.push(ConfigSource::User(p));
    }
    out.push(ConfigSource::System(paths.path(SYSTEM_CONFIG)));
    out
}

/// Load configuration: `explicit`, else the per-user file, else the system
/// file, else built-in defaults. The first file that exists is used; it is
/// an error if that file is unreadable or invalid.
pub fn load(explicit: Option<&Path>, paths: &HostPaths) -> Result<LoadedConfig, ConfigError> {
    if let Some(path) = explicit {
        return Ok(LoadedConfig {
            config: load_file(path)?,
            source: ConfigSource::Explicit(path.to_owned()),
        });
    }
    if let Some(path) = user_config_path(paths) {
        if path.exists() {
            return Ok(LoadedConfig {
                config: load_file(&path)?,
                source: ConfigSource::User(path),
            });
        }
    }
    let system = paths.path(SYSTEM_CONFIG);
    if system.exists() {
        return Ok(LoadedConfig {
            config: load_file(&system)?,
            source: ConfigSource::System(system),
        });
    }
    Ok(LoadedConfig {
        config: Config::default(),
        source: ConfigSource::Defaults,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    const EXAMPLE: &str = EXAMPLE_CONFIG;

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn example_config_parses_and_is_valid() {
        let c = Config::from_toml(EXAMPLE).unwrap();
        c.validate().unwrap();
        assert!(!c.privacy.collect_command_line);
    }

    #[test]
    fn example_config_matches_built_in_defaults() {
        // The example documents the defaults; keep them identical.
        assert_eq!(Config::from_toml(EXAMPLE).unwrap(), Config::default());
    }

    #[test]
    fn to_toml_round_trips() {
        let mut c = Config::default();
        c.collector.sensor_uid = 4242;
        let text = c.to_toml();
        assert_eq!(Config::from_toml(&text).unwrap(), c);
    }

    #[test]
    fn search_paths_list_user_then_system() {
        let tmp = TempDir::new("config-search");
        let paths = HostPaths::fixture(tmp.path(), Some("/home/u"));
        let found = search_paths(&paths);
        assert_eq!(found.len(), 2);
        assert!(
            matches!(&found[0], ConfigSource::User(p) if p.ends_with("home/u/.config/atala/atala.toml"))
        );
        assert!(
            matches!(&found[1], ConfigSource::System(p) if p.ends_with("etc/atala/atala.toml"))
        );
        let none = HostPaths::fixture(tmp.path(), None);
        assert_eq!(search_paths(&none).len(), 1);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = Config::from_toml("[general]\nlog_lvl = \"warn\"\n").unwrap_err();
        assert!(err.contains("log_lvl"), "{err}");
        assert!(Config::from_toml("[surprise]\n").is_err());
    }

    #[test]
    fn unsupported_privacy_settings_are_refused() {
        let c = Config::from_toml(
            "[privacy]\ncollect_command_line = true\ncollect_environment = true\n",
        )
        .unwrap();
        let problems = c.validate().unwrap_err();
        assert_eq!(problems.len(), 2);
    }

    #[test]
    fn range_and_path_problems_are_all_reported() {
        let c = Config::from_toml(
            "[sensor]\nring_buffer_kib = 1000\nsources = [\"process_exec\", \"process_exec\", \"keylogger\"]\n\
             [inventory]\nsensitive_paths = [\"etc/passwd\", \"/etc/../shadow\"]\n\
             [retention]\nsnapshots_keep = 0\n",
        )
        .unwrap();
        let problems = c.validate().unwrap_err();
        assert!(problems.iter().any(|p| p.contains("power of two")));
        assert!(problems.iter().any(|p| p.contains("duplicate source")));
        assert!(problems.iter().any(|p| p.contains("keylogger")));
        assert_eq!(
            problems
                .iter()
                .filter(|p| p.contains("sensitive_paths"))
                .count(),
            2
        );
        assert!(problems.iter().any(|p| p.contains("snapshots_keep")));
    }

    #[test]
    fn load_prefers_user_file_then_system_then_defaults() {
        let tmp = TempDir::new("config");
        let paths = HostPaths::fixture(tmp.path(), Some("/home/u"));
        let loaded = load(None, &paths).unwrap();
        assert_eq!(loaded.source, ConfigSource::Defaults);

        tmp.write("/etc/atala/atala.toml", "[retention]\nevents_days = 3\n");
        let loaded = load(None, &paths).unwrap();
        assert!(matches!(loaded.source, ConfigSource::System(_)));
        assert_eq!(loaded.config.retention.events_days, 3);

        tmp.write(
            "/home/u/.config/atala/atala.toml",
            "[retention]\nevents_days = 5\n",
        );
        let loaded = load(None, &paths).unwrap();
        assert!(matches!(loaded.source, ConfigSource::User(_)));
        assert_eq!(loaded.config.retention.events_days, 5);
    }

    #[test]
    fn invalid_file_is_an_error_not_a_fallback() {
        let tmp = TempDir::new("config-bad");
        let path = tmp.write("/bad.toml", "[privacy]\ncollect_environment = true\n");
        let paths = HostPaths::fixture(tmp.path(), None);
        let err = load(Some(&path), &paths).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid { .. }));
        let missing = load(Some(&tmp.path().join("nope.toml")), &paths).unwrap_err();
        assert!(matches!(missing, ConfigError::Io { .. }));
    }

    #[test]
    fn state_dir_defaults_depend_on_user() {
        let paths = HostPaths::fixture("/fx", Some("/home/u"));
        let c = Config::default();
        assert_eq!(
            c.state_dir(&paths, Some(0)),
            Some(PathBuf::from("/var/lib/atala"))
        );
        assert_eq!(
            c.state_dir(&paths, Some(1000)),
            Some(PathBuf::from("/fx/home/u/.local/state/atala"))
        );
    }

    #[test]
    fn detection_allowlist_is_validated() {
        let ok = Config::from_toml(
            "[[detection.allow]]\nrule = \"persistence.*\"\nsubject = \"~/.bashrc\"\nreason = \"mine\"\n",
        )
        .unwrap();
        assert!(ok.validate().is_ok());
        let bad = Config::from_toml(
            "[detection]\ndedup_window_s = 1\n[[detection.allow]]\nrule = \"Bad Rule\"\nsubject = \"\"\nreason = \" \"\n",
        )
        .unwrap();
        let errors = bad.validate().unwrap_err().join("\n");
        for key in [
            "detection.dedup_window_s",
            "allow[0].rule",
            "allow[0].subject",
            "allow[0].reason",
        ] {
            assert!(errors.contains(key), "{key} not reported: {errors}");
        }
        assert!(Config::from_toml("[[detection.allow]]\nrule = \"*\"\nsubject = \"x\"\nreason = \"r\"\ncommand = \"rm\"\n").is_err());
    }
}
