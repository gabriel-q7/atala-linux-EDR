//! Host paths and small host facts.
//!
//! Every filesystem access of the collectors goes through [`HostPaths`], so
//! tests can point them at a fixture tree instead of the live system.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Clock ticks per second used by `/proc` time fields. This is the kernel's
/// USER_HZ, which is part of the user-space ABI and is 100 on all
/// architectures Atala targets (x86_64, aarch64).
pub const USER_HZ: u64 = 100;

/// Where the host filesystem is rooted and whose home directory to use for
/// `~/` paths.
#[derive(Debug, Clone)]
pub struct HostPaths {
    root: PathBuf,
    home: Option<PathBuf>,
    live: bool,
}

impl HostPaths {
    /// The running system. `home` comes from `$HOME` when it is absolute.
    pub fn live() -> Self {
        Self {
            root: PathBuf::from("/"),
            home: std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute()),
            live: true,
        }
    }

    /// A fixture tree for tests. Commands such as `systemctl` are never run
    /// against a fixture.
    pub fn fixture(root: impl Into<PathBuf>, home: Option<&str>) -> Self {
        let root = root.into();
        let home = home.map(|h| root.join(h.trim_start_matches('/')));
        Self {
            root,
            home,
            live: false,
        }
    }

    pub fn is_live(&self) -> bool {
        self.live
    }

    /// Map an absolute host path into this root.
    pub fn path(&self, absolute: &str) -> PathBuf {
        self.root.join(absolute.trim_start_matches('/'))
    }

    /// Home directory as seen through this root.
    pub fn home(&self) -> Option<&Path> {
        self.home.as_deref()
    }

    /// A path below this root as the observed host sees it (`/etc/x`), for
    /// display and storage. Non-UTF-8 bytes are replaced.
    pub fn host_display(&self, p: &Path) -> String {
        match p.strip_prefix(&self.root) {
            Ok(rel) => format!("/{}", rel.to_string_lossy()),
            Err(_) => p.to_string_lossy().into_owned(),
        }
    }

    /// Resolve a configured path: `~/x` against the home directory, `/x`
    /// against the root. Returns `None` for `~/` paths without a home.
    pub fn resolve(&self, configured: &str) -> Option<PathBuf> {
        match configured.strip_prefix("~/") {
            Some(rest) => self.home.as_ref().map(|h| h.join(rest)),
            None => Some(self.path(configured)),
        }
    }
}

/// Read a small text file and trim surrounding whitespace.
pub fn read_trimmed(path: &Path) -> std::io::Result<String> {
    Ok(std::fs::read_to_string(path)?.trim().to_owned())
}

/// Kernel release of the observed system, or `unknown`.
pub fn kernel_release(paths: &HostPaths) -> String {
    read_trimmed(&paths.path("/proc/sys/kernel/osrelease")).unwrap_or_else(|_| "unknown".into())
}

/// System boot time (Unix seconds) from `/proc/stat`.
pub fn boot_time(paths: &HostPaths) -> Option<u64> {
    let stat = std::fs::read_to_string(paths.path("/proc/stat")).ok()?;
    stat.lines()
        .find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| v.trim().parse().ok())
}

/// Real and effective UID of the current process, from `/proc/self/status`.
pub fn current_uids() -> Option<(u32, u32)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let mut ids = line.split_whitespace().map(|v| v.parse::<u32>().ok());
    Some((ids.next()??, ids.next()??))
}

/// `hidepid` mount option of the procfs mounted at `/proc`, if any.
pub fn proc_hidepid(paths: &HostPaths) -> Option<String> {
    let info = std::fs::read_to_string(paths.path("/proc/self/mountinfo")).ok()?;
    parse_hidepid(&info)
}

fn parse_hidepid(mountinfo: &str) -> Option<String> {
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        if left.split_whitespace().nth(4) != Some("/proc") {
            continue;
        }
        let mut parts = right.split_whitespace();
        if parts.next() != Some("proc") {
            continue;
        }
        let super_opts = parts.nth(1).unwrap_or("");
        return super_opts
            .split(',')
            .find_map(|o| o.strip_prefix("hidepid="))
            .map(str::to_owned);
    }
    None
}

/// Whether a `hidepid` value hides other users' processes.
pub fn hidepid_restricts(value: &str) -> bool {
    !matches!(value, "0" | "off")
}

/// Error from [`run_command`].
#[derive(Debug)]
pub enum CommandError {
    NotFound,
    Spawn(std::io::Error),
    TimedOut,
    Failed { code: Option<i32>, stderr: String },
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "command not found"),
            Self::Spawn(e) => write!(f, "cannot start command: {e}"),
            Self::TimedOut => write!(f, "command timed out"),
            Self::Failed { code, stderr } => {
                write!(f, "command failed (exit {code:?})")?;
                if !stderr.is_empty() {
                    write!(f, ": {stderr}")?;
                }
                Ok(())
            }
        }
    }
}

/// Maximum stdout captured from a helper command.
const MAX_COMMAND_OUTPUT: u64 = 16 * 1024 * 1024;

/// Search path for helper commands: system directories only, so a program
/// earlier in the user's `PATH` cannot stand in for `systemctl`.
const COMMAND_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Environment passed through to helper commands (`systemctl --user` needs
/// the runtime directory and session bus); everything else is dropped.
const COMMAND_ENV: &[&str] = &["HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];

/// Run a fixed, read-only helper command (e.g. `systemctl list-units`) with a
/// timeout. Arguments are passed directly (no shell); no collected data is
/// ever used to build a command line. The program is looked up in
/// [`COMMAND_PATH`] and runs with a minimal environment.
pub fn run_command(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<String, CommandError> {
    let mut cmd = Command::new(program);
    cmd.env_clear();
    for key in COMMAND_ENV {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut child = cmd
        .args(args)
        .env("PATH", COMMAND_PATH)
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => CommandError::NotFound,
            _ => CommandError::Spawn(e),
        })?;

    // Read pipes on threads so a large output cannot block the child.
    let stdout = child.stdout.take().map(|s| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = s.take(MAX_COMMAND_OUTPUT).read_to_end(&mut buf);
            buf
        })
    });
    let stderr = child.stderr.take().map(|s| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = s.take(64 * 1024).read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CommandError::TimedOut);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(CommandError::Spawn(e)),
        }
    };

    let out = stdout.and_then(|h| h.join().ok()).unwrap_or_default();
    let err = stderr.and_then(|h| h.join().ok()).unwrap_or_default();
    if status.success() {
        Ok(String::from_utf8_lossy(&out).into_owned())
    } else {
        Err(CommandError::Failed {
            code: status.code(),
            stderr: String::from_utf8_lossy(&err)
                .trim()
                .chars()
                .take(200)
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidepid_is_parsed_from_proc_mount_only() {
        let info = "22 1 0:5 / /dev rw - devtmpfs devtmpfs rw,hidepid=2\n\
                    23 1 0:21 / /proc rw,nosuid - proc proc rw,hidepid=invisible\n";
        assert_eq!(parse_hidepid(info).as_deref(), Some("invisible"));
        let plain = "23 1 0:21 / /proc rw,nosuid - proc proc rw\n";
        assert_eq!(parse_hidepid(plain), None);
        assert!(hidepid_restricts("invisible"));
        assert!(!hidepid_restricts("0"));
    }

    #[test]
    fn resolve_expands_home_relative_paths() {
        let p = HostPaths::fixture("/fx", Some("/home/u"));
        assert_eq!(
            p.resolve("/etc/passwd"),
            Some(PathBuf::from("/fx/etc/passwd"))
        );
        assert_eq!(
            p.resolve("~/.ssh/authorized_keys"),
            Some(PathBuf::from("/fx/home/u/.ssh/authorized_keys"))
        );
        assert_eq!(HostPaths::fixture("/fx", None).resolve("~/.x"), None);
    }

    #[test]
    fn run_command_reports_missing_program_and_failures() {
        let missing = run_command("atala-no-such-program", &[], Duration::from_secs(1));
        assert!(matches!(missing, Err(CommandError::NotFound)));
        let ok = run_command("sh", &["-c", "printf hello"], Duration::from_secs(5)).unwrap();
        assert_eq!(ok, "hello");
        let failed = run_command("sh", &["-c", "exit 3"], Duration::from_secs(5));
        assert!(matches!(
            failed,
            Err(CommandError::Failed { code: Some(3), .. })
        ));
        let slow = run_command("sleep", &["5"], Duration::from_millis(100));
        assert!(matches!(slow, Err(CommandError::TimedOut)));
    }
}
