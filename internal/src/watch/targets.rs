//! The catalogue of watched persistence and configuration locations.
//!
//! Directories are listed to a small fixed depth without following
//! symbolic links; files are inspected directly. Nothing outside this list
//! (plus `inventory.sensitive_paths`) is read.

use super::Category;

/// How a target is inspected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// One file (symbolic links are followed for hashing).
    File,
    /// A directory listed to `depth` levels (1 = direct children).
    Dir { depth: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub category: Category,
    /// Absolute, or starting with `~/` for the invoking user's home.
    pub path: String,
    pub kind: Kind,
}

const D1: Kind = Kind::Dir { depth: 1 };
/// systemd unit directories: units, `*.wants/` enablement links and
/// `*.d/` drop-ins one level down.
const D2: Kind = Kind::Dir { depth: 2 };
const F: Kind = Kind::File;

/// Built-in targets, in priority order: when two targets resolve to the
/// same location, the first one wins.
const BUILT_IN: &[(Category, &str, Kind)] = &[
    // systemd system units and generators.
    (Category::SystemdSystem, "/etc/systemd/system", D2),
    (Category::SystemdSystem, "/usr/lib/systemd/system", D2),
    (Category::SystemdSystem, "/lib/systemd/system", D2),
    (Category::SystemdSystem, "/usr/local/lib/systemd/system", D2),
    (
        Category::SystemdSystem,
        "/etc/systemd/system-generators",
        D1,
    ),
    (
        Category::SystemdSystem,
        "/usr/lib/systemd/system-generators",
        D1,
    ),
    (
        Category::SystemdSystem,
        "/usr/local/lib/systemd/system-generators",
        D1,
    ),
    // systemd user units (run without root at login).
    (Category::SystemdUser, "~/.config/systemd/user", D2),
    (Category::SystemdUser, "~/.local/share/systemd/user", D2),
    (Category::SystemdUser, "/etc/xdg/systemd/user", D2),
    (Category::SystemdUser, "/etc/systemd/user", D2),
    (Category::SystemdUser, "/usr/lib/systemd/user", D2),
    (
        Category::SystemdUser,
        "~/.config/systemd/user-generators",
        D1,
    ),
    // XDG autostart.
    (Category::Autostart, "~/.config/autostart", D1),
    (Category::Autostart, "/etc/xdg/autostart", D1),
    // Shell startup files.
    (Category::ShellStartup, "~/.bashrc", F),
    (Category::ShellStartup, "~/.bash_profile", F),
    (Category::ShellStartup, "~/.bash_login", F),
    (Category::ShellStartup, "~/.bash_logout", F),
    (Category::ShellStartup, "~/.profile", F),
    (Category::ShellStartup, "~/.zshenv", F),
    (Category::ShellStartup, "~/.zprofile", F),
    (Category::ShellStartup, "~/.zshrc", F),
    (Category::ShellStartup, "~/.zlogin", F),
    (Category::ShellStartup, "~/.config/fish/config.fish", F),
    (Category::ShellStartup, "~/.config/fish/conf.d", D1),
    (Category::ShellStartup, "~/.config/environment.d", D1),
    (Category::ShellStartup, "/etc/profile", F),
    (Category::ShellStartup, "/etc/profile.d", D1),
    (Category::ShellStartup, "/etc/bash.bashrc", F),
    (Category::ShellStartup, "/etc/bashrc", F),
    (Category::ShellStartup, "/etc/zsh/zshenv", F),
    (Category::ShellStartup, "/etc/zsh/zprofile", F),
    (Category::ShellStartup, "/etc/zsh/zshrc", F),
    (Category::ShellStartup, "/etc/zshenv", F),
    (Category::ShellStartup, "/etc/zshrc", F),
    (Category::ShellStartup, "/etc/environment", F),
    // cron and at.
    (Category::Cron, "/etc/crontab", F),
    (Category::Cron, "/etc/anacrontab", F),
    (Category::Cron, "/etc/cron.d", D1),
    (Category::Cron, "/etc/cron.hourly", D1),
    (Category::Cron, "/etc/cron.daily", D1),
    (Category::Cron, "/etc/cron.weekly", D1),
    (Category::Cron, "/etc/cron.monthly", D1),
    (Category::Cron, "/var/spool/cron", D2),
    (Category::Cron, "/var/spool/at", D1),
    // SSH login persistence.
    (Category::SshKeys, "~/.ssh/authorized_keys", F),
    (Category::SshKeys, "~/.ssh/authorized_keys2", F),
    (Category::SshKeys, "~/.ssh/rc", F),
    (Category::SshKeys, "/root/.ssh/authorized_keys", F),
    (Category::SshKeys, "/root/.ssh/authorized_keys2", F),
    (Category::SshKeys, "/etc/ssh/sshrc", F),
    // Security-sensitive configuration (plus inventory.sensitive_paths).
    (Category::SensitiveConfig, "/etc/passwd", F),
    (Category::SensitiveConfig, "/etc/group", F),
    (Category::SensitiveConfig, "/etc/shadow", F),
    (Category::SensitiveConfig, "/etc/gshadow", F),
    (Category::SensitiveConfig, "/etc/sudoers", F),
    (Category::SensitiveConfig, "/etc/sudoers.d", D1),
    (Category::SensitiveConfig, "/etc/doas.conf", F),
    (Category::SensitiveConfig, "/etc/pam.d", D1),
    (Category::SensitiveConfig, "/etc/security/pam_env.conf", F),
    (Category::SensitiveConfig, "/etc/ld.so.preload", F),
    (Category::SensitiveConfig, "/etc/ld.so.conf", F),
    (Category::SensitiveConfig, "/etc/ld.so.conf.d", D1),
    (Category::SensitiveConfig, "/etc/ssh/sshd_config", F),
    (Category::SensitiveConfig, "/etc/ssh/sshd_config.d", D1),
    (Category::SensitiveConfig, "/etc/nsswitch.conf", F),
    (Category::SensitiveConfig, "/etc/hosts", F),
    (Category::SensitiveConfig, "/etc/polkit-1/rules.d", D1),
    (Category::SensitiveConfig, "/etc/modules-load.d", D1),
    (Category::SensitiveConfig, "/etc/modprobe.d", D1),
    (Category::SensitiveConfig, "/etc/udev/rules.d", D1),
];

/// Built-in targets followed by configured sensitive paths, without exact
/// duplicates (aliases through symbolic links are removed at scan time).
pub fn catalogue(sensitive_paths: &[String]) -> Vec<Target> {
    let mut out: Vec<Target> = BUILT_IN
        .iter()
        .map(|&(category, path, kind)| Target {
            category,
            path: path.to_owned(),
            kind,
        })
        .collect();
    for p in sensitive_paths {
        if !out.iter().any(|t| &t.path == p) {
            out.push(Target {
                category: Category::SensitiveConfig,
                path: p.clone(),
                kind: F,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_has_no_duplicates_and_adds_configured_paths() {
        let t = catalogue(&["/etc/passwd".into(), "/opt/app/app.conf".into()]);
        let mut paths: Vec<&str> = t.iter().map(|t| t.path.as_str()).collect();
        let n = paths.len();
        paths.sort_unstable();
        paths.dedup();
        assert_eq!(paths.len(), n);
        let extra = t.iter().find(|t| t.path == "/opt/app/app.conf").unwrap();
        assert_eq!(extra.category, Category::SensitiveConfig);
        for c in Category::PERSISTENCE {
            assert!(t.iter().any(|t| t.category == c), "{c:?} has no target");
        }
    }
}
