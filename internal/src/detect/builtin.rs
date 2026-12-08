//! Rules shipped with Atala, embedded at build time from `rules/`.

use super::rule::{self, Rule};

macro_rules! rules {
    ($($path:literal),* $(,)?) => {
        &[$(($path, include_str!(concat!("../../../rules/", $path)))),*]
    };
}

/// `(path under rules/, TOML text)`.
pub const FILES: &[(&str, &str)] = rules![
    "baseline/new-enabled-service.toml",
    "baseline/new-listening-socket.toml",
    "baseline/new-user.toml",
    "baseline/uid0-account.toml",
    "correlation/document-shell-then-network.toml",
    "correlation/ssh-key-and-sshd-config.toml",
    "correlation/temp-exec-then-persistence.toml",
    "filesystem/ld-preload.toml",
    "filesystem/sensitive-config.toml",
    "filesystem/setid-executable.toml",
    "filesystem/sshd-config.toml",
    "integrity/exec-modified-binary.toml",
    "integrity/modified-executable.toml",
    "integrity/new-unowned-executable.toml",
    "monitoring/coverage-lost.toml",
    "network/connect-from-temp.toml",
    "network/listen-from-user-location.toml",
    "network/shell-outbound.toml",
    "persistence/autostart.toml",
    "persistence/cron.toml",
    "persistence/shell-startup.toml",
    "persistence/ssh-authorized-keys.toml",
    "persistence/ssh-rc.toml",
    "persistence/system-systemd-unit.toml",
    "persistence/user-systemd-unit.toml",
    "process/exec-from-hidden-dir.toml",
    "process/exec-from-memory.toml",
    "process/exec-from-temp.toml",
    "process/shell-from-document-app.toml",
];

/// Compile every built-in rule. `home` expands `~/` in globs.
pub fn load(home: Option<&str>) -> Result<Vec<Rule>, String> {
    let mut out: Vec<Rule> = Vec::new();
    let mut errors = Vec::new();
    for (path, text) in FILES {
        match rule::compile(&format!("rules/{path}"), text, home) {
            Ok(r) => {
                if out.iter().any(|o| o.info.id == r.info.id) {
                    errors.push(format!("rules/{path}: duplicate id '{}'", r.info.id));
                } else {
                    out.push(r);
                }
            }
            Err(e) => errors.push(e),
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::rule::{RuleKind, step_matches};

    #[test]
    fn every_rule_file_is_embedded_and_named_after_its_id() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../rules");
        let mut on_disk = Vec::new();
        for cat in std::fs::read_dir(&dir).unwrap() {
            let cat = cat.unwrap().path();
            if cat.is_dir() {
                for f in std::fs::read_dir(&cat).unwrap() {
                    let f = f.unwrap().path();
                    if f.extension().is_some_and(|e| e == "toml") {
                        on_disk.push(f.strip_prefix(&dir).unwrap().display().to_string());
                    }
                }
            }
        }
        on_disk.sort();
        let mut embedded: Vec<String> = FILES.iter().map(|(p, _)| (*p).to_owned()).collect();
        embedded.sort();
        assert_eq!(on_disk, embedded, "update FILES in builtin.rs");

        let rules = load(Some("/home/u")).unwrap();
        for (r, (path, _)) in rules.iter().zip(FILES) {
            let expected = path.trim_end_matches(".toml").replacen('/', ".", 1);
            assert_eq!(r.info.id, expected, "rules/{path}");
        }
        // Every correlation step names at least one existing signal rule.
        for r in rules
            .iter()
            .filter(|r| r.info.kind == RuleKind::Correlation)
        {
            for step in &r.sequence.as_ref().unwrap().steps {
                assert!(
                    rules
                        .iter()
                        .any(|o| o.info.kind == RuleKind::Signal && step_matches(step, &o.info.id)),
                    "{}: step '{step}' names no rule",
                    r.info.id
                );
            }
        }
    }
}
