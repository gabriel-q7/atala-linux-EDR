//! Path-style glob patterns for detection rules.
//!
//! - `*` matches any run of characters except `/`.
//! - `**` matches any run of characters, including `/`.
//! - `?` matches one character except `/`.
//! - Every other character matches itself. There are no character classes,
//!   alternatives or escapes.
//!
//! The whole value must match. Matching is linear in the product of the
//! pattern and value lengths (no exponential backtracking).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Char(char),
    /// `?`
    One,
    /// `*`
    Segment,
    /// `**`
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Glob {
    source: String,
    tokens: Vec<Token>,
}

/// Longest pattern accepted.
pub const MAX_PATTERN_BYTES: usize = 1024;

impl Glob {
    pub fn new(pattern: &str) -> Result<Glob, String> {
        if pattern.is_empty() {
            return Err("empty glob pattern".into());
        }
        if pattern.len() > MAX_PATTERN_BYTES {
            return Err(format!(
                "glob pattern is longer than {MAX_PATTERN_BYTES} bytes"
            ));
        }
        if pattern.contains("***") {
            return Err(format!("glob '{pattern}': '***' is not allowed"));
        }
        let chars: Vec<char> = pattern.chars().collect();
        let mut tokens = Vec::with_capacity(chars.len());
        let mut i = 0;
        while i < chars.len() {
            match chars[i] {
                '*' if chars.get(i + 1) == Some(&'*') => {
                    tokens.push(Token::Any);
                    i += 2;
                }
                '*' => {
                    tokens.push(Token::Segment);
                    i += 1;
                }
                '?' => {
                    tokens.push(Token::One);
                    i += 1;
                }
                c => {
                    tokens.push(Token::Char(c));
                    i += 1;
                }
            }
        }
        Ok(Glob {
            source: pattern.to_owned(),
            tokens,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.source
    }

    pub fn matches(&self, value: &str) -> bool {
        let v: Vec<char> = value.chars().collect();
        // reach[j]: the tokens consumed so far can match v[..j].
        let mut reach = vec![false; v.len() + 1];
        reach[0] = true;
        for t in &self.tokens {
            let mut next = vec![false; v.len() + 1];
            match t {
                Token::Char(c) => {
                    for j in 0..v.len() {
                        if reach[j] && v[j] == *c {
                            next[j + 1] = true;
                        }
                    }
                }
                Token::One => {
                    for j in 0..v.len() {
                        if reach[j] && v[j] != '/' {
                            next[j + 1] = true;
                        }
                    }
                }
                Token::Segment => {
                    for j in 0..=v.len() {
                        next[j] = reach[j] || (j > 0 && next[j - 1] && v[j - 1] != '/');
                    }
                }
                Token::Any => {
                    let mut on = false;
                    for j in 0..=v.len() {
                        on |= reach[j];
                        next[j] = on;
                    }
                }
            }
            if !next.iter().any(|&b| b) {
                return false;
            }
            reach = next;
        }
        reach[v.len()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, v: &str) -> bool {
        Glob::new(p).unwrap().matches(v)
    }

    #[test]
    fn literal_and_wildcards() {
        assert!(m("/etc/passwd", "/etc/passwd"));
        assert!(!m("/etc/passwd", "/etc/passwd2"));
        assert!(m("/tmp/*", "/tmp/x"));
        assert!(!m("/tmp/*", "/tmp/a/b"));
        assert!(m("/tmp/**", "/tmp/a/b"));
        assert!(m("/tmp/**", "/tmp/"));
        assert!(!m("/tmp/**", "/tmpx/a"));
        assert!(m(
            "/home/*/.config/autostart/*",
            "/home/u/.config/autostart/x.desktop"
        ));
        assert!(!m(
            "/home/*/.config/autostart/*",
            "/home/u/v/.config/autostart/x"
        ));
        assert!(m("*.service", "foo.service"));
        assert!(!m("*.service", "a/foo.service"));
        assert!(m("**/*.service", "/etc/systemd/system/foo.service"));
        assert!(m("/usr/bin/?ash", "/usr/bin/bash"));
        assert!(m("/usr/bin/?ash", "/usr/bin/dash"));
        assert!(!m("/usr/bin/?ash", "/usr/bin/ash"));
        assert!(m("**", ""));
        assert!(!m("*", "a/b"));
        assert!(m("*firefox*", "firefox-bin"));
        assert!(m("/a/**/b", "/a/x/y/b"));
        assert!(m("/a/**/b", "/a//b"));
    }

    #[test]
    fn rejects_bad_patterns_and_stays_fast() {
        assert!(Glob::new("").is_err());
        assert!(Glob::new("/a/***").is_err());
        assert!(Glob::new(&"a".repeat(MAX_PATTERN_BYTES + 1)).is_err());
        // Would be exponential with naive backtracking.
        let p = "*a*a*a*a*a*a*a*a*a*a*b";
        let v = "a".repeat(4000);
        assert!(!m(p, &v));
    }
}
