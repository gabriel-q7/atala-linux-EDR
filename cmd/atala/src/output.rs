//! Terminal rendering. All collected strings are untrusted (process names,
//! paths) and are escaped before printing to prevent terminal injection.
//!
//! Colour: ANSI styles are added only after a value is sanitized, and only
//! when [`init_color`] enabled them (stdout is a terminal, `NO_COLOR` unset,
//! not `--json`). Styles never carry meaning on their own: every coloured
//! word is also printed as text.

use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering};

static COLOR: AtomicBool = AtomicBool::new(false);

/// Decide whether stdout gets colour. Follows <https://no-color.org>
/// (`NO_COLOR` set and non-empty disables) and `CLICOLOR_FORCE` (set, not
/// `0`, enables even when piped). `TERM=dumb` disables.
pub fn init_color(json: bool) {
    let on = !json && color_wanted(std::io::stdout().is_terminal());
    COLOR.store(on, Ordering::Relaxed);
}

/// Same rules as [`init_color`], for a stream that is or is not a terminal.
pub fn color_wanted(is_terminal: bool) -> bool {
    let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    if set("NO_COLOR") {
        return false;
    }
    if set("CLICOLOR_FORCE") && std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0") {
        return true;
    }
    if std::env::var_os("TERM").is_some_and(|t| t == "dumb") {
        return false;
    }
    is_terminal
}

fn color_on() -> bool {
    COLOR.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    Bold,
    Dim,
    Red,
    BoldRed,
    Green,
    Yellow,
    Cyan,
    BoldMagenta,
}

impl Style {
    fn code(self) -> &'static str {
        match self {
            Style::Bold => "1",
            Style::Dim => "2",
            Style::Red => "31",
            Style::BoldRed => "1;31",
            Style::Green => "32",
            Style::Yellow => "33",
            Style::Cyan => "36",
            Style::BoldMagenta => "1;35",
        }
    }
}

fn paint_if(on: bool, style: Style, s: &str) -> String {
    if on && !s.is_empty() {
        format!("\x1b[{}m{s}\x1b[0m", style.code())
    } else {
        s.to_owned()
    }
}

/// Style an already-sanitized string, if colour is enabled.
pub fn paint(style: Style, s: &str) -> String {
    paint_if(color_on(), style, s)
}

/// A section heading such as `Why it matters:`.
pub fn heading(s: &str) -> String {
    paint(Style::Bold, s)
}

/// Style for a severity name.
pub fn severity_style(severity: &str) -> Option<Style> {
    match severity {
        "high" => Some(Style::BoldRed),
        "medium" => Some(Style::Yellow),
        "low" => Some(Style::Cyan),
        "info" => Some(Style::Dim),
        _ => None,
    }
}

/// A severity name, coloured by band.
pub fn severity(s: &str) -> String {
    match severity_style(s) {
        Some(st) => paint(st, s),
        None => s.to_owned(),
    }
}

/// Severity band of a 0-100 score (same bands as the engine).
/// Correlation bonuses (`+N`) are not scores and stay plain.
fn score_style(score: &str) -> Option<Style> {
    if score.starts_with('+') {
        return None;
    }
    let n: i64 = score.parse().ok()?;
    severity_style(match n {
        i64::MIN..=24 => "info",
        25..=49 => "low",
        50..=74 => "medium",
        _ => "high",
    })
}

/// Style for a health check status (`ok`, `degraded`, ...).
pub fn check_style(status: &str) -> Option<Style> {
    match status {
        "ok" => Some(Style::Green),
        "degraded" => Some(Style::Yellow),
        "unavailable" => Some(Style::Dim),
        "error" => Some(Style::BoldRed),
        _ => None,
    }
}

/// Style for a table cell, chosen by its column header and exact value.
/// Free-text columns (paths, details) are never styled.
fn cell_style(header: &str, value: &str) -> Option<Style> {
    match header {
        "SEVERITY" => severity_style(value),
        "SCORE" => score_style(value),
        "STATUS" => match value {
            "new" => Some(Style::BoldMagenta),
            "present" => Some(Style::Green),
            "missing" | "permission_denied" => Some(Style::Yellow),
            v => check_style(v),
        },
        "CHANGE" => match value {
            "added" | "coverage_restored" => Some(Style::Green),
            "removed" | "coverage_lost" => Some(Style::Red),
            "modified" => Some(Style::Yellow),
            _ => None,
        },
        "VERDICT" => match value {
            "verified" => Some(Style::Green),
            "modified" => Some(Style::BoldRed),
            "unowned" | "missing" | "unreadable" => Some(Style::Yellow),
            "unverifiable" | "too_large" => Some(Style::Dim),
            _ => None,
        },
        "STATE" => match value {
            "enabled" => Some(Style::Green),
            "disabled" => Some(Style::Yellow),
            _ => None,
        },
        "COVERAGE" => match value {
            "complete" => Some(Style::Green),
            "partial" => Some(Style::Yellow),
            "unavailable" => Some(Style::Red),
            _ => None,
        },
        _ => None,
    }
}

/// Maximum characters shown per table cell.
const MAX_CELL: usize = 72;

/// Escape control characters and bidirectional-override characters.
pub fn sanitize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let bidi = matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
        if c.is_control() || bidi {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// [`sanitize`] each line of a multi-line message, keeping the newlines.
/// Error messages can quote untrusted input (arguments, paths, replies
/// from the session bus).
pub fn sanitize_lines(s: &str) -> String {
    s.split('\n').map(sanitize).collect::<Vec<_>>().join("\n")
}

fn cell(s: &str) -> String {
    let clean = sanitize(s);
    if clean.chars().count() <= MAX_CELL {
        clean
    } else {
        let mut t: String = clean.chars().take(MAX_CELL - 1).collect();
        t.push('…');
        t
    }
}

/// Render a left-aligned text table. With colour on, headers are bold and
/// status-like columns (SEVERITY, SCORE, STATUS, STATE, CHANGE, VERDICT, COVERAGE)
/// are coloured by value.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    table_impl(headers, rows, color_on())
}

fn table_impl(headers: &[&str], rows: &[Vec<String>], color: bool) -> String {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.iter().map(|c| cell(c)).collect())
        .collect();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in &rows {
        for (i, c) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(c.chars().count());
            }
        }
    }
    let mut out = String::new();
    let mut line = |cells: Vec<&str>, is_header: bool| {
        let last = cells.len().saturating_sub(1);
        for (i, c) in cells.iter().enumerate() {
            let style = if is_header {
                Some(Style::Bold)
            } else {
                headers.get(i).and_then(|h| cell_style(h, c))
            };
            match style {
                Some(st) => out.push_str(&paint_if(color, st, c)),
                None => out.push_str(c),
            }
            if i < last {
                let pad = widths[i] - c.chars().count() + 2;
                out.extend(std::iter::repeat_n(' ', pad));
            }
        }
        out.push('\n');
    };
    line(headers.to_vec(), true);
    for row in &rows {
        line(row.iter().map(String::as_str).collect(), false);
    }
    out
}

pub fn opt<T: ToString>(v: &Option<T>) -> String {
    v.as_ref()
        .map(ToString::to_string)
        .unwrap_or_else(|| "-".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_escapes_terminal_control_sequences() {
        assert_eq!(sanitize("ok"), "ok");
        assert_eq!(sanitize("a\x1b[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(sanitize("x\ny"), "x\\u{a}y");
        assert_eq!(sanitize("evil\u{202E}txt.exe"), "evil\\u{202e}txt.exe");
    }

    #[test]
    fn sanitize_lines_keeps_newlines_only() {
        assert_eq!(sanitize_lines("a\x1b[2J\nb\r"), "a\\u{1b}[2J\nb\\u{d}");
    }

    #[test]
    fn table_aligns_and_truncates() {
        let long = "x".repeat(100);
        let t = table(
            &["A", "B"],
            &[vec!["1".into(), long], vec!["22".into(), "y".into()]],
        );
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines[0], "A   B");
        assert!(lines[1].ends_with('…'));
        assert_eq!(lines[2], "22  y");
    }

    #[test]
    fn colour_keeps_alignment_and_styles_only_status_columns() {
        let rows = vec![
            vec!["high".into(), "/tmp/high".into()],
            vec!["low".into(), "x".into()],
        ];
        let plain = table_impl(&["SEVERITY", "PATH"], &rows, false);
        let coloured = table_impl(&["SEVERITY", "PATH"], &rows, true);
        assert!(!plain.contains('\x1b'));
        let strip = |s: &str| {
            let mut out = String::new();
            let mut esc = false;
            for c in s.chars() {
                match (esc, c) {
                    (false, '\x1b') => esc = true,
                    (true, 'm') => esc = false,
                    (false, c) => out.push(c),
                    _ => {}
                }
            }
            out
        };
        assert_eq!(strip(&coloured), plain);
        assert!(coloured.contains("\x1b[1;31mhigh\x1b[0m"));
        assert!(coloured.contains("\x1b[36mlow\x1b[0m"));
        // Free-text columns are not styled, even when they look like a keyword.
        assert!(coloured.contains("/tmp/high\n"));
    }

    #[test]
    fn styles_and_score_bands() {
        assert_eq!(paint_if(false, Style::Red, "x"), "x");
        assert_eq!(paint_if(true, Style::Red, "x"), "\x1b[31mx\x1b[0m");
        assert_eq!(paint_if(true, Style::Red, ""), "");
        assert_eq!(score_style("24"), Some(Style::Dim));
        assert_eq!(score_style("25"), Some(Style::Cyan));
        assert_eq!(score_style("74"), Some(Style::Yellow));
        assert_eq!(score_style("75"), Some(Style::BoldRed));
        assert_eq!(score_style("+15"), None);
        assert_eq!(cell_style("PATH", "high"), None);
    }
}
