//! Stdout for text the CLI did not write itself. Plans and logs come from an
//! agent, so they must not be able to drive the reviewer's terminal.

use std::borrow::Cow;
use std::io::{IsTerminal as _, Write};

/// Prints `text` as is, except that a terminal gets it escaped. Redirected
/// output keeps the original bytes.
pub(crate) fn print_untrusted(text: &str) -> std::io::Result<()> {
    let mut stdout = std::io::stdout();
    if stdout.is_terminal() {
        write!(stdout, "{}", escape_controls(text))
    } else {
        write!(stdout, "{text}")
    }
}

/// Whether `err` is (or wraps) a closed pipe. `main` treats that as a quiet
/// end instead of an error, so `factory … | head` exits silently.
pub(crate) fn is_broken_pipe(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe)
    })
}

/// Writes `text` followed by a newline, escaping unsafe characters when
/// `is_tty` is true. Redirected output keeps the original bytes.
pub(crate) fn writeln_untrusted_to(
    out: &mut impl Write,
    text: &str,
    is_tty: bool,
) -> std::io::Result<()> {
    if is_tty {
        writeln!(out, "{}", escape_controls(text))
    } else {
        writeln!(out, "{text}")
    }
}

/// [`print_untrusted`] for downloaded bytes: a file or pipe gets them exactly.
pub(crate) fn write_untrusted_bytes(bytes: &[u8]) -> std::io::Result<()> {
    let mut stdout = std::io::stdout();
    if stdout.is_terminal() {
        print_untrusted(&String::from_utf8_lossy(bytes))?;
    } else {
        stdout.write_all(bytes)?;
    }
    stdout.flush()
}

/// [`write_untrusted_bytes`] for text bound for standard error.
pub(crate) fn write_untrusted_stderr(text: &str) -> std::io::Result<()> {
    let mut stderr = std::io::stderr();
    if stderr.is_terminal() {
        write!(stderr, "{}", escape_controls(text))?;
    } else {
        stderr.write_all(text.as_bytes())?;
    }
    stderr.flush()
}

/// Control characters can move the cursor, erase or set the clipboard; bidi
/// controls make text display in a different order than it is stored.
fn is_unsafe(c: char) -> bool {
    (c.is_control() && !matches!(c, '\n' | '\t'))
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Writes unsafe characters as `\uXXXX`. They are all in the BMP, so escaping
/// serialized JSON leaves an equivalent document.
fn escape_controls(text: &str) -> Cow<'_, str> {
    if !text.contains(is_unsafe) {
        return Cow::Borrowed(text);
    }
    let mut escaped = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if is_unsafe(c) {
            escaped.push_str("\\u");
            escaped.extend(
                [12, 8, 4, 0]
                    .into_iter()
                    .filter_map(|shift| char::from_digit((u32::from(c) >> shift) & 0xf, 16)),
            );
        } else {
            escaped.push(c);
        }
    }
    Cow::Owned(escaped)
}

#[cfg(test)]
mod tests {
    use super::escape_controls;

    #[test]
    fn terminal_controls_are_visible_and_json_stays_equivalent() {
        assert_eq!(
            escape_controls("# Plan\n\tok\u{1b}[2J\r\u{9b}2J\u{7f}\u{202e}é"),
            "# Plan\n\tok\\u001b[2J\\u000d\\u009b2J\\u007f\\u202eé"
        );

        let value = serde_json::json!({ "text": "\u{1b}\u{9b}2J\u{7f}\u{202e}\n" });
        let json = serde_json::to_string_pretty(&value).unwrap();
        let escaped = escape_controls(&json);
        assert!(!escaped.contains('\u{9b}'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&escaped).unwrap(),
            value
        );
    }
}
