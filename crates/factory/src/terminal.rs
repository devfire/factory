//! Stdout for text the CLI did not write itself. Plans and logs come from an
//! agent, so they must not be able to drive the reviewer's terminal.

use std::borrow::Cow;
use std::io::{IsTerminal as _, Write};

/// Marker for a closed stdout, attached to the `io::Error` of the writer
/// that hit it. Only this marker makes `main` exit quietly; a `BrokenPipe`
/// io error from anywhere else (e.g. the HTTP socket under a transport
/// error) is a real failure, not a closed pipe on our side.
#[derive(Debug)]
pub(crate) struct StdoutClosed;

impl std::fmt::Display for StdoutClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("standard output is closed")
    }
}

impl std::error::Error for StdoutClosed {}

/// Tags a `BrokenPipe` from a stdout write with [`StdoutClosed`], keeping
/// the kind so callers that check the kind of a direct local write (the
/// follow loops) keep working. Other errors pass through untouched.
fn map_stdout_error(err: std::io::Error) -> std::io::Error {
    if err.kind() == std::io::ErrorKind::BrokenPipe {
        std::io::Error::new(std::io::ErrorKind::BrokenPipe, StdoutClosed)
    } else {
        err
    }
}

/// Prints `text` as is, except that a terminal gets it escaped. Redirected
/// output keeps the original bytes.
pub(crate) fn print_untrusted(text: &str) -> std::io::Result<()> {
    let mut stdout = std::io::stdout();
    let written = if stdout.is_terminal() {
        write!(stdout, "{}", escape_controls(text))
    } else {
        write!(stdout, "{text}")
    };
    written.map_err(map_stdout_error)
}

/// Whether `err` is (or wraps) the [`StdoutClosed`] marker from a terminal
/// writer. `main` treats only that as a quiet end, so `factory … | head`
/// exits silently while a broken server connection still fails.
pub(crate) fn is_stdout_closed(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<StdoutClosed>().is_some()
            || cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
                io.get_ref()
                    .is_some_and(|inner| inner.downcast_ref::<StdoutClosed>().is_some())
            })
    })
}

/// Writes `text` followed by a newline, escaping unsafe characters when
/// `is_tty` is true. Redirected output keeps the original bytes.
pub(crate) fn writeln_untrusted_to(
    out: &mut impl Write,
    text: &str,
    is_tty: bool,
) -> std::io::Result<()> {
    let written = if is_tty {
        writeln!(out, "{}", escape_controls(text))
    } else {
        writeln!(out, "{text}")
    };
    written.map_err(map_stdout_error)
}

/// [`print_untrusted`] for downloaded bytes: a file or pipe gets them exactly.
pub(crate) fn write_untrusted_bytes(bytes: &[u8]) -> std::io::Result<()> {
    let mut stdout = std::io::stdout();
    if stdout.is_terminal() {
        print_untrusted(&String::from_utf8_lossy(bytes))?;
    } else {
        stdout.write_all(bytes).map_err(map_stdout_error)?;
    }
    stdout.flush().map_err(map_stdout_error)
}

/// [`write_untrusted_bytes`] for text bound for standard error. Unlike the
/// stdout writers this does not tag `BrokenPipe` with [`StdoutClosed`]: a
/// closed stderr is not a quiet end for `main`.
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
    use super::{escape_controls, is_stdout_closed, writeln_untrusted_to};
    use std::io::{ErrorKind, Write};

    struct FailingWriter(ErrorKind);

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(self.0, "write failed"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn stdout_broken_pipe_is_tagged_and_recognised() {
        let err = writeln_untrusted_to(&mut FailingWriter(ErrorKind::BrokenPipe), "hi", false)
            .err()
            .unwrap();
        // Callers checking the kind of a direct local write still see it.
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);
        assert!(is_stdout_closed(&anyhow::Error::from(err)));
    }

    #[test]
    fn transport_broken_pipe_is_not_stdout_closed() {
        // A `BrokenPipe` io error that did not come from a terminal writer
        // (e.g. the socket inside a transport error) must not exit quietly.
        let transport = std::io::Error::new(ErrorKind::BrokenPipe, "connection closed");
        let err = anyhow::Error::new(transport).context("request failed");
        assert!(!is_stdout_closed(&err));
    }

    #[test]
    fn other_stdout_errors_are_not_tagged() {
        let err = writeln_untrusted_to(&mut FailingWriter(ErrorKind::StorageFull), "hi", false)
            .err()
            .unwrap();
        assert_eq!(err.kind(), ErrorKind::StorageFull);
        assert!(!is_stdout_closed(&anyhow::Error::from(err)));
    }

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
