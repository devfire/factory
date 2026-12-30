//! Passwords come from a terminal with echo off, or from stdin; never argv.

use std::io::{BufRead, IsTerminal, Read, Write};

use anyhow::{Context, Result};
use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
use secrecy::{ExposeSecret, SecretString};

fn read_line() -> Result<SecretString> {
    let mut line = String::new();
    let read = std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("failed to read the password")?;
    if read == 0 {
        anyhow::bail!("no password on stdin");
    }
    // With ISIG cleared the terminal delivers Ctrl-C as this byte instead of
    // raising SIGINT; treat it as the cancellation it is.
    if line.contains('\u{3}') {
        anyhow::bail!("interrupted");
    }
    let end = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(end);
    Ok(SecretString::from(line))
}

/// Reads a password byte-by-byte from a raw (non-canonical) terminal:
/// returns on `\n`/`\r`, bails with `interrupted` on Ctrl-C (`0x03`, which
/// arrives as input because `ISIG` is cleared), applies backspace
/// (`0x7f`/`0x08`) by dropping the last byte, and treats EOF with no bytes
/// read as `no password on stdin`.
fn read_password_bytes<R: Read>(reader: &mut R) -> Result<SecretString> {
    let mut bytes: Vec<u8> = Vec::new();
    loop {
        let mut buf = [0_u8; 1];
        let read = reader
            .read(&mut buf)
            .context("failed to read the password")?;
        if read == 0 {
            if bytes.is_empty() {
                anyhow::bail!("no password on stdin");
            }
            break;
        }
        let byte = buf[0];
        match byte {
            0x03 => anyhow::bail!("interrupted"),
            b'\n' | b'\r' => break,
            0x7f | 0x08 => {
                bytes.pop();
            }
            _ => bytes.push(byte),
        }
    }
    let password = String::from_utf8(bytes).context("password is not valid UTF-8")?;
    Ok(SecretString::from(password))
}

/// Restores the terminal settings on drop, so an interrupt or panic while
/// reading cannot leave echo (or signal keys) disabled.
struct TerminalGuard {
    stdin: std::os::fd::OwnedFd,
    original: nix::sys::termios::Termios,
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _restore = tcsetattr(&self.stdin, SetArg::TCSAFLUSH, &self.original);
    }
}

/// One password: `prompt` on a terminal, the next stdin line otherwise.
pub(crate) fn read_password(prompt: &str) -> Result<SecretString> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return read_line();
    }
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let original = tcgetattr(&stdin).context("failed to read terminal settings")?;
    let mut hidden = original.clone();
    // ISIG off as well as ECHO: a SIGINT (Ctrl-C) would otherwise kill the
    // process before the settings could be restored. The interrupt byte is
    // then read as input and rejected in `read_password_bytes`. ICANON off
    // too, so the byte is delivered immediately instead of after Enter.
    hidden
        .local_flags
        .remove(LocalFlags::ECHO | LocalFlags::ISIG | LocalFlags::ICANON);
    tcsetattr(&stdin, SetArg::TCSAFLUSH, &hidden).context("failed to hide terminal input")?;
    let guard = TerminalGuard {
        stdin: std::os::fd::AsFd::as_fd(&stdin)
            .try_clone_to_owned()
            .context("failed to duplicate the terminal handle")?,
        original,
    };
    let password = read_password_bytes(&mut stdin.lock());
    drop(guard);
    eprintln!();
    password
}

/// A new password, typed twice on a terminal.
pub(crate) fn read_new_password() -> Result<SecretString> {
    let password = read_password("New password: ")?;
    if std::io::stdin().is_terminal() {
        let repeated = read_password("Repeat new password: ")?;
        if repeated.expose_secret() != password.expose_secret() {
            anyhow::bail!("the passwords do not match");
        }
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::read_password_bytes;
    use secrecy::ExposeSecret;

    fn read(input: &[u8]) -> anyhow::Result<String> {
        let mut cursor = std::io::Cursor::new(input);
        read_password_bytes(&mut cursor).map(|s| s.expose_secret().to_owned())
    }

    #[test]
    fn newline_terminates_the_password() {
        assert_eq!(read(b"abc\n").unwrap(), "abc");
    }

    #[test]
    fn ctrl_c_bails_as_interrupted() {
        let err = read(b"a\x03bc").unwrap_err();
        assert_eq!(err.to_string(), "interrupted");
    }

    #[test]
    fn empty_input_is_no_password() {
        let err = read(b"").unwrap_err();
        assert_eq!(err.to_string(), "no password on stdin");
    }

    #[test]
    fn backspace_edits_the_password() {
        assert_eq!(read(b"ab\x7fc\n").unwrap(), "ac");
        assert_eq!(read(b"ab\x08c\r").unwrap(), "ac");
        assert_eq!(read(b"\x7fabc\n").unwrap(), "abc");
    }
}
