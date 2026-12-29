//! Passwords come from a terminal with echo off, or from stdin; never argv.

use std::io::{BufRead, IsTerminal, Write};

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
    // then read as input and rejected in `read_line`.
    hidden
        .local_flags
        .remove(LocalFlags::ECHO | LocalFlags::ISIG);
    tcsetattr(&stdin, SetArg::TCSAFLUSH, &hidden).context("failed to hide terminal input")?;
    let guard = TerminalGuard {
        stdin: std::os::fd::AsFd::as_fd(&stdin)
            .try_clone_to_owned()
            .context("failed to duplicate the terminal handle")?,
        original,
    };
    let password = read_line();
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
