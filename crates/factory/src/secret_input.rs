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
    let end = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(end);
    Ok(SecretString::from(line))
}

/// One password: `prompt` on a terminal, the next stdin line otherwise.
pub(crate) fn read_password(prompt: &str) -> Result<SecretString> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return read_line();
    }
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let shown = tcgetattr(&stdin).context("failed to read terminal settings")?;
    let mut hidden = shown.clone();
    hidden.local_flags.remove(LocalFlags::ECHO);
    tcsetattr(&stdin, SetArg::TCSAFLUSH, &hidden).context("failed to hide terminal input")?;
    let password = read_line();
    tcsetattr(&stdin, SetArg::TCSAFLUSH, &shown).context("failed to restore the terminal")?;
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
