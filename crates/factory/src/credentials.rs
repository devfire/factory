//! CLI session-token storage: `~/.config/factory/credentials` (`0600`),
//! written by `factory login` (device flow), read by every API command.

use std::io::Write;
use std::path::PathBuf;

fn credentials_path() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("FACTORY_CREDENTIALS_FILE")
        && !explicit.is_empty()
    {
        return Some(PathBuf::from(explicit));
    }
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from(std::env::var_os("HOME")?).join(".config"),
    };
    Some(base.join("factory").join("credentials"))
}

/// Persists the raw CLI session token with `0600` permissions (unix).
pub(crate) fn save(token: &str) -> std::io::Result<()> {
    let path = credentials_path().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no home directory for credentials file",
        )
    })?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    file.write_all(token.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(())
}

/// Loads the stored token, if any.
pub(crate) fn load() -> Option<String> {
    let path = credentials_path()?;
    let content = std::fs::read_to_string(path).ok()?;
    let token = content.trim();
    (!token.is_empty()).then(|| token.to_owned())
}

/// Deletes the credentials file (logout). Missing file is not an error.
pub(crate) fn clear() {
    if let Some(path) = credentials_path()
        && let Err(err) = std::fs::remove_file(&path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("warning: failed to remove credentials file: {err}");
    }
}
