//! CLI session-token storage: `~/.config/factory/credentials` (`0600`),
//! written by `factory login` (device flow), read by every API command.

use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use secrecy::{ExposeSecret, SecretString};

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

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_path(dir: &std::path::Path) -> PathBuf {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    dir.join(format!(
        ".credentials.tmp.{}.{now}.{seq}",
        std::process::id()
    ))
}

/// Persists the CLI session token atomically with `0600` permissions:
/// create missing parent dirs as `0700` (existing ones keep their mode),
/// write to an `O_CREAT | O_EXCL` temp file in the same directory,
/// `fsync`, then `rename` over the destination. A pre-existing
/// credentials file with loose permissions is therefore replaced by a
/// `0600` one instead of keeping its mode.
pub(crate) fn save(token: &SecretString) -> std::io::Result<()> {
    let path = credentials_path().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no home directory for credentials file",
        )
    })?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        // The mode applies only to directories created here: an existing
        // one may be shared, so its permissions are not ours to change.
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent)?;
    }
    let dir = parent.map_or_else(
        || std::path::PathBuf::from("."),
        std::path::Path::to_path_buf,
    );
    // Write to a fresh temp file, then rename into place. `create_new`
    // (O_CREAT | O_EXCL) refuses to follow a pre-planted symlink.
    let file = {
        let mut last_err = None;
        let mut created = None;
        for _ in 0..16 {
            let candidate = temp_path(&dir);
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&candidate) {
                Ok(f) => {
                    created = Some((candidate, f));
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    last_err = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        match created {
            Some(pair) => pair,
            None => {
                return Err(last_err.unwrap_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "could not create temporary credentials file",
                    )
                }));
            }
        }
    };
    let tmp = file.0;
    let mut file = file.1;
    let write_result = (|| {
        file.write_all(token.expose_secret().as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()
    })();
    if let Err(err) = write_result {
        drop(std::fs::remove_file(&tmp));
        return Err(err);
    }
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, &path) {
        drop(std::fs::remove_file(&tmp));
        return Err(err);
    }
    // Ensure the destination never carries looser permissions than `0600`
    // (e.g. an unusual umask cannot widen the temp file's mode, and the
    // rename target is exactly the file we created).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Loads the stored token. `Ok(None)` means none is stored; a file that
/// exists but cannot be read is an error.
pub(crate) fn load() -> std::io::Result<Option<SecretString>> {
    let Some(path) = credentials_path() else {
        return Ok(None);
    };
    let content = match std::fs::read_to_string(&path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(std::io::Error::new(
                err.kind(),
                format!("{}: {err}", path.display()),
            ));
        }
    };
    let token = content.trim();
    Ok((!token.is_empty()).then(|| SecretString::from(token.to_owned())))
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
