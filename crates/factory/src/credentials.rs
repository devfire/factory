//! CLI session-token storage: `~/.config/factory/credentials` (`0600`),
//! written by `factory login` (device flow), read by every API command.
//! Tokens are stored per API origin — a JSON object mapping the resolved
//! API base URL to its token — so one server session is never sent to, or
//! overwritten by a login against, another.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use secrecy::{ExposeSecret, SecretString};

/// Stored session tokens keyed by normalized API origin.
type Entries = BTreeMap<String, String>;

/// A supplied API URL as an origin key: surrounding whitespace and a
/// trailing slash are not part of the identity.
fn normalize_origin(api_url: &str) -> String {
    api_url.trim().trim_end_matches('/').to_owned()
}

/// Sibling lock file serializing read-modify-write cycles, so parallel CLI
/// processes cannot drop each other's sessions. `flock` is released when
/// the lock file is closed, so holding it for the cycle is enough.
fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

/// Creates the missing parent directories of `path` with mode `0700` on
/// unix; an existing directory keeps its mode (it may be shared, so its
/// permissions are not ours to change).
fn ensure_parent_dir(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent)?;
    }
    Ok(())
}

fn with_lock<T>(path: &Path, update: impl FnOnce() -> std::io::Result<T>) -> std::io::Result<T> {
    ensure_parent_dir(path)?;
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock_file = options.open(lock_path(path))?;
    let _locked = nix::fcntl::Flock::lock(lock_file, nix::fcntl::FlockArg::LockExclusive)
        .map_err(|(_, err)| std::io::Error::other(format!("flock: {err}")))?;
    update()
}

/// Reads stored per-origin tokens. `Ok` empty means none is stored — a
/// missing file, or a legacy single-token file that has no per-origin
/// entries; a file that exists but cannot be read is an error.
fn read_entries(path: &Path) -> std::io::Result<Entries> {
    let content = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Entries::new());
        }
        Err(err) => {
            return Err(std::io::Error::new(
                err.kind(),
                format!("{}: {err}", path.display()),
            ));
        }
    };
    Ok(serde_json::from_str(&content).unwrap_or_default())
}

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

/// Persists the CLI session token for `api_url` atomically with `0600`
/// permissions (see [`write_entries`]), keeping any other origin session.
pub(crate) fn save(token: &SecretString, api_url: &str) -> std::io::Result<()> {
    let path = credentials_path().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no home directory for credentials file",
        )
    })?;
    save_at(&path, token, api_url)
}

/// Atomically persists `entries` at `path` with `0600` permissions:
/// create missing parent dirs as `0700` (existing ones keep their mode),
/// write to an `O_CREAT | O_EXCL` temp file in the same directory,
/// `fsync`, then `rename` over the destination. A pre-existing
/// credentials file with loose permissions is therefore replaced by a
/// `0600` one instead of keeping its mode.
fn write_entries(path: &Path, entries: &Entries) -> std::io::Result<()> {
    let bytes = serde_json::to_string(entries)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    ensure_parent_dir(path)?;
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
        file.write_all(bytes.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()
    })();
    if let Err(err) = write_result {
        drop(std::fs::remove_file(&tmp));
        return Err(err);
    }
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, path) {
        drop(std::fs::remove_file(&tmp));
        return Err(err);
    }
    // Ensure the destination never carries looser permissions than `0600`
    // (e.g. an unusual umask cannot widen the temp file mode, and the
    // rename target is exactly the file we created).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn save_at(path: &Path, token: &SecretString, api_url: &str) -> std::io::Result<()> {
    with_lock(path, || {
        let mut entries = read_entries(path)?;
        entries.insert(normalize_origin(api_url), token.expose_secret().to_owned());
        write_entries(path, &entries)
    })
}

/// Loads the stored token for `api_url`. `Ok(None)` means no session was
/// stored for that origin; a file that exists but cannot be read is an error.
pub(crate) fn load(api_url: &str) -> std::io::Result<Option<SecretString>> {
    let Some(path) = credentials_path() else {
        return Ok(None);
    };
    load_at(&path, api_url)
}

fn load_at(path: &Path, api_url: &str) -> std::io::Result<Option<SecretString>> {
    let stored = read_entries(path)?
        .get(&normalize_origin(api_url))
        .filter(|t| !t.is_empty())
        .cloned();
    Ok(stored.map(SecretString::from))
}

/// Deletes the stored session for `api_url` (logout); other origins
/// sessions are kept. Missing file or absent session is not an error.
pub(crate) fn clear(api_url: &str) -> std::io::Result<()> {
    let Some(path) = credentials_path() else {
        return Ok(());
    };
    clear_at(&path, api_url)
}

fn clear_at(path: &Path, api_url: &str) -> std::io::Result<()> {
    with_lock(path, || {
        let mut entries = read_entries(path)?;
        if entries.remove(&normalize_origin(api_url)).is_none() {
            return Ok(());
        }
        if entries.is_empty() {
            return match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err),
            };
        }
        write_entries(path, &entries)
    })
}

#[cfg(test)]
mod tests {
    use super::{clear_at, load_at, normalize_origin, save_at};
    use secrecy::{ExposeSecret, SecretString};

    fn token_at(path: &std::path::Path, api_url: &str) -> Option<String> {
        load_at(path, api_url)
            .unwrap()
            .map(|t| t.expose_secret().to_owned())
    }

    #[test]
    fn a_session_is_never_returned_for_a_different_origin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials");
        save_at(
            &path,
            &SecretString::from("token-a".to_owned()),
            "http://a.example:8080",
        )
        .unwrap();
        save_at(
            &path,
            &SecretString::from("token-b".to_owned()),
            "http://b.example:8080",
        )
        .unwrap();
        assert_eq!(
            token_at(&path, "http://a.example:8080"),
            Some("token-a".to_owned())
        );
        assert_eq!(
            token_at(&path, "http://b.example:8080"),
            Some("token-b".to_owned())
        );
        assert_eq!(token_at(&path, "http://c.example:8080"), None);
        clear_at(&path, "http://a.example:8080").unwrap();
        assert_eq!(token_at(&path, "http://a.example:8080"), None);
        assert_eq!(
            token_at(&path, "http://b.example:8080"),
            Some("token-b".to_owned())
        );
    }

    #[test]
    fn url_spelling_does_not_change_the_origin() {
        assert_eq!(
            normalize_origin(" http://x.example:8080/ "),
            "http://x.example:8080"
        );
    }

    #[test]
    fn parallel_writers_keep_each_others_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials");
        std::thread::scope(|scope| {
            for i in 0..8 {
                let path = &path;
                scope.spawn(move || {
                    save_at(
                        path,
                        &SecretString::from(format!("token-{i}")),
                        &format!("http://host-{i}.example:8080"),
                    )
                    .unwrap();
                });
            }
        });
        for i in 0..8 {
            assert_eq!(
                token_at(&path, &format!("http://host-{i}.example:8080")),
                Some(format!("token-{i}"))
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn missing_parent_dir_and_lock_file_get_private_modes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a").join("b");
        let path = nested.join("credentials");
        save_at(
            &path,
            &SecretString::from("token".to_owned()),
            "http://a.example:8080",
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let lock = super::lock_path(&path);
        assert_eq!(
            std::fs::metadata(&lock).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
