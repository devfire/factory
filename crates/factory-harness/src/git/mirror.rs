//! Host-only repository mirrors and checkout size bounds (issue #134).
//!
//! Each `(tenant, repo_url)` pair has its own bare mirror. It is never bound
//! into a sandbox, and it is fetched with the run's own credential before
//! every use, so a cached copy cannot outlive the right to read it. A task
//! gets a private clone, hard-linking objects where the filesystem allows.

use super::transport::run_git_retrying;
use super::{Remote, run_git, ws_err};
use crate::bwrap::quota::{dir_size_capped, next_check_delay};
use factory_core::error::HarnessError;
use sha2::{Digest as _, Sha256};
use std::fs::{File, TryLockError};
use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::Instant;
use uuid::Uuid;

const LOCK_RETRY: Duration = Duration::from_millis(100);

/// Where one tenant's mirrors live.
#[derive(Debug, Clone, Copy)]
pub struct MirrorSource<'a> {
    pub root: &'a Path,
    pub tenant: Uuid,
}

/// What bounds one checkout, and where its objects come from.
#[derive(Debug, Clone, Copy)]
pub struct CheckoutPolicy<'a> {
    /// The task deadline; it bounds every git command of the checkout.
    pub deadline: Instant,
    /// Largest size of the mirror, the private git dir and the worktree,
    /// each measured on its own.
    pub max_bytes: u64,
    /// `None` clones from the remote every time.
    pub mirror: Option<MirrorSource<'a>>,
}

#[cfg(test)]
impl CheckoutPolicy<'_> {
    pub(super) fn unbounded() -> Self {
        Self {
            deadline: Instant::now() + Duration::from_secs(600),
            max_bytes: u64::MAX,
            mirror: None,
        }
    }
}

/// An up-to-date mirror, locked against other tasks and workers until drop.
pub(super) struct Mirror {
    pub(super) path: PathBuf,
    _lock: File,
}

fn io_err(error: &io::Error) -> HarnessError {
    ws_err(format!("git mirror is unusable: {error}"), true)
}

fn remove_tree(path: &Path) -> io::Result<()> {
    match std::fs::remove_dir_all(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        Ok(()) | Err(_) => Ok(()),
    }
}

async fn lock_exclusive(path: &Path) -> Result<File, HarnessError> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .map_err(|e| io_err(&e))?;
    // Polled so that dropping this future (cancel, deadline) stops waiting.
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => tokio::time::sleep(LOCK_RETRY).await,
            Err(TryLockError::Error(error)) => return Err(io_err(&error)),
        }
    }
}

/// Creates or updates the mirror of `remote`.
///
/// # Errors
///
/// The remote refuses the fetch, the mirror exceeds `max_bytes`, or the
/// mirror directory cannot be used.
pub(super) async fn refresh(
    source: MirrorSource<'_>,
    remote: &Remote<'_>,
    max_bytes: u64,
) -> Result<Mirror, HarnessError> {
    let tenant_dir = source.root.join(source.tenant.to_string());
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&tenant_dir)
        .map_err(|e| io_err(&e))?;
    let name = hex::encode(Sha256::digest(remote.url().as_bytes()));
    let path = tenant_dir.join(format!("{name}.git"));
    let lock = lock_exclusive(&path.with_extension("lock")).await?;

    // The marker outlives an update that failed or was killed, which may
    // have left git lock files or partial packs: start over then.
    let dirty = path.with_extension("dirty");
    if dirty.exists() {
        remove_tree(&path).map_err(|e| io_err(&e))?;
    }
    std::fs::write(&dirty, []).map_err(|e| io_err(&e))?;
    let path_arg = path.to_string_lossy();
    if !path.join("HEAD").exists() {
        run_git(None, &["init", "--quiet", "--bare", "--", &path_arg]).await?;
    }
    let git_dir = format!("--git-dir={path_arg}");
    let fetch = [
        git_dir.as_str(),
        // Housekeeping must finish while the lock is held.
        "-c",
        "gc.autoDetach=false",
        "-c",
        "maintenance.autoDetach=false",
        "fetch",
        "--quiet",
        "--prune",
        "--",
        remote.url(),
        "+refs/heads/*:refs/heads/*",
        "+refs/tags/*:refs/tags/*",
    ];
    let trees = [path.clone()];
    let fetched = capped(&trees, max_bytes, run_git_retrying(None, &fetch, remote)).await;
    if let Err(error) = fetched {
        remove_tree(&path).map_err(|e| io_err(&e))?;
        return Err(error);
    }
    std::fs::remove_file(&dirty).map_err(|e| io_err(&e))?;
    Ok(Mirror { path, _lock: lock })
}

async fn assert_within(trees: &[PathBuf], max_bytes: u64) -> Result<(), HarnessError> {
    let trees = trees.to_vec();
    let over = tokio::task::spawn_blocking(move || {
        for tree in &trees {
            if dir_size_capped(tree, max_bytes, u64::MAX)? > max_bytes {
                return Ok(true);
            }
        }
        Ok::<_, io::Error>(false)
    })
    .await
    .map_err(|e| ws_err(format!("failed to measure the checkout: {e}"), true))?
    .map_err(|e| ws_err(format!("failed to measure the checkout: {e}"), true))?;
    if over {
        return Err(ws_err(
            format!("repository exceeds the checkout limit of {max_bytes} bytes"),
            false,
        ));
    }
    Ok(())
}

/// Runs `work`, dropping it (which kills its git child) once any of `trees`
/// grows past `max_bytes`.
pub(super) async fn capped<T>(
    trees: &[PathBuf],
    max_bytes: u64,
    work: impl Future<Output = Result<T, HarnessError>>,
) -> Result<T, HarnessError> {
    tokio::pin!(work);
    let mut delay = next_check_delay(Duration::ZERO);
    loop {
        tokio::select! {
            result = &mut work => {
                let value = result?;
                assert_within(trees, max_bytes).await?;
                return Ok(value);
            }
            () = tokio::time::sleep(delay) => {
                let started = Instant::now();
                assert_within(trees, max_bytes).await?;
                delay = next_check_delay(started.elapsed());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CheckoutPolicy, MirrorSource};
    use crate::git::{RemoteGuard, checkout_revision};
    use factory_core::ids::CommitSha;
    use std::path::Path;
    use std::process::Command;
    use std::time::Duration;
    use tokio::time::Instant;

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    #[tokio::test]
    async fn mirror_is_updated_reused_and_capped() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let mirrors = tmp.path().join("mirrors");
        std::fs::create_dir(&src).unwrap();
        git(&src, &["init", "--quiet"]);
        let source = MirrorSource {
            root: &mirrors,
            tenant: uuid::Uuid::new_v4(),
        };
        let policy = CheckoutPolicy {
            deadline: Instant::now() + Duration::from_secs(60),
            max_bytes: 1 << 20,
            mirror: Some(source),
        };
        let url = src.to_str().unwrap();
        let guard = RemoteGuard::default();

        for content in ["one", "two"] {
            std::fs::write(src.join("file"), content).unwrap();
            git(&src, &["add", "file"]);
            git(&src, &["commit", "--quiet", "-m", content]);
            let sha = CommitSha::parse(&git(&src, &["rev-parse", "HEAD"])).unwrap();
            let dest = tmp.path().join(content).join("ws");
            checkout_revision(url, &sha, None, &dest, None, &guard, &policy)
                .await
                .unwrap();
            assert_eq!(std::fs::read_to_string(dest.join("file")).unwrap(), content);
        }
        let tenant_dir = mirrors.join(source.tenant.to_string());
        let kept = std::fs::read_dir(&tenant_dir)
            .unwrap()
            .filter(|entry| entry.as_ref().unwrap().path().is_dir())
            .count();
        assert_eq!(kept, 1);

        let sha = CommitSha::parse(&git(&src, &["rev-parse", "HEAD"])).unwrap();
        let dest = tmp.path().join("capped").join("ws");
        let tight = CheckoutPolicy {
            max_bytes: 16,
            ..policy
        };
        let error = checkout_revision(url, &sha, None, &dest, None, &guard, &tight)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("checkout limit"), "{error}");
    }
}
