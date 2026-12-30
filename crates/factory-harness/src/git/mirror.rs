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
use factory_core::ids::CommitSha;
use sha2::{Digest as _, Sha256};
use std::fs::{File, TryLockError};
use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;
use uuid::Uuid;

const LOCK_RETRY: Duration = Duration::from_millis(100);

/// Where one tenant's mirrors live.
#[derive(Debug, Clone, Copy)]
pub struct MirrorSource<'a> {
    pub root: &'a Path,
    pub tenant: Uuid,
    /// Largest total size of this tenant's mirrors. Once the tenant's
    /// mirrors exceed it, the least recently used unlocked ones are
    /// evicted. `0` disables eviction.
    pub max_total_bytes: u64,
    /// Largest total size of all tenants' mirrors on this worker. Once
    /// exceeded, the least recently used unlocked mirrors are evicted
    /// across every tenant directory, whichever tenant triggered the
    /// sweep. `0` disables the worker-wide limit.
    pub max_total_bytes_all_tenants: u64,
    /// Mirrors not used for longer than this are evicted regardless of
    /// size totals, so mirrors of deleted or idle tenants cannot pin
    /// disk forever. `Duration::MAX` (or `0`) disables the age limit.
    pub mirror_max_age: Duration,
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

/// Runs `work` on the blocking pool: mirror trees can be several GiB, so a
/// synchronous delete or scan must never stall a Tokio worker thread.
async fn blocking<T, F>(work: F) -> Result<T, HarnessError>
where
    T: Send + 'static,
    F: FnOnce() -> io::Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| ws_err(format!("git mirror task panicked: {e}"), true))?
        .map_err(|e| io_err(&e))
}

/// Removes `path` while holding the mirror lock, with the lock moved into
/// the blocking closure. If the caller is cancelled while the (possibly
/// multi-GiB) delete runs on the blocking pool, the cloned lock handle
/// keeps the mirror locked until the delete finishes instead of being
/// released with the dropped future.
async fn remove_tree_locked_async(path: PathBuf, lock: &File) -> Result<(), HarnessError> {
    let lock_clone = lock.try_clone().map_err(|e| io_err(&e))?;
    blocking(move || {
        let _held = lock_clone;
        remove_tree(&path)
    })
    .await
}

async fn ensure_dir_async(path: PathBuf) -> Result<(), HarnessError> {
    blocking(move || {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
    })
    .await
}

async fn write_marker_async(path: PathBuf) -> Result<(), HarnessError> {
    blocking(move || std::fs::write(&path, [])).await
}

async fn clear_marker_async(path: PathBuf, warn_on_fail: bool) -> Result<(), HarnessError> {
    let result = blocking(move || std::fs::remove_file(&path)).await;
    if let Err(error) = &result
        && warn_on_fail
    {
        // The kept mirror is still usable; a leftover marker only
        // costs a recreate on the next refresh. Keep the real error.
        tracing::warn!(%error, "cannot clear mirror dirty marker after failed refresh");
        return Ok(());
    }
    result
}

async fn path_exists_async(path: PathBuf) -> bool {
    blocking(move || Ok::<_, io::Error>(path.exists()))
        .await
        .unwrap_or(false)
}

async fn mirror_format_async(path: PathBuf) -> ObjectFormat {
    blocking(move || Ok::<_, io::Error>(ObjectFormat::of_mirror(&path)))
        .await
        .unwrap_or(ObjectFormat::Sha1)
}

/// Last use of a mirror, for eviction order: its lock file's mtime (touched
/// on every refresh), falling back to the mirror dir, then the epoch.
fn last_used(mirror: &Path) -> SystemTime {
    let lock = mirror.with_extension("lock");
    lock.metadata()
        .or_else(|_| mirror.metadata())
        .and_then(|m| m.modified())
        .unwrap_or(UNIX_EPOCH)
}

/// Acquires the mirror's lock without blocking, returning the held file.
/// `None` means the mirror is in use (or its lock cannot be opened) and
/// must be kept. The returned file must be held for as long as the mirror
/// is touched: dropping it releases the lock, so callers keep it alive
/// across the whole delete.
fn try_lock_held(mirror: &Path) -> Option<File> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(mirror.with_extension("lock"))
        .ok()?;
    match file.try_lock() {
        Ok(()) => Some(file),
        Err(_) => None,
    }
}

struct MirrorEntry {
    tenant_dir: PathBuf,
    path: PathBuf,
    last_used: SystemTime,
    size: u64,
}

/// Removes least recently used unlocked mirrors across **all** tenant
/// directories under `root` until the per-tenant total is within
/// `max_total_bytes`, the worker-wide total is within
/// `max_total_bytes_all_tenants`, and no mirror is older than
/// `mirror_max_age`. Best effort: failures are logged, never propagated,
/// and a locked mirror is always kept. Eviction holds the mirror's lock
/// (inside this blocking closure, so cancellation cannot release it
/// mid-delete) and writes the dirty marker before deleting, so a kill
/// mid-eviction leaves a marker that makes the next refresh recreate
/// the mirror instead of reusing a half-deleted tree. Empty tenant
/// directories left behind are removed.
fn evict_excess(
    root: &Path,
    max_total_bytes: u64,
    max_total_bytes_all_tenants: u64,
    mirror_max_age: Duration,
) {
    let Ok(tenant_entries) = std::fs::read_dir(root) else {
        return;
    };
    let mut mirrors: Vec<MirrorEntry> = Vec::new();
    let mut tenant_dirs: Vec<PathBuf> = Vec::new();
    let mut total_all: u64 = 0;
    let mut totals: Vec<(PathBuf, u64)> = Vec::new();
    for tenant_entry in tenant_entries.flatten() {
        let tenant_dir = tenant_entry.path();
        if !tenant_dir.is_dir() {
            continue;
        }
        tenant_dirs.push(tenant_dir.clone());
        let Ok(entries) = std::fs::read_dir(&tenant_dir) else {
            continue;
        };
        let mut tenant_total: u64 = 0;
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let size = dir_size_capped(&path, u64::MAX, u64::MAX).unwrap_or(0);
            tenant_total = tenant_total.saturating_add(size);
            total_all = total_all.saturating_add(size);
            mirrors.push(MirrorEntry {
                tenant_dir: tenant_dir.clone(),
                last_used: last_used(&path),
                path,
                size,
            });
        }
        totals.push((tenant_dir, tenant_total));
    }
    let now = SystemTime::now();
    let age_limited = !mirror_max_age.is_zero() && mirror_max_age != Duration::MAX;
    let is_stale = |entry: &MirrorEntry| {
        age_limited
            && now
                .duration_since(entry.last_used)
                .is_ok_and(|age| age > mirror_max_age)
    };
    let over_limits = |total_all: u64, totals: &[(PathBuf, u64)]| {
        (max_total_bytes_all_tenants != 0 && total_all > max_total_bytes_all_tenants)
            || (max_total_bytes != 0 && totals.iter().any(|(_, total)| *total > max_total_bytes))
    };
    if !over_limits(total_all, &totals) && !mirrors.iter().any(&is_stale) {
        return;
    }
    mirrors.sort_by(|a, b| {
        a.last_used
            .cmp(&b.last_used)
            .then_with(|| a.path.cmp(&b.path))
    });
    for entry in mirrors {
        if !over_limits(total_all, &totals) && !is_stale(&entry) {
            break;
        }
        let Some(lock) = try_lock_held(&entry.path) else {
            continue;
        };
        let dirty = entry.path.with_extension("dirty");
        drop(std::fs::write(&dirty, []));
        if let Err(error) = remove_tree(&entry.path) {
            tracing::warn!(%error, mirror = %entry.path.display(), "cannot evict excess mirror");
            continue;
        }
        drop(std::fs::remove_file(&dirty));
        total_all = total_all.saturating_sub(entry.size);
        if let Some((_, total)) = totals.iter_mut().find(|(dir, _)| *dir == entry.tenant_dir) {
            *total = total.saturating_sub(entry.size);
        }
        drop(lock);
    }
    for tenant_dir in tenant_dirs {
        if std::fs::read_dir(&tenant_dir).is_ok_and(|mut entries| entries.next().is_none()) {
            drop(std::fs::remove_dir(&tenant_dir));
        }
    }
}

async fn evict_excess_async(
    root: PathBuf,
    max_total_bytes: u64,
    max_total_bytes_all_tenants: u64,
    mirror_max_age: Duration,
) {
    drop(
        blocking(move || {
            evict_excess(
                &root,
                max_total_bytes,
                max_total_bytes_all_tenants,
                mirror_max_age,
            );
            Ok::<_, io::Error>(())
        })
        .await,
    );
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

/// Git object format of the repository being mirrored. A bare mirror's
/// format is fixed at `git init` time and cannot change afterwards, so a
/// mirror created for the wrong format must be recreated, not reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ObjectFormat {
    Sha1,
    Sha256,
}

impl ObjectFormat {
    /// The format the requested commit requires: 64 hex chars is SHA-256,
    /// 40 is SHA-1 (`CommitSha` admits exactly these two lengths).
    pub(super) fn for_commit(commit: &CommitSha) -> Self {
        if commit.as_str().len() == 64 {
            Self::Sha256
        } else {
            Self::Sha1
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    /// The format of an existing mirror, read from its config. Git records
    /// `objectformat = sha256` there for SHA-256 repositories and omits the
    /// key (the default) for SHA-1. An unreadable config means a broken
    /// mirror, which the caller recreates.
    fn of_mirror(path: &Path) -> Self {
        let sha256 = std::fs::read_to_string(path.join("config")).is_ok_and(|config| {
            config
                .lines()
                .any(|line| line.trim().eq_ignore_ascii_case("objectformat = sha256"))
        });
        if sha256 { Self::Sha256 } else { Self::Sha1 }
    }
}

/// Whether a failed refresh must discard the mirror: only the size limit
/// (the mirror grew past `max_bytes`) or reported corruption make the
/// stored objects unusable. Every other failure - DNS, refusal, rejected
/// credentials, a vanished source - leaves the last good state in place,
/// so the mirror is kept and the next attempt resumes from it.
fn discard_mirror(error: &HarnessError) -> bool {
    let message = error.to_string().to_ascii_lowercase();
    message.contains("exceeds the checkout limit")
        || message.contains("corrupt")
        || message.contains("bad object")
        || message.contains("invalid object")
        // A mirror missing its object store (e.g. a kill mid-eviction or
        // mid-fetch left `HEAD` without `objects/`) is not a git
        // repository to git; keeping it fails every later checkout.
        || message.contains("not a git repository")
}

pub(super) async fn refresh(
    source: MirrorSource<'_>,
    remote: &Remote<'_>,
    max_bytes: u64,
    format: ObjectFormat,
) -> Result<Mirror, HarnessError> {
    let tenant_dir = source.root.join(source.tenant.to_string());
    ensure_dir_async(tenant_dir.clone()).await?;
    let name = hex::encode(Sha256::digest(remote.url().as_bytes()));
    let path = tenant_dir.join(format!("{name}.git"));
    let lock = lock_exclusive(&path.with_extension("lock")).await?;
    // Touch the lock file so eviction can order mirrors by last use.
    drop(
        blocking({
            let lock_file = lock.try_clone();
            move || {
                if let Ok(file) = lock_file {
                    drop(file.set_modified(SystemTime::now()));
                }
                Ok::<_, io::Error>(())
            }
        })
        .await,
    );

    // The marker outlives an update that failed or was killed, which may
    // have left git lock files or partial packs: start over then.
    let dirty = path.with_extension("dirty");
    if path_exists_async(dirty.clone()).await {
        remove_tree_locked_async(path.clone(), &lock).await?;
    }
    // A mirror with `HEAD` but no `objects/` is a half-deleted tree (a
    // kill mid-eviction or mid-fetch, with no marker left behind): git
    // reports it as "not a git repository" and every checkout fails.
    // Recreate it up front so this checkout recovers in one attempt.
    if path_exists_async(path.join("HEAD")).await && !path_exists_async(path.join("objects")).await
    {
        remove_tree_locked_async(path.clone(), &lock).await?;
    }
    // A mirror's object format is fixed at creation: one made for the
    // other algorithm cannot fetch this repository at all, so recreate it.
    if path_exists_async(path.join("HEAD")).await
        && mirror_format_async(path.clone()).await != format
    {
        remove_tree_locked_async(path.clone(), &lock).await?;
    }
    write_marker_async(dirty.clone()).await?;
    let path_arg = path.to_string_lossy();
    if !path_exists_async(path.join("HEAD")).await {
        let init_format = format!("--object-format={}", format.as_str());
        run_git(
            None,
            &["init", "--quiet", "--bare", &init_format, "--", &path_arg],
        )
        .await?;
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
        if discard_mirror(&error) {
            remove_tree_locked_async(path.clone(), &lock).await?;
        } else {
            clear_marker_async(dirty.clone(), true).await?;
        }
        return Err(error);
    }
    clear_marker_async(dirty.clone(), false).await?;
    evict_excess_async(
        source.root.to_path_buf(),
        source.max_total_bytes,
        source.max_total_bytes_all_tenants,
        source.mirror_max_age,
    )
    .await;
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
            max_total_bytes: u64::MAX,
            max_total_bytes_all_tenants: u64::MAX,
            mirror_max_age: Duration::MAX,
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

    #[tokio::test]
    async fn sha256_repository_checks_out_through_mirror() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let mirrors = tmp.path().join("mirrors");
        std::fs::create_dir(&src).unwrap();
        git(&src, &["init", "--quiet", "--object-format=sha256"]);
        std::fs::write(src.join("file"), "sha256").unwrap();
        git(&src, &["add", "file"]);
        git(&src, &["commit", "--quiet", "-m", "one"]);
        let sha = CommitSha::parse(&git(&src, &["rev-parse", "HEAD"])).unwrap();
        assert_eq!(sha.as_str().len(), 64);
        let policy = CheckoutPolicy {
            deadline: Instant::now() + Duration::from_secs(60),
            max_bytes: 1 << 20,
            mirror: Some(MirrorSource {
                root: &mirrors,
                tenant: uuid::Uuid::new_v4(),
                max_total_bytes: u64::MAX,
                max_total_bytes_all_tenants: u64::MAX,
                mirror_max_age: Duration::MAX,
            }),
        };
        let dest = tmp.path().join("ws");
        checkout_revision(
            src.to_str().unwrap(),
            &sha,
            None,
            &dest,
            None,
            &RemoteGuard::default(),
            &policy,
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(dest.join("file")).unwrap(),
            "sha256"
        );
    }

    #[tokio::test]
    async fn failed_refresh_keeps_the_mirror() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let mirrors = tmp.path().join("mirrors");
        std::fs::create_dir(&src).unwrap();
        git(&src, &["init", "--quiet"]);
        std::fs::write(src.join("file"), "one").unwrap();
        git(&src, &["add", "file"]);
        git(&src, &["commit", "--quiet", "-m", "one"]);
        let sha = CommitSha::parse(&git(&src, &["rev-parse", "HEAD"])).unwrap();
        let source = MirrorSource {
            root: &mirrors,
            tenant: uuid::Uuid::new_v4(),
            max_total_bytes: u64::MAX,
            max_total_bytes_all_tenants: u64::MAX,
            mirror_max_age: Duration::MAX,
        };
        let policy = CheckoutPolicy {
            deadline: Instant::now() + Duration::from_secs(60),
            max_bytes: 1 << 20,
            mirror: Some(source),
        };
        let url = src.to_str().unwrap();
        checkout_revision(
            url,
            &sha,
            None,
            &tmp.path().join("ok"),
            None,
            &RemoteGuard::default(),
            &policy,
        )
        .await
        .unwrap();
        // A vanished source fails the next fetch; the mirror must survive
        // so the following attempt does not re-download everything.
        std::fs::remove_dir_all(&src).unwrap();
        checkout_revision(
            url,
            &sha,
            None,
            &tmp.path().join("gone"),
            None,
            &RemoteGuard::default(),
            &policy,
        )
        .await
        .unwrap_err();
        let kept = std::fs::read_dir(mirrors.join(source.tenant.to_string()))
            .unwrap()
            .filter(|entry| entry.as_ref().unwrap().path().is_dir())
            .count();
        assert_eq!(kept, 1);
    }

    fn make_mirror(dir: &Path, name: &str, ago_secs: u64) {
        use std::time::SystemTime;
        let mirror = dir.join(format!("{name}.git"));
        std::fs::create_dir_all(&mirror).unwrap();
        std::fs::write(mirror.join("blob"), vec![0u8; 4096]).unwrap();
        let when = SystemTime::now() - Duration::from_secs(ago_secs);
        std::fs::File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(format!("{name}.lock")))
            .unwrap()
            .set_modified(when)
            .unwrap();
    }

    #[test]
    fn eviction_removes_lru_unlocked_mirrors_and_keeps_locked() {
        use crate::bwrap::quota::dir_size_capped;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("mirrors");
        let tenant_dir = root.join("tenant");
        // Three mirrors of equal size; `a` is least recently used.
        for (name, ago) in [("a", 3600), ("b", 1800), ("c", 0)] {
            make_mirror(&tenant_dir, name, ago);
        }
        // `c` is in use: its lock is held, so eviction must keep it.
        let held = std::fs::File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(tenant_dir.join("c.lock"))
            .unwrap();
        held.try_lock().unwrap();
        let one = dir_size_capped(&tenant_dir.join("a.git"), u64::MAX, u64::MAX).unwrap();
        super::evict_excess(&root, one, u64::MAX, Duration::MAX);
        assert!(!tenant_dir.join("a.git").exists());
        assert!(!tenant_dir.join("b.git").exists());
        assert!(tenant_dir.join("c.git").exists());
    }

    #[test]
    fn eviction_evicts_oldest_mirror_across_tenants_whichever_tenant_refreshes() {
        use crate::bwrap::quota::dir_size_capped;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("mirrors");
        let tenant_a = root.join("tenant-a");
        let tenant_b = root.join("tenant-b");
        // The oldest mirror belongs to tenant A; tenant B's mirror is new.
        make_mirror(&tenant_a, "old", 3600);
        make_mirror(&tenant_b, "new", 0);
        let one = dir_size_capped(&tenant_a.join("old.git"), u64::MAX, u64::MAX).unwrap();
        // Neither tenant is over its own limit (one mirror each), but the
        // worker-wide total of two mirrors exceeds a one-mirror budget.
        // The sweep is triggered by a refresh of either tenant and must
        // evict the oldest mirror overall.
        super::evict_excess(&root, u64::MAX, one, Duration::MAX);
        assert!(!tenant_a.join("old.git").exists());
        assert!(tenant_b.join("new.git").exists());
    }

    #[test]
    fn eviction_removes_mirrors_older_than_max_age() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("mirrors");
        let tenant_dir = root.join("tenant");
        make_mirror(&tenant_dir, "stale", 7200);
        make_mirror(&tenant_dir, "fresh", 0);
        super::evict_excess(&root, u64::MAX, u64::MAX, Duration::from_secs(3600));
        assert!(!tenant_dir.join("stale.git").exists());
        assert!(tenant_dir.join("fresh.git").exists());
    }

    #[tokio::test]
    async fn checkout_recovers_mirror_with_head_but_no_objects() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let mirrors = tmp.path().join("mirrors");
        std::fs::create_dir(&src).unwrap();
        git(&src, &["init", "--quiet"]);
        std::fs::write(src.join("file"), "one").unwrap();
        git(&src, &["add", "file"]);
        git(&src, &["commit", "--quiet", "-m", "one"]);
        let sha = CommitSha::parse(&git(&src, &["rev-parse", "HEAD"])).unwrap();
        let source = MirrorSource {
            root: &mirrors,
            tenant: uuid::Uuid::new_v4(),
            max_total_bytes: u64::MAX,
            max_total_bytes_all_tenants: u64::MAX,
            mirror_max_age: Duration::MAX,
        };
        let policy = CheckoutPolicy {
            deadline: Instant::now() + Duration::from_secs(60),
            max_bytes: 1 << 20,
            mirror: Some(source),
        };
        let url = src.to_str().unwrap();
        checkout_revision(
            url,
            &sha,
            None,
            &tmp.path().join("ok"),
            None,
            &RemoteGuard::default(),
            &policy,
        )
        .await
        .unwrap();
        // Simulate a kill mid-eviction: HEAD remains, objects/ is gone,
        // and no dirty marker was left behind.
        let tenant_dir = mirrors.join(source.tenant.to_string());
        let mirror = std::fs::read_dir(&tenant_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| path.is_dir())
            .unwrap();
        assert!(mirror.join("HEAD").exists());
        std::fs::remove_dir_all(mirror.join("objects")).unwrap();
        assert!(!mirror.with_extension("dirty").exists());
        // The very next checkout must recover instead of failing with
        // "not a git repository" forever.
        let dest = tmp.path().join("recovered").join("ws");
        checkout_revision(
            url,
            &sha,
            None,
            &dest,
            None,
            &RemoteGuard::default(),
            &policy,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read_to_string(dest.join("file")).unwrap(), "one");
    }

    #[test]
    fn discard_mirror_matches_not_a_git_repository() {
        assert!(super::discard_mirror(&super::ws_err(
            "fatal: not a git repository: '/x/y.git'",
            false
        )));
        assert!(!super::discard_mirror(&super::ws_err(
            "fatal: unable to connect to host",
            false
        )));
    }
}
