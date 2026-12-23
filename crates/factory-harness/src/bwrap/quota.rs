//! Writable-disk quota measurement for the sandbox watchdog.

use super::SANDBOX_WRITABLE_QUOTA_BYTES;
use std::io;
use std::path::Path;

/// Host directories whose growth the writable-disk quota watchdog bounds
/// (`/workspace` above its checkout baseline, `/out` from empty).
pub(super) struct DiskQuotaDirs<'a> {
    pub(super) workspace_dir: &'a Path,
    pub(super) out_dir: &'a Path,
}

/// Whether `error` means the entry was removed, or its directory replaced by
/// a non-directory, while the walk was in progress. Builds and test suites do
/// this constantly, and a vanished entry occupies no disk.
fn vanished(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// Total size of regular files beneath `root`, stopping early once `cap` is
/// exceeded. Symlinks are never followed (their own size counts, not the
/// target's), so a sandbox-planted symlink cannot inflate or escape the
/// measurement. Entries that vanish mid-walk are skipped; any other error
/// counts as `cap + 1` (fail closed: an unmeasurable tree is treated as over
/// quota).
fn dir_size_capped(root: &Path, cap: u64) -> u64 {
    let unmeasurable = cap.saturating_add(1);
    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if vanished(&error) => continue,
            Err(_) => return unmeasurable,
        };
        for entry in entries {
            let measured = entry.and_then(|entry| {
                let path = entry.path();
                std::fs::symlink_metadata(&path).map(|metadata| (path, metadata))
            });
            let (path, metadata) = match measured {
                Ok(measured) => measured,
                Err(error) if vanished(&error) => continue,
                Err(_) => return unmeasurable,
            };
            if metadata.is_dir() {
                stack.push(path);
            } else if metadata.is_file() {
                total = total.saturating_add(metadata.len());
                if total > cap {
                    return total;
                }
            }
        }
    }
    total
}

/// Total size of the workspace tree before the run (full walk, no
/// cap: the checkout itself may exceed the quota). Measured on the
/// blocking pool: the walk is filesystem I/O.
pub(super) async fn workspace_size(workspace_dir: &Path) -> u64 {
    let workspace_dir = workspace_dir.to_path_buf();
    tokio::task::spawn_blocking(move || dir_size_capped(&workspace_dir, u64::MAX))
        .await
        .unwrap_or(0)
}

/// Whether `/workspace` grew past the writable quota above its
/// baseline, or `/out` exceeds the quota outright. Measured on the
/// blocking pool; the walk early-exits once the quota is exceeded.
pub(super) async fn over_disk_quota(
    workspace_dir: &Path,
    out_dir: &Path,
    workspace_baseline: u64,
) -> bool {
    let workspace_dir = workspace_dir.to_path_buf();
    let out_dir = out_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let workspace_cap = workspace_baseline.saturating_add(SANDBOX_WRITABLE_QUOTA_BYTES);
        dir_size_capped(&workspace_dir, workspace_cap) > workspace_cap
            || dir_size_capped(&out_dir, SANDBOX_WRITABLE_QUOTA_BYTES)
                > SANDBOX_WRITABLE_QUOTA_BYTES
    })
    .await
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::dir_size_capped;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn churn_stays_under_quota_but_oversized_tree_trips() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                // `slot` alternates between a populated directory and a file.
                while !done.load(Ordering::Relaxed) {
                    drop(std::fs::create_dir(&slot));
                    for i in 0..8 {
                        drop(std::fs::write(slot.join(i.to_string()), b"x"));
                    }
                    drop(std::fs::remove_dir_all(&slot));
                    drop(std::fs::write(&slot, b"x"));
                    drop(std::fs::remove_file(&slot));
                }
            });
            let tripped = (0..5000).any(|_| dir_size_capped(root.path(), 1024) > 1024);
            done.store(true, Ordering::Relaxed);
            assert!(!tripped);
        });
        std::fs::write(root.path().join("big"), [0; 2048])?;
        assert!(dir_size_capped(root.path(), 1024) > 1024);
        Ok(())
    }
}
