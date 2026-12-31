//! Per-task scratch directory layout, locking, cleanup, and leftover sweeping (#530).

use super::super::ws_err;
use factory_core::error::HarnessError;
use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};

/// Recognisable prefix of a task scratch directory in `TMPDIR`, so a
/// later worker can find and sweep leftovers from a killed worker (#530).
pub(in crate::bwrap) const SCRATCH_PREFIX: &str = "factory-scratch-";
/// Lock file held for the whole life of a scratch directory.
pub(in crate::bwrap) const SCRATCH_LOCK_FILE: &str = ".factory-scratch.lock";

/// One task's scratch tree: the root plus its workspace, input and output
/// dirs. Built once in `execute` and passed through, instead of recomputing
/// the root from `workspace_dir.parent()` at each use.
#[derive(Debug, Clone)]
pub(in crate::bwrap) struct ScratchLayout {
    pub(in crate::bwrap) root: PathBuf,
    pub(in crate::bwrap) workspace_dir: PathBuf,
    pub(in crate::bwrap) in_dir: PathBuf,
    pub(in crate::bwrap) out_dir: PathBuf,
}

impl ScratchLayout {
    pub(super) fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            workspace_dir: root.join("workspace"),
            in_dir: root.join("in"),
            out_dir: root.join("out"),
        }
    }
}

pub(super) fn create_scratch() -> Result<tempfile::TempDir, HarnessError> {
    tempfile::Builder::new()
        .prefix(SCRATCH_PREFIX)
        .tempdir()
        .map_err(|e| ws_err(format!("failed to create scratch dir: {e}"), true))
}

/// Locks a freshly created scratch dir. The directory is new, so the
/// lock cannot be contended; any failure is a workspace error.
pub(super) fn lock_scratch(path: &Path) -> Result<File, HarnessError> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path.join(SCRATCH_LOCK_FILE))
        .map_err(|e| ws_err(format!("failed to lock scratch dir: {e}"), true))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(error) => Err(ws_err(format!("failed to lock scratch dir: {error}"), true)),
    }
}

/// Removes scratch leftovers in `TMPDIR` from a previous worker that was
/// killed mid-task. A scratch dir whose lock is held by a live worker is
/// kept; every other `factory-scratch-*` dir is deleted while holding
/// its lock. Best effort: failures are logged, never propagated.
pub fn sweep_scratch_leftovers() {
    sweep_scratch_leftovers_in(&std::env::temp_dir());
}

pub(super) fn sweep_scratch_leftovers_in(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir()
            || !entry
                .file_name()
                .to_string_lossy()
                .starts_with(SCRATCH_PREFIX)
        {
            continue;
        }
        let lock = match File::options()
            .truncate(false)
            .write(true)
            .open(path.join(SCRATCH_LOCK_FILE))
        {
            Ok(file) => match file.try_lock() {
                Ok(()) => Some(file),
                Err(TryLockError::WouldBlock) => continue,
                Err(TryLockError::Error(error)) => {
                    tracing::warn!(%error, path = %path.display(), "cannot lock scratch dir for sweep");
                    continue;
                }
            },
            // No lock file: no live worker created one, so this is a
            // leftover (or a dir abandoned before its lock was created).
            Err(_) => None,
        };
        // `_lock` is held across the delete.
        let _lock = lock;
        if let Err(error) = remove_tree_best_effort(&path) {
            tracing::warn!(%error, path = %path.display(), "cannot sweep leftover scratch dir");
        }
    }
}

/// Delete a scratch dir, retrying once after making read-only dirs
/// writable. A sandbox can leave directories without the write bit
/// (e.g. Go's module cache), which a non-root worker cannot delete;
/// `TempDir::drop` ignores that failure and silently leaks the tree
/// until the disk fills. Log what still cannot be removed.
pub(super) fn close_scratch(scratch: tempfile::TempDir) {
    let path = scratch.path().to_path_buf();
    if scratch.close().is_err()
        && let Err(error) = remove_tree_best_effort(&path)
    {
        tracing::warn!(path = %path.display(), %error, "failed to remove scratch dir");
    }
}

fn remove_tree_best_effort(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => {
            make_dirs_writable(path);
            match std::fs::remove_dir_all(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            }
        }
    }
}

/// Add `u+rwx` to every real directory under `root`, never following
/// symlinks (so a symlink cannot redirect the chmod outside scratch).
/// Best-effort: a chmod that fails here surfaces as a logged failure
/// from the caller's `remove_dir_all` retry.
fn make_dirs_writable(root: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(metadata) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            continue;
        }
        let mode = metadata.permissions().mode();
        if mode & 0o700 != 0o700 {
            drop(std::fs::set_permissions(
                &dir,
                std::fs::Permissions::from_mode(mode | 0o700),
            ));
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            stack.extend(entries.flatten().map(|entry| entry.path()));
        }
    }
}
