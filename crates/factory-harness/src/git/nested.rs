//! Publish guard against nested repositories (issue #111). Host git starts a
//! child git inside a populated gitlink, which reads that directory's
//! sandbox-written config and escapes the pinned `GIT_DIR` isolation.

use super::ws_err;
use factory_core::error::HarnessError;
use std::path::{Path, PathBuf};

/// Fails closed if any `.git` entry exists below the worktree root, or if
/// the tree cannot be fully scanned. The root `.git` is exempt: host git
/// never reads it. Must run only after the sandbox has exited.
pub(super) async fn assert_no_nested_repository(worktree: &Path) -> Result<(), HarnessError> {
    let root = worktree.to_path_buf();
    let found = tokio::task::spawn_blocking(move || find_nested_git(&root))
        .await
        .map_err(|e| ws_err(format!("worktree scan failed: {e}"), false))?
        .map_err(|e| ws_err(format!("worktree scan failed: {e}"), false))?;
    match found {
        Some(path) => Err(ws_err(
            format!(
                "refusing to publish: nested git repository at {}",
                path.display()
            ),
            false,
        )),
        None => Ok(()),
    }
}

/// Returns the first nested `.git` entry, relative to `root`. Symlinked
/// directories are not followed; git records them as links.
fn find_nested_git(root: &Path) -> std::io::Result<Option<PathBuf>> {
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_name() == ".git" {
                if dir != root {
                    let path = entry.path();
                    return Ok(Some(path.strip_prefix(root).unwrap_or(&path).to_path_buf()));
                }
            } else if entry.file_type()?.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    Ok(None)
}
