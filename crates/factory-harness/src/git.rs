use factory_core::error::HarnessError;
use std::path::Path;
use tokio::process::Command;

/// Clones `repo_url` into `dest` and checks out `commit_or_ref` (handling both commit SHAs and `refs/...`).
///
/// # Errors
///
/// Returns `HarnessError::WorkspaceFailed` if `repo_url` or `commit_or_ref`
/// starts with `-`, if `git` cannot be spawned, or if the clone, fetch, or
/// checkout command exits unsuccessfully.
pub async fn checkout_revision(
    repo_url: &str,
    commit_or_ref: &str,
    dest: &Path,
) -> Result<(), HarnessError> {
    if repo_url.starts_with('-') || commit_or_ref.starts_with('-') {
        return Err(HarnessError::WorkspaceFailed {
            message: "repo_url or commit_or_ref cannot start with '-'".to_owned(),
            retryable: false,
        });
    }

    run_git(
        None,
        &[
            "clone",
            "--quiet",
            "--",
            repo_url,
            &dest.to_string_lossy(),
        ],
    )
    .await?;

    if commit_or_ref.starts_with("refs/") {
        let refspec = format!("{commit_or_ref}:FETCH_HEAD");
        run_git(Some(dest), &["fetch", "--quiet", "origin", "--", &refspec]).await?;
        run_git(Some(dest), &["checkout", "--quiet", "--detach", "FETCH_HEAD"]).await?;
    } else {
        run_git(
            Some(dest),
            &["checkout", "--quiet", "--detach", commit_or_ref],
        )
        .await?;
    }

    Ok(())
}

/// Stages any remaining uncommitted changes (if present), commits them, and pushes `HEAD` to `target_ref`.
/// Returns the resulting commit SHA.
///
/// # Errors
///
/// Returns `HarnessError::WorkspaceFailed` if `target_ref` starts with `-`,
/// if `git` cannot be spawned, or if the status, add, commit, rev-parse, or
/// push command exits unsuccessfully.
pub async fn publish_revision(
    worktree: &Path,
    target_ref: &str,
    commit_message: &str,
) -> Result<String, HarnessError> {
    if target_ref.starts_with('-') {
        return Err(HarnessError::WorkspaceFailed {
            message: "target_ref cannot start with '-'".to_owned(),
            retryable: false,
        });
    }

    // Ensure git author identity exists for automated commits if the agent left dirty files.
    let status = run_git(Some(worktree), &["status", "--porcelain"]).await?;
    if !status.trim().is_empty() {
        run_git(Some(worktree), &["add", "-A"]).await?;
        run_git(
            Some(worktree),
            &[
                "-c",
                "user.name=Dark Software Factory",
                "-c",
                "user.email=factory@local",
                "commit",
                "--quiet",
                "-m",
                commit_message,
            ],
        )
        .await?;
    }

    let head_sha = run_git(Some(worktree), &["rev-parse", "HEAD"])
        .await?
        .trim()
        .to_owned();

    let push_spec = format!("HEAD:{target_ref}");
    run_git(Some(worktree), &["push", "--quiet", "origin", "--", &push_spec]).await?;
    Ok(head_sha)
}

async fn run_git(cwd: Option<&Path>, args: &[&str]) -> Result<String, HarnessError> {
    let mut cmd = Command::new("git");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args(args);

    let output = cmd.output().await.map_err(|e| HarnessError::WorkspaceFailed {
        message: format!("failed to spawn git: {e}"),
        retryable: true,
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        return Err(HarnessError::WorkspaceFailed {
            message: format!("git {args:?} failed: {stderr}"),
            retryable: false,
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
