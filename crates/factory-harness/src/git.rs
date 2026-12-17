use factory_core::error::HarnessError;
use std::path::Path;
use tokio::process::Command;

/// Host-side git isolation (issue #12): untrusted worktree `.git/config` must
/// never yield code execution or leak worker API keys. Env is cleared (no
/// provider keys, no `GIT_SSH*`/`SSH_AUTH_SOCK`), global/system config is
/// dropped, hooks/fsmonitor are pinned off, and only file/https/http/ssh
/// transports are allowed (denies `ext::` RCE).
const GIT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const GIT_ALLOW_PROTOCOL: &str = "file:https:http:ssh";
/// `-c` overrides are prepended to every git invocation so local
/// `.git/config` values (hooksPath, fsmonitor, sshCommand, uploadPack, ...)
/// cannot hijack the host process. Commits also pass `--no-verify`.
const GIT_ISOLATION: &[&str] = &[
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.sshCommand=ssh -o BatchMode=yes -o StrictHostKeyChecking=yes",
    "credential.helper=",
    "protocol.ext.allow=never",
];

fn git_command(cwd: Option<&Path>, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.env_clear()
        .env("PATH", GIT_PATH)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_ALLOW_PROTOCOL", GIT_ALLOW_PROTOCOL)
        .env("GIT_TERMINAL_PROMPT", "0");
    for cfg in GIT_ISOLATION {
        cmd.arg("-c").arg(cfg);
    }
    cmd.args(args);
    cmd
}

/// Redact URL userinfo and truncate for error messages (issue #12).
fn redact_stderr(stderr: &str) -> String {
    // Mask `scheme://user:pass@` userinfo, then bound size so hostile output
    // cannot grow the error indefinitely.
    redact_userinfo(stderr).chars().take(512).collect()
}

fn redact_userinfo(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut segments = s.split("://");
    if let Some(first) = segments.next() {
        result.push_str(first);
        for seg in segments {
            result.push_str("://");
            if let Some((userinfo, after)) = seg.split_once('@')
                && !userinfo.contains('/')
                && !userinfo.contains(char::is_whitespace)
            {
                result.push_str("***@");
                result.push_str(after);
                continue;
            }
            result.push_str(seg);
        }
    }
    result
}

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
            cost_usd: None,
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
            &["checkout", "--quiet", "--detach", "--", commit_or_ref],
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
            cost_usd: None,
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
                "--no-verify",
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
    let mut cmd = git_command(cwd, args);

    let output = cmd.output().await.map_err(|e| HarnessError::WorkspaceFailed {
        message: format!("failed to spawn git: {e}"),
        retryable: true,
        cost_usd: None,
    })?;

    if !output.status.success() {
        let stderr = redact_stderr(&String::from_utf8_lossy(&output.stderr));
        return Err(HarnessError::WorkspaceFailed {
            message: format!("git {args:?} failed: {stderr}"),
            retryable: false,
            cost_usd: None,
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn userinfo_is_redacted_in_errors() {
        let out = redact_stderr("fatal: https://oauth2:secret@example.com/r.git");
        assert!(!out.contains("secret"));
        assert!(out.contains("***@example.com"));
        assert!(GIT_ISOLATION.contains(&"core.hooksPath=/dev/null"));
        assert!(GIT_ISOLATION.contains(&"credential.helper="));
        assert!(GIT_ALLOW_PROTOCOL.split(':').all(|p| p == "file" || p == "https" || p == "http" || p == "ssh"));
    }
}
