use crate::forge::GitAuth;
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

/// Brokered HTTPS credentials (issue #11): the token lives only in the
/// host git process environment, read by a temp `GIT_ASKPASS` script that
/// is deleted when the call returns. Never in argv, the remote URL, or
/// `.git/config` (the credential-free assertion still runs before the
/// workspace is bind-mounted).
fn apply_askpass(cmd: &mut Command, auth: &GitAuth) -> Result<tempfile::TempDir, HarnessError> {
    let fail = || HarnessError::WorkspaceFailed {
        message: "failed to stage brokered git credentials".to_owned(),
        retryable: true,
        cost_usd: None,
    };
    let dir = tempfile::tempdir().map_err(|_| fail())?;
    let script = dir.path().join("askpass.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\ncase \"$1\" in *sername*) echo \"$FACTORY_GIT_USERNAME\";; *) echo \"$FACTORY_GIT_TOKEN\";; esac\n",
    )
    .map_err(|_| fail())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| fail())?;
    }
    cmd.env("GIT_ASKPASS", &script)
        .env("FACTORY_GIT_USERNAME", &auth.username)
        .env("FACTORY_GIT_TOKEN", auth.token());
    Ok(dir)
}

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

/// Whether `url` embeds credentials in its userinfo, mirroring the API-side
/// `validate_repo_url` policy (issue #10: no secret may ever reach a clone
/// URL, the `/workspace/.git/config` bound into the sandbox, or argv).
/// Non-URL remotes (scp-like `git@host:path`) carry no password by
/// construction and return `false`.
fn url_embeds_credentials(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    match parsed.scheme() {
        "http" | "https" => !parsed.username().is_empty() || parsed.password().is_some(),
        // `ssh://git@host/...` is fine; only a password is a credential.
        _ => parsed.password().is_some(),
    }
}

/// Whether the git config text sets a credentialed remote `url`. Only
/// `url = ...` entries are inspected; comments are skipped. Values are
/// matched against [`url_embeds_credentials`].
fn git_config_has_credentialed_remote(config: &str) -> bool {
    config.lines().any(|line| {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            return false;
        }
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        key.trim().eq_ignore_ascii_case("url") && url_embeds_credentials(value.trim())
    })
}

/// Fail-closed check (issue #10) that the worktree's `.git/config` contains
/// no credentialed remote URL. Runs after the host-side clone and again
/// before the host-side push, so a token can never persist in the config
/// bind-mounted into the sandbox (`/workspace/.git/config`). The error
/// never echoes the URL (it may contain the secret).
fn assert_no_credentialed_remote(worktree: &Path) -> Result<(), HarnessError> {
    let git = worktree.join(".git");
    let config_path = if git.is_dir() {
        git.join("config")
    } else {
        // Linked worktree / submodule: `.git` is a file `gitdir: <path>`.
        let pointer = std::fs::read_to_string(&git).unwrap_or_default();
        let Some(dir) = pointer.trim().strip_prefix("gitdir:") else {
            return Err(unreadable_git_config());
        };
        let dir = dir.trim();
        let dir = if Path::new(dir).is_absolute() {
            std::path::PathBuf::from(dir)
        } else {
            worktree.join(dir)
        };
        dir.join("config")
    };
    let config = std::fs::read_to_string(&config_path).map_err(|_| unreadable_git_config())?;
    if git_config_has_credentialed_remote(&config) {
        return Err(HarnessError::WorkspaceFailed {
            message: ".git/config contains a credentialed remote URL".to_owned(),
            retryable: false,
            cost_usd: None,
        });
    }
    Ok(())
}

fn unreadable_git_config() -> HarnessError {
    HarnessError::WorkspaceFailed {
        message: "cannot read .git/config to verify it is credential-free".to_owned(),
        retryable: false,
        cost_usd: None,
    }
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
    auth: Option<&GitAuth>,
) -> Result<(), HarnessError> {
    if url_embeds_credentials(repo_url) {
        return Err(HarnessError::WorkspaceFailed {
            message: "repo_url must not embed credentials".to_owned(),
            retryable: false,
            cost_usd: None,
        });
    }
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
        auth,
    )
    .await?;
    // Before the workspace is bind-mounted into the sandbox, prove the
    // clone's `.git/config` carries no credentialed remote URL.
    assert_no_credentialed_remote(dest)?;

    if commit_or_ref.starts_with("refs/") {
        let refspec = format!("{commit_or_ref}:FETCH_HEAD");
        run_git(Some(dest), &["fetch", "--quiet", "origin", "--", &refspec], auth).await?;
        run_git(Some(dest), &["checkout", "--quiet", "--detach", "FETCH_HEAD"], None).await?;
    } else {
        run_git(
            Some(dest),
            &["checkout", "--quiet", "--detach", "--", commit_or_ref],
            None,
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
    auth: Option<&GitAuth>,
) -> Result<String, HarnessError> {
    if target_ref.starts_with('-') {
        return Err(HarnessError::WorkspaceFailed {
            message: "target_ref cannot start with '-'".to_owned(),
            retryable: false,
            cost_usd: None,
        });
    }

    // Ensure git author identity exists for automated commits if the agent left dirty files.
    let status = run_git(Some(worktree), &["status", "--porcelain"], None).await?;
    if !status.trim().is_empty() {
        run_git(Some(worktree), &["add", "-A"], None).await?;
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
            None,
        )
        .await?;
    }

    let head_sha = run_git(Some(worktree), &["rev-parse", "HEAD"], None)
        .await?
        .trim()
        .to_owned();

    // The sandbox ran against this worktree and may have rewritten
    // `.git/config`; re-verify before the host pushes to its remote.
    assert_no_credentialed_remote(worktree)?;
    let push_spec = format!("HEAD:{target_ref}");
    run_git(Some(worktree), &["push", "--quiet", "origin", "--", &push_spec], auth).await?;
    Ok(head_sha)
}

async fn run_git(
    cwd: Option<&Path>,
    args: &[&str],
    auth: Option<&GitAuth>,
) -> Result<String, HarnessError> {
    let mut cmd = git_command(cwd, args);
    // The tempdir lives until the child exits; dropping it deletes the
    // askpass script (and with it, any reference to the token file).
    let _askpass_dir = match auth {
        Some(a) => Some(apply_askpass(&mut cmd, a)?),
        None => None,
    };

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

    #[test]
    fn embedded_credentials_in_repo_url_are_detected() {
        for url in [
            "https://token@github.com/org/repo.git",
            "https://user:pass@github.com/org/repo.git",
            "https://oauth2:secret@gitlab.com/g/p.git",
            "ssh://user:pass@github.com/org/repo.git",
        ] {
            assert!(url_embeds_credentials(url), "{url}");
        }
        for url in [
            "https://github.com/org/repo.git",
            "ssh://git@github.com/org/repo.git",
            "git@github.com:org/repo.git",
            // '@' in the path is not userinfo.
            "https://github.com/org/repo@2.git",
        ] {
            assert!(!url_embeds_credentials(url), "{url}");
        }
    }

    #[test]
    fn git_config_with_credentialed_origin_is_detected() {
        let clean = "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n";
        assert!(!git_config_has_credentialed_remote(clean));
        let credentialed =
            "[remote \"origin\"]\n\turl = https://oauth2:canary-secret@gitlab.com/g/p.git\n";
        assert!(git_config_has_credentialed_remote(credentialed));
    }
}
