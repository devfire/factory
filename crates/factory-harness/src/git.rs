use crate::forge::GitAuth;
use crate::path::{read_bounded_async, read_bounded_file};
use factory_core::error::{HarnessError, HarnessErrorKind};

fn ws_err(message: impl Into<String>, retryable: bool) -> HarnessError {
    HarnessError::new(HarnessErrorKind::WorkspaceFailed {
        message: message.into(),
        retryable,
    })
}
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

/// Git isolation: host git dir lives outside the sandbox-bound worktree
/// (`--separate-git-dir`, sibling `.factory-git`); every host invocation
/// pins `GIT_DIR`/`GIT_WORK_TREE`, so sandbox-writable `.git` is never
/// read — `filter.*`/`gpg.program`/`receivepack`/`askPass`/`helper`/
/// `include.path` in it cannot execute. Env cleared, no redirects.
const GIT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const GIT_ALLOW_PROTOCOL: &str = "file:https:http:ssh";
const GIT_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_GIT_OUTPUT: usize = 4 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const GIT_ISOLATION: &[&str] = &[
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.sshCommand=ssh -o BatchMode=yes -o StrictHostKeyChecking=yes",
    "credential.helper=",
    "protocol.ext.allow=never",
    "commit.gpgsign=false",
    "tag.gpgsign=false",
    "http.followRedirects=false",
];

/// Askpass script (issue #80): echoes the token only for a quoted
/// `https://` prompt whose authority host exactly equals the brokered
/// host. The trailing quote and path/query/fragment are stripped
/// *before* userinfo, so an `@` in the path cannot smuggle a foreign
/// host past the check (`https://attacker/x@github.com` resolves to
/// `attacker`); `http://`, explicit ports, and empty hosts fail closed.
/// Output uses `printf '%s\n'` so tokens starting with `-n`/`-e` or
/// containing backslashes are emitted verbatim.
const ASKPASS_SCRIPT: &str = "#!/bin/sh\nprompt=\"$1\"\ncase \"$prompt\" in *\\'https://*) host=${prompt#*\\'https://};; *) exit 1;; esac\nhost=${host%%\\'*}\nhost=${host%%/*}\nhost=${host%%\\?*}\nhost=${host%%#*}\nhost=${host##*@}\ncase \"$host\" in *:*|*/*|*\\'*|*\" \"*|'') exit 1;; esac\n[ \"$host\" = \"$FACTORY_GIT_HOST\" ] || exit 1\ncase \"$prompt\" in *sername*) printf '%s\\n' \"$FACTORY_GIT_USERNAME\";; *) printf '%s\\n' \"$FACTORY_GIT_TOKEN\";; esac\n";

/// Brokered credentials (#11): token only in host git env via temp
/// `GIT_ASKPASS`, deleted on return. Askpass echoes it only when the
/// prompt's URL host (userinfo stripped, so `github.com@attacker` fails)
/// exactly equals the brokered host; else fails closed.
fn apply_askpass(cmd: &mut Command, auth: &GitAuth) -> Result<tempfile::TempDir, HarnessError> {
    let fail = || ws_err("failed to stage brokered git credentials", true);
    let dir = tempfile::tempdir().map_err(|_| fail())?;
    let script = dir.path().join("askpass.sh");
    std::fs::write(&script, ASKPASS_SCRIPT).map_err(|_| fail())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| fail())?;
    }
    cmd.env("GIT_ASKPASS", &script)
        .env("FACTORY_GIT_USERNAME", &auth.username)
        .env("FACTORY_GIT_HOST", auth.host())
        .env("FACTORY_GIT_TOKEN", auth.token());
    Ok(dir)
}

/// Host git dir: absolute sibling of the worktree, never bind-mounted.
fn host_git_dir(worktree: &Path) -> PathBuf {
    let base = match worktree.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => std::env::current_dir().unwrap_or_default().join(p),
        None => std::env::current_dir().unwrap_or_default(),
    };
    base.join(".factory-git")
}

fn git_command(cwd: Option<&Path>, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear()
        .env("PATH", GIT_PATH)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_ALLOW_PROTOCOL", GIT_ALLOW_PROTOCOL)
        .env("GIT_TERMINAL_PROMPT", "0")
        // Env beats `core.askPass`; default fails closed.
        .env("GIT_ASKPASS", "/bin/false")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(dir) = cwd {
        cmd.current_dir(dir)
            .env("GIT_DIR", host_git_dir(dir))
            .env("GIT_WORK_TREE", dir);
    }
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

/// Scrub the brokered token wherever git echoes it (raw, not only in URL
/// userinfo — issue #80), then apply [`redact_stderr`]. Scrubbing runs
/// before truncation so a token straddling the 512-char bound cannot leak
/// a prefix.
fn git_stderr(stderr: &str, token: Option<&str>) -> String {
    let scrubbed = match token {
        Some(secret) => factory_core::forge::scrub_secret(stderr, secret),
        None => stderr.to_owned(),
    };
    redact_stderr(&scrubbed)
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

/// Whether `url` embeds credentials (mirror of API `validate_repo_url`);
/// scp-like `git@host:path` carries no password, returns `false`.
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

/// Whether config text sets a credentialed remote `url`.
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

/// Fail-closed: *host* git dir config has no credentialed remote.
/// Bounded read (`O_NONBLOCK|O_NOFOLLOW`, regular file, `MAX+1`), never
/// the sandbox-writable worktree `.git`, no `gitdir:` following.
/// Async wrapper: the bounded config read is file I/O, so it runs on the
/// blocking pool instead of a Tokio worker thread.
async fn assert_no_credentialed_remote(worktree: &Path) -> Result<(), HarnessError> {
    let path = host_git_dir(worktree).join("config");
    let bytes = tokio::task::spawn_blocking(move || read_bounded_file(&path, MAX_CONFIG_BYTES))
        .await
        .map_err(|_| unreadable_git_config())?
        .map_err(|_| unreadable_git_config())?;
    let config = String::from_utf8_lossy(&bytes);
    if git_config_has_credentialed_remote(&config) {
        return Err(ws_err(
            ".git/config contains a credentialed remote URL",
            false,
        ));
    }
    Ok(())
}

fn unreadable_git_config() -> HarnessError {
    ws_err(
        "cannot read .git/config to verify it is credential-free",
        false,
    )
}

/// Clones `repo_url` into `dest`, checks out SHA or `refs/...`.
///
/// # Errors
///
/// `WorkspaceFailed` on `-`-prefixed/credentialed args or git failure.
pub async fn checkout_revision(
    repo_url: &str,
    commit_or_ref: &str,
    dest: &Path,
    auth: Option<&GitAuth>,
) -> Result<(), HarnessError> {
    if url_embeds_credentials(repo_url) {
        return Err(ws_err("repo_url must not embed credentials", false));
    }
    if repo_url.starts_with('-') || commit_or_ref.starts_with('-') {
        return Err(ws_err(
            "repo_url or commit_or_ref cannot start with '-'",
            false,
        ));
    }

    let git_dir_arg = format!(
        "--separate-git-dir={}",
        host_git_dir(dest).to_string_lossy()
    );
    run_git(
        None,
        &[
            "clone",
            "--quiet",
            &git_dir_arg,
            "--",
            repo_url,
            &dest.to_string_lossy(),
        ],
        auth,
    )
    .await?;
    // Prove host clone config is credential-free pre-bind-mount.
    assert_no_credentialed_remote(dest).await?;

    if commit_or_ref.starts_with("refs/") {
        let refspec = format!("{commit_or_ref}:FETCH_HEAD");
        // Fetch from the validated URL, never a rewritable remote.
        run_git(
            Some(dest),
            &["fetch", "--quiet", repo_url, "--", &refspec],
            auth,
        )
        .await?;
        run_git(
            Some(dest),
            &["checkout", "--quiet", "--detach", "FETCH_HEAD"],
            None,
        )
        .await?;
    } else {
        run_git(
            Some(dest),
            &["checkout", "--quiet", "--detach", commit_or_ref],
            None,
        )
        .await?;
    }

    Ok(())
}

/// Stages/commits dirty files, pushes `HEAD` to `target_ref` at the
/// validated `repo_url`; returns the commit SHA.
///
/// # Errors
///
/// `WorkspaceFailed` on invalid/credentialed args or git failure.
pub async fn publish_revision(
    worktree: &Path,
    repo_url: &str,
    target_ref: &str,
    commit_message: &str,
    auth: Option<&GitAuth>,
) -> Result<String, HarnessError> {
    if target_ref.starts_with('-') || repo_url.starts_with('-') || url_embeds_credentials(repo_url)
    {
        return Err(ws_err("target_ref/repo_url invalid or credentialed", false));
    }

    // Author identity for automated commits of agent-dirty files.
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

    // Push target is the validated URL, never `origin`.
    assert_no_credentialed_remote(worktree).await?;
    let push_spec = format!("HEAD:{target_ref}");
    run_git(
        Some(worktree),
        &["push", "--quiet", repo_url, "--", &push_spec],
        auth,
    )
    .await?;
    Ok(head_sha)
}

async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(r: R) -> Result<Vec<u8>, ()> {
    read_bounded_async(r, MAX_GIT_OUTPUT).await.map_err(|_| ())
}

/// Spawned git: deadline + `kill_on_drop` + bounded output capture.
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
    let spawn_err = |e: std::io::Error| ws_err(format!("failed to spawn git: {e}"), true);
    let mut child = cmd.spawn().map_err(spawn_err)?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| spawn_err(std::io::Error::other("no stdout")))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| spawn_err(std::io::Error::other("no stderr")))?;
    let fail = |message: String, retryable: bool| ws_err(message, retryable);
    let collected = async {
        let (out, err) = tokio::try_join!(read_bounded(stdout), read_bounded(stderr))
            .map_err(|()| fail("git output exceeded limit".to_owned(), false))?;
        let status = child.wait().await.map_err(spawn_err)?;
        Ok::<_, HarnessError>((status, out, err))
    };
    let (status, out, err) = tokio::time::timeout(GIT_TIMEOUT, collected)
        .await
        .map_err(|_| fail("git timed out".to_owned(), true))??;
    if !status.success() {
        let stderr = git_stderr(
            &String::from_utf8_lossy(&err),
            auth.map(GitAuth::token),
        );
        return Err(fail(format!("git {args:?} failed: {stderr}"), false));
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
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
        assert!(
            GIT_ALLOW_PROTOCOL
                .split(':')
                .all(|p| p == "file" || p == "https" || p == "http" || p == "ssh")
        );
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

    #[test]
    fn host_git_dir_is_outside_worktree() {
        assert_eq!(
            host_git_dir(Path::new("/tmp/x/workspace")),
            Path::new("/tmp/x/.factory-git")
        );
        assert!(GIT_ISOLATION.contains(&"http.followRedirects=false"));
        assert!(GIT_ISOLATION.contains(&"commit.gpgsign=false"));
    }

    #[cfg(unix)]
    fn run_askpass(prompt: &str, token: &str) -> (bool, String) {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("askpass.sh");
        std::fs::write(&script, ASKPASS_SCRIPT).unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let out = std::process::Command::new(&script)
            .arg(prompt)
            .env("FACTORY_GIT_HOST", "github.com")
            .env("FACTORY_GIT_USERNAME", "git-user")
            .env("FACTORY_GIT_TOKEN", token)
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn askpass_only_serves_brokered_https_host() {
        // Valid GitHub prompts; token starting with `-n` and containing a
        // backslash must survive `printf '%s\n'` verbatim.
        let (ok, out) = run_askpass("Username for 'https://github.com': ", "-n tok\\en");
        assert!(ok && out == "git-user\n", "{ok} {out:?}");
        let (ok, out) = run_askpass("Password for 'https://github.com': ", "-n tok\\en");
        assert!(ok && out == "-n tok\\en\n", "{ok} {out:?}");
        // Userinfo and path are fine once the real host is the authority.
        let (ok, out) = run_askpass(
            "Password for 'https://oauth2@github.com/org/repo.git': ",
            "tok",
        );
        assert!(ok && out == "tok\n", "{ok} {out:?}");
        for prompt in [
            // Plaintext downgrade.
            "Password for 'http://github.com': ",
            // `@` in the path must not turn the authority into github.com.
            "Password for 'https://attacker.com/x@github.com': ",
            // Brokered host as userinfo, attacker as authority.
            "Password for 'https://github.com@attacker.com': ",
            // Unexpected port.
            "Password for 'https://github.com:8443/x': ",
            // Different host entirely.
            "Password for 'https://gitlab.com': ",
            // `https://` smuggled inside an http URL's path.
            "Password for 'http://attacker.com/https://github.com': ",
            // No quoted https URL at all.
            "Password for https://github.com: ",
        ] {
            let (ok, out) = run_askpass(prompt, "tok");
            assert!(!ok && out.is_empty(), "{prompt}: {ok} {out:?}");
        }
    }

    #[test]
    fn raw_token_is_scrubbed_from_git_stderr() {
        let out = git_stderr(
            "fatal: token -n canary-secret echoed raw, not in a URL",
            Some("-n canary-secret"),
        );
        assert!(!out.contains("canary-secret"), "{out}");
        // URL userinfo is still masked, and no token means no scrubbing.
        let out = git_stderr("fatal: https://oauth2:secret@example.com/r.git", None);
        assert!(!out.contains("secret") && out.contains("***@example.com"));
    }

    fn sh_git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[tokio::test]
    async fn tampered_worktree_git_cannot_hijack_publish() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        sh_git(&src, &["init", "-q", "-b", "main", "."]);
        sh_git(&src, &["config", "user.email", "a@b"]);
        sh_git(&src, &["config", "user.name", "t"]);
        std::fs::write(src.join("f.txt"), "hi").unwrap();
        sh_git(&src, &["add", "."]);
        sh_git(&src, &["commit", "-qm", "init"]);
        let sha = sh_git(&src, &["rev-parse", "HEAD"]);
        let url = src.to_string_lossy().into_owned();
        let ws = tmp.path().join("workspace");
        // SHA checkout (regression: no `--` before the revision).
        checkout_revision(&url, sha.trim(), &ws, None)
            .await
            .unwrap();
        assert!(host_git_dir(&ws).join("config").is_file());
        // Sandbox plants a malicious `.git` dir + FIFO config; host git
        // must ignore it entirely (pinned host git dir, explicit URL).
        let marker = tmp.path().join("pwned");
        std::fs::remove_file(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::process::Command::new("mkfifo")
            .arg(ws.join(".git/config"))
            .status()
            .unwrap();
        let sha2 = publish_revision(&ws, &url, "refs/heads/factory/test", "msg", None)
            .await
            .unwrap();
        assert_eq!(sha2, sha.trim());
        assert!(!marker.exists());
        assert_eq!(
            sh_git(&src, &["rev-parse", "refs/heads/factory/test"]).trim(),
            sha2
        );
    }
}
