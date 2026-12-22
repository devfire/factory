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

/// Askpass script (issue #80): echoes credentials only for an anchored
/// `Username for 'https://...': ` or `Password for 'https://...': ` prompt
/// whose authority host (case-folded ASCII) exactly equals the brokered
/// host. Prompt prefix and closing `': ` are matched strictly, quotes,
/// backslashes, whitespace, control chars, colons (ports / user:pass), and
/// multiple `@` signs are rejected, and path/query/fragment are stripped
/// *before* userinfo so `@` in the path cannot smuggle a foreign host past
/// the check. Output uses `printf '%s\n'` so tokens starting with `-n`/`-e`
/// or containing backslashes are emitted verbatim.
const ASKPASS_SCRIPT: &str = r#"#!/bin/sh
[ "$#" -eq 1 ] || exit 1
prompt="$1"
case "$prompt" in
  "Username for 'https://"*"': ")
    kind=user
    rest=${prompt#"Username for 'https://"}
    ;;
  "Password for 'https://"*"': ")
    kind=pass
    rest=${prompt#"Password for 'https://"}
    ;;
  *)
    exit 1
    ;;
esac
url=${rest%"': "}
case "$url" in
  *\'*|*\\*|*[[:space:]]*|*[[:cntrl:]]*) exit 1;;
esac
auth=${url%%/*}
auth=${auth%%\?*}
auth=${auth%%#*}
case "$auth" in
  @*|*:*|*@*@*) exit 1;;
esac
host=${auth##*@}
case "$host" in
  ''|-*) exit 1;;
esac
host=$(LC_ALL=C printf '%s' "$host" | LC_ALL=C tr 'A-Z' 'a-z') || exit 1
[ -n "$FACTORY_GIT_HOST" ] && [ "$host" = "$FACTORY_GIT_HOST" ] || exit 1
case "$kind" in
  user) printf '%s\n' "$FACTORY_GIT_USERNAME";;
  pass) printf '%s\n' "$FACTORY_GIT_TOKEN";;
  *) exit 1;;
esac
"#;

fn write_executable_script(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o700);
    }
    let mut file = opts.open(path)?;
    file.write_all(contents.as_bytes())?;
    file.flush()
}

/// Brokered credentials (#11): token only in host git env via temp
/// `GIT_ASKPASS`, deleted on return. Askpass echoes it only when the
/// prompt's URL host (userinfo stripped, so `github.com@attacker` fails)
/// exactly equals the brokered host; else fails closed. Also tightens
/// `GIT_ALLOW_PROTOCOL` to `https` so git cannot downgrade protocols while
/// credentials are in its environment.
fn apply_askpass(cmd: &mut Command, auth: &GitAuth) -> Result<tempfile::TempDir, HarnessError> {
    let host = auth.host().trim().to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('-')
        || host.contains([':', '/', '\\', '\'', '@'])
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ws_err("invalid brokered git host", false));
    }
    let fail = || ws_err("failed to stage brokered git credentials", true);
    let dir = tempfile::tempdir().map_err(|_| fail())?;
    let script = dir.path().join("askpass.sh");
    write_executable_script(&script, ASKPASS_SCRIPT).map_err(|_| fail())?;
    cmd.env("GIT_ALLOW_PROTOCOL", "https")
        .env("GIT_ASKPASS", &script)
        .env("FACTORY_GIT_USERNAME", &auth.username)
        .env("FACTORY_GIT_HOST", &host)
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

/// RFC 3986 percent-encoding of bytes outside the unreserved set so a
/// brokered token containing reserved characters (`/`, `+`, `=`, etc.) is
/// still scrubbed if git/libcurl echoes its URL-encoded form in stderr.
fn percent_encode_secret(secret: &str, uppercase: bool) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { UPPER } else { LOWER };
    let mut out = String::with_capacity(secret.len());
    for byte in secret.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            if let Some(&hi) = hex.get(usize::from(byte >> 4)) {
                out.push(char::from(hi));
            }
            if let Some(&lo) = hex.get(usize::from(byte & 0x0f)) {
                out.push(char::from(lo));
            }
        }
    }
    out
}

/// Scrub the brokered token wherever git echoes it (raw or
/// percent-encoded, not only in URL userinfo — issue #80), then apply
/// [`redact_stderr`]. Scrubbing runs before truncation so a token
/// straddling the 512-char bound cannot leak a prefix.
fn git_stderr(stderr: &str, token: Option<&str>) -> String {
    let scrubbed = match token {
        Some(secret) if !secret.is_empty() => {
            let mut s = factory_core::forge::scrub_secret(stderr, secret);
            let encoded_upper = percent_encode_secret(secret, true);
            if encoded_upper != secret {
                s = factory_core::forge::scrub_secret(&s, &encoded_upper);
                let encoded_lower = percent_encode_secret(secret, false);
                if encoded_lower != encoded_upper {
                    s = factory_core::forge::scrub_secret(&s, &encoded_lower);
                }
            }
            s
        }
        Some(_) | None => stderr.to_owned(),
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
            let auth_end = seg
                .find(|c: char| matches!(c, '/' | '?' | '#' | '\'' | '"') || c.is_whitespace())
                .unwrap_or(seg.len());
            if let Some((authority, rest)) = seg.split_at_checked(auth_end)
                && let Some((_userinfo, host)) = authority.rsplit_once('@')
            {
                result.push_str("***@");
                result.push_str(host);
                result.push_str(rest);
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
        let stderr = git_stderr(&String::from_utf8_lossy(&err), auth.map(GitAuth::token));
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
    fn run_askpass_with(host: &str, args: &[&str], token: &str) -> (bool, String) {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("askpass.sh");
        write_executable_script(&script, ASKPASS_SCRIPT).unwrap();
        let out = std::process::Command::new(&script)
            .args(args)
            .env("FACTORY_GIT_HOST", host)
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
    fn run_askpass(prompt: &str, token: &str) -> (bool, String) {
        run_askpass_with("github.com", &[prompt], token)
    }

    #[cfg(unix)]
    #[test]
    fn askpass_script_passes_posix_sh_syntax_check_with_0700_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("askpass.sh");
        write_executable_script(&script, ASKPASS_SCRIPT).unwrap();
        let mode = std::fs::metadata(&script).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let out = std::process::Command::new("/bin/sh")
            .arg("-n")
            .arg(&script)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sh -n failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn askpass_only_serves_brokered_https_host() {
        // Valid GitHub & GitLab prompts; tokens starting with `-n`/`-e` or
        // containing backslashes / printf format specifiers must survive verbatim.
        for token in ["-n tok\\en", "-e %s %n 'quote'"] {
            let (ok, out) = run_askpass("Username for 'https://github.com': ", token);
            assert!(ok && out == "git-user\n", "{ok} {out:?}");
            let (ok, out) = run_askpass("Password for 'https://github.com': ", token);
            assert!(ok && out == format!("{token}\n"), "{ok} {out:?}");
        }
        // Mixed-case host (git preserves repo_url host casing) and GitLab paths.
        let (ok, out) = run_askpass("Username for 'https://GitHub.com': ", "tok");
        assert!(ok && out == "git-user\n", "{ok} {out:?}");
        let (ok, out) = run_askpass_with(
            "gitlab.com",
            &["Password for 'https://oauth2@gitlab.com/group/sub/repo.git': "],
            "gl-tok",
        );
        assert!(ok && out == "gl-tok\n", "{ok} {out:?}");
        // `username` in userinfo/path must NOT misclassify a Password prompt
        // as Username, and `password` in path must not misclassify Username.
        let (ok, out) = run_askpass(
            "Password for 'https://username@github.com/org/username-service.git': ",
            "tok",
        );
        assert!(ok && out == "tok\n", "{ok} {out:?}");
        let (ok, out) = run_askpass(
            "Username for 'https://github.com/org/password-service.git': ",
            "tok",
        );
        assert!(ok && out == "git-user\n", "{ok} {out:?}");
        // Userinfo and path are fine once the real host is the authority.
        let (ok, out) = run_askpass(
            "Password for 'https://oauth2@github.com/org/repo.git': ",
            "tok",
        );
        assert!(ok && out == "tok\n", "{ok} {out:?}");
        for prompt in [
            // Plaintext downgrade.
            "Password for 'http://github.com': ",
            // Quoted `'https://` smuggled inside an http URL's path.
            "Password for 'http://attacker.com/'https://github.com': ",
            // `https://` smuggled inside an http URL's path.
            "Password for 'http://attacker.com/https://github.com': ",
            // Backslash authority confusion.
            "Password for 'https://attacker.com\\@github.com': ",
            // `@` in the path/query/fragment must not turn authority into github.com.
            "Password for 'https://attacker.com/x@github.com': ",
            "Password for 'https://attacker.com?x@github.com': ",
            "Password for 'https://attacker.com#x@github.com': ",
            // Brokered host as userinfo, attacker as authority.
            "Password for 'https://github.com@attacker.com': ",
            // Multiple `@` signs in authority (parser differential).
            "Password for 'https://user@attacker.com@github.com': ",
            // Empty userinfo or colon in userinfo.
            "Password for 'https://@github.com': ",
            "Password for 'https://user:pass@github.com': ",
            // Unexpected port.
            "Password for 'https://github.com:8443/x': ",
            // Different host or FQDN trailing dot.
            "Password for 'https://gitlab.com': ",
            "Password for 'https://github.com.': ",
            // Unclosed / embedded single quote or unanchored prefix/suffix.
            "Password for 'https://github.com",
            "Password for 'https://github.com'foo'bar': ",
            "Password for 'https://github.com': extra",
            "prefix Password for 'https://github.com': ",
            // Whitespace / control characters in URL.
            "Password for 'https://github.com\n': ",
            "Password for 'https://github.com\t': ",
            "Password for 'https://github.com\r': ",
            // Non-username/password prompt must fail closed, never emit token.
            "Passphrase for 'https://github.com': ",
            // No quoted https URL at all, or empty host.
            "Password for https://github.com: ",
            "Password for 'https://': ",
        ] {
            let (ok, out) = run_askpass(prompt, "tok");
            assert!(!ok && out.is_empty(), "{prompt:?}: {ok} {out:?}");
        }
        // Wrong argument counts and empty FACTORY_GIT_HOST fail closed.
        let (ok, out) = run_askpass_with("github.com", &[], "tok");
        assert!(!ok && out.is_empty());
        let (ok, out) = run_askpass_with(
            "github.com",
            &["Password for 'https://github.com': ", "extra"],
            "tok",
        );
        assert!(!ok && out.is_empty());
        let (ok, out) = run_askpass_with("", &["Password for 'https://': "], "tok");
        assert!(!ok && out.is_empty());
    }

    #[test]
    fn raw_and_encoded_tokens_are_scrubbed_from_git_stderr() {
        let out = git_stderr(
            "fatal: token -n canary-secret echoed raw, not in a URL",
            Some("-n canary-secret"),
        );
        assert!(!out.contains("canary-secret"), "{out}");
        // Reserved-char token echoed raw, uppercase %XX, and lowercase %xx.
        let tok = "ghs_a/b+c=d";
        let out = git_stderr(
            "fatal: raw ghs_a/b+c=d upper ghs_a%2Fb%2Bc%3Dd lower ghs_a%2fb%2bc%3dd",
            Some(tok),
        );
        assert!(
            !out.contains("ghs_a") && !out.contains("%2F") && !out.contains("%2f"),
            "{out}"
        );
        // Token straddling the 512-char truncation bound must not leak a prefix.
        let prefix = "x".repeat(505);
        let straddling = format!("{prefix}super-secret-canary-token");
        let out = git_stderr(&straddling, Some("super-secret-canary-token"));
        assert!(!out.contains("super"), "{out}");
        assert!(out.ends_with("***"), "{out}");
        // URL userinfo is still masked (including `@` inside a password),
        // while `@` in a query string is preserved.
        let out = git_stderr("fatal: https://oauth2:p@ss@example.com/r.git", None);
        assert!(
            !out.contains("oauth2") && !out.contains("ss") && out.contains("***@example.com/r.git"),
            "{out}"
        );
        let out = git_stderr("fatal: https://example.com?email=a@b.com", None);
        assert_eq!(out, "fatal: https://example.com?email=a@b.com");
    }

    #[tokio::test]
    async fn brokered_auth_restricts_git_to_https_only() {
        use crate::forge::HttpForgeBroker;
        use factory_core::forge::{ForgeConfig, ForgeToken};
        use std::collections::HashMap;

        let canary = "canary-broker-token-xyz";
        let broker = HttpForgeBroker::new(
            reqwest::Client::new(),
            ForgeConfig::with_public_defaults(),
            HashMap::from([("github.com".to_owned(), ForgeToken::new(canary.to_owned()))]),
        );
        let auth = broker
            .git_auth_for("https://github.com/org/repo.git")
            .unwrap();
        let err = run_git(
            None,
            &["ls-remote", "http://127.0.0.1:1/org/repo.git"],
            Some(&auth),
        )
        .await
        .unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains(canary), "{msg}");
        assert!(
            msg.contains("protocol 'http' is not supported") || msg.contains("not allowed"),
            "expected git to block non-https transport when brokered auth is active: {msg}"
        );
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
