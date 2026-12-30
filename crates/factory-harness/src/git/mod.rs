mod askpass;
mod mirror;
mod nested;
mod redact;
mod remote;
#[cfg(test)]
mod tests;
mod transport;

use crate::forge::GitAuth;
use crate::path::{read_bounded_async, read_bounded_file};
use askpass::apply_askpass;
use factory_core::error::{HarnessError, HarnessErrorKind};
use factory_core::forge::CommitAuthor;
use factory_core::ids::CommitSha;
pub use mirror::{CheckoutPolicy, MirrorSource};
use nested::assert_no_nested_repository;
use redact::{git_config_has_credentialed_remote, git_stderr, url_embeds_credentials};
pub use remote::{HostResolver, RemoteGuard, SystemResolver};
use remote::{PinError, Pinned, Remote};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tokio::process::Command;
use tokio::time::Instant;
use transport::{is_transient, push_reconciled, run_git_retrying};

fn ws_err(message: impl Into<String>, retryable: bool) -> HarnessError {
    HarnessError::new(HarnessErrorKind::WorkspaceFailed {
        message: message.into(),
        retryable,
    })
}

/// Git isolation: host git dir lives outside the sandbox-bound worktree
/// (`--separate-git-dir`, sibling `.factory-git`); every host invocation
/// pins `GIT_DIR`/`GIT_WORK_TREE`, so sandbox-writable `.git` is never
/// read — `filter.*`/`gpg.program`/`receivepack`/`askPass`/`helper`/
/// `include.path` in it cannot execute. Env cleared, no redirects. Nested
/// repositories are refused before publish (see [`nested`]). Network access
/// is off by default (`file` transport, no ssh) and granted per invocation
/// by [`remote`] after the destination address has been checked.
const GIT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Bound on a git command outside a checkout (publish).
const GIT_TIMEOUT: Duration = Duration::from_secs(300);
tokio::task_local! {
    /// Set for the duration of a checkout; replaces [`GIT_TIMEOUT`].
    static CHECKOUT_DEADLINE: Instant;
}
const MAX_GIT_OUTPUT: usize = 4 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const GIT_ISOLATION: &[&str] = &[
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.sshCommand=/bin/false",
    "credential.helper=",
    "protocol.ext.allow=never",
    "commit.gpgsign=false",
    "tag.gpgsign=false",
    "http.followRedirects=false",
    "submodule.recurse=false",
];

/// Host git dir: absolute sibling of the worktree, never bind-mounted.
fn host_git_dir(worktree: &Path) -> PathBuf {
    let base = match worktree.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => std::env::current_dir().unwrap_or_default().join(p),
        None => std::env::current_dir().unwrap_or_default(),
    };
    base.join(".factory-git")
}

fn git_command(cwd: Option<&Path>, args: &[&str], pinned: Option<&Pinned>) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear()
        .env("PATH", GIT_PATH)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        // `env_clear` alone does not stop curl reading `~/.netrc`, because
        // libcurl falls back to the passwd entry when `HOME` is unset.
        // Pinning `HOME` to `/dev/null` makes `~/.netrc` unreachable; git
        // needs no writable home because its config is pinned and the
        // credential helper is empty. OpenSSH ignores `$HOME` and reads
        // `pw_dir` directly, so SSH keys and user `known_hosts` are
        // disabled explicitly in `remote.rs` (`IdentityFile=none`,
        // `UserKnownHostsFile=/dev/null`).
        .env("HOME", "/dev/null")
        .env("GIT_ALLOW_PROTOCOL", pinned.map_or("file", |p| p.protocol))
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
    // Later settings win over the fail-closed defaults above.
    for cfg in pinned.iter().flat_map(|p| &p.config) {
        cmd.arg("-c").arg(cfg);
    }
    cmd.args(args);
    cmd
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

/// Clones `repo_url` (through its mirror, when `policy` has one) into `dest`
/// and checks out exactly `commit`. `fetch_ref` only brings objects in: a
/// ref that has moved cannot change what is checked out, and a commit that is
/// neither cached nor served fails closed.
///
/// # Errors
///
/// `WorkspaceFailed` on `-`-prefixed/credentialed args, a `repo_url` host
/// that `guard` refuses, a checkout over `policy.max_bytes`, or git failure.
pub async fn checkout_revision(
    repo_url: &str,
    commit: &CommitSha,
    fetch_ref: Option<&str>,
    dest: &Path,
    auth: Option<&GitAuth>,
    guard: &RemoteGuard,
    policy: &CheckoutPolicy<'_>,
) -> Result<(), HarnessError> {
    if url_embeds_credentials(repo_url) {
        return Err(ws_err("repo_url must not embed credentials", false));
    }
    if repo_url.starts_with('-') || fetch_ref.is_some_and(|r| !r.starts_with("refs/")) {
        return Err(ws_err(
            "repo_url cannot start with '-' and fetch_ref must be under refs/",
            false,
        ));
    }

    let remote = Remote::parse(repo_url, auth, guard)?;

    CHECKOUT_DEADLINE
        .scope(policy.deadline, async {
            let mirror = match policy.mirror {
                Some(source) => Some(
                    mirror::refresh(
                        source,
                        &remote,
                        policy.max_bytes,
                        mirror::ObjectFormat::for_commit(commit),
                    )
                    .await?,
                ),
                None => None,
            };
            let trees = [dest.to_path_buf(), host_git_dir(dest)];
            let checkout = clone_and_checkout(&remote, mirror.as_ref(), commit, fetch_ref, dest);
            mirror::capped(&trees, policy.max_bytes, checkout).await
        })
        .await
}

async fn clone_and_checkout(
    remote: &Remote<'_>,
    mirror: Option<&mirror::Mirror>,
    commit: &CommitSha,
    fetch_ref: Option<&str>,
    dest: &Path,
) -> Result<(), HarnessError> {
    let git_dir_arg = format!(
        "--separate-git-dir={}",
        host_git_dir(dest).to_string_lossy()
    );
    let source = mirror.map_or_else(
        || remote.url().into(),
        |mirror| mirror.path.to_string_lossy(),
    );
    let dest_arg = dest.to_string_lossy();
    let clone = [
        "clone",
        "--quiet",
        "--no-checkout",
        &git_dir_arg,
        "--",
        &source,
        &dest_arg,
    ];
    match mirror {
        Some(_) => run_git(None, &clone).await?,
        None => run_git_retrying(None, &clone, remote).await?,
    };
    // Prove host clone config is credential-free pre-bind-mount.
    assert_no_credentialed_remote(dest).await?;

    let commit = commit.as_str();
    let object = format!("{commit}^{{commit}}");
    // A commit outside the cloned refs (e.g. a pull-request head) is
    // fetched by ID.
    let wanted = match fetch_ref {
        Some(name) => Some(name),
        None => run_git(Some(dest), &["cat-file", "-e", &object])
            .await
            .is_err()
            .then_some(commit),
    };
    if let Some(wanted) = wanted {
        // Fetch from the validated URL, never a rewritable remote.
        run_git_retrying(
            Some(dest),
            &["fetch", "--quiet", remote.url(), "--", wanted],
            remote,
        )
        .await?;
    }
    run_git(Some(dest), &["checkout", "--quiet", "--detach", commit]).await?;
    // A tag-object ID or a ref named like a SHA would land elsewhere.
    if head_commit(dest).await? != commit {
        return Err(ws_err("checked out HEAD does not match the commit", false));
    }

    Ok(())
}

async fn head_commit(worktree: &Path) -> Result<String, HarnessError> {
    let head = run_git(Some(worktree), &["rev-parse", "HEAD"]).await?;
    Ok(head.trim().to_owned())
}

/// Stages/commits dirty files, pushes `HEAD` to `target_ref` at the
/// validated `repo_url`; returns the commit SHA.
///
/// # Errors
///
/// `WorkspaceFailed` on invalid/credentialed args, a `repo_url` host that
/// `guard` refuses, a nested repository in the worktree, or git failure.
// Eight context arguments, all fixed at the one call site; a params
// struct would not make the call clearer.
#[allow(clippy::too_many_arguments)]
pub async fn publish_revision(
    worktree: &Path,
    repo_url: &str,
    target_ref: &str,
    commit_message: &str,
    author: &CommitAuthor,
    auth: Option<&GitAuth>,
    guard: &RemoteGuard,
    require_changes_from: Option<&CommitSha>,
) -> Result<CommitSha, HarnessError> {
    let side_effect_started = AtomicBool::new(false);
    publish_revision_tracked(
        worktree,
        repo_url,
        target_ref,
        commit_message,
        author,
        auth,
        guard,
        require_changes_from,
        &side_effect_started,
    )
    .await
}

/// Like [`publish_revision`], updating `side_effect_started` right before
/// the first push attempt and clearing it when `ls-remote` confirms the
/// remote was unchanged (#430). Callers racing this future against
/// cancellation/timeout read `side_effect_started` so pre-push cancel/timeout
/// stays pre-flight.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn publish_revision_tracked(
    worktree: &Path,
    repo_url: &str,
    target_ref: &str,
    commit_message: &str,
    author: &CommitAuthor,
    auth: Option<&GitAuth>,
    guard: &RemoteGuard,
    require_changes_from: Option<&CommitSha>,
    side_effect_started: &AtomicBool,
) -> Result<CommitSha, HarnessError> {
    if target_ref.starts_with('-') || repo_url.starts_with('-') || url_embeds_credentials(repo_url)
    {
        return Err(ws_err("target_ref/repo_url invalid or credentialed", false));
    }
    let remote = Remote::parse(repo_url, auth, guard)?;

    // Before any host git command inspects the sandbox-written tree.
    assert_no_nested_repository(worktree).await?;

    // Author identity for automated commits of agent-dirty files.
    let status = run_git(
        Some(worktree),
        &["status", "--porcelain", "--ignore-submodules=all"],
    )
    .await?;
    let head_sha = if status.trim().is_empty() {
        let head = head_commit(worktree).await?;
        // For a change request, pushing the untouched base commit as the head
        // would make GitHub reject the PR (422); say so before pushing.
        if require_changes_from.is_some_and(|base| head == base.as_str()) {
            return Err(ws_err("no changes to publish", false));
        }
        head
    } else {
        run_git(Some(worktree), &["add", "-A"]).await?;
        let user_name = format!("user.name={}", author.name);
        let user_email = format!("user.email={}", author.email);
        run_git(
            Some(worktree),
            &[
                "-c",
                &user_name,
                "-c",
                &user_email,
                "commit",
                "--quiet",
                "--no-verify",
                "-m",
                commit_message,
            ],
        )
        .await?;
        head_commit(worktree).await?
    };

    let commit = CommitSha::parse(&head_sha)
        .map_err(|_| ws_err("git returned an invalid commit ID", false))?;

    // Push target is the validated URL, never `origin`.
    assert_no_credentialed_remote(worktree).await?;
    push_reconciled(
        worktree,
        &remote,
        target_ref,
        &head_sha,
        side_effect_started,
    )
    .await?;
    Ok(commit)
}

async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(r: R) -> Result<Vec<u8>, ()> {
    read_bounded_async(r, MAX_GIT_OUTPUT).await.map_err(|_| ())
}

/// A failed git run; `transient` marks a transport error worth repeating.
struct GitFailure {
    error: HarnessError,
    transient: bool,
}

impl From<HarnessError> for GitFailure {
    fn from(error: HarnessError) -> Self {
        Self {
            error,
            transient: false,
        }
    }
}

/// Single git run for local operations (no network, no transport retry).
async fn run_git(cwd: Option<&Path>, args: &[&str]) -> Result<String, HarnessError> {
    attempt_git(cwd, args, None)
        .await
        .map_err(|failure| failure.error)
}

/// Spawned git: deadline + `kill_on_drop` + bounded output capture. A
/// `remote` is resolved and pinned here, immediately before git connects.
async fn attempt_git(
    cwd: Option<&Path>,
    args: &[&str],
    remote: Option<&Remote<'_>>,
) -> Result<String, GitFailure> {
    let pinned = match remote {
        Some(remote) => Some(remote.pin().await.map_err(|refusal| match refusal {
            PinError::Refused(message) => GitFailure::from(ws_err(message, false)),
            PinError::Unresolved(message) => GitFailure {
                error: ws_err(message, true),
                transient: true,
            },
        })?),
        None => None,
    };
    let auth = remote.and_then(Remote::auth);
    let mut cmd = git_command(cwd, args, pinned.as_ref());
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
    let limit = CHECKOUT_DEADLINE
        .try_with(|deadline| deadline.saturating_duration_since(Instant::now()))
        .unwrap_or(GIT_TIMEOUT);
    let (status, out, err) = tokio::time::timeout(limit, collected)
        .await
        .map_err(|_| fail("git timed out".to_owned(), true))??;
    if !status.success() {
        // Classify the full text; only the reported copy is truncated.
        let raw = String::from_utf8_lossy(&err);
        let transient = is_transient(&raw);
        let stderr = git_stderr(&raw, auth.map(GitAuth::token));
        return Err(GitFailure {
            // Retryable at task level too, once in-place retries run out.
            error: fail(format!("git {args:?} failed: {stderr}"), transient),
            transient,
        });
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}
