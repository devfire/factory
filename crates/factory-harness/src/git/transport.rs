//! Bounded retry for git operations that talk to a remote (issue #127).

use super::{GitFailure, attempt_git, ws_err};
use crate::forge::GitAuth;
use factory_core::error::HarnessError;
use std::path::Path;
use std::time::Duration;

/// Delay before each retry; the attempt count is `len() + 1`.
const BACKOFF: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(4)];

/// Lower-cased git/curl/ssh messages that mean the transport failed.
/// An allowlist: anything unrecognised (authentication, missing ref, bad
/// input, rejected push) stays permanent.
const TRANSIENT: &[&str] = &[
    "could not resolve host",
    "temporary failure in name resolution",
    "failed to connect to",
    "couldn't connect to server",
    "connection refused",
    "connection reset",
    "connection timed out",
    "operation timed out",
    "network is unreachable",
    "empty reply from server",
    "returned error: 429",
    "returned error: 5",
    "rpc failed; http 5",
    "early eof",
    "unexpected disconnect",
    "the remote end hung up unexpectedly",
    "tls connection was non-properly terminated",
    "ssl_error_syscall",
];

pub(super) fn is_transient(stderr: &str) -> bool {
    let stderr = stderr.to_ascii_lowercase();
    TRANSIENT.iter().any(|needle| stderr.contains(needle))
}

async fn back_off(delay: Duration, error: &HarnessError) {
    tracing::warn!(%error, delay_secs = delay.as_secs(), "retrying git transport");
    tokio::time::sleep(delay).await;
}

/// Runs an idempotent remote read (clone/fetch), retrying transport
/// failures. Timeouts are not retried here: a killed clone leaves partial
/// directories, so they go back to the task-level retry policy.
pub(super) async fn run_git_retrying(
    cwd: Option<&Path>,
    args: &[&str],
    auth: Option<&GitAuth>,
) -> Result<String, HarnessError> {
    let mut delays = BACKOFF.into_iter();
    loop {
        match attempt_git(cwd, args, auth).await {
            Ok(out) => return Ok(out),
            Err(GitFailure { error, transient }) => match delays.next() {
                Some(delay) if transient => back_off(delay, &error).await,
                Some(_) | None => return Err(error),
            },
        }
    }
}

/// Pushes `head_sha` to `target_ref`. A failed push may still have landed,
/// so the remote ref is read back before pushing again.
///
/// # Errors
///
/// Retryable only when the remote was confirmed *not* to hold `head_sha`;
/// an unverifiable outcome is permanent.
pub(super) async fn push_reconciled(
    worktree: &Path,
    repo_url: &str,
    target_ref: &str,
    head_sha: &str,
    auth: Option<&GitAuth>,
) -> Result<(), HarnessError> {
    let push_spec = format!("HEAD:{target_ref}");
    let push = ["push", "--quiet", repo_url, "--", &push_spec];
    let mut delays = BACKOFF.into_iter();
    loop {
        let Err(GitFailure { error, transient }) = attempt_git(Some(worktree), &push, auth).await
        else {
            return Ok(());
        };
        // Permanent rejections carry no ambiguity.
        if !transient && !error.is_retryable() {
            return Err(error);
        }
        let ls_remote = ["ls-remote", "--", repo_url, target_ref];
        let refs = run_git_retrying(Some(worktree), &ls_remote, auth)
            .await
            .map_err(|check| {
                ws_err(
                    format!("push outcome unknown: {error}; ref check failed: {check}"),
                    false,
                )
            })?;
        let landed = refs
            .lines()
            .any(|line| line.split_once('\t') == Some((head_sha, target_ref)));
        if landed {
            return Ok(());
        }
        match delays.next() {
            Some(delay) => back_off(delay, &error).await,
            None => return Err(ws_err(error.to_string(), true)),
        }
    }
}
