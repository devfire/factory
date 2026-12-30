//! Bounded retry for git operations that talk to a remote (issue #127).

use super::{GitFailure, Remote, attempt_git, ws_err};
use factory_core::error::HarnessError;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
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
    remote: &Remote<'_>,
) -> Result<String, HarnessError> {
    let mut delays = BACKOFF.into_iter();
    loop {
        match attempt_git(cwd, args, Some(remote)).await {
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
/// Sets `side_effect_started` right before each push attempt and clears it
/// whenever `ls-remote` confirms the remote does not hold `head_sha` (#430).
///
/// # Errors
///
/// Retryable (and without `side_effect_started`) only when the remote was
/// confirmed *not* to hold `head_sha`; an unverifiable or permanent push
/// outcome carries `side_effect_started`.
pub(super) async fn push_reconciled(
    worktree: &Path,
    remote: &Remote<'_>,
    target_ref: &str,
    head_sha: &str,
    side_effect_started: &AtomicBool,
) -> Result<(), HarnessError> {
    let push_spec = format!("HEAD:{target_ref}");
    let push = ["push", "--quiet", remote.url(), "--", &push_spec];
    let mut delays = BACKOFF.into_iter();
    side_effect_started.store(true, Ordering::SeqCst);
    loop {
        let Err(GitFailure { error, transient }) =
            attempt_git(Some(worktree), &push, Some(remote)).await
        else {
            return Ok(());
        };
        // Permanent rejections carry no ambiguity, but the push was still
        // attempted without an `ls-remote` confirmation of the remote state.
        if !transient && !error.is_retryable() {
            return Err(error.with_side_effect_started());
        }
        let ls_remote = ["ls-remote", "--", remote.url(), target_ref];
        let refs = run_git_retrying(Some(worktree), &ls_remote, remote)
            .await
            .map_err(|check| {
                ws_err(
                    format!("push outcome unknown: {error}; ref check failed: {check}"),
                    false,
                )
                .with_side_effect_started()
            })?;
        let landed = refs
            .lines()
            .any(|line| line.split_once('\t') == Some((head_sha, target_ref)));
        if landed {
            return Ok(());
        }
        // Remote confirmed not to hold `head_sha`: clear the flag before
        // backing off or returning the retryable error.
        side_effect_started.store(false, Ordering::SeqCst);
        match delays.next() {
            Some(delay) => {
                back_off(delay, &error).await;
                side_effect_started.store(true, Ordering::SeqCst);
            }
            None => return Err(ws_err(error.to_string(), true)),
        }
    }
}
