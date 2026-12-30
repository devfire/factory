//! Background-loop supervision for the `serve`/`worker`/`dev` entry points.

use std::future::{Future, poll_fn};
use std::task::{Context, Poll};

use anyhow::Result;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::error;

/// Resolves when any of `tokens` is cancelled; pends forever when `tokens`
/// is empty.
fn any_cancelled(tokens: &[CancellationToken]) -> impl Future<Output = ()> + '_ {
    poll_fn(move |cx: &mut Context<'_>| {
        for token in tokens {
            let cancelled = std::pin::pin!(token.cancelled());
            if cancelled.poll(cx).is_ready() {
                return Poll::Ready(());
            }
        }
        Poll::Pending
    })
}

/// Runs `main` to completion, watching background loops and done tokens for
/// unexpected exits.
///
/// Returns `(main_output, background_failed)`. An unexpected loop exit or
/// done-token cancellation while `cancel` is still uncancelled is fatal:
/// `cancel` is triggered and `background_failed` is `true`, so the caller
/// exits non-zero for supervisor restart. Exits racing normal shutdown
/// (after `cancel`) are not failures.
pub(super) async fn supervise<F>(
    main: F,
    loops: &mut JoinSet<()>,
    cancel: &CancellationToken,
    done_tokens: &[CancellationToken],
) -> (Result<()>, bool)
where
    F: Future<Output = Result<()>>,
{
    tokio::pin!(main);
    // Guards `join_next`, which resolves immediately with `None` once the
    // set is empty; `None` alone must never fail or return.
    let mut loops_open = true;
    loop {
        tokio::select! {
            main_out = &mut main => return (main_out, false),
            joined = loops.join_next(), if loops_open => {
                match joined {
                    Some(Err(err)) => {
                        if cancel.is_cancelled() {
                            return (main.await, false);
                        }
                        error!(error = %err, "background loop panicked");
                        cancel.cancel();
                        return (main.await, true);
                    }
                    Some(Ok(())) => {
                        if cancel.is_cancelled() {
                            return (main.await, false);
                        }
                        error!("background loop exited unexpectedly");
                        cancel.cancel();
                        return (main.await, true);
                    }
                    None => {
                        loops_open = false;
                    }
                }
            }
            () = any_cancelled(done_tokens) => {
                if cancel.is_cancelled() {
                    // Done token racing normal shutdown (e.g. a loop that
                    // only ends because `cancel` fired).
                    return (main.await, false);
                }
                error!("background task ended unexpectedly");
                cancel.cancel();
                return (main.await, true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn panicking_loop_cancels_process_and_fails() {
        let cancel = CancellationToken::new();
        let mut loops = JoinSet::new();
        loops.spawn(async {
            panic!("loop boom");
        });
        let main = async {
            cancel.cancelled().await;
            Ok(())
        };
        let (main_out, failed) = supervise(main, &mut loops, &cancel, &[]).await;
        assert!(main_out.is_ok());
        assert!(failed);
        assert!(cancel.is_cancelled());
    }

    #[tokio::test]
    async fn main_completing_first_is_not_a_failure() {
        let cancel = CancellationToken::new();
        let mut loops = JoinSet::new();
        loops.spawn(async {
            std::future::pending::<()>().await;
        });
        let main = async { Ok(()) };
        let (main_out, failed) = supervise(main, &mut loops, &cancel, &[]).await;
        assert!(main_out.is_ok());
        assert!(!failed);
        assert!(!cancel.is_cancelled());
    }
}
