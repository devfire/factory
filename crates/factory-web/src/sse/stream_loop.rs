use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::http::HeaderMap;
use axum::response::sse::Event;
use factory_api::auth::hash_session_token;
use factory_api::error::ApiError;
use factory_core::events::{ChangeEvent, ChangeSubscription, TryRecvEvent};
use factory_core::identity::{AuthContext, IdentityStore};
use factory_core::ids::{RunId, Sha256Hex};
use factory_core::ports::{Clock, RunStore, WorkflowStore};
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;

use crate::WebState;

pub(crate) const SSE_CHANNEL_CAPACITY: usize = 32;
pub(crate) const SSE_ERROR_BACKOFF_INITIAL: Duration = Duration::from_millis(500);
pub(crate) const SSE_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(5);
/// How often a live stream re-validates its session and tenant binding;
/// failure (revoked/expired session, tenant change, lookup error)
/// terminates the stream. Bounds staleness at 60 s after revocation.
pub(crate) const SSE_REVALIDATE_INTERVAL: Duration = Duration::from_secs(60);
/// Fallback re-read interval when no matching notification arrives.
/// Recovers from a silently dead `LISTEN` connection or missed wake-up
/// without waiting on event-bus traffic.
pub(crate) const SSE_RESYNC_INTERVAL: Duration = Duration::from_secs(20);
/// Minimum gap between consecutive list reads on tenant-wide streams
/// (`stream_runs`, `stream_workflows`), bounding query rate under busy
/// tenants even when notifications arrive continuously.
pub(crate) const SSE_MIN_READ_GAP: Duration = Duration::from_millis(500);
/// Global cap on concurrent SSE streams.
pub(crate) const MAX_SSE_CONNECTIONS: usize = 128;
pub(crate) struct ActiveSseGuard;
impl ActiveSseGuard {
    pub(crate) fn enter() -> Self {
        metrics::gauge!("factory_sse_connections_active").increment(1.0);
        Self
    }
}
impl Drop for ActiveSseGuard {
    fn drop(&mut self) {
        metrics::gauge!("factory_sse_connections_active").decrement(1.0);
    }
}

pub(crate) fn try_acquire_sse_permit(
    slots: &Arc<Semaphore>,
) -> Result<OwnedSemaphorePermit, ApiError> {
    slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::service_unavailable("too many SSE connections, retry later"))
}

/// One re-validation of a live stream: the session must still resolve to
/// the same user/tenant the stream was opened with, and — for a per-run
/// stream (`run_id` present) — the run must still be visible in that
/// tenant. Any failure terminates the stream.
async fn stream_still_authorized(
    identity_store: &dyn IdentityStore,
    session_token_sha256: Option<&Sha256Hex>,
    auth: &AuthContext,
    clock: &dyn Clock,
    run_store: &dyn RunStore,
    run_id: Option<RunId>,
) -> bool {
    let session_ok = match session_token_sha256 {
        Some(token_sha256) => identity_store
            .resolve_session(token_sha256, clock.now())
            .await
            .is_ok_and(|record| {
                record.is_some_and(|r| r.user_id == auth.user_id && r.tenant_id == auth.tenant_id)
            }),
        None => false,
    };
    if !session_ok {
        return false;
    }
    match run_id {
        Some(id) => run_store.get_run(auth, id).await.is_ok(),
        None => true,
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WaitOutcome {
    Changed,
    Stopped,
}

pub(crate) struct SseLoop {
    pub(crate) tx: mpsc::Sender<Result<Event, Infallible>>,
    pub(crate) sub: ChangeSubscription,
    pub(crate) cancel: CancellationToken,
    pub(crate) identity_store: Arc<dyn IdentityStore>,
    pub(crate) run_store: Arc<dyn RunStore>,
    pub(crate) workflow_store: Arc<dyn WorkflowStore>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) auth: AuthContext,
    pub(crate) session_token_sha256: Option<Sha256Hex>,
    pub(crate) run_id: Option<RunId>,
    pub(crate) min_read_gap: Duration,
    pub(crate) backoff: Duration,
    pub(crate) last_revalidated: tokio::time::Instant,
}

impl SseLoop {
    /// Creates a new stream loop and subscribes to `state.event_bus`
    /// immediately — before any initial store read — so changes committed
    /// during the initial read are never missed.
    pub(crate) fn new(
        state: &WebState,
        auth: AuthContext,
        headers: &HeaderMap,
        run_id: Option<RunId>,
        min_read_gap: Duration,
    ) -> (Self, ReceiverStream<Result<Event, Infallible>>) {
        let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(SSE_CHANNEL_CAPACITY);
        let sub = state.event_bus.subscribe();
        let session_token_sha256 =
            crate::auth::cookie_session_id(headers).map(|raw| hash_session_token(&raw));
        let sse = Self {
            tx,
            sub,
            cancel: state.cancel.clone(),
            identity_store: state.api.identity_store.clone(),
            run_store: state.api.run_store.clone(),
            workflow_store: state.api.workflow_store.clone(),
            clock: state.api.clock.clone(),
            auth,
            session_token_sha256,
            run_id,
            min_read_gap,
            backoff: SSE_ERROR_BACKOFF_INITIAL,
            last_revalidated: tokio::time::Instant::now(),
        };
        (sse, ReceiverStream::new(rx))
    }

    pub(crate) async fn send(&self, event: Event) -> bool {
        tokio::select! {
            () = self.cancel.cancelled() => false,
            res = self.tx.send(Ok(event)) => res.is_ok(),
        }
    }

    async fn sleep(&self, duration: Duration) -> bool {
        tokio::select! {
            () = self.cancel.cancelled() => false,
            () = self.tx.closed() => false,
            () = tokio::time::sleep(duration) => true,
        }
    }

    pub(crate) fn reset_backoff(&mut self) {
        self.backoff = SSE_ERROR_BACKOFF_INITIAL;
    }

    /// Tells the client to back off, sleeps, and doubles the backoff up to
    /// `SSE_ERROR_BACKOFF_MAX`. Returns `false` when the stream should stop.
    pub(crate) async fn backoff_and_sleep(&mut self) -> bool {
        if !self.send(Event::default().retry(self.backoff)).await {
            return false;
        }
        if !self.sleep(self.backoff).await {
            return false;
        }
        self.backoff = self.backoff.saturating_mul(2).min(SSE_ERROR_BACKOFF_MAX);
        true
    }

    async fn revalidate_now(&mut self) -> bool {
        self.last_revalidated = tokio::time::Instant::now();
        stream_still_authorized(
            &*self.identity_store,
            self.session_token_sha256.as_ref(),
            &self.auth,
            &*self.clock,
            &*self.run_store,
            self.run_id,
        )
        .await
    }

    pub(crate) async fn revalidate_if_due(&mut self) -> bool {
        if self.last_revalidated.elapsed() < SSE_REVALIDATE_INTERVAL {
            return true;
        }
        self.revalidate_now().await
    }

    /// Drains any already-buffered notifications from `self.sub`.
    /// Returns `false` if the event bus has closed.
    fn drain_buffered(&mut self) -> bool {
        loop {
            match self.sub.try_recv() {
                TryRecvEvent::Event(_) => {}
                TryRecvEvent::Empty => return true,
                TryRecvEvent::Closed => return false,
            }
        }
    }

    /// Parks the stream until either a matching [`ChangeEvent`] arrives or
    /// `SSE_RESYNC_INTERVAL` elapses, enforcing `self.min_read_gap` before
    /// returning, periodically re-validating the session, and exiting
    /// promptly on disconnect, shutdown, or event-bus closure.
    pub(crate) async fn wait_for_change(
        &mut self,
        mut matches: impl FnMut(&ChangeEvent) -> bool,
    ) -> WaitOutcome {
        enum Wake {
            Stopped,
            Revalidate,
            Resync,
            Event(ChangeEvent),
        }

        let wait_started = tokio::time::Instant::now();
        let min_next_read = wait_started + self.min_read_gap;
        let resync_at = wait_started + SSE_RESYNC_INTERVAL;

        loop {
            let next_revalidate = self.last_revalidated + SSE_REVALIDATE_INTERVAL;

            let wake = tokio::select! {
                biased;
                () = self.cancel.cancelled() => Wake::Stopped,
                () = self.tx.closed() => Wake::Stopped,
                () = tokio::time::sleep_until(next_revalidate) => Wake::Revalidate,
                () = tokio::time::sleep_until(resync_at) => Wake::Resync,
                maybe_ev = self.sub.recv() => match maybe_ev {
                    Some(ev) => Wake::Event(ev),
                    None => Wake::Stopped,
                },
            };

            match wake {
                Wake::Stopped => return WaitOutcome::Stopped,
                Wake::Revalidate => {
                    if !self.revalidate_now().await {
                        return WaitOutcome::Stopped;
                    }
                }
                Wake::Resync => {
                    if !self.drain_buffered() {
                        return WaitOutcome::Stopped;
                    }
                    return WaitOutcome::Changed;
                }
                Wake::Event(ev) => {
                    if !matches(&ev) {
                        continue;
                    }
                    // Wait out the remainder of `min_read_gap`, draining
                    // incoming notifications so bursts coalesce into one read
                    // and do not cause spurious broadcast lag.
                    while tokio::time::Instant::now() < min_next_read {
                        tokio::select! {
                            biased;
                            () = self.cancel.cancelled() => return WaitOutcome::Stopped,
                            () = self.tx.closed() => return WaitOutcome::Stopped,
                            () = tokio::time::sleep_until(min_next_read) => break,
                            maybe_ev = self.sub.recv() => {
                                if maybe_ev.is_none() {
                                    return WaitOutcome::Stopped;
                                }
                            }
                        }
                    }
                    if !self.drain_buffered() {
                        return WaitOutcome::Stopped;
                    }
                    return WaitOutcome::Changed;
                }
            }
        }
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.cancel.is_cancelled() || self.tx.is_closed()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn sse_cap_rejects_additional_streams_with_503() {
        let slots = Arc::new(Semaphore::new(1));
        let _held = try_acquire_sse_permit(&slots).unwrap();
        let err = try_acquire_sse_permit(&slots).unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
    }
}
