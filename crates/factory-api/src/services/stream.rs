//! Transport-free machinery shared by every live stream: the connection
//! bulkheads, periodic session revalidation and the change-driven read loop.
//! The HTTP layers own only the SSE framing.

mod quota;

pub use quota::{
    ActiveSseGuard, MAX_SSE_CONNECTIONS, MAX_SSE_PER_SESSION, MAX_SSE_PER_TENANT, SessionRef,
    SsePermit, SseQuota, StreamHub,
};

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use factory_core::events::{ChangeEvent, ChangeSubscription, TryRecvEvent};
use factory_core::identity::{AuthContext, IdentityStore};
use factory_core::ids::RunId;
use factory_core::ports::Clock;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;

use crate::error::ApiError;
use crate::services::runs::RunService;

pub const SSE_CHANNEL_CAPACITY: usize = 32;
pub const SSE_ERROR_BACKOFF_INITIAL: Duration = Duration::from_millis(500);
pub const SSE_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(5);
/// Minimum gap between consecutive list reads on tenant-wide streams
/// (`stream_runs`, `stream_workflows`), bounding query rate under busy
/// tenants even when notifications arrive continuously.
pub const SSE_MIN_READ_GAP: Duration = Duration::from_millis(500);
/// Slow-consumer bound for [`StreamLoop::send`]: a client that stops reading
/// disconnects within this long instead of blocking the send loop (and
/// holding its permit) indefinitely past the session-revocation check.
pub const SSE_SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a live stream re-validates its session and tenant binding.
/// A revoked/expired session or a tenant change terminates the stream, so
/// staleness after revocation is bounded at 60 s while the store answers.
pub const SSE_REVALIDATE_INTERVAL: Duration = Duration::from_secs(60);
/// How long a stream outlives checks that fail without an answer (store
/// errors). Short outages do not disconnect every client at once, yet a
/// revocation still takes effect when the store stays unreachable.
pub const SSE_REVALIDATE_GRACE: Duration = Duration::from_secs(60);

/// Outcome of one re-validation of a live stream.
#[derive(Debug)]
enum StreamAccess {
    Authorized,
    /// The store answered: the session or run is no longer accessible.
    Denied,
    /// The store could not answer, which says nothing about the session.
    Unknown(ApiError),
}

/// Checks that the session still resolves to the same user/tenant the
/// stream was opened with, and — for a per-run stream (`run_id` present) —
/// that the run is still visible in that tenant.
async fn check_stream_access(
    identity_store: &dyn IdentityStore,
    session: &SessionRef,
    auth: &AuthContext,
    clock: &dyn Clock,
    runs: &RunService,
    run_id: Option<RunId>,
) -> StreamAccess {
    match identity_store
        .resolve_session(&session.0, clock.now())
        .await
    {
        Ok(Some(session))
            if session.user_id == auth.user_id && session.tenant_id == auth.tenant_id => {}
        Ok(_) => return StreamAccess::Denied,
        Err(err) => return StreamAccess::Unknown(err.into()),
    }
    let Some(run_id) = run_id else {
        return StreamAccess::Authorized;
    };
    match runs.get(auth, run_id).await {
        Ok(_) => StreamAccess::Authorized,
        Err(err) if err.status == StatusCode::NOT_FOUND => StreamAccess::Denied,
        Err(err) => StreamAccess::Unknown(err),
    }
}

/// Consecutive [`StreamAccess::Unknown`] outcomes.
struct Outage {
    since: Instant,
    retry_in: Duration,
}

/// When the next re-validation is due. Separate from the query backoff,
/// which resets on every successful read.
struct RevalidationSchedule {
    next_at: Instant,
    outage: Option<Outage>,
}

impl RevalidationSchedule {
    /// Schedule for a stream whose request was authorized just now.
    fn new() -> Self {
        Self {
            next_at: Instant::now() + SSE_REVALIDATE_INTERVAL,
            outage: None,
        }
    }

    fn next_at(&self) -> Instant {
        self.next_at
    }

    fn is_due(&self) -> bool {
        Instant::now() >= self.next_at
    }

    /// Schedules the check after `access` and returns whether the stream may
    /// stay open: unknown outcomes retry with backoff until
    /// [`SSE_REVALIDATE_GRACE`] has passed since the first of them.
    #[must_use = "the stream must stop when this returns false"]
    fn record(&mut self, access: &StreamAccess) -> bool {
        let now = Instant::now();
        match access {
            StreamAccess::Authorized => {
                self.next_at = now + SSE_REVALIDATE_INTERVAL;
                self.outage = None;
                true
            }
            StreamAccess::Denied => false,
            StreamAccess::Unknown(_) => {
                let outage = self.outage.get_or_insert(Outage {
                    since: now,
                    retry_in: SSE_ERROR_BACKOFF_INITIAL,
                });
                self.next_at = now + outage.retry_in;
                outage.retry_in = outage.retry_in.saturating_mul(2).min(SSE_ERROR_BACKOFF_MAX);
                now.duration_since(outage.since) < SSE_REVALIDATE_GRACE
            }
        }
    }
}

/// Why [`StreamLoop::wait_for_change`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    Changed,
    Stopped,
}

/// One live stream: its subscription, pacing, backoff and periodic session
/// revalidation. `T` is the item handed to the HTTP layer, which owns the
/// wire framing.
pub struct StreamLoop<T> {
    tx: mpsc::Sender<T>,
    sub: ChangeSubscription,
    cancel: CancellationToken,
    identity_store: Arc<dyn IdentityStore>,
    runs: RunService,
    clock: Arc<dyn Clock>,
    auth: AuthContext,
    session: SessionRef,
    run_id: Option<RunId>,
    min_read_gap: Duration,
    backoff: Duration,
    revalidation: RevalidationSchedule,
}

/// Whose stream it is and what it watches.
pub struct StreamScope {
    pub auth: AuthContext,
    pub session: SessionRef,
    /// Set for a per-run stream: the run must stay visible.
    pub run_id: Option<RunId>,
    /// Minimum gap between consecutive reads.
    pub min_read_gap: Duration,
}

impl<T: Send> StreamLoop<T> {
    /// Creates a stream loop and subscribes to the event bus immediately —
    /// before any initial store read — so changes committed during the
    /// initial read are never missed.
    #[must_use]
    pub fn new(
        hub: &StreamHub,
        identity_store: Arc<dyn IdentityStore>,
        runs: RunService,
        clock: Arc<dyn Clock>,
        scope: StreamScope,
    ) -> (Self, ReceiverStream<T>) {
        let (tx, rx) = mpsc::channel::<T>(SSE_CHANNEL_CAPACITY);
        let sub = hub.bus.subscribe();
        let stream = Self {
            tx,
            sub,
            cancel: hub.shutdown.clone(),
            identity_store,
            runs,
            clock,
            auth: scope.auth,
            session: scope.session,
            run_id: scope.run_id,
            min_read_gap: scope.min_read_gap,
            backoff: SSE_ERROR_BACKOFF_INITIAL,
            revalidation: RevalidationSchedule::new(),
        };
        (stream, ReceiverStream::new(rx))
    }

    #[must_use]
    pub fn auth(&self) -> &AuthContext {
        &self.auth
    }

    #[must_use]
    pub fn runs(&self) -> &RunService {
        &self.runs
    }

    /// Sends one event, bounded by [`SSE_SEND_TIMEOUT`]: a slow consumer
    /// that stops reading disconnects (returns `false`) instead of
    /// blocking the loop indefinitely, holding its permit and bypassing
    /// the session-revocation check. Re-validation is also re-checked
    /// before each send, so a revocation that lands while a large batch
    /// is being sent terminates the stream before the next event.
    pub async fn send(&mut self, item: T) -> bool {
        if !self.revalidate_if_due().await {
            return false;
        }
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => false,
            () = self.tx.closed() => false,
            res = tokio::time::timeout(SSE_SEND_TIMEOUT, self.tx.send(item)) => {
                matches!(res, Ok(Ok(())))
            }
        }
    }

    async fn sleep(&self, duration: Duration) -> bool {
        tokio::select! {
            () = self.cancel.cancelled() => false,
            () = self.tx.closed() => false,
            () = tokio::time::sleep(duration) => true,
        }
    }

    pub fn reset_backoff(&mut self) {
        self.backoff = SSE_ERROR_BACKOFF_INITIAL;
    }

    /// Tells the client to back off, sleeps, and doubles the backoff up to
    /// `SSE_ERROR_BACKOFF_MAX`. Returns `false` when the stream should stop.
    /// `retry` builds the item announcing the delay.
    pub async fn backoff_and_sleep(&mut self, retry: impl FnOnce(Duration) -> T + Send) -> bool {
        if !self.send(retry(self.backoff)).await {
            return false;
        }
        if !self.sleep(self.backoff).await {
            return false;
        }
        self.backoff = self.backoff.saturating_mul(2).min(SSE_ERROR_BACKOFF_MAX);
        true
    }

    /// Checks the stream's session, tenant and run binding now. Returns
    /// `false` when the stream must stop.
    async fn revalidate_now(&mut self) -> bool {
        let access = check_stream_access(
            &*self.identity_store,
            &self.session,
            &self.auth,
            &*self.clock,
            &self.runs,
            self.run_id,
        )
        .await;
        let keep_open = self.revalidation.record(&access);
        if let StreamAccess::Unknown(err) = &access {
            tracing::warn!(
                tenant_id = %self.auth.tenant_id,
                error = %err.detail,
                keep_open,
                "sse stream re-validation failed"
            );
        }
        keep_open
    }

    pub async fn revalidate_if_due(&mut self) -> bool {
        if !self.revalidation.is_due() {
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

    /// Parks the stream until a matching [`ChangeEvent`] arrives (the bus
    /// sends [`ChangeEvent::Resync`] when notifications may have been
    /// missed; there is no timed re-read), enforcing `self.min_read_gap` before
    /// returning, periodically re-validating the session, and exiting
    /// promptly on disconnect, shutdown, or event-bus closure.
    pub async fn wait_for_change(
        &mut self,
        mut matches: impl FnMut(&ChangeEvent) -> bool,
    ) -> WaitOutcome {
        enum Wake {
            Stopped,
            Revalidate,
            Event(ChangeEvent),
        }

        let wait_started = tokio::time::Instant::now();
        let min_next_read = wait_started + self.min_read_gap;

        loop {
            let next_revalidate = self.revalidation.next_at();

            let wake = tokio::select! {
                biased;
                () = self.cancel.cancelled() => Wake::Stopped,
                () = self.tx.closed() => Wake::Stopped,
                () = tokio::time::sleep_until(next_revalidate) => Wake::Revalidate,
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

    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.cancel.is_cancelled() || self.tx.is_closed()
    }
}
