//! Transport-free machinery shared by every live stream: the connection
//! bulkheads, periodic session revalidation and the change-driven read loop.
//! The HTTP layers own only the SSE framing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use factory_core::events::{ChangeEvent, ChangeSubscription, EventBus, TryRecvEvent};
use factory_core::identity::{AuthContext, IdentityStore};
use factory_core::ids::{RunId, Sha256Hex};
use factory_core::ports::Clock;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::ApiError;
use crate::services::runs::RunService;

pub const SSE_CHANNEL_CAPACITY: usize = 32;
pub const SSE_ERROR_BACKOFF_INITIAL: Duration = Duration::from_millis(500);
pub const SSE_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(5);
/// Fallback re-read interval when no matching notification arrives.
/// Recovers from a silently dead `LISTEN` connection or missed wake-up
/// without waiting on event-bus traffic.
pub const SSE_RESYNC_INTERVAL: Duration = Duration::from_secs(20);
/// Minimum gap between consecutive list reads on tenant-wide streams
/// (`stream_runs`, `stream_workflows`), bounding query rate under busy
/// tenants even when notifications arrive continuously.
pub const SSE_MIN_READ_GAP: Duration = Duration::from_millis(500);
/// Global cap on concurrent SSE streams.
pub const MAX_SSE_CONNECTIONS: usize = 128;
/// Per-tenant cap on concurrent SSE streams: one tenant cannot starve
/// every other tenant of the shared global pool (bulkhead).
pub const MAX_SSE_PER_TENANT: usize = 32;
/// Per-session cap on concurrent SSE streams: one authenticated session
/// (e.g. one browser tab family / scripted client) cannot hold the whole
/// per-tenant quota either.
pub const MAX_SSE_PER_SESSION: usize = 8;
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

/// Counts a live stream in `factory_sse_connections_active` while held.
pub struct ActiveSseGuard;
impl ActiveSseGuard {
    #[must_use]
    pub fn enter() -> Self {
        metrics::gauge!("factory_sse_connections_active").increment(1.0);
        Self
    }
}
impl Drop for ActiveSseGuard {
    fn drop(&mut self) {
        metrics::gauge!("factory_sse_connections_active").decrement(1.0);
    }
}

/// The browser or CLI session a stream was opened with; revalidated while the
/// stream is live. Holds only the token hash.
#[derive(Debug, Clone)]
pub struct SessionRef(pub Sha256Hex);

/// What live streams share across `/v1` and the Web UI: the change bus, one
/// admission budget, and the shutdown signal that ends them.
#[derive(Clone)]
pub struct StreamHub {
    pub bus: Arc<dyn EventBus>,
    pub quota: Arc<SseQuota>,
    pub shutdown: CancellationToken,
}

impl StreamHub {
    #[must_use]
    pub fn new(bus: Arc<dyn EventBus>, shutdown: CancellationToken) -> Self {
        Self {
            bus,
            quota: Arc::new(SseQuota::new()),
            shutdown,
        }
    }
}

fn quota_err(detail: &'static str) -> ApiError {
    ApiError::service_unavailable(detail)
}

fn lock_counts(
    counts: &Mutex<HashMap<Uuid, usize>>,
) -> std::sync::MutexGuard<'_, HashMap<Uuid, usize>> {
    counts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn lock_session_counts(
    counts: &Mutex<HashMap<String, usize>>,
) -> std::sync::MutexGuard<'_, HashMap<String, usize>> {
    counts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Global + per-tenant + per-session SSE admission control.
///
/// A single global semaphore alone lets one tenant (or one session)
/// exhaust all 128 slots and deny service to everyone else; the
/// per-tenant/per-session counters bound each holder to its share.
/// Counters are removed when they reach zero so the maps stay bounded
/// by live streams, not by every tenant/session ever seen.
pub struct SseQuota {
    global: Arc<Semaphore>,
    tenants: Mutex<HashMap<Uuid, usize>>,
    sessions: Mutex<HashMap<String, usize>>,
}

impl SseQuota {
    #[must_use]
    pub fn new() -> Self {
        Self {
            global: Arc::new(Semaphore::new(MAX_SSE_CONNECTIONS)),
            tenants: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Non-blocking admission: `503` when any of global / tenant /
    /// session caps is reached. The returned permit releases all three
    /// quotas on drop, including early stream termination.
    ///
    /// # Errors
    ///
    /// Returns `ApiError` (503) when any cap is reached.
    pub fn try_acquire(
        self: &Arc<Self>,
        auth: &AuthContext,
        session: &SessionRef,
    ) -> Result<SsePermit, ApiError> {
        let session_key = session.0.as_str().to_owned();
        let global = self
            .global
            .clone()
            .try_acquire_owned()
            .map_err(|_| quota_err("too many SSE connections, retry later"))?;
        {
            let mut tenants = lock_counts(&self.tenants);
            if tenants.get(&auth.tenant_id).copied().unwrap_or(0) >= MAX_SSE_PER_TENANT {
                return Err(quota_err(
                    "too many SSE connections for this tenant, retry later",
                ));
            }
            *tenants.entry(auth.tenant_id).or_insert(0) += 1;
        }
        {
            let mut sessions = lock_session_counts(&self.sessions);
            if sessions.get(&session_key).copied().unwrap_or(0) >= MAX_SSE_PER_SESSION {
                drop(sessions);
                // Roll back the tenant increment above; the global
                // permit drops with the error return.
                let mut tenants = lock_counts(&self.tenants);
                if let Some(count) = tenants.get_mut(&auth.tenant_id) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        tenants.remove(&auth.tenant_id);
                    }
                }
                return Err(quota_err(
                    "too many SSE connections for this session, retry later",
                ));
            }
            *sessions.entry(session_key.clone()).or_insert(0) += 1;
        }
        Ok(SsePermit {
            quota: Arc::clone(self),
            tenant_id: auth.tenant_id,
            session_key,
            _global: global,
        })
    }
}

impl Default for SseQuota {
    fn default() -> Self {
        Self::new()
    }
}

/// One admitted SSE stream; dropping it releases the global permit and
/// the per-tenant/per-session counters.
pub struct SsePermit {
    quota: Arc<SseQuota>,
    tenant_id: Uuid,
    session_key: String,
    _global: OwnedSemaphorePermit,
}

impl std::fmt::Debug for SsePermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsePermit")
            .field("tenant_id", &self.tenant_id)
            .finish_non_exhaustive()
    }
}

impl Drop for SsePermit {
    fn drop(&mut self) {
        let mut tenants = lock_counts(&self.quota.tenants);
        if let Some(count) = tenants.get_mut(&self.tenant_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                tenants.remove(&self.tenant_id);
            }
        }
        drop(tenants);
        let mut sessions = lock_session_counts(&self.quota.sessions);
        if let Some(count) = sessions.get_mut(&self.session_key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                sessions.remove(&self.session_key);
            }
        }
    }
}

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

    /// Parks the stream until either a matching [`ChangeEvent`] arrives or
    /// `SSE_RESYNC_INTERVAL` elapses, enforcing `self.min_read_gap` before
    /// returning, periodically re-validating the session, and exiting
    /// promptly on disconnect, shutdown, or event-bus closure.
    pub async fn wait_for_change(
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
            let next_revalidate = self.revalidation.next_at();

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

    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.cancel.is_cancelled() || self.tx.is_closed()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::http::StatusCode;
    use factory_core::identity::TenantRole;

    use super::*;
    use crate::auth::hash_session_token;

    fn auth_for(tenant_id: Uuid) -> AuthContext {
        AuthContext {
            user_id: Uuid::new_v4(),
            tenant_id,
            tenant_slug: "t".to_owned(),
            role: TenantRole::Owner,
            login: "alice".to_owned(),
        }
    }

    fn session_for(token: &str) -> SessionRef {
        SessionRef(hash_session_token(token))
    }

    #[test]
    fn sse_per_session_cap_rejects_additional_streams_with_503() {
        let quota = Arc::new(SseQuota::new());
        let auth = auth_for(Uuid::new_v4());
        let session = session_for("session-a");
        let _held: Vec<_> = (0..MAX_SSE_PER_SESSION)
            .map(|_| quota.try_acquire(&auth, &session).unwrap())
            .collect();
        let err = quota.try_acquire(&auth, &session).unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        // A different session in the same tenant is unaffected.
        let other = session_for("session-b");
        assert!(quota.try_acquire(&auth, &other).is_ok());
    }

    #[test]
    fn sse_per_tenant_cap_isolates_tenants_and_releases_on_drop() {
        let quota = Arc::new(SseQuota::new());
        let tenant_a = Uuid::new_v4();
        let tenant_b = Uuid::new_v4();
        let auth_a = auth_for(tenant_a);
        let mut held = Vec::new();
        // 32 distinct sessions so the per-session cap does not bind first.
        for i in 0..MAX_SSE_PER_TENANT {
            held.push(
                quota
                    .try_acquire(&auth_a, &session_for(&format!("a-{i}")))
                    .unwrap(),
            );
        }
        let err = quota
            .try_acquire(&auth_a, &session_for("a-overflow"))
            .unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        // Another tenant still gets service (no cross-tenant starvation).
        let auth_b = auth_for(tenant_b);
        assert!(quota.try_acquire(&auth_b, &session_for("b-0")).is_ok());
        // Dropping one permit frees the tenant slot again.
        drop(held.pop().unwrap());
        assert!(
            quota
                .try_acquire(&auth_a, &session_for("a-overflow"))
                .is_ok()
        );
    }

    #[test]
    fn sse_global_cap_rejects_once_all_tenant_shares_are_full() {
        let quota = Arc::new(SseQuota::new());
        let mut held = Vec::new();
        // 4 tenants x 32 = the 128 global cap.
        for t in 0..4 {
            let auth = auth_for(Uuid::new_v4());
            for i in 0..MAX_SSE_PER_TENANT {
                held.push(
                    quota
                        .try_acquire(&auth, &session_for(&format!("t{t}-s{i}")))
                        .unwrap(),
                );
            }
        }
        let auth = auth_for(Uuid::new_v4());
        let err = quota
            .try_acquire(&auth, &session_for("overflow"))
            .unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        drop(held);
    }
}
