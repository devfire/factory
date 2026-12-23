use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::HeaderMap;
use axum::response::sse::Event;
use factory_api::auth::hash_session_token;
use factory_api::error::ApiError;
use factory_core::events::{ChangeEvent, ChangeSubscription, TryRecvEvent};
use factory_core::identity::{AuthContext, IdentityStore};
use factory_core::ids::{RunId, Sha256Hex};
use factory_core::ports::{Clock, RunQueryStore, WorkflowStore};
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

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
/// Per-tenant cap on concurrent SSE streams: one tenant cannot starve
/// every other tenant of the shared global pool (bulkhead).
pub(crate) const MAX_SSE_PER_TENANT: usize = 32;
/// Per-session cap on concurrent SSE streams: one authenticated session
/// (e.g. one browser tab family / scripted client) cannot hold the whole
/// per-tenant quota either.
pub(crate) const MAX_SSE_PER_SESSION: usize = 8;
/// Slow-consumer bound for [`SseLoop::send`]: a client that stops reading
/// disconnects within this long instead of blocking the send loop (and
/// holding its permit) indefinitely past the session-revocation check.
pub(crate) const SSE_SEND_TIMEOUT: Duration = Duration::from_secs(10);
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

/// Identity of one SSE quota holder for per-session accounting: the
/// session-token hash when a browser session is present, otherwise the
/// authenticated user (CLI/device sessions have no cookie to hash).
pub(crate) fn sse_session_key(auth: &AuthContext, headers: &HeaderMap) -> String {
    crate::auth::cookie_session_id(headers).map_or_else(
        || format!("user:{auth_user}", auth_user = auth.user_id),
        |raw| format!("session:{}", hash_session_token(&raw).as_str()),
    )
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
        headers: &HeaderMap,
    ) -> Result<SsePermit, ApiError> {
        let session_key = sse_session_key(auth, headers);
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

/// One re-validation of a live stream: the session must still resolve to
/// the same user/tenant the stream was opened with, and — for a per-run
/// stream (`run_id` present) — the run must still be visible in that
/// tenant. Any failure terminates the stream.
async fn stream_still_authorized(
    identity_store: &dyn IdentityStore,
    session_token_sha256: Option<&Sha256Hex>,
    auth: &AuthContext,
    clock: &dyn Clock,
    run_store: &dyn RunQueryStore,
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
    pub(crate) run_store: Arc<dyn RunQueryStore>,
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

    /// Sends one event, bounded by [`SSE_SEND_TIMEOUT`]: a slow consumer
    /// that stops reading disconnects (returns `false`) instead of
    /// blocking the loop indefinitely, holding its permit and bypassing
    /// the session-revocation check. Re-validation is also re-checked
    /// before each send, so a revocation that lands while a large batch
    /// is being sent terminates the stream before the next event.
    pub(crate) async fn send(&mut self, event: Event) -> bool {
        if !self.revalidate_if_due().await {
            return false;
        }
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => false,
            () = self.tx.closed() => false,
            res = tokio::time::timeout(SSE_SEND_TIMEOUT, self.tx.send(Ok(event))) => {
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
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use factory_core::events::BroadcastEventBus;
    use factory_core::identity::TenantRole;
    use tokio_util::sync::CancellationToken;

    use crate::sse::test_support::FakeStore;
    use crate::sse::test_support::build_sse_loop;

    fn auth_for(tenant_id: Uuid) -> AuthContext {
        AuthContext {
            user_id: Uuid::new_v4(),
            tenant_id,
            tenant_slug: "t".to_owned(),
            role: TenantRole::Owner,
            login: "alice".to_owned(),
        }
    }

    fn headers_for(session: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_str(&format!("factory_session={session}")).unwrap(),
        );
        headers
    }

    #[test]
    fn sse_per_session_cap_rejects_additional_streams_with_503() {
        let quota = Arc::new(SseQuota::new());
        let auth = auth_for(Uuid::new_v4());
        let headers = headers_for("session-a");
        let _held: Vec<_> = (0..MAX_SSE_PER_SESSION)
            .map(|_| quota.try_acquire(&auth, &headers).unwrap())
            .collect();
        let err = quota.try_acquire(&auth, &headers).unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        // A different session in the same tenant is unaffected.
        let other = headers_for("session-b");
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
                    .try_acquire(&auth_a, &headers_for(&format!("a-{i}")))
                    .unwrap(),
            );
        }
        let err = quota
            .try_acquire(&auth_a, &headers_for("a-overflow"))
            .unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        // Another tenant still gets service (no cross-tenant starvation).
        let auth_b = auth_for(tenant_b);
        assert!(quota.try_acquire(&auth_b, &headers_for("b-0")).is_ok());
        // Dropping one permit frees the tenant slot again.
        drop(held.pop().unwrap());
        assert!(
            quota
                .try_acquire(&auth_a, &headers_for("a-overflow"))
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
                        .try_acquire(&auth, &headers_for(&format!("t{t}-s{i}")))
                        .unwrap(),
                );
            }
        }
        let auth = auth_for(Uuid::new_v4());
        let err = quota
            .try_acquire(&auth, &headers_for("overflow"))
            .unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        drop(held);
    }

    #[tokio::test(start_paused = true)]
    async fn sse_send_times_out_for_slow_consumer() {
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(vec![], vec![]));
        let (mut sse, _body, _auth) =
            build_sse_loop(store, &bus, cancel, None, Duration::ZERO).await;
        // Fill the bounded channel without polling the body stream:
        // the consumer is stalled.
        for _ in 0..SSE_CHANNEL_CAPACITY {
            assert!(sse.send(Event::default().data("x")).await);
        }
        // The next send must disconnect within SSE_SEND_TIMEOUT rather
        // than blocking indefinitely.
        assert!(!sse.send(Event::default().data("overflow")).await);
    }
}
