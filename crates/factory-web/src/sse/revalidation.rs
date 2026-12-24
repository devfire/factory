//! Periodic re-validation of a live stream's session, tenant and run binding.

use std::time::Duration;

use axum::http::StatusCode;
use factory_api::error::ApiError;
use factory_api::services::runs::RunService;
use factory_core::identity::{AuthContext, IdentityStore};
use factory_core::ids::{RunId, Sha256Hex};
use factory_core::ports::Clock;
use tokio::time::Instant;

use super::stream_loop::{SSE_ERROR_BACKOFF_INITIAL, SSE_ERROR_BACKOFF_MAX};

/// How often a live stream re-validates its session and tenant binding.
/// A revoked/expired session or a tenant change terminates the stream, so
/// staleness after revocation is bounded at 60 s while the store answers.
pub(crate) const SSE_REVALIDATE_INTERVAL: Duration = Duration::from_secs(60);
/// How long a stream outlives checks that fail without an answer (store
/// errors). Short outages do not disconnect every client at once, yet a
/// revocation still takes effect when the store stays unreachable.
pub(crate) const SSE_REVALIDATE_GRACE: Duration = Duration::from_secs(60);

/// Outcome of one re-validation of a live stream.
#[derive(Debug)]
pub(crate) enum StreamAccess {
    Authorized,
    /// The store answered: the session or run is no longer accessible.
    Denied,
    /// The store could not answer, which says nothing about the session.
    Unknown(ApiError),
}

/// Checks that the session still resolves to the same user/tenant the
/// stream was opened with, and — for a per-run stream (`run_id` present) —
/// that the run is still visible in that tenant.
pub(crate) async fn check_stream_access(
    identity_store: &dyn IdentityStore,
    session_token_sha256: Option<&Sha256Hex>,
    auth: &AuthContext,
    clock: &dyn Clock,
    runs: &RunService,
    run_id: Option<RunId>,
) -> StreamAccess {
    let Some(token_sha256) = session_token_sha256 else {
        return StreamAccess::Denied;
    };
    match identity_store
        .resolve_session(token_sha256, clock.now())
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
pub(crate) struct RevalidationSchedule {
    next_at: Instant,
    outage: Option<Outage>,
}

impl RevalidationSchedule {
    /// Schedule for a stream whose request was authorized just now.
    pub(crate) fn new() -> Self {
        Self {
            next_at: Instant::now() + SSE_REVALIDATE_INTERVAL,
            outage: None,
        }
    }

    pub(crate) fn next_at(&self) -> Instant {
        self.next_at
    }

    pub(crate) fn is_due(&self) -> bool {
        Instant::now() >= self.next_at
    }

    /// Schedules the check after `access` and returns whether the stream may
    /// stay open: unknown outcomes retry with backoff until
    /// [`SSE_REVALIDATE_GRACE`] has passed since the first of them.
    #[must_use = "the stream must stop when this returns false"]
    pub(crate) fn record(&mut self, access: &StreamAccess) -> bool {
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use factory_api::auth::hash_session_token;
    use factory_core::events::BroadcastEventBus;
    use tokio_util::sync::CancellationToken;

    use crate::sse::test_support::{FakeStore, FixedClock, TEST_SESSION_TOKEN, build_sse_loop};

    #[tokio::test(start_paused = true)]
    async fn transient_session_check_error_keeps_the_stream_but_revocation_closes_it() {
        let store = Arc::new(FakeStore::new(vec![], vec![]));
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let (mut sse, _body, _auth) =
            build_sse_loop(store.clone(), &bus, cancel, None, Duration::ZERO).await;

        store.identity.fail_next_resolve_sessions(1);
        tokio::time::advance(SSE_REVALIDATE_INTERVAL).await;
        assert!(sse.revalidate_if_due().await);

        store
            .identity
            .revoke_session(&hash_session_token(TEST_SESSION_TOKEN), FixedClock.now())
            .await
            .unwrap();
        // The retry comes after the backoff, not after a full interval.
        tokio::time::advance(SSE_ERROR_BACKOFF_INITIAL).await;
        assert!(!sse.revalidate_if_due().await);
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_session_checks_close_the_stream_after_the_grace_period() {
        let store = Arc::new(FakeStore::new(vec![], vec![]));
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let (mut sse, _body, _auth) =
            build_sse_loop(store.clone(), &bus, cancel, None, Duration::ZERO).await;

        store.identity.fail_next_resolve_sessions(usize::MAX);
        tokio::time::advance(SSE_REVALIDATE_INTERVAL).await;
        let outage_started = Instant::now();
        while sse.revalidate_if_due().await {
            tokio::time::advance(SSE_ERROR_BACKOFF_MAX).await;
        }
        assert_eq!(outage_started.elapsed(), SSE_REVALIDATE_GRACE);
    }
}
