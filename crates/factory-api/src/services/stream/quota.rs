//! SSE connection bulkheads, active stream gauge, and shared hub.

use std::sync::Arc;

use factory_core::events::EventBus;
use factory_core::identity::AuthContext;
use factory_core::ids::Sha256Hex;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::ApiError;
use crate::services::keyed_quota::{KeyedPermit, KeyedQuota};

/// Global cap on concurrent SSE streams.
pub const MAX_SSE_CONNECTIONS: usize = 128;
/// Per-tenant cap on concurrent SSE streams: one tenant cannot starve
/// every other tenant of the shared global pool (bulkhead).
pub const MAX_SSE_PER_TENANT: usize = 32;
/// Per-session cap on concurrent SSE streams: one authenticated session
/// (e.g. one browser tab family / scripted client) cannot hold the whole
/// per-tenant quota either.
pub const MAX_SSE_PER_SESSION: usize = 8;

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

/// Global + per-tenant + per-session SSE admission control.
///
/// A single global semaphore alone lets one tenant (or one session)
/// exhaust all 128 slots and deny service to everyone else; the
/// per-tenant/per-session counters bound each holder to its share.
/// Counters are removed when they reach zero so the maps stay bounded
/// by live streams, not by every tenant/session ever seen.
pub struct SseQuota {
    global: Arc<Semaphore>,
    tenants: Arc<KeyedQuota<Uuid>>,
    sessions: Arc<KeyedQuota<String>>,
}

impl SseQuota {
    #[must_use]
    pub fn new() -> Self {
        Self {
            global: Arc::new(Semaphore::new(MAX_SSE_CONNECTIONS)),
            tenants: KeyedQuota::new(MAX_SSE_PER_TENANT),
            sessions: KeyedQuota::new(MAX_SSE_PER_SESSION),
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
        // Guards release their slot on drop, so a failed admission
        // below needs no manual rollback of the quotas taken so far.
        let tenant = self
            .tenants
            .try_acquire(auth.tenant_id)
            .ok_or_else(|| quota_err("too many SSE connections for this tenant, retry later"))?;
        let session_guard = self
            .sessions
            .try_acquire(session_key)
            .ok_or_else(|| quota_err("too many SSE connections for this session, retry later"))?;
        Ok(SsePermit {
            _global: global,
            tenant,
            _session: session_guard,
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
    _global: OwnedSemaphorePermit,
    tenant: KeyedPermit<Uuid>,
    _session: KeyedPermit<String>,
}

impl std::fmt::Debug for SsePermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsePermit")
            .field("tenant_id", self.tenant.key())
            .finish_non_exhaustive()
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
