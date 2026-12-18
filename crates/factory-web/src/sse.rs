use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use factory_api::auth::hash_session_token;
use factory_api::error::ApiError;
use factory_core::identity::{AuthContext, IdentityStore};
use factory_core::ids::{RunId, Sha256Hex};
use factory_core::model::RunStatus;
use factory_core::ports::{Clock, RunStore};
use serde::Deserialize;
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::WebState;

const SSE_CHANNEL_CAPACITY: usize = 32;
const SSE_BATCH_LIMIT: u32 = 100;
const SSE_POLL_INTERVAL: Duration = Duration::from_millis(500);
const SSE_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(5);
/// How often a live stream re-validates its session and tenant binding;
/// failure (revoked/expired session, tenant change, lookup error)
/// terminates the stream. Bounds staleness at 60 s after revocation.
const SSE_REVALIDATE_INTERVAL: Duration = Duration::from_secs(60);
/// Global cap on concurrent SSE streams; each idle stream polls the store.
pub(crate) const MAX_SSE_CONNECTIONS: usize = 128;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SseEventsQuery {
    pub after_seq: Option<i64>,
}

struct ActiveSseGuard;
impl ActiveSseGuard {
    fn enter() -> Self {
        metrics::gauge!("factory_sse_connections_active").increment(1.0);
        Self
    }
}
impl Drop for ActiveSseGuard {
    fn drop(&mut self) {
        metrics::gauge!("factory_sse_connections_active").decrement(1.0);
    }
}

fn try_acquire_sse_permit(slots: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, ApiError> {
    slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::service_unavailable("too many SSE connections, retry later"))
}

fn is_terminal(status: &RunStatus) -> bool {
    match status {
        RunStatus::Pending | RunStatus::Running | RunStatus::WaitingApproval { .. } => false,
        RunStatus::Succeeded
        | RunStatus::Failed { .. }
        | RunStatus::Cancelled
        | RunStatus::TimedOut => true,
    }
}

/// One re-validation of a live stream: the session must still resolve to
/// the same user/tenant the stream was opened with, and the run must
/// still be visible in that tenant. Any failure terminates the stream.
async fn stream_still_authorized(
    identity_store: &dyn IdentityStore,
    session_token_sha256: Option<&Sha256Hex>,
    auth: &AuthContext,
    clock: &dyn Clock,
    run_store: &dyn RunStore,
    run_id: RunId,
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
    session_ok && run_store.get_run(auth, run_id).await.is_ok()
}

/// Initial event cursor: `Last-Event-ID` header wins over `after_seq`.
fn initial_cursor(headers: &HeaderMap, query: &SseEventsQuery) -> Result<i64, ApiError> {
    let cursor = match headers.get("last-event-id") {
        Some(val) => val
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .ok_or_else(|| ApiError::unprocessable("Last-Event-ID must be an integer"))?,
        None => query.after_seq.unwrap_or(0),
    };
    if cursor < 0 {
        return Err(ApiError::unprocessable("after_seq must be >= 0"));
    }
    Ok(cursor)
}

/// Streams append-only `run_events` over SSE, replaying from `Last-Event-ID` or `after_seq`.
///
/// # Errors
///
/// Returns `ApiError` with an unprocessable status when `Last-Event-ID` is not
/// an integer or `after_seq` is negative, and the store-derived `ApiError`
/// when the run lookup fails (for example, the run does not exist or the
/// backend is unavailable), and a service-unavailable status when the
/// global SSE connection cap is reached.
pub async fn stream_run_events(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Path(run_id): Path<Uuid>,
    headers: HeaderMap,
    Query(query): Query<SseEventsQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let mut cursor = initial_cursor(&headers, &query)?;

    let permit = try_acquire_sse_permit(&state.sse_slots)?;

    let id = RunId::from_uuid(run_id);
    let _ = state
        .api
        .run_store
        .get_run(&auth, id)
        .await
        .map_err(|e| ApiError::from_store(e, None))?;
    let session_token_sha256 =
        crate::auth::cookie_session_id(&headers).map(|raw| hash_session_token(&raw));

    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(SSE_CHANNEL_CAPACITY);
    let run_store = state.api.run_store.clone();
    let identity_store = state.api.identity_store.clone();
    let clock = state.api.clock.clone();
    let cancel = state.cancel.clone();

    tokio::spawn(async move {
        let _permit = permit;
        let _guard = ActiveSseGuard::enter();
        let mut backoff = SSE_POLL_INTERVAL;
        let mut last_revalidated = tokio::time::Instant::now();
        loop {
            if last_revalidated.elapsed() >= SSE_REVALIDATE_INTERVAL {
                last_revalidated = tokio::time::Instant::now();
                let still_authorized = stream_still_authorized(
                    &*identity_store,
                    session_token_sha256.as_ref(),
                    &auth,
                    &*clock,
                    &*run_store,
                    id,
                )
                .await;
                if !still_authorized {
                    break;
                }
            }
            let events = if let Ok(events) = run_store
                .list_events(&auth, id, cursor, SSE_BATCH_LIMIT)
                .await
            {
                backoff = SSE_POLL_INTERVAL;
                events
            } else {
                // Keep the stream open and tell the client to back off;
                // tearing it down would cause an immediate reconnect storm.
                let retry_ev = Event::default().retry(backoff);
                tokio::select! {
                    () = cancel.cancelled() => break,
                    res = tx.send(Ok(retry_ev)) => if res.is_err() { break; }
                }
                tokio::select! {
                    () = cancel.cancelled() => break,
                    () = tx.closed() => break,
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = backoff.saturating_mul(2).min(SSE_ERROR_BACKOFF_MAX);
                continue;
            };
            let had_events = !events.is_empty();
            for ev in events {
                cursor = ev.seq;
                let Ok(sse_ev) = Event::default()
                    .id(ev.seq.to_string())
                    .event(ev.event_type)
                    .json_data(ev.payload_json)
                else {
                    continue;
                };
                tokio::select! {
                    () = cancel.cancelled() => return,
                    res = tx.send(Ok(sse_ev)) => if res.is_err() { return; }
                }
            }
            if !had_events {
                if let Ok(run) = run_store.get_run(&auth, id).await
                    && is_terminal(&run.status)
                {
                    break;
                }
                tokio::select! {
                    () = cancel.cancelled() => break,
                    () = tx.closed() => break,
                    () = tokio::time::sleep(SSE_POLL_INTERVAL) => {}
                }
            } else if cancel.is_cancelled() || tx.is_closed() {
                break;
            }
        }
    });

    Ok(Sse::new(ReceiverStream::new(rx)).keep_alive(KeepAlive::default()))
}

#[cfg(test)]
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
