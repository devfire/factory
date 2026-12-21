use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use factory_api::auth::hash_session_token;
use factory_api::dto::MAX_WORKFLOWS_LIST_LIMIT;
use factory_api::error::ApiError;
use factory_core::events::{ChangeEvent, ChangeSubscription, TryRecvEvent};
use factory_core::identity::{AuthContext, IdentityStore};
use factory_core::ids::{RunId, Sha256Hex};
use factory_core::ports::{Clock, RunStore, WorkflowStore};
use serde::Deserialize;
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::WebState;
use crate::ui::{MAX_UI_RUNS, MAX_UI_WORKFLOW_RUNS, runs_snapshot, workflows_snapshot};

const SSE_CHANNEL_CAPACITY: usize = 32;
const SSE_BATCH_LIMIT: u32 = 100;
const SSE_ERROR_BACKOFF_INITIAL: Duration = Duration::from_millis(500);
const SSE_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(5);
/// How often a live stream re-validates its session and tenant binding;
/// failure (revoked/expired session, tenant change, lookup error)
/// terminates the stream. Bounds staleness at 60 s after revocation.
const SSE_REVALIDATE_INTERVAL: Duration = Duration::from_secs(60);
/// Global cap on concurrent SSE streams.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitOutcome {
    Changed,
    Stopped,
}

struct SseLoop {
    tx: mpsc::Sender<Result<Event, Infallible>>,
    sub: ChangeSubscription,
    cancel: CancellationToken,
    identity_store: Arc<dyn IdentityStore>,
    run_store: Arc<dyn RunStore>,
    workflow_store: Arc<dyn WorkflowStore>,
    clock: Arc<dyn Clock>,
    auth: AuthContext,
    session_token_sha256: Option<Sha256Hex>,
    run_id: Option<RunId>,
    backoff: Duration,
    last_revalidated: tokio::time::Instant,
}

impl SseLoop {
    /// Creates a new stream loop and subscribes to `state.event_bus`
    /// immediately — before any initial store read — so changes committed
    /// during the initial read are never missed.
    fn new(
        state: &WebState,
        auth: AuthContext,
        headers: &HeaderMap,
        run_id: Option<RunId>,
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
            backoff: SSE_ERROR_BACKOFF_INITIAL,
            last_revalidated: tokio::time::Instant::now(),
        };
        (sse, ReceiverStream::new(rx))
    }

    async fn send(&self, event: Event) -> bool {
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

    fn reset_backoff(&mut self) {
        self.backoff = SSE_ERROR_BACKOFF_INITIAL;
    }

    /// Tells the client to back off, sleeps, and doubles the backoff up to
    /// `SSE_ERROR_BACKOFF_MAX`. Returns `false` when the stream should stop.
    async fn backoff_and_sleep(&mut self) -> bool {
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

    async fn revalidate_if_due(&mut self) -> bool {
        if self.last_revalidated.elapsed() < SSE_REVALIDATE_INTERVAL {
            return true;
        }
        self.revalidate_now().await
    }

    /// Parks the stream with zero store queries until a matching [`ChangeEvent`]
    /// arrives, while periodically re-validating the session and exiting
    /// promptly on disconnect, shutdown, or event-bus closure.
    async fn wait_for_change(&mut self, mut matches: impl FnMut(&ChangeEvent) -> bool) -> WaitOutcome {
        enum Wake {
            Stopped,
            Revalidate,
            Event(ChangeEvent),
        }

        loop {
            let next_revalidate = self.last_revalidated + SSE_REVALIDATE_INTERVAL;

            let wake = tokio::select! {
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
                    // Coalesce any already-buffered notifications so a multi-event
                    // burst triggers a single store read instead of N.
                    loop {
                        match self.sub.try_recv() {
                            TryRecvEvent::Event(_) => {}
                            TryRecvEvent::Empty => break,
                            TryRecvEvent::Closed => return WaitOutcome::Stopped,
                        }
                    }
                    return WaitOutcome::Changed;
                }
            }
        }
    }

    fn is_stopped(&self) -> bool {
        self.cancel.is_cancelled() || self.tx.is_closed()
    }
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
    let cursor = initial_cursor(&headers, &query)?;

    let permit = try_acquire_sse_permit(&state.sse_slots)?;

    let id = RunId::from_uuid(run_id);
    let _ = state
        .api
        .run_store
        .get_run(&auth, id)
        .await
        .map_err(|e| ApiError::from_store(e, None))?;
    let (sse, stream) = SseLoop::new(&state, auth, &headers, Some(id));

    tokio::spawn(async move {
        let _permit = permit;
        let _guard = ActiveSseGuard::enter();
        drive_run_events_stream(sse, id, cursor).await;
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

async fn drive_run_events_stream(mut sse: SseLoop, id: RunId, mut cursor: i64) {
    let my_tenant = sse.auth.tenant_id;
    loop {
        if !sse.revalidate_if_due().await {
            break;
        }
        let events = if let Ok(events) = sse
            .run_store
            .list_events(&sse.auth, id, cursor, SSE_BATCH_LIMIT)
            .await
        {
            sse.reset_backoff();
            events
        } else if !sse.backoff_and_sleep().await {
            break;
        } else {
            continue;
        };
        let full_batch = events.len() >= usize::try_from(SSE_BATCH_LIMIT).unwrap_or(usize::MAX);
        let mut last_event: Option<(i64, String)> = None;
        for ev in events {
            cursor = ev.seq;
            last_event = Some((ev.seq, ev.event_type.clone()));
            let Ok(sse_ev) = Event::default()
                .id(ev.seq.to_string())
                .event(ev.event_type)
                .json_data(ev.payload_json)
            else {
                continue;
            };
            if !sse.send(sse_ev).await {
                return;
            }
        }
        // Normalized wake-up for UI clients: named domain events cannot
        // be wildcard-listened to from `EventSource`, so one `change`
        // per batch tells the page to refetch the run fragment. Raw
        // domain events above stay for existing stream consumers.
        if let Some((seq, event_type)) = last_event {
            let Ok(change_ev) = Event::default()
                .id(seq.to_string())
                .event("change")
                .json_data(serde_json::json!({
                    "seq": seq,
                    "event_type": event_type,
                    "run_id": id.as_uuid(),
                }))
            else {
                break;
            };
            if !sse.send(change_ev).await {
                return;
            }
        }
        if full_batch {
            if sse.is_stopped() {
                break;
            }
            continue;
        }
        if let Ok(run) = sse.run_store.get_run(&sse.auth, id).await
            && run.status.is_terminal()
        {
            // Terminal + drained: tell the client to close instead
            // of auto-reconnecting into an immediately-closing
            // stream.
            if let Ok(done_ev) = Event::default()
                .id(cursor.to_string())
                .event("done")
                .json_data(serde_json::json!({
                    "seq": cursor,
                    "run_id": id.as_uuid(),
                }))
            {
                sse.send(done_ev).await;
            }
            break;
        }
        let current_cursor = cursor;
        match sse
            .wait_for_change(|ev| match ev {
                ChangeEvent::Run {
                    tenant_id,
                    run_id,
                    seq,
                } => *tenant_id == my_tenant && *run_id == id && *seq > current_cursor,
                ChangeEvent::Resync => true,
                ChangeEvent::Workflow { .. } => false,
            })
            .await
        {
            WaitOutcome::Changed => {}
            WaitOutcome::Stopped => break,
        }
    }
}

/// Streams the tenant's run list over SSE for the index page: an immediate
/// snapshot, then a fresh `runs` event only when a domain change event
/// updates the rendered list or its aggregates. Runs until disconnect,
/// shutdown, or session loss (re-validated every `SSE_REVALIDATE_INTERVAL`).
///
/// # Errors
///
/// Returns a service-unavailable status when the global SSE connection cap
/// is reached.
pub async fn stream_runs(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let permit = try_acquire_sse_permit(&state.sse_slots)?;
    let (mut sse, stream) = SseLoop::new(&state, auth, &headers, None);

    tokio::spawn(async move {
        let _permit = permit;
        let _guard = ActiveSseGuard::enter();
        let my_tenant = sse.auth.tenant_id;
        let mut last_signature: Option<String> = None;
        loop {
            if !sse.revalidate_if_due().await {
                break;
            }
            let Ok(runs) = sse.run_store.list_runs(&sse.auth, MAX_UI_RUNS).await else {
                // Keep the stream open and tell the client to back off;
                // tearing it down would cause an immediate reconnect storm.
                if !sse.backoff_and_sleep().await {
                    break;
                }
                continue;
            };
            sse.reset_backoff();
            let Ok(snapshot) = runs_snapshot(&runs) else {
                // Serialization of plain strings/numbers cannot
                // fail; treat as a transient store error anyway.
                if !sse.backoff_and_sleep().await {
                    break;
                }
                continue;
            };
            if last_signature.as_deref() != Some(snapshot.signature.as_str()) {
                let sse_ev = Event::default().event("runs").data(snapshot.json);
                last_signature = Some(snapshot.signature);
                if !sse.send(sse_ev).await {
                    break;
                }
            }
            match sse
                .wait_for_change(|ev| match ev {
                    ChangeEvent::Run { tenant_id, .. } => *tenant_id == my_tenant,
                    ChangeEvent::Resync => true,
                    ChangeEvent::Workflow { .. } => false,
                })
                .await
            {
                WaitOutcome::Changed => {}
                WaitOutcome::Stopped => break,
            }
        }
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

/// Streams the tenant's saved-workflow list over SSE for the workflows
/// page: an immediate snapshot, then a fresh `workflows` event only when
/// a domain change event updates the rendered list (or its inline snapshot
/// count). Runs until disconnect, shutdown, or session loss (re-validated
/// every `SSE_REVALIDATE_INTERVAL`).
///
/// # Errors
///
/// Returns a service-unavailable status when the global SSE connection cap
/// is reached.
pub async fn stream_workflows(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let permit = try_acquire_sse_permit(&state.sse_slots)?;
    let (mut sse, stream) = SseLoop::new(&state, auth, &headers, None);

    tokio::spawn(async move {
        let _permit = permit;
        let _guard = ActiveSseGuard::enter();
        let my_tenant = sse.auth.tenant_id;
        let mut last_signature: Option<String> = None;
        loop {
            if !sse.revalidate_if_due().await {
                break;
            }
            let Ok(saved) = sse
                .workflow_store
                .list_workflows(&sse.auth, None, MAX_WORKFLOWS_LIST_LIMIT)
                .await
            else {
                // Keep the stream open and tell the client to back off;
                // tearing it down would cause an immediate reconnect storm.
                if !sse.backoff_and_sleep().await {
                    break;
                }
                continue;
            };
            sse.reset_backoff();
            // Snapshots are derived from the run list (any inline run adds
            // one); count distinct shas over the same window the SSR
            // page scans, without loading every run's YAML.
            let Ok(runs) = sse
                .run_store
                .list_runs(&sse.auth, MAX_UI_WORKFLOW_RUNS)
                .await
            else {
                if !sse.backoff_and_sleep().await {
                    break;
                }
                continue;
            };
            let snapshots_total = runs
                .iter()
                .filter(|r| r.workflow_id.is_none())
                .map(|r| r.workflow_sha256.as_str())
                .collect::<std::collections::HashSet<_>>()
                .len();
            let Ok(snapshot) = workflows_snapshot(&saved, snapshots_total) else {
                // Serialization of plain strings/numbers cannot
                // fail; treat as a transient store error anyway.
                if !sse.backoff_and_sleep().await {
                    break;
                }
                continue;
            };
            if last_signature.as_deref() != Some(snapshot.signature.as_str()) {
                let sse_ev = Event::default().event("workflows").data(snapshot.json);
                last_signature = Some(snapshot.signature);
                if !sse.send(sse_ev).await {
                    break;
                }
            }
            match sse
                .wait_for_change(|ev| match ev {
                    ChangeEvent::Workflow { tenant_id, .. } => *tenant_id == my_tenant,
                    // A newly created run (seq == 1) may add an inline workflow snapshot.
                    ChangeEvent::Run { tenant_id, seq, .. } => {
                        *tenant_id == my_tenant && *seq == 1
                    }
                    ChangeEvent::Resync => true,
                })
                .await
            {
                WaitOutcome::Changed => {}
                WaitOutcome::Stopped => break,
            }
        }
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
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
