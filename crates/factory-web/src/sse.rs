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
/// Fallback re-read interval when no matching notification arrives.
/// Recovers from a silently dead `LISTEN` connection or missed wake-up
/// without waiting on event-bus traffic.
const SSE_RESYNC_INTERVAL: Duration = Duration::from_secs(20);
/// Minimum gap between consecutive list reads on tenant-wide streams
/// (`stream_runs`, `stream_workflows`), bounding query rate under busy
/// tenants even when notifications arrive continuously.
const SSE_MIN_READ_GAP: Duration = Duration::from_millis(500);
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
    min_read_gap: Duration,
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
    async fn wait_for_change(&mut self, mut matches: impl FnMut(&ChangeEvent) -> bool) -> WaitOutcome {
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
    let (sse, stream) = SseLoop::new(&state, auth, &headers, Some(id), Duration::ZERO);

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
        // Read run status *before* listing events: if the run is already
        // terminal now, every final event was committed before `list_events`
        // runs, so once we drain a non-full batch we cannot miss any trailing
        // events. Conversely, if it finishes while we are listing or sending,
        // `already_terminal` is false and we loop again to fetch the rest
        // before emitting `done`.
        let Ok(run) = sse.run_store.get_run(&sse.auth, id).await else {
            if !sse.backoff_and_sleep().await {
                break;
            }
            continue;
        };
        let already_terminal = run.status.is_terminal();
        let Ok(events) = sse
            .run_store
            .list_events(&sse.auth, id, cursor, SSE_BATCH_LIMIT)
            .await
        else {
            if !sse.backoff_and_sleep().await {
                break;
            }
            continue;
        };
        sse.reset_backoff();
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
        if already_terminal {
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
                } => *tenant_id == my_tenant && *run_id == id && *seq >= current_cursor,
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
    let (sse, stream) = SseLoop::new(&state, auth, &headers, None, SSE_MIN_READ_GAP);

    tokio::spawn(async move {
        let _permit = permit;
        let _guard = ActiveSseGuard::enter();
        drive_runs_stream(sse).await;
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

async fn drive_runs_stream(mut sse: SseLoop) {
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
    let (sse, stream) = SseLoop::new(&state, auth, &headers, None, SSE_MIN_READ_GAP);

    tokio::spawn(async move {
        let _permit = permit;
        let _guard = ActiveSseGuard::enter();
        drive_workflows_stream(sse).await;
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

async fn drive_workflows_stream(mut sse: SseLoop) {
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
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use axum::http::StatusCode;
    use chrono::{DateTime, TimeZone, Utc};
    use factory_core::error::StoreError;
    use factory_core::events::{BroadcastEventBus, EventBus};
    use factory_core::identity::{
        ExternalIdentity, NewSession, SessionKind, TenantRole,
    };
    use factory_core::identity_memory::InMemoryIdentityStore;
    use factory_core::ids::{
        AttemptId, ExternalExecutionId, IdempotencyKey, LeaseEpoch, RevisionId, TaskId, WorkerId,
        WorkflowId,
    };
    use factory_core::model::{
        ApprovalDecision, ApprovalRequest, AttemptErrorKind, AttemptStatus, ClaimedTask, CostUsd,
        CreateRunRequest, CreateWorkflowRequest, CreateWorkflowRevisionRequest, IdempotentOutcome,
        RunEvent, RunLimits, RunStatus, TaskAttempt, UpdateWorkflowMetadataRequest, Workflow,
        WorkflowDetail, WorkflowRevision, WorkflowRevisionSummary, WorkflowRun, WorkflowTask,
        WorkspaceRevision,
    };
    use factory_core::ports::{
        CompleteTaskTransition, FailTaskTransition, ScheduleRetryTransition, SweepReport,
    };
    use tokio_stream::StreamExt;

    struct FixedClock;
    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            Utc.with_ymd_and_hms(2026, 12, 21, 12, 0, 0).unwrap()
        }
    }

    struct FakeState {
        runs: Vec<WorkflowRun>,
        events: Vec<RunEvent>,
        workflows: Vec<Workflow>,
        fail_get_run_times: usize,
        finish_during_first_list_events: Option<(RunId, RunEvent)>,
    }

    struct FakeStore {
        state: Mutex<FakeState>,
        list_runs_calls: AtomicUsize,
        list_workflows_calls: AtomicUsize,
    }

    impl FakeStore {
        fn new(runs: Vec<WorkflowRun>, events: Vec<RunEvent>) -> Self {
            Self {
                state: Mutex::new(FakeState {
                    runs,
                    events,
                    workflows: vec![],
                    fail_get_run_times: 0,
                    finish_during_first_list_events: None,
                }),
                list_runs_calls: AtomicUsize::new(0),
                list_workflows_calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl RunStore for FakeStore {
        async fn create_run_idempotent(
            &self,
            _: &AuthContext,
            _: &IdempotencyKey,
            _: &CreateRunRequest,
            _: DateTime<Utc>,
        ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError> {
            unimplemented!()
        }
        async fn claim_next_task(
            &self,
            _: &WorkerId,
            _: Duration,
            _: DateTime<Utc>,
        ) -> Result<Option<ClaimedTask>, StoreError> {
            unimplemented!()
        }
        async fn renew_lease(
            &self,
            _: TaskId,
            _: &WorkerId,
            _: LeaseEpoch,
            _: Duration,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn record_attempt_started(
            &self,
            _: TaskId,
            _: &WorkerId,
            _: LeaseEpoch,
            _: &ExternalExecutionId,
            _: DateTime<Utc>,
        ) -> Result<TaskAttempt, StoreError> {
            unimplemented!()
        }
        async fn record_attempt_finished(
            &self,
            _: AttemptId,
            _: TaskId,
            _: &WorkerId,
            _: LeaseEpoch,
            _: AttemptStatus,
            _: Option<i32>,
            _: Option<CostUsd>,
            _: Option<AttemptErrorKind>,
            _: Option<Uuid>,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn complete_task_fenced(
            &self,
            _: CompleteTaskTransition,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn fail_task_fenced(
            &self,
            _: FailTaskTransition,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn schedule_retry_fenced(
            &self,
            _: ScheduleRetryTransition,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn sweep_maintenance(
            &self,
            _: DateTime<Utc>,
            _: u32,
        ) -> Result<SweepReport, StoreError> {
            unimplemented!()
        }
        async fn decide_approval_idempotent(
            &self,
            _: &AuthContext,
            _: &IdempotencyKey,
            _: RunId,
            _: &ApprovalDecision,
            _: DateTime<Utc>,
        ) -> Result<ApprovalRequest, StoreError> {
            unimplemented!()
        }
        async fn get_run(
            &self,
            _auth: &AuthContext,
            run_id: RunId,
        ) -> Result<WorkflowRun, StoreError> {
            let mut state = self.state.lock().unwrap();
            if state.fail_get_run_times > 0 {
                state.fail_get_run_times -= 1;
                return Err(StoreError::Backend {
                    message: "transient db error".to_owned(),
                    source: None,
                });
            }
            state
                .runs
                .iter()
                .find(|r| r.id == run_id)
                .cloned()
                .ok_or(StoreError::RunNotFound(run_id))
        }
        async fn list_runs(
            &self,
            _auth: &AuthContext,
            limit: u32,
        ) -> Result<Vec<WorkflowRun>, StoreError> {
            self.list_runs_calls.fetch_add(1, Ordering::SeqCst);
            let state = self.state.lock().unwrap();
            let limit = usize::try_from(limit).unwrap_or(usize::MAX);
            Ok(state.runs.iter().take(limit).cloned().collect())
        }
        async fn list_tasks(
            &self,
            _: &AuthContext,
            _: RunId,
        ) -> Result<Vec<WorkflowTask>, StoreError> {
            unimplemented!()
        }
        async fn get_latest_approval(
            &self,
            _: &AuthContext,
            _: RunId,
        ) -> Result<Option<ApprovalRequest>, StoreError> {
            unimplemented!()
        }
        async fn list_events(
            &self,
            _auth: &AuthContext,
            run_id: RunId,
            after_seq: i64,
            limit: u32,
        ) -> Result<Vec<RunEvent>, StoreError> {
            let mut state = self.state.lock().unwrap();
            let limit = usize::try_from(limit).unwrap_or(usize::MAX);
            let batch: Vec<RunEvent> = state
                .events
                .iter()
                .filter(|e| e.run_id == run_id && e.seq > after_seq)
                .take(limit)
                .cloned()
                .collect();
            if let Some((target_id, final_ev)) = state.finish_during_first_list_events.take()
                && target_id == run_id
            {
                state.events.push(final_ev);
                if let Some(run) = state.runs.iter_mut().find(|r| r.id == run_id) {
                    run.status = RunStatus::Succeeded;
                }
            }
            Ok(batch)
        }
        async fn get_revision(
            &self,
            _: &AuthContext,
            _: RevisionId,
        ) -> Result<WorkspaceRevision, StoreError> {
            unimplemented!()
        }
    }

    #[async_trait]
    impl WorkflowStore for FakeStore {
        async fn create_workflow_idempotent(
            &self,
            _: &AuthContext,
            _: &IdempotencyKey,
            _: &CreateWorkflowRequest,
            _: DateTime<Utc>,
        ) -> Result<IdempotentOutcome<WorkflowDetail>, StoreError> {
            unimplemented!()
        }
        async fn create_workflow_revision_idempotent(
            &self,
            _: &AuthContext,
            _: WorkflowId,
            _: &IdempotencyKey,
            _: &CreateWorkflowRevisionRequest,
            _: DateTime<Utc>,
        ) -> Result<IdempotentOutcome<WorkflowRevision>, StoreError> {
            unimplemented!()
        }
        async fn update_workflow_metadata(
            &self,
            _: &AuthContext,
            _: WorkflowId,
            _: &UpdateWorkflowMetadataRequest,
            _: DateTime<Utc>,
        ) -> Result<Workflow, StoreError> {
            unimplemented!()
        }
        async fn archive_workflow(
            &self,
            _: &AuthContext,
            _: WorkflowId,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn get_workflow(
            &self,
            _: &AuthContext,
            _: WorkflowId,
        ) -> Result<WorkflowDetail, StoreError> {
            unimplemented!()
        }
        async fn list_workflows(
            &self,
            _auth: &AuthContext,
            _name: Option<&str>,
            limit: u32,
        ) -> Result<Vec<Workflow>, StoreError> {
            self.list_workflows_calls.fetch_add(1, Ordering::SeqCst);
            let state = self.state.lock().unwrap();
            let limit = usize::try_from(limit).unwrap_or(usize::MAX);
            Ok(state.workflows.iter().take(limit).cloned().collect())
        }
        async fn list_workflow_revisions(
            &self,
            _: &AuthContext,
            _: WorkflowId,
            _: u32,
        ) -> Result<Vec<WorkflowRevisionSummary>, StoreError> {
            unimplemented!()
        }
        async fn get_workflow_revision(
            &self,
            _: &AuthContext,
            _: WorkflowId,
            _: u32,
        ) -> Result<WorkflowRevision, StoreError> {
            unimplemented!()
        }
        async fn list_runs_for_workflow(
            &self,
            _: &AuthContext,
            _: WorkflowId,
            _: u32,
        ) -> Result<Vec<WorkflowRun>, StoreError> {
            unimplemented!()
        }
    }

    fn make_run(tenant_id: Uuid, id: RunId, status: RunStatus) -> WorkflowRun {
        let now = FixedClock.now();
        WorkflowRun {
            id,
            tenant_id,
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "test-wf".to_owned(),
            workflow_yaml: "version: \"1\"".to_owned(),
            workflow_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            base_commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            prompt: "test".to_owned(),
            verify_command: vec![],
            status,
            limits: RunLimits::default(),
            transitions_count: 0,
            active_seconds: 0,
            cost_usd: CostUsd::ZERO,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at: now + chrono::Duration::hours(1),
        }
    }

    fn make_event(run_id: RunId, seq: i64, event_type: &str) -> RunEvent {
        RunEvent {
            seq,
            run_id,
            task_id: None,
            event_type: event_type.to_owned(),
            payload_json: serde_json::json!({ "seq": seq }),
            created_at: FixedClock.now(),
        }
    }

    async fn build_sse_loop(
        store: Arc<FakeStore>,
        bus: &BroadcastEventBus,
        cancel: CancellationToken,
        run_id: Option<RunId>,
        min_read_gap: Duration,
    ) -> (
        SseLoop,
        impl tokio_stream::Stream<Item = Result<axum::body::Bytes, axum::Error>> + Unpin,
        AuthContext,
    ) {
        let identity_store = Arc::new(InMemoryIdentityStore::default());
        let now = FixedClock.now();
        let outcome = identity_store
            .sync_login(
                "github",
                &ExternalIdentity {
                    subject: "u1".to_owned(),
                    login: "alice".to_owned(),
                    email: None,
                },
                &[],
                now,
            )
            .await
            .unwrap();
        let token_sha256 = hash_session_token("test-session-token");
        identity_store
            .create_session(&NewSession {
                token_sha256: token_sha256.clone(),
                user_id: outcome.user_id,
                tenant_id: outcome.personal_tenant_id,
                kind: SessionKind::Browser,
                expires_at: now + chrono::Duration::days(1),
                created_at: now,
            })
            .await
            .unwrap();
        let auth = AuthContext {
            user_id: outcome.user_id,
            tenant_id: outcome.personal_tenant_id,
            tenant_slug: "alice".to_owned(),
            role: TenantRole::Owner,
            login: "alice".to_owned(),
        };
        let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(SSE_CHANNEL_CAPACITY);
        let sse = SseLoop {
            tx,
            sub: bus.subscribe(),
            cancel,
            identity_store,
            run_store: store.clone(),
            workflow_store: store,
            clock: Arc::new(FixedClock),
            auth: auth.clone(),
            session_token_sha256: Some(token_sha256),
            run_id,
            min_read_gap,
            backoff: SSE_ERROR_BACKOFF_INITIAL,
            last_revalidated: tokio::time::Instant::now(),
        };
        let body = Sse::new(ReceiverStream::new(rx))
            .into_response()
            .into_body()
            .into_data_stream();
        (sse, body, auth)
    }

    async fn drain_stream_to_string(
        mut stream: impl tokio_stream::Stream<Item = Result<axum::body::Bytes, axum::Error>> + Unpin,
    ) -> String {
        let mut out = String::new();
        while let Some(chunk) = stream.next().await {
            out.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
        }
        out
    }

    #[test]
    fn sse_cap_rejects_additional_streams_with_503() {
        let slots = Arc::new(Semaphore::new(1));
        let _held = try_acquire_sse_permit(&slots).unwrap();
        let err = try_acquire_sse_permit(&slots).unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test(start_paused = true)]
    async fn run_stream_does_not_drop_final_events_when_run_finishes_mid_batch() {
        let run_id = RunId::new();
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(vec![], vec![make_event(run_id, 1, "run_started")]));
        let (sse, body, auth) =
            build_sse_loop(store.clone(), &bus, cancel.clone(), Some(run_id), Duration::ZERO).await;
        {
            let mut st = store.state.lock().unwrap();
            st.runs.push(make_run(auth.tenant_id, run_id, RunStatus::Running));
            // Simulate the run appending its final event and becoming terminal
            // after `list_events` has already snapshotted batch 1.
            st.finish_during_first_list_events =
                Some((run_id, make_event(run_id, 2, "run_succeeded")));
        }

        let driver = tokio::spawn(drive_run_events_stream(sse, run_id, 0));
        let output = drain_stream_to_string(body).await;
        driver.await.unwrap();

        assert!(output.contains("event: run_started"), "missing first event: {output}");
        assert!(
            output.contains("event: run_succeeded"),
            "final event dropped when run finished mid-batch: {output}"
        );
        assert!(
            output.contains("event: done") && output.contains("\"seq\":2"),
            "done must follow the final event seq=2: {output}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_stream_drains_full_batches_before_done_on_terminal_run() {
        let run_id = RunId::new();
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let total = i64::from(SSE_BATCH_LIMIT) + 5;
        let events: Vec<RunEvent> = (1..=total)
            .map(|seq| make_event(run_id, seq, "step_logged"))
            .collect();
        let store = Arc::new(FakeStore::new(vec![], events));
        let (sse, body, auth) =
            build_sse_loop(store.clone(), &bus, cancel.clone(), Some(run_id), Duration::ZERO).await;
        store
            .state
            .lock()
            .unwrap()
            .runs
            .push(make_run(auth.tenant_id, run_id, RunStatus::Succeeded));

        let driver = tokio::spawn(drive_run_events_stream(sse, run_id, 0));
        let output = drain_stream_to_string(body).await;
        driver.await.unwrap();

        let last_event_pos = output
            .find(&format!("\"seq\":{total}"))
            .expect("must emit final event beyond first full batch");
        let done_pos = output.find("event: done").expect("must emit done");
        assert!(
            last_event_pos < done_pos,
            "done emitted before draining all batches: {output}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_stream_recovers_from_missed_notification_via_periodic_resync() {
        let run_id = RunId::new();
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(vec![], vec![make_event(run_id, 1, "run_started")]));
        let (sse, mut body, auth) =
            build_sse_loop(store.clone(), &bus, cancel.clone(), Some(run_id), Duration::ZERO).await;
        store
            .state
            .lock()
            .unwrap()
            .runs
            .push(make_run(auth.tenant_id, run_id, RunStatus::Running));

        let driver = tokio::spawn(drive_run_events_stream(sse, run_id, 0));

        // Read initial batch (`run_started` + `change`) so the stream parks.
        let mut buf = String::new();
        while !buf.contains("event: change") {
            let chunk = body.next().await.unwrap().unwrap();
            buf.push_str(&String::from_utf8_lossy(&chunk));
        }

        // Mutate store WITHOUT publishing any ChangeEvent (simulating a dead LISTEN).
        {
            let mut st = store.state.lock().unwrap();
            st.events.push(make_event(run_id, 2, "run_succeeded"));
            st.runs[0].status = RunStatus::Succeeded;
        }

        // Advance paused time by the resync interval so the fallback timer fires.
        tokio::time::advance(SSE_RESYNC_INTERVAL).await;

        while let Some(chunk) = body.next().await {
            buf.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
        }
        driver.await.unwrap();

        assert!(buf.contains("event: run_succeeded"), "missed resync event: {buf}");
        assert!(buf.contains("event: done"), "missed done after resync: {buf}");
    }

    #[tokio::test(start_paused = true)]
    async fn run_stream_recovers_from_transient_get_run_error_on_finished_run() {
        let run_id = RunId::new();
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(vec![], vec![make_event(run_id, 1, "run_succeeded")]));
        let (sse, body, auth) =
            build_sse_loop(store.clone(), &bus, cancel.clone(), Some(run_id), Duration::ZERO).await;
        {
            let mut st = store.state.lock().unwrap();
            st.runs.push(make_run(auth.tenant_id, run_id, RunStatus::Succeeded));
            st.fail_get_run_times = 1;
        }

        let driver = tokio::spawn(drive_run_events_stream(sse, run_id, 0));
        let output = drain_stream_to_string(body).await;
        driver.await.unwrap();

        assert!(output.contains("event: run_succeeded"), "missing event after retry: {output}");
        assert!(output.contains("event: done"), "stream parked instead of finishing: {output}");
    }

    #[tokio::test(start_paused = true)]
    async fn runs_stream_recovers_from_missed_notification_via_periodic_resync() {
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(vec![], vec![]));
        let (sse, mut body, auth) = build_sse_loop(
            store.clone(),
            &bus,
            cancel.clone(),
            None,
            SSE_MIN_READ_GAP,
        )
        .await;

        let driver = tokio::spawn(drive_runs_stream(sse));

        let mut buf = String::new();
        while !buf.contains("\"total\":0") {
            let chunk = body.next().await.unwrap().unwrap();
            buf.push_str(&String::from_utf8_lossy(&chunk));
        }

        // Insert a run without publishing a ChangeEvent.
        let run_id = RunId::new();
        store
            .state
            .lock()
            .unwrap()
            .runs
            .push(make_run(auth.tenant_id, run_id, RunStatus::Running));

        tokio::time::advance(SSE_RESYNC_INTERVAL).await;

        while !buf.contains("\"total\":1") {
            let chunk = body.next().await.unwrap().unwrap();
            buf.push_str(&String::from_utf8_lossy(&chunk));
        }

        cancel.cancel();
        driver.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn runs_stream_enforces_min_read_gap_under_continuous_notifications() {
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(vec![], vec![]));
        let (sse, mut body, auth) = build_sse_loop(
            store.clone(),
            &bus,
            cancel.clone(),
            None,
            SSE_MIN_READ_GAP,
        )
        .await;

        let driver = tokio::spawn(drive_runs_stream(sse));

        // Wait for initial snapshot (read #1 at t = 0).
        let first = body.next().await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&first).contains("\"total\":0"));
        assert_eq!(store.list_runs_calls.load(Ordering::SeqCst), 1);

        // Publish continuous notifications inside the 500ms window.
        for step in 1..=4 {
            tokio::time::advance(Duration::from_millis(100)).await;
            bus.publish(ChangeEvent::Run {
                tenant_id: auth.tenant_id,
                run_id: RunId::new(),
                seq: step,
            });
            tokio::task::yield_now().await;
        }
        // Still inside 500ms (400ms elapsed): no second query yet.
        assert_eq!(store.list_runs_calls.load(Ordering::SeqCst), 1);

        // Crossing 500ms triggers exactly one coalesced read (#2).
        tokio::time::advance(Duration::from_millis(100)).await;
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert_eq!(store.list_runs_calls.load(Ordering::SeqCst), 2);

        cancel.cancel();
        driver.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn workflows_stream_enforces_min_read_gap_under_continuous_notifications() {
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(vec![], vec![]));
        let (sse, mut body, auth) = build_sse_loop(
            store.clone(),
            &bus,
            cancel.clone(),
            None,
            SSE_MIN_READ_GAP,
        )
        .await;

        let driver = tokio::spawn(drive_workflows_stream(sse));

        // Wait for initial snapshot (read #1 at t = 0).
        let first = body.next().await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&first).contains("\"total\":0"));
        assert_eq!(store.list_workflows_calls.load(Ordering::SeqCst), 1);

        // Publish continuous workflow notifications inside the 500ms window.
        for _ in 0..4 {
            tokio::time::advance(Duration::from_millis(100)).await;
            bus.publish(ChangeEvent::Workflow {
                tenant_id: auth.tenant_id,
                workflow_id: WorkflowId::new(),
            });
            tokio::task::yield_now().await;
        }
        assert_eq!(store.list_workflows_calls.load(Ordering::SeqCst), 1);

        // Crossing 500ms triggers exactly one coalesced read (#2).
        tokio::time::advance(Duration::from_millis(100)).await;
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert_eq!(store.list_workflows_calls.load(Ordering::SeqCst), 2);

        cancel.cancel();
        driver.await.unwrap();
    }
}
