use std::convert::Infallible;

use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use factory_api::dto::MAX_WORKFLOWS_LIST_LIMIT;
use factory_api::error::ApiError;
use factory_api::services::stream::{
    ActiveSseGuard, SSE_MIN_READ_GAP, StreamLoop, StreamScope, WaitOutcome,
};
use factory_api::services::workflows::WorkflowService;
use factory_core::events::ChangeEvent;
use factory_core::identity::AuthContext;
use uuid::Uuid;

use super::session_ref;
use crate::WebState;
use crate::ui::{
    MAX_UI_RUNS, MAX_UI_WORKFLOW_RUNS, RunsSnapshot, WorkflowsSnapshot, runs_snapshot,
    workflows_snapshot,
};

/// Streams the tenant's run list over SSE for the index page: an immediate
/// snapshot, then a fresh `runs` event only when a domain change event
/// updates the rendered list or its aggregates. Runs until disconnect,
/// shutdown, or session loss (re-validated every `SSE_REVALIDATE_INTERVAL`).
///
/// # Errors
///
/// Returns a service-unavailable status when the global, per-tenant, or
/// per-session SSE connection cap is reached.
pub async fn stream_runs(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let session = session_ref(&headers)?;
    let permit = state.api.streams.quota.try_acquire(&auth, &session)?;
    let (sse, stream) = list_loop(&state, auth, session);

    tokio::spawn(async move {
        let _permit = permit;
        let _guard = ActiveSseGuard::enter();
        drive_list_stream(sse, List::Runs).await;
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

type ListLoop = StreamLoop<Result<Event, Infallible>>;

fn list_loop(
    state: &WebState,
    auth: AuthContext,
    session: factory_api::services::stream::SessionRef,
) -> (
    ListLoop,
    tokio_stream::wrappers::ReceiverStream<Result<Event, Infallible>>,
) {
    state.api.stream_loop(StreamScope {
        auth,
        session,
        run_id: None,
        min_read_gap: SSE_MIN_READ_GAP,
    })
}

#[allow(clippy::unnecessary_wraps)] // The list streams' item type.
fn retry(delay: std::time::Duration) -> Result<Event, Infallible> {
    Ok(Event::default().retry(delay))
}

/// One rendered read of a list.
struct ListSnapshot {
    signature: String,
    json: String,
}

/// Why a read produced no snapshot: the step that failed and its error.
struct ReadFailure {
    step: &'static str,
    error: String,
}

fn failed<E: std::fmt::Display>(step: &'static str) -> impl FnOnce(E) -> ReadFailure {
    move |error| ReadFailure {
        step,
        error: error.to_string(),
    }
}

/// The lists this module streams.
enum List {
    Runs,
    Workflows(WorkflowService),
}

impl List {
    fn event_name(&self) -> &'static str {
        match self {
            Self::Runs => "runs",
            Self::Workflows(_) => "workflows",
        }
    }

    async fn read(&self, sse: &ListLoop) -> Result<ListSnapshot, ReadFailure> {
        match self {
            Self::Runs => {
                let runs = sse
                    .runs()
                    .list_summaries(sse.auth(), MAX_UI_RUNS)
                    .await
                    .map_err(|err| failed("list_run_summaries")(err.detail))?;
                let RunsSnapshot { signature, json } =
                    runs_snapshot(&runs).map_err(failed("snapshot serialization"))?;
                Ok(ListSnapshot { signature, json })
            }
            Self::Workflows(workflows) => {
                // Every saved workflow, paging past the single-page
                // limit, like the page itself renders.
                let mut saved = Vec::new();
                let mut after = None;
                loop {
                    let page = workflows
                        .list(sse.auth(), None, MAX_WORKFLOWS_LIST_LIMIT, after)
                        .await
                        .map_err(|err| failed("list_workflows")(err.detail))?;
                    let done = page.len()
                        < usize::try_from(MAX_WORKFLOWS_LIST_LIMIT).unwrap_or(usize::MAX);
                    after = page
                        .last()
                        .map(|wf| factory_core::ports::WorkflowListCursor {
                            created_at: wf.created_at,
                            id: wf.id,
                        });
                    saved.extend(page);
                    if done {
                        break;
                    }
                }
                // Snapshots come from the one distinct-inline query the SSR
                // page renders from, so the live count and the page rows
                // describe the same set, without loading every run's
                // YAML/prompt per tick per client.
                let total = sse
                    .runs()
                    .list_inline_snapshots(sse.auth(), MAX_UI_WORKFLOW_RUNS)
                    .await
                    .map_err(|err| failed("snapshot count")(err.detail))?
                    .len();
                let WorkflowsSnapshot { signature, json } =
                    workflows_snapshot(&saved, total).map_err(failed("snapshot serialization"))?;
                Ok(ListSnapshot { signature, json })
            }
        }
    }

    fn is_changed_by(&self, event: &ChangeEvent, my_tenant: Uuid) -> bool {
        match event {
            ChangeEvent::Run { tenant_id, seq, .. } => {
                *tenant_id == my_tenant
                    && match self {
                        Self::Runs => true,
                        // A newly created run (seq == 1) may add an inline
                        // workflow snapshot.
                        Self::Workflows(_) => *seq == 1,
                    }
            }
            ChangeEvent::Workflow { tenant_id, .. } => {
                matches!(self, Self::Workflows(_)) && *tenant_id == my_tenant
            }
            ChangeEvent::Resync => true,
            ChangeEvent::WorkItem { .. }
            | ChangeEvent::Resource { .. }
            | ChangeEvent::TaskReady
            | ChangeEvent::CapacityFreed
            | ChangeEvent::TaskOutput { .. }
            | ChangeEvent::TraceSpans { .. }
            | ChangeEvent::TraceExport => false,
        }
    }
}

async fn drive_list_stream(mut sse: ListLoop, list: List) {
    let my_tenant = sse.auth().tenant_id;
    let event_name = list.event_name();
    let mut last_signature: Option<String> = None;
    loop {
        if !sse.revalidate_if_due().await {
            break;
        }
        let snapshot = match list.read(&sse).await {
            Ok(snapshot) => snapshot,
            Err(ReadFailure { step, error }) => {
                // Keep the stream open and tell the client to back off;
                // tearing it down would cause an immediate reconnect storm.
                tracing::warn!(
                    tenant_id = %my_tenant,
                    stream = event_name,
                    step,
                    error = %error,
                    "sse list stream read failed"
                );
                if !sse.backoff_and_sleep(retry).await {
                    break;
                }
                continue;
            }
        };
        // Only reset once the whole read succeeds, so a failing second query
        // still escalates the backoff.
        sse.reset_backoff();
        if last_signature.as_deref() != Some(snapshot.signature.as_str()) {
            let sse_ev = Event::default().event(event_name).data(snapshot.json);
            last_signature = Some(snapshot.signature);
            if !sse.send(Ok(sse_ev)).await {
                break;
            }
        }
        match sse
            .wait_for_change(|ev| list.is_changed_by(ev, my_tenant))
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
/// Returns a service-unavailable status when the global, per-tenant, or
/// per-session SSE connection cap is reached.
pub async fn stream_workflows(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let session = session_ref(&headers)?;
    let permit = state.api.streams.quota.try_acquire(&auth, &session)?;
    let (sse, stream) = list_loop(&state, auth, session);
    let workflows = state.api.workflows();

    tokio::spawn(async move {
        let _permit = permit;
        let _guard = ActiveSseGuard::enter();
        drive_list_stream(sse, List::Workflows(workflows)).await;
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use factory_core::events::BroadcastEventBus;
    use factory_core::ids::RunId;
    use factory_core::model::RunStatus;
    use tokio_stream::StreamExt;
    use tokio_util::sync::CancellationToken;

    use crate::sse::test_support::*;

    #[tokio::test(start_paused = true)]
    async fn runs_stream_recovers_from_missed_notification_on_resync() {
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(vec![], vec![]));
        let (sse, mut body, auth) =
            build_list_loop(store.clone(), &bus, cancel.clone(), None, SSE_MIN_READ_GAP).await;

        let driver = tokio::spawn(drive_list_stream(sse, List::Runs));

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

        // What the listener publishes once it notices it missed something.
        bus.publish(ChangeEvent::Resync);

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
        let (sse, mut body, auth) =
            build_list_loop(store.clone(), &bus, cancel.clone(), None, SSE_MIN_READ_GAP).await;

        let driver = tokio::spawn(drive_list_stream(sse, List::Runs));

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
}
