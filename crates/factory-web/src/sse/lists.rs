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

use super::session_ref;
use crate::WebState;
use crate::ui::{MAX_UI_RUNS, MAX_UI_WORKFLOW_RUNS, runs_snapshot, workflows_snapshot};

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
        drive_runs_stream(sse).await;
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
    StreamLoop::new(
        &state.api.streams,
        state.api.identity_store.clone(),
        state.api.runs(),
        state.api.clock.clone(),
        StreamScope {
            auth,
            session,
            run_id: None,
            min_read_gap: SSE_MIN_READ_GAP,
        },
    )
}

#[allow(clippy::unnecessary_wraps)] // The list streams' item type.
fn retry(delay: std::time::Duration) -> Result<Event, Infallible> {
    Ok(Event::default().retry(delay))
}

async fn drive_runs_stream(mut sse: ListLoop) {
    let my_tenant = sse.auth().tenant_id;
    let mut last_signature: Option<String> = None;
    loop {
        if !sse.revalidate_if_due().await {
            break;
        }
        let runs = match sse.runs().list_summaries(sse.auth(), MAX_UI_RUNS).await {
            Ok(runs) => runs,
            Err(err) => {
                // Keep the stream open and tell the client to back off;
                // tearing it down would cause an immediate reconnect storm.
                tracing::warn!(
                    tenant_id = %my_tenant,
                    error = %err.detail,
                    "sse runs stream list_run_summaries failed"
                );
                if !sse.backoff_and_sleep(retry).await {
                    break;
                }
                continue;
            }
        };
        sse.reset_backoff();
        let snapshot = match runs_snapshot(&runs) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                // Serialization of plain strings/numbers cannot
                // fail; treat as a transient store error anyway.
                tracing::warn!(
                    tenant_id = %my_tenant,
                    error = %err,
                    "sse runs stream snapshot serialization failed"
                );
                if !sse.backoff_and_sleep(retry).await {
                    break;
                }
                continue;
            }
        };
        if last_signature.as_deref() != Some(snapshot.signature.as_str()) {
            let sse_ev = Event::default().event("runs").data(snapshot.json);
            last_signature = Some(snapshot.signature);
            if !sse.send(Ok(sse_ev)).await {
                break;
            }
        }
        match sse
            .wait_for_change(|ev| match ev {
                ChangeEvent::Run { tenant_id, .. } => *tenant_id == my_tenant,
                ChangeEvent::Resync => true,
                ChangeEvent::Workflow { .. } | ChangeEvent::WorkItem { .. } => false,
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
        drive_workflows_stream(sse, workflows).await;
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

async fn drive_workflows_stream(mut sse: ListLoop, workflows: WorkflowService) {
    let my_tenant = sse.auth().tenant_id;
    let mut last_signature: Option<String> = None;
    loop {
        if !sse.revalidate_if_due().await {
            break;
        }
        let saved = match workflows
            .list(sse.auth(), None, MAX_WORKFLOWS_LIST_LIMIT)
            .await
        {
            Ok(saved) => saved,
            Err(err) => {
                // Keep the stream open and tell the client to back off;
                // tearing it down would cause an immediate reconnect storm.
                tracing::warn!(
                    tenant_id = %my_tenant,
                    error = %err.detail,
                    "sse workflows stream list_workflows failed"
                );
                if !sse.backoff_and_sleep(retry).await {
                    break;
                }
                continue;
            }
        };
        // Snapshots are derived from the run list (any inline run adds
        // one); count distinct shas over the same window the SSR
        // page scans via the lightweight count query, without loading
        // every run's YAML/prompt per tick per client.
        // Backoff is only reset after *all* store queries succeed, so a
        // failing snapshot count still escalates the backoff.
        let snapshots_total = match sse
            .runs()
            .count_inline_snapshots(sse.auth(), MAX_UI_WORKFLOW_RUNS)
            .await
        {
            Ok(count) => count,
            Err(err) => {
                tracing::warn!(
                    tenant_id = %my_tenant,
                    error = %err.detail,
                    "sse workflows stream snapshot count failed"
                );
                if !sse.backoff_and_sleep(retry).await {
                    break;
                }
                continue;
            }
        };
        sse.reset_backoff();
        let snapshots_total = usize::try_from(snapshots_total).unwrap_or(usize::MAX);
        let snapshot = match workflows_snapshot(&saved, snapshots_total) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                // Serialization of plain strings/numbers cannot
                // fail; treat as a transient store error anyway.
                tracing::warn!(
                    tenant_id = %my_tenant,
                    error = %err,
                    "sse workflows stream snapshot serialization failed"
                );
                if !sse.backoff_and_sleep(retry).await {
                    break;
                }
                continue;
            }
        };
        if last_signature.as_deref() != Some(snapshot.signature.as_str()) {
            let sse_ev = Event::default().event("workflows").data(snapshot.json);
            last_signature = Some(snapshot.signature);
            if !sse.send(Ok(sse_ev)).await {
                break;
            }
        }
        match sse
            .wait_for_change(|ev| match ev {
                ChangeEvent::Workflow { tenant_id, .. } => *tenant_id == my_tenant,
                // A newly created run (seq == 1) may add an inline workflow snapshot.
                ChangeEvent::Run { tenant_id, seq, .. } => *tenant_id == my_tenant && *seq == 1,
                ChangeEvent::Resync => true,
                ChangeEvent::WorkItem { .. } => false,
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
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use factory_core::events::BroadcastEventBus;
    use factory_core::ids::{RunId, WorkflowId};
    use factory_core::model::RunStatus;
    use tokio_stream::StreamExt;
    use tokio_util::sync::CancellationToken;

    use crate::sse::test_support::*;
    use factory_api::services::stream::SSE_RESYNC_INTERVAL;

    #[tokio::test(start_paused = true)]
    async fn runs_stream_recovers_from_missed_notification_via_periodic_resync() {
        let bus = BroadcastEventBus::default();
        let cancel = CancellationToken::new();
        let store = Arc::new(FakeStore::new(vec![], vec![]));
        let (sse, mut body, auth) =
            build_list_loop(store.clone(), &bus, cancel.clone(), None, SSE_MIN_READ_GAP).await;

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
        let (sse, mut body, auth) =
            build_list_loop(store.clone(), &bus, cancel.clone(), None, SSE_MIN_READ_GAP).await;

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
        let (sse, mut body, auth) =
            build_list_loop(store.clone(), &bus, cancel.clone(), None, SSE_MIN_READ_GAP).await;

        let driver = tokio::spawn(drive_workflows_stream(
            sse,
            WorkflowService::new(store.clone(), Arc::new(FixedClock)),
        ));

        // Wait for initial snapshot (read #1 at t = 0).
        let first = body.next().await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&first).contains("\"total\":0"));
        assert_eq!(store.list_workflows_calls.load(Ordering::SeqCst), 1);
        // The snapshot count must come from the lightweight query, not
        // a full `list_runs` scan loading every run's YAML/prompt.
        assert_eq!(store.count_snapshot_shas_calls.load(Ordering::SeqCst), 1);
        assert_eq!(store.list_runs_calls.load(Ordering::SeqCst), 0);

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
