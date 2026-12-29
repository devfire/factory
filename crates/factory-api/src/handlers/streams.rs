//! `/v1` live snapshot streams for the run list and the work-item backlog.

use axum::extract::{Extension, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::ids::{WorkItemId, WorkflowId};
use serde::{Deserialize, Serialize};
use tokio_stream::StreamExt;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    DEFAULT_RUNS_LIST_LIMIT, DEFAULT_WORK_ITEMS_LIMIT, MAX_RUNS_LIST_LIMIT, MAX_WORK_ITEMS_LIMIT,
    RunListResponse, RunResponse, SNAPSHOT_STREAM_EVENT, WorkItemListResponse, WorkItemResponse,
    WorkPriorityDto,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::work_items::work_item_filter;
use crate::handlers::{
    ApiPath, ApiQuery, encode_run_cursor, encode_work_item_cursor, keyset_page, validate_limit,
};
use crate::services::list_stream::SnapshotItem;
use crate::services::stream::SessionRef;

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct StreamRunsQuery {
    /// Only runs of this saved workflow.
    pub workflow_id: Option<Uuid>,
    /// Number of newest runs in each snapshot (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct StreamWorkItemsQuery {
    /// Filter by current work item status, comma-separated for several.
    pub status: Option<String>,
    /// Filter by registered repository UUID.
    pub repository_id: Option<Uuid>,
    /// Filter by priority tier.
    pub priority: Option<WorkPriorityDto>,
    /// Maximum number of work items in each snapshot (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
}

/// Frames each snapshot as a `snapshot` event carrying `wire(snapshot)`.
pub(crate) fn sse<T, W>(
    items: impl tokio_stream::Stream<Item = SnapshotItem<T>> + Send + 'static,
    wire: impl Fn(T) -> W + Send + 'static,
) -> Response
where
    T: Send + 'static,
    W: Serialize,
{
    let events = items.map(move |item| match item {
        SnapshotItem::Snapshot(snapshot) => Event::default()
            .event(SNAPSHOT_STREAM_EVENT)
            .json_data(wire(snapshot)),
        SnapshotItem::Retry(delay) => Ok(Event::default().retry(delay)),
    });
    Sse::new(events)
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Follow the run list live as Server-Sent Events.
///
/// A `snapshot` event carries a `RunListResponse` of the newest runs: one on
/// connecting, then one each time that list changes. The stream ends when the
/// session stops being accessible or the server shuts down.
#[utoipa::path(
    get,
    path = "/v1/runs/events/stream",
    tag = "runs",
    security(("bearer" = [])),
    params(StreamRunsQuery),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 404, description = "Saved workflow not found", body = ProblemDetails),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_runs(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
    ApiQuery(query): ApiQuery<StreamRunsQuery>,
) -> Result<Response, ApiError> {
    let limit = validate_limit(query.limit, DEFAULT_RUNS_LIST_LIMIT, MAX_RUNS_LIST_LIMIT)?;
    let workflow_id = query.workflow_id.map(WorkflowId::from_uuid);
    let items = state
        .follow_runs(auth, session, workflow_id, limit + 1)
        .await?;
    Ok(sse(items, move |runs| {
        let (runs, next_cursor) = keyset_page(runs, limit, encode_run_cursor);
        RunListResponse {
            runs: runs.into_iter().map(RunResponse::from).collect(),
            next_cursor,
        }
    }))
}

/// Follow the work-item backlog live as Server-Sent Events.
///
/// A `snapshot` event carries a `WorkItemListResponse` of the matching items:
/// one on connecting, then one each time that list changes. The stream ends
/// when the session stops being accessible or the server shuts down.
#[utoipa::path(
    get,
    path = "/v1/work-items/events/stream",
    tag = "work-items",
    security(("bearer" = [])),
    params(StreamWorkItemsQuery),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_work_items(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
    ApiQuery(query): ApiQuery<StreamWorkItemsQuery>,
) -> Result<Response, ApiError> {
    let limit = validate_limit(query.limit, DEFAULT_WORK_ITEMS_LIMIT, MAX_WORK_ITEMS_LIMIT)?;
    let filter = work_item_filter(
        query.status.as_deref(),
        query.repository_id,
        query.priority,
        limit + 1,
        None,
    )?;
    let items = state.follow_work_items(auth, session, filter).await?;
    Ok(sse(items, move |items| {
        let (items, next_cursor) = keyset_page(items, limit, encode_work_item_cursor);
        WorkItemListResponse {
            work_items: items.into_iter().map(WorkItemResponse::from).collect(),
            next_cursor,
        }
    }))
}

/// Follow one work item live as Server-Sent Events.
///
/// A `snapshot` event carries a `WorkItemResponse`: one on connecting, then
/// one each time the item changes. The stream ends when the item or session
/// stops being accessible or the server shuts down.
#[utoipa::path(
    get,
    path = "/v1/work-items/{work_item_id}/events/stream",
    tag = "work-items",
    security(("bearer" = [])),
    params(("work_item_id" = Uuid, Path, description = "Work item UUID")),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 404, description = "Work item not found", body = ProblemDetails),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_work_item(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
    ApiPath(work_item_id): ApiPath<Uuid>,
) -> Result<Response, ApiError> {
    let items = state
        .follow_work_item(auth, session, WorkItemId::from_uuid(work_item_id))
        .await?;
    Ok(sse(items, WorkItemResponse::from))
}
