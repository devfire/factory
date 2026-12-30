use axum::Json;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::ids::{RunId, WorkflowId};
use serde::Deserialize;
use tokio_stream::StreamExt;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    CreateRunApiRequest, DEFAULT_EVENTS_LIST_LIMIT, DEFAULT_RUNS_LIST_LIMIT, EventListResponse,
    EventResponse, MAX_EVENTS_LIST_LIMIT, MAX_RUNS_LIST_LIMIT, RUN_OUTPUT_EVENT, RUN_STREAM_DONE,
    RUN_STREAM_EVENT, RunDetailResponse, RunListResponse, RunResponse, RunStreamDoneResponse,
    TaskOutputResponse, TaskResponse,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{
    ApiJson, ApiPath, ApiQuery, IdempotencyKeyHeader, decode_run_cursor, encode_run_cursor,
    idempotent_json, keyset_page, validate_limit,
};
use crate::services::output_stream::OutputStreamItem;
use crate::services::run_stream::{RunStreamItem, initial_cursor};
use crate::services::runs::validate_event_cursor;
use crate::services::stream::SessionRef;

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListRunsQuery {
    /// Maximum number of runs to return (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
    /// Only runs started from this saved workflow.
    pub workflow_id: Option<Uuid>,
    /// Opaque pagination cursor from a previous page's `next_cursor`.
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct StreamEventsQuery {
    /// Deliver events with `seq > after_seq` (default 0). The
    /// `Last-Event-ID` header wins over this.
    #[param(minimum = 0)]
    pub after_seq: Option<i64>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListEventsQuery {
    /// Return events with `seq > after_seq` (default 0).
    #[param(minimum = 0)]
    pub after_seq: Option<i64>,
    /// Maximum number of events per page (1..=500, default 100).
    #[param(minimum = 1, maximum = 500)]
    pub limit: Option<u32>,
}

/// Submit a new workflow run idempotently under `(principal, Idempotency-Key)`.
#[utoipa::path(
    post,
    path = "/v1/runs",
    tag = "runs",
    security(("bearer" = [])),
    params(
        ("Idempotency-Key" = String, Header, description = "Client-generated idempotency key scoped per authenticated principal (1..=128 printable ASCII, no spaces)", min_length = 1, max_length = 128, pattern = "^[!-~]{1,128}$")
    ),
    request_body = CreateRunApiRequest,
    responses(
        (status = 201, description = "Workflow run created", body = RunResponse),
        (status = 200, description = "Idempotent replay of an existing workflow run", body = RunResponse),
        (status = 400, description = "Bad request or missing Idempotency-Key", body = ProblemDetails),
        (status = 403, description = "Not permitted to run against this repository", body = ProblemDetails),
        (status = 404, description = "Referenced repository, saved workflow or revision not found", body = ProblemDetails),
        (status = 409, description = "Idempotency payload conflict, request in progress, or referenced workflow is archived", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn create_run(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    IdempotencyKeyHeader(key): IdempotencyKeyHeader,
    ApiJson(body): ApiJson<CreateRunApiRequest>,
) -> Result<Response, ApiError> {
    let domain_req = body.into_domain(state.config.allow_local_repos)?;
    let outcome = state.runs().create(&auth, &key, &domain_req).await?;
    Ok(idempotent_json::<_, RunResponse>(outcome))
}

/// List recent workflow runs.
#[utoipa::path(
    get,
    path = "/v1/runs",
    tag = "runs",
    security(("bearer" = [])),
    params(ListRunsQuery),
    responses(
        (status = 200, description = "Workflow runs list", body = RunListResponse),
        (status = 404, description = "Workflow not found", body = ProblemDetails),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
    )
)]
pub async fn list_runs(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiQuery(query): ApiQuery<ListRunsQuery>,
) -> Result<Json<RunListResponse>, ApiError> {
    let limit = validate_limit(query.limit, DEFAULT_RUNS_LIST_LIMIT, MAX_RUNS_LIST_LIMIT)?;
    let after = decode_run_cursor(query.cursor.as_deref())?;
    let runs = match query.workflow_id {
        Some(id) => {
            state
                .runs()
                .list_for_workflow(&auth, WorkflowId::from_uuid(id), limit + 1, after)
                .await?
        }
        None => state.runs().list(&auth, limit + 1, after).await?,
    };
    let (runs, next_cursor) = keyset_page(runs, limit, encode_run_cursor);

    Ok(Json(RunListResponse {
        runs: runs.into_iter().map(RunResponse::from).collect(),
        next_cursor,
    }))
}

/// Cancel an active workflow run idempotently under `(principal, Idempotency-Key)`.
///
/// Pending approvals and tasks are cancelled and active leases are fenced in the
/// same transaction, so a worker stops its harness work on its next lease
/// renewal. Cancelling an already-cancelled run succeeds again; cancelling a
/// run that reached any other terminal state is refused with `409`.
///
/// A caller the run's repository excludes through its run access is refused
/// with `403`. The caller identity is always derived from the authenticated
/// Bearer principal.
#[utoipa::path(
    post,
    path = "/v1/runs/{run_id}/cancel",
    tag = "runs",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID"),
        ("Idempotency-Key" = String, Header, description = "Client-generated idempotency key scoped per authenticated principal (1..=128 printable ASCII, no spaces)", min_length = 1, max_length = 128, pattern = "^[!-~]{1,128}$")
    ),
    responses(
        (status = 200, description = "Workflow run cancelled, or cancellation replayed", body = RunResponse),
        (status = 400, description = "Bad request or missing Idempotency-Key", body = ProblemDetails),
        (status = 403, description = "Not permitted to cancel runs against this repository", body = ProblemDetails),
        (status = 404, description = "Workflow run not found", body = ProblemDetails),
        (status = 409, description = "Run already reached another terminal state, idempotency payload conflict, or request in progress", body = ProblemDetails),
        (status = 422, description = "Validation error (ill-formed Idempotency-Key)", body = ProblemDetails),
    )
)]
pub async fn cancel_run(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(run_id): ApiPath<Uuid>,
    IdempotencyKeyHeader(key): IdempotencyKeyHeader,
) -> Result<Json<RunResponse>, ApiError> {
    let run = state
        .runs()
        .cancel(&auth, &key, RunId::from_uuid(run_id))
        .await?;
    Ok(Json(run.into()))
}

/// Fetch a workflow run together with its tasks and latest approval gate.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}",
    tag = "runs",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID")
    ),
    responses(
        (status = 200, description = "Workflow run detail", body = RunDetailResponse),
        (status = 404, description = "Workflow run not found", body = ProblemDetails),
    )
)]
pub async fn get_run_detail(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(run_id): ApiPath<Uuid>,
) -> Result<Json<RunDetailResponse>, ApiError> {
    let id = RunId::from_uuid(run_id);
    let runs = state.runs();
    let run = runs.get(&auth, id).await?;
    let tasks = runs.tasks(&auth, id).await?;
    let attempts = runs.attempts(&auth, id).await?;
    let latest_approval = runs.latest_approval(&auth, id).await?;
    let artifacts = state.artifacts().summaries(&auth, id).await?;

    let tasks = tasks
        .into_iter()
        .map(|task| {
            let task_artifacts: Vec<_> = artifacts
                .iter()
                .filter(|artifact| artifact.task_id == task.id)
                .collect();
            let task_attempts: Vec<_> = attempts
                .iter()
                .filter(|attempt| attempt.task_id == task.id)
                .cloned()
                .collect();
            TaskResponse::from_task_with_attempts(task, &task_artifacts, &task_attempts)
        })
        .collect();

    Ok(Json(RunDetailResponse {
        run: run.into(),
        tasks,
        latest_approval: latest_approval.map(Into::into),
    }))
}

/// Fetch paginated append-only events for a workflow run.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}/events",
    tag = "runs",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID"),
        ListEventsQuery
    ),
    responses(
        (status = 200, description = "Paginated run events", body = EventListResponse),
        (status = 404, description = "Workflow run not found", body = ProblemDetails),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
    )
)]
pub async fn list_events(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(run_id): ApiPath<Uuid>,
    ApiQuery(query): ApiQuery<ListEventsQuery>,
) -> Result<Json<EventListResponse>, ApiError> {
    let after_seq = validate_event_cursor(query.after_seq.unwrap_or(0))?;
    let limit = validate_limit(
        query.limit,
        DEFAULT_EVENTS_LIST_LIMIT,
        MAX_EVENTS_LIST_LIMIT,
    )?;
    let page = state
        .runs()
        .event_page(&auth, RunId::from_uuid(run_id), after_seq, limit)
        .await?;

    Ok(Json(EventListResponse {
        events: page.events.into_iter().map(EventResponse::from).collect(),
        next_after_seq: page.next_after_seq,
        has_more: page.has_more,
    }))
}

/// The SSE framing of one stream item on `/v1`.
fn frame(run_id: Uuid, item: RunStreamItem) -> Option<Result<Event, axum::Error>> {
    Some(match item {
        RunStreamItem::Event(event) => Event::default()
            .id(event.seq.to_string())
            .event(RUN_STREAM_EVENT)
            .json_data(EventResponse::from(event)),
        RunStreamItem::Done { seq } => Event::default()
            .id(seq.to_string())
            .event(RUN_STREAM_DONE)
            .json_data(RunStreamDoneResponse { run_id, seq }),
        RunStreamItem::Retry(delay) => Ok(Event::default().retry(delay)),
        RunStreamItem::BatchEnd { .. } => return None,
    })
}

/// Follow a run's events live as Server-Sent Events.
///
/// Each `run_event` event carries an `EventResponse` as data and its sequence
/// number as `id`; resume with `Last-Event-ID` or `after_seq`. A `done` event
/// (`RunStreamDoneResponse`) follows the last event of a finished run. The
/// stream also ends, without `done`, when the session or run stops being
/// accessible or the server shuts down.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}/events/stream",
    tag = "runs",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID"),
        ("Last-Event-ID" = Option<i64>, Header, description = "Sequence number of the last event already received"),
        StreamEventsQuery
    ),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 404, description = "Workflow run not found", body = ProblemDetails),
        (status = 422, description = "Invalid cursor", body = ProblemDetails),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_events(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
    ApiPath(run_id): ApiPath<Uuid>,
    headers: HeaderMap,
    ApiQuery(query): ApiQuery<StreamEventsQuery>,
) -> Result<Response, ApiError> {
    let cursor = initial_cursor(headers.get("last-event-id"), query.after_seq)?;
    let items = state
        .follow_run(auth, session, RunId::from_uuid(run_id), cursor)
        .await?;
    let events = items.filter_map(move |item| frame(run_id, item));
    Ok(Sse::new(events)
        .keep_alive(KeepAlive::default())
        .into_response())
}

/// Follow the output of a run's steps while they work, as Server-Sent Events.
///
/// Each `output` event carries a `TaskOutputResponse` whose `seq` is its event
/// id. A `done` event carrying a `RunStreamDoneResponse` closes the stream once
/// the run finishes. Only recent output is retained; a step's complete output
/// is available from its logs after it ends.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}/output/stream",
    tag = "runs",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID"),
        ("Last-Event-ID" = Option<i64>, Header, description = "Sequence number of the last output already received"),
        StreamEventsQuery
    ),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 404, description = "Workflow run not found", body = ProblemDetails),
        (status = 422, description = "Invalid cursor", body = ProblemDetails),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_output(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
    ApiPath(run_id): ApiPath<Uuid>,
    headers: HeaderMap,
    ApiQuery(query): ApiQuery<StreamEventsQuery>,
) -> Result<Response, ApiError> {
    let cursor = initial_cursor(headers.get("last-event-id"), query.after_seq)?;
    let items = state
        .follow_run_output(auth, session, RunId::from_uuid(run_id), cursor)
        .await?;
    let events = items.map(move |item| output_frame(run_id, item));
    Ok(Sse::new(events)
        .keep_alive(KeepAlive::default())
        .into_response())
}

fn output_frame(run_id: Uuid, item: OutputStreamItem) -> Result<Event, axum::Error> {
    match item {
        OutputStreamItem::Chunk(chunk) => Event::default()
            .id(chunk.seq.to_string())
            .event(RUN_OUTPUT_EVENT)
            .json_data(TaskOutputResponse::from(chunk)),
        OutputStreamItem::Done { seq } => Event::default()
            .id(seq.to_string())
            .event(RUN_STREAM_DONE)
            .json_data(RunStreamDoneResponse { run_id, seq }),
        OutputStreamItem::Retry(delay) => Ok(Event::default().retry(delay)),
    }
}

#[cfg(test)]
mod tests {
    use super::{ListEventsQuery, ListRunsQuery};

    #[test]
    fn query_dtos_reject_unknown_fields() {
        assert!(serde_json::from_str::<ListRunsQuery>(r#"{"limit":1,"bogus":2}"#).is_err());
        assert!(serde_json::from_str::<ListEventsQuery>(r#"{"after_seq":0,"bogus":2}"#).is_err());
        assert!(serde_json::from_str::<ListRunsQuery>(r#"{"limit":1}"#).is_ok());
    }
}
