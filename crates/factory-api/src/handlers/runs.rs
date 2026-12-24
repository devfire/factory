use axum::Json;
use axum::extract::{Extension, State};
use axum::response::Response;
use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    CreateRunApiRequest, DEFAULT_EVENTS_LIST_LIMIT, DEFAULT_RUNS_LIST_LIMIT, EventListResponse,
    EventResponse, MAX_EVENTS_LIST_LIMIT, MAX_RUNS_LIST_LIMIT, RunDetailResponse, RunListResponse,
    RunResponse, TaskResponse,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{
    ApiJson, ApiPath, ApiQuery, IdempotencyKeyHeader, idempotent_json, validate_limit,
};
use crate::services::runs::validate_event_cursor;

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListRunsQuery {
    /// Maximum number of runs to return (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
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
        ("Idempotency-Key" = String, Header, description = "Client-generated idempotency key scoped per authenticated principal")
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
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
    )
)]
pub async fn list_runs(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiQuery(query): ApiQuery<ListRunsQuery>,
) -> Result<Json<RunListResponse>, ApiError> {
    let limit = validate_limit(query.limit, DEFAULT_RUNS_LIST_LIMIT, MAX_RUNS_LIST_LIMIT)?;
    let runs = state.runs().list(&auth, limit).await?;

    Ok(Json(RunListResponse {
        runs: runs.into_iter().map(RunResponse::from).collect(),
    }))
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
    let latest_approval = runs.latest_approval(&auth, id).await?;
    let artifacts = state.artifacts().summaries(&auth, id).await?;

    let tasks = tasks
        .into_iter()
        .map(|task| {
            let task_artifacts: Vec<_> = artifacts
                .iter()
                .filter(|artifact| artifact.task_id == task.id)
                .collect();
            TaskResponse::from_task_and_artifacts(task, &task_artifacts)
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
