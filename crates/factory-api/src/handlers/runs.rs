use axum::Json;
use axum::extract::{Extension, Path, Query, State};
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
use crate::handlers::{ApiJson, IdempotencyKeyHeader, idempotent_json, validate_limit};

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
pub struct ListRunsQuery {
    /// Maximum number of runs to return (1..=200, default 50).
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
pub struct ListEventsQuery {
    /// Return events with `seq > after_seq` (default 0).
    pub after_seq: Option<i64>,
    /// Maximum number of events per page (1..=500, default 100).
    pub limit: Option<u32>,
}

/// Submit a new workflow run idempotently under `(principal, Idempotency-Key)`.
///
/// # Errors
///
/// Returns [`ApiError`] with `400` if the `Idempotency-Key` header is missing or invalid,
/// `422` if the request body fails domain validation, or the store-mapped status (including
/// `409` for an idempotency conflict/in-progress key and `500` for storage failures) if
/// creating the run fails.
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
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Referenced saved workflow or revision not found", body = ProblemDetails),
        (
            status = 409,
            description = "Idempotency payload conflict, request in progress, or referenced workflow is archived",
            body = ProblemDetails,
            headers(
                ("Retry-After" = Option<u64>, description = "Seconds to wait when an identical idempotency key is still in progress")
            )
        ),
        (status = 413, description = "Request body exceeds maximum size", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn create_run(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    IdempotencyKeyHeader(key): IdempotencyKeyHeader,
    ApiJson(body): ApiJson<CreateRunApiRequest>,
) -> Result<Response, ApiError> {
    let llm_provider_ids = body.llm_provider_ids.clone();
    let mcp_server_ids = body.mcp_server_ids.clone();
    if mcp_server_ids.len() > 64 {
        return Err(ApiError::unprocessable("mcp_server_ids exceeds max 64"));
    }
    let domain_req = body.into_domain(state.config.allow_local_repos)?;

    if !llm_provider_ids.is_empty() || !mcp_server_ids.is_empty() {
        use factory_core::model::RunWorkflowSource;
        if matches!(domain_req.workflow, RunWorkflowSource::Saved { .. }) {
            return Err(ApiError::unprocessable(
                "llm_provider_ids/mcp_server_ids are only valid on inline runs",
            ));
        }
        // No pre-validation here: the PG store validates same-tenant /
        // enabled / ≤1-per-kind inside the idempotent creation
        // transaction, after the replay lookup. A pre-check would break
        // idempotent retries (404) if a provider was deleted/disabled
        // after the original creation, and races with concurrent
        // deletion (raw FK 500).
    }

    let outcome = state
        .run_store
        .create_run_idempotent_with_attachments(
            &auth,
            &key,
            &domain_req,
            &llm_provider_ids,
            &mcp_server_ids,
            state.clock.now(),
        )
        .await?;

    Ok(idempotent_json::<_, RunResponse>(outcome))
}

/// List recent workflow runs.
///
/// # Errors
///
/// Returns [`ApiError`] with `422` if `limit` is outside `1..=200`, or with the store-mapped
/// status (including `500` for storage failures) if listing runs fails.
#[utoipa::path(
    get,
    path = "/v1/runs",
    tag = "runs",
    security(("bearer" = [])),
    params(ListRunsQuery),
    responses(
        (status = 200, description = "Workflow runs list", body = RunListResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
    )
)]
pub async fn list_runs(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ListRunsQuery>,
) -> Result<Json<RunListResponse>, ApiError> {
    let limit = validate_limit(query.limit, DEFAULT_RUNS_LIST_LIMIT, MAX_RUNS_LIST_LIMIT)?;
    let runs = state.run_store.list_runs(&auth, limit).await?;

    Ok(Json(RunListResponse {
        runs: runs.into_iter().map(RunResponse::from).collect(),
    }))
}

/// Fetch a workflow run together with its tasks and latest approval gate.
///
/// # Errors
///
/// Returns [`ApiError`] with `404` if the run is not found, or with the store-mapped status
/// (including `500` for storage failures) if the run, task, or approval lookup fails.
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
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Workflow run not found", body = ProblemDetails),
    )
)]
pub async fn get_run_detail(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(run_id): Path<Uuid>,
) -> Result<Json<RunDetailResponse>, ApiError> {
    let id = RunId::from_uuid(run_id);
    let run = state.run_store.get_run(&auth, id).await?;
    let tasks = state.run_store.list_tasks(&auth, id).await?;
    let latest_approval = state.run_store.get_latest_approval(&auth, id).await?;
    let artifacts = state
        .artifact_store
        .list_artifact_summaries(&auth, id)
        .await?;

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
///
/// # Errors
///
/// Returns [`ApiError`] with `422` if `after_seq` is negative or `limit` is outside
/// `1..=500`, `404` if the run is not found, or the store-mapped status (including `500` for
/// storage failures) if the run lookup or event listing fails.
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
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Workflow run not found", body = ProblemDetails),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
    )
)]
pub async fn list_events(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(run_id): Path<Uuid>,
    Query(query): Query<ListEventsQuery>,
) -> Result<Json<EventListResponse>, ApiError> {
    let after_seq = query.after_seq.unwrap_or(0);
    if after_seq < 0 {
        return Err(ApiError::unprocessable("after_seq must be >= 0"));
    }
    let limit = validate_limit(
        query.limit,
        DEFAULT_EVENTS_LIST_LIMIT,
        MAX_EVENTS_LIST_LIMIT,
    )?;

    let id = RunId::from_uuid(run_id);
    // Existence precheck so nonexistent runs return 404 instead of an empty page.
    let _ = state.run_store.get_run(&auth, id).await?;

    // Request limit + 1 (port allows up to 501) so `has_more` is exact even at limit == 500.
    let mut rows = state
        .run_store
        .list_events(&auth, id, after_seq, limit.saturating_add(1))
        .await?;

    let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
    let has_more = rows.len() > limit_usize;
    if has_more {
        rows.truncate(limit_usize);
    }
    let next_after_seq = rows.last().map_or(after_seq, |e| e.seq);

    Ok(Json(EventListResponse {
        events: rows.into_iter().map(EventResponse::from).collect(),
        next_after_seq,
        has_more,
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
