use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use factory_core::ids::WorkflowId;
use factory_core::model::IdempotentOutcome;
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    CreateWorkflowRevisionApiRequest, DEFAULT_WORKFLOWS_LIST_LIMIT, MAX_WORKFLOWS_LIST_LIMIT,
    WorkflowRevisionListResponse, WorkflowRevisionResponse, WorkflowRevisionSummaryResponse,
};
use crate::error::{ApiError, ProblemDetails, RequestId};
use crate::handlers::{ApiJson, extract_idempotency_key};
use factory_core::identity::AuthContext;

#[derive(Debug, Deserialize, IntoParams)]
pub struct ListRevisionsQuery {
    /// Maximum number of revisions to return (1..=200, default 50).
    pub limit: Option<u32>,
}

/// List revision summaries for a workflow in descending revision order.
///
/// # Errors
///
/// Returns [`ApiError`] with `422` if `limit` is outside `1..=200`, `404` if the workflow is not
/// found, or the store-mapped status if listing fails.
#[utoipa::path(
    get,
    path = "/v1/workflows/{workflow_id}/revisions",
    tag = "workflows",
    security(("bearer" = [])),
    params(
        ("workflow_id" = Uuid, Path, description = "Workflow UUID"),
        ListRevisionsQuery
    ),
    responses(
        (status = 200, description = "Workflow revisions", body = WorkflowRevisionListResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Workflow not found", body = ProblemDetails),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails)
    )
)]
pub async fn list_workflow_revisions(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(workflow_id): Path<Uuid>,
    Query(query): Query<ListRevisionsQuery>,
) -> Result<Json<WorkflowRevisionListResponse>, ApiError> {
    let limit = query.limit.unwrap_or(DEFAULT_WORKFLOWS_LIST_LIMIT);
    if !(1..=MAX_WORKFLOWS_LIST_LIMIT).contains(&limit) {
        return Err(ApiError::unprocessable(format!(
            "limit must be between 1 and {MAX_WORKFLOWS_LIST_LIMIT}"
        ))
        .with_request_id(Some(req_id)));
    }
    let revisions = state
        .workflow_store
        .list_workflow_revisions(&auth, WorkflowId::from_uuid(workflow_id), limit)
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id)))?;
    Ok(Json(WorkflowRevisionListResponse {
        revisions: revisions
            .into_iter()
            .map(WorkflowRevisionSummaryResponse::from)
            .collect(),
    }))
}

/// Publish a new immutable revision of an active workflow idempotently.
///
/// # Errors
///
/// Returns [`ApiError`] with `400` if `Idempotency-Key` is missing or invalid, `422` if the
/// revision payload fails validation, `404` if the workflow is not found, `409` on revision,
/// archive, or idempotency conflict, or the store-mapped status on storage failure.
#[utoipa::path(
    post,
    path = "/v1/workflows/{workflow_id}/revisions",
    tag = "workflows",
    security(("bearer" = [])),
    params(
        ("workflow_id" = Uuid, Path, description = "Workflow UUID"),
        ("Idempotency-Key" = String, Header, description = "Client-generated idempotency key scoped per principal and workflow")
    ),
    request_body = CreateWorkflowRevisionApiRequest,
    responses(
        (status = 201, description = "Workflow revision created", body = WorkflowRevisionResponse),
        (status = 200, description = "Idempotent replay of an existing revision", body = WorkflowRevisionResponse),
        (status = 400, description = "Bad request or missing Idempotency-Key", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Workflow not found", body = ProblemDetails),
        (status = 409, description = "Revision conflict, workflow archived, or idempotency conflict", body = ProblemDetails),
        (status = 413, description = "Request body too large", body = ProblemDetails),
        (status = 422, description = "Validation error or immutable workflow name mismatch", body = ProblemDetails)
    )
)]
pub async fn create_workflow_revision(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(workflow_id): Path<Uuid>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateWorkflowRevisionApiRequest>,
) -> Result<Response, ApiError> {
    let key = extract_idempotency_key(&headers, Some(req_id.clone()))?;
    let domain_req = body.into_domain().map_err(|e| {
        ApiError::unprocessable(e.to_string()).with_request_id(Some(req_id.clone()))
    })?;
    let outcome = state
        .workflow_store
        .create_workflow_revision_idempotent(
            &auth,
            WorkflowId::from_uuid(workflow_id),
            &key,
            &domain_req,
            state.clock.now(),
        )
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id)))?;
    let (status, rev) = match outcome {
        IdempotentOutcome::Created(r) => (StatusCode::CREATED, r),
        IdempotentOutcome::Replayed(r) => (StatusCode::OK, r),
    };
    Ok((status, Json(WorkflowRevisionResponse::from(rev))).into_response())
}

/// Fetch a specific immutable workflow revision.
///
/// # Errors
///
/// Returns [`ApiError`] with `404` if the workflow or revision is not found, or the store-mapped
/// status if the lookup fails.
#[utoipa::path(
    get,
    path = "/v1/workflows/{workflow_id}/revisions/{revision}",
    tag = "workflows",
    security(("bearer" = [])),
    params(
        ("workflow_id" = Uuid, Path, description = "Workflow UUID"),
        ("revision" = u32, Path, description = "Revision number (>= 1)")
    ),
    responses(
        (status = 200, description = "Workflow revision", body = WorkflowRevisionResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Workflow or revision not found", body = ProblemDetails)
    )
)]
pub async fn get_workflow_revision(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path((workflow_id, revision)): Path<(Uuid, u32)>,
) -> Result<Json<WorkflowRevisionResponse>, ApiError> {
    let rev = state
        .workflow_store
        .get_workflow_revision(&auth, WorkflowId::from_uuid(workflow_id), revision)
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id)))?;
    Ok(Json(WorkflowRevisionResponse::from(rev)))
}
