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
    CreateWorkflowApiRequest, DEFAULT_WORKFLOWS_LIST_LIMIT, MAX_WORKFLOW_YAML_BYTES,
    MAX_WORKFLOWS_LIST_LIMIT, UpdateWorkflowMetadataApiRequest, ValidateWorkflowApiRequest,
    ValidateWorkflowApiResponse, WorkflowDetailResponse, WorkflowListResponse, WorkflowResponse,
};
use crate::error::{ApiError, ProblemDetails, RequestId};
use crate::handlers::{ApiJson, extract_idempotency_key};
use factory_core::identity::AuthContext;

#[derive(Debug, Deserialize, IntoParams)]
pub struct ListWorkflowsQuery {
    /// Optional exact workflow name filter (matches active workflows only).
    pub name: Option<String>,
    /// Maximum number of workflows to return (1..=200, default 50).
    pub limit: Option<u32>,
}

/// Validate a workflow DSL YAML document and compute its canonical SHA-256 digest.
///
/// # Errors
///
/// Returns [`ApiError`] with `400` if `workflow_yaml` exceeds the maximum size, or `422` if
/// parsing, validation, or canonical hashing fails.
#[utoipa::path(
    post,
    path = "/v1/workflows/validate",
    tag = "workflows",
    security(("bearer" = [])),
    request_body = ValidateWorkflowApiRequest,
    responses(
        (status = 200, description = "Workflow definition is valid", body = ValidateWorkflowApiResponse),
        (status = 400, description = "Malformed request body", body = ProblemDetails),
        (status = 401, description = "Missing or invalid Bearer token", body = ProblemDetails),
        (status = 413, description = "Request body too large", body = ProblemDetails),
        (status = 422, description = "Workflow DSL validation failed", body = ProblemDetails)
    )
)]
pub async fn validate_workflow(
    Extension(req_id): Extension<RequestId>,
    ApiJson(payload): ApiJson<ValidateWorkflowApiRequest>,
) -> Result<Json<ValidateWorkflowApiResponse>, ApiError> {
    if payload.workflow_yaml.len() > MAX_WORKFLOW_YAML_BYTES {
        return Err(ApiError::bad_request(format!(
            "workflow_yaml exceeds max size of {MAX_WORKFLOW_YAML_BYTES} bytes"
        ))
        .with_request_id(Some(req_id.0.clone())));
    }
    let def = factory_dsl::parse_and_validate(&payload.workflow_yaml).map_err(|err| {
        ApiError::unprocessable(err.to_string()).with_request_id(Some(req_id.0.clone()))
    })?;
    let canonical_sha256 = factory_dsl::canonical_sha256(&def)
        .map_err(|err| ApiError::unprocessable(err.to_string()).with_request_id(Some(req_id.0)))?;

    Ok(Json(ValidateWorkflowApiResponse {
        valid: true,
        name: def.name,
        start_at: def.start_at,
        state_count: def.states.len(),
        canonical_sha256,
    }))
}

/// Create a new first-class workflow and its initial revision `1` idempotently.
///
/// # Errors
///
/// Returns [`ApiError`] with `400` if `Idempotency-Key` is missing or invalid, `422` if the
/// workflow payload fails validation, `409` on active name or idempotency conflict, or the
/// store-mapped status on storage failure.
#[utoipa::path(
    post,
    path = "/v1/workflows",
    tag = "workflows",
    security(("bearer" = [])),
    params(
        ("Idempotency-Key" = String, Header, description = "Client-generated idempotency key scoped per authenticated principal")
    ),
    request_body = CreateWorkflowApiRequest,
    responses(
        (status = 201, description = "Workflow created", body = WorkflowDetailResponse),
        (status = 200, description = "Idempotent replay of an existing workflow", body = WorkflowDetailResponse),
        (status = 400, description = "Bad request or missing Idempotency-Key", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 409, description = "Active workflow name or idempotency conflict", body = ProblemDetails),
        (status = 413, description = "Request body too large", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails)
    )
)]
pub async fn create_workflow(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateWorkflowApiRequest>,
) -> Result<Response, ApiError> {
    let key = extract_idempotency_key(&headers, Some(req_id.clone()))?;
    let domain_req = body.into_domain().map_err(|e| {
        ApiError::unprocessable(e.to_string()).with_request_id(Some(req_id.clone()))
    })?;
    let outcome = state
        .workflow_store
        .create_workflow_idempotent(&auth, &key, &domain_req, state.clock.now())
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id)))?;
    let (status, detail) = match outcome {
        IdempotentOutcome::Created(d) => (StatusCode::CREATED, d),
        IdempotentOutcome::Replayed(d) => (StatusCode::OK, d),
    };
    Ok((status, Json(WorkflowDetailResponse::from(detail))).into_response())
}

/// List active (non-archived) saved workflows.
///
/// # Errors
///
/// Returns [`ApiError`] with `422` if `limit` is outside `1..=200`, or the store-mapped status if
/// listing fails.
#[utoipa::path(
    get,
    path = "/v1/workflows",
    tag = "workflows",
    security(("bearer" = [])),
    params(ListWorkflowsQuery),
    responses(
        (status = 200, description = "Active workflows", body = WorkflowListResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails)
    )
)]
pub async fn list_workflows(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    Query(query): Query<ListWorkflowsQuery>,
) -> Result<Json<WorkflowListResponse>, ApiError> {
    let limit = query.limit.unwrap_or(DEFAULT_WORKFLOWS_LIST_LIMIT);
    if !(1..=MAX_WORKFLOWS_LIST_LIMIT).contains(&limit) {
        return Err(ApiError::unprocessable(format!(
            "limit must be between 1 and {MAX_WORKFLOWS_LIST_LIMIT}"
        ))
        .with_request_id(Some(req_id)));
    }
    if query.name.as_deref().is_some_and(|n| n.contains('\0')) {
        return Err(ApiError::unprocessable("name must not contain NUL bytes")
            .with_request_id(Some(req_id)));
    }
    let workflows = state
        .workflow_store
        .list_workflows(&auth, query.name.as_deref(), limit)
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id)))?;
    Ok(Json(WorkflowListResponse {
        workflows: workflows.into_iter().map(WorkflowResponse::from).collect(),
    }))
}

/// Fetch a saved workflow and its latest revision (remains readable when archived).
///
/// # Errors
///
/// Returns [`ApiError`] with `404` if the workflow is not found, or the store-mapped status if the
/// lookup fails.
#[utoipa::path(
    get,
    path = "/v1/workflows/{workflow_id}",
    tag = "workflows",
    security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path, description = "Workflow UUID")),
    responses(
        (status = 200, description = "Workflow detail", body = WorkflowDetailResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Workflow not found", body = ProblemDetails)
    )
)]
pub async fn get_workflow(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(workflow_id): Path<Uuid>,
) -> Result<Json<WorkflowDetailResponse>, ApiError> {
    let detail = state
        .workflow_store
        .get_workflow(&auth, WorkflowId::from_uuid(workflow_id))
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id)))?;
    Ok(Json(WorkflowDetailResponse::from(detail)))
}

/// Update mutable workflow metadata (`description` only; `name` is immutable).
///
/// # Errors
///
/// Returns [`ApiError`] with `422` if the payload fails validation, `404` if the workflow is not
/// found, `409` if the workflow is archived, or the store-mapped status on storage failure.
#[utoipa::path(
    patch,
    path = "/v1/workflows/{workflow_id}",
    tag = "workflows",
    security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path, description = "Workflow UUID")),
    request_body = UpdateWorkflowMetadataApiRequest,
    responses(
        (status = 200, description = "Workflow metadata updated", body = WorkflowResponse),
        (status = 400, description = "Malformed request body", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Workflow not found", body = ProblemDetails),
        (status = 409, description = "Workflow is archived", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails)
    )
)]
pub async fn update_workflow(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(workflow_id): Path<Uuid>,
    ApiJson(body): ApiJson<UpdateWorkflowMetadataApiRequest>,
) -> Result<Json<WorkflowResponse>, ApiError> {
    let domain_req = body.into_domain().map_err(|e| {
        ApiError::unprocessable(e.to_string()).with_request_id(Some(req_id.clone()))
    })?;
    let updated = state
        .workflow_store
        .update_workflow_metadata(
            &auth,
            WorkflowId::from_uuid(workflow_id),
            &domain_req,
            state.clock.now(),
        )
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id)))?;
    Ok(Json(WorkflowResponse::from(updated)))
}

/// Soft-delete (archive) a workflow. Idempotent; preserves revisions and run lineage.
///
/// # Errors
///
/// Returns [`ApiError`] with `404` if the workflow is not found, or the store-mapped status if
/// archiving fails.
#[utoipa::path(
    delete,
    path = "/v1/workflows/{workflow_id}",
    tag = "workflows",
    security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path, description = "Workflow UUID")),
    responses(
        (status = 204, description = "Workflow archived"),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Workflow not found", body = ProblemDetails)
    )
)]
pub async fn delete_workflow(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(RequestId(req_id)): Extension<RequestId>,
    Path(workflow_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    state
        .workflow_store
        .archive_workflow(&auth, WorkflowId::from_uuid(workflow_id), state.clock.now())
        .await
        .map_err(|e| ApiError::from_store(e, Some(req_id)))?;
    Ok(StatusCode::NO_CONTENT)
}
