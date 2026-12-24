use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;
use factory_core::identity::AuthContext;
use factory_core::ids::WorkflowId;
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    CreateWorkflowApiRequest, DEFAULT_WORKFLOWS_LIST_LIMIT, MAX_WORKFLOW_YAML_BYTES,
    MAX_WORKFLOWS_LIST_LIMIT, UpdateWorkflowMetadataApiRequest, ValidateWorkflowApiRequest,
    ValidateWorkflowApiResponse, WorkflowDetailResponse, WorkflowListResponse, WorkflowResponse,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{
    ApiJson, ApiPath, ApiQuery, IdempotencyKeyHeader, idempotent_json, validate_limit,
};

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListWorkflowsQuery {
    /// Optional exact workflow name filter (matches active workflows only).
    pub name: Option<String>,
    /// Maximum number of workflows to return (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
}

/// Validate a workflow DSL YAML document and compute its canonical SHA-256 digest.
#[utoipa::path(
    post,
    path = "/v1/workflows/validate",
    tag = "workflows",
    security(("bearer" = [])),
    request_body = ValidateWorkflowApiRequest,
    responses(
        (status = 200, description = "Workflow definition is valid", body = ValidateWorkflowApiResponse),
        (status = 422, description = "Workflow DSL validation failed", body = ProblemDetails)
    )
)]
pub async fn validate_workflow(
    ApiJson(payload): ApiJson<ValidateWorkflowApiRequest>,
) -> Result<Json<ValidateWorkflowApiResponse>, ApiError> {
    if payload.workflow_yaml.contains('\0') {
        return Err(ApiError::unprocessable(
            "workflow_yaml must not contain NUL bytes",
        ));
    }
    if payload.workflow_yaml.len() > MAX_WORKFLOW_YAML_BYTES {
        return Err(ApiError::unprocessable(format!(
            "workflow_yaml exceeds max size of {MAX_WORKFLOW_YAML_BYTES} bytes"
        )));
    }
    let def = factory_dsl::parse_and_validate(&payload.workflow_yaml)
        .map_err(|err| ApiError::unprocessable(err.to_string()))?;
    let canonical_sha256 = factory_dsl::canonical_sha256(&def)
        .map_err(|err| ApiError::unprocessable(err.to_string()))?;

    Ok(Json(ValidateWorkflowApiResponse {
        valid: true,
        name: def.name,
        start_at: def.start_at,
        state_count: def.states.len(),
        canonical_sha256,
    }))
}

/// Create a new first-class workflow and its initial revision `1` idempotently.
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
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 409, description = "Active workflow name or idempotency conflict", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails)
    )
)]
pub async fn create_workflow(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    IdempotencyKeyHeader(key): IdempotencyKeyHeader,
    ApiJson(body): ApiJson<CreateWorkflowApiRequest>,
) -> Result<Response, ApiError> {
    let domain_req = body.into_domain()?;
    let outcome = state
        .workflow_store
        .create_workflow_idempotent(&auth, &key, &domain_req, state.clock.now())
        .await?;
    Ok(idempotent_json::<_, WorkflowDetailResponse>(outcome))
}

/// List active (non-archived) saved workflows.
#[utoipa::path(
    get,
    path = "/v1/workflows",
    tag = "workflows",
    security(("bearer" = [])),
    params(ListWorkflowsQuery),
    responses(
        (status = 200, description = "Active workflows", body = WorkflowListResponse),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails)
    )
)]
pub async fn list_workflows(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiQuery(query): ApiQuery<ListWorkflowsQuery>,
) -> Result<Json<WorkflowListResponse>, ApiError> {
    let limit = validate_limit(
        query.limit,
        DEFAULT_WORKFLOWS_LIST_LIMIT,
        MAX_WORKFLOWS_LIST_LIMIT,
    )?;
    if query.name.as_deref().is_some_and(|n| n.contains('\0')) {
        return Err(ApiError::unprocessable("name must not contain NUL bytes"));
    }
    let workflows = state
        .workflow_store
        .list_workflows(&auth, query.name.as_deref(), limit)
        .await?;
    Ok(Json(WorkflowListResponse {
        workflows: workflows.into_iter().map(WorkflowResponse::from).collect(),
    }))
}

/// Fetch a saved workflow and its latest revision (remains readable when archived).
#[utoipa::path(
    get,
    path = "/v1/workflows/{workflow_id}",
    tag = "workflows",
    security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path, description = "Workflow UUID")),
    responses(
        (status = 200, description = "Workflow detail", body = WorkflowDetailResponse),
        (status = 404, description = "Workflow not found", body = ProblemDetails)
    )
)]
pub async fn get_workflow(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(workflow_id): ApiPath<Uuid>,
) -> Result<Json<WorkflowDetailResponse>, ApiError> {
    let detail = state
        .workflow_store
        .get_workflow(&auth, WorkflowId::from_uuid(workflow_id))
        .await?;
    Ok(Json(WorkflowDetailResponse::from(detail)))
}

/// Update mutable workflow metadata (`description` only; `name` is immutable).
#[utoipa::path(
    patch,
    path = "/v1/workflows/{workflow_id}",
    tag = "workflows",
    security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path, description = "Workflow UUID")),
    request_body = UpdateWorkflowMetadataApiRequest,
    responses(
        (status = 200, description = "Workflow metadata updated", body = WorkflowResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Workflow not found", body = ProblemDetails),
        (status = 409, description = "Workflow is archived", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails)
    )
)]
pub async fn update_workflow(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(workflow_id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<UpdateWorkflowMetadataApiRequest>,
) -> Result<Json<WorkflowResponse>, ApiError> {
    let domain_req = body.into_domain()?;
    let updated = state
        .workflow_store
        .update_workflow_metadata(
            &auth,
            WorkflowId::from_uuid(workflow_id),
            &domain_req,
            state.clock.now(),
        )
        .await?;
    Ok(Json(WorkflowResponse::from(updated)))
}

/// Soft-delete (archive) a workflow. Idempotent; preserves revisions and run lineage.
#[utoipa::path(
    delete,
    path = "/v1/workflows/{workflow_id}",
    tag = "workflows",
    security(("bearer" = [])),
    params(("workflow_id" = Uuid, Path, description = "Workflow UUID")),
    responses(
        (status = 204, description = "Workflow archived"),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Workflow not found", body = ProblemDetails)
    )
)]
pub async fn delete_workflow(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(workflow_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    state
        .workflow_store
        .archive_workflow(&auth, WorkflowId::from_uuid(workflow_id), state.clock.now())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
