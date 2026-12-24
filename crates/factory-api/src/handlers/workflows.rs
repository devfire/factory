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
    CreateWorkflowApiRequest, DEFAULT_WORKFLOWS_LIST_LIMIT, MAX_WORKFLOWS_LIST_LIMIT,
    UpdateWorkflowMetadataApiRequest, ValidateWorkflowApiRequest, ValidateWorkflowApiResponse,
    WorkflowDetailResponse, WorkflowListResponse, WorkflowResponse,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{
    ApiJson, ApiPath, ApiQuery, IdempotencyKeyHeader, idempotent_json, validate_limit,
};
use crate::services::workflows::{DraftSource, check_draft};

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
    let checked =
        check_draft(DraftSource::Yaml(payload.workflow_yaml)).map_err(|rejected| rejected.error)?;

    Ok(Json(ValidateWorkflowApiResponse {
        valid: true,
        name: checked.def.name,
        start_at: checked.def.start_at,
        state_count: checked.def.states.len(),
        canonical_sha256: checked.canonical_sha256,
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
    let outcome = state.workflows().create(&auth, &key, body.into()).await?;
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
    let workflows = state
        .workflows()
        .list(&auth, query.name.as_deref(), limit)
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
        .workflows()
        .get(&auth, WorkflowId::from_uuid(workflow_id))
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
    let updated = state
        .workflows()
        .update_description(&auth, WorkflowId::from_uuid(workflow_id), body.description)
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
        .workflows()
        .archive(&auth, WorkflowId::from_uuid(workflow_id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
