use axum::Json;
use axum::extract::{Extension, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::ids::WorkflowId;
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    ConvertWorkflowApiRequest, ConvertWorkflowApiResponse, CreateWorkflowApiRequest,
    DEFAULT_RUNS_LIST_LIMIT, DEFAULT_WORKFLOWS_LIST_LIMIT, MAX_RUNS_LIST_LIMIT,
    MAX_WORKFLOWS_LIST_LIMIT, UpdateWorkflowMetadataApiRequest, ValidateWorkflowApiRequest,
    ValidateWorkflowApiResponse, WorkflowDetailResponse, WorkflowDraftProblem,
    WorkflowListResponse, WorkflowResponse, WorkflowSnapshotResponse,
};
use crate::error::{ApiError, ProblemDetails, RequestId};
use crate::handlers::{
    ApiJson, ApiPath, ApiQuery, IdempotencyKeyHeader, decode_workflow_cursor, encode_workflow_cursor,
    idempotent_json, keyset_page, validate_limit,
};
use crate::services::workflows::{DraftSource, RejectedDraft, check_draft};

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListWorkflowsQuery {
    /// Optional exact workflow name filter (matches active workflows only).
    pub name: Option<String>,
    /// Maximum number of workflows to return (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
    /// Opaque cursor returned as `next_cursor` by the previous page.
    pub cursor: Option<String>,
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

/// Checks a draft and answers with its other representation, or with problem
/// details carrying what could be derived. Shared with the workflow editor.
///
/// # Errors
///
/// `400` unless exactly one of `yaml` and `def` is given.
pub fn convert_draft(
    request: ConvertWorkflowApiRequest,
    request_id: Option<String>,
) -> Result<Response, ApiError> {
    let source = match (request.yaml, request.def) {
        (Some(yaml), None) => DraftSource::Yaml(yaml),
        (None, Some(def)) => DraftSource::Definition(def),
        (Some(_), Some(_)) | (None, None) => {
            return Err(ApiError::bad_request(
                "provide exactly one of `yaml` or `def`",
            ));
        }
    };
    Ok(match check_draft(source) {
        Ok(draft) => Json(ConvertWorkflowApiResponse {
            valid: true,
            def: draft.def,
            yaml: draft.yaml,
            canonical_sha256: draft.canonical_sha256,
        })
        .into_response(),
        Err(rejected) => {
            let RejectedDraft { error, def, yaml } = *rejected;
            let status = error.status;
            let body = WorkflowDraftProblem {
                problem: ProblemDetails {
                    error_type: error.error_type.to_owned(),
                    title: error.title.to_owned(),
                    status: status.as_u16(),
                    detail: error.detail,
                    request_id,
                },
                def,
                yaml,
            };
            let mut response = (status, Json(body)).into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/problem+json"),
            );
            response
        }
    })
}

/// Convert a workflow draft between YAML and definition JSON, storing nothing.
#[utoipa::path(
    post,
    path = "/v1/workflows/convert",
    tag = "workflows",
    security(("bearer" = [])),
    request_body = ConvertWorkflowApiRequest,
    responses(
        (status = 200, description = "Draft is valid", body = ConvertWorkflowApiResponse),
        (status = 400, description = "Not exactly one of `yaml` and `def`", body = ProblemDetails),
        (status = 422, description = "Draft is invalid; carries what could be derived", body = WorkflowDraftProblem, content_type = "application/problem+json")
    )
)]
pub async fn convert_workflow(
    request_id: Option<Extension<RequestId>>,
    ApiJson(payload): ApiJson<ConvertWorkflowApiRequest>,
) -> Result<Response, ApiError> {
    convert_draft(payload, request_id.map(|Extension(id)| id.0))
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct WorkflowSnapshotQuery {
    /// Maximum number of runs to list (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
}

/// Read an inline workflow definition by its SHA-256, with the runs that used it.
#[utoipa::path(
    get,
    path = "/v1/workflows/snapshots/{sha256}",
    tag = "workflows",
    security(("bearer" = [])),
    params(
        ("sha256" = String, Path, description = "Canonical workflow SHA-256 (64 hex characters)"),
        WorkflowSnapshotQuery
    ),
    responses(
        (status = 200, description = "Workflow snapshot", body = WorkflowSnapshotResponse),
        (status = 404, description = "No run of the tenant used this definition", body = ProblemDetails),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails)
    )
)]
pub async fn get_workflow_snapshot(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(sha256): ApiPath<String>,
    ApiQuery(query): ApiQuery<WorkflowSnapshotQuery>,
) -> Result<Json<WorkflowSnapshotResponse>, ApiError> {
    let limit = validate_limit(query.limit, DEFAULT_RUNS_LIST_LIMIT, MAX_RUNS_LIST_LIMIT)?;
    let snapshot = state.runs().snapshot(&auth, &sha256, limit).await?;
    Ok(Json(snapshot.into()))
}

/// Create a new first-class workflow and its initial revision `1` idempotently.
#[utoipa::path(
    post,
    path = "/v1/workflows",
    tag = "workflows",
    security(("bearer" = [])),
    params(
        ("Idempotency-Key" = String, Header, description = "Client-generated idempotency key scoped per authenticated principal (1..=128 printable ASCII, no spaces)", min_length = 1, max_length = 128, pattern = "^[!-~]{1,128}$")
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
    let after = decode_workflow_cursor(query.cursor.as_deref())?;
    let workflows = state
        .workflows()
        .list(&auth, query.name.as_deref(), limit + 1, after)
        .await?;
    let (workflows, next_cursor) = keyset_page(workflows, limit, encode_workflow_cursor);
    Ok(Json(WorkflowListResponse {
        workflows: workflows.into_iter().map(WorkflowResponse::from).collect(),
        next_cursor,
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
