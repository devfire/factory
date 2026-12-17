use axum::Json;
use axum::extract::Extension;

use crate::dto::{
    MAX_WORKFLOW_YAML_BYTES, ValidateWorkflowApiRequest, ValidateWorkflowApiResponse,
};
use crate::error::{ApiError, ProblemDetails, RequestId};
use crate::handlers::ApiJson;

/// Validate a workflow DSL YAML document and compute its canonical SHA-256 digest.
///
/// # Errors
///
/// Returns [`ApiError`] with `422` if the workflow YAML fails DSL parsing/validation or if
/// its canonical SHA-256 digest cannot be computed.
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
