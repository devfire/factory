//! `POST /ui/workflows/validate` — stateless live validation & AST ↔ YAML
//! conversion for the workflow editor: `POST /v1/workflows/convert` behind
//! the browser session and CSRF check.

use axum::extract::Extension;
use axum::http::HeaderMap;
use axum::response::Response;
use factory_api::dto::ConvertWorkflowApiRequest;
use factory_api::error::{ApiError, RequestId};
use factory_api::handlers::ApiJson;
use factory_api::handlers::workflows::convert_draft;

use super::common::require_csrf;
use crate::auth::CsrfToken;

/// Validates the editor's YAML or definition without storing anything.
///
/// # Errors
///
/// Returns `ApiError` when the CSRF check fails or the request does not carry
/// exactly one of `yaml` and `def`.
pub async fn workflow_validate(
    Extension(csrf): Extension<CsrfToken>,
    request_id: Option<Extension<RequestId>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<ConvertWorkflowApiRequest>,
) -> Result<Response, ApiError> {
    require_csrf(
        &csrf,
        headers.get("x-csrf-token").and_then(|v| v.to_str().ok()),
    )?;
    convert_draft(req, request_id.map(|Extension(id)| id.0))
}
