//! `POST /ui/workflows/validate` — stateless live validation & AST ↔ YAML
//! conversion for the workflow editor. The checks are those of
//! `POST /v1/workflows/validate`; a refused draft is answered with the same
//! problem details, extended with whatever representation could be derived.

use axum::extract::Extension;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Json, Response};
use factory_api::error::{ApiError, ProblemDetails, RequestId};
use factory_api::handlers::ApiJson;
use factory_api::services::workflows::{DraftSource, RejectedDraft, check_draft};
use factory_dsl::WorkflowDef;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::common::require_csrf;
use crate::auth::CsrfToken;

/// Request body: exactly one of the editor's two representations.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiValidateRequest {
    yaml: Option<String>,
    def: Option<Value>,
}

/// A draft that passed every check.
#[derive(Serialize)]
struct ValidDraft {
    valid: bool,
    def: WorkflowDef,
    /// YAML generated from a `def` request.
    #[serde(skip_serializing_if = "Option::is_none")]
    yaml: Option<String>,
    canonical_sha256: String,
}

/// Problem details plus the parts of an invalid draft that could be derived,
/// so the editor can keep its canvas and YAML pane in step while the workflow
/// is half built.
#[derive(Serialize)]
struct InvalidDraft {
    #[serde(flatten)]
    problem: ProblemDetails,
    #[serde(skip_serializing_if = "Option::is_none")]
    def: Option<WorkflowDef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    yaml: Option<String>,
}

fn rejected(draft: RejectedDraft, request_id: Option<String>) -> Response {
    let RejectedDraft { error, def, yaml } = draft;
    let status = error.status;
    let body = InvalidDraft {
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
    ApiJson(req): ApiJson<UiValidateRequest>,
) -> Result<Response, ApiError> {
    require_csrf(
        &csrf,
        headers.get("x-csrf-token").and_then(|v| v.to_str().ok()),
    )?;
    let source = match (req.yaml, req.def) {
        (Some(yaml), None) => DraftSource::Yaml(yaml),
        (None, Some(def)) => DraftSource::Definition(def),
        (Some(_), Some(_)) | (None, None) => {
            return Err(ApiError::bad_request(
                "provide exactly one of `yaml` or `def`",
            ));
        }
    };
    Ok(match check_draft(source) {
        Ok(draft) => Json(ValidDraft {
            valid: true,
            def: draft.def,
            yaml: draft.yaml,
            canonical_sha256: draft.canonical_sha256,
        })
        .into_response(),
        Err(draft) => rejected(*draft, request_id.map(|Extension(id)| id.0)),
    })
}
