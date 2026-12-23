//! `POST /ui/workflows/validate` — stateless live validation & AST ↔ YAML
//! conversion for the workflow editor.

use axum::extract::Extension;
use axum::http::HeaderMap;
use axum::response::Json;
use factory_api::error::ApiError;
use factory_api::handlers::ApiJson;
use factory_dsl::{DslError, WorkflowDef};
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

/// An invalid draft still reports whatever representation could be derived,
/// so the editor can keep its canvas and YAML pane in step while the workflow
/// is half built.
#[derive(Serialize)]
pub struct UiValidateResponse {
    valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// Present whenever the input has the shape of a workflow.
    #[serde(skip_serializing_if = "Option::is_none")]
    def: Option<WorkflowDef>,
    /// YAML generated from a `def` request.
    #[serde(skip_serializing_if = "Option::is_none")]
    yaml: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    canonical_sha256: Option<String>,
}

impl UiValidateResponse {
    fn unreadable(error: String) -> Self {
        Self {
            valid: false,
            error: Some(error),
            def: None,
            yaml: None,
            canonical_sha256: None,
        }
    }

    fn checked(def: WorkflowDef, yaml: Result<Option<String>, DslError>) -> Result<Self, ApiError> {
        let (yaml, yaml_error) = match yaml {
            Ok(yaml) => (yaml, None),
            Err(e) => (None, Some(e)),
        };
        let failure = factory_dsl::validate(&def).err().or(yaml_error);
        let canonical_sha256 = match failure {
            Some(_) => None,
            None => Some(
                factory_dsl::canonical_sha256(&def)
                    .map_err(|e| ApiError::unprocessable(e.to_string()))?,
            ),
        };
        Ok(Self {
            valid: failure.is_none(),
            error: failure.map(|e| e.to_string()),
            def: Some(def),
            yaml,
            canonical_sha256,
        })
    }
}

/// Validates the editor's YAML or definition without storing anything.
///
/// # Errors
///
/// Returns `ApiError` when the CSRF check fails or the request does not carry
/// exactly one of `yaml` and `def`.
pub async fn workflow_validate(
    Extension(csrf): Extension<CsrfToken>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UiValidateRequest>,
) -> Result<Json<UiValidateResponse>, ApiError> {
    require_csrf(
        &csrf,
        headers.get("x-csrf-token").and_then(|v| v.to_str().ok()),
    )?;
    let response = match (req.yaml, req.def) {
        (Some(yaml), None) => match factory_dsl::parse_str(&yaml) {
            Ok(def) => UiValidateResponse::checked(def, Ok(None))?,
            Err(e) => UiValidateResponse::unreadable(e.to_string()),
        },
        (None, Some(value)) => match serde_json::from_value::<WorkflowDef>(value) {
            Ok(def) => {
                let yaml = factory_dsl::to_yaml(&def).map(Some);
                UiValidateResponse::checked(def, yaml)?
            }
            Err(e) => UiValidateResponse::unreadable(e.to_string()),
        },
        (Some(_), Some(_)) | (None, None) => {
            return Err(ApiError::bad_request(
                "provide exactly one of `yaml` or `def`",
            ));
        }
    };
    Ok(Json(response))
}
