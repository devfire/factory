pub mod approvals;
pub mod artifacts;
pub mod health;
pub mod identity;
pub mod llm_enroll;
pub mod llm_providers;
pub mod runs;
pub mod workflow_revisions;
pub mod workflows;

use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, Request};
use axum::http::{HeaderMap, StatusCode};
use factory_core::ids::IdempotencyKey;
use serde::de::DeserializeOwned;

use crate::error::{ApiError, RequestId};
use crate::middleware::IDEMPOTENCY_KEY_HEADER;

/// Extracts a JSON body and maps rejections into RFC 9457 `ProblemDetails`.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let request_id = req.extensions().get::<RequestId>().map(|r| r.0.clone());
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(rejection) => {
                let err = match rejection {
                    JsonRejection::JsonDataError(e) => ApiError::unprocessable(e.body_text()),
                    JsonRejection::JsonSyntaxError(e) => ApiError::bad_request(e.body_text()),
                    JsonRejection::MissingJsonContentType(e) => {
                        ApiError::bad_request(e.body_text())
                    }
                    JsonRejection::BytesRejection(e) => {
                        if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
                            ApiError {
                                status: StatusCode::PAYLOAD_TOO_LARGE,
                                error_type: "urn:factory:error:payload-too-large",
                                title: "Payload Too Large",
                                detail: "request body exceeds maximum allowed size".to_owned(),
                                request_id: None,
                                retry_after_secs: None,
                                www_authenticate_bearer: false,
                            }
                        } else {
                            ApiError::bad_request(e.body_text())
                        }
                    }
                    other => ApiError::bad_request(other.body_text()),
                };
                Err(err.with_request_id(request_id))
            }
        }
    }
}

/// Extracts and validates the required `Idempotency-Key` header.
pub(crate) fn extract_idempotency_key(
    headers: &HeaderMap,
    request_id: Option<String>,
) -> Result<IdempotencyKey, ApiError> {
    let Some(raw) = headers.get(&IDEMPOTENCY_KEY_HEADER) else {
        return Err(
            ApiError::bad_request("missing required `Idempotency-Key` header")
                .with_request_id(request_id),
        );
    };
    let Ok(key_str) = raw.to_str() else {
        return Err(
            ApiError::bad_request("`Idempotency-Key` header must be valid ASCII")
                .with_request_id(request_id),
        );
    };
    IdempotencyKey::parse(key_str.trim())
        .map_err(|e| ApiError::unprocessable(e.to_string()).with_request_id(request_id))
}
