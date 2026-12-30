// Handler rustdoc becomes the OpenAPI description; errors are the documented
// `responses`, so a `# Errors` section would only leak into the spec.
#![allow(clippy::missing_errors_doc)]

pub mod approvals;
pub mod artifacts;
pub mod auth;
pub mod health;
pub mod identity;
pub mod identity_admin;
pub mod intake_rules;
pub mod llm_enroll;
pub mod llm_providers;
pub mod mcp_oauth;
pub mod mcp_servers;
pub mod repositories;
pub mod resource_streams;
pub mod runs;
pub mod schedules;
pub mod skills;
pub mod streams;
pub mod task_logs;
pub mod trace_destinations;
pub mod traces;
pub mod webhooks_github;
pub mod well_known;
pub mod work_items;
pub mod workflow_revisions;
pub mod workflows;

mod keyset;

pub(crate) use keyset::{
    decode_audit_cursor, decode_repository_cursor, decode_revision_cursor, decode_rule_cursor,
    decode_run_cursor, decode_schedule_cursor, decode_skill_cursor, decode_work_item_cursor,
    decode_workflow_cursor, encode_audit_cursor, encode_repository_cursor, encode_rule_cursor,
    encode_run_cursor, encode_schedule_cursor, encode_skill_cursor, encode_work_item_cursor,
    encode_workflow_cursor, keyset_page,
};

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use factory_core::ids::IdempotencyKey;
use factory_core::model::IdempotentOutcome;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::ApiError;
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
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(match rejection {
                JsonRejection::JsonDataError(e) => ApiError::unprocessable(e.body_text()),
                JsonRejection::JsonSyntaxError(e) => ApiError::bad_request(e.body_text()),
                JsonRejection::MissingJsonContentType(e) => ApiError::new(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "urn:factory:error:unsupported-media-type",
                    "Unsupported Media Type",
                    e.body_text(),
                ),
                JsonRejection::BytesRejection(e) => {
                    if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
                        ApiError::new(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "urn:factory:error:payload-too-large",
                            "Payload Too Large",
                            "request body exceeds maximum allowed size",
                        )
                    } else {
                        ApiError::bad_request(e.body_text())
                    }
                }
                other => ApiError::bad_request(other.body_text()),
            }),
        }
    }
}

/// Extracts path parameters and maps rejections into RFC 9457 `ProblemDetails`.
pub struct ApiPath<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiPath<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(value)) => Ok(Self(value)),
            // The route template and the handler disagree: a bug here, not a bad request.
            Err(rejection) if rejection.status().is_server_error() => {
                tracing::error!(error = %rejection, "path extractor does not match its route");
                Err(ApiError::internal("an internal error occurred"))
            }
            Err(rejection) => Err(ApiError::bad_request(rejection.body_text())),
        }
    }
}

/// Extracts query parameters and maps rejections into RFC 9457 `ProblemDetails`.
pub struct ApiQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(Self(value)),
            Err(rejection) => Err(ApiError::bad_request(rejection.body_text())),
        }
    }
}

/// Extracts and validates the required `Idempotency-Key` header.
pub struct IdempotencyKeyHeader(pub IdempotencyKey);

/// The required `Idempotency-Key` header of `headers`.
///
/// # Errors
///
/// `400` when the header is missing or not ASCII, `422` when it is not a key.
pub fn idempotency_key(headers: &HeaderMap) -> Result<IdempotencyKey, ApiError> {
    let raw = headers
        .get(&IDEMPOTENCY_KEY_HEADER)
        .ok_or_else(|| ApiError::bad_request("missing required `Idempotency-Key` header"))?;
    let key = raw
        .to_str()
        .map_err(|_| ApiError::bad_request("`Idempotency-Key` header must be valid ASCII"))?;
    IdempotencyKey::parse(key.trim()).map_err(|e| ApiError::unprocessable(e.to_string()))
}

impl<S> FromRequestParts<S> for IdempotencyKeyHeader
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl std::future::Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(idempotency_key(&parts.headers).map(Self))
    }
}

/// Validates an optional pagination `limit` query parameter against `1..=max`.
pub(crate) fn validate_limit(limit: Option<u32>, default: u32, max: u32) -> Result<u32, ApiError> {
    let limit = limit.unwrap_or(default);
    if (1..=max).contains(&limit) {
        Ok(limit)
    } else {
        Err(ApiError::unprocessable(format!(
            "limit must be in 1..={max}"
        )))
    }
}

/// Renders an [`IdempotentOutcome`] as `201 Created` (new) or `200 OK` (replayed) JSON.
pub(crate) fn idempotent_json<T, R>(outcome: IdempotentOutcome<T>) -> Response
where
    R: From<T> + Serialize,
{
    let (status, value) = match outcome {
        IdempotentOutcome::Created(v) => (StatusCode::CREATED, v),
        IdempotentOutcome::Replayed(v) => (StatusCode::OK, v),
    };
    (status, Json(R::from(value))).into_response()
}
