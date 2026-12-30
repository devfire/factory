//! `POST /webhooks/github` receiver handler (issue #146 Phase 2).
//!
//! Mounted outside `require_bearer_auth` on a dedicated webhook router with a
//! 1 MiB body limit, 8s timeout, and concurrency bulkhead. All error statuses
//! are annotated explicitly because `/webhooks/*` sits outside `/v1/`.

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{FromRequest, Request, State};
use axum::http::{HeaderMap, StatusCode};

use crate::ApiState;
use crate::dto::webhooks::WebhookAckResponse;
use crate::error::{ApiError, ProblemDetails};
use crate::services::github_intake::GithubWebhookInput;

/// Raw-byte extractor mapping `DefaultBodyLimit` rejections into RFC 9457
/// `ProblemDetails` (`413 Payload Too Large` / `400 Bad Request`).
pub struct ApiBytes(pub Bytes);

impl<S: Send + Sync> FromRequest<S> for ApiBytes {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Bytes::from_request(req, state).await {
            Ok(bytes) => Ok(Self(bytes)),
            Err(rejection) => Err(map_bytes_rejection(&rejection)),
        }
    }
}

fn map_bytes_rejection(rejection: &BytesRejection) -> ApiError {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "urn:factory:error:payload-too-large",
            "Payload Too Large",
            "webhook body exceeds maximum allowed size",
        )
    } else {
        ApiError::bad_request(rejection.body_text())
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, ApiError> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::bad_request(format!("missing or non-ASCII `{name}` header")))
}

/// Receive a signed GitHub App webhook event (`issues`, `issue_comment`, `ping`).
///
/// Authenticates exclusively via constant-time HMAC-SHA256 verification of the
/// raw body using `X-Hub-Signature-256`. Redeliveries with the same
/// `X-GitHub-Delivery` or body hash never create a second work item or run.
#[utoipa::path(
    post,
    path = "/webhooks/github",
    tag = "webhooks",
    security(),
    params(
        ("X-GitHub-Delivery" = String, Header, description = "Unique GitHub webhook delivery UUID"),
        ("X-GitHub-Event" = String, Header, description = "GitHub event name (e.g. issues, issue_comment, ping)"),
        ("X-Hub-Signature-256" = String, Header, description = "HMAC-SHA256 signature (`sha256=<hex>`)"),
    ),
    request_body(content = String, content_type = "application/json", description = "Raw GitHub webhook JSON payload"),
    responses(
        (status = 200, description = "Webhook delivery processed, deduplicated, cancelled, or recorded as an ignored outcome (`ignored_unregistered` or `ignored_workflow_archived` when the repository or workflow became unavailable)", body = WebhookAckResponse),
        (status = 400, description = "Malformed headers or JSON payload", body = ProblemDetails),
        (status = 401, description = "Missing or invalid HMAC-SHA256 webhook signature", body = ProblemDetails),
        (status = 413, description = "Request body exceeds 1 MiB", body = ProblemDetails),
        (status = 429, description = "Per-sender trigger rate limit exceeded; delivery not recorded; GitHub does not auto-redeliver, operator must redeliver manually", body = ProblemDetails),
        (status = 500, description = "Internal storage error", body = ProblemDetails),
        (status = 503, description = "GitHub write-permission check unavailable or tenant at max active work items; delivery not recorded; GitHub does not auto-redeliver, operator must redeliver manually", body = ProblemDetails),
    )
)]
pub async fn github_webhook(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ApiBytes(body): ApiBytes,
) -> Result<Json<WebhookAckResponse>, ApiError> {
    let signature = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing X-Hub-Signature-256 header"))?;
    let delivery_id = header_str(&headers, "x-github-delivery")?;
    let event = header_str(&headers, "x-github-event")?;

    let ack = state
        .github_intake()
        .handle(GithubWebhookInput {
            delivery_id,
            event,
            signature_256: signature,
            raw_body: &body,
        })
        .await?;
    Ok(Json(ack))
}
