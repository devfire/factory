use axum::extract::{Extension, MatchedPath, Request};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tower::BoxError;
use tracing::info_span;
use uuid::Uuid;

use crate::error::{ApiError, RequestId};

pub static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
pub static IDEMPOTENCY_KEY_HEADER: HeaderName = HeaderName::from_static("idempotency-key");

/// Maximum control-plane JSON request body size (256 KiB).
pub const MAX_JSON_BODY_BYTES: usize = 256 * 1024;

/// Propagates or generates `X-Request-Id`, stores [`RequestId`] in extensions,
/// and echoes the header on the response.
pub async fn request_id_middleware(mut req: Request, next: Next) -> Response {
    let incoming = req
        .headers()
        .get(&X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128 && s.is_ascii())
        .map(ToOwned::to_owned);

    let id = incoming.unwrap_or_else(|| Uuid::new_v4().to_string());
    req.extensions_mut().insert(RequestId(id.clone()));

    let mut response = next.run(req).await;
    if let Ok(header_val) = HeaderValue::from_str(&id) {
        response.headers_mut().insert(X_REQUEST_ID.clone(), header_val);
    }
    response
}

/// Builds a low-cardinality tracing span using the matched route template (`MatchedPath`),
/// never raw URLs or entity IDs.
pub fn make_http_span<B>(req: &axum::http::Request<B>) -> tracing::Span {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str);
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .map_or("", |r| r.0.as_str());

    info_span!(
        "http_request",
        method = %req.method(),
        route = %route,
        request_id = %request_id,
    )
}

/// Translates `tower` load-shedding and timeout errors into RFC 9457 `ProblemDetails`.
pub async fn handle_tower_error(
    request_id: Option<Extension<RequestId>>,
    err: BoxError,
) -> Response {
    let request_id = request_id.map(|Extension(RequestId(id))| id);
    if err.is::<tower::timeout::error::Elapsed>() {
        return ApiError {
            status: StatusCode::GATEWAY_TIMEOUT,
            error_type: "urn:factory:error:timeout",
            title: "Gateway Timeout",
            detail: "request exceeded server timeout".to_owned(),
            request_id,
            retry_after_secs: None,
            www_authenticate_bearer: false,
        }
        .into_response();
    }
    if err.is::<tower::load_shed::error::Overloaded>() {
        return ApiError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            error_type: "urn:factory:error:overloaded",
            title: "Service Unavailable",
            detail: "server concurrency limit reached; retry later".to_owned(),
            request_id,
            retry_after_secs: Some(1),
            www_authenticate_bearer: false,
        }
        .into_response();
    }
    ApiError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        error_type: "urn:factory:error:internal",
        title: "Internal Server Error",
        detail: "middleware error".to_owned(),
        request_id,
        retry_after_secs: None,
        www_authenticate_bearer: false,
    }
    .into_response()
}
