use axum::body::Body;
use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use tower::BoxError;
use tracing::info_span;
use uuid::Uuid;

use crate::error::{ApiError, ProblemDetails, RequestId, serialize_problem_details};

pub static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
pub static IDEMPOTENCY_KEY_HEADER: HeaderName = HeaderName::from_static("idempotency-key");

/// Maximum control-plane JSON request body size (256 KiB).
pub const MAX_JSON_BODY_BYTES: usize = 256 * 1024;

/// Propagates or generates `X-Request-Id`, stores [`RequestId`] in extensions,
/// echoes the header on the response, and stamps `request_id` into any
/// `ProblemDetails` response that did not already set one.
pub async fn request_id_middleware(mut req: Request, next: Next) -> Response {
    let incoming = req
        .headers()
        .get(&X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| is_valid_request_id(s))
        .map(ToOwned::to_owned);

    let id = incoming.unwrap_or_else(|| Uuid::new_v4().to_string());
    req.extensions_mut().insert(RequestId(id.clone()));

    let mut response = next.run(req).await;
    if let Some(mut problem) = response.extensions_mut().remove::<ProblemDetails>() {
        problem.request_id = Some(id.clone());
        response.headers_mut().remove(header::CONTENT_LENGTH);
        *response.body_mut() = Body::from(serialize_problem_details(&problem));
    }
    if let Ok(header_val) = HeaderValue::from_str(&id) {
        response
            .headers_mut()
            .insert(X_REQUEST_ID.clone(), header_val);
    }
    response
}

/// A client-supplied `X-Request-Id` is only trusted when it is a short,
/// printable token: ASCII alphanumerics plus `-`, `_`, `.`. Anything else
/// (control bytes incl. ESC/CR/LF, spaces, separators) is discarded and
/// replaced with a generated UUID, so it can never inject log/terminal
/// escape sequences into tracing spans or `ProblemDetails`.
pub(crate) fn is_valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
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
pub async fn handle_tower_error(err: BoxError) -> ApiError {
    if err.is::<tower::timeout::error::Elapsed>() {
        return ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "urn:factory:error:timeout",
            "Gateway Timeout",
            "request exceeded server timeout",
        );
    }
    if err.is::<tower::load_shed::error::Overloaded>() {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "urn:factory:error:overloaded",
            "Service Unavailable",
            "server concurrency limit reached; retry later",
        )
        .with_retry_after(1);
    }
    ApiError::internal("middleware error")
}

#[cfg(test)]
mod tests {
    use super::is_valid_request_id;

    #[test]
    fn request_id_allowlist_rejects_controls_and_separators() {
        assert!(is_valid_request_id("abc-123_X.1"));
        assert!(!is_valid_request_id(""));
        assert!(!is_valid_request_id("bad\x1b[31mred"));
        assert!(!is_valid_request_id("bad\r\nx"));
        assert!(!is_valid_request_id("bad\x00id"));
        assert!(!is_valid_request_id("bad\x7fid"));
        assert!(!is_valid_request_id("has space"));
        assert!(!is_valid_request_id("a/b"));
        assert!(!is_valid_request_id(&"a".repeat(129)));
    }
}
