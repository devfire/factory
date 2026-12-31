//! Bounded HTTP transport and GitHub API error decoding for [`super::GitHubApp`].

use factory_core::forge::ForgeError;
use reqwest::{RequestBuilder, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::Value;

pub(super) const MAX_RESPONSE_BYTES: usize = 512 * 1024;

/// A failed call: the HTTP status when GitHub answered with one, plus the
/// bounded reason GitHub gave, when it sent one.
pub(super) struct Failed {
    pub(super) status: Option<StatusCode>,
    pub(super) detail: Option<String>,
}

impl Failed {
    pub(super) fn none() -> Self {
        Self {
            status: None,
            detail: None,
        }
    }

    /// Maps a refusal to `refused`; anything that may pass later stays
    /// `ForgeError::Api`. Redirects are never transient: with redirects
    /// disabled a 3xx means the stored path is stale (e.g. a rename).
    pub(super) fn into_error(self, refused: ForgeError) -> ForgeError {
        match self.status {
            Some(status) if status.is_redirection() => ForgeError::UnexpectedResponse,
            Some(
                StatusCode::FORBIDDEN | StatusCode::NOT_FOUND | StatusCode::UNPROCESSABLE_ENTITY,
            ) => refused,
            Some(StatusCode::UNAUTHORIZED) => ForgeError::Authorization,
            _ => ForgeError::Api,
        }
    }

    /// For a refusal GitHub explained (422): the typed error names the cause.
    pub(super) fn into_rejected(self) -> ForgeError {
        match self.status {
            Some(StatusCode::UNPROCESSABLE_ENTITY) if self.detail.is_some() => {
                ForgeError::Rejected(self.detail.unwrap_or_default())
            }
            _ => self.into_error(ForgeError::UnexpectedResponse),
        }
    }
}

/// GitHub's reason for a refusal: the first `errors[].message`, else a
/// text built from `errors[0]`'s `resource`/`field`/`code`, else its
/// top-level message, bounded to 512 chars. Never carries token material.
pub(super) fn error_detail(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    // The specific reason lives in errors[].message; the top-level
    // message is usually a generic "Validation Failed". Field errors
    // (e.g. a missing base branch) carry no message at all, only
    // resource/field/code, so build the text from those before
    // falling back to the generic top-level message.
    let first_error = value
        .get("errors")
        .and_then(Value::as_array)
        .and_then(|errors| errors.first());
    let message = first_error
        .and_then(|first| first.get("message"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            first_error.and_then(|first| {
                let resource = first.get("resource").and_then(Value::as_str);
                let field = first.get("field").and_then(Value::as_str);
                let code = first.get("code").and_then(Value::as_str);
                match (resource, field, code) {
                    (None, None, None) => None,
                    (resource, field, code) => {
                        let mut text = String::new();
                        if let Some(resource) = resource {
                            text.push_str(resource);
                        }
                        if let Some(field) = field {
                            if !text.is_empty() {
                                text.push('.');
                            }
                            text.push_str(field);
                        }
                        if let Some(code) = code {
                            text.push_str(": ");
                            text.push_str(code);
                        }
                        Some(text)
                    }
                }
            })
        })
        .or_else(|| {
            value
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })?;
    let bounded: String = message.chars().take(512).collect();
    (!bounded.trim().is_empty()).then_some(bounded)
}

pub(super) async fn send(request: RequestBuilder) -> Result<Vec<u8>, Failed> {
    send_capped(request, MAX_RESPONSE_BYTES).await
}

/// send with an explicit response cap: the issue-comment scan needs more
/// than the default (a page of comments can legitimately exceed it).
pub(super) async fn send_capped(request: RequestBuilder, cap: usize) -> Result<Vec<u8>, Failed> {
    let mut response = request.send().await.map_err(|_| Failed::none())?;
    let status = response.status();
    // A rate limit is a 403 too, and passes: primary (429, or remaining 0)
    // and secondary (403 with Retry-After; the body form is detected below).
    let limited = status == StatusCode::TOO_MANY_REQUESTS
        || response
            .headers()
            .get("x-ratelimit-remaining")
            .is_some_and(|v| v.as_bytes() == b"0")
        || response.headers().contains_key("retry-after");
    if !status.is_success() {
        // Read a bounded slice of the error body for GitHub's reason.
        let mut error_body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Failed::none())? {
            if error_body.len().saturating_add(chunk.len()) > 16 * 1024 {
                break;
            }
            error_body.extend_from_slice(&chunk);
        }
        let detail = error_detail(&error_body);
        let secondary = detail
            .as_deref()
            .is_some_and(|text| text.to_ascii_lowercase().contains("secondary rate limit"));
        if let Some(detail) = &detail {
            tracing::warn!(%status, github_detail = %detail, "GitHub refused the request");
        }
        if limited || secondary {
            return Err(Failed::none());
        }
        return Err(Failed {
            status: Some(status),
            detail,
        });
    }
    factory_egress::read_body_capped(response, cap)
        .await
        .map_err(|_| Failed::none())
}

pub(super) fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, ForgeError> {
    serde_json::from_slice(body).map_err(|_| ForgeError::UnexpectedResponse)
}

pub(super) fn is_path_segment(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}
