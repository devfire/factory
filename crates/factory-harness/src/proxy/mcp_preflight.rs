//! Host-side MCP readiness probe, run before the sandbox starts.
use axum::http::HeaderMap;
use factory_core::egress::EgressResolveError;
use factory_core::mcp::McpTransport;
use futures_util::StreamExt as _;

use super::grant::McpGrantConfig;
use super::mcp::build_mcp_upstream_headers;
use super::mcp_client::McpHttpClient;
use super::mcp_sse::{SseEndpoints, SseFrameTransformer, SseTransformConfig, SseTransformError};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PreflightError {
    #[error("MCP preflight failed (non-retryable): {0}")]
    NonRetryable(String),
    #[error("MCP preflight failed (retryable): {0}")]
    Retryable(String),
}

impl PreflightError {
    #[must_use]
    pub fn retryable(&self) -> bool {
        matches!(self, Self::Retryable(_))
    }
}

fn classify_status(status: u16) -> Result<(), PreflightError> {
    match status {
        200..=299 => Ok(()),
        429 | 500..=599 => Err(PreflightError::Retryable(format!(
            "upstream status {status}"
        ))),
        _ => Err(PreflightError::NonRetryable(format!(
            "upstream status {status}"
        ))),
    }
}

/// A rejected upstream stream stays rejected; a local RNG failure may not.
fn classify_transform(error: &SseTransformError) -> PreflightError {
    match error {
        SseTransformError::Entropy(_) => PreflightError::Retryable(error.to_string()),
        SseTransformError::TooLarge
        | SseTransformError::TooManyJsonNodes
        | SseTransformError::CrossOriginEndpoint
        | SseTransformError::TooManyEndpoints
        | SseTransformError::InvalidEndpoint => PreflightError::NonRetryable(error.to_string()),
    }
}

/// Host-side readiness probe run before `bwrap` (10s, cancellable).
/// # Errors
/// Classified [`PreflightError`] (401/403 and protocol 4xx non-retryable).
pub async fn preflight_check_mcp_server(
    client: &McpHttpClient,
    config: &McpGrantConfig,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<(), PreflightError> {
    let request = |method| {
        client
            .request(method, config.endpoint_url.clone())
            .map_err(|e: EgressResolveError| PreflightError::NonRetryable(e.to_string()))
    };
    let fut = async {
        Ok(match config.transport {
            McpTransport::Http => {
                let body = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"factory-preflight","version":env!("CARGO_PKG_VERSION")}}});
                let resp = request(reqwest::Method::POST)?
                    .header(
                        axum::http::header::ACCEPT,
                        "application/json, text/event-stream",
                    )
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .headers(build_mcp_upstream_headers(
                        &HeaderMap::new(),
                        config.bearer_value(),
                    ))
                    .body(body.to_string())
                    .send()
                    .await
                    .map_err(|e| PreflightError::Retryable(e.to_string()))?;
                let status = resp.status().as_u16();
                let session = resp.headers().get("mcp-session-id").cloned();
                // The session cleanup runs after the timed probe has
                // returned (issue #519), so a hanging DELETE cannot turn
                // a slow-but-healthy initialize into a timeout.
                (classify_status(status), session)
            }
            McpTransport::Sse => {
                let resp = request(reqwest::Method::GET)?
                    .headers(build_mcp_upstream_headers(
                        &HeaderMap::new(),
                        config.bearer_value(),
                    ))
                    .header(axum::http::header::ACCEPT, "text/event-stream")
                    .send()
                    .await
                    .map_err(|e| PreflightError::Retryable(e.to_string()))?;
                classify_status(resp.status().as_u16())?;
                let ct = resp
                    .headers()
                    .get(axum::http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if !ct.contains("text/event-stream") {
                    return Err(PreflightError::NonRetryable(
                        "SSE endpoint did not return text/event-stream".to_owned(),
                    ));
                }
                let endpoints = SseEndpoints::default();
                let cfg = SseTransformConfig::for_server(config, endpoints.clone());
                let mut t = SseFrameTransformer::new(cfg);
                let mut s = resp.bytes_stream();
                while let Some(chunk) = s.next().await {
                    let chunk = chunk.map_err(|e| PreflightError::Retryable(e.to_string()))?;
                    t.feed(&chunk).map_err(|e| classify_transform(&e))?;
                    if !endpoints.is_empty() {
                        return Ok((Ok(()), None));
                    }
                }
                (
                    Err(PreflightError::NonRetryable(
                        "SSE stream ended before endpoint event".to_owned(),
                    )),
                    None,
                )
            }
        })
    };
    let (result, session) = tokio::select! {
        () = cancel.cancelled() => (Err(PreflightError::Retryable("cancelled".to_owned())), None),
        r = tokio::time::timeout(std::time::Duration::from_secs(10), fut) => match r {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => (Err(e), None),
            Err(_) => (Err(PreflightError::Retryable("timeout".to_owned())), None),
        },
    };
    // Cleanup runs after the timed probe returned (issue #519): it has
    // its own 2s budget and can never turn a healthy server into a
    // timeout. Best-effort; stateless servers may 405/404.
    if let Some(session) = session
        && let Ok(cleanup) = client.request(reqwest::Method::DELETE, config.endpoint_url.clone())
    {
        let cleanup = cleanup
            .headers(build_mcp_upstream_headers(
                &HeaderMap::new(),
                config.bearer_value(),
            ))
            .header("mcp-session-id", session)
            .send();
        drop(tokio::time::timeout(std::time::Duration::from_secs(2), cleanup).await);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_classification() {
        assert!(matches!(
            classify_status(401),
            Err(PreflightError::NonRetryable(_))
        ));
        assert!(matches!(
            classify_status(400),
            Err(PreflightError::NonRetryable(_))
        ));
        assert!(matches!(
            classify_status(429),
            Err(PreflightError::Retryable(_))
        ));
        assert!(matches!(
            classify_status(503),
            Err(PreflightError::Retryable(_))
        ));
    }
}
