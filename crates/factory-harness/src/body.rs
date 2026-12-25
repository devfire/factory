//! One bounded response-body reader shared by the STS and MCP relay paths
//! (issue #223). Callers map [`BodyReadError`] onto their own error types,
//! so the byte cap stays byte-identical in one place.

/// Failure to read a response body up to its byte cap.
#[derive(Debug)]
pub(crate) enum BodyReadError {
    /// The body exceeded the cap, including when `Content-Length` declared so.
    TooLarge,
    /// The transport failed while reading the body.
    Failed,
}

/// Reads a `reqwest` response body, refusing bodies over `max_bytes`.
/// The `Content-Length` pre-check rejects declared-oversize bodies without
/// reading them; the saturating running total catches lying or absent ones.
pub(crate) async fn read_body_capped(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BodyReadError> {
    if let Some(declared) = response.content_length()
        && usize::try_from(declared).is_ok_and(|n| n > max_bytes)
    {
        return Err(BodyReadError::TooLarge);
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| BodyReadError::Failed)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BodyReadError::TooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}
