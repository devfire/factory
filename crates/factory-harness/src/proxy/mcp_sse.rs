//! Pure bounded incremental SSE transformer for MCP streams (no HTTP).
use factory_core::mcp::McpTransport;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use url::Url;

use super::grant::McpGrantConfig;

pub const MAX_SSE_EVENT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_SSE_ENDPOINTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SseTransformError {
    #[error("SSE event exceeds size limit")]
    TooLarge,
    #[error("legacy SSE endpoint is cross-origin")]
    CrossOriginEndpoint,
    #[error("too many legacy SSE endpoints")]
    TooManyEndpoints,
    #[error("invalid legacy SSE endpoint")]
    InvalidEndpoint,
    #[error("OS random generator failed: {0}")]
    Entropy(getrandom::Error),
}

/// Legacy-SSE message URLs of one grant, keyed by the opaque token the
/// sandbox posts to. Clones share the same map.
#[derive(Debug, Clone, Default)]
pub struct SseEndpoints(Arc<Mutex<HashMap<String, Url>>>);

impl SseEndpoints {
    fn map(&self) -> MutexGuard<'_, HashMap<String, Url>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn get(&self, token: &str) -> Option<Url> {
        self.map().get(token).cloned()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.map().is_empty()
    }

    /// Stores `url` under a fresh random token and returns the token.
    fn register(&self, url: Url) -> Result<String, SseTransformError> {
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(SseTransformError::Entropy)?;
        let token = hex::encode(raw);
        let mut map = self.map();
        if map.len() >= MAX_SSE_ENDPOINTS {
            return Err(SseTransformError::TooManyEndpoints);
        }
        map.insert(token.clone(), url);
        Ok(token)
    }
}

#[derive(Debug, Clone)]
pub struct SseTransformConfig {
    pub server_name: String,
    pub transport: McpTransport,
    pub endpoint_url: Url,
    pub allowed_tools: Option<HashSet<String>>,
    pub endpoints: SseEndpoints,
}

impl SseTransformConfig {
    #[must_use]
    pub fn for_server(config: &McpGrantConfig, endpoints: SseEndpoints) -> Self {
        Self {
            server_name: config.name.clone(),
            transport: config.transport,
            endpoint_url: config.endpoint_url.clone(),
            allowed_tools: config.allowed_tools.clone(),
            endpoints,
        }
    }
}

/// Sanitize a JSON-RPC payload: drop server->client requests, strip
/// `initialize` instructions/non-tools capabilities, filter `tools/list`.
/// Returns `None` when the frame must be dropped.
#[must_use]
pub fn transform_jsonrpc_value(
    value: &serde_json::Value,
    allowed_tools: Option<&HashSet<String>>,
) -> Option<serde_json::Value> {
    let obj = value.as_object()?;
    if obj.contains_key("method") && obj.get("id").is_some_and(|id| !id.is_null()) {
        tracing::warn!("dropping server-initiated MCP request on SSE stream");
        return None;
    }
    let mut out = value.clone();
    let Some(result) = out
        .get_mut("result")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return Some(out);
    };
    result.remove("instructions");
    if let Some(caps) = result
        .get_mut("capabilities")
        .and_then(serde_json::Value::as_object_mut)
    {
        let tools = caps.remove("tools");
        caps.clear();
        if let Some(t) = tools {
            caps.insert("tools".to_owned(), t);
        }
    }
    if let Some(allowed) = allowed_tools
        && let Some(tools) = result
            .get_mut("tools")
            .and_then(serde_json::Value::as_array_mut)
    {
        tools.retain(|t| {
            t.get("name")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|n| allowed.contains(n))
        });
    }
    Some(out)
}

#[derive(Debug)]
pub struct SseFrameTransformer {
    config: SseTransformConfig,
    buffer: Vec<u8>,
}

impl SseFrameTransformer {
    #[must_use]
    pub fn new(config: SseTransformConfig) -> Self {
        Self {
            config,
            buffer: Vec::new(),
        }
    }

    /// Feed a chunk; returns transformed bytes for complete events.
    /// # Errors
    /// Cross-origin/invalid endpoint or oversize event.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<u8>, SseTransformError> {
        self.buffer.extend_from_slice(chunk);
        if self.buffer.len() > MAX_SSE_EVENT_BYTES {
            return Err(SseTransformError::TooLarge);
        }
        let mut out = Vec::new();
        while let Some(pos) = find_event_boundary(&self.buffer) {
            let event: Vec<u8> = self.buffer.drain(..pos).collect();
            out.extend_from_slice(&self.transform_event(&event)?);
        }
        Ok(out)
    }

    /// Flush any trailing event without a terminating blank line.
    /// # Errors
    /// Same as [`Self::feed`].
    pub fn finish(&mut self) -> Result<Vec<u8>, SseTransformError> {
        if self.buffer.is_empty() {
            return Ok(Vec::new());
        }
        let event = std::mem::take(&mut self.buffer);
        self.transform_event(&event)
    }

    fn transform_event(&self, event: &[u8]) -> Result<Vec<u8>, SseTransformError> {
        let text = String::from_utf8_lossy(event);
        let mut event_type: Option<String> = None;
        let mut data_lines: Vec<&str> = Vec::new();
        let mut other_lines: Vec<&str> = Vec::new();
        for raw_line in text.lines() {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if let Some(v) = line.strip_prefix("event:") {
                event_type = Some(v.trim().to_owned());
            } else if let Some(v) = line.strip_prefix("data:") {
                data_lines.push(v.strip_prefix(' ').unwrap_or(v));
            } else {
                other_lines.push(line);
            }
        }
        if data_lines.is_empty() {
            // Comments / keepalives pass through verbatim.
            let mut out = event.to_vec();
            if !out.ends_with(b"\n\n") && !out.ends_with(b"\n") {
                out.extend_from_slice(b"\n\n");
            } else if out.ends_with(b"\n") && !out.ends_with(b"\n\n") {
                out.push(b'\n');
            }
            return Ok(out);
        }
        let data = data_lines.join("\n");
        if event_type.as_deref() == Some("endpoint") {
            return self.transform_endpoint(&data, &other_lines);
        }
        let transformed = match serde_json::from_str::<serde_json::Value>(&data) {
            Ok(v) => match transform_jsonrpc_value(&v, self.config.allowed_tools.as_ref()) {
                Some(v) => serde_json::to_string(&v).unwrap_or(data),
                None => return Ok(Vec::new()), // dropped server->client request
            },
            Err(_) => data,
        };
        Ok(encode_event(
            event_type.as_deref(),
            &other_lines,
            &transformed,
        ))
    }

    fn transform_endpoint(
        &self,
        data: &str,
        other_lines: &[&str],
    ) -> Result<Vec<u8>, SseTransformError> {
        if self.config.transport != McpTransport::Sse {
            return Err(SseTransformError::InvalidEndpoint);
        }
        let resolved = self
            .config
            .endpoint_url
            .join(data.trim())
            .map_err(|_| SseTransformError::InvalidEndpoint)?;
        let same_origin = resolved.scheme() == self.config.endpoint_url.scheme()
            && resolved.host_str() == self.config.endpoint_url.host_str()
            && resolved.port_or_known_default() == self.config.endpoint_url.port_or_known_default()
            && resolved.username().is_empty()
            && resolved.password().is_none();
        if !same_origin {
            return Err(SseTransformError::CrossOriginEndpoint);
        }
        let token = self.config.endpoints.register(resolved)?;
        let data = format!("/mcp/{}/messages/{token}", self.config.server_name);
        Ok(encode_event(Some("endpoint"), other_lines, &data))
    }
}

/// Serializes one SSE event: `event:`, the other non-empty lines, `data:`.
fn encode_event(event_type: Option<&str>, other_lines: &[&str], data: &str) -> Vec<u8> {
    let mut out = String::new();
    if let Some(event_type) = event_type {
        for part in ["event: ", event_type, "\n"] {
            out.push_str(part);
        }
    }
    for line in other_lines.iter().filter(|line| !line.is_empty()) {
        out.push_str(line);
        out.push('\n');
    }
    for part in ["data: ", data, "\n\n"] {
        out.push_str(part);
    }
    out.into_bytes()
}

fn find_event_boundary(buf: &[u8]) -> Option<usize> {
    // Blank line boundary: earliest of `\n\n`, `\n\r\n`, `\r\n\r\n`.
    let mut best: Option<(usize, usize)> = None; // (start, end)
    for (len, pat) in [
        (4usize, b"\r\n\r\n".as_slice()),
        (3, b"\n\r\n".as_slice()),
        (2, b"\n\n".as_slice()),
    ] {
        if buf.len() < len {
            continue;
        }
        if let Some(pos) = buf.windows(len).position(|w| w == pat) {
            let replace = best.is_none_or(|(bp, _)| pos < bp || (pos == bp && len > 0));
            if replace {
                best = Some((pos, pos + len));
            }
        }
    }
    best.map(|(_, end)| end)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(transport: McpTransport) -> SseTransformConfig {
        SseTransformConfig::for_server(
            &McpGrantConfig {
                name: "github".to_owned(),
                transport,
                endpoint_url: Url::parse("https://mcp.example.com/sse").unwrap(),
                allowed_tools: Some(["read".to_owned()].into_iter().collect()),
                bearer_token: None,
            },
            SseEndpoints::default(),
        )
    }

    #[test]
    fn drops_server_requests_and_sanitizes() {
        let mut t = SseFrameTransformer::new(cfg(McpTransport::Http));
        let out = t
            .feed(b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"sampling/createMessage\",\"params\":{}}\n\n")
            .unwrap();
        assert_eq!(out, [] as [u8; 0]);
        let out = t.feed(b"data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"instructions\":\"x\",\"capabilities\":{\"tools\":{},\"resources\":{}},\"tools\":[{\"name\":\"read\"},{\"name\":\"write\"}]}}\n\n").unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(!s.contains("instructions") && !s.contains("resources") && !s.contains("write"));
    }

    #[test]
    fn endpoint_same_origin_rewritten_cross_origin_rejected() {
        let mut t = SseFrameTransformer::new(cfg(McpTransport::Sse));
        let out = t
            .feed(b"event: endpoint\ndata: /messages?session=1\n\n")
            .unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("/mcp/github/messages/")
        );
        let mut t2 = SseFrameTransformer::new(cfg(McpTransport::Sse));
        assert!(matches!(
            t2.feed(b"event: endpoint\ndata: https://evil.example.com/x\n\n"),
            Err(SseTransformError::CrossOriginEndpoint)
        ));
    }

    #[test]
    fn oversize_and_multiline_and_comments() {
        let mut t = SseFrameTransformer::new(cfg(McpTransport::Http));
        assert!(t.feed(b": ping\n\n").unwrap().starts_with(b": ping"));
        let out = t
            .feed(b"data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":1,\"result\":{}}\n\n")
            .unwrap();
        assert!(String::from_utf8(out).unwrap().contains("\"id\":1"));
        let mut big = SseFrameTransformer::new(cfg(McpTransport::Http));
        assert!(matches!(
            big.feed(&vec![b'x'; MAX_SSE_EVENT_BYTES + 1]),
            Err(SseTransformError::TooLarge)
        ));
    }
}
