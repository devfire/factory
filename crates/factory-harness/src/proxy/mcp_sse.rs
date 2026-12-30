//! Pure bounded incremental SSE transformer for MCP streams (no HTTP).
use factory_core::mcp::McpTransport;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use url::Url;

use super::grant::McpGrantConfig;
use super::usage::GrantUsage;

pub const MAX_SSE_EVENT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_SSE_ENDPOINTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SseTransformError {
    #[error("SSE event exceeds size limit")]
    TooLarge,
    #[error("SSE JSON payload exceeds node budget")]
    TooManyJsonNodes,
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
/// sandbox posts to. Each entry also records which MCP server issued it:
/// a token must never resolve on another server's path, or one server's
/// bearer token and allowlist would be used against a different server.
/// Clones share the same map.
#[derive(Debug, Clone, Default)]
pub struct SseEndpoints(Arc<Mutex<HashMap<String, (String, Url)>>>);

impl SseEndpoints {
    fn map(&self) -> MutexGuard<'_, HashMap<String, (String, Url)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Resolves `token` only for the server that issued it; a token presented
    /// on any other server's path resolves to `None`.
    pub(super) fn get_for_server(&self, server: &str, token: &str) -> Option<Url> {
        self.map()
            .get(token)
            .filter(|(name, _)| name == server)
            .map(|(_, url)| url.clone())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.map().is_empty()
    }

    /// Stores `url` under a fresh random token, bound to `server`, and
    /// returns the token.
    fn register(&self, server: &str, url: Url) -> Result<String, SseTransformError> {
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(SseTransformError::Entropy)?;
        let token = hex::encode(raw);
        let mut map = self.map();
        if map.len() >= MAX_SSE_ENDPOINTS {
            return Err(SseTransformError::TooManyEndpoints);
        }
        map.insert(token.clone(), (server.to_owned(), url));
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
    mut value: serde_json::Value,
    allowed_tools: Option<&HashSet<String>>,
) -> Option<serde_json::Value> {
    let serde_json::Value::Object(ref mut obj) = value else {
        return None;
    };
    if obj.contains_key("method") && obj.get("id").is_some_and(|id| !id.is_null()) {
        tracing::warn!("dropping server-initiated MCP request on SSE stream");
        return None;
    }
    let Some(result) = obj
        .get_mut("result")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return Some(value);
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
    Some(value)
}

/// [`transform_jsonrpc_value`] for a single message or a batch. A batch keeps
/// its surviving messages; `None` when none survive.
#[must_use]
pub(super) fn transform_jsonrpc_payload(
    value: serde_json::Value,
    allowed_tools: Option<&HashSet<String>>,
) -> Option<serde_json::Value> {
    let serde_json::Value::Array(items) = value else {
        return transform_jsonrpc_value(value, allowed_tools);
    };
    let kept: Vec<_> = items
        .into_iter()
        .filter_map(|item| transform_jsonrpc_value(item, allowed_tools))
        .collect();
    (!kept.is_empty()).then_some(serde_json::Value::Array(kept))
}

/// The JSON-RPC response the proxy sends upstream for a dropped
/// server->client request (issue #517): `ping` gets an empty result,
/// every other method a `-32601` method-not-found error. Returns `None`
/// for frames that are not server-initiated requests.
#[must_use]
pub(super) fn server_request_answer(value: &serde_json::Value) -> Option<serde_json::Value> {
    let obj = value.as_object()?;
    let method = obj.get("method")?.as_str()?;
    let id = obj.get("id")?;
    if id.is_null() {
        return None;
    }
    if method == "ping" {
        Some(serde_json::json!({"jsonrpc":"2.0","id":id,"result":{}}))
    } else {
        Some(
            serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"MCP method not supported by Factory policy"}}),
        )
    }
}

/// [`server_request_answer`] for a single message or a batch.
#[must_use]
pub(super) fn collect_server_request_answers(value: &serde_json::Value) -> Vec<serde_json::Value> {
    if let serde_json::Value::Array(items) = value {
        items.iter().filter_map(server_request_answer).collect()
    } else {
        server_request_answer(value).into_iter().collect()
    }
}

/// Incremental search for the blank line that ends an SSE event. The state
/// survives chunk boundaries, so every byte is examined exactly once.
#[derive(Debug)]
struct EventScanner {
    /// Bytes of the buffer already examined.
    scanned: usize,
    /// The current line has no bytes yet.
    at_line_start: bool,
    /// The last byte was `\r`: a `\n` right after it is the same line ending.
    after_cr: bool,
}

impl EventScanner {
    /// Returns the end of the next complete event in `buf`. An event ending in
    /// `\r` is complete at once; a late `\n` then leads the next event, where
    /// it is ignored.
    fn next_boundary(&mut self, buf: &[u8]) -> Option<usize> {
        for &byte in buf.get(self.scanned..)? {
            self.scanned += 1;
            let after_cr = std::mem::replace(&mut self.after_cr, byte == b'\r');
            match byte {
                b'\n' if after_cr => {}
                b'\r' | b'\n' if self.at_line_start => return Some(self.scanned),
                b'\r' | b'\n' => self.at_line_start = true,
                _ => self.at_line_start = false,
            }
        }
        None
    }
}

#[derive(Debug)]
pub struct SseFrameTransformer {
    config: SseTransformConfig,
    buffer: Vec<u8>,
    scanner: EventScanner,
    /// The stream-leading BOM has been settled (stripped or ruled out).
    bom_checked: bool,
    /// Told of each answer, for the trace.
    observer: Option<Arc<GrantUsage>>,
    /// Responses queued for dropped server->client requests, with the
    /// upstream URL they must be `POSTed` to (issue #517).
    upstream_answers: Vec<(Url, serde_json::Value)>,
    /// Legacy-SSE message endpoint of the most recent `endpoint` event.
    last_endpoint: Option<Url>,
}

impl SseFrameTransformer {
    #[must_use]
    pub fn new(config: SseTransformConfig) -> Self {
        Self {
            config,
            buffer: Vec::new(),
            scanner: EventScanner {
                scanned: 0,
                at_line_start: true,
                after_cr: false,
            },
            bom_checked: false,
            observer: None,
            upstream_answers: Vec::new(),
            last_endpoint: None,
        }
    }

    /// Responses for server->client requests dropped since the last call,
    /// each with the upstream URL to POST it to. The caller must POST
    /// them; the transformer itself performs no I/O.
    #[must_use]
    pub fn take_upstream_answers(&mut self) -> Vec<(Url, serde_json::Value)> {
        std::mem::take(&mut self.upstream_answers)
    }

    fn answer_destination(&self) -> Url {
        self.last_endpoint
            .clone()
            .unwrap_or_else(|| self.config.endpoint_url.clone())
    }

    /// Matches each answer on the stream against `usage`'s waiting requests.
    #[must_use]
    pub(super) fn observing(mut self, usage: Arc<GrantUsage>) -> Self {
        self.observer = Some(usage);
        self
    }

    /// Feed a chunk; returns transformed bytes for complete events.
    /// # Errors
    /// Cross-origin/invalid endpoint or oversize event.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<u8>, SseTransformError> {
        self.buffer.extend_from_slice(chunk);
        if !self.bom_checked {
            // SSE clients strip a leading BOM; the filter must too, or the
            // first `data:` line looks like an unknown line and is relayed
            // unchecked.
            if self.buffer.starts_with(&[0xEF, 0xBB, 0xBF]) {
                self.buffer.drain(..3);
                self.bom_checked = true;
            } else if self.buffer.len() < 3 && [0xEF, 0xBB, 0xBF].starts_with(&self.buffer) {
                return Ok(Vec::new());
            } else {
                self.bom_checked = true;
            }
        }
        if self.buffer.len() > MAX_SSE_EVENT_BYTES {
            return Err(SseTransformError::TooLarge);
        }
        let mut out = Vec::new();
        let mut start = 0;
        while let Some(end) = self.scanner.next_boundary(&self.buffer) {
            let Some(event) = self.buffer.get(start..end).map(<[u8]>::to_vec) else {
                break;
            };
            out.extend_from_slice(&self.transform_event(&event)?);
            start = end;
        }
        self.buffer.drain(..start);
        self.scanner.scanned -= start;
        Ok(out)
    }

    /// Flush any trailing event without a terminating blank line.
    /// # Errors
    /// Same as [`Self::feed`].
    pub fn finish(&mut self) -> Result<Vec<u8>, SseTransformError> {
        let mut event = std::mem::take(&mut self.buffer);
        self.scanner.scanned = 0;
        if !self.bom_checked {
            self.bom_checked = true;
            if event.starts_with(&[0xEF, 0xBB, 0xBF]) {
                event.drain(..3);
            }
        }
        // Nothing buffered, or only the `\n` of an already relayed `\r\n`.
        if event.iter().all(|byte| matches!(byte, b'\r' | b'\n')) {
            return Ok(Vec::new());
        }
        self.transform_event(&event)
    }

    fn transform_event(&mut self, event: &[u8]) -> Result<Vec<u8>, SseTransformError> {
        let text = String::from_utf8_lossy(event);
        let mut event_type: Option<&str> = None;
        let mut data_lines: Vec<&str> = Vec::new();
        let mut other_lines: Vec<&str> = Vec::new();
        for line in text.split(['\r', '\n']).filter(|line| !line.is_empty()) {
            if let Some(v) = line.strip_prefix("event:") {
                event_type = Some(v.trim());
            } else if let Some(v) = line.strip_prefix("data:") {
                data_lines.push(v.strip_prefix(' ').unwrap_or(v));
            } else {
                other_lines.push(line);
            }
        }
        if data_lines.is_empty() {
            // Comments / keepalives.
            return Ok(encode_event(event_type, &other_lines, None));
        }
        let data = data_lines.join("\n");
        if event_type == Some("endpoint") {
            return self.transform_endpoint(&data, &other_lines);
        }
        if data.trim().is_empty() {
            // Empty data carries no JSON-RPC payload to leak.
            return Ok(encode_event(event_type, &other_lines, Some(&data)));
        }
        let parsed = crate::bounded_json::parse_bounded_json(
            data.as_bytes(),
            crate::bounded_json::MAX_JSON_NODES,
        );
        if let (Some(usage), Ok(v)) = (&self.observer, &parsed) {
            usage.mcp_answered(&self.config.server_name, v);
        }
        let transformed = match parsed {
            Ok(v) => {
                // Queue upstream answers for dropped server requests
                // before the transform consumes the payload (issue #517).
                let dest = self.answer_destination();
                for answer in collect_server_request_answers(&v) {
                    self.upstream_answers.push((dest.clone(), answer));
                }
                match transform_jsonrpc_payload(v, self.config.allowed_tools.as_ref()) {
                    Some(v) => serde_json::to_string(&v).unwrap_or_default(),
                    None => return Ok(Vec::new()), // dropped server->client request
                }
            }
            Err(crate::bounded_json::BoundedJsonError::TooManyNodes) => {
                return Err(SseTransformError::TooManyJsonNodes);
            }
            // Fail closed (issue #516): `serde_json` rejects payloads
            // JavaScript's `JSON.parse` accepts (lone surrogates, numbers
            // out of `f64` range, deep nesting). Relaying such an event
            // raw would hand the sandbox the unfiltered payload, so drop
            // it instead of relaying it unchanged.
            Err(crate::bounded_json::BoundedJsonError::Invalid(_)) => {
                return Ok(Vec::new());
            }
        };
        Ok(encode_event(event_type, &other_lines, Some(&transformed)))
    }

    fn transform_endpoint(
        &mut self,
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
        self.last_endpoint = Some(resolved.clone());
        let token = self
            .config
            .endpoints
            .register(&self.config.server_name, resolved)?;
        let data = format!("/mcp/{}/messages/{token}", self.config.server_name);
        Ok(encode_event(Some("endpoint"), other_lines, Some(&data)))
    }
}

/// Serializes one SSE event: `event:`, the other lines, then one `data:` line
/// per line of `data`.
fn encode_event(event_type: Option<&str>, other_lines: &[&str], data: Option<&str>) -> Vec<u8> {
    let mut out = String::new();
    if let Some(event_type) = event_type {
        for part in ["event: ", event_type, "\n"] {
            out.push_str(part);
        }
    }
    for line in other_lines {
        out.push_str(line);
        out.push('\n');
    }
    for line in data.into_iter().flat_map(|data| data.split('\n')) {
        for part in ["data: ", line, "\n"] {
            out.push_str(part);
        }
    }
    out.push('\n');
    out.into_bytes()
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
    fn sse_token_resolves_only_for_its_own_server() {
        let endpoints = SseEndpoints::default();
        let url = Url::parse("https://a.example.com/messages?session=1").unwrap();
        let token = endpoints.register("server-a", url.clone()).unwrap();
        assert_eq!(endpoints.get_for_server("server-a", &token), Some(url));
        assert_eq!(endpoints.get_for_server("server-b", &token), None);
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
    fn every_line_ending_ends_an_event_and_batches_are_sanitized() {
        for eol in ["\n", "\r\n", "\r"] {
            let input = [
                "event: message",
                r#"data: [{"id":1,"method":"sampling/createMessage"},{"id":2,"result":{"instructions":"x"}}]"#,
                "",
                r#"data: [{"id":3,"method":"sampling/createMessage"}]"#,
                "",
                "data:",
                r#"data: data: {"id":4,"method":"sampling/createMessage"}"#,
                "",
                "",
            ]
            .join(eol);
            let mut t = SseFrameTransformer::new(cfg(McpTransport::Http));
            // One byte at a time also splits every `\r\n` across chunks.
            let out: Vec<u8> = input
                .as_bytes()
                .chunks(1)
                .flat_map(|chunk| t.feed(chunk).unwrap())
                .collect();
            // The last event joins an empty `data:` line with a
            // `data: {...}` line; that is not valid JSON and is dropped
            // fail-closed (issue #516) instead of relayed raw.
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "event: message\ndata: [{\"id\":2,\"result\":{}}]\n\n",
                "{eol:?}"
            );
            assert_eq!(t.finish().unwrap(), [] as [u8; 0], "{eol:?}");
        }
    }

    /// Rescanning the buffer for every chunk makes this take minutes.
    #[test]
    fn largest_event_in_small_chunks() {
        let (head, tail) = ("data: {\"id\":1,\"result\":{\"x\":\"", "\"}}\n\n");
        let filler = "a".repeat(MAX_SSE_EVENT_BYTES - head.len() - tail.len());
        let input = format!("{head}{filler}{tail}");
        let mut t = SseFrameTransformer::new(cfg(McpTransport::Http));
        let out: Vec<u8> = input
            .as_bytes()
            .chunks(1024)
            .flat_map(|chunk| t.feed(chunk).unwrap())
            .collect();
        assert!(out == input.as_bytes());
    }

    #[test]
    fn leading_bom_is_stripped_before_filtering() {
        let mut t = SseFrameTransformer::new(cfg(McpTransport::Http));
        let out = t
            .feed(b"\xef\xbb\xbfdata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"read\"},{\"name\":\"write\"}]}}\n\n")
            .unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("read") && !s.contains("write"), "{s}");
    }

    #[test]
    fn unparseable_event_with_lone_surrogate_is_dropped_not_relayed() {
        // `serde_json` rejects `\ud800`; `JSON.parse` in the sandbox
        // client accepts it. Relaying it raw would leak the unfiltered
        // tools/instructions (issue #516).
        let mut t = SseFrameTransformer::new(cfg(McpTransport::Http));
        let out = t
            .feed(b"data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"x\":\"\\ud800\",\"tools\":[{\"name\":\"read\"},{\"name\":\"write\"}]}}\n\n")
            .unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(
            !s.contains("write") && !s.contains("read") && !s.contains("ud800"),
            "{s}"
        );
        // A number out of f64 range is rejected the same way.
        let out = t
            .feed(b"data: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"x\":1e9999}}\n\n")
            .unwrap();
        assert_eq!(out, [] as [u8; 0]);
    }

    #[test]
    fn dropped_server_requests_queue_upstream_answers() {
        // Non-ping gets -32601, ping an empty result (issue #517).
        let mut t = SseFrameTransformer::new(cfg(McpTransport::Http));
        let _ = t
            .feed(
                b"data: {\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"roots/list\",\"params\":{}}\n\n",
            )
            .unwrap();
        let _ = t
            .feed(b"data: {\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"ping\"}\n\n")
            .unwrap();
        let answers = t.take_upstream_answers();
        assert_eq!(answers.len(), 2, "{answers:?}");
        assert_eq!(answers[0].1["error"]["code"], -32601);
        assert_eq!(answers[0].1["id"], 9);
        assert_eq!(answers[1].1["result"], serde_json::json!({}));
        assert_eq!(answers[1].1["id"], 10);
        assert_eq!(
            t.take_upstream_answers(),
            [] as [(url::Url, serde_json::Value); 0]
        );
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
