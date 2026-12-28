use factory_core::model::CostUsd;
use serde::Deserialize;
use std::time::Duration;

/// Builds the argument vector for headless `omp` YOLO execution inside `bwrap`.
///
/// Always passes `--no-skills` to disable workspace/implicit skill
/// discovery, followed by one `--skill <path>` per explicitly mounted
/// tenant skill.
///
/// The prompt is not an argument: argv is readable by every user of the
/// worker host, so `omp -p` reads the prompt from stdin instead.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_omp_yolo_argv(
    omp_sandbox_path: &str,
    model: &str,
    max_cost_usd: CostUsd,
    max_time: Duration,
    output_schema: Option<&str>,
    skill_paths: &[String],
    mcp_server_names: &[String],
) -> Vec<String> {
    let mut argv = vec![
        omp_sandbox_path.to_owned(),
        "-p".to_owned(),
        "--approval-mode=yolo".to_owned(),
        "--mode=json".to_owned(),
        "--no-pty".to_owned(),
        "--no-session".to_owned(),
        "--no-skills".to_owned(),
        "--cwd=/workspace".to_owned(),
        format!("--max-cost={max_cost_usd}"),
        format!("--max-time={}", max_time.as_secs().max(1)),
        format!("--model={model}"),
        "--config=/home/sandbox/.omp/agent/factory-mcp-config.yml".to_owned(),
    ];
    if !mcp_server_names.is_empty() {
        argv.push(format!("--only-mcp={}", mcp_server_names.join(",")));
    }
    for skill_path in skill_paths {
        argv.push("--skill".to_owned());
        argv.push(skill_path.clone());
    }
    if let Some(schema) = output_schema {
        argv.push(format!("--output-schema={schema}"));
        argv.push("--output-schema-mode=strict".to_owned());
    }
    argv
}

/// Upper bound on a single JSONL line buffered by [`OmpStreamParser`] (64 MiB).
///
/// Allows extracting `yield` from large `agent_end` transcripts that exceed
/// `max_output_bytes` while still bounding memory against an unbounded line
/// without newlines. Lines over [`STREAMING_THRESHOLD`] are parsed with the
/// streaming extractor below (no full `serde_json::Value` DOM), so a 64 MiB
/// `agent_end` line costs ~the line buffer, not ~10x for a DOM.
pub const MAX_OMP_LINE_PARSE_BYTES: usize = 64 * 1024 * 1024;

/// Lines at least this large use the streaming extractor instead of a DOM.
const STREAMING_THRESHOLD: usize = 256 * 1024;

const LINE_BUF_SHRINK_THRESHOLD: usize = 256 * 1024;

/// Summary extracted incrementally from an `omp --mode=json` stdout stream.
#[derive(Debug, Default, PartialEq)]
pub struct OmpStreamSummary {
    pub cost_usd: Option<CostUsd>,
    pub structured_output: Option<serde_json::Value>,
}

/// Incremental JSONL parser for `omp --mode=json` stdout.
///
/// Feeds raw stdout chunks as the pipe is drained so `cost_usd` and the final
/// confirmed `agent_end` `yield` payload are extracted even when the full
/// transcript exceeds the retained tail-buffer cap.
#[derive(Debug)]
pub struct OmpStreamParser {
    max_line_bytes: usize,
    line_buf: Vec<u8>,
    discarding_oversized_line: bool,
    cost_usd: Option<CostUsd>,
    structured_output: Option<serde_json::Value>,
}

impl OmpStreamParser {
    #[must_use]
    pub fn new(max_line_bytes: usize) -> Self {
        Self {
            max_line_bytes,
            line_buf: Vec::new(),
            discarding_oversized_line: false,
            cost_usd: None,
            structured_output: None,
        }
    }

    pub fn push(&mut self, mut chunk: &[u8]) {
        while let Some(newline_pos) = chunk.iter().position(|&b| b == b'\n') {
            let Some(before) = chunk.get(..newline_pos) else {
                break;
            };
            let rest = chunk
                .get(newline_pos.saturating_add(1)..)
                .unwrap_or_default();
            if !self.discarding_oversized_line {
                if self.line_buf.len().saturating_add(before.len()) <= self.max_line_bytes {
                    self.line_buf.extend_from_slice(before);
                    self.process_line();
                } else {
                    self.line_buf.clear();
                }
            }
            self.discarding_oversized_line = false;
            self.line_buf.clear();
            if self.line_buf.capacity() > LINE_BUF_SHRINK_THRESHOLD {
                self.line_buf = Vec::new();
            }
            chunk = rest;
        }

        if !chunk.is_empty() && !self.discarding_oversized_line {
            if self.line_buf.len().saturating_add(chunk.len()) <= self.max_line_bytes {
                self.line_buf.extend_from_slice(chunk);
            } else {
                self.line_buf.clear();
                self.discarding_oversized_line = true;
            }
        }
    }

    #[must_use]
    pub fn finish(mut self) -> OmpStreamSummary {
        if !self.discarding_oversized_line && !self.line_buf.is_empty() {
            self.process_line();
        }
        OmpStreamSummary {
            cost_usd: self.cost_usd,
            structured_output: self.structured_output,
        }
    }

    fn process_line(&mut self) {
        let trimmed = self.line_buf.trim_ascii();
        if trimmed.is_empty() {
            return;
        }
        if trimmed.len() > STREAMING_THRESHOLD {
            if let Some((cost, structured, is_agent_end)) = streaming_summary(trimmed) {
                if let Some(cost) = cost {
                    self.cost_usd = Some(cost);
                }
                // `agent_end` always decides `structured_output` (even with
                // no confirmed `yield`), matching the DOM path; other large
                // lines are not materialized as a DOM.
                if is_agent_end || structured.is_some() {
                    self.structured_output = structured;
                }
            }
            return;
        }
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(trimmed) {
            if let Some(cost) = extract_cost(&val) {
                self.cost_usd = Some(cost);
            }
            self.structured_output = normalize_structured_output(val);
        }
    }
}

#[derive(Debug, Deserialize, Default)]
struct StreamingUsage {
    #[serde(default)]
    cost_usd: Option<f64>,
}

#[derive(Debug, Deserialize, Default)]
struct StreamingDetails {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    data: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, Default)]
struct StreamingMessage {
    #[serde(default)]
    role: Option<String>,
    #[serde(default, rename = "toolName")]
    tool_name: Option<String>,
    #[serde(default, rename = "isError")]
    is_error: Option<bool>,
    #[serde(default)]
    details: Option<StreamingDetails>,
}

/// `messages` array deserialized by keeping only its last element, so a
/// large transcript never materializes as a `Vec` of all messages (nor as
/// a DOM of their `content`).
#[derive(Debug, Default)]
struct LastMessageOnly(Option<StreamingMessage>);

impl<'de> Deserialize<'de> for LastMessageOnly {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct VisitorImpl;
        impl<'de> serde::de::Visitor<'de> for VisitorImpl {
            type Value = LastMessageOnly;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("messages array")
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(LastMessageOnly(None))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(LastMessageOnly(None))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut last = None;
                while let Some(msg) = seq.next_element::<StreamingMessage>()? {
                    last = Some(msg);
                }
                Ok(LastMessageOnly(last))
            }
        }
        deserializer.deserialize_any(VisitorImpl)
    }
}

#[derive(Debug, Deserialize, Default)]
struct StreamingEnvelope {
    #[serde(default, rename = "type")]
    type_: Option<String>,
    #[serde(default)]
    cost_usd: Option<f64>,
    #[serde(default)]
    total_cost_usd: Option<f64>,
    #[serde(default)]
    usage: Option<StreamingUsage>,
    #[serde(default)]
    messages: LastMessageOnly,
}

/// Streaming equivalent of the DOM path for large lines: extracts cost and,
/// for `agent_end`, only the confirmed `yield` payload. Non-`agent_end`
/// large lines yield no structured output (returning the whole line as a
/// DOM is exactly what this avoids); the `bool` reports whether the
/// line was an `agent_end`, and `None` means the line did not parse.
fn streaming_summary(bytes: &[u8]) -> Option<(Option<CostUsd>, Option<serde_json::Value>, bool)> {
    let env: StreamingEnvelope = serde_json::from_slice(bytes).ok()?;
    let cost = env
        .cost_usd
        .or(env.total_cost_usd)
        .or_else(|| env.usage.and_then(|u| u.cost_usd))
        .and_then(|v| CostUsd::try_from_usd_f64(v).ok());
    let is_agent_end = env.type_.as_deref() == Some("agent_end");
    let structured = if is_agent_end {
        env.messages.0.and_then(|msg| {
            if msg.role.as_deref() == Some("toolResult")
                && msg.tool_name.as_deref() == Some("yield")
                && msg.is_error != Some(true)
            {
                msg.details
                    .filter(|d| d.status.as_deref() == Some("success"))
                    .and_then(|d| d.data)
            } else {
                None
            }
        })
    } else {
        None
    };
    Some((cost, structured, is_agent_end))
}

/// Best-effort extraction of `cost_usd` and structured JSON payload from `omp --mode=json` stdout.
///
/// For `agent_end` envelopes, only a confirmed successful `yield` tool result is returned;
/// envelopes without one yield `None` so full agent transcripts are never duplicated into
/// `structured_output`.
#[must_use]
pub fn parse_omp_json_stdout(stdout: &str) -> (Option<CostUsd>, Option<serde_json::Value>) {
    // Large single-object stdout: streaming extraction avoids a full DOM.
    if stdout.len() > STREAMING_THRESHOLD
        && let Some(summary) = streaming_summary(stdout.trim().as_bytes())
        && let Some((cost, structured, _is_agent_end)) = streaming_summary(stdout.trim().as_bytes())
    {
        return (cost, structured);
    }
    // Try parsing the full stdout as a single JSON object first.
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(stdout.trim()) {
        let cost = extract_cost(&val);
        return (cost, normalize_structured_output(val));
    }

    // Fallback: scan JSONL lines from the end for the final summary/result object.
    let mut last_obj: Option<serde_json::Value> = None;
    let mut cost: Option<CostUsd> = None;
    for line in stdout.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if cost.is_none() {
                cost = extract_cost(&val);
            }
            if last_obj.is_none() {
                last_obj = Some(val);
            }
            if cost.is_some() && last_obj.is_some() {
                break;
            }
        }
    }
    (cost, last_obj.and_then(normalize_structured_output))
}

fn normalize_structured_output(value: serde_json::Value) -> Option<serde_json::Value> {
    if value.get("type").and_then(serde_json::Value::as_str) != Some("agent_end") {
        return Some(value);
    }
    value
        .get("messages")
        .and_then(serde_json::Value::as_array)
        .and_then(|messages| messages.last())
        .filter(|message| {
            message.get("role").and_then(serde_json::Value::as_str) == Some("toolResult")
                && message.get("toolName").and_then(serde_json::Value::as_str) == Some("yield")
                && message.get("isError").and_then(serde_json::Value::as_bool) != Some(true)
        })
        .and_then(|message| message.get("details"))
        .filter(|details| {
            details.get("status").and_then(serde_json::Value::as_str) == Some("success")
        })
        .and_then(|details| details.get("data"))
        .cloned()
}

fn extract_cost(val: &serde_json::Value) -> Option<CostUsd> {
    val.get("cost_usd")
        .and_then(serde_json::Value::as_f64)
        .or_else(|| {
            val.get("total_cost_usd")
                .and_then(serde_json::Value::as_f64)
        })
        .or_else(|| {
            val.get("usage")
                .and_then(|u| u.get("cost_usd"))
                .and_then(serde_json::Value::as_f64)
        })
        .and_then(|v| CostUsd::try_from_usd_f64(v).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_omp_jsonl_extracts_cost() {
        let out = "{\"event\":\"start\"}\n{\"event\":\"done\",\"usage\":{\"cost_usd\":0.42}}\n";
        let (cost, obj) = parse_omp_json_stdout(out);
        assert_eq!(cost, Some(CostUsd::try_from_micros(420_000).unwrap()));
        assert!(obj.is_some());
    }

    #[test]
    fn parse_omp_jsonl_extracts_confirmed_yield_result() {
        for verdict in ["approved", "changes_requested"] {
            let envelope = serde_json::json!({
                "type": "agent_end",
                "messages": [
                    {
                        "role": "assistant",
                        "content": [{
                            "type": "toolCall",
                            "name": "yield",
                            "arguments": {"data": {"verdict": "unconfirmed"}}
                        }]
                    },
                    {
                        "role": "toolResult",
                        "toolName": "yield",
                        "isError": false,
                        "details": {
                            "status": "success",
                            "data": {"verdict": verdict, "summary": "ok"}
                        }
                    }
                ]
            });
            let out = format!("{{\"event\":\"start\"}}\n{envelope}\n");
            let (_, obj) = parse_omp_json_stdout(&out);
            assert_eq!(
                obj,
                Some(serde_json::json!({"verdict": verdict, "summary": "ok"}))
            );
        }
    }

    #[test]
    fn parse_omp_json_omits_agent_end_without_confirmed_yield() {
        let non_yield = serde_json::json!({
            "type": "agent_end",
            "messages": [{
                "role": "toolResult",
                "toolName": "read",
                "details": {"status": "success", "data": {"verdict": "approved"}}
            }]
        });
        assert_eq!(parse_omp_json_stdout(&non_yield.to_string()).1, None);

        let errored_yield = serde_json::json!({
            "type": "agent_end",
            "messages": [{
                "role": "toolResult",
                "toolName": "yield",
                "isError": true,
                "details": {"status": "success", "data": {"verdict": "approved"}}
            }]
        });
        assert_eq!(parse_omp_json_stdout(&errored_yield.to_string()).1, None);

        // Malformed / non-JSON stdout returns (None, None).
        assert_eq!(parse_omp_json_stdout("not json\n{broken"), (None, None));
    }

    #[test]
    fn parse_omp_jsonl_drops_large_agent_end_transcript_but_keeps_cost() {
        let payload = "x".repeat(4_096);
        let messages: Vec<_> = (0..50)
            .map(|i| {
                serde_json::json!({
                    "role": if i % 2 == 0 { "assistant" } else { "toolResult" },
                    "content": [{"type": "text", "text": payload}]
                })
            })
            .collect();
        let envelope = serde_json::json!({
            "type": "agent_end",
            "messages": messages,
        });
        let out =
            format!("{{\"type\":\"turn_end\",\"usage\":{{\"cost_usd\":0.15}}}}\n{envelope}\n");
        let (cost, obj) = parse_omp_json_stdout(&out);
        assert_eq!(cost, Some(CostUsd::try_from_micros(150_000).unwrap()));
        assert_eq!(obj, None);
    }

    #[test]
    fn stream_parser_extracts_cost_and_yield_across_chunk_boundaries() {
        let envelope = serde_json::json!({
            "type": "agent_end",
            "messages": [
                {
                    "role": "assistant",
                    "content": [{"type": "text", "text": "x".repeat(2_048)}]
                },
                {
                    "role": "toolResult",
                    "toolName": "yield",
                    "isError": false,
                    "details": {
                        "status": "success",
                        "data": {"verdict": "approved"}
                    }
                }
            ]
        });
        let stream =
            format!("{{\"type\":\"turn_end\",\"usage\":{{\"cost_usd\":0.27}}}}\n{envelope}\n");
        let mut parser = OmpStreamParser::new(MAX_OMP_LINE_PARSE_BYTES);
        for chunk in stream.as_bytes().chunks(37) {
            parser.push(chunk);
        }
        let summary = parser.finish();
        assert_eq!(
            summary.cost_usd,
            Some(CostUsd::try_from_micros(270_000).unwrap())
        );
        assert_eq!(
            summary.structured_output,
            Some(serde_json::json!({"verdict": "approved"}))
        );
    }

    #[test]
    fn stream_parser_skips_oversized_line_and_keeps_parsing_subsequent_lines() {
        let mut parser = OmpStreamParser::new(64);
        let huge_line = format!("{{\"noise\":\"{}\"}}\n", "a".repeat(200));
        parser.push(huge_line.as_bytes());
        parser.push(b"{\"type\":\"turn_end\",\"usage\":{\"cost_usd\":0.05}}\n");
        let summary = parser.finish();
        assert_eq!(
            summary.cost_usd,
            Some(CostUsd::try_from_micros(50_000).unwrap())
        );
        assert!(summary.structured_output.is_some());
    }

    #[test]
    fn stream_parser_large_agent_end_uses_streaming_extraction() {
        // Line well over STREAMING_THRESHOLD: the streaming path (no DOM)
        // must still extract cost and the confirmed yield payload.
        let filler = "x".repeat(300 * 1024);
        let envelope = serde_json::json!({
            "type": "agent_end",
            "messages": [
                {"role": "assistant", "content": [{"type": "text", "text": filler}]},
                {
                    "role": "toolResult",
                    "toolName": "yield",
                    "isError": false,
                    "details": {"status": "success", "data": {"verdict": "approved"}}
                }
            ]
        });
        let line = envelope.to_string();
        assert!(line.len() > super::STREAMING_THRESHOLD);
        let mut parser = OmpStreamParser::new(MAX_OMP_LINE_PARSE_BYTES);
        parser.push(line.as_bytes());
        parser.push(b"\n");
        let summary = parser.finish();
        assert_eq!(
            summary.structured_output,
            Some(serde_json::json!({"verdict": "approved"}))
        );
    }

    #[test]
    fn stream_parser_agent_end_without_yield_clears_previous_output() {
        // Small (DOM) and large (streaming) paths must agree: a final
        // `agent_end` with no confirmed `yield` clears earlier output.
        for filler_len in [100, 300 * 1024] {
            let envelope = serde_json::json!({
                "type": "agent_end",
                "messages": [
                    {"role": "assistant", "content": [{"type": "text", "text": "x".repeat(filler_len)}]}
                ]
            });
            let mut parser = OmpStreamParser::new(MAX_OMP_LINE_PARSE_BYTES);
            parser.push(b"{\"type\":\"turn_end\",\"usage\":{\"cost_usd\":0.1}}\n");
            parser.push(envelope.to_string().as_bytes());
            parser.push(b"\n");
            assert_eq!(
                parser.finish().structured_output,
                None,
                "filler_len={filler_len}"
            );
        }
    }
}
