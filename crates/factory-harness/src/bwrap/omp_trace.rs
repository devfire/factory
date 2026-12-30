//! Tool spans from `omp`'s JSON stream, pairing start and end events by
//! `toolCallId`. Arguments are hashed, never stored.

use std::collections::HashMap;
use std::time::Instant;

use chrono::{DateTime, Utc};
use factory_core::text::truncate_bytes;
use factory_core::trace::{
    MAX_SPAN_NAME_BYTES, MAX_SPANS_PER_ATTEMPT, SpanDetail, SpanRecord, SpanStatus, ToolCall,
    TraceSink,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::bounded_json::{MAX_JSON_NODES, parse_bounded_json};
use crate::proxy::redact_secrets;

/// Longest stdout line buffered for tool tracing (256 KiB, matching
/// `live_omp`). Tool start/end events are small; larger lines are
/// transcripts and are skipped rather than parsed into a DOM.
pub(super) const MAX_TRACE_LINE_BYTES: usize = 256 * 1024;
const MAX_OPEN_CALLS: usize = 256;
const MAX_CALL_ID_BYTES: usize = 128;

struct OpenCall {
    started_at: DateTime<Utc>,
    started: Instant,
    name: String,
    args_sha256: Option<String>,
}

/// Follows one stdout stream. Dropping it, at end of stream or when the
/// reader is aborted, records the calls still open as aborted.
pub(super) struct ToolTracer {
    sink: TraceSink,
    secrets: Vec<String>,
    line: Vec<u8>,
    max_line: usize,
    /// The current line outgrew `max_line` and is skipped to its end.
    overlong: bool,
    open: HashMap<String, OpenCall>,
    started_calls: usize,
}

impl ToolTracer {
    pub(super) fn new(sink: TraceSink, secrets: &[String], max_line: usize) -> Self {
        Self {
            sink,
            secrets: secrets.to_vec(),
            line: Vec::new(),
            max_line: max_line.min(MAX_TRACE_LINE_BYTES),
            overlong: false,
            open: HashMap::new(),
            started_calls: 0,
        }
    }

    pub(super) fn push(&mut self, chunk: &[u8]) {
        for part in chunk.split_inclusive(|byte| *byte == b'\n') {
            if self.line.len().saturating_add(part.len()) > self.max_line {
                self.overlong = true;
                self.line.clear();
            }
            if !self.overlong {
                self.line.extend_from_slice(part);
            }
            if part.ends_with(b"\n") {
                let line = std::mem::take(&mut self.line);
                if !std::mem::take(&mut self.overlong) {
                    self.event(&line);
                }
            }
        }
    }

    fn event(&mut self, line: &[u8]) {
        const MARKER: &[u8] = b"tool_execution_";
        if !line.windows(MARKER.len()).any(|window| window == MARKER) {
            return;
        }
        let Ok(event) = parse_bounded_json(line, MAX_JSON_NODES) else {
            return;
        };
        let text = |key: &str| event.get(key).and_then(Value::as_str);
        let Some(call_id) = text("toolCallId") else {
            return;
        };
        let call_id =
            truncate_bytes(&redact_secrets(call_id, &self.secrets), MAX_CALL_ID_BYTES).to_owned();
        match text("type") {
            Some("tool_execution_start") => {
                if self.open.len() >= MAX_OPEN_CALLS || self.started_calls >= MAX_SPANS_PER_ATTEMPT
                {
                    return;
                }
                self.started_calls += 1;
                let name = redact_secrets(text("toolName").unwrap_or("unknown"), &self.secrets);
                let args_sha256 = event
                    .get("args")
                    .map(|args| hex::encode(Sha256::digest(args.to_string())));
                self.open.insert(
                    call_id,
                    OpenCall {
                        started_at: Utc::now(),
                        started: Instant::now(),
                        name: truncate_bytes(&name, MAX_SPAN_NAME_BYTES).to_owned(),
                        args_sha256,
                    },
                );
            }
            Some("tool_execution_end") => {
                if let Some(call) = self.open.remove(&call_id) {
                    let status = if event.get("isError") == Some(&Value::Bool(true)) {
                        SpanStatus::Error
                    } else {
                        SpanStatus::Ok
                    };
                    self.emit(call_id, call, status);
                }
            }
            _ => {}
        }
    }

    fn emit(&self, call_id: String, call: OpenCall, status: SpanStatus) {
        self.sink.emit(SpanRecord {
            id: Uuid::new_v4(),
            started_at: call.started_at,
            duration_ms: u64::try_from(call.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            status,
            error: None,
            detail: SpanDetail::Tool(ToolCall {
                name: call.name,
                call_id,
                args_sha256: call.args_sha256,
            }),
        });
    }
}

impl Drop for ToolTracer {
    fn drop(&mut self) {
        // A final line without a newline may be the end event.
        let line = std::mem::take(&mut self.line);
        if !std::mem::take(&mut self.overlong) {
            self.event(&line);
        }
        for (call_id, call) in std::mem::take(&mut self.open) {
            self.emit(call_id, call, SpanStatus::Aborted);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn records(chunks: &[&str]) -> Vec<SpanRecord> {
        let (sink, mut rx) = TraceSink::channel(16);
        let mut tracer = ToolTracer::new(sink, &["s3cr3t-value".to_owned()], 1024);
        for chunk in chunks {
            tracer.push(chunk.as_bytes());
        }
        drop(tracer);
        std::iter::from_fn(|| rx.try_recv().ok()).collect()
    }

    fn tool(record: &SpanRecord) -> &ToolCall {
        match &record.detail {
            SpanDetail::Tool(call) => call,
            other @ (SpanDetail::Llm(_) | SpanDetail::Mcp(_) | SpanDetail::Git(_)) => {
                panic!("not a tool span: {other:?}")
            }
        }
    }

    #[test]
    fn calls_pair_by_id_and_unfinished_ones_are_aborted() {
        let spans = records(&[
            "{\"type\":\"tool_execution_start\",\"toolCallId\":\"a\",\"toolName\":\"bash\",",
            "\"args\":{\"command\":\"echo s3cr3t-value\"}}\n",
            "{\"type\":\"tool_execution_start\",\"toolCallId\":\"b\",\"toolName\":\"read\"}\n",
            "{\"type\":\"tool_execution_end\",\"toolCallId\":\"a\",\"isError\":true}\n",
        ]);
        let [first, hung] = spans.as_slice() else {
            panic!("{spans:?}");
        };
        assert_eq!(
            (tool(first).name.as_str(), first.status),
            ("bash", SpanStatus::Error)
        );
        assert_eq!(
            (tool(hung).name.as_str(), hung.status),
            ("read", SpanStatus::Aborted)
        );
        assert_eq!(tool(first).args_sha256.as_ref().map(String::len), Some(64));
        assert!(
            !format!("{spans:?}").contains("echo"),
            "arguments are not stored"
        );
    }

    #[test]
    fn an_overlong_line_does_not_hide_the_next_one() {
        let long = format!("{{\"pad\":\"{}\"}}\n", "x".repeat(2048));
        let spans = records(&[
            &long,
            "{\"type\":\"tool_execution_start\",\"toolCallId\":\"a\",\"toolName\":\"bash\"}\n",
        ]);
        assert_eq!(spans.len(), 1);
    }

    #[test]
    fn over_budget_args_line_records_no_span() {
        // More than MAX_JSON_NODES elements inside `args`, while still
        // fitting under MAX_TRACE_LINE_BYTES so the node budget (not the
        // line length cap) is what rejects it.
        let mut line = String::with_capacity(MAX_TRACE_LINE_BYTES);
        line.push_str(
            r#"{"type":"tool_execution_start","toolCallId":"a","toolName":"bash","args":["#,
        );
        for i in 0..=MAX_JSON_NODES {
            if i > 0 {
                line.push(',');
            }
            line.push('0');
        }
        line.push_str("]}\n");
        assert!(line.len() <= MAX_TRACE_LINE_BYTES);

        let (sink, mut rx) = TraceSink::channel(16);
        let mut tracer = ToolTracer::new(sink, &[], MAX_TRACE_LINE_BYTES);
        tracer.push(line.as_bytes());
        drop(tracer);
        let spans: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(spans.is_empty(), "expected no span, got {spans:?}");
    }
}
