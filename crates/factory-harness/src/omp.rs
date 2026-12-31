mod streaming;
#[cfg(test)]
mod tests;
mod yield_assembly;

use factory_core::model::CostUsd;
use std::time::Duration;
use streaming::streaming_summary;
use yield_assembly::{YieldItem, assemble_yield_output, yield_item_from_message};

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
    seen_agent_end: bool,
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
            seen_agent_end: false,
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
                    self.cost_usd = Some(self.cost_usd.unwrap_or_default().saturating_add(cost));
                }
                // An agent_end always decides structured_output (even
                // with no confirmed yield), matching the DOM path; other
                // large lines are not materialized as a DOM, and events
                // after an agent_end never replace its answer.
                if is_agent_end {
                    self.structured_output = structured;
                    self.seen_agent_end = true;
                } else if !self.seen_agent_end && structured.is_some() {
                    self.structured_output = structured;
                }
            }
            return;
        }
        if let Ok(val) =
            crate::bounded_json::parse_bounded_json(trimmed, crate::bounded_json::MAX_JSON_NODES)
        {
            if let Some(cost) = extract_cost(&val) {
                self.cost_usd = Some(self.cost_usd.unwrap_or_default().saturating_add(cost));
            }
            // An agent_end is terminal: events printed after it carry
            // no result and must not replace its answer.
            let is_agent_end =
                val.get("type").and_then(serde_json::Value::as_str) == Some("agent_end");
            if is_agent_end || !self.seen_agent_end {
                self.structured_output = normalize_structured_output(val);
            }
            if is_agent_end {
                self.seen_agent_end = true;
            }
        }
    }
}

/// Best-effort extraction of `cost_usd` and structured JSON payload from omp JSON stdout.
///
/// For `agent_end` envelopes, only an assembled confirmed successful `yield`
/// result is returned; envelopes without one yield `None` so full agent
/// transcripts are never duplicated into `structured_output`. Events after
/// an `agent_end` never replace its answer.
#[must_use]
pub fn parse_omp_json_stdout(stdout: &str) -> (Option<CostUsd>, Option<serde_json::Value>) {
    // Large single-object stdout: streaming extraction avoids a full DOM.
    if stdout.len() > STREAMING_THRESHOLD
        && let Some((cost, structured, _is_agent_end)) = streaming_summary(stdout.trim().as_bytes())
    {
        return (cost, structured);
    }
    // Try parsing the full stdout as a single JSON object first.
    if let Ok(val) = crate::bounded_json::parse_bounded_json(
        stdout.trim().as_bytes(),
        crate::bounded_json::MAX_JSON_NODES,
    ) {
        let cost = extract_cost(&val);
        return (cost, normalize_structured_output(val));
    }

    // Fallback: scan JSONL lines in order. An agent_end is terminal:
    // events printed after it carry no result and must not replace
    // the answer it carried.
    let mut structured: Option<serde_json::Value> = None;
    let mut cost: Option<CostUsd> = None;
    let mut seen_agent_end = false;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = crate::bounded_json::parse_bounded_json(
            trimmed.as_bytes(),
            crate::bounded_json::MAX_JSON_NODES,
        ) {
            if let Some(line_cost) = extract_cost(&val) {
                cost = Some(cost.unwrap_or_default().saturating_add(line_cost));
            }
            let is_agent_end =
                val.get("type").and_then(serde_json::Value::as_str) == Some("agent_end");
            if is_agent_end || !seen_agent_end {
                structured = normalize_structured_output(val);
            }
            if is_agent_end {
                seen_agent_end = true;
            }
        }
    }
    (cost, structured)
}

fn normalize_structured_output(value: serde_json::Value) -> Option<serde_json::Value> {
    if value.get("type").and_then(serde_json::Value::as_str) != Some("agent_end") {
        return Some(value);
    }
    let items: Vec<YieldItem> = value
        .get("messages")
        .and_then(serde_json::Value::as_array)
        .map_or_default(|messages| {
            messages
                .iter()
                .filter_map(yield_item_from_message)
                .collect()
        });
    assemble_yield_output(items)
}

/// Cost of one `message_end` event: omp reports it at
/// `message.usage.cost.total` (e.g. `{"input":0.003,"output":0.004,"total":0.007}`).
/// Callers sum these per-event costs; there is no envelope-level total.
fn extract_cost(val: &serde_json::Value) -> Option<CostUsd> {
    val.get("message")
        .and_then(|m| m.get("usage"))
        .and_then(|u| u.get("cost"))
        .and_then(|c| c.get("total"))
        .and_then(serde_json::Value::as_f64)
        .and_then(|v| CostUsd::try_from_usd_f64(v).ok())
}
