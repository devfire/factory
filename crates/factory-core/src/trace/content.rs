//! Attaches an attempt's transcript to its spans. Messages are matched by
//! response id and tool call id only, never by position; whatever matches
//! nothing belongs to the attempt.

use std::collections::{HashMap, HashSet};

use serde_json::{Value, json};

use super::model::MAX_SPAN_NAME_BYTES;
use super::redact::redact;
use crate::text::truncate_bytes;

/// Longest text kept from the transcript before redaction.
const MAX_INPUT_BYTES: usize = 64 * 1024;
/// Longest text one exported attribute carries.
const MAX_CONTENT_BYTES: usize = 16 * 1024;
/// Most messages one attribute carries: the newest are kept.
const MAX_MESSAGES: usize = 64;

/// Bounds the input, redacts it, then truncates for size, in that order: a
/// secret cut before redaction would no longer look like one.
pub(super) fn clean(text: &str) -> String {
    let redacted = redact(truncate_bytes(text, MAX_INPUT_BYTES));
    truncate_bytes(&redacted, MAX_CONTENT_BYTES).to_owned()
}

/// Input and output of one span, already redacted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpanContent {
    pub input: Option<String>,
    pub output: Option<String>,
}

/// The messages of one model call: what was new since the previous reply,
/// and the reply.
struct Exchange {
    input: Vec<Value>,
    output: Value,
}

#[derive(Default)]
struct ToolExchange {
    arguments: Option<String>,
    result: Option<String>,
}

#[derive(Default)]
pub(super) struct Transcript {
    calls: HashMap<String, Exchange>,
    tools: HashMap<String, ToolExchange>,
    /// Every message, in order, with the response it belongs to.
    messages: Vec<(Option<String>, Value)>,
}

/// Ids are matched as spans store them.
fn key(id: &str) -> String {
    truncate_bytes(id, MAX_SPAN_NAME_BYTES).to_owned()
}

fn text_of<'a>(value: &'a Value, field: &str) -> Option<&'a str> {
    value.get(field).and_then(Value::as_str)
}

/// One content block as a `GenAI` message part.
fn part(block: &Value) -> Option<Value> {
    match text_of(block, "type")? {
        "text" => Some(json!({"type": "text", "content": clean(text_of(block, "text")?)})),
        "thinking" => Some(json!({
            "type": "reasoning",
            "content": clean(text_of(block, "thinking")?),
        })),
        "toolCall" => Some(json!({
            "type": "tool_call",
            "id": text_of(block, "id")?,
            "name": clean(text_of(block, "name")?),
            "arguments": clean(&block.get("arguments")?.to_string()),
        })),
        _ => None,
    }
}

fn blocks(message: &Value) -> Vec<&Value> {
    message
        .get("content")
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |blocks| blocks.iter().collect())
}

fn joined_text(message: &Value) -> String {
    if let Some(Value::String(text)) = message.get("content") {
        return text.clone();
    }
    blocks(message)
        .into_iter()
        .filter_map(|block| text_of(block, "text"))
        .collect::<Vec<_>>()
        .join("\n")
}

impl Transcript {
    /// Reads `omp`'s JSON stream; lines that are not finished messages are
    /// skipped.
    pub(super) fn parse(bytes: &[u8]) -> Self {
        let mut transcript = Self::default();
        let mut pending: Vec<Value> = Vec::new();
        for line in bytes.split(|byte| *byte == b'\n') {
            let Ok(event) = serde_json::from_slice::<Value>(line) else {
                continue;
            };
            if text_of(&event, "type") != Some("message_end") {
                continue;
            }
            let Some(message) = event.get("message") else {
                continue;
            };
            let role = clean(text_of(message, "role").unwrap_or("unknown"));
            if role == "assistant" {
                transcript.reply(message, std::mem::take(&mut pending));
            } else if role == "toolResult" {
                let result = clean(&joined_text(message));
                let id = text_of(message, "toolCallId").map(key);
                if let Some(id) = &id {
                    transcript.tools.entry(id.clone()).or_default().result = Some(result.clone());
                }
                let message = json!({
                    "role": "tool",
                    "parts": [{"type": "tool_call_response", "id": id, "response": result}],
                });
                transcript.messages.push((None, message.clone()));
                pending.push(message);
            } else {
                let message = json!({
                    "role": role,
                    "parts": [{"type": "text", "content": clean(&joined_text(message))}],
                });
                transcript.messages.push((None, message.clone()));
                pending.push(message);
            }
        }
        transcript
    }

    fn reply(&mut self, message: &Value, input: Vec<Value>) {
        for block in blocks(message) {
            if text_of(block, "type") == Some("toolCall")
                && let Some(id) = text_of(block, "id")
            {
                self.tools.entry(key(id)).or_default().arguments =
                    block.get("arguments").map(|args| clean(&args.to_string()));
            }
        }
        let output = json!({
            "role": "assistant",
            "parts": blocks(message).into_iter().filter_map(part).collect::<Vec<_>>(),
        });
        let response = text_of(message, "responseId").map(key);
        // The inputs now belong to this reply.
        let from = self.messages.len().saturating_sub(input.len());
        for (owner, _) in self.messages.iter_mut().skip(from) {
            owner.clone_from(&response);
        }
        self.messages.push((response.clone(), output.clone()));
        if let Some(response) = response {
            self.calls.insert(response, Exchange { input, output });
        }
    }

    fn list(messages: &[Value]) -> Option<String> {
        let newest = messages.len().saturating_sub(MAX_MESSAGES);
        let kept: Vec<&Value> = messages.iter().skip(newest).collect();
        (!kept.is_empty()).then(|| Value::from_iter(kept.into_iter().cloned()).to_string())
    }

    pub(super) fn model_call(&self, response_id: &str) -> Option<SpanContent> {
        let exchange = self.calls.get(&key(response_id))?;
        Some(SpanContent {
            input: Self::list(&exchange.input),
            output: Self::list(std::slice::from_ref(&exchange.output)),
        })
    }

    pub(super) fn tool_call(&self, call_id: &str) -> Option<SpanContent> {
        let tool = self.tools.get(&key(call_id))?;
        Some(SpanContent {
            input: tool.arguments.clone(),
            output: tool.result.clone(),
        })
    }

    /// Every message no call in `matched` carries.
    pub(super) fn rest(&self, matched: &HashSet<String>) -> Option<String> {
        let matched: HashSet<String> = matched.iter().map(|id| key(id)).collect();
        let rest: Vec<Value> = self
            .messages
            .iter()
            .filter(|(owner, message)| {
                !owner.as_ref().is_some_and(|id| matched.contains(id))
                    // Tool results reach a span through the tool call too.
                    && !message
                        .pointer("/parts/0/id")
                        .and_then(Value::as_str)
                        .is_some_and(|id| matched.contains(id))
            })
            .map(|(_, message)| message.clone())
            .collect();
        Self::list(&rest)
    }
}
