//! Leaf spans: what one model call, tool call, MCP call or git operation did.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ids::{AttemptId, TaskId};
use crate::model::CostUsd;
use crate::text::truncate_bytes;

/// Bounds every name and identifier a span carries.
pub const MAX_SPAN_NAME_BYTES: usize = 128;
/// Bounds a span's error text.
pub const MAX_SPAN_ERROR_BYTES: usize = 512;
/// Most spans one attempt stores.
pub const MAX_SPANS_PER_ATTEMPT: usize = 5_000;

/// How a traced operation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpanStatus {
    Ok,
    Error,
    Cancelled,
    /// Still open when the step was stopped.
    Aborted,
    /// Denied by Factory before it reached the upstream.
    Refused,
}

impl SpanStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
            Self::Aborted => "aborted",
            Self::Refused => "refused",
        }
    }
}

/// Who vouches for a span. `Proxy` vouches for usage, cost, model and timing
/// only; message text always comes from the agent's transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpanSource {
    Proxy,
    Host,
    Agent,
}

impl SpanSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Host => "host",
            Self::Agent => "agent",
        }
    }
}

/// Tokens of one call, or a sum of calls, by type.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenCounts {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub reasoning: u64,
}

impl TokenCounts {
    #[must_use]
    pub const fn saturating_add(self, other: Self) -> Self {
        Self {
            input: self.input.saturating_add(other.input),
            output: self.output.saturating_add(other.output),
            cache_read: self.cache_read.saturating_add(other.cache_read),
            cache_write: self.cache_write.saturating_add(other.cache_write),
            reasoning: self.reasoning.saturating_add(other.reasoning),
        }
    }

    /// Provider headline counts made comparable across providers: input
    /// includes cache reads and writes, output includes reasoning.
    /// Anthropic reports cache tokens apart from `input` and Google
    /// reports reasoning apart from `output`; `OpenAI` and Google already
    /// include cache tokens in `input`, and Anthropic and `OpenAI` already
    /// include reasoning in `output`. The cache and reasoning fields are
    /// kept as reported, so they remain the breakdown of the totals.
    #[must_use]
    pub fn normalized_for_provider(self, provider: &str) -> Self {
        let input = if provider == "anthropic" {
            self.input
                .saturating_add(self.cache_read)
                .saturating_add(self.cache_write)
        } else {
            self.input
        };
        let output = if provider == "google" {
            self.output.saturating_add(self.reasoning)
        } else {
            self.output
        };
        Self {
            input,
            output,
            ..self
        }
    }
}

/// A model call seen by the credential proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmCall {
    pub provider: String,
    /// The model the request named.
    pub model: Option<String>,
    /// The model the provider says answered.
    pub response_model: Option<String>,
    pub response_id: Option<String>,
    pub finish_reason: Option<String>,
    pub http_status: Option<u16>,
    pub tokens: TokenCounts,
    pub cost: CostUsd,
    /// Time to the first `data:` frame of a streamed response.
    pub time_to_first_token_ms: Option<u64>,
    /// `cost` includes an estimate because usage or a price was missing.
    pub estimated: bool,
}

/// A tool call reported by the agent. Arguments are never stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    pub name: String,
    pub call_id: String,
    pub args_sha256: Option<String>,
}

/// One JSON-RPC request to an MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpCall {
    pub server: String,
    pub method: String,
    /// The tool of a `tools/call`.
    pub tool: Option<String>,
    pub error_code: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitOperation {
    Checkout,
    Push,
    ChangeRequest,
}

impl GitOperation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Checkout => "checkout",
            Self::Push => "push",
            Self::ChangeRequest => "change_request",
        }
    }
}

/// A git or forge operation the host ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCall {
    pub operation: GitOperation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SpanDetail {
    Llm(LlmCall),
    Tool(ToolCall),
    Mcp(McpCall),
    Git(GitCall),
}

impl SpanDetail {
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Llm(_) => "llm",
            Self::Tool(_) => "tool",
            Self::Mcp(_) => "mcp",
            Self::Git(_) => "git",
        }
    }

    #[must_use]
    pub const fn source(&self) -> SpanSource {
        match self {
            Self::Llm(_) | Self::Mcp(_) => SpanSource::Proxy,
            Self::Tool(_) => SpanSource::Agent,
            Self::Git(_) => SpanSource::Host,
        }
    }
}

/// One leaf span as recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanRecord {
    /// Identifies the record across resends of its batch.
    pub id: Uuid,
    pub started_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub status: SpanStatus,
    pub error: Option<String>,
    pub detail: SpanDetail,
}

fn bound(text: &mut String, max: usize) {
    if text.len() > max {
        *text = truncate_bytes(text, max).to_owned();
    }
    // PostgreSQL `jsonb` cannot hold NUL.
    if text.contains('\0') {
        *text = text.replace('\0', "\u{fffd}");
    }
}

fn bound_opt(text: &mut Option<String>, max: usize) {
    if let Some(text) = text {
        bound(text, max);
    }
}

impl SpanRecord {
    /// Truncates every free-text field: they come from providers, MCP
    /// servers and the sandboxed agent.
    #[must_use]
    pub fn bounded(mut self) -> Self {
        const NAME: usize = MAX_SPAN_NAME_BYTES;
        bound_opt(&mut self.error, MAX_SPAN_ERROR_BYTES);
        match &mut self.detail {
            SpanDetail::Llm(call) => {
                bound(&mut call.provider, NAME);
                bound_opt(&mut call.model, NAME);
                bound_opt(&mut call.response_model, NAME);
                bound_opt(&mut call.response_id, NAME);
                bound_opt(&mut call.finish_reason, NAME);
            }
            SpanDetail::Tool(call) => {
                bound(&mut call.name, NAME);
                bound(&mut call.call_id, NAME);
                bound_opt(&mut call.args_sha256, NAME);
            }
            SpanDetail::Mcp(call) => {
                bound(&mut call.server, NAME);
                bound(&mut call.method, NAME);
                bound_opt(&mut call.tool, NAME);
            }
            SpanDetail::Git(_) => {}
        }
        self
    }
}

/// A span as stored, with its place in the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSpan {
    /// Per-run position, in commit order.
    pub seq: i64,
    pub task_id: TaskId,
    pub attempt_id: AttemptId,
    pub record: SpanRecord,
}

/// Model-call totals of one attempt, provider and model. Kept when spans are
/// pruned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageTotal {
    pub attempt_id: AttemptId,
    pub provider: String,
    pub model: String,
    pub calls: u64,
    pub tokens: TokenCounts,
    pub cost: CostUsd,
}
