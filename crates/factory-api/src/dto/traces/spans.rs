//! Wire shapes of leaf spans and live trace streaming events.

use chrono::{DateTime, Utc};
use factory_core::trace::{SpanDetail, SpanSource, SpanStatus, StoredSpan};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{TokenCountsDto, TraceTotalsResponse, usd};

/// Name of the SSE events carrying a [`SpanResponse`].
pub const RUN_SPAN_EVENT: &str = "span";

/// Name of the SSE events carrying a [`TraceTotalsEventResponse`].
pub const RUN_TRACE_TOTALS_EVENT: &str = "totals";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SpanStatusDto {
    Ok,
    Error,
    Cancelled,
    /// Still open when the step was stopped.
    Aborted,
    /// Denied by Factory before it reached the upstream.
    Refused,
}

impl From<SpanStatus> for SpanStatusDto {
    fn from(status: SpanStatus) -> Self {
        match status {
            SpanStatus::Ok => Self::Ok,
            SpanStatus::Error => Self::Error,
            SpanStatus::Cancelled => Self::Cancelled,
            SpanStatus::Aborted => Self::Aborted,
            SpanStatus::Refused => Self::Refused,
        }
    }
}

/// Who vouches for a span. `proxy` vouches for usage, cost, model and timing
/// only; message text always comes from the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SpanSourceDto {
    Proxy,
    Host,
    Agent,
}

/// What a leaf span did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SpanDetailDto {
    /// A model call seen by the credential proxy.
    Llm {
        provider: String,
        model: Option<String>,
        response_model: Option<String>,
        response_id: Option<String>,
        finish_reason: Option<String>,
        http_status: Option<u16>,
        tokens: TokenCountsDto,
        cost_micros: i64,
        time_to_first_token_ms: Option<u64>,
        /// The cost includes an estimate.
        estimated: bool,
    },
    /// A tool call reported by the agent. Arguments are never stored.
    Tool {
        name: String,
        call_id: String,
        args_sha256: Option<String>,
    },
    /// One JSON-RPC request to an MCP server.
    Mcp {
        server: String,
        method: String,
        tool: Option<String>,
        error_code: Option<i64>,
    },
    /// A git operation the host ran.
    Git { operation: String },
}

/// One leaf span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SpanResponse {
    /// Increases per run, in the order spans were stored.
    pub seq: i64,
    pub span_id: String,
    /// The attempt span.
    pub parent_span_id: String,
    pub task_id: Uuid,
    pub attempt_id: Uuid,
    pub started_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub status: SpanStatusDto,
    pub source: SpanSourceDto,
    pub error: Option<String>,
    pub detail: SpanDetailDto,
}

impl From<StoredSpan> for SpanResponse {
    fn from(span: StoredSpan) -> Self {
        let StoredSpan {
            seq,
            task_id,
            attempt_id,
            record,
        } = span;
        let source = match record.detail.source() {
            SpanSource::Proxy => SpanSourceDto::Proxy,
            SpanSource::Host => SpanSourceDto::Host,
            SpanSource::Agent => SpanSourceDto::Agent,
        };
        let detail = match record.detail {
            SpanDetail::Llm(call) => SpanDetailDto::Llm {
                // Normalized like trace totals and the exporter, so the API,
                // the UI and the receiver cannot disagree on one call.
                tokens: call.tokens.normalized_for_provider(&call.provider).into(),
                provider: call.provider,
                model: call.model,
                response_model: call.response_model,
                response_id: call.response_id,
                finish_reason: call.finish_reason,
                http_status: call.http_status,
                cost_micros: usd(call.cost),
                time_to_first_token_ms: call.time_to_first_token_ms,
                estimated: call.estimated,
            },
            SpanDetail::Tool(call) => SpanDetailDto::Tool {
                name: call.name,
                call_id: call.call_id,
                args_sha256: call.args_sha256,
            },
            SpanDetail::Mcp(call) => SpanDetailDto::Mcp {
                server: call.server,
                method: call.method,
                tool: call.tool,
                error_code: call.error_code,
            },
            SpanDetail::Git(call) => SpanDetailDto::Git {
                operation: call.operation.as_str().to_owned(),
            },
        };
        Self {
            seq,
            span_id: factory_core::trace::span_id(record.id),
            parent_span_id: factory_core::trace::span_id(attempt_id.as_uuid()),
            task_id: task_id.as_uuid(),
            attempt_id: attempt_id.as_uuid(),
            started_at: record.started_at,
            duration_ms: record.duration_ms,
            status: record.status.into(),
            source,
            error: record.error,
            detail,
        }
    }
}

/// Updated trace totals sent with span stream batches and before the stream
/// ends, so the header does not wait for a page refetch. `seq` is the last
/// span the totals cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TraceTotalsEventResponse {
    pub seq: i64,
    pub totals: TraceTotalsResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SpanListResponse {
    pub spans: Vec<SpanResponse>,
    /// Pass as `after_seq` to read the next page.
    pub next_after_seq: i64,
    pub has_more: bool,
    /// When retention removed spans of this run.
    pub spans_pruned_at: Option<DateTime<Utc>>,
}
