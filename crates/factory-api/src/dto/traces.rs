//! Wire shapes of run traces.

use chrono::{DateTime, Utc};
use factory_core::model::CostUsd;
use factory_core::trace::{
    AttemptTrace, ModelTotal, NodeKind, SpanDetail, SpanSource, SpanStatus, StoredSpan,
    TokenCounts, Trace, TraceNode, TraceRevisions, TraceSettings, TraceTotals,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// Name of the SSE events carrying a [`SpanResponse`].
pub const RUN_SPAN_EVENT: &str = "span";

/// Name of the SSE events carrying a [`TraceTotalsEventResponse`].
pub const RUN_TRACE_TOTALS_EVENT: &str = "totals";

fn usd(cost: CostUsd) -> i64 {
    cost.as_micros()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceNodeKindDto {
    Run,
    State,
    Attempt,
    Approval,
}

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TokenCountsDto {
    /// Input tokens, normalized across providers: includes cache reads and
    /// writes. Anthropic reports cache tokens apart from its headline input
    /// count, while the other providers include them, so this field adds them
    /// for Anthropic and leaves the others unchanged. Sums across providers
    /// are comparable.
    pub input: u64,
    /// Output tokens, normalized across providers: includes reasoning.
    /// Google reports reasoning apart from its headline output count, while
    /// the other providers include it, so this field adds it for Google and
    /// leaves the others unchanged.
    pub output: u64,
    /// Cache-read input tokens, the subset of input reported by the provider.
    pub cache_read: u64,
    /// Cache-write input tokens, the subset of input reported by the provider.
    pub cache_write: u64,
    /// Reasoning tokens, the subset of output reported by the provider.
    pub reasoning: u64,
}

impl From<TokenCounts> for TokenCountsDto {
    fn from(tokens: TokenCounts) -> Self {
        let TokenCounts {
            input,
            output,
            cache_read,
            cache_write,
            reasoning,
        } = tokens;
        Self {
            input,
            output,
            cache_read,
            cache_write,
            reasoning,
        }
    }
}

/// A run, state, attempt or approval span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TraceNodeResponse {
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub kind: TraceNodeKindDto,
    pub name: String,
    pub status: String,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub task_id: Option<Uuid>,
    pub attempt_id: Option<Uuid>,
    /// Recorded cost in micro-USD, on run and attempt spans.
    pub cost_micros: Option<i64>,
    /// Harness exit code, on attempt spans. A completed attempt with a
    /// non-zero code failed.
    pub exit_code: Option<i32>,
    /// Failure category (`failed`, `lease_expired`, `exit_1`, …), when the
    /// span did not succeed.
    pub error_type: Option<String>,
}

impl From<TraceNode> for TraceNodeResponse {
    fn from(node: TraceNode) -> Self {
        let TraceNode {
            span_id,
            parent_span_id,
            kind,
            name,
            status,
            tone: _tone,
            error_type,
            exit_code,
            started_at,
            ended_at,
            task_id,
            attempt_id,
            cost,
        } = node;
        Self {
            span_id,
            parent_span_id,
            kind: match kind {
                NodeKind::Run => TraceNodeKindDto::Run,
                NodeKind::State => TraceNodeKindDto::State,
                NodeKind::Attempt => TraceNodeKindDto::Attempt,
                NodeKind::Approval => TraceNodeKindDto::Approval,
            },
            name,
            status: status.to_owned(),
            started_at,
            ended_at,
            task_id: task_id.map(|id| id.as_uuid()),
            attempt_id: attempt_id.map(|id| id.as_uuid()),
            cost_micros: cost.map(usd),
            exit_code,
            error_type,
        }
    }
}

/// Costs are micro-USD. `cost_micros` always equals
/// `attributed_micros + unattributed_micros`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TraceTotalsResponse {
    /// The run's recorded cost.
    pub cost_micros: i64,
    /// Covered by recorded model calls.
    pub attributed_micros: i64,
    /// Unattributed spend: recorded cost no stored call explains.
    pub unattributed_micros: i64,
    /// Cost of calls the run has not recorded as spend (yet).
    pub unrecorded_micros: i64,
    pub llm_calls: u64,
    pub tokens: TokenCountsDto,
}

impl From<TraceTotals> for TraceTotalsResponse {
    fn from(totals: TraceTotals) -> Self {
        let TraceTotals {
            cost,
            attributed,
            unattributed,
            unrecorded,
            llm_calls,
            tokens,
        } = totals;
        Self {
            cost_micros: usd(cost),
            attributed_micros: usd(attributed),
            unattributed_micros: usd(unattributed),
            unrecorded_micros: usd(unrecorded),
            llm_calls,
            tokens: tokens.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ModelTotalResponse {
    pub provider: String,
    pub model: String,
    pub calls: u64,
    pub tokens: TokenCountsDto,
    pub cost_micros: i64,
}

impl From<ModelTotal> for ModelTotalResponse {
    fn from(total: ModelTotal) -> Self {
        let ModelTotal {
            provider,
            model,
            calls,
            tokens,
            cost,
        } = total;
        Self {
            provider,
            model,
            calls,
            tokens: tokens.into(),
            cost_micros: usd(cost),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TraceSkillResponse {
    pub name: String,
    pub sha256: String,
}

/// What an attempt ran with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AttemptTraceResponse {
    pub attempt_id: Uuid,
    /// The attempt's share of the unattributed spend, in micro-USD.
    pub unattributed_micros: i64,
    pub skills: Vec<TraceSkillResponse>,
    /// Names of the MCP servers granted to the attempt.
    pub mcp_servers: Vec<String>,
}

impl From<AttemptTrace> for AttemptTraceResponse {
    fn from(attempt: AttemptTrace) -> Self {
        Self {
            attempt_id: attempt.attempt_id.as_uuid(),
            unattributed_micros: usd(attempt.unattributed),
            skills: attempt
                .skills
                .into_iter()
                .map(|skill| TraceSkillResponse {
                    sha256: skill.sha256.as_str().to_owned(),
                    name: skill.name,
                })
                .collect(),
            mcp_servers: attempt.mcp_servers.into_iter().map(|s| s.name).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PromptRevisionResponse {
    pub state_name: String,
    /// SHA-256 of the state's prompt template.
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TraceRevisionsResponse {
    pub workflow_id: Option<Uuid>,
    pub workflow_revision: Option<u32>,
    pub workflow_sha256: String,
    pub base_commit_sha: String,
    pub run_prompt_sha256: String,
    pub prompts: Vec<PromptRevisionResponse>,
}

impl From<TraceRevisions> for TraceRevisionsResponse {
    fn from(revisions: TraceRevisions) -> Self {
        let TraceRevisions {
            workflow_id,
            workflow_revision,
            workflow_sha256,
            base_commit_sha,
            run_prompt_sha256,
            prompts,
        } = revisions;
        Self {
            workflow_id: workflow_id.map(|id| id.as_uuid()),
            workflow_revision,
            workflow_sha256,
            base_commit_sha,
            run_prompt_sha256,
            prompts: prompts
                .into_iter()
                .map(|p| PromptRevisionResponse {
                    state_name: p.state_name,
                    sha256: p.sha256,
                })
                .collect(),
        }
    }
}

/// A run's trace without its leaf spans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TraceResponse {
    pub trace_id: String,
    pub run_id: Uuid,
    pub spans: Vec<TraceNodeResponse>,
    pub totals: TraceTotalsResponse,
    pub models: Vec<ModelTotalResponse>,
    pub attempts: Vec<AttemptTraceResponse>,
    pub revisions: TraceRevisionsResponse,
    /// When retention removed leaf spans of this run.
    pub spans_pruned_at: Option<DateTime<Utc>>,
    /// Some structural spans were left out.
    pub truncated: bool,
}

impl From<Trace> for TraceResponse {
    fn from(trace: Trace) -> Self {
        let Trace {
            trace_id,
            run_id,
            nodes,
            totals,
            models,
            attempts,
            revisions,
            pruned_at,
            truncated,
        } = trace;
        Self {
            trace_id,
            run_id: run_id.as_uuid(),
            spans: nodes.into_iter().map(Into::into).collect(),
            totals: totals.into(),
            models: models.into_iter().map(Into::into).collect(),
            attempts: attempts.into_iter().map(Into::into).collect(),
            revisions: revisions.into(),
            spans_pruned_at: pruned_at,
            truncated,
        }
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TraceSettingsResponse {
    /// Leaf spans older than this many days are removed. Totals are kept.
    pub retention_days: u32,
}

impl From<TraceSettings> for TraceSettingsResponse {
    fn from(settings: TraceSettings) -> Self {
        Self {
            retention_days: settings.retention_days,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PutTraceSettingsRequest {
    /// 1..=3650.
    #[schema(minimum = 1, maximum = 3_650)]
    pub retention_days: u32,
}
