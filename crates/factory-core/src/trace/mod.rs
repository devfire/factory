//! Per-call trace records of a run (issue #266).
//!
//! Only leaf spans (model call, tool call, MCP call, git operation) are
//! stored. Run, state, attempt and approval spans are derived from the
//! existing tables by [`assemble_trace`], so they cannot disagree with them.

mod assemble;
mod model;
mod sink;
mod store;

pub use assemble::{
    AttemptTrace, MAX_TRACE_NODES, ModelTotal, NodeKind, PromptRevision, Trace, TraceApproval,
    TraceAttempt, TraceNode, TraceRevisions, TraceRun, TraceSource, TraceTask, TraceTotals,
    assemble_trace, span_id, trace_id,
};
pub use model::{
    GitCall, GitOperation, LlmCall, MAX_SPAN_ERROR_BYTES, MAX_SPAN_NAME_BYTES,
    MAX_SPANS_PER_ATTEMPT, McpCall, SpanDetail, SpanRecord, SpanSource, SpanStatus, StoredSpan,
    TokenCounts, ToolCall, UsageTotal,
};
pub use sink::TraceSink;
pub use store::{
    DEFAULT_TRACE_RETENTION_DAYS, MAX_SPANS_PAGE_QUERY, MAX_TRACE_RETENTION_DAYS, TraceSettings,
    TraceSpanPage, TraceStore,
};
