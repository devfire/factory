//! Per-call trace records of a run (issue #266).
//!
//! Only leaf spans (model call, tool call, MCP call, git operation) are
//! stored. Run, state, attempt and approval spans are derived from the
//! existing tables by [`assemble_trace`], so they cannot disagree with them.

mod assemble;
mod batch;
mod content;
mod credential;
mod destination;
mod export;
mod export_loop;
mod model;
mod redact;
mod sink;
mod store;

pub use assemble::{
    AttemptTrace, MAX_TRACE_NODES, ModelTotal, NodeKind, PromptRevision, SpanTone, Trace,
    TraceApproval, TraceAttempt, TraceNode, TraceRevisions, TraceRun, TraceSource, TraceTask,
    TraceTotals, assemble_trace, span_id, trace_id,
};
pub use batch::{ExportBatch, ExportDetail, ExportSpan, build_export_batch};
pub use content::SpanContent;
pub use credential::{
    AuthHeaders, CredentialError, DestinationAuth, MAX_AUTH_HEADER_NAME_BYTES,
    MAX_AUTH_HEADER_VALUE_BYTES, MAX_AUTH_HEADERS, SealedHeaders, StaticAuthKind, StoredAuth,
};
pub use destination::{
    EndpointError, MAX_DESTINATION_NAME_CHARS, MAX_DESTINATIONS_PER_TENANT, MAX_ENDPOINT_BYTES,
    NewTraceDestination, OtlpEndpoint, TraceDestination, TraceDestinationError,
    TraceDestinationPatch, TraceDestinationStore, TraceSigningKey, destination_audience,
};
pub use export::{
    ClaimedExport, ExportError, ExportSource, ExportTarget, ExportUnit, TraceExportStore,
    TraceExporter, TraceSigningKeyStore,
};
pub use export_loop::TraceExportLoop;
pub use model::{
    GitCall, GitOperation, LlmCall, MAX_SPAN_ERROR_BYTES, MAX_SPAN_NAME_BYTES,
    MAX_SPANS_PER_ATTEMPT, McpCall, SpanDetail, SpanRecord, SpanSource, SpanStatus, StoredSpan,
    TokenCounts, ToolCall, UsageTotal,
};
pub use sink::TraceSink;
pub use store::{
    DEFAULT_TRACE_RETENTION_DAYS, MAX_SPANS_PAGE, MAX_SPANS_PAGE_QUERY, MAX_TRACE_RETENTION_DAYS,
    TraceSettings, TraceSpanPage, TraceStore,
};
