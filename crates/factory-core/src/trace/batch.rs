//! What one outbox row sends. Pure: the same rows always give the same spans
//! and ids, so a resend replaces what the receiver already holds.

use std::collections::{BTreeMap, HashSet};

use chrono::{DateTime, TimeDelta, Utc};
use uuid::Uuid;

use super::assemble::{
    NodeKind, TraceNode, TraceRevisions, TraceSource, all_nodes, prompt_revisions, sha256_hex,
    span_id_of,
};
use super::content::{SpanContent, Transcript, clean};
use super::export::{ExportSource, ExportUnit};
use super::model::{SpanDetail, SpanStatus, StoredSpan};
use crate::ids::AttemptId;
use crate::model::CostUsd;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportDetail {
    Run(Box<TraceRevisions>),
    State,
    Attempt {
        /// SHA-256 of the state's prompt template.
        prompt_sha256: Option<String>,
        /// `name@sha256` of each skill mounted.
        skills: Vec<String>,
        mcp_servers: Vec<String>,
    },
    Approval,
    /// A recorded leaf span.
    Call(SpanDetail),
    /// Recorded spend no stored call explains.
    Unattributed(CostUsd),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSpan {
    pub span_id: [u8; 8],
    pub parent_span_id: Option<[u8; 8]>,
    pub name: String,
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub detail: ExportDetail,
    /// Set when the operation failed: a category, safe to export always.
    pub error_type: Option<String>,
    /// Error text; only with content capture.
    pub error_message: Option<String>,
    pub content: SpanContent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportBatch {
    pub tenant_id: Uuid,
    /// The run's UUID bytes.
    pub trace_id: [u8; 16],
    /// Names the trace on every span, so a run waiting for approval is not
    /// unnamed.
    pub trace_name: String,
    pub spans: Vec<ExportSpan>,
}

/// The id of an attempt's unattributed item: the same on every send.
fn unattributed_id(attempt: AttemptId) -> [u8; 8] {
    let mut bytes = attempt.as_uuid().as_bytes().to_vec();
    bytes.extend_from_slice(b"unattributed");
    span_id_of(&bytes)
}

fn node_error(node: &TraceNode) -> Option<String> {
    matches!(
        node.status,
        "failed" | "cancelled" | "timed_out" | "rejected" | "expired" | "outcome_unknown"
    )
    .then(|| node.status.to_owned())
}

fn decode_id(hex_id: &str) -> Option<[u8; 8]> {
    let mut id = [0; 8];
    hex::decode_to_slice(hex_id, &mut id).ok()?;
    Some(id)
}

/// A structural span. `fallback_end` closes one that never closed.
fn node_span(
    node: &TraceNode,
    detail: ExportDetail,
    fallback_end: DateTime<Utc>,
) -> Option<ExportSpan> {
    Some(ExportSpan {
        span_id: decode_id(&node.span_id)?,
        parent_span_id: node.parent_span_id.as_deref().and_then(decode_id),
        name: clean(&node.name),
        started_at: node.started_at,
        ended_at: node.ended_at.unwrap_or(fallback_end).max(node.started_at),
        detail,
        error_type: node_error(node),
        error_message: None,
        content: SpanContent::default(),
    })
}

fn run_spans(source: &TraceSource) -> Vec<ExportSpan> {
    let run = &source.run;
    all_nodes(source)
        .iter()
        .filter_map(|node| {
            let detail = match node.kind {
                NodeKind::Run => ExportDetail::Run(Box::new(TraceRevisions {
                    workflow_id: run.workflow_id,
                    workflow_revision: run.workflow_revision,
                    workflow_sha256: run.workflow_sha256.clone(),
                    base_commit_sha: run.base_commit_sha.clone(),
                    run_prompt_sha256: sha256_hex(&run.prompt),
                    prompts: prompt_revisions(&run.workflow_yaml),
                })),
                NodeKind::State => ExportDetail::State,
                NodeKind::Approval => ExportDetail::Approval,
                NodeKind::Attempt => return None,
            };
            node_span(node, detail, run.updated_at)
        })
        .collect()
}

/// Removes anything shaped like a secret from a recorded span's names.
fn redacted(mut detail: SpanDetail) -> SpanDetail {
    let scrub = |text: &mut String| *text = clean(text);
    let scrub_opt = |text: &mut Option<String>| {
        if let Some(text) = text {
            *text = clean(text);
        }
    };
    match &mut detail {
        SpanDetail::Llm(call) => {
            scrub(&mut call.provider);
            scrub_opt(&mut call.model);
            scrub_opt(&mut call.response_model);
            scrub_opt(&mut call.response_id);
            scrub_opt(&mut call.finish_reason);
        }
        SpanDetail::Tool(call) => {
            scrub(&mut call.name);
            scrub(&mut call.call_id);
            scrub_opt(&mut call.args_sha256);
        }
        SpanDetail::Mcp(call) => {
            scrub(&mut call.server);
            scrub(&mut call.method);
            scrub_opt(&mut call.tool);
        }
        SpanDetail::Git(_) => {}
    }
    detail
}

fn call_name(detail: &SpanDetail) -> String {
    match detail {
        SpanDetail::Llm(call) => format!(
            "chat {}",
            call.model
                .as_deref()
                .or(call.response_model.as_deref())
                .unwrap_or("unknown")
        ),
        SpanDetail::Tool(call) => format!("execute_tool {}", call.name),
        SpanDetail::Mcp(call) => match &call.tool {
            Some(tool) => format!("mcp {} {} {tool}", call.server, call.method),
            None => format!("mcp {} {}", call.server, call.method),
        },
        SpanDetail::Git(call) => format!("git {}", call.operation.as_str()),
    }
}

fn call_error(status: SpanStatus, detail: &SpanDetail) -> Option<String> {
    if status == SpanStatus::Ok {
        return None;
    }
    let specific = match detail {
        SpanDetail::Llm(call) => call
            .http_status
            .filter(|status| *status >= 400)
            .map(|status| format!("http_{status}")),
        SpanDetail::Mcp(call) => call.error_code.map(|code| format!("jsonrpc_{code}")),
        SpanDetail::Tool(_) | SpanDetail::Git(_) => None,
    };
    Some(specific.unwrap_or_else(|| status.as_str().to_owned()))
}

fn leaf_span(
    span: StoredSpan,
    parent: [u8; 8],
    transcript: Option<&Transcript>,
    matched: &mut HashSet<String>,
) -> ExportSpan {
    let record = span.record;
    let content = transcript
        .and_then(|transcript| {
            let (id, content) = match &record.detail {
                SpanDetail::Llm(call) => {
                    let id = call.response_id.as_deref()?;
                    (id, transcript.model_call(id)?)
                }
                SpanDetail::Tool(call) => {
                    (call.call_id.as_str(), transcript.tool_call(&call.call_id)?)
                }
                SpanDetail::Mcp(_) | SpanDetail::Git(_) => return None,
            };
            matched.insert(id.to_owned());
            Some(content)
        })
        .unwrap_or_default();
    let error_type = call_error(record.status, &record.detail);
    let detail = redacted(record.detail);
    let millis = i64::try_from(record.duration_ms).unwrap_or(i64::MAX);
    ExportSpan {
        span_id: span_id_of(record.id.as_bytes()),
        parent_span_id: Some(parent),
        name: call_name(&detail),
        started_at: record.started_at,
        ended_at: TimeDelta::try_milliseconds(millis)
            .and_then(|duration| record.started_at.checked_add_signed(duration))
            .unwrap_or(record.started_at),
        detail: ExportDetail::Call(detail),
        error_type,
        error_message: transcript.and(record.error.as_deref()).map(clean),
        content,
    }
}

/// Recorded spend minus the calls stored for the attempt. Usage totals are
/// used rather than the spans, so pruned spans are not counted twice.
fn unattributed(source: &TraceSource, attempt: AttemptId, recorded: CostUsd) -> CostUsd {
    let called: i64 = source
        .usage
        .iter()
        .filter(|row| row.attempt_id == attempt)
        .fold(0_i64, |sum, row| sum.saturating_add(row.cost.as_micros()));
    CostUsd::try_from_micros(recorded.as_micros().saturating_sub(called).max(0))
        .unwrap_or(CostUsd::ZERO)
}

fn attempt_spans(
    source: ExportSource,
    attempt_id: AttemptId,
    capture_content: bool,
    sent_before: bool,
) -> Vec<ExportSpan> {
    let ExportSource {
        source,
        spans,
        transcript,
    } = source;
    let Some(attempt) = source.attempts.iter().find(|a| a.id == attempt_id) else {
        return Vec::new();
    };
    let nodes = all_nodes(&source);
    let Some(node) = nodes
        .iter()
        .find(|n| matches!(n.kind, NodeKind::Attempt) && n.attempt_id == Some(attempt_id))
    else {
        return Vec::new();
    };
    let prompts: BTreeMap<String, String> = prompt_revisions(&source.run.workflow_yaml)
        .into_iter()
        .map(|p| (p.state_name, p.sha256))
        .collect();
    let detail = ExportDetail::Attempt {
        prompt_sha256: source
            .tasks
            .iter()
            .find(|task| task.id == attempt.task_id)
            .and_then(|task| prompts.get(&task.state_name).cloned()),
        skills: attempt
            .skills
            .iter()
            .map(|skill| clean(&format!("{}@{}", skill.name, skill.sha256)))
            .collect(),
        mcp_servers: attempt
            .mcp_servers
            .iter()
            .map(|server| clean(&server.name))
            .collect(),
    };
    let Some(mut root) = node_span(node, detail, source.run.updated_at) else {
        return Vec::new();
    };
    if root.error_type.is_some()
        && let Some(kind) = &attempt.error_kind
    {
        root.error_type = Some(clean(kind));
    }
    let transcript = transcript
        .filter(|_| capture_content)
        .map(|bytes| Transcript::parse(&bytes));
    let mut matched = HashSet::new();
    let parent = root.span_id;
    let mut out: Vec<ExportSpan> = spans
        .into_iter()
        .map(|span| {
            let mut leaf = leaf_span(span, parent, transcript.as_ref(), &mut matched);
            // Error text is content too.
            if !capture_content {
                leaf.error_message = None;
            }
            leaf
        })
        .collect();
    root.content.output = transcript
        .as_ref()
        .and_then(|transcript| transcript.rest(&matched));

    let recorded = attempt.cost.unwrap_or(CostUsd::ZERO);
    let cost = unattributed(&source, attempt_id, recorded);
    // Sent at zero only to overwrite what an earlier send may have said.
    if cost > CostUsd::ZERO || sent_before {
        out.push(ExportSpan {
            span_id: unattributed_id(attempt_id),
            parent_span_id: Some(parent),
            name: "unattributed spend".to_owned(),
            started_at: root.started_at,
            ended_at: root.ended_at,
            detail: ExportDetail::Unattributed(cost),
            error_type: None,
            error_message: None,
            content: SpanContent::default(),
        });
    }
    out.insert(0, root);
    out
}

/// The spans of one outbox row.
#[must_use]
pub fn build_export_batch(
    tenant_id: Uuid,
    unit: ExportUnit,
    source: ExportSource,
    capture_content: bool,
    sent_before: bool,
) -> ExportBatch {
    let trace_id = *source.source.run.id.as_uuid().as_bytes();
    let trace_name = clean(&source.source.run.workflow_name);
    let spans = match unit {
        ExportUnit::Run => run_spans(&source.source),
        ExportUnit::Attempt(attempt) => {
            attempt_spans(source, attempt, capture_content, sent_before)
        }
    };
    ExportBatch {
        tenant_id,
        trace_id,
        trace_name,
        spans,
    }
}

#[cfg(test)]
mod tests;
