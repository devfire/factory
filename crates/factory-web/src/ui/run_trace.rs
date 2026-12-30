//! The run page's Trace tab: the run's structure and totals. Model, tool,
//! MCP and git spans arrive on `/ui/runs/{id}/spans`.

use std::collections::HashMap;
use std::time::Duration;

use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use factory_core::trace::{Trace, TraceNode};

use crate::WebState;

/// One structural span, in tree order.
pub(super) struct TraceRow {
    pub(super) span_id: String,
    pub(super) depth: u8,
    pub(super) name: String,
    pub(super) status: &'static str,
    /// Presentation tone (`ok`/`warn`/`bad`) shared with the exporter;
    /// never derived from the raw status string.
    pub(super) tone: &'static str,
    pub(super) start_ms: i64,
    /// Empty while the span is open.
    pub(super) end_ms: String,
    pub(super) cost: String,
}

pub(super) struct TraceView {
    pub(super) rows: Vec<TraceRow>,
    pub(super) cost: String,
    pub(super) unattributed: String,
    pub(super) llm_calls: u64,
    pub(super) input_tokens: u64,
    pub(super) output_tokens: u64,
    /// Cache-read subset of `input_tokens`, already normalized.
    pub(super) cache_read_tokens: u64,
    pub(super) pruned: bool,
    pub(super) truncated: bool,
}

/// The rest of the run page must not wait long for this panel.
const LOAD_TIMEOUT: Duration = Duration::from_secs(2);

/// `None`, with a warning, when the trace cannot be read in time.
pub(super) async fn load(state: &WebState, auth: &AuthContext, id: RunId) -> Option<TraceView> {
    let traces = state.api.traces();
    match tokio::time::timeout(LOAD_TIMEOUT, traces.get(auth, id)).await {
        Ok(Ok(trace)) => Some(view(&trace)),
        Ok(Err(err)) => {
            tracing::warn!(run_id = %id, error = %err.detail, "failed to load the run trace");
            None
        }
        Err(_) => {
            tracing::warn!(run_id = %id, "timed out loading the run trace");
            None
        }
    }
}

fn view(trace: &Trace) -> TraceView {
    TraceView {
        rows: tree_rows(&trace.nodes),
        cost: trace.totals.cost.to_string(),
        unattributed: trace.totals.unattributed.to_string(),
        llm_calls: trace.totals.llm_calls,
        input_tokens: trace.totals.tokens.input,
        output_tokens: trace.totals.tokens.output,
        cache_read_tokens: trace.totals.tokens.cache_read,
        pruned: trace.pruned_at.is_some(),
        truncated: trace.truncated,
    }
}

/// Parents before their children, siblings in the order given.
fn tree_rows(nodes: &[TraceNode]) -> Vec<TraceRow> {
    let mut children: HashMap<Option<&str>, Vec<&TraceNode>> = HashMap::new();
    for node in nodes {
        children
            .entry(node.parent_span_id.as_deref())
            .or_default()
            .push(node);
    }
    let mut rows = Vec::with_capacity(nodes.len());
    let mut stack: Vec<(&TraceNode, u8)> = children
        .remove(&None)
        .unwrap_or_default()
        .into_iter()
        .rev()
        .map(|node| (node, 0))
        .collect();
    while let Some((node, depth)) = stack.pop() {
        rows.push(TraceRow {
            span_id: node.span_id.clone(),
            depth,
            name: node.name.clone(),
            status: node.status,
            tone: node.tone.as_str(),
            start_ms: node.started_at.timestamp_millis(),
            end_ms: node
                .ended_at
                .map_or_else(String::new, |at| at.timestamp_millis().to_string()),
            cost: node
                .cost
                .map_or_else(String::new, |cost| format!("${cost}")),
        });
        // Taking them out means a repeated id cannot loop.
        let below = children
            .remove(&Some(node.span_id.as_str()))
            .unwrap_or_default();
        stack.extend(
            below
                .into_iter()
                .rev()
                .map(|child| (child, depth.saturating_add(1))),
        );
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use factory_core::trace::{NodeKind, SpanTone};

    fn node(status: &'static str, tone: SpanTone) -> TraceNode {
        TraceNode {
            span_id: "span".to_owned(),
            parent_span_id: None,
            kind: NodeKind::Attempt,
            name: "attempt 1".to_owned(),
            status,
            tone,
            error_type: None,
            exit_code: None,
            started_at: Utc::now(),
            ended_at: None,
            task_id: None,
            attempt_id: None,
            cost: None,
        }
    }

    #[test]
    fn rows_carry_the_shared_tone_not_the_raw_status() {
        // #505: lease_expired / outcome_unknown / timed_out must not render
        // with the successful (ok) colour.
        let rows = tree_rows(&[
            node("lease_expired", SpanTone::Bad),
            node("outcome_unknown", SpanTone::Bad),
            node("timed_out", SpanTone::Bad),
            node("completed", SpanTone::Ok),
            node("cancelled", SpanTone::Warn),
        ]);
        assert_eq!(
            rows.iter().map(|r| r.tone).collect::<Vec<_>>(),
            ["bad", "bad", "bad", "ok", "warn"]
        );
        // The raw status is still shown as text.
        assert_eq!(rows[0].status, "lease_expired");
    }
}
