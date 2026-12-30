//! One trace record per JSON-RPC request to an MCP server. Answers are
//! matched by request id, whichever way they come back: a JSON body, an
//! event stream, or the separate stream of the older SSE transport.
//!
//! Only names and error codes are kept: never URLs (an SSE message path
//! carries a token), arguments, results or error messages.

use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};
use factory_core::trace::{McpCall, SpanDetail, SpanRecord, SpanStatus};
use serde_json::Value;
use uuid::Uuid;

use super::trace::duration_ms;
use super::usage::GrantUsage;

/// Unanswered requests tracked per grant.
const MAX_PENDING: usize = 1_024;

#[derive(Debug)]
pub(crate) struct McpPending {
    started_at: DateTime<Utc>,
    started: Instant,
    server: String,
    method: String,
    tool: Option<String>,
}

impl McpPending {
    pub(super) fn into_span(
        self,
        status: SpanStatus,
        error_code: Option<i64>,
        error: Option<&str>,
    ) -> SpanRecord {
        SpanRecord {
            id: Uuid::new_v4(),
            started_at: self.started_at,
            duration_ms: duration_ms(self.started),
            status,
            error: error.map(str::to_owned),
            detail: SpanDetail::Mcp(McpCall {
                server: self.server,
                method: self.method,
                tool: self.tool,
                error_code,
            }),
        }
    }
}

/// The requests of one client payload, keyed by request id.
#[derive(Debug, Default)]
pub(super) struct McpRequests(Vec<(String, McpPending)>);

impl McpRequests {
    /// Notifications and responses have no answer to wait for.
    pub(super) fn read(server: &str, payload: &Value) -> Self {
        let items = payload
            .as_array()
            .map_or_else(|| std::slice::from_ref(payload), Vec::as_slice);
        let requests = items.iter().take(MAX_PENDING).filter_map(|item| {
            let id = item.get("id").filter(|id| !id.is_null())?;
            let method = item.get("method")?.as_str()?;
            let tool = (method == "tools/call")
                .then(|| item.pointer("/params/name").and_then(Value::as_str))
                .flatten();
            Some((
                id.to_string(),
                McpPending {
                    started_at: Utc::now(),
                    started: Instant::now(),
                    server: server.to_owned(),
                    method: method.to_owned(),
                    tool: tool.map(str::to_owned),
                },
            ))
        });
        Self(requests.collect())
    }

    pub(super) fn ids(&self) -> Vec<String> {
        self.0.iter().map(|(id, _)| id.clone()).collect()
    }
}

impl GrantUsage {
    /// Records as refused the requests Factory answered itself.
    pub(super) fn mcp_refused(&self, requests: &mut McpRequests, errors: &[Value]) {
        for error in errors {
            let Some(id) = error.get("id").map(Value::to_string) else {
                continue;
            };
            let Some(at) = requests.0.iter().position(|(other, _)| *other == id) else {
                continue;
            };
            let (_, call) = requests.0.remove(at);
            let code = error.pointer("/error/code").and_then(Value::as_i64);
            let reason = error.pointer("/error/message").and_then(Value::as_str);
            // These are Factory's own messages.
            self.settle(|| Some(call.into_span(SpanStatus::Refused, code, reason)));
        }
    }

    /// Waits for the answers of requests about to be forwarded.
    pub(super) fn mcp_sent(&self, server: &str, requests: McpRequests) {
        let mut ledger = self.lock_ledger();
        if ledger.closed {
            return;
        }
        for (id, call) in requests.0 {
            if ledger.mcp.len() >= MAX_PENDING {
                break;
            }
            // A reused id replaces the request it can no longer be told from.
            if let Some(replaced) = ledger.mcp.insert((server.to_owned(), id), call) {
                let record = replaced.into_span(SpanStatus::Cancelled, None, None);
                ledger.sink.emit(record);
            }
        }
    }

    /// Matches an upstream message, or batch, against the waiting requests.
    pub(super) fn mcp_answered(&self, server: &str, message: &Value) {
        let items = message
            .as_array()
            .map_or_else(|| std::slice::from_ref(message), Vec::as_slice);
        let mut ledger = self.lock_ledger();
        for item in items {
            // A message with a method is a request of the server's own.
            if item.get("method").is_some() {
                continue;
            }
            let Some(id) = item.get("id").map(Value::to_string) else {
                continue;
            };
            let Some(call) = ledger.mcp.remove(&(server.to_owned(), id)) else {
                continue;
            };
            let code = item.pointer("/error/code").and_then(Value::as_i64);
            let failed = item.get("error").is_some()
                || item.pointer("/result/isError") == Some(&Value::Bool(true));
            let status = if failed {
                SpanStatus::Error
            } else {
                SpanStatus::Ok
            };
            ledger.sink.emit(call.into_span(status, code, None));
        }
    }

    /// Ends waiting requests that will get no answer.
    pub(super) fn mcp_failed(&self, server: &str, ids: &[String], error: &str) {
        self.mcp_settled(server, ids, SpanStatus::Error, Some(error));
    }

    /// Records waiting requests the client gave up on as cancelled.
    pub(super) fn mcp_cancelled(&self, server: &str, ids: &[String]) {
        self.mcp_settled(
            server,
            ids,
            SpanStatus::Cancelled,
            Some("request cancelled"),
        );
    }

    fn mcp_settled(&self, server: &str, ids: &[String], status: SpanStatus, error: Option<&str>) {
        let mut ledger = self.lock_ledger();
        for id in ids {
            if let Some(call) = ledger.mcp.remove(&(server.to_owned(), id.clone())) {
                ledger.sink.emit(call.into_span(status, None, error));
            }
        }
    }
}

/// Holds the request ids of one forwarded MCP payload until their answers
/// are recorded. Dropped before every id is answered (client disconnected,
/// handler dropped, or the relay stream ended or idled out) it records the
/// ids still waiting as cancelled, instead of leaving them to be measured
/// at step end. Legacy SSE message posts get no guard: their answers arrive
/// on a separate stream that outlives the post.
#[derive(Debug)]
pub(super) struct McpPendingGuard {
    usage: Arc<GrantUsage>,
    server: String,
    ids: Vec<String>,
}

impl McpPendingGuard {
    pub(super) fn new(usage: Arc<GrantUsage>, server: String, ids: Vec<String>) -> Self {
        Self { usage, server, ids }
    }

    /// Records the ids still waiting as an error and disarms the guard.
    pub(super) fn fail(mut self, error: &str) {
        let ids = std::mem::take(&mut self.ids);
        if !ids.is_empty() {
            self.usage.mcp_failed(&self.server, &ids, error);
        }
    }
}

impl Drop for McpPendingGuard {
    fn drop(&mut self) {
        if !self.ids.is_empty() {
            self.usage.mcp_cancelled(&self.server, &self.ids);
        }
    }
}
