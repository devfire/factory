use factory_core::ids::{AttemptId, RunId, TaskId};
use factory_core::model::{AttemptStatus, RunStatus, TaskStatus};
use factory_core::trace::{
    ExportSource, ExportUnit, McpCall, SpanRecord, SpanStatus, StoredSpan, ToolCall, TraceAttempt,
    TraceRun, TraceSource, TraceTask, build_export_batch,
};
use uuid::Uuid;

use super::*;

const PROVIDER_KEY: &str = "sk-ant-api03-PLANTEDproviderKEY0123456789";
const FORGE_TOKEN: &str = "ghs_PLANTEDforge0123456789abcdef";
const MCP_TOKEN: &str = "PLANTED-mcp-token-0123456789";

/// A cancelled attempt that cost nothing, with a secret in every free-text
/// place the agent, a provider or an MCP server can write.
fn planted() -> ExportSource {
    let task = TaskId::from_uuid(Uuid::from_u128(1));
    let attempt = AttemptId::from_uuid(Uuid::from_u128(2));
    let now = Utc::now();
    let span = |id, detail| StoredSpan {
        seq: 1,
        task_id: task,
        attempt_id: attempt,
        record: SpanRecord {
            id: Uuid::from_u128(id),
            started_at: now,
            duration_ms: 1,
            status: SpanStatus::Cancelled,
            error: Some(format!(
                "{PROVIDER_KEY} {FORGE_TOKEN} Authorization: Bearer {MCP_TOKEN}"
            )),
            detail,
        },
    };
    let message = format!(
        "{{\"type\":\"message_end\",\"message\":{{\"role\":\"user\",\"content\":\
         \"{PROVIDER_KEY} {FORGE_TOKEN} Bearer {MCP_TOKEN}\"}}}}\n"
    );
    ExportSource {
        source: TraceSource {
            run: TraceRun {
                id: RunId::from_uuid(Uuid::from_u128(3)),
                status: RunStatus::Cancelled,
                workflow_id: None,
                workflow_revision: None,
                workflow_name: FORGE_TOKEN.to_owned(),
                workflow_sha256: "0".repeat(64),
                workflow_yaml: String::new(),
                base_commit_sha: "a".repeat(40),
                prompt: PROVIDER_KEY.to_owned(),
                cost: CostUsd::ZERO,
                created_at: now,
                updated_at: now,
            },
            tasks: vec![TraceTask {
                id: task,
                state_name: "Plan".to_owned(),
                visit_index: 1,
                status: TaskStatus::Failed,
                created_at: now,
                updated_at: now,
            }],
            attempts: vec![TraceAttempt {
                id: attempt,
                task_id: task,
                number: 1,
                status: AttemptStatus::Failed,
                exit_code: None,
                started_at: now,
                finished_at: Some(now),
                cost: None,
                error_kind: Some("cancelled".to_owned()),
                skills: Vec::new(),
                mcp_servers: Vec::new(),
            }],
            approvals: Vec::new(),
            usage: Vec::new(),
            pruned_at: None,
        },
        spans: vec![
            span(
                10,
                SpanDetail::Tool(ToolCall {
                    name: PROVIDER_KEY.to_owned(),
                    call_id: FORGE_TOKEN.to_owned(),
                    args_sha256: None,
                }),
            ),
            span(
                11,
                SpanDetail::Mcp(McpCall {
                    server: "docs".to_owned(),
                    method: "tools/call".to_owned(),
                    tool: Some(format!("Bearer {MCP_TOKEN}")),
                    error_code: Some(-32_000),
                }),
            ),
        ],
        transcript: Some(message.into_bytes()),
    }
}

fn bodies(unit: ExportUnit, content: bool) -> Vec<Vec<u8>> {
    let batch = build_export_batch(Uuid::from_u128(9), unit, planted(), content, false);
    encode_batch(&batch)
}

#[test]
fn planted_secrets_appear_in_no_request() {
    let attempt = ExportUnit::Attempt(AttemptId::from_uuid(Uuid::from_u128(2)));
    for content in [false, true] {
        for unit in [ExportUnit::Run, attempt] {
            for body in bodies(unit, content) {
                let text = String::from_utf8_lossy(&body);
                for secret in [PROVIDER_KEY, FORGE_TOKEN, MCP_TOKEN] {
                    assert!(!text.contains(secret), "{secret} with content={content}");
                }
            }
        }
    }
}

#[test]
fn a_cancelled_attempt_with_no_cost_still_sends_its_error_spans() {
    let attempt = ExportUnit::Attempt(AttemptId::from_uuid(Uuid::from_u128(2)));
    let sent = bodies(attempt, false);
    let [body] = sent.as_slice() else {
        panic!("one request");
    };
    let request = ExportTraceServiceRequest::decode(body.as_slice()).expect("protobuf");
    let spans: Vec<&Span> = request
        .resource_spans
        .iter()
        .flat_map(|r| &r.scope_spans)
        .flat_map(|s| &s.spans)
        .collect();
    assert_eq!(spans.len(), 3);
    for span in spans {
        assert_eq!(
            span.status.as_ref().map(|s| s.code),
            Some(status::StatusCode::Error.into()),
            "{}",
            span.name
        );
        for key in ["langfuse.trace.name", "gen_ai.usage.cost"] {
            assert!(span.attributes.iter().any(|a| a.key == key), "{key}");
        }
    }
}

#[test]
fn token_totals_follow_each_provider() {
    let tokens = TokenCounts {
        input: 10,
        output: 5,
        cache_read: 100,
        cache_write: 20,
        reasoning: 3,
    };
    assert_eq!(totals("anthropic", tokens), (130, 5));
    assert_eq!(totals("google", tokens), (10, 8));
    for provider in ["openai", "openrouter", "bedrock"] {
        assert_eq!(totals(provider, tokens), (10, 5), "{provider}");
    }
}
