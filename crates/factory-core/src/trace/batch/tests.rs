use super::*;
use crate::ids::{RunId, TaskId};
use crate::model::{AttemptStatus, RunStatus, TaskStatus};
use crate::trace::{
    LlmCall, SpanRecord, TokenCounts, ToolCall, TraceAttempt, TraceRun, TraceTask, UsageTotal,
};

fn usd(micros: i64) -> CostUsd {
    CostUsd::try_from_micros(micros).expect("cost")
}

struct Fixture {
    attempt: AttemptId,
    task: TaskId,
    source: ExportSource,
}

fn fixture(recorded: Option<i64>, called: i64) -> Fixture {
    let task = TaskId::from_uuid(Uuid::from_u128(1));
    let attempt = AttemptId::from_uuid(Uuid::from_u128(2));
    let now = Utc::now();
    let source = TraceSource {
        run: TraceRun {
            id: RunId::from_uuid(Uuid::from_u128(3)),
            status: RunStatus::Succeeded,
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "wf".to_owned(),
            workflow_sha256: "0".repeat(64),
            workflow_yaml: "not: [valid".to_owned(),
            base_commit_sha: "a".repeat(40),
            prompt: "p".to_owned(),
            cost: usd(recorded.unwrap_or(0)),
            created_at: now,
            updated_at: now,
        },
        tasks: vec![TraceTask {
            id: task,
            state_name: "Plan".to_owned(),
            visit_index: 1,
            status: TaskStatus::Succeeded,
            created_at: now,
            updated_at: now,
        }],
        attempts: vec![TraceAttempt {
            id: attempt,
            task_id: task,
            number: 1,
            status: AttemptStatus::Completed,
            exit_code: Some(0),
            started_at: now,
            finished_at: Some(now),
            cost: recorded.map(usd),
            error_kind: None,
            skills: Vec::new(),
            mcp_servers: Vec::new(),
        }],
        approvals: Vec::new(),
        usage: vec![UsageTotal {
            attempt_id: attempt,
            provider: "openrouter".to_owned(),
            model: "m".to_owned(),
            calls: 1,
            tokens: TokenCounts::default(),
            cost: usd(called),
        }],
        pruned_at: None,
    };
    Fixture {
        attempt,
        task,
        source: ExportSource {
            source,
            spans: Vec::new(),
            transcript: None,
        },
    }
}

fn stored(fixture: &Fixture, id: u128, status: SpanStatus, detail: SpanDetail) -> StoredSpan {
    StoredSpan {
        seq: 1,
        task_id: fixture.task,
        attempt_id: fixture.attempt,
        record: SpanRecord {
            id: Uuid::from_u128(id),
            started_at: Utc::now(),
            duration_ms: 5,
            status,
            error: Some("upstream said sk-ant-api03-abcdefghij0123456789".to_owned()),
            detail,
        },
    }
}

fn llm(response_id: &str) -> SpanDetail {
    SpanDetail::Llm(LlmCall {
        provider: "openrouter".to_owned(),
        model: Some("m".to_owned()),
        response_model: None,
        response_id: Some(response_id.to_owned()),
        finish_reason: None,
        http_status: Some(200),
        tokens: TokenCounts::default(),
        cost: usd(100),
        time_to_first_token_ms: None,
        estimated: false,
    })
}

fn tool(call_id: &str) -> SpanDetail {
    SpanDetail::Tool(ToolCall {
        name: "bash".to_owned(),
        call_id: call_id.to_owned(),
        args_sha256: None,
    })
}

fn batch(fixture: Fixture, content: bool, sent_before: bool) -> ExportBatch {
    let unit = ExportUnit::Attempt(fixture.attempt);
    build_export_batch(
        Uuid::from_u128(9),
        unit,
        fixture.source,
        content,
        sent_before,
    )
}

fn unattributed_cost(batch: &ExportBatch) -> Option<i64> {
    batch.spans.iter().find_map(|span| match span.detail {
        ExportDetail::Unattributed(cost) => Some(cost.as_micros()),
        ExportDetail::Run(_)
        | ExportDetail::State
        | ExportDetail::Attempt { .. }
        | ExportDetail::Approval
        | ExportDetail::Call(_) => None,
    })
}

#[test]
fn lease_expired_and_non_zero_exit_attempts_export_an_error_type() {
    // #503: "lease_expired" must not fall through the old "expired" typo.
    let mut lost = fixture(Some(100), 100);
    lost.source.source.attempts[0].status = AttemptStatus::LeaseExpired;
    let out = batch(lost, false, false);
    assert_eq!(
        out.spans.first().and_then(|s| s.error_type.as_deref()),
        Some("lease_expired")
    );

    // #504: the common failure — a command/agent exiting 1.
    let mut failed = fixture(Some(100), 100);
    failed.source.source.attempts[0].exit_code = Some(1);
    let out = batch(failed, false, false);
    assert_eq!(
        out.spans.first().and_then(|s| s.error_type.as_deref()),
        Some("exit_1")
    );

    let ok = batch(fixture(Some(100), 100), false, false);
    assert_eq!(ok.spans.first().and_then(|s| s.error_type.as_deref()), None);
}

#[test]
fn unattributed_spend_keeps_its_id_and_is_zeroed_only_after_a_send() {
    let over = batch(fixture(Some(300), 100), false, false);
    assert_eq!(unattributed_cost(&over), Some(200));
    let exact = batch(fixture(Some(100), 100), false, false);
    assert_eq!(unattributed_cost(&exact), None);
    let resent = batch(fixture(Some(100), 100), false, true);
    assert_eq!(unattributed_cost(&resent), Some(0));
    assert_eq!(
        over.spans.last().map(|s| s.span_id),
        resent.spans.last().map(|s| s.span_id)
    );
}

#[test]
fn run_and_attempt_units_nest_into_one_trace() {
    let f = fixture(Some(100), 100);
    let run = build_export_batch(
        Uuid::from_u128(9),
        ExportUnit::Run,
        f.source.clone(),
        false,
        false,
    );
    let attempt = batch(f, false, false);
    assert_eq!(run.trace_id, attempt.trace_id);
    let [root, state] = run.spans.as_slice() else {
        panic!("{run:?}");
    };
    assert_eq!(root.parent_span_id, None);
    assert_eq!(state.parent_span_id, Some(root.span_id));
    assert_eq!(
        attempt.spans.first().and_then(|s| s.parent_span_id),
        Some(state.span_id)
    );
}

const TRANSCRIPT: &str = concat!(
    r#"{"type":"message_end","message":{"role":"user","content":[{"type":"text","text":"fix it"}]}}"#,
    "\n",
    r#"{"type":"message_end","message":{"role":"assistant","responseId":"r1","content":[{"type":"toolCall","id":"c1","name":"bash","arguments":{"command":"echo ghs_0123456789abcdefghij"}}]}}"#,
    "\n",
    r#"{"type":"message_end","message":{"role":"toolResult","toolCallId":"c1","content":[{"type":"text","text":"ran"}]}}"#,
    "\n",
    r#"{"type":"message_end","message":{"role":"assistant","responseId":"unseen","content":[{"type":"text","text":"orphan reply"}]}}"#,
    "\n",
    "not json\n",
);

fn with_transcript() -> Fixture {
    let mut f = fixture(Some(100), 100);
    f.source.spans = vec![
        stored(&f, 10, SpanStatus::Error, llm("r1")),
        stored(&f, 11, SpanStatus::Ok, tool("c1")),
    ];
    f.source.transcript = Some(TRANSCRIPT.as_bytes().to_vec());
    f
}

#[test]
fn content_is_matched_by_id_and_the_rest_goes_to_the_attempt() {
    let out = batch(with_transcript(), true, false);
    let [attempt, call, tool] = out.spans.as_slice() else {
        panic!("{out:?}");
    };
    let text = |value: &Option<String>| value.clone().unwrap_or_default();
    assert!(text(&call.content.input).contains("fix it"));
    assert!(text(&call.content.output).contains("tool_call"));
    assert!(text(&tool.content.input).contains("echo [REDACTED]"));
    assert_eq!(tool.content.output.as_deref(), Some("ran"));
    let rest = text(&attempt.content.output);
    assert!(rest.contains("orphan reply"), "{rest}");
    assert!(!rest.contains("fix it"), "{rest}");
    assert_eq!(
        call.error_message.as_deref(),
        Some("upstream said [REDACTED]")
    );
}

#[test]
fn without_capture_only_the_error_type_leaves() {
    let out = batch(with_transcript(), false, false);
    assert!(
        out.spans
            .iter()
            .all(|s| s.content == SpanContent::default())
    );
    assert!(out.spans.iter().all(|s| s.error_message.is_none()));
    assert_eq!(
        out.spans.get(1).and_then(|s| s.error_type.as_deref()),
        Some("error")
    );
    let printed = format!("{out:?}");
    for leaked in ["fix it", "ghs_", "sk-ant", "upstream said"] {
        assert!(!printed.contains(leaked), "{leaked}");
    }
}

#[test]
fn a_run_without_a_stored_transcript_sends_metadata_only() {
    let mut f = with_transcript();
    f.source.transcript = None;
    let out = batch(f, true, false);
    assert!(
        out.spans
            .iter()
            .all(|s| s.content == SpanContent::default())
    );
    assert!(matches!(
        out.spans.first().map(|s| &s.detail),
        Some(ExportDetail::Attempt { .. })
    ));
    assert!(out.spans.iter().all(|s| s.started_at <= s.ended_at));
}
