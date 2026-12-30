//! Trace records of proxied model and MCP calls.

use factory_core::mcp::McpTransport;
use factory_core::trace::{SpanDetail, SpanRecord, SpanStatus, TraceSink};
use tokio::sync::mpsc::Receiver;

use super::mcp::start_mcp;
use super::*;

async fn drain(rx: &mut Receiver<SpanRecord>, expected: usize) -> Vec<SpanRecord> {
    let mut records = Vec::new();
    while records.len() < expected {
        let next = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
        records.push(next.expect("a record in time").expect("sink open"));
    }
    assert!(rx.try_recv().is_err(), "no further records: {records:?}");
    records
}

fn statuses(records: &[SpanRecord]) -> Vec<SpanStatus> {
    records.iter().map(|r| r.status).collect()
}

#[tokio::test]
async fn model_calls_and_refusals_match_the_charge() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "chatcmpl-1",
            "model": "gpt-5.2-2026",
            "choices": [{"finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1000, "completion_tokens": 500}
        })))
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let (sink, mut rx) = TraceSink::channel(16);
    guard.set_trace(sink);

    let path = "/openai/v1/chat/completions";
    let (ok, _) = socket_request(socket.path(), "POST", path, &chat_body("gpt-5.2"), &[]).await;
    let (refused, _) = socket_request(socket.path(), "POST", path, &chat_body("other"), &[]).await;
    assert_eq!((ok, refused), (StatusCode::OK, StatusCode::FORBIDDEN));

    let records = drain(&mut rx, 2).await;
    assert_eq!(statuses(&records), [SpanStatus::Ok, SpanStatus::Refused]);
    let SpanDetail::Llm(call) = &records[0].detail else {
        panic!("{records:?}");
    };
    assert_eq!(call.response_id.as_deref(), Some("chatcmpl-1"));
    assert_eq!(call.response_model.as_deref(), Some("gpt-5.2-2026"));
    assert_eq!(call.finish_reason.as_deref(), Some("stop"));
    assert_eq!((call.tokens.input, call.tokens.output), (1000, 500));
    assert_eq!(call.cost, guard.usage_snapshot().known_cost_usd);
    assert!(call.cost > CostUsd::ZERO);
}

#[tokio::test]
async fn one_record_per_mcp_request_and_unanswered_ones_are_cancelled() {
    let upstream = MockServer::start().await;
    // Answers id 1 only, so id 2 is still waiting when the grant closes.
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!([{"jsonrpc":"2.0","id":1,"result":{}}])),
        )
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_mcp(&upstream, McpTransport::Http);
    let (sink, mut rx) = TraceSink::channel(16);
    guard.set_trace(sink);

    let batch = r#"[
        {"jsonrpc":"2.0","id":1,"method":"tools/list"},
        {"jsonrpc":"2.0","id":2,"method":"ping"},
        {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write","arguments":{"k":"v"}}}
    ]"#;
    socket_request(socket.path(), "POST", "/mcp/github", batch, &[]).await;
    // Id 2 got no answer in the 200, so it is cancelled as soon as the
    // response is relayed, not when the step ends.
    let records = drain(&mut rx, 3).await;
    assert_eq!(
        statuses(&records),
        [SpanStatus::Refused, SpanStatus::Ok, SpanStatus::Cancelled]
    );
    let SpanDetail::Mcp(denied) = &records[0].detail else {
        panic!("{records:?}");
    };
    assert_eq!(
        (denied.tool.as_deref(), denied.error_code),
        (Some("write"), Some(-32003))
    );

    guard.revoke().close_ledger();
    let left = drain(&mut rx, 0).await;
    assert_eq!(left, []);
}

#[tokio::test]
async fn a_dropped_mcp_client_is_recorded_as_cancelled_before_revoke() {
    // #511: a client that gives up mid-call must not be recorded as running
    // until the step ends.
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_mcp(&upstream, McpTransport::Http);
    let (sink, mut rx) = TraceSink::channel(4);
    guard.set_trace(sink);
    let path = socket.path().to_owned();
    let request = tokio::spawn(async move {
        socket_request(
            &path,
            "POST",
            "/mcp/github",
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            &[],
        )
        .await
    });
    while upstream
        .received_requests()
        .await
        .is_none_or(|received| received.is_empty())
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    request.abort();
    let records = drain(&mut rx, 1).await;
    assert_eq!(statuses(&records), [SpanStatus::Cancelled]);
    guard.revoke().close_ledger();
    let left = drain(&mut rx, 0).await;
    assert_eq!(left, []);
}

#[tokio::test]
async fn a_revoked_call_is_recorded_as_cancelled_with_its_estimate() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let (sink, mut rx) = TraceSink::channel(4);
    guard.set_trace(sink);
    let path = socket.path().to_owned();
    let request = tokio::spawn(async move {
        let body = chat_body("gpt-5.2");
        socket_request(&path, "POST", "/openai/v1/chat/completions", &body, &[]).await
    });
    while upstream
        .received_requests()
        .await
        .is_none_or(|received| received.is_empty())
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let usage = guard.revoke();
    let records = drain(&mut rx, 1).await;
    request.await.expect("request task");
    assert_eq!(statuses(&records), [SpanStatus::Cancelled]);
    let SpanDetail::Llm(call) = &records[0].detail else {
        panic!("{records:?}");
    };
    assert!(call.estimated);
    assert_eq!(call.cost, usage.snapshot().known_cost_usd);
}
