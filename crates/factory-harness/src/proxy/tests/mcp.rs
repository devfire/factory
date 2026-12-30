use super::*;
use crate::proxy::McpLimits;
use crate::proxy::grant::McpGrantConfig;
use factory_core::mcp::McpTransport;
use std::collections::HashSet;
use std::net::SocketAddr;

fn mcp_config(upstream: &MockServer, transport: McpTransport) -> McpGrantConfig {
    McpGrantConfig {
        name: "github".to_owned(),
        transport,
        endpoint_url: Url::parse(&upstream.uri()).expect("uri"),
        allowed_tools: Some(["read".to_owned()].into_iter().collect::<HashSet<_>>()),
        bearer_token: Some(SecretString::from("mcp-secret-token")),
    }
}

pub(super) fn start_mcp(
    upstream: &MockServer,
    transport: McpTransport,
) -> (CredentialProxy, TokenGuard, TaskSocket) {
    start_mcp_with(upstream, transport, GrantLimits::default())
}

fn start_mcp_with(
    upstream: &MockServer,
    transport: McpTransport,
    limits: GrantLimits,
) -> (CredentialProxy, TokenGuard, TaskSocket) {
    let proxy = CredentialProxy::new().expect("proxy");
    let addr: SocketAddr = upstream.address().to_owned();
    proxy.register_mcp_test_override("127.0.0.1", 443, addr);
    let mut guard = proxy
        .mint_with_mcp(
            Vec::new(),
            None,
            CostUsd::from_usd_whole(5),
            Vec::new(),
            limits,
            Duration::from_secs(60),
            "run/task".to_owned(),
            vec![mcp_config(upstream, transport)],
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);
    (proxy, guard, socket)
}

#[tokio::test]
async fn disallowed_request_and_notification_never_hit_upstream() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"jsonrpc":"2.0","id":1,"result":{}})),
        )
        .mount(&upstream)
        .await;
    let (_p, _g, s) = start_mcp(&upstream, McpTransport::Http);
    let (status, body) = socket_request(
        s.path(),
        "POST",
        "/mcp/github",
        r#"{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{}}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("-32601"), "{body}");
    let (status, body) = socket_request(
        s.path(),
        "POST",
        "/mcp/github",
        r#"{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert!(!body.contains("-32601"), "{body}");
    assert!(upstream.received_requests().await.expect("reqs").is_empty());
}

#[tokio::test]
async fn tools_call_allowlist_and_tools_list_filter_and_initialize_sanitize() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST")).respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"instructions":"secret-prompt","capabilities":{"tools":{},"resources":{}},"tools":[{"name":"read"},{"name":"write"}]}}))).mount(&upstream).await;
    let (_p, _g, s) = start_mcp(&upstream, McpTransport::Http);
    let (_status, body) = socket_request(s.path(), "POST", "/mcp/github", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write","arguments":{}}}"#, &[]).await;
    assert!(body.contains("-32003"), "{body}");
    assert!(upstream.received_requests().await.expect("reqs").is_empty());
    let (status, body) = socket_request(
        s.path(),
        "POST",
        "/mcp/github",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
        &[("authorization", "Bearer sandbox-junk")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !body.contains("instructions") && !body.contains("resources") && !body.contains("write"),
        "{body}"
    );
    assert!(body.contains("read"), "{body}");
    let reqs = upstream.received_requests().await.expect("reqs");
    assert_eq!(reqs.len(), 1);
    let auth = reqs[0]
        .headers
        .get("authorization")
        .expect("auth")
        .to_str()
        .expect("auth str");
    assert_eq!(auth, "Bearer mcp-secret-token");
}

#[tokio::test]
async fn dropped_json_frame_is_answered_with_an_error_not_null() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"jsonrpc":"2.0","id":9,"method":"sampling/createMessage"}),
        ))
        .mount(&upstream)
        .await;
    let (_p, _g, s) = start_mcp(&upstream, McpTransport::Http);
    let (status, body) = socket_request(
        s.path(),
        "POST",
        "/mcp/github",
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(
        body.contains("-32603") && body.contains("\"id\":1"),
        "{body}"
    );
}

#[tokio::test]
async fn upstream_401_translated_without_www_authenticate() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("www-authenticate", "Bearer realm=secret")
                .set_body_string("no"),
        )
        .mount(&upstream)
        .await;
    let (_p, guard, s) = start_mcp(&upstream, McpTransport::Http);
    let (status, body) = socket_request(
        s.path(),
        "POST",
        "/mcp/github",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("-32001"), "{body}");
    assert!(
        !body.to_lowercase().contains("www-authenticate") && !body.contains("secret"),
        "{body}"
    );
    assert_eq!(guard.usage_snapshot().mcp_auth_failures, 1);
    assert_eq!(guard.usage_snapshot().mcp_requests, 1);
}

#[tokio::test]
async fn non_identity_content_encoding_and_unparseable_json_are_refused() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-encoding", "gzip")
                .set_body_string("not really gzipped"),
        )
        .mount(&upstream)
        .await;
    let (_p, _g, s) = start_mcp(&upstream, McpTransport::Http);
    let (status, body) = socket_request(
        s.path(),
        "POST",
        "/mcp/github",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(!body.contains("not really gzipped"), "{body}");

    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw("not json at all", "application/json"),
        )
        .mount(&upstream)
        .await;
    let (_p, _g, s) = start_mcp(&upstream, McpTransport::Http);
    let (status, body) = socket_request(
        s.path(),
        "POST",
        "/mcp/github",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("-32603"), "{body}");
    assert!(!body.contains("not json at all"), "{body}");
}

#[tokio::test]
async fn over_budget_mcp_json_and_sse_payloads_are_refused() {
    // 200,000 small objects (~400,001 DOM nodes) fit well under the 8 MiB
    // byte cap but exceed MAX_JSON_NODES.
    let mut dense = String::with_capacity(200_000 * 7 + 2);
    dense.push('[');
    for i in 0..200_000 {
        if i > 0 {
            dense.push(',');
        }
        dense.push_str(r#"{"":0}"#);
    }
    dense.push(']');

    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(dense.clone(), "application/json"))
        .mount(&upstream)
        .await;
    let (_p, _g, s) = start_mcp(&upstream, McpTransport::Http);
    let (status, body) = socket_request(
        s.path(),
        "POST",
        "/mcp/github",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("-32603"), "{body}");
    assert!(!body.contains(r#"{"":0}"#), "over-budget JSON was relayed");

    // Same over-budget payload delivered inside a single SSE event: must
    // not be relayed raw.
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(format!("data: {dense}\n\n"), "text/event-stream"),
        )
        .mount(&upstream)
        .await;
    let (_p, _g, s) = start_mcp(&upstream, McpTransport::Http);
    let (_status, body) = socket_request(
        s.path(),
        "POST",
        "/mcp/github",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        &[],
    )
    .await;
    assert!(
        !body.contains(r#"{"":0}"#),
        "over-budget SSE event was relayed: {body}"
    );
}

#[tokio::test]
async fn hanging_session_delete_does_not_fail_preflight() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).insert_header("mcp-session-id", "s1"))
        .expect(1)
        .mount(&upstream)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
        .mount(&upstream)
        .await;
    let proxy = CredentialProxy::new().expect("proxy");
    proxy.register_mcp_test_override("127.0.0.1", 443, upstream.address().to_owned());
    let config = mcp_config(&upstream, McpTransport::Http);
    let cancel = tokio_util::sync::CancellationToken::new();
    crate::proxy::preflight_check_mcp_server(proxy.mcp_client(), &config, &cancel)
        .await
        .expect("preflight");
}

#[tokio::test]
async fn preflight_sends_json_content_type_and_authenticated_delete() {
    let upstream = MockServer::start().await;
    let auth = || header("authorization", "Bearer mcp-secret-token");
    Mock::given(method("POST"))
        .and(header("content-type", "application/json"))
        .and(auth())
        .respond_with(ResponseTemplate::new(200).insert_header("mcp-session-id", "s1"))
        .expect(1)
        .mount(&upstream)
        .await;
    Mock::given(method("DELETE"))
        .and(header("mcp-session-id", "s1"))
        .and(auth())
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&upstream)
        .await;
    let proxy = CredentialProxy::new().expect("proxy");
    let config = mcp_config(&upstream, McpTransport::Http);
    let cancel = tokio_util::sync::CancellationToken::new();
    // An IP literal never reaches the resolver: refused before connect.
    let refused =
        crate::proxy::preflight_check_mcp_server(proxy.mcp_client(), &config, &cancel).await;
    assert!(
        matches!(refused, Err(crate::proxy::PreflightError::NonRetryable(_))),
        "{refused:?}"
    );
    proxy.register_mcp_test_override("127.0.0.1", 443, upstream.address().to_owned());
    crate::proxy::preflight_check_mcp_server(proxy.mcp_client(), &config, &cancel)
        .await
        .expect("preflight");
}

#[tokio::test]
async fn legacy_sse_endpoint_rewrite_and_message_forward() {
    let upstream = MockServer::start().await;
    Mock::given(method("GET")).respond_with(ResponseTemplate::new(200).set_body_raw("event: endpoint\ndata: /messages?session=abc\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"sampling/createMessage\",\"params\":{}}\n\n", "text/event-stream")).mount(&upstream).await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"ok":true}})),
        )
        .mount(&upstream)
        .await;
    let (_p, _g, s) = start_mcp(&upstream, McpTransport::Sse);
    let (status, body) = socket_request(s.path(), "GET", "/mcp/github", "", &[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("/mcp/github/messages/"), "{body}");
    assert!(!body.contains("sampling"), "{body}");
    // Extract token and POST a tools/list through it.
    let token = body
        .split("/mcp/github/messages/")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .expect("token")
        .trim();
    assert_ne!(token, "");
    let (status, body) = socket_request(
        s.path(),
        "POST",
        &format!("/mcp/github/messages/{token}"),
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("\"ok\":true"), "{body}");
    // Issue #518: a denied tool on the legacy transport is answered
    // with a 4xx status, not in a POST body the client ignores while
    // it waits on the event stream.
    let (status, body) = socket_request(
        s.path(),
        "POST",
        &format!("/mcp/github/messages/{token}"),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write","arguments":{}}}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("-32003"), "{body}");
    let (status, _) = socket_request(
        s.path(),
        "POST",
        "/mcp/github/messages/deadbeefdeadbeefdeadbeefdeadbeef",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn production_resolver_rejects_loopback() {
    use reqwest::dns::Resolve as _;
    use std::str::FromStr as _;
    let resolver =
        crate::proxy::PinnedEgressResolver::new(factory_core::egress::AddressScope::PrivateAllowed);
    let name = reqwest::dns::Name::from_str("127.0.0.1").expect("name");
    assert!(resolver.resolve(name).await.is_err());
    // test-support overrides pin exact host, production has none (above).
}

#[tokio::test]
async fn caps_and_deadline_bound_a_stalled_upstream() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
        .mount(&upstream)
        .await;
    let limits = GrantLimits {
        mcp: McpLimits {
            max_requests: 1,
            max_concurrent: 1,
            response_timeout: Duration::from_millis(500),
            ..McpLimits::default()
        },
        ..GrantLimits::default()
    };
    let (_p, _g, s) = start_mcp_with(&upstream, McpTransport::Http, limits);
    let call = || {
        socket_request(
            s.path(),
            "POST",
            "/mcp/github",
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
            &[],
        )
    };
    let (stalled, refused) = tokio::join!(call(), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        call().await
    });
    assert!(
        refused.1.contains("concurrent MCP requests"),
        "{}",
        refused.1
    );
    assert_eq!(stalled.0, StatusCode::GATEWAY_TIMEOUT, "{}", stalled.1);
    let (status, body) = call().await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(body.contains("MCP request limit"), "{body}");
}

#[tokio::test]
async fn slow_initialize_with_hanging_delete_still_passes_preflight() {
    // Issue #519: initialize answers after 8.5s and DELETE hangs; the
    // cleanup runs after the 10s probe, so the result is success, not
    // Retryable('timeout').
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "s1")
                .set_delay(Duration::from_millis(8500)),
        )
        .expect(1)
        .mount(&upstream)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
        .mount(&upstream)
        .await;
    let proxy = CredentialProxy::new().expect("proxy");
    proxy.register_mcp_test_override("127.0.0.1", 443, upstream.address().to_owned());
    let config = mcp_config(&upstream, McpTransport::Http);
    let cancel = tokio_util::sync::CancellationToken::new();
    crate::proxy::preflight_check_mcp_server(proxy.mcp_client(), &config, &cancel)
        .await
        .expect("preflight");
}

#[tokio::test]
async fn non_json_success_body_is_refused_not_relayed() {
    // Issue #516: a 200 text/plain body is neither JSON nor SSE and
    // must not be relayed raw.
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("plain secret text", "text/plain"))
        .mount(&upstream)
        .await;
    let (_p, _g, s) = start_mcp(&upstream, McpTransport::Http);
    let (status, body) = socket_request(
        s.path(),
        "POST",
        "/mcp/github",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(!body.contains("plain secret text"), "{body}");
}

#[tokio::test]
async fn dropped_server_request_is_answered_upstream() {
    // Issue #517: a server->client request in a JSON response is
    // dropped for the sandbox client but answered upstream with
    // -32601, so the server does not hang.
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"jsonrpc":"2.0","id":9,"method":"roots/list","params":{}}),
        ))
        .mount(&upstream)
        .await;
    let (_p, _g, s) = start_mcp(&upstream, McpTransport::Http);
    let (status, body) = socket_request(
        s.path(),
        "POST",
        "/mcp/github",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    let reqs = upstream.received_requests().await.expect("reqs");
    assert_eq!(reqs.len(), 2, "{reqs:?}");
    let answer: serde_json::Value = reqs[1].body_json().expect("json body");
    assert_eq!(answer["error"]["code"], -32601);
    assert_eq!(answer["id"], 9);
}

#[tokio::test]
async fn mixed_batch_answered_over_sse_keeps_local_denials() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n",
            "text/event-stream",
        ))
        .mount(&upstream)
        .await;
    let (_p, _g, s) = start_mcp(&upstream, McpTransport::Http);
    let (status, body) = socket_request(s.path(), "POST", "/mcp/github", r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"prompts/get"}]"#, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("-32601") && body.contains("\"id\":1"),
        "{body}"
    );
}
