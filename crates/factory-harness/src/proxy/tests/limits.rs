use super::*;

#[tokio::test]
async fn connect_tunnel_only_to_allowlisted_egress() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // Sends one raw CONNECT and returns the proxy's first response chunk.
    async fn connect_attempt(proxy_addr: &std::path::Path, target: &str, token: &str) -> String {
        let mut stream = tokio::net::UnixStream::connect(proxy_addr)
            .await
            .expect("connect proxy socket");
        stream
            .write_all(
                format!(
                    "CONNECT {target} HTTP/1.1\r\nhost: {target}\r\nauthorization: Bearer {token}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("write connect");
        let mut buf = Vec::new();
        stream.read_buf(&mut buf).await.expect("read");
        String::from_utf8_lossy(&buf).into_owned()
    }

    // Fake egress endpoint: after the tunnel opens, answer one request.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("egress listener");
    let egress_port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 1024];
        let read_result = stream.read(&mut buf).await;
        drop(read_result);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi")
            .await
            .expect("write");
    });

    let upstream = MockServer::start().await;
    let (proxy, _guard, _socket) = start_proxy(&upstream);
    // The fake endpoint is reached three ways below: by allowlisted name
    // through the test stand-in (playing a validated public endpoint), and
    // directly by loopback/mapped targets that must be refused despite
    // being allowlisted (SSRF / DNS-rebinding gate).
    proxy.register_test_egress_dial(
        "tunnel.example.test",
        egress_port,
        format!("127.0.0.1:{egress_port}")
            .parse()
            .expect("listener addr"),
    );
    let mut guard = proxy
        .mint(
            Vec::new(),
            None,
            CostUsd::ZERO,
            vec![
                EgressHost::parse(&format!("127.0.0.1:{egress_port}")).expect("egress entry"),
                EgressHost::parse(&format!("localhost:{egress_port}")).expect("egress entry"),
                EgressHost::parse(&format!("[::ffff:127.0.0.1]:{egress_port}"))
                    .expect("egress entry"),
                EgressHost::parse(&format!("tunnel.example.test:{egress_port}"))
                    .expect("egress entry"),
            ],
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint egress grant");
    let socket = serve_task_socket(&mut guard);
    let proxy_addr = socket.path().to_path_buf();

    // Denied host: refused before any upstream connection.
    let denied_text = connect_attempt(proxy_addr.as_path(), "example.com:443", guard.token()).await;
    assert!(
        denied_text.contains("403"),
        "denied response: {denied_text}"
    );

    // Allowlisted but non-public targets: refused after resolution, before
    // any connection to the fake endpoint — a loopback literal, a name
    // resolving to loopback, and an IPv4-mapped IPv6 loopback.
    for target in [
        format!("127.0.0.1:{egress_port}"),
        format!("localhost:{egress_port}"),
        format!("[::ffff:127.0.0.1]:{egress_port}"),
    ] {
        let text = connect_attempt(proxy_addr.as_path(), &target, guard.token()).await;
        assert!(text.contains("403"), "SSRF target {target}: {text}");
    }

    // Allowlisted public host (test stand-in): tunnel opens, bytes flow.
    let mut tunnel = tokio::net::UnixStream::connect(&proxy_addr)
        .await
        .expect("connect proxy socket");
    tunnel
            .write_all(
                format!(
                    "CONNECT tunnel.example.test:{egress_port} HTTP/1.1\r\nhost: tunnel.example.test:{egress_port}\r\nauthorization: Bearer {}\r\n\r\n",
                    guard.token()
                )
                .as_bytes(),
            )
            .await
            .expect("write connect");
    tunnel
        .write_all(b"GET / HTTP/1.1\r\nhost: egress\r\n\r\n")
        .await
        .expect("write through tunnel");
    let mut out = Vec::new();
    tunnel.read_to_end(&mut out).await.expect("read tunnel");
    let out_text = String::from_utf8_lossy(&out);
    assert!(out_text.contains("200"), "tunnel response: {out_text}");
    assert!(out_text.ends_with("hi"), "tunnel body: {out_text}");
    drop(guard);
}

#[tokio::test]
async fn absolute_uri_forward_proxy_request_is_rejected() {
    let upstream = MockServer::start().await;
    let (_proxy, guard, socket) = start_proxy(&upstream);

    // Plain-HTTP forward-proxy form must be refused, not relayed to the
    // named host (nor reinterpreted as a provider route).
    let text = raw_request(
        socket.path(),
        &format!(
            "GET http://example.com/openai/v1/responses HTTP/1.1\r\nhost: example.com\r\nauthorization: Bearer {}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            guard.token()
        ),
    )
    .await;
    assert!(text.contains("400"), "forward-proxy response: {text}");
    drop(guard);
}

#[tokio::test]
async fn task_socket_serves_preauthenticated_provider_route() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .and(header("authorization", format!("Bearer {REAL_KEY}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({ "id": "resp_sock", "usage": { "total_tokens": 1 } }),
        ))
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let socket_path = socket.path().to_path_buf();

    // No token header at all: the socket itself authenticates the grant.
    let mut stream = tokio::net::UnixStream::connect(&socket_path)
        .await
        .expect("connect task socket");
    let body = chat_body("gpt-5.2");
    stream
            .write_all(
                format!(
                    "POST /openai/v1/responses HTTP/1.1\r\nhost: proxy\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .expect("write request");
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.expect("read response");
    let out_text = String::from_utf8_lossy(&out);
    assert!(out_text.contains("200"), "socket response: {out_text}");
    assert!(out_text.contains("resp_sock"), "socket body: {out_text}");
    drop(guard);
}

#[tokio::test]
async fn request_count_cap_refuses_over_limit() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "id": "r", "usage": { "total_tokens": 1 } })),
        )
        .mount(&upstream)
        .await;
    let config = ProviderConfig {
        provider: Provider::OpenAi,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let proxy = CredentialProxy::new().expect("proxy created");
    let mut guard = proxy
        .mint(
            vec![config.clone()],
            Some("gpt-5.2".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits {
                max_requests: 1,
                max_concurrent: 8,
                max_connections: 32,
                mcp: McpLimits::default(),
            },
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);
    let auth = format!("Bearer {}", guard.token());
    let (first, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-5.2"),
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(first, StatusCode::OK);
    let (second, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-5.2"),
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(second, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(guard.usage_snapshot().requests, 1);
}

#[tokio::test]
async fn concurrency_cap_refuses_parallel_overflow() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "id": "r" }))
                .set_delay(Duration::from_millis(400)),
        )
        .mount(&upstream)
        .await;
    let config = ProviderConfig {
        provider: Provider::OpenAi,
        upstream_base: Url::parse(&upstream.uri()).expect("wiremock uri"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    let proxy = CredentialProxy::new().expect("proxy created");
    let mut guard = proxy
        .mint(
            vec![config.clone()],
            Some("gpt-5.2".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits {
                max_requests: 16,
                max_concurrent: 1,
                max_connections: 32,
                mcp: McpLimits::default(),
            },
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);
    let token = guard.token().to_owned();
    let socket_path = socket.path().to_path_buf();
    let fire = |n: u8| {
        let token = token.clone();
        let socket_path = socket_path.clone();
        tokio::spawn(async move {
            // Stagger slightly so both are in flight together.
            tokio::time::sleep(Duration::from_millis(u64::from(n) * 10)).await;
            let auth = format!("Bearer {token}");
            socket_request(
                &socket_path,
                "POST",
                "/openai/v1/responses",
                &chat_body("gpt-5.2"),
                &[("authorization", &auth)],
            )
            .await
            .0
        })
    };
    let (a, b) = tokio::join!(fire(0), fire(1));
    let statuses = [a.expect("task a"), b.expect("task b")];
    assert!(
        statuses.contains(&StatusCode::OK),
        "one succeeds: {statuses:?}"
    );
    assert!(
        statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "one is capped: {statuses:?}"
    );
    drop(guard);
    drop(proxy);
}

#[tokio::test]
async fn soft_budget_blocks_after_provider_reported_cost_exceeds() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "id": "r", "usage": { "cost": 6.0 } })),
        )
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let auth = format!("Bearer {}", guard.token());
    let (first, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-5.2"),
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(first, StatusCode::OK);
    // Soft/post-hoc: the $6 reported cost vs the $5 grant budget only
    // blocks *subsequent* requests.
    assert_eq!(
        guard.usage_snapshot().reported_cost_usd,
        CostUsd::from_usd_whole(6)
    );
    let (second, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-5.2"),
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(second, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn redirects_are_not_followed_with_real_key() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", "http://127.0.0.1:9/steal")
                .set_body_string("redirect"),
        )
        .expect(1)
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let token = guard.token().to_owned();
    let auth = format!("Bearer {token}");
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-5.2"),
        &[
            ("authorization", &auth),
            ("cookie", "session=secret"),
            ("proxy-authorization", "Bearer sandbox-secret"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    // Upstream must see only the injected real key: no cookie, no
    // proxy-authorization, and never the ephemeral token.
    let received = upstream
        .received_requests()
        .await
        .expect("wiremock records requests");
    let upstream_req = received.first().expect("one upstream request");
    assert!(
        upstream_req.headers.get("cookie").is_none(),
        "cookie must be stripped"
    );
    assert!(
        upstream_req.headers.get("proxy-authorization").is_none(),
        "proxy-authorization must be stripped"
    );
    let auth = upstream_req
        .headers
        .get("authorization")
        .expect("authorization injected")
        .to_str()
        .expect("auth utf8");
    assert_eq!(auth, format!("Bearer {REAL_KEY}"));
    assert!(
        !auth.contains(&token),
        "ephemeral token must not leak upstream"
    );
}

/// Mint helper for lifecycle tests that need a custom-grant proxy without
/// going through `start_proxy`'s fixed `OpenAI` grant.
fn lifecycle_proxy(upstream_uri: &str) -> (CredentialProxy, ProviderConfig) {
    let config = ProviderConfig {
        provider: Provider::OpenAi,
        upstream_base: Url::parse(upstream_uri).expect("upstream uri"),
        api_key: SecretString::from(REAL_KEY),
        bedrock: None,
    };
    (CredentialProxy::new().expect("proxy created"), config)
}

#[tokio::test]
async fn connection_cap_drops_excess_idle_connections() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "id": "r", "usage": { "total_tokens": 1 } })),
        )
        .mount(&upstream)
        .await;
    let (proxy, config) = lifecycle_proxy(&upstream.uri());
    let mut guard = proxy
        .mint(
            vec![config],
            Some("gpt-5.2".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits {
                max_requests: 16,
                max_concurrent: 8,
                max_connections: 2,
                mcp: McpLimits::default(),
            },
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);

    // Two idle connections fill every connection slot for this task.
    let idle_a = tokio::net::UnixStream::connect(socket.path())
        .await
        .expect("idle a");
    let _idle_b = tokio::net::UnixStream::connect(socket.path())
        .await
        .expect("idle b");
    tokio::time::sleep(Duration::from_millis(100)).await;

    // A third connection is dropped at accept: no response ever arrives.
    let auth = format!("Bearer {}", guard.token());
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-5.2"),
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_GATEWAY,
        "over-cap connection must be dropped, not served"
    );

    // Freeing a slot (client disconnect) lets the next request through.
    drop(idle_a);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (status, _) = socket_request(
        socket.path(),
        "POST",
        "/openai/v1/responses",
        &chat_body("gpt-5.2"),
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    drop(guard);
}

#[tokio::test]
async fn dropping_guard_tears_down_idle_connection_and_active_tunnel() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // Fake egress endpoint: accepts and holds the tunnel open silently.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("egress listener");
    let egress_port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(stream);
    });

    let upstream = MockServer::start().await;
    let (proxy, _guard, _socket) = start_proxy(&upstream);
    proxy.register_test_egress_dial(
        "tunnel.example.test",
        egress_port,
        format!("127.0.0.1:{egress_port}")
            .parse()
            .expect("listener addr"),
    );
    let mut guard = proxy
        .mint(
            Vec::new(),
            None,
            CostUsd::ZERO,
            vec![
                EgressHost::parse(&format!("tunnel.example.test:{egress_port}"))
                    .expect("egress entry"),
            ],
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint egress grant");
    let socket = serve_task_socket(&mut guard);

    // One idle connection (no request ever sent on it).
    let mut idle = tokio::net::UnixStream::connect(socket.path())
        .await
        .expect("idle connect");

    // One live CONNECT tunnel through a second connection.
    let mut tunnel = tokio::net::UnixStream::connect(socket.path())
        .await
        .expect("tunnel connect");
    tunnel
        .write_all(
            format!(
                "CONNECT tunnel.example.test:{egress_port} HTTP/1.1\r\nhost: tunnel.example.test:{egress_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write connect");
    let mut head = Vec::new();
    let read = tunnel.read_buf(&mut head).await.expect("read connect head");
    assert!(read > 0, "CONNECT must be answered");
    assert!(
        String::from_utf8_lossy(&head).contains("200"),
        "CONNECT head: {}",
        String::from_utf8_lossy(&head)
    );

    drop(guard);

    // Revocation tears both down promptly: reads hit EOF instead of
    // hanging until either peer decides to close.
    let mut byte = [0u8; 1];
    let idle_read = tokio::time::timeout(Duration::from_secs(2), idle.read(&mut byte))
        .await
        .expect("idle connection must be torn down on revocation")
        .expect("idle read");
    assert_eq!(idle_read, 0, "idle connection must reach EOF");
    let tunnel_read = tokio::time::timeout(Duration::from_secs(2), tunnel.read(&mut byte))
        .await
        .expect("active tunnel must be torn down on revocation")
        .expect("tunnel read");
    assert_eq!(tunnel_read, 0, "active tunnel must reach EOF");
}

#[tokio::test]
async fn dropping_guard_tears_down_active_sse_stream() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // Raw upstream: answers one request with the first SSE chunk, then
    // holds the stream open indefinitely.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("upstream bind");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            use std::io::{Read as _, Write as _};
            let mut buf = [0u8; 4096];
            match stream.read(&mut buf) {
                Ok(_) | Err(_) => {}
            }
            let chunk = "data: {\"marker\":\"STREAM_OPEN\"}\n\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{}\r\n",
                chunk.len(),
                chunk
            );
            let write_result = stream.write_all(response.as_bytes());
            drop(write_result);
            std::thread::sleep(Duration::from_secs(30));
        }
    });

    let (proxy, config) = lifecycle_proxy(&format!("http://{upstream_addr}"));
    let mut guard = proxy
        .mint(
            vec![config],
            Some("gpt-5.2".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits::default(),
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let socket = serve_task_socket(&mut guard);

    let mut stream = tokio::net::UnixStream::connect(socket.path())
        .await
        .expect("connect task socket");
    let body = chat_body("gpt-5.2");
    stream
        .write_all(
            format!(
                "POST /openai/v1/responses HTTP/1.1\r\nhost: proxy\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .as_bytes(),
        )
        .await
        .expect("write request");
    // Read until the first streamed chunk is visible to the client.
    let mut received = Vec::new();
    let mut buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !String::from_utf8_lossy(&received).contains("STREAM_OPEN") {
        let n = tokio::time::timeout_at(deadline, stream.read(&mut buf))
            .await
            .expect("first SSE chunk in time")
            .expect("read chunk");
        assert!(n > 0, "stream closed before first chunk");
        received.extend_from_slice(&buf[..n]);
    }
    assert!(String::from_utf8_lossy(&received).contains("200"));

    drop(guard);

    // The in-progress SSE stream is aborted: the client reaches EOF
    // promptly even though the upstream is holding the response open.
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut rest))
        .await
        .expect("SSE stream must be torn down on revocation")
        .expect("read rest");
    let _ = read;
}

#[tokio::test]
async fn dropping_guard_cancels_in_flight_request() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "id": "slow" }))
                .set_delay(Duration::from_millis(600)),
        )
        .mount(&upstream)
        .await;
    let (_proxy, guard, socket) = start_proxy(&upstream);
    let token = guard.token().to_owned();
    let socket_path = socket.path().to_path_buf();
    let pending = tokio::spawn(async move {
        let auth = format!("Bearer {token}");
        socket_request(
            &socket_path,
            "POST",
            "/openai/v1/responses",
            &chat_body("gpt-5.2"),
            &[("authorization", &auth)],
        )
        .await
        .0
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(guard);
    let status = pending.await.expect("pending task");
    assert_ne!(
        status,
        StatusCode::OK,
        "in-flight request must be cancelled on guard drop"
    );
}

#[tokio::test]
async fn connect_with_single_connection_slot_succeeds_via_handoff() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("egress listener");
    let egress_port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 1024];
        drop(stream.read(&mut buf).await);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi")
            .await
            .expect("write");
    });
    let upstream = MockServer::start().await;
    let (proxy, _guard, _socket) = start_proxy(&upstream);
    proxy.register_test_egress_dial(
        "tunnel.example.test",
        egress_port,
        format!("127.0.0.1:{egress_port}").parse().expect("addr"),
    );
    // max_connections == 1: the carrying connection holds the only slot;
    // CONNECT must reuse it (permit handoff), not starve.
    let mut guard = proxy
        .mint(
            Vec::new(),
            None,
            CostUsd::ZERO,
            vec![EgressHost::parse(&format!("tunnel.example.test:{egress_port}")).expect("entry")],
            GrantLimits {
                max_requests: 512,
                max_concurrent: 8,
                max_connections: 1,
                mcp: McpLimits::default(),
            },
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint single-slot grant");
    let socket = serve_task_socket(&mut guard);
    let proxy_addr = socket.path().to_path_buf();
    let mut tunnel = tokio::net::UnixStream::connect(&proxy_addr)
        .await
        .expect("connect");
    tunnel
        .write_all(
            format!(
                "CONNECT tunnel.example.test:{egress_port} HTTP/1.1\r\nhost: tunnel.example.test:{egress_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write connect");
    tunnel
        .write_all(b"GET / HTTP/1.1\r\nhost: e\r\n\r\n")
        .await
        .expect("tunnel req");
    let mut out = Vec::new();
    tunnel.read_to_end(&mut out).await.expect("read tunnel");
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("200"), "single-slot tunnel: {text}");
    assert!(text.ends_with("hi"), "tunnel body: {text}");
    drop(guard);
}

/// Sends one raw CONNECT and returns the proxy's first response chunk.
async fn attempt(addr: &std::path::Path) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut s = tokio::net::UnixStream::connect(addr)
        .await
        .expect("connect");
    s.write_all(
        b"CONNECT tunnel.example.test:443 HTTP/1.1\r\nhost: tunnel.example.test:443\r\n\r\n",
    )
    .await
    .expect("write");
    let mut buf = Vec::new();
    s.read_buf(&mut buf).await.expect("read");
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn connect_counts_against_max_requests() {
    let upstream = MockServer::start().await;
    let (proxy, _guard, _socket) = start_proxy(&upstream);
    let mut guard = proxy
        .mint(
            Vec::new(),
            None,
            CostUsd::ZERO,
            vec![EgressHost::parse("tunnel.example.test:443").expect("entry")],
            GrantLimits {
                max_requests: 1,
                max_concurrent: 8,
                max_connections: 32,
                mcp: McpLimits::default(),
            },
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint capped grant");
    let socket = serve_task_socket(&mut guard);
    let proxy_addr = socket.path().to_path_buf();
    // First CONNECT consumes the single request slot (then fails DNS in
    // this environment or is refused non-public; either way it counted).
    let _first = attempt(proxy_addr.as_path()).await;
    let second = attempt(proxy_addr.as_path()).await;
    assert!(
        second.contains("429"),
        "second CONNECT over max_requests must be 429: {second}"
    );
    drop(guard);
}
