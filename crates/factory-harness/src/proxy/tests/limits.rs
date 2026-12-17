use super::*;

#[tokio::test]
async fn connect_tunnel_only_to_allowlisted_egress() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // Fake egress endpoint: after the tunnel opens, answer one request.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("egress listener");
    let egress_port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi")
            .await
            .expect("write");
    });

    let upstream = MockServer::start().await;
    let (proxy, _guard) = start_proxy(&upstream).await;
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
    let guard = proxy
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
    let proxy_addr = proxy.base_url().trim_start_matches("http://").to_owned();

    // Sends one raw CONNECT and returns the proxy's first response chunk.
    async fn connect_attempt(proxy_addr: &str, target: &str, token: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(proxy_addr)
            .await
            .expect("connect proxy");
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

    // Denied host: refused before any upstream connection.
    let denied_text = connect_attempt(&proxy_addr, "example.com:443", guard.token()).await;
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
        let text = connect_attempt(&proxy_addr, &target, guard.token()).await;
        assert!(text.contains("403"), "SSRF target {target}: {text}");
    }

    // Allowlisted public host (test stand-in): tunnel opens, bytes flow.
    let mut tunnel = tokio::net::TcpStream::connect(&proxy_addr)
        .await
        .expect("connect proxy");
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
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let upstream = MockServer::start().await;
    let (proxy, guard) = start_proxy(&upstream).await;
    let proxy_addr = proxy.base_url().trim_start_matches("http://").to_owned();

    // Plain-HTTP forward-proxy form must be refused, not relayed to the
    // named host (nor reinterpreted as a provider route).
    let mut stream = tokio::net::TcpStream::connect(&proxy_addr)
        .await
        .expect("connect proxy");
    stream
        .write_all(
            format!(
                "GET http://example.com/openai/v1/responses HTTP/1.1\r\nhost: example.com\r\nauthorization: Bearer {}\r\ncontent-length: 0\r\n\r\n",
                guard.token()
            )
            .as_bytes(),
        )
        .await
        .expect("write request");
    let mut buf = Vec::new();
    stream.read_buf(&mut buf).await.expect("read");
    let text = String::from_utf8_lossy(&buf);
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
    let (_proxy, mut guard) = start_proxy(&upstream).await;
    let dir = tempfile::tempdir().expect("socket dir");
    let socket_path = dir.path().join("proxy.sock");
    guard.serve_task_socket(&socket_path).expect("serve socket");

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
    };
    let proxy = CredentialProxy::start(vec![config], "127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("proxy starts");
    let guard = proxy
        .mint(
            vec![Provider::OpenAi],
            Some("gpt-5.2".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits {
                max_requests: 1,
                max_concurrent: 8,
            },
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let client = reqwest::Client::new();
    let url = format!("{}/openai/v1/responses", proxy.base_url());
    let auth = format!("Bearer {}", guard.token());
    let first = client
        .post(&url)
        .header("authorization", &auth)
        .body(chat_body("gpt-5.2"))
        .send()
        .await
        .expect("first");
    assert_eq!(first.status(), StatusCode::OK);
    let _ = first.text().await;
    let second = client
        .post(&url)
        .header("authorization", &auth)
        .body(chat_body("gpt-5.2"))
        .send()
        .await
        .expect("second");
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(guard.usage_snapshot().requests, 2);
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
    };
    let proxy = CredentialProxy::start(vec![config], "127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("proxy starts");
    let guard = proxy
        .mint(
            vec![Provider::OpenAi],
            Some("gpt-5.2".to_owned()),
            CostUsd::from_usd_whole(5),
            Vec::new(),
            GrantLimits {
                max_requests: 16,
                max_concurrent: 1,
            },
            Duration::from_secs(60),
            "run/task".to_owned(),
        )
        .expect("mint");
    let token = guard.token().to_owned();
    let base = proxy.base_url();
    let fire = |n: u8| {
        let token = token.clone();
        let base = base.clone();
        tokio::spawn(async move {
            // Stagger slightly so both are in flight together.
            tokio::time::sleep(Duration::from_millis(u64::from(n) * 10)).await;
            reqwest::Client::new()
                .post(format!("{base}/openai/v1/responses"))
                .header("authorization", format!("Bearer {token}"))
                .body(chat_body("gpt-5.2"))
                .send()
                .await
                .expect("request")
                .status()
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
    let (proxy, guard) = start_proxy(&upstream).await;
    let client = reqwest::Client::new();
    let url = format!("{}/openai/v1/responses", proxy.base_url());
    let auth = format!("Bearer {}", guard.token());
    let first = client
        .post(&url)
        .header("authorization", &auth)
        .body(chat_body("gpt-5.2"))
        .send()
        .await
        .expect("first");
    assert_eq!(first.status(), StatusCode::OK);
    let _ = first.text().await.expect("drain body so cost is recorded");
    // Soft/post-hoc: the $6 reported cost vs the $5 grant budget only
    // blocks *subsequent* requests.
    assert_eq!(
        guard.usage_snapshot().reported_cost_usd,
        CostUsd::from_usd_whole(6)
    );
    let second = client
        .post(&url)
        .header("authorization", &auth)
        .body(chat_body("gpt-5.2"))
        .send()
        .await
        .expect("second");
    assert_eq!(second.status(), StatusCode::FORBIDDEN);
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
    let (proxy, guard) = start_proxy(&upstream).await;
    let token = guard.token().to_owned();
    let resp = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
        .post(format!("{}/openai/v1/responses", proxy.base_url()))
        .header("authorization", format!("Bearer {token}"))
        .header("cookie", "session=secret")
        .header("proxy-authorization", "Bearer sandbox-secret")
        .body(chat_body("gpt-5.2"))
        .send()
        .await
        .expect("request");
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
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
    let (proxy, guard) = start_proxy(&upstream).await;
    let token = guard.token().to_owned();
    let base = proxy.base_url();
    let pending = tokio::spawn(async move {
        reqwest::Client::new()
            .post(format!("{base}/openai/v1/responses"))
            .header("authorization", format!("Bearer {token}"))
            .body(chat_body("gpt-5.2"))
            .send()
            .await
            .expect("request")
            .status()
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
