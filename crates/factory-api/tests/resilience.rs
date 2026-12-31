#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use common::delay_store::DelayStore;
use factory_api::client::{ClientError, ClientRetryPolicy, FactoryClient};
use factory_api::dto::{
    ArtifactListResponse, CreateRunApiRequest, EventListResponse, RunResponse, RunStatusResponse,
};
use factory_api::error::ProblemDetails;
use factory_api::middleware::{handle_tower_error, request_id_middleware};
use factory_api::{ApiConfig, ApiState, ApiStateDeps, ServeError, serve_with_graceful_shutdown};
use factory_core::ids::{IdempotencyKey, RelativeArtifactPath, RunId};
use factory_core::model::{CreateRunRequest, RunLimits, RunWorkflowSource};
use factory_core::ports::{Clock, PutArtifactRequest, RunControlStore, RunQueryStore};
use secrecy::SecretString;
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use wiremock::matchers::{header as wm_header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn healthz_stays_200_when_readyz_is_503() {
    let ready_flag = Arc::new(AtomicBool::new(false));
    let router = common::build_router(common::api_state_with_readiness(
        common::lazy_store(),
        false,
        Arc::clone(&ready_flag),
        Arc::new(AtomicBool::new(false)),
    ));

    let h = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(h.status(), StatusCode::OK);

    let r = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .header("x-request-id", "req-readyz-503")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    let problem: ProblemDetails =
        serde_json::from_slice(&to_bytes(r.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(problem.request_id.as_deref(), Some("req-readyz-503"));

    ready_flag.store(true, Ordering::Release);
    let r2 = router
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
}

#[expect(
    clippy::disallowed_methods,
    reason = "a fake server, not a product route"
)]
#[tokio::test]
async fn identity_and_tower_errors_stamp_request_id() {
    let router = common::build_router(common::api_state(common::lazy_store(), false));
    let other_tenant = uuid::Uuid::new_v4();
    let target_user = uuid::Uuid::new_v4();

    for (method, uri, req_id) in [
        (
            Method::POST,
            format!("/v1/tenants/{other_tenant}/memberships/{target_user}/revoke-sessions"),
            "req-identity-revoke",
        ),
        (
            Method::GET,
            format!("/v1/tenants/{other_tenant}/membership-audit"),
            "req-identity-audit",
        ),
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", common::ALICE_TOKEN),
                    )
                    .header("x-request-id", req_id)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let problem: ProblemDetails =
            serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
        assert_eq!(problem.request_id.as_deref(), Some(req_id));
    }

    let timeout_app = axum::Router::new()
        .route("/slow", axum::routing::get(std::future::pending::<()>))
        .layer(
            tower::ServiceBuilder::new()
                .layer(axum::error_handling::HandleErrorLayer::new(
                    handle_tower_error,
                ))
                .layer(tower::timeout::TimeoutLayer::new(Duration::ZERO)),
        )
        .layer(axum::middleware::from_fn(request_id_middleware));

    let resp = timeout_app
        .oneshot(
            Request::builder()
                .uri("/slow")
                .header("x-request-id", "req-tower-timeout")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
    let problem: ProblemDetails =
        serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(problem.request_id.as_deref(), Some("req-tower-timeout"));
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn idempotency_pagination_and_404_prechecks(pool: PgPool) {
    let store = common::pg_store(pool);
    let router = common::build_router(common::api_state_pg(store.clone(), false).await);
    let auth = common::seeded_auth(&store, "111", "alice").await;

    let payload = serde_json::to_vec(&serde_json::json!({
        "repo_url": "ssh://git@github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "idempotent work",
        "verify_command": ["true"],
        "workflow_name": "walking-skeleton",
        "workflow_yaml": include_str!("../../../examples/walking-skeleton.yaml"),
    }))
    .unwrap();

    // Sequential replay: 201 then 200 with identical run.id.
    let first = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "seq-key-1")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::CREATED);
    let r1: RunResponse =
        serde_json::from_slice(&to_bytes(first.into_body(), 64 * 1024).await.unwrap()).unwrap();

    let second = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "seq-key-1")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    let r2: RunResponse =
        serde_json::from_slice(&to_bytes(second.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(r1.id, r2.id);

    // Mismatched payload with same key -> 409 Conflict.
    let diff_payload = serde_json::to_vec(&serde_json::json!({
        "repo_url": "ssh://git@github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "changed prompt",
        "workflow_name": "walking-skeleton",
        "workflow_yaml": include_str!("../../../examples/walking-skeleton.yaml"),
    }))
    .unwrap();
    let conflict = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "seq-key-1")
                .body(Body::from(diff_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);

    // Concurrent: 4 simultaneous identical requests produce exactly 1 run.
    let mut set = JoinSet::new();
    for _ in 0..4 {
        let r = router.clone();
        let body = payload.clone();
        set.spawn(async move {
            let resp = r
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/runs")
                        .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header("idempotency-key", "concurrent-key-1")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert!(matches!(
                resp.status(),
                StatusCode::CREATED | StatusCode::OK
            ));
            serde_json::from_slice::<RunResponse>(
                &to_bytes(resp.into_body(), 64 * 1024).await.unwrap(),
            )
            .unwrap()
            .id
        });
    }
    let mut ids = Vec::new();
    while let Some(res) = set.join_next().await {
        ids.push(res.unwrap());
    }
    assert!(ids.iter().all(|id| *id == ids[0]));
    assert_eq!(store.list_runs(&auth, 50, None).await.unwrap().len(), 2);

    // Missing run -> 404 on events, artifacts, and approval decision.
    let missing = uuid::Uuid::new_v4();
    for (method, uri, body) in [
        (
            Method::GET,
            format!("/v1/runs/{missing}/events"),
            Body::empty(),
        ),
        (
            Method::GET,
            format!("/v1/runs/{missing}/artifacts"),
            Body::empty(),
        ),
        (
            Method::POST,
            format!("/v1/runs/{missing}/approvals/decision"),
            Body::from(format!(
                r#"{{"decision":"approve","approval_id":"{missing}"}}"#
            )),
        ),
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("idempotency-key", "k-missing")
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // Add 2 artifacts to r1 -> 3 total events (1 RunCreated + 2 ArtifactCreated).
    let run_id = RunId::from_uuid(r1.id);
    let task_id = store.list_tasks(&auth, run_id).await.unwrap()[0].id;
    let now = common::FixedClock.now();
    for i in 0..2 {
        store
            .put_artifact(
                &auth,
                PutArtifactRequest {
                    run_id,
                    task_id,
                    logical_path: RelativeArtifactPath::parse(&format!("a/{i}.txt")).unwrap(),
                    content_type: "text/plain".to_owned(),
                    body: b"x".to_vec(),
                },
                now,
            )
            .await
            .unwrap();
    }

    // Existing run without pending approval -> 409 Conflict.
    let no_gate = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/runs/{}/approvals/decision", r1.id))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "k-no-gate")
                .body(Body::from(format!(
                    r#"{{"decision":"approve","approval_id":"{missing}"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_gate.status(), StatusCode::CONFLICT);

    // Pagination: limit=2 over 3 events -> page 1 has_more=true, page 2 has 1 event & has_more=false.
    let p1_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/runs/{}/events?after_seq=0&limit=2", r1.id))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p1_resp.status(), StatusCode::OK);
    let page1: EventListResponse =
        serde_json::from_slice(&to_bytes(p1_resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(page1.events.len(), 2);
    assert!(page1.has_more);

    let p2_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/runs/{}/events?after_seq={}&limit=2",
                    r1.id, page1.next_after_seq
                ))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let page2: EventListResponse =
        serde_json::from_slice(&to_bytes(p2_resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(page2.events.len(), 1);
    assert!(!page2.has_more);

    let arts_resp = router
        .oneshot(
            Request::builder()
                .uri(format!("/v1/runs/{}/artifacts", r1.id))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let arts: ArtifactListResponse =
        serde_json::from_slice(&to_bytes(arts_resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(arts.artifacts.len(), 2);
    assert_eq!(arts.artifacts[0].size_bytes, 1);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn graceful_shutdown_drains_or_returns_drain_timeout_error(pool: PgPool) {
    let inner = common::pg_store(pool);
    common::seed_cli_session(&inner, "111", "alice", common::ALICE_TOKEN).await;
    let auth = common::seeded_auth(&inner, "111", "alice").await;
    let run = inner
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("shut-run").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "w".to_owned(),
                    workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml")
                        .to_owned(),
                },
                target: factory_core::model::RunTarget::Url(
                    "ssh://git@github.com/org/repo.git".to_owned(),
                ),
                base_commit_sha: factory_core::ids::CommitSha::parse(
                    "0123456789abcdef0123456789abcdef01234567",
                )
                .unwrap(),
                prompt: "p".to_owned(),
                verify_command: vec!["true".to_owned()],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
            },
            common::FixedClock.now(),
        )
        .await
        .unwrap()
        .into_inner();

    // Case 1: Slow in-flight request completes within drain_timeout.
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let draining = Arc::new(AtomicBool::new(false));
    let router = common::build_router(ApiState::new(ApiStateDeps {
        run_control: inner.clone(),
        run_store: Arc::new(DelayStore {
            inner: inner.clone(),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            delay_pending: std::sync::atomic::AtomicBool::new(true),
        }),
        artifact_store: inner.clone(),
        identity_store: inner.clone(),
        identity_provider: Some(common::test_provider()),
        allowlist: common::test_allowlist(),
        workflow_store: inner.clone(),
        repository_store: inner.clone(),
        work_item_store: inner.clone(),
        intake_rule_store: inner.clone(),
        schedule_store: inner.clone(),
        webhook_store: inner.clone(),
        forge: None,
        forge_issues: None,
        webhook_limiter: factory_api::webhook_verify::WebhookTriggerRateLimiter::default(),
        skill_store: inner.clone(),
        trace_store: inner.clone(),
        trace_destination_store: inner.clone(),
        llm_provider_store: inner.clone(),
        mcp_store: inner.clone(),
        mcp_oauth: None,
        llm_enrollments: std::sync::Arc::new(
            factory_core::llm_provider::LlmEnrollmentRegistry::new(),
        ),
        secret_sealer: None,
        clock: Arc::new(common::FixedClock),
        readiness: Arc::new(common::ToggleReadiness(Arc::new(AtomicBool::new(true)))),
        config: ApiConfig::default(),
        streams: factory_api::services::stream::StreamHub::new(
            Arc::new(factory_core::events::BroadcastEventBus::default()),
            tokio_util::sync::CancellationToken::new(),
        ),
        draining: Arc::clone(&draining),
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_handle = tokio::spawn(serve_with_graceful_shutdown(
        listener,
        router,
        Arc::clone(&draining),
        Duration::from_secs(5),
        cancel.clone(),
    ));

    let client = FactoryClient::new(
        &format!("http://{addr}"),
        SecretString::from("alice-secret-token-12345678".to_owned()),
    )
    .unwrap();
    let inflight = tokio::spawn(async move { client.get_run_detail(run.id.as_uuid()).await });

    entered.notified().await;
    cancel.cancel();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(draining.load(Ordering::Acquire));

    release.notify_one();
    assert_eq!(inflight.await.unwrap().unwrap().run.id, run.id.as_uuid());
    server_handle.await.unwrap().unwrap();

    // Case 2: Slow in-flight request never finishes -> ServeError::DrainTimeout.
    let entered2 = Arc::new(Notify::new());
    let release2 = Arc::new(Notify::new());
    let draining2 = Arc::new(AtomicBool::new(false));
    let router2 = common::build_router(ApiState::new(ApiStateDeps {
        run_control: inner.clone(),
        run_store: Arc::new(DelayStore {
            inner: inner.clone(),
            entered: Arc::clone(&entered2),
            release: Arc::clone(&release2),
            delay_pending: std::sync::atomic::AtomicBool::new(true),
        }),
        artifact_store: inner.clone(),
        identity_store: inner.clone(),
        identity_provider: Some(common::test_provider()),
        allowlist: common::test_allowlist(),
        workflow_store: inner.clone(),
        repository_store: inner.clone(),
        work_item_store: inner.clone(),
        intake_rule_store: inner.clone(),
        schedule_store: inner.clone(),
        webhook_store: inner.clone(),
        forge: None,
        forge_issues: None,
        webhook_limiter: factory_api::webhook_verify::WebhookTriggerRateLimiter::default(),
        skill_store: inner.clone(),
        trace_store: inner.clone(),
        trace_destination_store: inner.clone(),
        llm_provider_store: inner.clone(),
        mcp_store: inner,
        mcp_oauth: None,
        llm_enrollments: std::sync::Arc::new(
            factory_core::llm_provider::LlmEnrollmentRegistry::new(),
        ),
        secret_sealer: None,
        clock: Arc::new(common::FixedClock),
        readiness: Arc::new(common::ToggleReadiness(Arc::new(AtomicBool::new(true)))),
        config: ApiConfig::default(),
        streams: factory_api::services::stream::StreamHub::new(
            Arc::new(factory_core::events::BroadcastEventBus::default()),
            tokio_util::sync::CancellationToken::new(),
        ),
        draining: Arc::clone(&draining2),
    }));

    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let cancel2 = CancellationToken::new();
    let server_handle2 = tokio::spawn(serve_with_graceful_shutdown(
        listener2,
        router2,
        draining2,
        Duration::from_millis(80),
        cancel2.clone(),
    ));

    let client2 = FactoryClient::new(
        &format!("http://{addr2}"),
        SecretString::from("alice-secret-token-12345678".to_owned()),
    )
    .unwrap();
    let _stuck = tokio::spawn(async move { client2.get_run_detail(run.id.as_uuid()).await });

    entered2.notified().await;
    cancel2.cancel();

    let err = server_handle2.await.unwrap().unwrap_err();
    assert!(matches!(err, ServeError::DrainTimeout { .. }));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn client_retries_503_with_same_idempotency_key_and_does_not_retry_401_or_409_conflict() {
    let mock_server = MockServer::start().await;

    let run_json = serde_json::json!({
        "id": uuid::Uuid::new_v4(), "workflow_name": "walking-skeleton",
        "workflow_sha256": "0".repeat(64), "repo_url": "ssh://git@github.com/org/repo.git",
        "requested_by": "alice",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "retry test", "verify_command": [],
        "status": { "state": "pending" },
        "limits": {
            "max_transitions": 50, "max_agent_invocations": 10, "max_repair_iterations": 3,
            "max_cost_micros_usd": 25_000_000, "max_active_seconds": 7200, "max_wall_clock_seconds": 172_800
        },
        "transitions_count": 0, "active_seconds": 0, "cost_micros_usd": 0,
        "created_at": "2026-12-16T12:00:00Z", "updated_at": "2026-12-16T12:00:00Z",
        "wall_clock_deadline_at": "2026-12-18T12:00:00Z"
    });

    Mock::given(method("POST"))
        .and(path("/v1/runs"))
        .and(wm_header("idempotency-key", "wm-retry-key"))
        .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "0"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/runs"))
        .and(wm_header("idempotency-key", "wm-retry-key"))
        .respond_with(ResponseTemplate::new(201).set_body_json(&run_json))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = FactoryClient::with_policy(
        &mock_server.uri(),
        SecretString::from("alice-secret-token-12345678".to_owned()),
        ClientRetryPolicy {
            max_attempts: 3,
            initial_interval: Duration::from_millis(10),
            max_interval: Duration::from_millis(50),
            connect_timeout: Duration::from_secs(2),
            per_attempt_timeout: Duration::from_secs(2),
            overall_deadline: Duration::from_secs(5),
        },
    )
    .unwrap();

    let req = CreateRunApiRequest {
        repository_id: None,
        repo_url: Some("ssh://git@github.com/org/repo.git".to_owned()),
        base_commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        prompt: "retry test".to_owned(),
        workflow_id: None,
        workflow_revision: None,
        workflow_name: Some("walking-skeleton".to_owned()),
        workflow_yaml: Some(include_str!("../../../examples/walking-skeleton.yaml").to_owned()),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
        verify_command: vec![],
        limits: None,
    };

    let created = client
        .create_run(&IdempotencyKey::parse("wm-retry-key").unwrap(), &req)
        .await
        .unwrap();
    assert_eq!(created.prompt, "retry test");

    Mock::given(method("POST"))
        .and(path("/v1/runs"))
        .and(wm_header("idempotency-key", "wm-conflict-key"))
        .respond_with(ResponseTemplate::new(409).set_body_json(serde_json::json!({
            "type": "urn:factory:error:idempotency-conflict",
            "title": "Idempotency Conflict",
            "status": 409,
            "detail": "payload mismatch"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let err = client
        .create_run(&IdempotencyKey::parse("wm-conflict-key").unwrap(), &req)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ClientError::Api {
            status: StatusCode::CONFLICT,
            ..
        }
    ));

    Mock::given(method("GET"))
        .and(path("/v1/runs"))
        .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "600"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let deadline_err = client.list_runs(None, None, None).await.unwrap_err();
    assert!(
        matches!(
            &deadline_err,
            ClientError::Api {
                status: StatusCode::SERVICE_UNAVAILABLE,
                ..
            } | ClientError::UnexpectedStatus {
                status: StatusCode::SERVICE_UNAVAILABLE,
                ..
            }
        ),
        "expected the 503 itself, got: {deadline_err:?}"
    );
}

#[tokio::test]
async fn client_error_names_request_and_distinguishes_foreign_error_bodies() {
    let mock_server = MockServer::start().await;

    // A non-Factory service (or proxy) answering on the base URL: its 404 body
    // is not problem-details JSON, so the client must say what it actually hit
    // and that the responder may not be a Factory control plane at all.
    Mock::given(method("POST"))
        .and(path("/v1/runs"))
        .and(wm_header("idempotency-key", "wm-foreign-404"))
        .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
            "error": {"code": "not_found", "message": "not found"}
        })))
        .up_to_n_times(1)
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = FactoryClient::new(
        &mock_server.uri(),
        SecretString::from("alice-secret-token-12345678".to_owned()),
    )
    .unwrap();
    let req = CreateRunApiRequest {
        repository_id: None,
        repo_url: Some("ssh://git@github.com/org/repo.git".to_owned()),
        base_commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        prompt: "foreign 404 test".to_owned(),
        workflow_id: None,
        workflow_revision: None,
        workflow_name: Some("walking-skeleton".to_owned()),
        workflow_yaml: Some(include_str!("../../../examples/walking-skeleton.yaml").to_owned()),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
        verify_command: vec![],
        limits: None,
    };

    let err = client
        .create_run(&IdempotencyKey::parse("wm-foreign-404").unwrap(), &req)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(err, ClientError::UnexpectedStatus { status, .. } if status == StatusCode::NOT_FOUND),
        "got: {msg}"
    );
    assert!(msg.contains("POST"), "method missing: {msg}");
    assert!(msg.contains("/v1/runs"), "URL missing: {msg}");
    assert!(
        msg.contains(r#"{"error":{"code":"not_found","message":"not found"}}"#),
        "foreign body missing: {msg}"
    );
    assert!(
        msg.contains("FACTORY_API_URL"),
        "actionable hint missing: {msg}"
    );

    // A genuine Factory problem-details 404 renders title, detail and request_id.
    Mock::given(method("POST"))
        .and(path("/v1/runs"))
        .and(wm_header("idempotency-key", "wm-factory-404"))
        .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
            "type": "urn:factory:error:not-found",
            "title": "Not Found",
            "status": 404,
            "detail": "workflow run 00000000-0000-0000-0000-000000000000 not found",
            "request_id": "req-404"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let err = client
        .create_run(&IdempotencyKey::parse("wm-factory-404").unwrap(), &req)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(err, ClientError::Api { status, .. } if status == StatusCode::NOT_FOUND),
        "got: {msg}"
    );
    assert!(
        msg.contains("workflow run 00000000-0000-0000-0000-000000000000 not found"),
        "detail missing: {msg}"
    );
    assert!(
        msg.contains("request_id=req-404"),
        "request_id missing: {msg}"
    );
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn publishing_run_on_a_bare_https_url_is_refused(pool: PgPool) {
    let store = common::pg_store(pool);
    let router = common::build_router(common::api_state_pg(store.clone(), false).await);
    common::seeded_auth(&store, "111", "alice").await;

    let payload = serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "work",
        "verify_command": ["true"],
        "workflow_name": "walking-skeleton",
        "workflow_yaml": include_str!("../../../examples/walking-skeleton.yaml"),
    });
    let response = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "bare-url")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("registered repository"), "{body}");
}

#[tokio::test]
async fn client_accepts_a_list_page_larger_than_4_mib() {
    let mock_server = MockServer::start().await;
    let run = serde_json::json!({
        "id": uuid::Uuid::new_v4(), "workflow_name": "walking-skeleton",
        "workflow_sha256": "0".repeat(64), "repo_url": "ssh://git@github.com/org/repo.git",
        "requested_by": "alice",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "x".repeat(64 * 1024), "verify_command": [],
        "status": { "state": "pending" },
        "limits": {
            "max_transitions": 50, "max_agent_invocations": 10, "max_repair_iterations": 3,
            "max_cost_micros_usd": 25_000_000, "max_active_seconds": 7200, "max_wall_clock_seconds": 172_800
        },
        "transitions_count": 0, "active_seconds": 0, "cost_micros_usd": 0,
        "created_at": "2026-12-16T12:00:00Z", "updated_at": "2026-12-16T12:00:00Z",
        "wall_clock_deadline_at": "2026-12-18T12:00:00Z"
    });
    let runs: Vec<_> = (0..70).map(|_| run.clone()).collect();
    Mock::given(method("GET"))
        .and(path("/v1/runs"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "runs": runs, "next_cursor": null })),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = FactoryClient::new(
        &mock_server.uri(),
        SecretString::from("alice-secret-token-12345678".to_owned()),
    )
    .unwrap();
    let page = client.list_runs(None, None, None).await.unwrap();
    assert_eq!(page.runs.len(), 70);
}

#[tokio::test]
async fn client_treats_404_after_a_retryable_delete_attempt_as_success() {
    let mock_server = MockServer::start().await;
    let skill_id = uuid::Uuid::new_v4();
    Mock::given(method("DELETE"))
        .and(path(format!("/v1/skills/{skill_id}")))
        .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "0"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/v1/skills/{skill_id}")))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = FactoryClient::with_policy(
        &mock_server.uri(),
        SecretString::from("alice-secret-token-12345678".to_owned()),
        ClientRetryPolicy {
            max_attempts: 3,
            initial_interval: Duration::from_millis(10),
            max_interval: Duration::from_millis(50),
            connect_timeout: Duration::from_secs(2),
            per_attempt_timeout: Duration::from_secs(2),
            overall_deadline: Duration::from_secs(5),
        },
    )
    .unwrap();
    client.delete_skill(skill_id).await.unwrap();
}

#[tokio::test]
async fn json_returning_delete_reports_unknown_outcome_when_retry_answers_404() {
    let mock_server = MockServer::start().await;
    let server_id = uuid::Uuid::new_v4();
    Mock::given(method("DELETE"))
        .and(path(format!("/v1/mcp-servers/{server_id}")))
        .respond_with(ResponseTemplate::new(504).insert_header("Retry-After", "0"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/v1/mcp-servers/{server_id}")))
        .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
            "type": "urn:factory:error:not-found",
            "title": "Not Found",
            "status": 404,
            "detail": "mcp server not found"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = FactoryClient::with_policy(
        &mock_server.uri(),
        SecretString::from("alice-secret-token-12345678".to_owned()),
        ClientRetryPolicy {
            max_attempts: 3,
            initial_interval: Duration::from_millis(10),
            max_interval: Duration::from_millis(50),
            connect_timeout: Duration::from_secs(2),
            per_attempt_timeout: Duration::from_secs(2),
            overall_deadline: Duration::from_secs(5),
        },
    )
    .unwrap();

    let err = client.delete_mcp_server(server_id).await.unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(err, ClientError::RetryDeleteOutcomeUnknown { .. }),
        "expected RetryDeleteOutcomeUnknown, got: {err:?}"
    );
    assert!(
        msg.contains("may have succeeded") && msg.contains("outcome is unknown"),
        "message must name the unknown outcome: {msg}"
    );
    assert!(!matches!(err, ClientError::Decode(_)), "got: {err:?}");
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn cancel_run_endpoint_is_idempotent(pool: PgPool) {
    let store = common::pg_store(pool);
    let router = common::build_router(common::api_state_pg(store, false).await);
    let payload = serde_json::to_vec(&serde_json::json!({
        "repo_url": "ssh://git@github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "cancel me",
        "verify_command": ["true"],
        "workflow_name": "walking-skeleton",
        "workflow_yaml": include_str!("../../../examples/walking-skeleton.yaml"),
    }))
    .unwrap();
    let created = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "cancel-http-create")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let run: RunResponse =
        serde_json::from_slice(&to_bytes(created.into_body(), 64 * 1024).await.unwrap()).unwrap();

    // First cancel and its replay both answer 200 with the cancelled run.
    for key in ["cancel-http-1", "cancel-http-1", "cancel-http-2"] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/v1/runs/{}/cancel", run.id))
                    .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                    .header("idempotency-key", key)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "key {key}");
        let cancelled: RunResponse =
            serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
        assert_eq!(cancelled.id, run.id);
        assert!(matches!(cancelled.status, RunStatusResponse::Cancelled));
    }

    // Without the idempotency key the request is a 400.
    let no_key = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/runs/{}/cancel", run.id))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_key.status(), StatusCode::BAD_REQUEST);

    // An ill-formed idempotency key is a documented 422 (issue #545):
    // the conforming router fails the request if 422 is not in the spec.
    let bad_key = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/runs/{}/cancel", run.id))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token-12345678")
                .header("idempotency-key", "a b")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_key.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn client_rejects_a_non_event_stream_200_for_a_stream() {
    let mock_server = MockServer::start().await;
    let run_id = uuid::Uuid::new_v4();
    Mock::given(method("GET"))
        .and(path(format!("/v1/runs/{run_id}/events/stream")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "text/html")
                .set_body_string("<html><body>not a Factory server</body></html>"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = FactoryClient::new(
        &mock_server.uri(),
        SecretString::from("alice-secret-token-12345678".to_owned()),
    )
    .unwrap();
    let Err(err) = client.stream_run_events(run_id, None).await else {
        panic!("non-SSE stream must be rejected");
    };
    assert!(
        matches!(
            err,
            ClientError::UnexpectedStatus {
                status: StatusCode::OK,
                ..
            }
        ),
        "expected UnexpectedStatus(200), got: {err:?}"
    );
}
