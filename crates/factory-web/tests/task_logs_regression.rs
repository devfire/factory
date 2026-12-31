#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use common::{FixedClock, FixtureStore, ReadyNow, seed_user};
use factory_api::auth::LoginAllowlist;
use factory_api::dto::{RunDetailResponse, TaskLogListResponse};
use factory_api::github::GithubProvider;
use factory_api::{ApiConfig, ApiState, ApiStateDeps, build_router};
use factory_core::identity_memory::InMemoryIdentityStore;
use factory_core::ids::{
    ArtifactId, LeaseEpoch, RelativeArtifactPath, RunId, Sha256Hex, StateName, TaskId,
};
use factory_core::model::{
    Artifact, CostUsd, IdempotencyPolicy, RunEvent, RunLimits, RunStatus, TaskStatus, WorkflowRun,
    WorkflowTask,
};
use factory_core::ports::Clock;
use factory_store_pg::PgStore;
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn large_transcript_is_bounded_in_html_and_api_with_authorized_downloads() {
    let now = FixedClock.now();
    let identity_store = Arc::new(InMemoryIdentityStore::new());
    let alice_cli = "alice-cli-token-1234567890";
    let alice_browser = "alice-browser-token-1234567890";
    let bob_cli = "bob-cli-token-1234567890";
    let bob_browser = "bob-browser-token-1234567890";
    let alice_tenant = seed_user(&identity_store, "101", "alice", alice_cli, alice_browser).await;
    let _bob_tenant = seed_user(&identity_store, "202", "bob", bob_cli, bob_browser).await;

    let run_id = RunId::new();
    let task_id = TaskId::new();
    let artifact_id = ArtifactId::new();
    let huge_transcript = format!(
        "{{\"event\":\"delta\",\"secret\":\"[REDACTED]\",\"data\":\"{}\"}}\n",
        "x".repeat(4096)
    )
    .repeat(600);
    assert!(huge_transcript.len() > 2 * 1024 * 1024);

    let output_json = serde_json::json!({
        "exit_code": 0,
        "cost_usd": 125_000,
        "stdout": huge_transcript,
    });
    let expected_output_bytes = serde_json::to_vec(&output_json).unwrap();
    let input_json = serde_json::json!({ "prompt_blob": "p".repeat(512 * 1024) });
    let artifact_body = huge_transcript.into_bytes();
    let artifact_sha = Sha256Hex::parse(&format!("{:x}", Sha256::digest(&artifact_body))).unwrap();

    let fixture = Arc::new(FixtureStore {
        run: WorkflowRun {
            id: run_id,
            tenant_id: alice_tenant,
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "plan-review-loop".to_owned(),
            workflow_yaml: String::new(),
            workflow_sha256: Sha256Hex::parse(&"0".repeat(64)).unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            repository_id: None,
            environment: std::collections::BTreeMap::new(),
            requested_by: "alice".to_owned(),
            work_item_id: None,
            origin: None,
            change_request_url: None,
            base_commit_sha: factory_core::ids::CommitSha::parse(
                "deadbeef00000000000000000000000000000000",
            )
            .unwrap(),
            prompt: "implement feature".to_owned(),
            verify_command: vec!["cargo".to_owned(), "test".to_owned()],
            status: RunStatus::Succeeded,
            limits: RunLimits::default(),
            transitions_count: 1,
            active_seconds: 10,
            cost_usd: CostUsd::try_from_micros(125_000).unwrap(),
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at: now + chrono::Duration::hours(1),
        },
        task: WorkflowTask {
            id: task_id,
            run_id,
            state_name: StateName::parse("Implement").unwrap(),
            visit_index: 1,
            status: TaskStatus::Succeeded,
            idempotency_policy: IdempotencyPolicy::SafeToRepeat,
            input_revision_id: None,
            output_revision_id: None,
            input_json,
            output_json: Some(output_json),
            lease_owner: None,
            lease_epoch: LeaseEpoch::from_i64(1),
            lease_expires_at: None,
            next_run_at: None,
            created_at: now,
            updated_at: now,
        },
        events: vec![RunEvent {
            seq: 1,
            run_id,
            task_id: Some(task_id),
            event_type: factory_core::model::RunEventKind::StepCompleted,
            payload_json: serde_json::json!({ "blob": "e".repeat(256 * 1024) }),
            created_at: now,
        }],
        artifact: Artifact {
            id: artifact_id,
            run_id,
            task_id,
            logical_path: RelativeArtifactPath::parse(&format!(
                "logs/Implement-{task_id}-attempt-1-stdout.jsonl"
            ))
            .unwrap(),
            content_type: "application/x-ndjson".to_owned(),
            sha256: artifact_sha,
            body: artifact_body.clone(),
            created_at: now,
        },
    });

    let lazy_pg = Arc::new(PgStore::new(
        PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1:1/unused")
            .unwrap(),
    ));
    let state = ApiState::new(ApiStateDeps {
        run_control: fixture.clone(),
        run_store: fixture.clone(),
        artifact_store: fixture,
        identity_store,
        identity_provider: Some(Arc::new(
            GithubProvider::new(
                "test-client-id".to_owned(),
                SecretString::from("test-client-secret"),
            )
            .expect("build GitHub provider"),
        )),
        allowlist: Arc::new(LoginAllowlist::parse(None, None, true).unwrap()),
        workflow_store: lazy_pg.clone(),
        repository_store: lazy_pg.clone(),
        work_item_store: lazy_pg.clone(),
        intake_rule_store: lazy_pg.clone(),
        schedule_store: lazy_pg.clone(),
        webhook_store: lazy_pg.clone(),
        forge: None,
        forge_issues: None,
        webhook_limiter: factory_api::webhook_verify::WebhookTriggerRateLimiter::default(),
        skill_store: lazy_pg.clone(),
        trace_store: lazy_pg.clone(),
        trace_destination_store: lazy_pg.clone(),
        llm_provider_store: lazy_pg.clone(),
        mcp_store: lazy_pg,
        mcp_oauth: None,
        llm_enrollments: Arc::new(factory_core::llm_provider::LlmEnrollmentRegistry::new()),
        secret_sealer: None,
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ReadyNow),
        config: ApiConfig::default(),
        streams: factory_api::services::stream::StreamHub::new(
            Arc::new(factory_core::events::BroadcastEventBus::default()),
            tokio_util::sync::CancellationToken::new(),
        ),
        draining: Arc::new(AtomicBool::new(false)),
    });
    let app = factory_web::mount_web_and_metrics(
        build_router(state.clone()).expect("OpenAPI serializes in tests"),
        state,
    );

    // 1. API GET /v1/runs/{run_id} stays bounded and exposes compact diagnostics + log metadata.
    let detail_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/runs/{run_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {alice_cli}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail_bytes = to_bytes(detail_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert!(
        detail_bytes.len() < 32 * 1024,
        "API run detail was {} bytes",
        detail_bytes.len()
    );
    let detail: RunDetailResponse = serde_json::from_slice(&detail_bytes).unwrap();
    let diag = &detail.tasks[0].diagnostics;
    assert_eq!(diag.exit_code, Some(0));
    assert_eq!(diag.cost_micros_usd, Some(125_000));
    assert!(diag.input_preview.truncated);
    assert!(diag.output_preview.as_ref().unwrap().truncated);
    assert_eq!(diag.logs.len(), 3);

    // 2. API GET /v1/runs/{run_id}/tasks/{task_id}/logs discovers logs; cross-tenant gets 404.
    let logs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/runs/{run_id}/tasks/{task_id}/logs"))
                .header(header::AUTHORIZATION, format!("Bearer {alice_cli}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logs_resp.status(), StatusCode::OK);
    let log_list: TaskLogListResponse =
        serde_json::from_slice(&to_bytes(logs_resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(log_list.logs.len(), 3);

    let bob_logs = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/runs/{run_id}/tasks/{task_id}/logs"))
                .header(header::AUTHORIZATION, format!("Bearer {bob_cli}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_logs.status(), StatusCode::NOT_FOUND);

    // 3. API paginated and full downloads enforce security headers and tenant isolation.
    let page_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/runs/{run_id}/tasks/{task_id}/logs/output?offset=0&limit=1024"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {alice_cli}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page_resp.status(), StatusCode::OK);
    assert_eq!(page_resp.headers().get("x-has-more").unwrap(), "true");
    assert_eq!(page_resp.headers().get("x-next-offset").unwrap(), "1024");
    assert_eq!(
        page_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert_eq!(
        page_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
    let page_bytes = to_bytes(page_resp.into_body(), 64 * 1024).await.unwrap();
    assert_eq!(page_bytes.as_ref(), &expected_output_bytes[..1024]);

    let full_art_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/runs/{run_id}/tasks/{task_id}/logs/{artifact_id}"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {alice_cli}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(full_art_resp.status(), StatusCode::OK);
    let full_art_bytes = to_bytes(full_art_resp.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(full_art_bytes.as_ref(), artifact_body.as_slice());

    // A paged artifact download returns only that page, with paging headers.
    let art_page_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/runs/{run_id}/tasks/{task_id}/logs/{artifact_id}?offset=100&limit=1024"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {alice_cli}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(art_page_resp.status(), StatusCode::OK);
    assert_eq!(art_page_resp.headers().get("x-offset").unwrap(), "100");
    assert_eq!(art_page_resp.headers().get("x-has-more").unwrap(), "true");
    let art_page_bytes = to_bytes(art_page_resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    assert_eq!(art_page_bytes.as_ref(), &artifact_body[100..1124]);

    let bad_limit = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/runs/{run_id}/tasks/{task_id}/logs/output?limit=0"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {alice_cli}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_limit.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 4. HTML GET /ui/runs/{run_id} is strictly bounded, collapsed, and links to log downloads.
    let html_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/ui/runs/{run_id}"))
                .header(header::COOKIE, format!("factory_session={alice_browser}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    let html_bytes = to_bytes(html_resp.into_body(), 1024 * 1024).await.unwrap();
    assert!(
        html_bytes.len() < 64 * 1024,
        "Run detail HTML was {} bytes",
        html_bytes.len()
    );
    let html = String::from_utf8(html_bytes.to_vec()).unwrap();
    assert!(html.contains(&format!("/ui/runs/{run_id}/tasks/{task_id}/logs/output")));
    assert!(html.contains(&format!("/ui/runs/{run_id}/tasks/{task_id}/logs/input")));
    assert!(html.contains("Showing bounded preview."));

    // 5. Browser log download works for owner and 404s cross-tenant; artifact preview is bounded.
    let ui_dl = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/ui/runs/{run_id}/tasks/{task_id}/logs/output"))
                .header(header::COOKIE, format!("factory_session={alice_browser}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_dl.status(), StatusCode::OK);
    let ui_dl_bytes = to_bytes(ui_dl.into_body(), 8 * 1024 * 1024).await.unwrap();
    assert_eq!(ui_dl_bytes.as_ref(), expected_output_bytes.as_slice());

    let bob_ui_dl = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/ui/runs/{run_id}/tasks/{task_id}/logs/output"))
                .header(header::COOKIE, format!("factory_session={bob_browser}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_ui_dl.status(), StatusCode::NOT_FOUND);

    let art_preview = app
        .oneshot(
            Request::builder()
                .uri(format!("/ui/runs/{run_id}/artifacts/{artifact_id}"))
                .header(header::COOKIE, format!("factory_session={alice_browser}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(art_preview.status(), StatusCode::OK);
    let art_html = to_bytes(art_preview.into_body(), 256 * 1024).await.unwrap();
    assert!(
        art_html.len() < 80 * 1024,
        "Artifact preview HTML was {} bytes",
        art_html.len()
    );
}
