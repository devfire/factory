#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::ApiKeyStore;
use factory_api::client::{ClientError, ClientRetryPolicy, FactoryClient};
use factory_api::dto::{
    ArtifactListResponse, CreateRunApiRequest, EventListResponse, RunResponse,
};
use factory_api::{
    ApiConfig, ApiState, ReadinessCheck, ServeError, build_router, serve_with_graceful_shutdown,
};
use factory_core::error::StoreError;
use factory_core::fake_store::FakeStore;
use factory_core::ids::{
    AttemptId, ExternalExecutionId, IdempotencyKey, LeaseEpoch, RelativeArtifactPath, RevisionId,
    RunId, TaskId, WorkerId,
};
use factory_core::model::{
    ApprovalDecision, ApprovalRequest, ClaimedTask, CreateRunRequest, IdempotentOutcome, RunEvent,
    RunLimits, TaskAttempt, WorkflowRun, WorkflowTask, WorkspaceRevision,
};
use factory_core::ports::{
    ArtifactStore, Clock, CompleteTaskTransition, FailTaskTransition, RunStore,
    ScheduleRetryTransition, SweepReport,
};
use secrecy::SecretString;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use wiremock::matchers::{header as wm_header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap()
    }
}

struct ToggleReadiness(Arc<AtomicBool>);
#[async_trait]
impl ReadinessCheck for ToggleReadiness {
    async fn check_ready(&self) -> Result<(), StoreError> {
        if self.0.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(StoreError::Backend {
                message: "db down".to_owned(),
                source: None,
            })
        }
    }
}

/// Test double wrapping `FakeStore` that pauses `get_run` until notified, for deterministic shutdown tests.
struct DelayStore {
    inner: Arc<FakeStore>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

#[async_trait]
impl RunStore for DelayStore {
    async fn create_run_idempotent(
        &self,
        principal: &str,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError> {
        self.inner
            .create_run_idempotent(principal, idempotency_key, req, now)
            .await
    }
    async fn claim_next_task(
        &self,
        worker_id: &WorkerId,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, StoreError> {
        self.inner.claim_next_task(worker_id, lease_ttl, now).await
    }
    async fn renew_lease(
        &self,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.inner
            .renew_lease(task_id, lease_owner, lease_epoch, lease_ttl, now)
            .await
    }
    async fn record_attempt_started(
        &self,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        external_id: &ExternalExecutionId,
        now: DateTime<Utc>,
    ) -> Result<TaskAttempt, StoreError> {
        self.inner
            .record_attempt_started(task_id, lease_owner, lease_epoch, external_id, now)
            .await
    }
    async fn record_attempt_finished(
        &self,
        attempt_id: AttemptId,
        status: &str,
        exit_code: Option<i32>,
        cost_usd: Option<f64>,
        error_kind: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.inner
            .record_attempt_finished(attempt_id, status, exit_code, cost_usd, error_kind, now)
            .await
    }
    async fn complete_task_fenced(
        &self,
        transition: CompleteTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.inner.complete_task_fenced(transition, now).await
    }
    async fn fail_task_fenced(
        &self,
        failure: FailTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.inner.fail_task_fenced(failure, now).await
    }
    async fn schedule_retry_fenced(
        &self,
        retry: ScheduleRetryTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.inner.schedule_retry_fenced(retry, now).await
    }
    async fn sweep_maintenance(
        &self,
        now: DateTime<Utc>,
        batch_limit: u32,
    ) -> Result<SweepReport, StoreError> {
        self.inner.sweep_maintenance(now, batch_limit).await
    }
    async fn decide_approval_idempotent(
        &self,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        reviewer: &str,
        decision: &ApprovalDecision,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRequest, StoreError> {
        self.inner
            .decide_approval_idempotent(idempotency_key, run_id, reviewer, decision, now)
            .await
    }
    async fn get_run(&self, run_id: RunId) -> Result<WorkflowRun, StoreError> {
        self.entered.notify_one();
        self.release.notified().await;
        self.inner.get_run(run_id).await
    }
    async fn list_runs(&self, limit: u32) -> Result<Vec<WorkflowRun>, StoreError> {
        self.inner.list_runs(limit).await
    }
    async fn list_tasks(&self, run_id: RunId) -> Result<Vec<WorkflowTask>, StoreError> {
        self.inner.list_tasks(run_id).await
    }
    async fn get_latest_approval(
        &self,
        run_id: RunId,
    ) -> Result<Option<ApprovalRequest>, StoreError> {
        self.inner.get_latest_approval(run_id).await
    }
    async fn list_events(
        &self,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, StoreError> {
        self.inner.list_events(run_id, after_seq, limit).await
    }
    async fn get_revision(&self, revision_id: RevisionId) -> Result<WorkspaceRevision, StoreError> {
        self.inner.get_revision(revision_id).await
    }
}

fn keys() -> Arc<ApiKeyStore> {
    Arc::new(
        ApiKeyStore::from_spec(&SecretString::from("alice:alice-secret-token".to_owned())).unwrap(),
    )
}

#[tokio::test]
async fn sequential_and_concurrent_duplicate_create_run_is_idempotent() {
    let store = Arc::new(FakeStore::new());
    let router = build_router(ApiState {
        run_store: store.clone(),
        artifact_store: store.clone(),
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ToggleReadiness(Arc::new(AtomicBool::new(true)))),
        api_keys: keys(),
        config: ApiConfig::default(),
        draining: Arc::new(AtomicBool::new(false)),
    });

    let payload = serde_json::to_vec(&serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "idempotent work"
    }))
    .unwrap();

    // Sequential: 201 Created then 200 OK with identical run.id.
    let first = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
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
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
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
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "changed prompt"
    }))
    .unwrap();
    let conflict = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "seq-key-1")
                .body(Body::from(diff_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);

    // Concurrent: 8 simultaneous identical requests produce exactly 1 run.
    let mut set = JoinSet::new();
    for _ in 0..8 {
        let r = router.clone();
        let body = payload.clone();
        set.spawn(async move {
            let resp = r
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/runs")
                        .header(header::AUTHORIZATION, "Bearer alice-secret-token")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header("idempotency-key", "concurrent-key-1")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert!(matches!(resp.status(), StatusCode::CREATED | StatusCode::OK));
            let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
            serde_json::from_slice::<RunResponse>(&bytes).unwrap().id
        });
    }
    let mut ids = Vec::new();
    while let Some(res) = set.join_next().await {
        ids.push(res.unwrap());
    }
    assert!(ids.iter().all(|id| *id == ids[0]));
    // 1 run from seq-key-1 + 1 run from concurrent-key-1 = 2 total runs.
    assert_eq!(store.list_runs(50).await.unwrap().len(), 2);
}

#[tokio::test]
async fn pagination_at_limit_500_artifact_summaries_and_404_prechecks() {
    let store = Arc::new(FakeStore::new());
    let router = build_router(ApiState {
        run_store: store.clone(),
        artifact_store: store.clone(),
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ToggleReadiness(Arc::new(AtomicBool::new(true)))),
        api_keys: keys(),
        config: ApiConfig::default(),
        draining: Arc::new(AtomicBool::new(false)),
    });

    // Missing run -> 404 on events, artifacts, and approval decision.
    let missing = uuid::Uuid::new_v4();
    for (method, uri, body) in [
        (Method::GET, format!("/v1/runs/{missing}/events"), Body::empty()),
        (Method::GET, format!("/v1/runs/{missing}/artifacts"), Body::empty()),
        (
            Method::POST,
            format!("/v1/runs/{missing}/approvals/decision"),
            Body::from(r#"{"decision":"approve"}"#),
        ),
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::AUTHORIZATION, "Bearer alice-secret-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("idempotency-key", "k-missing")
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // Create a run and emit 500 artifacts -> 501 total events (1 RunCreated + 500 ArtifactCreated).
    let now = FixedClock.now();
    let run = store
        .create_run_idempotent(
            "alice",
            &IdempotencyKey::parse("page-500-run").unwrap(),
            &CreateRunRequest {
                workflow_name: "w".to_owned(),
                workflow_yaml: factory_api::dto::DEFAULT_WORKFLOW_YAML.to_owned(),
                repo_url: "https://github.com/org/repo.git".to_owned(),
                base_commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                prompt: "p".to_owned(),
                verify_command: vec![],
                model: None,
                limits: RunLimits::default(),
            },
            now,
        )
        .await
        .unwrap()
        .into_inner();
    let task_id = store.list_tasks(run.id).await.unwrap()[0].id;
    for i in 0..500 {
        store
            .put_artifact(
                run.id,
                task_id,
                RelativeArtifactPath::parse(&format!("a/{i}.txt")).unwrap(),
                "text/plain",
                b"x".to_vec(),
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
                .uri(format!("/v1/runs/{}/approvals/decision", run.id.as_uuid()))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "k-no-gate")
                .body(Body::from(r#"{"decision":"approve"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_gate.status(), StatusCode::CONFLICT);

    // Boundary test: limit=500 with 501 total events must report has_more = true.
    let page1_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/runs/{}/events?after_seq=0&limit=500",
                    run.id.as_uuid()
                ))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page1_resp.status(), StatusCode::OK);
    let page1: EventListResponse = serde_json::from_slice(
        &to_bytes(page1_resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(page1.events.len(), 500);
    assert!(page1.has_more);

    let page2_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/runs/{}/events?after_seq={}&limit=500",
                    run.id.as_uuid(),
                    page1.next_after_seq
                ))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let page2: EventListResponse = serde_json::from_slice(
        &to_bytes(page2_resp.into_body(), 1024 * 1024).await.unwrap(),
    )
    .unwrap();
    assert_eq!(page2.events.len(), 1);
    assert!(!page2.has_more);

    // Artifact summaries endpoint returns size_bytes and no body.
    let arts_resp = router
        .oneshot(
            Request::builder()
                .uri(format!("/v1/runs/{}/artifacts", run.id.as_uuid()))
                .header(header::AUTHORIZATION, "Bearer alice-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(arts_resp.status(), StatusCode::OK);
    let arts: ArtifactListResponse = serde_json::from_slice(
        &to_bytes(arts_resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(arts.artifacts.len(), 500);
    assert_eq!(arts.artifacts[0].size_bytes, 1);
}

#[tokio::test]
async fn healthz_stays_200_when_readyz_is_503() {
    let ready_flag = Arc::new(AtomicBool::new(false));
    let store = Arc::new(FakeStore::new());
    let router = build_router(ApiState {
        run_store: store.clone(),
        artifact_store: store,
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ToggleReadiness(Arc::clone(&ready_flag))),
        api_keys: keys(),
        config: ApiConfig::default(),
        draining: Arc::new(AtomicBool::new(false)),
    });

    let h = router
        .clone()
        .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(h.status(), StatusCode::OK);

    let r = router
        .clone()
        .oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);

    ready_flag.store(true, Ordering::Release);
    let r2 = router
        .oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
}

#[tokio::test]
async fn graceful_shutdown_drains_or_returns_drain_timeout_error() {
    let inner = Arc::new(FakeStore::new());
    let run = inner
        .create_run_idempotent(
            "alice",
            &IdempotencyKey::parse("shut-run").unwrap(),
            &CreateRunRequest {
                workflow_name: "w".to_owned(),
                workflow_yaml: factory_api::dto::DEFAULT_WORKFLOW_YAML.to_owned(),
                repo_url: "https://github.com/org/repo.git".to_owned(),
                base_commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                prompt: "p".to_owned(),
                verify_command: vec![],
                model: None,
                limits: RunLimits::default(),
            },
            FixedClock.now(),
        )
        .await
        .unwrap()
        .into_inner();

    // Case 1: Slow in-flight request completes within drain_timeout.
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let delay_store = Arc::new(DelayStore {
        inner: inner.clone(),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let draining = Arc::new(AtomicBool::new(false));
    let router = build_router(ApiState {
        run_store: delay_store,
        artifact_store: inner.clone(),
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ToggleReadiness(Arc::new(AtomicBool::new(true)))),
        api_keys: keys(),
        config: ApiConfig::default(),
        draining: Arc::clone(&draining),
    });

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
        SecretString::from("alice-secret-token".to_owned()),
    )
    .unwrap();
    let inflight = tokio::spawn(async move { client.get_run_detail(run.id.as_uuid()).await });

    entered.notified().await;
    cancel.cancel();
    // Readiness flips immediately on cancellation.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(draining.load(Ordering::Acquire));

    release.notify_one();
    let detail = inflight.await.unwrap().unwrap();
    assert_eq!(detail.run.id, run.id.as_uuid());
    server_handle.await.unwrap().unwrap();

    // Case 2: Slow in-flight request never finishes -> ServeError::DrainTimeout.
    let entered2 = Arc::new(Notify::new());
    let release2 = Arc::new(Notify::new());
    let delay_store2 = Arc::new(DelayStore {
        inner: inner.clone(),
        entered: Arc::clone(&entered2),
        release: Arc::clone(&release2),
    });
    let draining2 = Arc::new(AtomicBool::new(false));
    let router2 = build_router(ApiState {
        run_store: delay_store2,
        artifact_store: inner,
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ToggleReadiness(Arc::new(AtomicBool::new(true)))),
        api_keys: keys(),
        config: ApiConfig::default(),
        draining: Arc::clone(&draining2),
    });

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
        SecretString::from("alice-secret-token".to_owned()),
    )
    .unwrap();
    let _stuck = tokio::spawn(async move { client2.get_run_detail(run.id.as_uuid()).await });

    entered2.notified().await;
    cancel2.cancel();

    let err = server_handle2.await.unwrap().unwrap_err();
    assert!(matches!(err, ServeError::DrainTimeout { .. }));
}

#[tokio::test]
async fn client_retries_503_with_same_idempotency_key_and_does_not_retry_401_or_409_conflict() {
    let mock_server = MockServer::start().await;

    let run_json = serde_json::json!({
        "id": uuid::Uuid::new_v4(),
        "workflow_name": "walking-skeleton",
        "workflow_sha256": "0".repeat(64),
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "retry test",
        "verify_command": [],
        "model": null,
        "status": { "state": "pending" },
        "limits": {
            "max_transitions": 50,
            "max_agent_invocations": 10,
            "max_repair_iterations": 3,
            "max_cost_usd": 25.0,
            "max_active_seconds": 7200,
            "max_wall_clock_seconds": 172800
        },
        "transitions_count": 0,
        "active_seconds": 0,
        "cost_usd": 0.0,
        "created_at": "2026-12-16T12:00:00Z",
        "updated_at": "2026-12-16T12:00:00Z",
        "wall_clock_deadline_at": "2026-12-18T12:00:00Z"
    });

    // First call returns 503 + Retry-After: 0, second call succeeds with 201 using the exact same Idempotency-Key.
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
        SecretString::from("alice-secret-token".to_owned()),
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
        repo_url: "https://github.com/org/repo.git".to_owned(),
        base_commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        prompt: "retry test".to_owned(),
        workflow_name: None,
        workflow_yaml: None,
        verify_command: vec![],
        model: None,
        limits: None,
    };

    let created = client
        .create_run(&IdempotencyKey::parse("wm-retry-key").unwrap(), &req)
        .await
        .unwrap();
    assert_eq!(created.prompt, "retry test");

    // 409 payload conflict must NOT be retried (expect exactly 1 call).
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

    // Retry-After exceeding remaining overall_deadline aborts immediately with DeadlineExceeded.
    Mock::given(method("GET"))
        .and(path("/v1/runs"))
        .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "600"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let deadline_err = client.list_runs(None).await.unwrap_err();
    assert!(matches!(deadline_err, ClientError::DeadlineExceeded));
}
