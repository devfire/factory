#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::{LoginAllowlist, hash_session_token};
use factory_api::github::GithubProvider;
use factory_api::{ApiConfig, ApiState, ApiStateDeps, ReadinessCheck, build_router};
use factory_core::error::StoreError;
use factory_core::events::{BroadcastEventBus, EventBus};
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::{
    AuthContext, ExternalIdentity, IdentityStore, NewSession, SessionKind, TenantRole,
};
use factory_core::ids::{
    ApprovalId, ExternalExecutionId, IdempotencyKey, RelativeArtifactPath, StateName, WorkerId,
};
use factory_core::model::{
    ApprovalBinding, AttemptKind, CreateRunRequest, CreateWorkflowRequest, RunLimits, RunStatus,
    RunWorkflowSource,
};
use factory_core::ports::{
    Clock, CompleteTaskTransition, LeaseFence, NextRunAction, PutArtifactRequest, RunControlStore,
    RunQueryStore, RunWorkerStore, WorkflowStore,
};
use factory_store_pg::{PgEventBus, PgStore};
use secrecy::SecretString;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap()
    }
}

struct ReadyNow;
#[async_trait]
impl ReadinessCheck for ReadyNow {
    async fn check_ready(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

const ALICE_BROWSER: &str = "alice-browser-token-1234567890";
const BOB_BROWSER: &str = "bob-browser-token-1234567890";

async fn seed_browser(store: &PgStore, subject: &str, login: &str, raw: &str) -> AuthContext {
    let now = FixedClock.now();
    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: subject.to_owned(),
                login: login.to_owned(),
                email: None,
            },
            &[],
            now,
        )
        .await
        .unwrap();
    store
        .create_session(&NewSession {
            token_sha256: hash_session_token(raw),
            user_id: outcome.user_id,
            tenant_id: outcome.personal_tenant_id,
            kind: SessionKind::Browser,
            expires_at: now + chrono::Duration::days(30),
            created_at: now,
        })
        .await
        .unwrap();
    AuthContext {
        user_id: outcome.user_id,
        tenant_id: outcome.personal_tenant_id,
        tenant_slug: format!("github-user-{subject}"),
        role: TenantRole::Owner,
        login: login.to_owned(),
    }
}

fn build_app(
    store: &Arc<PgStore>,
    event_bus: Arc<dyn EventBus>,
    cancel: CancellationToken,
) -> axum::Router {
    let state = ApiState::new(ApiStateDeps {
        run_control: store.clone(),
        run_store: store.clone(),
        artifact_store: store.clone(),
        identity_store: store.clone(),
        identity_provider: Some(Arc::new(
            GithubProvider::new(
                "test-client-id".to_owned(),
                SecretString::from("test-client-secret"),
            )
            .expect("build GitHub provider"),
        )),
        allowlist: Arc::new(LoginAllowlist::parse(None, None, true).unwrap()),
        workflow_store: store.clone(),
        repository_store: store.clone(),
        work_item_store: store.clone(),
        intake_rule_store: store.clone(),
        schedule_store: store.clone(),
        webhook_store: store.clone(),
        forge: None,
        forge_issues: None,
        webhook_limiter: factory_api::webhook_verify::WebhookTriggerRateLimiter::default(),
        skill_store: store.clone(),
        trace_store: store.clone(),
        trace_destination_store: store.clone(),
        llm_provider_store: store.clone(),
        mcp_store: store.clone(),
        mcp_oauth: None,
        llm_enrollments: std::sync::Arc::new(
            factory_core::llm_provider::LlmEnrollmentRegistry::new(),
        ),
        secret_sealer: None,
        clock: Arc::new(FixedClock),
        readiness: Arc::new(ReadyNow),
        config: ApiConfig::default(),
        streams: factory_api::services::stream::StreamHub::new(event_bus, cancel),
        draining: Arc::new(AtomicBool::new(false)),
    });
    factory_web::mount_web_and_metrics(
        build_router(state.clone()).expect("OpenAPI serializes in tests"),
        state,
    )
}

async fn create_run(store: &PgStore, auth: &AuthContext) -> factory_core::model::WorkflowRun {
    store
        .create_run_idempotent(
            auth,
            &IdempotencyKey::parse("ui-xt-1").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "walking-skeleton".to_owned(),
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
                prompt: "alice work".to_owned(),
                verify_command: vec!["true".to_owned()],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
            },
            FixedClock.now(),
        )
        .await
        .unwrap()
        .into_inner()
}

fn browser_request(uri: &str, raw: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .header(header::COOKIE, format!("factory_session={raw}"))
        .body(Body::empty())
        .unwrap()
}

/// Issue #202: long histories stay reachable. A run page shows the newest
/// events however many precede them, and a run's snapshot link resolves
/// however many runs were created since.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn long_history_keeps_newest_events_and_old_snapshot_links(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let alice = seed_browser(&store, "111", "alice", ALICE_BROWSER).await;
    let _bob = seed_browser(&store, "222", "bob", BOB_BROWSER).await;
    let event_bus = Arc::new(BroadcastEventBus::default());
    let router = build_app(&store, event_bus, CancellationToken::new());
    let run = create_run(&store, &alice).await;

    sqlx::query(
        "INSERT INTO run_events (seq, run_id, event_type, payload_json, created_at) \
         SELECT s, $1, CASE WHEN s = 6000 THEN 'RunCompleted' ELSE 'StepCompleted' END, '{}', now() \
         FROM generate_series(100, 6000) AS s",
    )
    .bind(run.id.as_uuid())
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workflow_runs (id, tenant_id, workflow_name, workflow_yaml, workflow_sha256, \
             repo_url, base_commit_sha, prompt, requested_by, status, limits_json, \
             created_at, updated_at, wall_clock_deadline_at) \
         SELECT gen_random_uuid(), tenant_id, workflow_name, workflow_yaml, repeat('0', 64), \
             repo_url, base_commit_sha, prompt, requested_by, status, limits_json, \
             created_at + s * interval '1 second', updated_at, wall_clock_deadline_at \
         FROM workflow_runs, generate_series(1, 500) AS s WHERE id = $1",
    )
    .bind(run.id.as_uuid())
    .execute(store.pool())
    .await
    .unwrap();

    let run_uri = format!("/ui/runs/{}", run.id);
    let snapshot_uri = format!("/ui/workflows/snapshots/{}", run.workflow_sha256);
    let editor_uri = format!("/ui/workflows/new?from_snapshot={}", run.workflow_sha256);
    let run_id = run.id.to_string();
    for (uri, expected) in [
        (&run_uri, "RunCompleted"),
        (&snapshot_uri, run_id.as_str()),
        (&editor_uri, "walking-skeleton"),
    ] {
        let resp = router
            .clone()
            .oneshot(browser_request(uri, ALICE_BROWSER))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        let body = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains(expected),
            "{uri} must contain {expected}"
        );
    }
    let resp = router
        .clone()
        .oneshot(browser_request(&snapshot_uri, BOB_BROWSER))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "bob snapshot must 404"
    );
}

/// Phase-2 acceptance at the Web UI + SSE layer: bob's browser session
/// cannot open alice's run page or event stream, and the dashboard
/// lists only bob's runs.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn ui_and_sse_cross_tenant_access_returns_404(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let alice = seed_browser(&store, "111", "alice", ALICE_BROWSER).await;
    let _bob = seed_browser(&store, "222", "bob", BOB_BROWSER).await;

    let cancel = CancellationToken::new();
    let event_bus = PgEventBus::connect(store.pool().clone(), cancel.clone())
        .await
        .unwrap();
    let router = build_app(&store, event_bus, cancel);

    let run = create_run(&store, &alice).await;
    let run_id = run.id.as_uuid();

    let get = |uri: String, raw: &'static str| router.clone().oneshot(browser_request(&uri, raw));

    // Bob: run page and SSE stream for alice's run both 404.
    let resp = get(format!("/ui/runs/{run_id}"), BOB_BROWSER)
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "bob run page must 404"
    );
    let resp = get(format!("/ui/runs/{run_id}/events"), BOB_BROWSER)
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "bob SSE stream must 404"
    );

    // Bob: dashboard renders but never mentions alice's run.
    let resp = get("/ui".to_owned(), BOB_BROWSER).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    assert!(
        !String::from_utf8_lossy(&body).contains(&run_id.to_string()),
        "bob dashboard must not list alice's run"
    );

    // Alice: own run page and stream work; dashboard lists the run.
    let resp = get(format!("/ui/runs/{run_id}"), ALICE_BROWSER)
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = get("/ui".to_owned(), ALICE_BROWSER).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    assert!(String::from_utf8_lossy(&body).contains(&run_id.to_string()));
    let resp = get(format!("/ui/runs/{run_id}/events"), ALICE_BROWSER)
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "alice SSE stream must open");

    // The run-list stream (`/ui/events`) is tenant-scoped the same way:
    // bob's first snapshot never mentions alice's run, alice's does, and
    // an unauthenticated request is a bare 401 (not the login page).
    let bob_snapshot = first_snapshot(&router, "/ui/events", BOB_BROWSER).await;
    assert!(
        !bob_snapshot.contains(&run_id.to_string()),
        "bob list stream must not mention alice's run"
    );
    let alice_snapshot = first_snapshot(&router, "/ui/events", ALICE_BROWSER).await;
    assert!(
        alice_snapshot.contains(&run_id.to_string()),
        "alice list stream must mention her run"
    );

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui/events")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "unauthenticated list stream must 401"
    );

    // The workflows stream (`/ui/workflows/events`) is tenant-scoped the
    // same way: creating a saved workflow for alice pushes it to alice's
    // open workflows page immediately and never to bob.
    let yaml =
        "version: \"1\"\nname: alice-wf\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";
    let def = factory_dsl::parse_and_validate(yaml).unwrap();
    let sha =
        factory_core::ids::Sha256Hex::parse(&factory_dsl::canonical_sha256(&def).unwrap()).unwrap();
    store
        .create_workflow_idempotent(
            &alice,
            &IdempotencyKey::parse("ui-wf-xt-1").unwrap(),
            &CreateWorkflowRequest {
                name: "alice-wf".to_owned(),
                description: "alice work".to_owned(),
                workflow_yaml: yaml.to_owned(),
                workflow_sha256: sha,
                layout: None,
            },
            FixedClock.now(),
        )
        .await
        .unwrap();
    let bob_snapshot = first_snapshot(&router, "/ui/workflows/events", BOB_BROWSER).await;
    assert!(
        !bob_snapshot.contains("alice-wf"),
        "bob workflows stream must not mention alice's workflow"
    );
    let alice_snapshot = first_snapshot(&router, "/ui/workflows/events", ALICE_BROWSER).await;
    assert!(
        alice_snapshot.contains("alice-wf"),
        "alice workflows stream must mention her workflow"
    );
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui/workflows/events")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "unauthenticated workflows stream must 401"
    );
    let resp = get("/ui/workflows".to_owned(), ALICE_BROWSER)
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    assert!(
        String::from_utf8_lossy(&body).contains("savedWorkflowsBody"),
        "workflows page must mount the live table the SSE snapshot renders into"
    );
}

/// Issue #182: a decision made on a superseded plan gets 409 from the UI form
/// and `/v1`, and the pending plan stays undecided until its own form is used.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn decision_on_a_superseded_plan_conflicts(pool: PgPool) {
    const ALICE_CLI: &str = "alice-cli-token-1234567890";
    let store = Arc::new(PgStore::new(pool));
    let alice = seed_browser(&store, "111", "alice", ALICE_BROWSER).await;
    let now = FixedClock.now();
    store
        .create_session(&NewSession {
            token_sha256: hash_session_token(ALICE_CLI),
            user_id: alice.user_id,
            tenant_id: alice.tenant_id,
            kind: SessionKind::Cli,
            expires_at: now + chrono::Duration::days(30),
            created_at: now,
        })
        .await
        .unwrap();
    let router = build_app(
        &store,
        Arc::new(BroadcastEventBus::default()),
        CancellationToken::new(),
    );

    // Park the run at its gate with a rejected plan v1 and a pending plan v2.
    let run = create_run(&store, &alice).await;
    let task_id = store.list_tasks(&alice, run.id).await.unwrap()[0].id;
    let plan = store
        .put_artifact(
            &alice,
            PutArtifactRequest {
                run_id: run.id,
                task_id,
                logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
                content_type: "text/markdown".to_owned(),
                body: b"# Plan".to_vec(),
            },
            now,
        )
        .await
        .unwrap();
    sqlx::query(
        "UPDATE workflow_tasks SET state_name = 'WaitForApproval', status = 'waiting_approval' \
         WHERE id = $1",
    )
    .bind(task_id.as_uuid())
    .execute(store.pool())
    .await
    .unwrap();
    let (v1, v2) = (ApprovalId::new(), ApprovalId::new());
    for (id, status, age_secs) in [(v1, "rejected", 60), (v2, "pending", 0)] {
        sqlx::query(
            "INSERT INTO approval_requests (id, run_id, task_id, plan_artifact_id, plan_sha256, \
                 base_commit_sha, workflow_sha256, prompt, status, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'Approve?', $8, $9, $10)",
        )
        .bind(id.as_uuid())
        .bind(run.id.as_uuid())
        .bind(task_id.as_uuid())
        .bind(plan.id.as_uuid())
        .bind(plan.sha256.as_str())
        .bind(run.base_commit_sha.as_str())
        .bind(run.workflow_sha256.as_str())
        .bind(status)
        .bind(now - chrono::Duration::seconds(age_secs))
        .bind(now + chrono::Duration::hours(1))
        .execute(store.pool())
        .await
        .unwrap();
    }

    let csrf = factory_web::auth::csrf_token_for(hash_session_token(ALICE_BROWSER).as_str());
    let ui_approve = |id: ApprovalId| {
        Request::post(format!("/ui/runs/{}/decision", run.id))
            .header(header::COOKIE, format!("factory_session={ALICE_BROWSER}"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "csrf_token={csrf}&decision=approve&approval_id={id}"
            )))
            .unwrap()
    };
    let api_approve = Request::post(format!("/v1/runs/{}/approvals/decision", run.id))
        .header(header::AUTHORIZATION, format!("Bearer {ALICE_CLI}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("idempotency-key", "stale-approve")
        .body(Body::from(format!(
            r#"{{"decision":"approve","approval_id":"{v1}"}}"#
        )))
        .unwrap();
    for stale in [ui_approve(v1), api_approve] {
        let uri = stale.uri().clone();
        let resp = router.clone().oneshot(stale).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT, "{uri}");
    }

    // Still undecided: the page offers v2, and submitting that form works.
    let page = router
        .clone()
        .oneshot(browser_request(
            &format!("/ui/runs/{}", run.id),
            ALICE_BROWSER,
        ))
        .await
        .unwrap();
    let html = to_bytes(page.into_body(), 1024 * 1024).await.unwrap();
    assert!(
        String::from_utf8_lossy(&html).contains(&format!(r#"name="approval_id" value="{v2}""#))
    );
    let resp = router.oneshot(ui_approve(v2)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
}

async fn first_snapshot(router: &axum::Router, uri: &str, raw: &str) -> String {
    use tokio_stream::StreamExt;

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(header::COOKIE, format!("factory_session={raw}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "list SSE must open");
    let mut stream = resp.into_body().into_data_stream();
    let mut text = String::new();
    let read = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !text.contains("\"total\"") {
            match stream.next().await {
                Some(Ok(chunk)) => text.push_str(&String::from_utf8_lossy(&chunk)),
                _ => break,
            }
        }
    })
    .await;
    assert!(read.is_ok(), "list SSE snapshot must arrive promptly");
    text
}

/// Issue #261: a run that never requested approval still shows its `plan.md`,
/// on the run page and on `/v1`.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn plan_is_shown_without_an_approval_request(pool: PgPool) {
    const ALICE_CLI: &str = "alice-cli-token-1234567890";
    let store = Arc::new(PgStore::new(pool));
    let alice = seed_browser(&store, "111", "alice", ALICE_BROWSER).await;
    let now = FixedClock.now();
    store
        .create_session(&NewSession {
            token_sha256: hash_session_token(ALICE_CLI),
            user_id: alice.user_id,
            tenant_id: alice.tenant_id,
            kind: SessionKind::Cli,
            expires_at: now + chrono::Duration::days(30),
            created_at: now,
        })
        .await
        .unwrap();
    let router = build_app(
        &store,
        Arc::new(BroadcastEventBus::default()),
        CancellationToken::new(),
    );
    let run = create_run(&store, &alice).await;
    let task_id = store.list_tasks(&alice, run.id).await.unwrap()[0].id;
    let get = |uri: String| {
        let router = router.clone();
        async move {
            let request = Request::get(uri)
                .header(header::COOKIE, format!("factory_session={ALICE_BROWSER}"))
                .header(header::AUTHORIZATION, format!("Bearer {ALICE_CLI}"))
                .body(Body::empty())
                .unwrap();
            let response = router.oneshot(request).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            (status, String::from_utf8_lossy(&body).into_owned())
        }
    };
    let plan_uri = format!("/v1/runs/{}/plan", run.id);
    assert_eq!(get(plan_uri.clone()).await.0, StatusCode::NOT_FOUND);

    // The revised plan is the one shown; other artifacts are not plans.
    for (age_secs, path, body) in [
        (60, "plan.md", "first draft"),
        (30, "plan.md", "revised plan"),
        (0, "review.md", "review notes"),
    ] {
        store
            .put_artifact(
                &alice,
                PutArtifactRequest {
                    run_id: run.id,
                    task_id,
                    logical_path: RelativeArtifactPath::parse(path).unwrap(),
                    content_type: "text/markdown".to_owned(),
                    body: body.as_bytes().to_vec(),
                },
                now - chrono::Duration::seconds(age_secs),
            )
            .await
            .unwrap();
    }

    let (status, body) = get(plan_uri).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let plan: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(plan["body_utf8"], "revised plan");
    assert!(plan["approval"].is_null());

    let (status, page) = get(format!("/ui/runs/{}", run.id)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("<p>revised plan</p>"));
    assert!(!page.contains("No plan available"));
    assert!(page.contains("No approval request for this run."));
}

/// Issue #470: a run creator who cannot decide its own approval (another
/// member could review) sees no decision form, only why someone else
/// must decide.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn run_creator_sees_no_decision_form_when_another_member_can_review(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let alice = seed_browser(&store, "111", "alice", ALICE_BROWSER).await;
    let bob = seed_browser(&store, "222", "bob", BOB_BROWSER).await;
    // Bob is a second (sign-in-able) member of Alice's tenant, so
    // separation of duties blocks Alice from deciding her own run.
    sqlx::query(
        "INSERT INTO tenant_memberships (tenant_id, user_id, role, synced_at) \
         VALUES ($1, $2, 'member', $3)",
    )
    .bind(alice.tenant_id)
    .bind(bob.user_id)
    .bind(FixedClock.now())
    .execute(store.pool())
    .await
    .unwrap();

    let router = build_app(
        &store,
        Arc::new(BroadcastEventBus::default()),
        CancellationToken::new(),
    );
    let run = create_run(&store, &alice).await;
    let now = FixedClock.now();

    // Drive the first task to the WaitForApproval gate, as in
    // gate_to_gate_pg.rs.
    let claimed = store
        .claim_next_task(
            &WorkerId::parse("worker-a").unwrap(),
            std::time::Duration::from_secs(60),
            now,
        )
        .await
        .unwrap()
        .expect("the run's first task must be claimable");
    let ext_id = ExternalExecutionId::for_attempt(run.id, claimed.task.id, 1);
    store
        .record_attempt_started(
            &LeaseFence {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: claimed.lease_owner.clone(),
                lease_epoch: claimed.lease_epoch,
            },
            &ext_id,
            AttemptKind::Agent,
            now,
        )
        .await
        .unwrap();
    let artifact = store
        .put_artifact(
            &alice,
            PutArtifactRequest {
                run_id: run.id,
                task_id: claimed.task.id,
                logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
                content_type: "text/markdown".to_owned(),
                body: b"# Plan".to_vec(),
            },
            now,
        )
        .await
        .unwrap();
    store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence: LeaseFence {
                    run_id: run.id,
                    task_id: claimed.task.id,
                    lease_owner: claimed.lease_owner.clone(),
                    lease_epoch: claimed.lease_epoch,
                },
                output_json: serde_json::json!({ "exit_code": 0 }),
                output_revision: None,
                artifacts: Vec::new(),
                active_seconds_delta: 5,
                next: NextRunAction::WaitForApproval {
                    state_name: StateName::parse("WaitForApproval").unwrap(),
                    binding: ApprovalBinding {
                        plan_artifact_id: artifact.id,
                        plan_sha256: artifact.sha256.clone(),
                        base_commit_sha: run.base_commit_sha.clone(),
                        workflow_sha256: run.workflow_sha256.clone(),
                    },
                    prompt: "Review?".to_owned(),
                    timeout: std::time::Duration::from_secs(3600),
                    use_output_revision: false,
                },
            },
            now,
        )
        .await
        .unwrap();
    let waiting = store.get_run(&alice, run.id).await.unwrap();
    assert!(
        matches!(waiting.status, RunStatus::WaitingApproval { .. }),
        "run must wait for approval, got {:?}",
        waiting.status
    );

    let resp = router
        .clone()
        .oneshot(browser_request(
            &format!("/ui/runs/{}", run.id),
            ALICE_BROWSER,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
    let page = String::from_utf8_lossy(&body);
    assert!(
        !page.contains("name=\"decision\""),
        "creator must not see a decision form: {page}"
    );
    assert!(
        page.contains("Waiting for another reviewer"),
        "creator must see why: {page}"
    );
}

/// #475: an invalid browser form submission re-renders an HTML page
/// with the entered values and the error, not raw JSON.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn skill_form_error_is_html_not_json(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let _alice = seed_browser(&store, "111", "alice", ALICE_BROWSER).await;
    let event_bus = Arc::new(BroadcastEventBus::default());
    let router = build_app(&store, event_bus, CancellationToken::new());

    // Mint this session's CSRF token the same way the extension does.
    let csrf_token = factory_web::auth::csrf_token_for(
        factory_api::auth::hash_session_token(ALICE_BROWSER).as_str(),
    );

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/skills")
                .header(
                    axum::http::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .header(axum::http::header::ACCEPT, "text/html")
                .header(
                    axum::http::header::COOKIE,
                    format!("factory_session={ALICE_BROWSER}"),
                )
                .body(axum::body::Body::from(format!(
                    "name=%22bad%22&markdown=not%20frontmatter&csrf_token={csrf_token}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "form re-renders");
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(';').next().unwrap_or_default()),
        Some("text/html"),
        "browser form errors must be html"
    );
    let bytes = to_bytes(response.into_body(), 10 * 1024 * 1024)
        .await
        .unwrap();
    let body = String::from_utf8_lossy(&bytes).into_owned();
    assert!(
        body.contains("markdown"),
        "the error must name the failing field: {body}"
    );
    assert!(
        body.contains("not frontmatter"),
        "entered values must round-trip: {body}"
    );
    assert!(
        !body.trim_start().starts_with('{'),
        "no raw JSON document may escape to the browser: {body}"
    );
}

/// #473: a failed work item must be findable from the backlog page
/// without typing its UUID (it is not active, so the active backlog
/// alone used to make it — and its Retry button — unreachable).
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn failed_work_item_is_listed_on_the_backlog_page(pool: PgPool) {
    use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore, RunAccess};

    let store = Arc::new(PgStore::new(pool));
    let alice = seed_browser(&store, "111", "alice", ALICE_BROWSER).await;
    let event_bus = Arc::new(BroadcastEventBus::default());
    let router = build_app(&store, event_bus, CancellationToken::new());
    let now = FixedClock.now();

    let conn = store
        .insert_connection(
            &alice,
            "github.com",
            &VerifiedInstallation {
                installation_id: 778,
                account_id: 778,
                account_login: "acme".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            now,
        )
        .await
        .unwrap();
    let repo = store
        .create_repository(
            &alice,
            &NewRepository {
                connection_id: conn.id,
                forge_repository_id: 77800,
                owner: conn.account_login.clone(),
                name: "app".to_owned(),
                clone_url: "https://github.com/acme/app.git".to_owned(),
                settings: RepositorySettings {
                    run_access: RunAccess::Members,
                    ..RepositorySettings::default()
                },
            },
            now,
        )
        .await
        .unwrap();
    let yaml = "version: \"1\"\nname: build\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";
    let (_, sha) = factory_core::dsl_exec::parse_workflow(yaml).unwrap();
    let workflow = store
        .create_workflow_idempotent(
            &alice,
            &IdempotencyKey::parse("failed-item-wf").unwrap(),
            &CreateWorkflowRequest {
                name: "build".to_owned(),
                description: String::new(),
                workflow_yaml: yaml.to_owned(),
                workflow_sha256: sha,
                layout: None,
            },
            now,
        )
        .await
        .unwrap()
        .into_inner()
        .workflow;

    let item_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO work_items (id, tenant_id, repository_id, workflow_id, source_kind, title, \
         body, prompt, status, creator_kind, requested_by_user_id, requested_by_login, \
         next_dispatch_at, created_at, updated_at) VALUES ($1, $2, $3, $4, 'manual', 't', 'b', 'p', \
         'failed', 'user', $5, 'alice', $6, $6, $6)",
    )
    .bind(item_id)
    .bind(alice.tenant_id)
    .bind(repo.id.as_uuid())
    .bind(workflow.id.as_uuid())
    .bind(alice.user_id)
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();

    let resp = router
        .clone()
        .oneshot(browser_request("/ui/work-items", ALICE_BROWSER))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    assert!(
        String::from_utf8_lossy(&body).contains(&item_id.to_string()),
        "backlog page must list the failed item"
    );
}

/// #477: a tenant member must not see admin-only skill actions.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn member_page_hides_admin_only_skill_actions(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let alice = seed_browser(&store, "111", "alice", ALICE_BROWSER).await;
    let event_bus = Arc::new(BroadcastEventBus::default());
    let router = build_app(&store, event_bus, CancellationToken::new());
    sqlx::query("UPDATE tenant_memberships SET role = 'member' WHERE tenant_id = $1")
        .bind(alice.tenant_id)
        .execute(store.pool())
        .await
        .unwrap();

    let resp = router
        .clone()
        .oneshot(browser_request("/ui/skills", ALICE_BROWSER))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let page = String::from_utf8_lossy(&body);
    assert!(
        !page.contains("/ui/skills/new"),
        "member must not see the New Skill action: {page}"
    );
    assert!(
        !page.contains(">Delete<"),
        "member must not see Delete actions: {page}"
    );
}
