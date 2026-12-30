#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::error::{IdentityStoreError, RunStoreError};
use factory_core::identity::{ExternalIdentity, GroupSync, IdentityStore, TenantRole};
use factory_core::identity_admin::IdentityAdminStore;
use factory_core::ids::{
    ExternalExecutionId, IdempotencyKey, RelativeArtifactPath, StateName, WorkerId,
};
use factory_core::model::{
    ApprovalBinding, ApprovalDecision, ApprovalStatus, AttemptErrorKind, AttemptKind,
    AttemptStatus, ClaimedTask, CostUsd, CreateRunRequest, RunLimits, RunStatus, RunWorkflowSource,
};
use factory_core::ports::{
    ArtifactStore, CompleteTaskTransition, FailTaskTransition, FinishAttemptRequest, LeaseFence,
    NewWorkspaceRevision, NextRunAction, PutArtifactRequest, RunControlStore, RunQueryStore,
    RunWorkerStore,
};
use factory_store_pg::PgStore;

mod common;

use common::{expire_leases, test_auth};
use sqlx::PgPool;
use std::time::Duration;

#[sqlx::test(migrations = "./migrations")]
async fn pg_concurrent_claim_skip_locked_and_fencing(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();

    let key = IdempotencyKey::parse("pg-run-1").unwrap();
    let req = CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "walking-skeleton".to_owned(),
            workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml").to_owned(),
        },
        target: factory_core::model::RunTarget::Url("/tmp/repo".to_owned()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc1234000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "Build feature".to_owned(),
        verify_command: vec!["cargo".to_owned(), "test".to_owned()],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    };

    // Idempotent create returns identical run on retry and conflicts on changed payload.
    let run_outcome = store
        .create_run_idempotent(&auth, &key, &req, now)
        .await
        .unwrap();
    let run_dup = store
        .create_run_idempotent(&auth, &key, &req, now)
        .await
        .unwrap();
    assert!(matches!(
        run_outcome,
        factory_core::model::IdempotentOutcome::Created(_)
    ));
    assert!(matches!(
        run_dup,
        factory_core::model::IdempotentOutcome::Replayed(_)
    ));
    let run = run_outcome.into_inner();
    assert_eq!(run.id, run_dup.into_inner().id);

    let mut req_diff = req.clone();
    req_diff.prompt = "Different prompt".to_owned();
    let conflict = store
        .create_run_idempotent(&auth, &key, &req_diff, now)
        .await;
    assert!(matches!(
        conflict,
        Err(RunStoreError::IdempotencyConflict { .. })
    ));

    // Two workers concurrently claim: exactly one wins via FOR UPDATE SKIP LOCKED.
    let w1 = WorkerId::parse("worker-a").unwrap();
    let w2 = WorkerId::parse("worker-b").unwrap();
    let (c1, c2) = tokio::join!(
        store.claim_next_task(&w1, Duration::from_secs(60), now),
        store.claim_next_task(&w2, Duration::from_secs(60), now),
    );
    let claimed = match (c1.unwrap(), c2.unwrap()) {
        (Some(c), None) | (None, Some(c)) => c,
        (Some(_), Some(_)) => panic!("both workers claimed the same task!"),
        (None, None) => panic!("neither worker claimed the ready task!"),
    };
    assert_eq!(claimed.lease_epoch.as_i64(), 1);

    // Record attempt intent + artifact.
    let ext_id = ExternalExecutionId::for_attempt(run.id, claimed.task.id, 1);
    let attempt = store
        .record_attempt_started(
            &factory_core::ports::LeaseFence {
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
    assert_eq!(attempt.attempt_number, 1);

    let artifact = store
        .put_artifact(
            &auth,
            PutArtifactRequest {
                run_id: run.id,
                task_id: claimed.task.id,
                logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
                content_type: "text/markdown".to_owned(),
                body: b"# Initial Plan\nStep 1".to_vec(),
            },
            now,
        )
        .await
        .unwrap();
    let fetched = store.get_artifact(&auth, artifact.id).await.unwrap();
    assert_eq!(fetched.sha256, artifact.sha256);

    // Stale lease epoch must be fenced out!
    let stale_err = store
        .complete_task_fenced(
            CompleteTaskTransition {
                fence: LeaseFence {
                    run_id: run.id,
                    task_id: claimed.task.id,
                    lease_owner: claimed.lease_owner.clone(),
                    lease_epoch: claimed.lease_epoch.next(),
                },
                output_json: serde_json::json!({}),
                output_revision: None,
                artifacts: Vec::new(),
                active_seconds_delta: 5,
                next: NextRunAction::FinishRun {
                    status: RunStatus::Succeeded,
                },
            },
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_err, RunStoreError::StaleLease { .. }));

    // Valid fenced commit transitions DraftPlan -> WaitForApproval.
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
                output_revision: Some(NewWorkspaceRevision {
                    repo_url: run.repo_url.clone(),
                    base_commit_sha: run.base_commit_sha.clone(),
                    revision_ref: "refs/factory/rev-1".to_owned(),
                    parent_revision_id: claimed.task.input_revision_id,
                }),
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
                    prompt: "Approve plan?".to_owned(),
                    timeout: Duration::from_secs(3600),
                    use_output_revision: true,
                },
            },
            now,
        )
        .await
        .unwrap();

    let waiting = store.get_run(&auth, run.id).await.unwrap();
    let RunStatus::WaitingApproval { approval_id } = waiting.status else {
        panic!("run must wait for approval, got {:?}", waiting.status);
    };

    // SoD (phase 3): once another member exists, the creator cannot self-approve.
    let bob_id = store
        .grant_tenant_access("legacy", "github", "999001", TenantRole::Member, now)
        .await
        .unwrap();
    let bob = factory_core::identity::AuthContext {
        user_id: bob_id,
        role: TenantRole::Member,
        login: "bob".to_owned(),
        ..auth.clone()
    };
    let self_err = store
        .decide_approval_idempotent(
            &auth,
            &IdempotencyKey::parse("approve-self").unwrap(),
            run.id,
            approval_id,
            &ApprovalDecision::Approve { comment: None },
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(self_err, RunStoreError::Forbidden { .. }),
        "{self_err:?}"
    );

    // Approve idempotently -> schedules Implement task.
    let approve_key = IdempotencyKey::parse("approve-pg-1").unwrap();
    let approval = store
        .decide_approval_idempotent(
            &bob,
            &approve_key,
            run.id,
            approval_id,
            &ApprovalDecision::Approve { comment: None },
            now,
        )
        .await
        .unwrap();
    assert_eq!(approval.into_inner().status, ApprovalStatus::Approved);

    let tasks = store.list_tasks(&auth, run.id).await.unwrap();
    // The publishing step's revision must reach the gate and, after
    // approval, the Implement task (#290).
    let published = tasks
        .iter()
        .find(|t| t.state_name == StateName::parse("DraftPlan").unwrap())
        .and_then(|t| t.output_revision_id)
        .expect("DraftPlan must publish a revision");
    let gate = tasks
        .iter()
        .find(|t| t.state_name == StateName::parse("WaitForApproval").unwrap())
        .expect("gate task must exist");
    assert_eq!(gate.input_revision_id, Some(published));
    let implement = tasks
        .iter()
        .find(|t| t.state_name == StateName::parse("Implement").unwrap())
        .expect("Implement task must be scheduled");
    assert_eq!(implement.input_revision_id, Some(published));

    let events = store.list_events(&auth, run.id, 0, 100).await.unwrap();
    let types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    assert!(types.contains(&"RunCreated"));
    assert!(types.contains(&"TaskClaimed"));
    assert!(types.contains(&"ArtifactCreated"));
    assert!(types.contains(&"ApprovalRequested"));
    assert!(types.contains(&"ApprovalGranted"));
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_failed_task_emits_exactly_one_terminal_event(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();

    let req = CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "walking-skeleton".to_owned(),
            workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml").to_owned(),
        },
        target: factory_core::model::RunTarget::Url("/tmp/repo".to_owned()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc1234000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "Build feature".to_owned(),
        verify_command: vec!["cargo".to_owned(), "test".to_owned()],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    };
    let run = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("pg-terminal-1").unwrap(),
            &req,
            now,
        )
        .await
        .unwrap()
        .into_inner();
    let claimed = store
        .claim_next_task(
            &WorkerId::parse("worker-a").unwrap(),
            Duration::from_secs(60),
            now,
        )
        .await
        .unwrap()
        .unwrap();
    store
        .fail_task_fenced(
            FailTaskTransition {
                fence: LeaseFence {
                    run_id: run.id,
                    task_id: claimed.task.id,
                    lease_owner: claimed.lease_owner.clone(),
                    lease_epoch: claimed.lease_epoch,
                },
                task_status: factory_core::model::TaskStatus::Failed,
                error_code: "Boom".to_owned(),
                message: "boom".to_owned().into(),
                artifacts: Vec::new(),
                active_seconds_delta: 1,
            },
            now,
        )
        .await
        .unwrap();

    let events = store.list_events(&auth, run.id, 0, 100).await.unwrap();
    let terminal: Vec<_> = events
        .iter()
        .filter(|e| e.event_type.is_terminal())
        .collect();
    assert_eq!(terminal.len(), 1);
    assert_eq!(terminal[0].event_type.as_str(), "RunCompleted");
    assert_eq!(
        terminal[0]
            .payload_json
            .get("status")
            .and_then(|v| v.as_str()),
        Some("failed")
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_stale_attempt_finish_cannot_overwrite_and_artifact_run_mismatch_rejected(pool: PgPool) {
    let pool_clone = pool.clone();
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let run = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("fence-run").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "w".to_owned(),
                    workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml")
                        .to_owned(),
                },
                target: factory_core::model::RunTarget::Url("/r".to_owned()),
                base_commit_sha: factory_core::ids::CommitSha::parse(
                    "abc0000000000000000000000000000000000000",
                )
                .unwrap(),
                prompt: "p".to_owned(),
                verify_command: vec!["true".to_owned()],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
            },
            t0,
        )
        .await
        .unwrap()
        .into_inner();
    let w1 = WorkerId::parse("w1").unwrap();
    let claimed = store
        .claim_next_task(&w1, Duration::from_secs(30), t0)
        .await
        .unwrap()
        .unwrap();
    let attempt = store
        .record_attempt_started(
            &factory_core::ports::LeaseFence {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: claimed.lease_owner.clone(),
                lease_epoch: claimed.lease_epoch,
            },
            &ExternalExecutionId::for_attempt(run.id, claimed.task.id, 1),
            AttemptKind::Agent,
            t0,
        )
        .await
        .unwrap();

    // Lease expires and is reclaimed: attempt flips to `lease_expired`.
    expire_leases(&store).await;
    store
        .sweep_maintenance(t0 + chrono::Duration::seconds(31), 50)
        .await
        .unwrap();

    // The stale worker finishing now must be fenced out and must not
    // overwrite the recorded `lease_expired` outcome.
    let stale = store
        .record_attempt_finished(
            FinishAttemptRequest {
                attempt_id: attempt.id,
                fence: LeaseFence {
                    run_id: run.id,
                    task_id: claimed.task.id,
                    lease_owner: claimed.lease_owner.clone(),
                    lease_epoch: claimed.lease_epoch,
                },
                status: factory_core::model::AttemptStatus::Completed,
                exit_code: Some(0),
                error_kind: None,
                llm_provider_id: None,
            },
            t0,
        )
        .await
        .unwrap_err();
    assert!(matches!(stale, RunStoreError::StaleLease { .. }));
    let status: String = sqlx::query_scalar("SELECT status FROM task_attempts WHERE id = $1")
        .bind(attempt.id.as_uuid())
        .fetch_one(&pool_clone)
        .await
        .unwrap();
    assert_eq!(status, "lease_expired");

    // Its spend still counts, exactly once.
    let spent = CostUsd::try_from_micros(70_000).unwrap();
    for _ in 0..2 {
        store
            .record_attempt_spend(attempt.id, spent, &[], t0)
            .await
            .unwrap();
    }
    assert_eq!(store.get_run(&auth, run.id).await.unwrap().cost_usd, spent);

    // Artifacts cannot be attached under a run that does not own the task.
    let other = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("fence-run-2").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "w".to_owned(),
                    workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml")
                        .to_owned(),
                },
                target: factory_core::model::RunTarget::Url("/r".to_owned()),
                base_commit_sha: factory_core::ids::CommitSha::parse(
                    "abc0000000000000000000000000000000000000",
                )
                .unwrap(),
                prompt: "p".to_owned(),
                verify_command: vec!["true".to_owned()],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
            },
            t0,
        )
        .await
        .unwrap()
        .into_inner();
    let mismatched = store
        .put_artifact(
            &auth,
            PutArtifactRequest {
                run_id: other.id,
                task_id: claimed.task.id,
                logical_path: RelativeArtifactPath::parse("x.md").unwrap(),
                content_type: "text/markdown".to_owned(),
                body: b"x".to_vec(),
            },
            t0,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        mismatched,
        RunStoreError::InvalidTransition { .. }
    ));
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_event_seq_is_per_run_and_dense_under_concurrent_writers(pool: PgPool) {
    let store = std::sync::Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let mk_req = || CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "w".to_owned(),
            workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml").to_owned(),
        },
        target: factory_core::model::RunTarget::Url("/r".to_owned()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc0000000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "p".to_owned(),
        verify_command: vec!["true".to_owned()],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    };
    let run1 = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("seq-run-1").unwrap(),
            &mk_req(),
            t0,
        )
        .await
        .unwrap()
        .into_inner();
    // Claim run1's task before run2 exists (claim is global, not per-run).
    let claimed = store
        .claim_next_task(&WorkerId::parse("w1").unwrap(), Duration::from_secs(60), t0)
        .await
        .unwrap()
        .unwrap();
    let run2 = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("seq-run-2").unwrap(),
            &mk_req(),
            t0,
        )
        .await
        .unwrap()
        .into_inner();

    // Seq is per-run: both runs start at 1 (a global sequence gave 2 here).
    for run in [&run1, &run2] {
        let events = store.list_events(&auth, run.id, 0, 100).await.unwrap();
        assert_eq!(events.first().map(|e| e.seq), Some(1));
    }

    // Concurrent writers for one run get dense, commit-ordered seqs: no
    // duplicates, no gaps an after_seq poller could skip over.
    assert_eq!(claimed.task.run_id, run1.id);
    let mut handles = Vec::new();
    for i in 0..8 {
        let store = std::sync::Arc::clone(&store);
        let auth = auth.clone();
        handles.push(tokio::spawn(async move {
            store
                .put_artifact(
                    &auth,
                    PutArtifactRequest {
                        run_id: run1.id,
                        task_id: claimed.task.id,
                        logical_path: RelativeArtifactPath::parse(&format!("a{i}.md")).unwrap(),
                        content_type: "text/markdown".to_owned(),
                        body: b"x".to_vec(),
                    },
                    t0,
                )
                .await
                .unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let events = store.list_events(&auth, run1.id, 0, 100).await.unwrap();
    let seqs: Vec<i64> = events.iter().map(|e| e.seq).collect();
    // RunCreated + TaskClaimed + 8 ArtifactCreated, densely 1..=10.
    assert_eq!(seqs, (1..=10).collect::<Vec<_>>());
    // A poller resuming from the middle sees exactly the remainder.
    let rest = store.list_events(&auth, run1.id, 5, 100).await.unwrap();
    assert_eq!(
        rest.iter().map(|e| e.seq).collect::<Vec<_>>(),
        (6..=10).collect::<Vec<_>>()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_disabling_last_usable_admin_refused_when_other_admin_cannot_sign_in(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    store
        .create_local_user(&auth, "alice", "hash", now)
        .await
        .unwrap();
    // Alice can sign in; Bob is a local identity with no credential yet.
    store
        .grant_tenant_access("legacy", "local", "alice", TenantRole::Admin, now)
        .await
        .unwrap();
    store
        .grant_tenant_access("legacy", "local", "bob", TenantRole::Admin, now)
        .await
        .unwrap();
    let err = store
        .set_local_user_disabled(&auth, "alice", true, now)
        .await
        .unwrap_err();
    assert!(
        matches!(err, IdentityStoreError::IdentityConflict { .. }),
        "{err:?}"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_tenant_display_name_follows_idp_rename(pool: PgPool) {
    let store = PgStore::new(pool);
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let login = |name: &str| ExternalIdentity {
        subject: "alice".to_owned(),
        login: name.to_owned(),
        email: None,
    };
    let group = |name: &str| GroupSync {
        external_group_id: "acme".to_owned(),
        name: name.to_owned(),
        role: TenantRole::Member,
    };
    store
        .sync_login("github", &login("Alice Old"), &[group("Acme Old")], now)
        .await
        .unwrap();
    let outcome = store
        .sync_login("github", &login("Alice New"), &[group("Acme New")], now)
        .await
        .unwrap();
    let tenants = store.list_user_tenants(outcome.user_id).await.unwrap();
    let names: Vec<_> = tenants
        .iter()
        .map(|t| (t.kind.as_str(), t.display_name.as_str()))
        .collect();
    assert!(names.contains(&("personal", "Alice New")), "{names:?}");
    assert!(names.contains(&("group", "Acme New")), "{names:?}");
}

async fn pg_agent_limit_fresh_claimed(
    store: &PgStore,
    auth: &factory_core::identity::AuthContext,
    worker: &WorkerId,
    key: &str,
    now: chrono::DateTime<Utc>,
) -> ClaimedTask {
    let _run = store
        .create_run_idempotent(
            auth,
            &IdempotencyKey::parse(key).unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "w".to_owned(),
                    workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml")
                        .to_owned(),
                },
                target: factory_core::model::RunTarget::Url("/r".to_owned()),
                base_commit_sha: factory_core::ids::CommitSha::parse(
                    "abc0000000000000000000000000000000000000",
                )
                .unwrap(),
                prompt: "p".to_owned(),
                verify_command: vec!["cargo".to_owned(), "test".to_owned()],
                limits: RunLimits::builder()
                    .max_agent_invocations(1)
                    .build()
                    .unwrap(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
            },
            now,
        )
        .await
        .unwrap()
        .into_inner();
    store
        .claim_next_task(worker, Duration::from_secs(60), now)
        .await
        .unwrap()
        .unwrap()
}

async fn pg_agent_limit_start(
    store: &PgStore,
    claimed: &ClaimedTask,
    n: u32,
    kind: AttemptKind,
    now: chrono::DateTime<Utc>,
) -> Result<factory_core::model::TaskAttempt, RunStoreError> {
    store
        .record_attempt_started(
            &factory_core::ports::LeaseFence {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: claimed.lease_owner.clone(),
                lease_epoch: claimed.lease_epoch,
            },
            &ExternalExecutionId::for_attempt(claimed.run.id, claimed.task.id, n),
            kind,
            now,
        )
        .await
}

async fn pg_agent_limit_finish(
    store: &PgStore,
    claimed: &ClaimedTask,
    attempt_id: factory_core::ids::AttemptId,
    status: AttemptStatus,
    error_kind: Option<AttemptErrorKind>,
    now: chrono::DateTime<Utc>,
) {
    store
        .record_attempt_finished(
            FinishAttemptRequest {
                attempt_id,
                fence: LeaseFence {
                    run_id: claimed.run.id,
                    task_id: claimed.task.id,
                    lease_owner: claimed.lease_owner.clone(),
                    lease_epoch: claimed.lease_epoch,
                },
                status,
                exit_code: None,
                error_kind,
                llm_provider_id: None,
            },
            now,
        )
        .await
        .unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_max_agent_invocations_counts_only_agent_attempts(pool: PgPool) {
    // Issue #302: command/publish attempts and attempts that failed in
    // pre-flight (harness never started) must not consume
    // `max_agent_invocations`; agent attempts must.
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let w1 = WorkerId::parse("w1").unwrap();

    // Run A: one agent attempt consumes the budget of 1; non-agent
    // attempts are unlimited; the second agent attempt is refused.
    let claimed = pg_agent_limit_fresh_claimed(&store, &auth, &w1, "agent-limit-a", now).await;
    let agent = pg_agent_limit_start(&store, &claimed, 1, AttemptKind::Agent, now)
        .await
        .unwrap();
    pg_agent_limit_finish(
        &store,
        &claimed,
        agent.id,
        AttemptStatus::Completed,
        None,
        now,
    )
    .await;
    for n in 2..=4 {
        pg_agent_limit_start(&store, &claimed, n, AttemptKind::NonAgent, now)
            .await
            .unwrap();
    }
    let refused = pg_agent_limit_start(&store, &claimed, 5, AttemptKind::Agent, now).await;
    assert!(matches!(refused, Err(RunStoreError::BudgetExceeded { .. })));
    // #469: TaskFailed precedes the terminal RunCompleted, so a
    // consumer stopping at the terminal event already saw the reason.
    let events = store
        .list_events(&auth, claimed.run.id, 0, 100)
        .await
        .unwrap();
    let terminal = events.last().unwrap();
    assert!(
        terminal.event_type.is_terminal(),
        "last event must be terminal, got {:?}",
        terminal.event_type
    );
    assert!(
        events
            .iter()
            .any(|e| e.event_type == factory_core::model::RunEventKind::TaskFailed),
        "TaskFailed must precede the terminal event"
    );

    // Run B: an agent attempt that failed in pre-flight never started
    // the harness, so the next agent attempt is still within budget.
    let claimed = pg_agent_limit_fresh_claimed(&store, &auth, &w1, "agent-limit-b", now).await;
    let preflight = pg_agent_limit_start(&store, &claimed, 1, AttemptKind::Agent, now)
        .await
        .unwrap();
    pg_agent_limit_finish(
        &store,
        &claimed,
        preflight.id,
        AttemptStatus::Failed,
        Some(AttemptErrorKind::PrepareFailed),
        now,
    )
    .await;
    pg_agent_limit_start(&store, &claimed, 2, AttemptKind::Agent, now)
        .await
        .unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_retry_attempt_number_ignores_non_real_failures(pool: PgPool) {
    // Issue #386: `retry_attempt_number` (driving `max_attempts`) counts
    // only attempts that really failed; pre-flight, shutdown-cancelled
    // and lease-expired attempts advance only the unique
    // `attempt_number`.
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let w1 = WorkerId::parse("w1").unwrap();
    let claimed = pg_agent_limit_fresh_claimed(&store, &auth, &w1, "retry-number", now).await;

    // NonAgent attempts isolate the retry count from the (limit-1)
    // invocation cap; `max_attempts` applies to every task kind.
    let a1 = pg_agent_limit_start(&store, &claimed, 1, AttemptKind::NonAgent, now)
        .await
        .unwrap();
    assert_eq!((a1.attempt_number, a1.retry_attempt_number), (1, 1));
    pg_agent_limit_finish(
        &store,
        &claimed,
        a1.id,
        AttemptStatus::Failed,
        Some(AttemptErrorKind::PrepareFailed),
        now,
    )
    .await;

    let a2 = pg_agent_limit_start(&store, &claimed, 2, AttemptKind::NonAgent, now)
        .await
        .unwrap();
    assert_eq!((a2.attempt_number, a2.retry_attempt_number), (2, 1));
    pg_agent_limit_finish(
        &store,
        &claimed,
        a2.id,
        AttemptStatus::Cancelled,
        Some(AttemptErrorKind::HarnessError),
        now,
    )
    .await;

    let a3 = pg_agent_limit_start(&store, &claimed, 3, AttemptKind::NonAgent, now)
        .await
        .unwrap();
    assert_eq!((a3.attempt_number, a3.retry_attempt_number), (3, 1));
    pg_agent_limit_finish(
        &store,
        &claimed,
        a3.id,
        AttemptStatus::LeaseExpired,
        None,
        now,
    )
    .await;

    let a4 = pg_agent_limit_start(&store, &claimed, 4, AttemptKind::NonAgent, now)
        .await
        .unwrap();
    assert_eq!((a4.attempt_number, a4.retry_attempt_number), (4, 1));
    pg_agent_limit_finish(
        &store,
        &claimed,
        a4.id,
        AttemptStatus::Failed,
        Some(AttemptErrorKind::HarnessError),
        now,
    )
    .await;

    let a5 = pg_agent_limit_start(&store, &claimed, 5, AttemptKind::NonAgent, now)
        .await
        .unwrap();
    assert_eq!((a5.attempt_number, a5.retry_attempt_number), (5, 2));
}
