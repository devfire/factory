//! Core PostgreSQL invariants for work intake (issue #146 Phase 1):
//! active deduplication, priority ranking, atomic per-repo concurrency cap,
//! `AFTER UPDATE` run-sync trigger + PR URL preservation, retry dedup guard,
//! and generation-fenced coalesced outbox leasing.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration as StdDuration;

use chrono::{Duration, TimeZone, Utc};
use factory_core::error::StoreError;
use factory_core::forge::{ForgeAccountType, VerifiedInstallation};
use factory_core::identity::{AuthContext, ExternalIdentity, IdentityStore, TenantRole};
use factory_core::ids::{CommitSha, IdempotencyKey, RepositoryId, WorkflowId};
use factory_core::intake::{
    DispatchOutcome, EnqueueOutcome, NewWorkItem, StatusOutboxStore, WorkItemCreator,
    WorkItemStatus, WorkItemStore, WorkPriority, WorkSourceKind,
};
use factory_core::model::{CreateWorkflowRequest, LimitCeiling};
use factory_core::ports::WorkflowStore;
use factory_core::repository::{NewRepository, RepositorySettings, RepositoryStore};
use factory_store_pg::PgStore;
use sqlx::PgPool;

const WF_YAML: &str =
    "version: \"1\"\nname: intake-wf\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

fn t0() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 24, 12, 0, 0).unwrap()
}

async fn setup(pool: PgPool) -> (PgStore, AuthContext, RepositoryId, WorkflowId) {
    let store = PgStore::new(pool);
    let login = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "42".to_owned(),
                login: "alice".to_owned(),
                email: None,
            },
            &[],
            t0(),
        )
        .await
        .unwrap();
    let auth = AuthContext {
        user_id: login.user_id,
        tenant_id: login.personal_tenant_id,
        tenant_slug: "alice".to_owned(),
        role: TenantRole::Owner,
        login: "alice".to_owned(),
    };
    let conn = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: 77,
                account_id: 77,
                account_login: "acme".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            t0(),
        )
        .await
        .unwrap();
    let repo = store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id: conn.id,
                forge_repository_id: 7700,
                owner: "acme".to_owned(),
                name: "demo".to_owned(),
                clone_url: "https://github.com/acme/demo.git".to_owned(),
                settings: RepositorySettings {
                    max_concurrent_runs: 1,
                    ..RepositorySettings::default()
                },
            },
            t0(),
        )
        .await
        .unwrap();
    let (_, workflow_sha256) = factory_core::dsl_exec::parse_workflow(WF_YAML).unwrap();
    let wf = store
        .create_workflow_idempotent(
            &auth,
            &IdempotencyKey::parse("wf-create").unwrap(),
            &CreateWorkflowRequest {
                name: "intake-wf".to_owned(),
                description: String::new(),
                workflow_yaml: WF_YAML.to_owned(),
                workflow_sha256,
                layout: None,
            },
            t0(),
        )
        .await
        .unwrap()
        .into_inner();
    (store, auth, repo.id, wf.workflow.id)
}

fn new_item(
    auth: &AuthContext,
    repo_id: RepositoryId,
    wf_id: WorkflowId,
    title: &str,
    priority: WorkPriority,
    dedup: Option<&str>,
    github_issue: Option<u64>,
) -> NewWorkItem {
    NewWorkItem {
        tenant_id: auth.tenant_id,
        repository_id: repo_id,
        rule_id: None,
        schedule_id: None,
        source_id: None,
        source_kind: if github_issue.is_some() {
            WorkSourceKind::GithubIssue
        } else {
            WorkSourceKind::Manual
        },
        external_dedup_key: dedup.map(str::to_owned),
        external_id: github_issue.map(|n| n.to_string()),
        external_url: github_issue.map(|n| format!("https://github.com/acme/demo/issues/{n}")),
        external_issue_number: github_issue,
        trigger_comment_id: None,
        title: title.to_owned(),
        body: String::new(),
        prompt: format!("Prompt for {title}"),
        target_ref: "main".to_owned(),
        workflow_id: Some(wf_id),
        verify_command: Vec::new(),
        limits: LimitCeiling::default(),
        priority,
        initial_status: WorkItemStatus::Queued,
        triage_required: false,
        creator: WorkItemCreator::User {
            user_id: auth.user_id,
            login: auth.login.clone(),
        },
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn backlog_dedup_concurrency_trigger_retry_and_outbox(pool: PgPool) {
    let (store, auth, repo_id, wf_id) = setup(pool).await;

    // 1. Active dedup + priority ordering.
    let low = match store
        .enqueue_work_item(
            &new_item(
                &auth,
                repo_id,
                wf_id,
                "low",
                WorkPriority::Low,
                Some("k:1"),
                None,
            ),
            t0(),
        )
        .await
        .unwrap()
    {
        EnqueueOutcome::Enqueued(item) => *item,
        EnqueueOutcome::Deduplicated(_) => panic!("expected new item"),
    };
    let dup = store
        .enqueue_work_item(
            &new_item(
                &auth,
                repo_id,
                wf_id,
                "dup",
                WorkPriority::Urgent,
                Some("k:1"),
                None,
            ),
            t0(),
        )
        .await
        .unwrap();
    assert_eq!(dup, EnqueueOutcome::Deduplicated(low.id));

    let urgent = match store
        .enqueue_work_item(
            &new_item(
                &auth,
                repo_id,
                wf_id,
                "urgent",
                WorkPriority::Urgent,
                None,
                Some(19),
            ),
            t0() + Duration::seconds(1),
        )
        .await
        .unwrap()
    {
        EnqueueOutcome::Enqueued(item) => *item,
        EnqueueOutcome::Deduplicated(_) => panic!("expected new item"),
    };

    // Candidate scan caps per-repo candidates to available slots (`max_concurrent_runs = 1`)
    // and picks `urgent` ahead of `low`.
    let candidates = store
        .list_dispatch_candidates(t0() + Duration::seconds(2), 10)
        .await
        .unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].work_item_id, urgent.id);

    // 2. Concurrent dispatch across two replicas respects max_concurrent_runs = 1.
    let low_candidate = factory_core::intake::DispatchCandidate {
        work_item_id: low.id,
        tenant_id: auth.tenant_id,
        repository_id: repo_id,
        target_ref: "main".to_owned(),
        dispatch_error_count: 0,
    };
    let sha = CommitSha::parse(&"a".repeat(40)).unwrap();
    let (r1, r2) = tokio::join!(
        store.dispatch_work_item(&candidates[0], &sha, t0() + Duration::seconds(2)),
        store.dispatch_work_item(&low_candidate, &sha, t0() + Duration::seconds(2)),
    );
    let pair = [candidates[0].work_item_id, low_candidate.work_item_id];
    let mut dispatched = Vec::new();
    for (idx, res) in [r1.unwrap(), r2.unwrap()].into_iter().enumerate() {
        if let DispatchOutcome::Dispatched(run_id) = res {
            dispatched.push((pair[idx], run_id));
        }
    }
    assert_eq!(
        dispatched.len(),
        1,
        "max_concurrent_runs=1 must dispatch at most one"
    );
    let (first_item_id, run_id) = dispatched[0];

    // 3. AFTER UPDATE trigger syncs terminal status + preserves change_request_url via COALESCE.
    sqlx::query(
        "UPDATE workflow_runs SET change_request_url = 'https://github.com/acme/demo/pull/9' \
         WHERE id = $1",
    )
    .bind(run_id.as_uuid())
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query("UPDATE workflow_runs SET status = 'failed' WHERE id = $1")
        .bind(run_id.as_uuid())
        .execute(store.pool())
        .await
        .unwrap();
    let synced = store.get_work_item(&auth, first_item_id).await.unwrap();
    assert_eq!(synced.status, WorkItemStatus::Failed);
    let pr_url: Option<String> =
        sqlx::query_scalar("SELECT change_request_url FROM workflow_runs WHERE id = $1")
            .bind(run_id.as_uuid())
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(
        pr_url.as_deref(),
        Some("https://github.com/acme/demo/pull/9")
    );

    // 4. Retry works on failed item and blocks active-dedup conflict with WorkItemConflict.
    let retried = store
        .retry_work_item(&auth, first_item_id, t0() + Duration::seconds(5))
        .await
        .unwrap();
    assert_eq!(retried.status, WorkItemStatus::Queued);
    assert_eq!(retried.dispatch_attempts, 1);

    if first_item_id != low.id {
        store
            .cancel_work_item(&auth, low.id, t0() + Duration::seconds(6))
            .await
            .unwrap();
        let _fresh = store
            .enqueue_work_item(
                &new_item(
                    &auth,
                    repo_id,
                    wf_id,
                    "fresh",
                    WorkPriority::Normal,
                    Some("k:1"),
                    None,
                ),
                t0() + Duration::seconds(7),
            )
            .await
            .unwrap();
        let err = store
            .retry_work_item(&auth, low.id, t0() + Duration::seconds(8))
            .await
            .unwrap_err();
        assert!(
            matches!(err, StoreError::WorkItemConflict { .. }),
            "got {err:?}"
        );
    }

    // 5. Generation-fenced coalesced outbox: `urgent` is a GitHub issue so it has an outbox row.
    let claimed = store
        .claim_due_outbox(StdDuration::from_secs(60), 10)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let first_claim = &claimed[0];
    assert_eq!(first_claim.work_item_id, urgent.id);

    // Bump generation while first_claim is in flight (simulating a concurrent status change).
    sqlx::query(
        "UPDATE intake_status_outbox SET generation = generation + 1 WHERE work_item_id = $1",
    )
    .bind(urgent.id.as_uuid())
    .execute(store.pool())
    .await
    .unwrap();

    // Completing the stale generation must keep the row pending for immediate re-claim.
    store
        .mark_delivered(
            first_claim.work_item_id,
            first_claim.claim_token,
            first_claim.generation,
            Some(4242),
            t0() + Duration::seconds(10),
        )
        .await
        .unwrap();
    let reclaimed = store
        .claim_due_outbox(StdDuration::from_secs(60), 10)
        .await
        .unwrap();
    assert_eq!(reclaimed.len(), 1, "newer generation must remain claimable");
    assert!(reclaimed[0].generation > first_claim.generation);
    store
        .mark_delivered(
            reclaimed[0].work_item_id,
            reclaimed[0].claim_token,
            reclaimed[0].generation,
            Some(4242),
            t0() + Duration::seconds(11),
        )
        .await
        .unwrap();
    let empty = store
        .claim_due_outbox(StdDuration::from_secs(60), 10)
        .await
        .unwrap();
    assert_eq!(empty.len(), 0);
}
