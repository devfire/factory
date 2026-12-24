#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::dsl_exec;
use factory_core::error::StoreError;
use factory_core::ids::{IdempotencyKey, WorkflowId};
use factory_core::model::{
    CreateRunRequest, CreateWorkflowRequest, CreateWorkflowRevisionRequest, IdempotentOutcome,
    NodePosition, RunLimits, RunWorkflowSource, UpdateWorkflowMetadataRequest, WorkflowLayout,
};
use factory_core::ports::{PutArtifactRequest, RunControlStore, RunQueryStore, WorkflowStore};
use factory_store_pg::PgStore;

/// Seeded legacy-tenant auth: inserts the user row the actor FKs require.
async fn test_auth(store: &PgStore, login: &str) -> factory_core::identity::AuthContext {
    let user_id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, created_at) VALUES ($1, now())")
        .bind(user_id)
        .execute(store.pool())
        .await
        .unwrap();
    factory_core::identity::AuthContext {
        user_id,
        tenant_id: uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap(),
        tenant_slug: "legacy".to_owned(),
        role: factory_core::identity::TenantRole::Owner,
        login: login.to_owned(),
    }
}
use sqlx::PgPool;
use std::collections::BTreeMap;

const WF_R1: &str =
    "version: \"1\"\nname: demo-wf\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";
const WF_R2: &str = "version: \"1\"\nname: demo-wf\nstart_at: Step\nstates:\n  Step:\n    type: pass\n    next: Done\n  Done:\n    type: succeed\n";
const WF_OTHER_NAME: &str =
    "version: \"1\"\nname: renamed-wf\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

fn sha(yaml: &str) -> factory_core::ids::Sha256Hex {
    dsl_exec::parse_workflow(yaml).unwrap().1
}

#[sqlx::test(migrations = "./migrations")]
async fn workflow_crud_revisions_idempotency_and_immutable_name(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store, "alice").await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap();

    let mut nodes = BTreeMap::new();
    nodes.insert("Done".to_owned(), NodePosition { x: 100.0, y: 200.0 });
    let create_req = CreateWorkflowRequest {
        name: "demo-wf".to_owned(),
        description: "initial".to_owned(),
        workflow_yaml: WF_R1.to_owned(),
        workflow_sha256: sha(WF_R1),
        layout: Some(WorkflowLayout {
            nodes,
            viewport: None,
        }),
    };

    let k1 = IdempotencyKey::parse("wf-create-1").unwrap();
    let created = store
        .create_workflow_idempotent(&auth, &k1, &create_req, t0)
        .await
        .unwrap();
    let replayed = store
        .create_workflow_idempotent(&auth, &k1, &create_req, t0)
        .await
        .unwrap();
    assert!(matches!(created, IdempotentOutcome::Created(_)));
    assert!(matches!(replayed, IdempotentOutcome::Replayed(_)));
    let detail = created.into_inner();
    assert_eq!(detail.workflow.id, replayed.into_inner().workflow.id);
    assert_eq!(detail.workflow.latest_revision, 1);
    assert_eq!(detail.revision.revision, 1);
    assert!(detail.workflow.archived_at.is_none());

    // Active name conflict under a fresh idempotency key (same tenant,
    // different user: name uniqueness is per tenant).
    let bob_auth = test_auth(&store, "bob").await;
    let k_dup = IdempotencyKey::parse("wf-create-dup").unwrap();
    let conflict = store
        .create_workflow_idempotent(&bob_auth, &k_dup, &create_req, t0)
        .await
        .unwrap_err();
    assert!(matches!(conflict, StoreError::WorkflowNameConflict { ref name } if name == "demo-wf"));

    // Name is immutable across revisions.
    let bad_name = CreateWorkflowRevisionRequest {
        name: "renamed-wf".to_owned(),
        workflow_yaml: WF_OTHER_NAME.to_owned(),
        workflow_sha256: sha(WF_OTHER_NAME),
        layout: None,
        expected_revision: Some(1),
    };
    let err = store
        .create_workflow_revision_idempotent(
            &auth,
            detail.workflow.id,
            &IdempotencyKey::parse("rev-bad-name").unwrap(),
            &bad_name,
            t0,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::WorkflowNameMismatch { .. }));

    // Optimistic concurrency conflict.
    let rev2_stale = CreateWorkflowRevisionRequest {
        name: "demo-wf".to_owned(),
        workflow_yaml: WF_R2.to_owned(),
        workflow_sha256: sha(WF_R2),
        layout: None,
        expected_revision: Some(99),
    };
    let err = store
        .create_workflow_revision_idempotent(
            &auth,
            detail.workflow.id,
            &IdempotencyKey::parse("rev-stale").unwrap(),
            &rev2_stale,
            t0,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        StoreError::WorkflowRevisionConflict {
            expected: 99,
            actual: 1,
            ..
        }
    ));

    // Publish revision 2 idempotently.
    let rev2_req = CreateWorkflowRevisionRequest {
        expected_revision: Some(1),
        ..rev2_stale
    };
    let kr2 = IdempotencyKey::parse("rev-2").unwrap();
    let r2 = store
        .create_workflow_revision_idempotent(&auth, detail.workflow.id, &kr2, &rev2_req, t0)
        .await
        .unwrap();
    let r2_dup = store
        .create_workflow_revision_idempotent(&auth, detail.workflow.id, &kr2, &rev2_req, t0)
        .await
        .unwrap();
    assert!(matches!(r2, IdempotentOutcome::Created(_)));
    assert!(matches!(r2_dup, IdempotentOutcome::Replayed(_)));
    assert_eq!(r2.into_inner().revision, 2);

    // Update description only.
    let updated = store
        .update_workflow_metadata(
            &auth,
            detail.workflow.id,
            &UpdateWorkflowMetadataRequest {
                description: "updated".to_owned(),
            },
            t0,
        )
        .await
        .unwrap();
    assert_eq!(updated.description, "updated");
    assert_eq!(updated.name, "demo-wf");

    // List revisions returns descending order; missing workflow returns 404.
    let revs = store
        .list_workflow_revisions(&auth, detail.workflow.id, 10)
        .await
        .unwrap();
    assert_eq!(
        revs.iter().map(|r| r.revision).collect::<Vec<_>>(),
        vec![2, 1]
    );
    assert!(matches!(
        store
            .list_workflow_revisions(&auth, WorkflowId::new(), 10)
            .await
            .unwrap_err(),
        StoreError::WorkflowNotFound(_)
    ));
}

#[sqlx::test(migrations = "./migrations")]
async fn archive_preserves_lineage_blocks_mutations_and_frees_name(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store, "alice").await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap();

    let create_req = CreateWorkflowRequest {
        name: "demo-wf".to_owned(),
        description: String::new(),
        workflow_yaml: WF_R1.to_owned(),
        workflow_sha256: sha(WF_R1),
        layout: None,
    };
    let wf = store
        .create_workflow_idempotent(
            &auth,
            &IdempotencyKey::parse("a-create").unwrap(),
            &create_req,
            t0,
        )
        .await
        .unwrap()
        .into_inner()
        .workflow;

    // Create a run referencing latest (revision 1).
    let run_req = CreateRunRequest {
        workflow: RunWorkflowSource::Saved {
            workflow_id: wf.id,
            revision: None,
        },
        target: factory_core::model::RunTarget::Url("/tmp/repo".to_owned()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc1234000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "go".to_owned(),
        verify_command: vec![],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    };
    let run_key = IdempotencyKey::parse("a-run-1").unwrap();
    let run = store
        .create_run_idempotent(&auth, &run_key, &run_req, t0)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(run.workflow_id, Some(wf.id));
    assert_eq!(run.workflow_revision, Some(1));

    // Publish revision 2, then replay run creation — must replay revision 1 run!
    let rev2 = CreateWorkflowRevisionRequest {
        name: "demo-wf".to_owned(),
        workflow_yaml: WF_R2.to_owned(),
        workflow_sha256: sha(WF_R2),
        layout: None,
        expected_revision: Some(1),
    };
    store
        .create_workflow_revision_idempotent(
            &auth,
            wf.id,
            &IdempotencyKey::parse("a-rev-2").unwrap(),
            &rev2,
            t0,
        )
        .await
        .unwrap();
    let replayed = store
        .create_run_idempotent(&auth, &run_key, &run_req, t0)
        .await
        .unwrap();
    assert!(
        matches!(replayed, IdempotentOutcome::Replayed(ref r) if r.id == run.id && r.workflow_revision == Some(1))
    );

    // Archive is idempotent, hides from list, keeps get/revisions/runs readable, blocks new mutations/runs.
    store.archive_workflow(&auth, wf.id, t0).await.unwrap();
    store.archive_workflow(&auth, wf.id, t0).await.unwrap();

    assert_eq!(
        store.list_workflows(&auth, None, 50).await.unwrap(),
        [] as [factory_core::model::Workflow; 0]
    );
    assert_eq!(
        store
            .list_workflows(&auth, Some("demo-wf"), 50)
            .await
            .unwrap(),
        [] as [factory_core::model::Workflow; 0]
    );
    let fetched = store.get_workflow(&auth, wf.id).await.unwrap();
    assert!(fetched.workflow.archived_at.is_some());
    assert_eq!(
        store
            .list_workflow_revisions(&auth, wf.id, 10)
            .await
            .unwrap()
            .len(),
        2
    );
    let runs = store
        .list_runs_for_workflow(&auth, wf.id, 10)
        .await
        .unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].workflow_id, Some(wf.id));

    // Replay of pre-archive run still succeeds; new run is rejected.
    assert!(matches!(
        store
            .create_run_idempotent(&auth, &run_key, &run_req, t0)
            .await
            .unwrap(),
        IdempotentOutcome::Replayed(_)
    ));
    assert!(matches!(
        store.create_run_idempotent(&auth, &IdempotencyKey::parse("a-run-new").unwrap(), &run_req, t0).await.unwrap_err(),
        StoreError::WorkflowArchived(id) if id == wf.id
    ));
    assert!(matches!(
        store.create_workflow_revision_idempotent(&auth, wf.id, &IdempotencyKey::parse("a-rev-3").unwrap(), &rev2, t0).await.unwrap_err(),
        StoreError::WorkflowArchived(id) if id == wf.id
    ));
    assert!(matches!(
        store.update_workflow_metadata(&auth,wf.id, &UpdateWorkflowMetadataRequest { description: "x".to_owned() }, t0).await.unwrap_err(),
        StoreError::WorkflowArchived(id) if id == wf.id
    ));

    // Archived name can be reused for a new workflow.
    let reused = store
        .create_workflow_idempotent(
            &auth,
            &IdempotencyKey::parse("a-reuse").unwrap(),
            &create_req,
            t0,
        )
        .await
        .unwrap()
        .into_inner();
    assert_ne!(reused.workflow.id, wf.id);
    assert_eq!(reused.workflow.name, "demo-wf");
}

/// Auth for a freshly inserted second tenant (the legacy helper above
/// always returns the seeded legacy tenant).
async fn test_auth_other_tenant(
    store: &PgStore,
    login: &str,
) -> factory_core::identity::AuthContext {
    let tenant_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tenants (id, kind, display_name, slug) VALUES ($1, 'personal', $2, $3)",
    )
    .bind(tenant_id)
    .bind(login)
    .bind(format!("github-user-{login}"))
    .execute(store.pool())
    .await
    .unwrap();
    let user_id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, created_at) VALUES ($1, now())")
        .bind(user_id)
        .execute(store.pool())
        .await
        .unwrap();
    factory_core::identity::AuthContext {
        user_id,
        tenant_id,
        tenant_slug: format!("github-user-{login}"),
        role: factory_core::identity::TenantRole::Owner,
        login: login.to_owned(),
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn cross_tenant_isolation_both_ways(pool: PgPool) {
    use factory_core::ids::RelativeArtifactPath;
    use factory_core::ports::ArtifactStore;

    let store = PgStore::new(pool);
    let alice = test_auth(&store, "alice").await;
    let bob = test_auth_other_tenant(&store, "bob").await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap();

    let create_req = CreateWorkflowRequest {
        name: "demo-wf".to_owned(),
        description: "alice's".to_owned(),
        workflow_yaml: WF_R1.to_owned(),
        workflow_sha256: sha(WF_R1),
        layout: None,
    };
    let detail = store
        .create_workflow_idempotent(
            &alice,
            &IdempotencyKey::parse("x-wf-1").unwrap(),
            &create_req,
            t0,
        )
        .await
        .unwrap()
        .into_inner();
    let wf_id = detail.workflow.id;

    let run_req = CreateRunRequest {
        workflow: RunWorkflowSource::Saved {
            workflow_id: wf_id,
            revision: None,
        },
        target: factory_core::model::RunTarget::Url("/tmp/repo".to_owned()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc1234000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "go".to_owned(),
        verify_command: vec![],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    };
    let run = store
        .create_run_idempotent(
            &alice,
            &IdempotencyKey::parse("x-run-1").unwrap(),
            &run_req,
            t0,
        )
        .await
        .unwrap()
        .into_inner();
    let task_id = store.list_tasks(&alice, run.id).await.unwrap()[0].id;
    let artifact = store
        .put_artifact(
            &alice,
            PutArtifactRequest {
                run_id: run.id,
                task_id,
                logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
                content_type: "text/markdown".to_owned(),
                body: b"# Plan".to_vec(),
            },
            t0,
        )
        .await
        .unwrap();

    // Bob sees none of alice's rows (NotFound / empty, never Forbidden).
    assert!(matches!(
        store.get_workflow(&bob, wf_id).await.unwrap_err(),
        StoreError::WorkflowNotFound(_)
    ));
    assert!(matches!(
        store
            .get_workflow_revision(&bob, wf_id, 1)
            .await
            .unwrap_err(),
        StoreError::WorkflowRevisionNotFound { .. }
    ));
    assert_eq!(
        store.list_workflows(&bob, None, 50).await.unwrap(),
        Vec::new()
    );
    assert!(matches!(
        store
            .list_workflow_revisions(&bob, wf_id, 10)
            .await
            .unwrap_err(),
        StoreError::WorkflowNotFound(_)
    ));
    assert!(matches!(
        store.get_run(&bob, run.id).await.unwrap_err(),
        StoreError::RunNotFound(_)
    ));
    assert!(store.list_runs(&bob, 50).await.unwrap().is_empty());
    assert!(store.list_tasks(&bob, run.id).await.unwrap().is_empty());
    assert!(
        store
            .list_events(&bob, run.id, 0, 100)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.list_artifact_summaries(&bob, run.id).await.unwrap(),
        Vec::new()
    );
    assert!(matches!(
        store.get_artifact(&bob, artifact.id).await.unwrap_err(),
        StoreError::ArtifactNotFound(_)
    ));
    assert!(matches!(
        store
            .list_runs_for_workflow(&bob, wf_id, 10)
            .await
            .unwrap_err(),
        StoreError::WorkflowNotFound(_)
    ));
    assert!(matches!(
        store
            .decide_approval_idempotent(
                &bob,
                &IdempotencyKey::parse("x-decide").unwrap(),
                run.id,
                factory_core::ids::ApprovalId::new(),
                &factory_core::model::ApprovalDecision::Approve { comment: None },
                t0
            )
            .await
            .unwrap_err(),
        StoreError::RunNotFound(_)
    ));
    assert!(matches!(
        store.archive_workflow(&bob, wf_id, t0).await.unwrap_err(),
        StoreError::WorkflowNotFound(_)
    ));
    assert!(matches!(
        store
            .update_workflow_metadata(
                &bob,
                wf_id,
                &UpdateWorkflowMetadataRequest {
                    description: "x".to_owned()
                },
                t0
            )
            .await
            .unwrap_err(),
        StoreError::WorkflowNotFound(_)
    ));

    // Bob cannot run alice's saved workflow, but CAN reuse the same
    // active name in his own tenant (per-tenant uniqueness).
    let bob_run_req = CreateRunRequest {
        workflow: RunWorkflowSource::Saved {
            workflow_id: wf_id,
            revision: None,
        },
        target: factory_core::model::RunTarget::Url("/tmp/repo".to_owned()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc1234000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "go".to_owned(),
        verify_command: vec![],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    };
    assert!(matches!(
        store
            .create_run_idempotent(
                &bob,
                &IdempotencyKey::parse("x-run-bob").unwrap(),
                &bob_run_req,
                t0
            )
            .await
            .unwrap_err(),
        StoreError::WorkflowNotFound(_)
    ));
    let bob_detail = store
        .create_workflow_idempotent(
            &bob,
            &IdempotencyKey::parse("x-wf-bob").unwrap(),
            &create_req,
            t0,
        )
        .await
        .unwrap()
        .into_inner();
    assert_eq!(bob_detail.workflow.name, "demo-wf");

    // Reverse direction: alice cannot see bob's workflow either.
    assert!(matches!(
        store
            .get_workflow(&alice, bob_detail.workflow.id)
            .await
            .unwrap_err(),
        StoreError::WorkflowNotFound(_)
    ));
    let alice_names: Vec<String> = store
        .list_workflows(&alice, None, 50)
        .await
        .unwrap()
        .into_iter()
        .map(|w| w.name)
        .collect();
    assert_eq!(alice_names, vec!["demo-wf".to_owned()]);
}

#[sqlx::test(migrations = "./migrations")]
async fn composite_tenant_fk_rejects_cross_tenant_references(pool: PgPool) {
    let store = PgStore::new(pool);
    let alice = test_auth(&store, "alice").await;
    let bob = test_auth_other_tenant(&store, "bob").await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap();

    let create_req = CreateWorkflowRequest {
        name: "demo-wf".to_owned(),
        description: String::new(),
        workflow_yaml: WF_R1.to_owned(),
        workflow_sha256: sha(WF_R1),
        layout: None,
    };
    let detail = store
        .create_workflow_idempotent(
            &alice,
            &IdempotencyKey::parse("fk-wf-1").unwrap(),
            &create_req,
            t0,
        )
        .await
        .unwrap()
        .into_inner();

    // A revision in bob's tenant cannot attach to alice's workflow.
    let bad_rev = sqlx::query(
        "INSERT INTO workflow_revisions (tenant_id, workflow_id, revision, workflow_yaml, workflow_sha256, created_by, created_at) \
         VALUES ($1, $2, 99, 'y', 'a', 'bob', now())",
    )
    .bind(bob.tenant_id)
    .bind(detail.workflow.id.as_uuid())
    .execute(store.pool())
    .await;
    assert!(
        bad_rev.is_err(),
        "cross-tenant revision insert must fail the composite FK"
    );

    // A run in bob's tenant cannot reference alice's workflow revision.
    let bad_run = sqlx::query(
        "INSERT INTO workflow_runs (id, tenant_id, workflow_id, workflow_revision, workflow_name, workflow_yaml, workflow_sha256, repo_url, base_commit_sha, prompt, requested_by, status, limits_json, created_at, updated_at, wall_clock_deadline_at) \
         VALUES ($1, $2, $3, 1, 'demo-wf', 'y', 'a', '/tmp/r', 'abc', 'p', 'bob', 'pending', '{}'::jsonb, now(), now(), now() + interval '1 hour')",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(bob.tenant_id)
    .bind(detail.workflow.id.as_uuid())
    .execute(store.pool())
    .await;
    assert!(
        bad_run.is_err(),
        "cross-tenant run insert must fail the composite FK"
    );

    // Sanity: bob's own run referencing bob's own revision inserts fine —
    // proven indirectly by the scoped create path in the isolation test.
}
