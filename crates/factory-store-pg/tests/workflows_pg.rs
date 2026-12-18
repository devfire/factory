#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::dsl_exec;
use factory_core::error::StoreError;
use factory_core::ids::{IdempotencyKey, WorkflowId};
use factory_core::model::{
    CreateRunRequest, CreateWorkflowRequest, CreateWorkflowRevisionRequest, IdempotentOutcome,
    NodePosition, RunLimits, RunWorkflowSource, UpdateWorkflowMetadataRequest, WorkflowLayout,
};
use factory_core::ports::{RunStore, WorkflowStore};
use factory_store_pg::PgStore;
use sqlx::PgPool;
use std::collections::BTreeMap;

const WF_R1: &str = "version: \"1\"\nname: demo-wf\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";
const WF_R2: &str = "version: \"1\"\nname: demo-wf\nstart_at: Step\nstates:\n  Step:\n    type: pass\n    next: Done\n  Done:\n    type: succeed\n";
const WF_OTHER_NAME: &str = "version: \"1\"\nname: renamed-wf\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

fn sha(yaml: &str) -> factory_core::ids::Sha256Hex {
    dsl_exec::parse_workflow(yaml).unwrap().1
}

#[sqlx::test(migrations = "./migrations")]
async fn workflow_crud_revisions_idempotency_and_immutable_name(pool: PgPool) {
    let store = PgStore::new(pool);
    let t0 = Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap();

    let mut nodes = BTreeMap::new();
    nodes.insert("Done".to_owned(), NodePosition { x: 100.0, y: 200.0 });
    let create_req = CreateWorkflowRequest {
        name: "demo-wf".to_owned(),
        description: "initial".to_owned(),
        workflow_yaml: WF_R1.to_owned(),
        workflow_sha256: sha(WF_R1),
        layout: Some(WorkflowLayout { nodes, viewport: None }),
    };

    let k1 = IdempotencyKey::parse("wf-create-1").unwrap();
    let created = store.create_workflow_idempotent("alice", &k1, &create_req, t0).await.unwrap();
    let replayed = store.create_workflow_idempotent("alice", &k1, &create_req, t0).await.unwrap();
    assert!(matches!(created, IdempotentOutcome::Created(_)));
    assert!(matches!(replayed, IdempotentOutcome::Replayed(_)));
    let detail = created.into_inner();
    assert_eq!(detail.workflow.id, replayed.into_inner().workflow.id);
    assert_eq!(detail.workflow.latest_revision, 1);
    assert_eq!(detail.revision.revision, 1);
    assert!(detail.workflow.archived_at.is_none());

    // Active name conflict under a fresh idempotency key.
    let k_dup = IdempotencyKey::parse("wf-create-dup").unwrap();
    let conflict = store.create_workflow_idempotent("bob", &k_dup, &create_req, t0).await.unwrap_err();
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
        .create_workflow_revision_idempotent("alice", detail.workflow.id, &IdempotencyKey::parse("rev-bad-name").unwrap(), &bad_name, t0)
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
        .create_workflow_revision_idempotent("alice", detail.workflow.id, &IdempotencyKey::parse("rev-stale").unwrap(), &rev2_stale, t0)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::WorkflowRevisionConflict { expected: 99, actual: 1, .. }));

    // Publish revision 2 idempotently.
    let rev2_req = CreateWorkflowRevisionRequest {
        expected_revision: Some(1),
        ..rev2_stale
    };
    let kr2 = IdempotencyKey::parse("rev-2").unwrap();
    let r2 = store.create_workflow_revision_idempotent("alice", detail.workflow.id, &kr2, &rev2_req, t0).await.unwrap();
    let r2_dup = store.create_workflow_revision_idempotent("alice", detail.workflow.id, &kr2, &rev2_req, t0).await.unwrap();
    assert!(matches!(r2, IdempotentOutcome::Created(_)));
    assert!(matches!(r2_dup, IdempotentOutcome::Replayed(_)));
    assert_eq!(r2.into_inner().revision, 2);

    // Update description only.
    let updated = store
        .update_workflow_metadata(
            detail.workflow.id,
            &UpdateWorkflowMetadataRequest { description: "updated".to_owned() },
            t0,
        )
        .await
        .unwrap();
    assert_eq!(updated.description, "updated");
    assert_eq!(updated.name, "demo-wf");

    // List revisions returns descending order; missing workflow returns 404.
    let revs = store.list_workflow_revisions(detail.workflow.id, 10).await.unwrap();
    assert_eq!(revs.iter().map(|r| r.revision).collect::<Vec<_>>(), vec![2, 1]);
    assert!(matches!(
        store.list_workflow_revisions(WorkflowId::new(), 10).await.unwrap_err(),
        StoreError::WorkflowNotFound(_)
    ));
}

#[sqlx::test(migrations = "./migrations")]
async fn archive_preserves_lineage_blocks_mutations_and_frees_name(pool: PgPool) {
    let store = PgStore::new(pool);
    let t0 = Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap();

    let create_req = CreateWorkflowRequest {
        name: "demo-wf".to_owned(),
        description: String::new(),
        workflow_yaml: WF_R1.to_owned(),
        workflow_sha256: sha(WF_R1),
        layout: None,
    };
    let wf = store
        .create_workflow_idempotent("alice", &IdempotencyKey::parse("a-create").unwrap(), &create_req, t0)
        .await
        .unwrap()
        .into_inner()
        .workflow;

    // Create a run referencing latest (revision 1).
    let run_req = CreateRunRequest {
        workflow: RunWorkflowSource::Saved { workflow_id: wf.id, revision: None },
        repo_url: "/tmp/repo".to_owned(),
        base_commit_sha: "abc1234".to_owned(),
        prompt: "go".to_owned(),
        verify_command: vec![],
        limits: RunLimits::default(),
    };
    let run_key = IdempotencyKey::parse("a-run-1").unwrap();
    let run = store.create_run_idempotent("alice", &run_key, &run_req, t0).await.unwrap().into_inner();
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
    store.create_workflow_revision_idempotent("alice", wf.id, &IdempotencyKey::parse("a-rev-2").unwrap(), &rev2, t0).await.unwrap();
    let replayed = store.create_run_idempotent("alice", &run_key, &run_req, t0).await.unwrap();
    assert!(matches!(replayed, IdempotentOutcome::Replayed(ref r) if r.id == run.id && r.workflow_revision == Some(1)));

    // Archive is idempotent, hides from list, keeps get/revisions/runs readable, blocks new mutations/runs.
    store.archive_workflow(wf.id, t0).await.unwrap();
    store.archive_workflow(wf.id, t0).await.unwrap();

    assert_eq!(
        store.list_workflows(None, 50).await.unwrap(),
        [] as [factory_core::model::Workflow; 0]
    );
    assert_eq!(
        store.list_workflows(Some("demo-wf"), 50).await.unwrap(),
        [] as [factory_core::model::Workflow; 0]
    );
    let fetched = store.get_workflow(wf.id).await.unwrap();
    assert!(fetched.workflow.archived_at.is_some());
    assert_eq!(store.list_workflow_revisions(wf.id, 10).await.unwrap().len(), 2);
    let runs = store.list_runs_for_workflow(wf.id, 10).await.unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].workflow_id, Some(wf.id));

    // Replay of pre-archive run still succeeds; new run is rejected.
    assert!(matches!(
        store.create_run_idempotent("alice", &run_key, &run_req, t0).await.unwrap(),
        IdempotentOutcome::Replayed(_)
    ));
    assert!(matches!(
        store.create_run_idempotent("alice", &IdempotencyKey::parse("a-run-new").unwrap(), &run_req, t0).await.unwrap_err(),
        StoreError::WorkflowArchived(id) if id == wf.id
    ));
    assert!(matches!(
        store.create_workflow_revision_idempotent("alice", wf.id, &IdempotencyKey::parse("a-rev-3").unwrap(), &rev2, t0).await.unwrap_err(),
        StoreError::WorkflowArchived(id) if id == wf.id
    ));
    assert!(matches!(
        store.update_workflow_metadata(wf.id, &UpdateWorkflowMetadataRequest { description: "x".to_owned() }, t0).await.unwrap_err(),
        StoreError::WorkflowArchived(id) if id == wf.id
    ));

    // Archived name can be reused for a new workflow.
    let reused = store
        .create_workflow_idempotent("alice", &IdempotencyKey::parse("a-reuse").unwrap(), &create_req, t0)
        .await
        .unwrap()
        .into_inner();
    assert_ne!(reused.workflow.id, wf.id);
    assert_eq!(reused.workflow.name, "demo-wf");
}
