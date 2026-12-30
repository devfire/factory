//! Regression tests for the distinct inline-snapshot query (#478): one
//! inline run followed by 500 saved-workflow runs must still list the
//! inline definition exactly once — the old newest-N-runs scan dropped
//! it from the page while the SQL count still saw it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::ids::IdempotencyKey;
use factory_core::model::{CreateWorkflowRequest, RunLimits};
use factory_core::ports::{RunControlStore, RunQueryStore, WorkflowStore};
use factory_store_pg::PgStore;
use sqlx::PgPool;

mod common;

use common::test_auth;

const WORKFLOW: &str =
    "version: \"1\"\nname: sweep\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

#[sqlx::test(migrations = "./migrations")]
async fn older_inline_definition_survives_newer_saved_runs(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();

    let inline = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("inline-1").unwrap(),
            &factory_core::model::CreateRunRequest {
                workflow: factory_core::model::RunWorkflowSource::Inline {
                    workflow_name: "inline-wf".to_owned(),
                    workflow_yaml: WORKFLOW.to_owned(),
                },
                target: factory_core::model::RunTarget::Url(
                    "ssh://git@github.com/org/repo.git".to_owned(),
                ),
                base_commit_sha: factory_core::ids::CommitSha::parse(
                    "0123456789abcdef0123456789abcdef01234567",
                )
                .unwrap(),
                prompt: "work".to_owned(),
                verify_command: vec!["true".to_owned()],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
            },
            now,
        )
        .await
        .unwrap()
        .into_inner();
    assert!(inline.workflow_id.is_none());

    let (_, sha) = factory_core::dsl_exec::parse_workflow(WORKFLOW).unwrap();
    let workflow = store
        .create_workflow_idempotent(
            &auth,
            &IdempotencyKey::parse("snap-wf").unwrap(),
            &CreateWorkflowRequest {
                name: "sweep".to_owned(),
                description: String::new(),
                workflow_yaml: WORKFLOW.to_owned(),
                workflow_sha256: sha,
                layout: None,
            },
            now,
        )
        .await
        .unwrap()
        .into_inner()
        .workflow;

    // 500 newer runs (revision r1) of the saved workflow.
    sqlx::query(
        "INSERT INTO workflow_runs (id, tenant_id, workflow_id, workflow_revision, workflow_name, \
             workflow_yaml, workflow_sha256, repo_url, base_commit_sha, prompt, requested_by, \
             status, limits_json, created_at, updated_at, wall_clock_deadline_at) \
         SELECT gen_random_uuid(), tenant_id, $2, 1, workflow_name, workflow_yaml, \
             workflow_sha256, repo_url, base_commit_sha, prompt, requested_by, status, \
             limits_json, created_at + s * interval '1 second', updated_at, \
             wall_clock_deadline_at \
         FROM workflow_runs, generate_series(1, 500) AS s WHERE id = $1",
    )
    .bind(inline.id.as_uuid())
    .bind(workflow.id.as_uuid())
    .execute(store.pool())
    .await
    .unwrap();

    let snapshots = store.list_inline_snapshots(&auth, 500).await.unwrap();
    assert_eq!(
        snapshots.len(),
        1,
        "one distinct inline definition, however many saved runs followed"
    );
    assert_eq!(snapshots[0].workflow_sha256, inline.workflow_sha256);
    assert_eq!(snapshots[0].runs_count, 1);
    assert_eq!(snapshots[0].workflow_name, "inline-wf");
}
