#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::Utc;
use factory_core::error::RunStoreError;
use factory_core::ids::{CommitSha, IdempotencyKey};
use factory_core::model::{CreateRunRequest, RunLimits, RunTarget, RunWorkflowSource};
use factory_core::ports::{RunControlStore, RunQueryStore};
use factory_store_pg::PgStore;

mod common;

use common::test_auth;
use sqlx::PgPool;

#[sqlx::test(migrations = "./migrations")]
async fn bare_https_url_cannot_start_a_publishing_workflow(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let request = CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "walking-skeleton".to_owned(),
            workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml").to_owned(),
        },
        target: RunTarget::Url("https://github.com/acme/app".to_owned()),
        base_commit_sha: CommitSha::parse("abc1234000000000000000000000000000000000").unwrap(),
        prompt: "Build feature".to_owned(),
        verify_command: vec!["true".to_owned()],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    };

    let key = IdempotencyKey::parse("bare-url-publish").unwrap();
    let error = store
        .create_run_idempotent(&auth, &key, &request, Utc::now())
        .await
        .unwrap_err();

    assert!(
        matches!(error, RunStoreError::InvalidRepositoryRequest { .. }),
        "{error}"
    );
    assert_eq!(store.list_runs(&auth, 10, None).await.unwrap().len(), 0);
}
