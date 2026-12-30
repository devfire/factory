//! Regression test for #548: replacing workflow bindings while the
//! connection is being deleted must answer `LlmProviderNotFound`, not a
//! backend error from the FK violation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::error::LlmProviderStoreError;
use factory_core::ids::IdempotencyKey;
use factory_core::llm_provider::{LlmProviderKind, LlmProviderStore, NewLlmProviderConnection};
use factory_core::model::CreateWorkflowRequest;
use factory_core::ports::WorkflowStore;
use factory_store_pg::PgStore;
use sqlx::PgPool;
use uuid::Uuid;

mod common;

use common::test_auth;

const WORKFLOW: &str =
    "version: \"1\"\nname: race\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

#[sqlx::test(migrations = "./migrations")]
async fn replace_bindings_against_a_deleted_connection_is_not_found(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();

    let (_, sha) = factory_core::dsl_exec::parse_workflow(WORKFLOW).unwrap();
    let workflow = store
        .create_workflow_idempotent(
            &auth,
            &IdempotencyKey::parse("binding-race-wf").unwrap(),
            &CreateWorkflowRequest {
                name: "race".to_owned(),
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

    let conn = store
        .insert_connection(
            &auth,
            &NewLlmProviderConnection {
                id: Uuid::new_v4(),
                kind: LlmProviderKind::parse(LlmProviderKind::OPENROUTER).unwrap(),
                display_name: "race-key".to_owned(),
                key_label: Some("sk-…1234".to_owned()),
                account_label: None,
                config_json: serde_json::json!({}),
                secret_encrypted: Some(vec![1, 2, 3, 4]),
                key_id: Some("k1".to_owned()),
                provider_expires_at: None,
            },
            now,
        )
        .await
        .unwrap();

    // Delete the connection in an open transaction.
    let mut delete_tx = store.pool().begin().await.unwrap();
    sqlx::query("DELETE FROM llm_providers WHERE tenant_id = $1 AND id = $2")
        .bind(auth.tenant_id)
        .bind(conn.id)
        .execute(&mut *delete_tx)
        .await
        .unwrap();

    // Replace the workflow bindings in another task: it must wait for
    // the delete to settle, then report the connection as not found.
    let (store, auth) = (store.clone(), auth.clone());
    let workflow_id = workflow.id.as_uuid();
    let conn_id = conn.id;
    let replace = tokio::spawn(async move {
        store
            .replace_workflow_bindings(&auth, workflow_id, &[conn_id], now)
            .await
    });
    // Give the replace task a chance to reach its lock wait, then let
    // the delete commit so the wait resolves as "gone".
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    delete_tx.commit().await.unwrap();

    let result = replace.await.unwrap();
    assert!(
        matches!(result, Err(LlmProviderStoreError::LlmProviderNotFound(id)) if id == conn_id),
        "{result:?}"
    );
}
