#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use factory_api::build_router;
use factory_api::client::ClientError;
use factory_api::dto::{
    CreateRunApiRequest, CreateWorkflowApiRequest, CreateWorkflowRevisionApiRequest,
    UpdateWorkflowMetadataApiRequest,
};
use factory_core::ids::IdempotencyKey;
use factory_store_pg::PgStore;
use secrecy::SecretString;
use sqlx::PgPool;
use std::sync::Arc;
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

const WF_R1: &str =
    "version: \"1\"\nname: api-demo\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";
const WF_R2: &str = "version: \"1\"\nname: api-demo\nstart_at: Step\nstates:\n  Step:\n    type: pass\n    next: Done\n  Done:\n    type: succeed\n";
const WF_RENAMED: &str =
    "version: \"1\"\nname: other-name\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

#[test]
fn create_run_dto_enforces_mutual_exclusion_and_backward_compat() {
    let inline_json = serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "hello",
        "workflow_name": "api-demo",
        "workflow_yaml": WF_R1,
    });
    let req: CreateRunApiRequest = serde_json::from_value(inline_json).unwrap();
    assert!(req.into_domain(false).is_ok());

    let saved_json = serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "hello",
        "workflow_id": Uuid::new_v4(),
        "workflow_revision": 2,
    });
    let req: CreateRunApiRequest = serde_json::from_value(saved_json).unwrap();
    assert!(req.into_domain(false).is_ok());

    let both_json = serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "hello",
        "workflow_id": Uuid::new_v4(),
        "workflow_name": "api-demo",
        "workflow_yaml": WF_R1,
    });
    let req: CreateRunApiRequest = serde_json::from_value(both_json).unwrap();
    assert!(req.into_domain(false).is_err());

    let rev_only = serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "hello",
        "workflow_revision": 1,
    });
    let req: CreateRunApiRequest = serde_json::from_value(rev_only).unwrap();
    assert!(req.into_domain(false).is_err());
}

#[tokio::test]
async fn patch_rejects_name_field_and_post_requires_idempotency_key() {
    let app = build_router(common::api_state(common::lazy_store(), false));
    let auth = "Bearer alice-secret-token-12345678";

    let patch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/v1/workflows/{}", Uuid::new_v4()))
                .header(header::AUTHORIZATION, auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"new","description":"d"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let post_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/workflows")
                .header(header::AUTHORIZATION, auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({"workflow_yaml": WF_R1})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn workflows_end_to_end_via_client(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let router = build_router(common::api_state_pg(store, false).await);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let client = factory_api::client::FactoryClient::new(
        &format!("http://{addr}"),
        SecretString::from("alice-secret-token-12345678".to_owned()),
    )
    .unwrap();

    let created = client
        .create_workflow(
            &IdempotencyKey::parse("api-wf-1").unwrap(),
            &CreateWorkflowApiRequest {
                workflow_yaml: WF_R1.to_owned(),
                description: "v1".to_owned(),
                layout: None,
            },
        )
        .await
        .unwrap();
    let wf_id = created.workflow.id;
    assert_eq!(created.workflow.name, "api-demo");
    assert_eq!(created.workflow.latest_revision, 1);

    // Reject immutable name change with 422.
    let rename_err = client
        .create_workflow_revision(
            wf_id,
            &IdempotencyKey::parse("api-rev-bad").unwrap(),
            &CreateWorkflowRevisionApiRequest {
                workflow_yaml: WF_RENAMED.to_owned(),
                layout: None,
                expected_revision: Some(1),
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(rename_err, ClientError::Api { status, .. } if status == StatusCode::UNPROCESSABLE_ENTITY)
    );

    // Publish revision 2 and update description.
    let r2 = client
        .create_workflow_revision(
            wf_id,
            &IdempotencyKey::parse("api-rev-2").unwrap(),
            &CreateWorkflowRevisionApiRequest {
                workflow_yaml: WF_R2.to_owned(),
                layout: None,
                expected_revision: Some(1),
            },
        )
        .await
        .unwrap();
    assert_eq!(r2.revision, 2);

    let updated = client
        .update_workflow(
            wf_id,
            &UpdateWorkflowMetadataApiRequest {
                description: "updated".to_owned(),
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.description, "updated");

    // Start run against pinned revision 1.
    let run = client
        .create_run(
            &IdempotencyKey::parse("api-run-saved").unwrap(),
            &CreateRunApiRequest {
                repository_id: None,
                repo_url: Some("https://github.com/org/repo.git".to_owned()),
                base_commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                prompt: "go".to_owned(),
                workflow_id: Some(wf_id),
                workflow_revision: Some(1),
                workflow_name: None,
                workflow_yaml: None,
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
                verify_command: vec![],
                limits: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(run.workflow_id, Some(wf_id));
    assert_eq!(run.workflow_revision, Some(1));

    // Soft-delete hides from list, keeps GET readable, blocks new runs.
    client.delete_workflow(wf_id).await.unwrap();
    assert!(
        client
            .list_workflows(None, None)
            .await
            .unwrap()
            .workflows
            .is_empty()
    );
    assert!(
        client
            .get_workflow(wf_id)
            .await
            .unwrap()
            .workflow
            .archived_at
            .is_some()
    );
    let run_err = client
        .create_run(
            &IdempotencyKey::parse("api-run-archived").unwrap(),
            &CreateRunApiRequest {
                repository_id: None,
                repo_url: Some("https://github.com/org/repo.git".to_owned()),
                base_commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                prompt: "go".to_owned(),
                workflow_id: Some(wf_id),
                workflow_revision: None,
                workflow_name: None,
                workflow_yaml: None,
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
                verify_command: vec![],
                limits: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(run_err, ClientError::Api { status, .. } if status == StatusCode::CONFLICT));

    server.abort();
}
