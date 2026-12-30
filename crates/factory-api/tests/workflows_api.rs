#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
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

#[tokio::test]
async fn patch_rejects_name_field_and_post_requires_idempotency_key() {
    let app = common::build_router(common::api_state(common::lazy_store(), false));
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
    let router = common::build_router(common::api_state_pg(store, false).await);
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
            .list_workflows(None, None, None)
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

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn workflow_list_paging_does_not_skip_a_workflow_edited_between_pages(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let router = common::build_router(common::api_state_pg(store.clone(), false).await);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let client = factory_api::client::FactoryClient::new(
        &format!("http://{addr}"),
        SecretString::from("alice-secret-token-12345678".to_owned()),
    )
    .unwrap();

    let mut ids = Vec::new();
    let mut names = std::collections::HashMap::new();
    for (i, name) in ["wf-one", "wf-two", "wf-three"].iter().enumerate() {
        let yaml = format!(
            "version: \"1\"\nname: {name}\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n"
        );
        let created = client
            .create_workflow(
                &IdempotencyKey::parse(&format!("paged-wf-{i}")).unwrap(),
                &CreateWorkflowApiRequest {
                    workflow_yaml: yaml,
                    description: String::new(),
                    layout: None,
                },
            )
            .await
            .unwrap();
        names.insert(created.workflow.id, (*name).to_owned());
        ids.push(created.workflow.id);
    }

    let page1 = client.list_workflows(None, Some(2), None).await.unwrap();
    assert_eq!(page1.workflows.len(), 2);
    let cursor = page1
        .next_cursor
        .clone()
        .expect("first page must have a cursor");
    let on_page_two = ids
        .iter()
        .find(|id| !page1.workflows.iter().any(|wf| wf.id == **id))
        .copied()
        .expect("one workflow is on page two");

    // Between the two pages the page-two workflow is edited: a new
    // revision bumps `updated_at`. The test clock is fixed, so advance
    // the row's `updated_at` the way wall-clock time would between the
    // two reads — under the old `updated_at` ordering the row moved in
    // front of the cursor and appeared on neither page.
    let edited_name = names[&on_page_two].clone();
    client
        .create_workflow_revision(
            on_page_two,
            &IdempotencyKey::parse("paged-wf-rev").unwrap(),
            &CreateWorkflowRevisionApiRequest {
                workflow_yaml: format!(
                    "version: \"1\"\nname: {edited_name}\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n"
                ),
                layout: None,
                expected_revision: Some(1),
            },
        )
        .await
        .unwrap();
    sqlx::query("UPDATE workflows SET updated_at = NOW() + INTERVAL '1 hour' WHERE id = $1")
        .bind(on_page_two)
        .execute(store.pool())
        .await
        .unwrap();

    let page2 = client
        .list_workflows(None, Some(2), Some(&cursor))
        .await
        .unwrap();
    assert!(
        page2.workflows.iter().any(|wf| wf.id == on_page_two),
        "edited workflow must still be on page two: {:?}",
        page2.workflows.iter().map(|wf| wf.id).collect::<Vec<_>>()
    );
    let mut seen: Vec<Uuid> = page1
        .workflows
        .iter()
        .map(|wf| wf.id)
        .chain(page2.workflows.iter().map(|wf| wf.id))
        .collect();
    seen.sort();
    let mut want = ids.clone();
    want.sort();
    assert_eq!(seen, want, "no workflow skipped or repeated across pages");

    server.abort();
}
