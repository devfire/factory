#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use factory_core::identity::{IdentityStore, NewSession, SessionKind};
use factory_core::ids::{IdempotencyKey, Sha256Hex};
use factory_core::llm_provider::{LlmProviderKind, LlmProviderStore, NewLlmProviderConnection};
use factory_core::model::CreateWorkflowRequest;
use factory_core::ports::WorkflowStore;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const WF: &str =
    "version: \"1\"\nname: api-demo\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

fn conn(id: Uuid) -> NewLlmProviderConnection {
    NewLlmProviderConnection {
        id,
        kind: LlmProviderKind::openrouter(),
        display_name: "OpenRouter".to_owned(),
        key_label: Some("factory-test".to_owned()),
        account_label: None,
        config_json: serde_json::json!({}),
        secret_encrypted: Some(b"ciphertext-bytes".to_vec()),
        key_id: Some("v1".to_owned()),
        provider_expires_at: None,
    }
}

async fn request(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<serde_json::Value>,
    idempotency_key: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if let Some(key) = idempotency_key {
        builder = builder.header("Idempotency-Key", key);
    }
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, json)
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn llm_providers_api_tenant_isolation_bindings_and_inline_runs(pool: PgPool) {
    let store = common::pg_store(pool);
    let state = common::api_state_pg(store.clone(), false).await;
    let app = common::build_router(state);
    let alice = common::seeded_auth(&store, "111", "alice").await;
    let bob = common::seeded_auth(&store, "222", "bob").await;
    let now = common::fixed_now();

    let conn_id = Uuid::new_v4();
    store
        .insert_connection(&alice, &conn(conn_id), now)
        .await
        .unwrap();

    // List: metadata only — ciphertext marker never appears on the wire.
    let (status, body) = request(
        &app,
        "GET",
        "/v1/llm-providers",
        common::ALICE_TOKEN,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let text = body.to_string();
    assert!(text.contains("factory-test"), "key_label visible: {text}");
    assert!(
        !text.contains("ciphertext-bytes"),
        "secret material leaked: {text}"
    );
    assert!(
        !text.contains("secret_encrypted"),
        "ciphertext field leaked: {text}"
    );
    assert_eq!(body["llm_providers"][0]["has_secret"], true);
    let expected_ref = format!(
        "openrouter-{}",
        conn_id
            .simple()
            .to_string()
            .chars()
            .take(12)
            .collect::<String>()
    );
    assert_eq!(body["llm_providers"][0]["provider_ref"], expected_ref);

    // Cross-tenant: bob gets 404 (never 403) and an empty list.
    let (status, _) = request(
        &app,
        "GET",
        &format!("/v1/llm-providers/{conn_id}"),
        common::BOB_TOKEN,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = request(
        &app,
        "GET",
        "/v1/llm-providers",
        common::BOB_TOKEN,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["llm_providers"].as_array().unwrap().len(), 0);

    // `?name=` matches ref or kind, and stays inside the caller's tenant.
    for (name, token, expected) in [
        (expected_ref.as_str(), common::ALICE_TOKEN, 1),
        ("openrouter", common::ALICE_TOKEN, 1),
        ("openrout", common::ALICE_TOKEN, 0),
        ("openrouter", common::BOB_TOKEN, 0),
    ] {
        let uri = format!("/v1/llm-providers?name={name}");
        let (status, body) = request(&app, "GET", &uri, token, None, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["llm_providers"].as_array().unwrap().len(),
            expected,
            "{name}"
        );
    }

    // Member read ok, mutation 403: carol is a member of alice's tenant.
    let carol = common::seeded_auth(&store, "333", "carol").await;
    sqlx::query(
        "INSERT INTO tenant_memberships (tenant_id, user_id, role, synced_at) VALUES ($1,$2,'member',$3)",
    )
    .bind(alice.tenant_id)
    .bind(carol.user_id)
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();
    let carol_token = "carol-cli-token-value";
    store
        .create_session(&NewSession {
            token_sha256: factory_api::auth::hash_session_token(carol_token),
            user_id: carol.user_id,
            tenant_id: alice.tenant_id,
            kind: SessionKind::Cli,
            expires_at: now + chrono::Duration::days(30),
            created_at: now,
        })
        .await
        .unwrap();
    let (status, _) = request(
        &app,
        "GET",
        &format!("/v1/llm-providers/{conn_id}"),
        carol_token,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "members read metadata");
    let (status, _) = request(
        &app,
        "PATCH",
        &format!("/v1/llm-providers/{conn_id}"),
        carol_token,
        Some(serde_json::json!({"enabled": false})),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "member mutations are 403");

    // Workflow + bindings.
    let wf = store
        .create_workflow_idempotent(
            &alice,
            &IdempotencyKey::parse("llm-api-wf").unwrap(),
            &CreateWorkflowRequest {
                name: "llm-api".to_owned(),
                description: String::new(),
                workflow_yaml: WF.to_owned(),
                workflow_sha256: Sha256Hex::digest_bytes(b"wf"),
                layout: None,
            },
            now,
        )
        .await
        .unwrap()
        .into_inner()
        .workflow
        .id
        .as_uuid();
    let (status, body) = request(
        &app,
        "POST",
        &format!("/v1/workflows/{wf}/llm-providers/{conn_id}"),
        common::ALICE_TOKEN,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Binding a second connection of the same kind supersedes the previous one.
    let conn_id_2 = Uuid::new_v4();
    store
        .insert_connection(&alice, &conn(conn_id_2), now)
        .await
        .unwrap();
    let (status, body) = request(
        &app,
        "POST",
        &format!("/v1/workflows/{wf}/llm-providers/{conn_id_2}"),
        common::ALICE_TOKEN,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["llm_provider_id"], conn_id_2.to_string());
    let (status, body) = request(
        &app,
        "GET",
        &format!("/v1/workflows/{wf}/llm-providers"),
        common::ALICE_TOKEN,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let bindings = body["bindings"].as_array().unwrap();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0]["llm_provider_id"], conn_id_2.to_string());
    // Re-bind original conn_id so subsequent assertions remain unchanged.
    let (status, body) = request(
        &app,
        "POST",
        &format!("/v1/workflows/{wf}/llm-providers/{conn_id}"),
        common::ALICE_TOKEN,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = request(
        &app,
        "GET",
        &format!("/v1/workflows/{wf}/llm-providers"),
        common::BOB_TOKEN,
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "foreign workflow bindings 404: {body}"
    );

    // Inline run with ids attaches; saved run with ids rejected; foreign
    // connection id 404s before creation.
    let (status, body) = request(
        &app,
        "POST",
        "/v1/runs",
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "repo_url": "https://github.com/org/repo.git",
            "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
            "prompt": "inline llm",
            "workflow_name": "api-demo",
            "workflow_yaml": WF,
            "llm_provider_ids": [conn_id],
        })),
        Some("llm-inline-1"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let run_id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let attached = store
        .load_execution_connections(alice.tenant_id, None, run_id)
        .await
        .unwrap();
    assert_eq!(attached.len(), 1);
    assert_eq!(attached[0].id, conn_id);

    let (status, body) = request(
        &app,
        "POST",
        "/v1/runs",
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "repo_url": "https://github.com/org/repo.git",
            "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
            "prompt": "saved llm",
            "workflow_id": wf,
            "llm_provider_ids": [conn_id],
        })),
        Some("llm-saved-1"),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    let bob_conn = Uuid::new_v4();
    store
        .insert_connection(&bob, &conn(bob_conn), now)
        .await
        .unwrap();
    let (status, body) = request(
        &app,
        "POST",
        "/v1/runs",
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "repo_url": "https://github.com/org/repo.git",
            "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
            "prompt": "foreign llm",
            "workflow_name": "api-demo",
            "workflow_yaml": WF,
            "llm_provider_ids": [bob_conn],
        })),
        Some("llm-foreign-1"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "foreign connection id 404: {body}"
    );

    // Disconnect surfaces the provider-side revoke instruction + key_label.
    let (status, body) = request(
        &app,
        "DELETE",
        &format!("/v1/llm-providers/{conn_id}"),
        common::ALICE_TOKEN,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["key_label"], "factory-test");
    assert!(
        body["revoke_instruction"]
            .as_str()
            .unwrap()
            .contains("factory-test")
    );

    // The published schema says these are objects; the runtime agrees.
    for (method, uri, body) in [
        (
            "POST",
            "/v1/llm-providers/bedrock/enroll".to_owned(),
            serde_json::json!({"config": []}),
        ),
        (
            "PATCH",
            format!("/v1/llm-providers/{conn_id}"),
            serde_json::json!({"config_json": "text"}),
        ),
    ] {
        let (status, _) = request(&app, method, &uri, common::ALICE_TOKEN, Some(body), None).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{method} {uri}");
    }

    // Bedrock federation enrollment (Phase 3): secret-less row,
    // Factory-generated external_id, config validated; member 403.
    let (status, body) = request(
        &app,
        "POST",
        "/v1/llm-providers/bedrock/enroll",
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "display_name": "Bedrock prod",
            "config": {
                "role_arn": "arn:aws:iam::123456789012:role/factory-bedrock",
                "region": "eu-west-1"
            }
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["has_secret"], false);
    assert_eq!(body["config_json"]["region"], "eu-west-1");
    let bedrock_id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let tenant_id: Uuid = body["tenant_id"].as_str().unwrap().parse().unwrap();
    let generated_external_id = body["config_json"]["external_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        generated_external_id.starts_with(&format!(
            "factory-{}-{}-",
            tenant_id.simple(),
            bedrock_id.simple()
        )),
        "external_id must be bound to (tenant_id, connection_id): {body}"
    );
    assert!(
        generated_external_id.len() >= 130,
        "external_id must carry high entropy: {generated_external_id}"
    );

    let (status, _) = request(
        &app,
        "POST",
        "/v1/llm-providers/bedrock/enroll",
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "config": {"role_arn": "not-an-arn", "region": "eu-west-1"}
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    // Partition/region mismatch (aws-cn role with commercial region) is rejected.
    let (status, _) = request(
        &app,
        "POST",
        "/v1/llm-providers/bedrock/enroll",
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "config": {
                "role_arn": "arn:aws-cn:iam::123456789012:role/factory-bedrock",
                "region": "us-east-1"
            }
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = request(
        &app,
        "POST",
        "/v1/llm-providers/openrouter/enroll",
        common::ALICE_TOKEN,
        Some(serde_json::json!({"config": {}})),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "interactive kind via /auth only"
    );
    let (status, _) = request(
        &app,
        "POST",
        "/v1/llm-providers/bedrock/enroll",
        carol_token,
        Some(serde_json::json!({
            "config": {
                "role_arn": "arn:aws:iam::123456789012:role/factory-bedrock",
                "region": "eu-west-1"
            }
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "member enroll is 403");

    // Patching bedrock config revalidates; the server-owned
    // external_id cannot be changed or cleared, and a patch that
    // omits it inherits the exact stored value.
    let (status, _) = request(
        &app,
        "PATCH",
        &format!("/v1/llm-providers/{bedrock_id}"),
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "config_json": {
                "role_arn": "arn:aws:iam::123456789012:role/factory-bedrock",
                "region": "us-east-1",
                "external_id": "factory-fixed"
            }
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = request(
        &app,
        "PATCH",
        &format!("/v1/llm-providers/{bedrock_id}"),
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "config_json": {
                "role_arn": "arn:aws:iam::123456789012:role/factory-bedrock",
                "region": "us-east-1",
                "external_id": null
            }
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, body) = request(
        &app,
        "PATCH",
        &format!("/v1/llm-providers/{bedrock_id}"),
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "config_json": {
                "role_arn": "arn:aws:iam::123456789012:role/factory-bedrock",
                "region": "us-east-1"
            }
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["config_json"]["region"], "us-east-1");
    assert_eq!(
        body["config_json"]["external_id"].as_str(),
        Some(generated_external_id.as_str()),
        "external_id must be preserved verbatim: {body}"
    );
    // Enrolling with a caller-supplied external_id is rejected.
    let (status, _) = request(
        &app,
        "POST",
        "/v1/llm-providers/bedrock/enroll",
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "config": {
                "role_arn": "arn:aws:iam::123456789012:role/factory-bedrock",
                "region": "eu-west-1",
                "external_id": "factory-guessed"
            }
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn deleted_connection_leaves_disabled_tombstone_for_run(pool: PgPool) {
    // Issue #327: deleting a connection bound to a run must not make the
    // run look unbound (which would bill deployment-global env keys).
    let store = common::pg_store(pool);
    let state = common::api_state_pg(store.clone(), false).await;
    let app = common::build_router(state);
    let alice = common::seeded_auth(&store, "111", "alice").await;
    let now = common::fixed_now();

    let conn_id = Uuid::new_v4();
    store
        .insert_connection(&alice, &conn(conn_id), now)
        .await
        .unwrap();
    let (status, body) = request(
        &app,
        "POST",
        "/v1/runs",
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "repo_url": "https://github.com/org/repo.git",
            "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
            "prompt": "inline llm",
            "workflow_name": "api-demo",
            "workflow_yaml": WF,
            "llm_provider_ids": [conn_id],
        })),
        Some("llm-tombstone-1"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let run_id: Uuid = body["id"].as_str().unwrap().parse().unwrap();

    let attached = store
        .load_execution_connections(alice.tenant_id, None, run_id)
        .await
        .unwrap();
    assert_eq!(attached.len(), 1);
    assert!(attached[0].enabled);

    store
        .delete_connection(&alice, conn_id, now)
        .await
        .unwrap();

    // The snapshot survives as a disabled tombstone: credential
    // resolution sees a bound-but-unusable connection and fails closed.
    let after_delete = store
        .load_execution_connections(alice.tenant_id, None, run_id)
        .await
        .unwrap();
    assert_eq!(after_delete.len(), 1);
    assert_eq!(after_delete[0].id, conn_id);
    assert!(!after_delete[0].enabled);
    assert_eq!(after_delete[0].provider_ref(), attached[0].provider_ref());
}
