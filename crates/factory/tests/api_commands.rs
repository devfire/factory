//! Runs the real `factory` binary against a mock control plane.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::process::Output;

use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// `factory args…` with a stored session token and `api` as the server.
async fn factory(api: &MockServer, args: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let credentials = dir.path().join("credentials");
    std::fs::write(&credentials, "session-token").unwrap();
    tokio::process::Command::new(env!("CARGO_BIN_EXE_factory"))
        .args(args)
        .env_clear()
        .env("FACTORY_API_URL", api.uri())
        .env("FACTORY_CREDENTIALS_FILE", &credentials)
        .output()
        .await
        .unwrap()
}

async fn answer(api: &MockServer, verb: &str, at: &str, body: Value) {
    Mock::given(method(verb))
        .and(path(at))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(api)
        .await;
}

async fn sent(api: &MockServer, at: &str) -> Value {
    let requests = api.received_requests().await.unwrap();
    let request = requests
        .iter()
        .find(|r| r.url.path() == at)
        .unwrap_or_else(|| panic!("no request to {at}"));
    request.body_json().unwrap()
}

/// The request `factory run` submits for a registered repository; the mock
/// refuses it, which is enough to see what was sent.
async fn submitted_run(extra: &[&str], base_commit: &str) -> (MockServer, Value) {
    let api = MockServer::start().await;
    let repository = Uuid::from_u128(1).to_string();
    Mock::given(method("GET"))
        .and(path(format!("/v1/repositories/{repository}/commit")))
        .and(query_param("ref", "main"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "ref": "main", "base_commit_sha": "b".repeat(40) })),
        )
        .mount(&api)
        .await;
    let mut args = vec![
        "run",
        "--repository",
        &repository,
        "--base-commit",
        base_commit,
        "--prompt",
        "p",
    ];
    args.extend_from_slice(extra);
    factory(&api, &args).await;
    let body = sent(&api, "/v1/runs").await;
    (api, body)
}

#[tokio::test]
async fn run_sends_a_cost_limit_only_when_asked() {
    let sha = "a".repeat(40);
    let (api, body) = submitted_run(&[], &sha).await;
    assert!(body["limits"].is_null(), "{body}");
    assert_eq!(body["base_commit_sha"], sha);
    assert_eq!(api.received_requests().await.unwrap().len(), 1);

    let (_api, body) = submitted_run(&["--max-cost-usd", "3"], &sha).await;
    assert_eq!(body["limits"]["max_cost_micros_usd"], 3_000_000);
}

#[tokio::test]
async fn run_has_the_server_resolve_a_registered_repository_ref() {
    let (_api, body) = submitted_run(&[], "main").await;
    assert_eq!(body["base_commit_sha"], "b".repeat(40));
}

#[tokio::test]
async fn validate_is_offline_unless_remote() {
    let api = MockServer::start().await;
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/walking-skeleton.yaml"
    );
    let offline = factory(&api, &["validate", file]).await;
    assert!(offline.status.success());
    let offline: factory_api::dto::ValidateWorkflowApiResponse =
        serde_json::from_slice(&offline.stdout).unwrap();
    assert!(api.received_requests().await.unwrap().is_empty());

    answer(
        &api,
        "POST",
        "/v1/workflows/validate",
        serde_json::to_value(&offline).unwrap(),
    )
    .await;
    let remote = factory(&api, &["validate", "--remote", file]).await;
    assert!(remote.status.success());
    assert!(sent(&api, "/v1/workflows/validate").await["workflow_yaml"].is_string());
}

#[tokio::test]
async fn downloads_keep_the_exact_bytes() {
    let api = MockServer::start().await;
    let (run, artifact) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let bytes = b"\x1b[2J\x00\xff".to_vec();
    Mock::given(method("GET"))
        .and(path(format!("/v1/runs/{run}/artifacts/{artifact}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.clone()))
        .mount(&api)
        .await;
    let (run, artifact) = (run.to_string(), artifact.to_string());
    let output = factory(&api, &["artifacts", "download", &run, &artifact]).await;
    assert!(output.status.success());
    assert_eq!(output.stdout, bytes);
}

#[tokio::test]
async fn llm_update_sends_only_the_named_changes() {
    let api = MockServer::start().await;
    let id = Uuid::from_u128(3);
    let connection = json!({
        "id": id, "provider_ref": "openrouter-000000000000", "tenant_id": id,
        "kind": "openrouter", "display_name": "main", "key_label": null,
        "account_label": null, "config_json": {}, "has_secret": true,
        "provider_expires_at": null, "local_expires_at": null,
        "spend_ceiling_micros_usd": null, "spent_micros_usd": 0,
        "last_validated_at": null, "enabled": true, "connected_by_user_id": null,
        "created_by_user_id": null, "created_at": "2030-01-01T00:00:00Z",
        "updated_at": "2030-01-01T00:00:00Z",
    });
    let at = format!("/v1/llm-providers/{id}");
    answer(&api, "GET", &at, connection.clone()).await;
    answer(&api, "PATCH", &at, connection).await;
    let id = id.to_string();
    let output = factory(&api, &["llm", "update", &id, "--disable", "--clear-expiry"]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let requests = api.received_requests().await.unwrap();
    let patch = requests
        .iter()
        .find(|r| r.method.as_str() == "PATCH")
        .unwrap();
    assert_eq!(
        patch.body_json::<Value>().unwrap(),
        json!({ "enabled": false, "local_expires_at": null })
    );
}

#[tokio::test]
async fn replacing_bindings_needs_names_or_clear() {
    let api = MockServer::start().await;
    let workflow = Uuid::from_u128(4).to_string();
    for command in ["set-llm", "set-mcp"] {
        let output = factory(&api, &["workflow", command, &workflow]).await;
        assert!(!output.status.success(), "{command}");
    }
    assert!(api.received_requests().await.unwrap().is_empty());
    let at = format!("/v1/workflows/{workflow}/mcp-servers");
    answer(
        &api,
        "PUT",
        &at,
        json!({ "workflow_id": workflow, "bindings": [] }),
    )
    .await;
    let output = factory(&api, &["workflow", "set-mcp", &workflow, "--clear"]).await;
    assert!(output.status.success());
    assert_eq!(sent(&api, &at).await, json!({ "bindings": [] }));
}
