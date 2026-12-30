//! Runs the real `factory` binary against a mock control plane.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::process::Output;

use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// `factory args…` with a stored session token and `api` as the server.
async fn factory(api: &MockServer, args: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let credentials = dir.path().join("credentials");
    std::fs::write(
        &credentials,
        json!({ api.uri(): "session-token" }).to_string(),
    )
    .unwrap();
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
    let workflow_file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/walking-skeleton.yaml"
    );
    let mut args = vec![
        "run",
        "--repository",
        &repository,
        "--base-commit",
        base_commit,
        "--prompt",
        "p",
        "--workflow-file",
        workflow_file,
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

fn llm_connection(
    id: Uuid,
    provider_ref: &str,
    kind: &str,
    display_name: &str,
    enabled: bool,
) -> Value {
    json!({
        "id": id, "provider_ref": provider_ref, "tenant_id": id,
        "kind": kind, "display_name": display_name, "key_label": null,
        "account_label": null, "config_json": {}, "has_secret": true,
        "provider_expires_at": null, "local_expires_at": null,
        "spend_ceiling_micros_usd": null, "spent_micros_usd": 0,
        "last_validated_at": null, "enabled": enabled, "connected_by_user_id": null,
        "created_by_user_id": null, "created_at": "2030-01-01T00:00:00Z",
        "updated_at": "2030-01-01T00:00:00Z",
    })
}

#[tokio::test]
async fn disabled_llm_provider_can_be_managed_by_display_name_and_kind() {
    let api = MockServer::start().await;
    let id = Uuid::from_u128(10);
    let disabled = llm_connection(id, "openrouter-00000000000a", "openrouter", "backup", false);
    let enabled = llm_connection(id, "openrouter-00000000000a", "openrouter", "backup", true);

    for query in ["backup", "openrouter"] {
        Mock::given(method("GET"))
            .and(path("/v1/llm-providers"))
            .and(query_param("name", query))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "llm_providers": [disabled] })),
            )
            .mount(&api)
            .await;
    }
    let at = format!("/v1/llm-providers/{id}");
    answer(&api, "GET", &at, disabled.clone()).await;
    answer(&api, "PATCH", &at, enabled).await;
    answer(
        &api,
        "DELETE",
        &at,
        json!({ "disconnected": true, "key_label": null, "revoke_instruction": "revoke" }),
    )
    .await;

    let get_out = factory(&api, &["llm", "get", "backup"]).await;
    assert!(
        get_out.status.success(),
        "{}",
        String::from_utf8_lossy(&get_out.stderr)
    );

    let update_out = factory(&api, &["llm", "update", "backup", "--enable"]).await;
    assert!(
        update_out.status.success(),
        "{}",
        String::from_utf8_lossy(&update_out.stderr)
    );
    assert_eq!(
        api.received_requests()
            .await
            .unwrap()
            .iter()
            .find(|r| r.method.as_str() == "PATCH" && r.url.path() == at)
            .unwrap()
            .body_json::<Value>()
            .unwrap(),
        json!({ "enabled": true })
    );

    let delete_out = factory(&api, &["llm", "delete", "backup"]).await;
    assert!(
        delete_out.status.success(),
        "{}",
        String::from_utf8_lossy(&delete_out.stderr)
    );

    // Kind also resolves the disabled connection for management commands.
    let get_by_kind = factory(&api, &["llm", "get", "openrouter"]).await;
    assert!(
        get_by_kind.status.success(),
        "{}",
        String::from_utf8_lossy(&get_by_kind.stderr)
    );
}

#[tokio::test]
async fn disabled_llm_provider_supports_unbind_and_rejects_bind_by_kind() {
    let api = MockServer::start().await;
    let wf_id = Uuid::from_u128(11);
    let id = Uuid::from_u128(12);
    let disabled = llm_connection(id, "openrouter-00000000000c", "openrouter", "backup", false);

    Mock::given(method("GET"))
        .and(path("/v1/llm-providers"))
        .and(query_param("name", "backup"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "llm_providers": [disabled] })),
        )
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/llm-providers"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "llm_providers": [disabled] })),
        )
        .mount(&api)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/v1/workflows/{wf_id}/llm-providers/{id}")))
        .respond_with(ResponseTemplate::new(204))
        .mount(&api)
        .await;

    let wf = wf_id.to_string();
    let unbind_out = factory(
        &api,
        &["workflow", "unbind-llm", &wf, "--provider", "backup"],
    )
    .await;
    assert!(
        unbind_out.status.success(),
        "{}",
        String::from_utf8_lossy(&unbind_out.stderr)
    );

    let bind_out = factory(&api, &["workflow", "bind-llm", &wf, "--provider", "backup"]).await;
    assert!(!bind_out.status.success());
    let stderr = String::from_utf8_lossy(&bind_out.stderr);
    assert!(
        stderr.contains("no enabled LLM provider connection"),
        "{stderr}"
    );

    // The provider kind resolves the same disabled connection, so a bind
    // addressed by kind (not just by display name) must also be rejected.
    // Without this, a resolver that only matched display names would pass
    // the test above while silently accepting the kind form.
    let bind_by_kind = factory(
        &api,
        &["workflow", "bind-llm", &wf, "--provider", "openrouter"],
    )
    .await;
    assert!(!bind_by_kind.status.success());
    let stderr = String::from_utf8_lossy(&bind_by_kind.stderr);
    assert!(
        stderr.contains("no enabled LLM provider connection"),
        "{stderr}"
    );
}

#[tokio::test]
async fn ambiguous_llm_provider_matches_fail_clearly() {
    let api = MockServer::start().await;
    let enabled = llm_connection(
        Uuid::from_u128(20),
        "openrouter-000000000014",
        "openrouter",
        "dup",
        true,
    );
    let disabled = llm_connection(
        Uuid::from_u128(21),
        "openrouter-000000000015",
        "openrouter",
        "dup",
        false,
    );
    Mock::given(method("GET"))
        .and(path("/v1/llm-providers"))
        .and(query_param("name", "dup"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "llm_providers": [enabled, disabled] })),
        )
        .mount(&api)
        .await;

    let output = factory(&api, &["llm", "get", "dup"]).await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("multiple `dup` connections"), "{stderr}");
    assert!(
        stderr.contains("openrouter-000000000014 (enabled)"),
        "{stderr}"
    );
    assert!(
        stderr.contains("openrouter-000000000015 (disabled)"),
        "{stderr}"
    );

    // `bind-llm` still targets the sole enabled connection when unambiguous.
    let wf_id = Uuid::from_u128(22);
    let wf = wf_id.to_string();
    let enabled_id = Uuid::from_u128(20);
    Mock::given(method("POST"))
        .and(path(format!(
            "/v1/workflows/{wf_id}/llm-providers/{enabled_id}"
        )))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "workflow_id": wf_id,
            "llm_provider_id": enabled_id,
            "kind": "openrouter",
            "provider_ref": "openrouter-000000000014",
            "display_name": "dup",
            "enabled": true,
            "bound_by_user_id": null,
            "bound_at": "2030-01-01T00:00:00Z",
        })))
        .mount(&api)
        .await;
    let bind_out = factory(&api, &["workflow", "bind-llm", &wf, "--provider", "dup"]).await;
    assert!(
        bind_out.status.success(),
        "{}",
        String::from_utf8_lossy(&bind_out.stderr)
    );
}

/// `mcp-bindings` keeps stdout parseable as JSON; the unrestricted-tools
/// notice goes to stderr (see #332 item 1).
#[tokio::test]
async fn mcp_bindings_notice_goes_to_stderr() {
    let api = MockServer::start().await;
    let wf_id = Uuid::from_u128(30);
    let srv_id = Uuid::from_u128(31);
    answer(
        &api,
        "GET",
        &format!("/v1/workflows/{wf_id}/mcp-servers"),
        json!({
            "workflow_id": wf_id,
            "bindings": [{
                "workflow_id": wf_id,
                "mcp_server_id": srv_id,
                "name": "srv",
                "allowed_tools": null,
            }],
        }),
    )
    .await;
    let out = factory(&api, &["workflow", "mcp-bindings", &wf_id.to_string()]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["bindings"][0]["name"], "srv");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("All tools"), "{stderr}");
}

/// The assignee filter reaches the server, and `set-enabled` needs an
/// explicit `--enabled` value (see #332 item 7).
#[tokio::test]
async fn intake_rule_assignee_filter_and_set_enabled_value() {
    let api = MockServer::start().await;
    let (repo, workflow, rule) = (
        Uuid::from_u128(40),
        Uuid::from_u128(41),
        Uuid::from_u128(42),
    );
    let response = json!({
        "id": rule, "repository_id": repo, "name": "r", "enabled": true,
        "trigger_kind": "github_issue_assigned",
        "filter": { "kind": "github_issue_assigned", "assignee": "octocat" },
        "workflow_id": workflow, "target_ref": "HEAD", "priority": "normal",
        "prompt_template": "", "verify_command": [],
        "limits": { "max_transitions": null, "max_agent_invocations": null,
            "max_repair_iterations": null, "max_cost_micros_usd": null,
            "max_active_seconds": null, "max_wall_clock_seconds": null },
        "created_at": "2030-01-01T00:00:00Z", "updated_at": "2030-01-01T00:00:00Z",
    });
    answer(&api, "POST", "/v1/intake-rules", response.clone()).await;
    answer(&api, "PATCH", &format!("/v1/intake-rules/{rule}"), response).await;
    let create = factory(
        &api,
        &[
            "intake-rule",
            "create",
            "--repository",
            &repo.to_string(),
            "--name",
            "r",
            "--on-assign",
            "octocat",
            "--workflow",
            &workflow.to_string(),
        ],
    )
    .await;
    assert!(
        create.status.success(),
        "{}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert_eq!(
        sent(&api, "/v1/intake-rules").await["filter"],
        json!({ "kind": "github_issue_assigned", "assignee": "octocat" })
    );

    let missing = factory(&api, &["intake-rule", "set-enabled", &rule.to_string()]).await;
    assert!(!missing.status.success());
    let disabled = factory(
        &api,
        &[
            "intake-rule",
            "set-enabled",
            &rule.to_string(),
            "--enabled",
            "false",
        ],
    )
    .await;
    assert!(
        disabled.status.success(),
        "{}",
        String::from_utf8_lossy(&disabled.stderr)
    );
    assert_eq!(
        sent(&api, &format!("/v1/intake-rules/{rule}")).await["enabled"],
        false
    );
}

#[tokio::test]
async fn skill_get_finds_a_skill_on_the_second_list_page() {
    let api = MockServer::start().await;
    let wanted = Uuid::from_u128(2);
    let skill = |name: &str, id: Uuid| {
        json!({
            "id": id,
            "name": name,
            "description": "d",
            "markdown": "# d",
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        })
    };
    Mock::given(method("GET"))
        .and(path("/v1/skills"))
        .and(query_param_is_missing("cursor"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "skills": [skill("alpha", Uuid::from_u128(1))],
            "next_cursor": "page2",
        })))
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/skills"))
        .and(query_param("cursor", "page2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "skills": [skill("zeta", wanted)],
            "next_cursor": null,
        })))
        .mount(&api)
        .await;
    answer(
        &api,
        "GET",
        &format!("/v1/skills/{wanted}"),
        skill("zeta", wanted),
    )
    .await;

    let out = factory(&api, &["skill", "get", "zeta"]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["id"], json!(wanted.to_string()));
    assert_eq!(body["name"], "zeta");
}

async fn query_value(api: &MockServer, path: &str, key: &str) -> Option<String> {
    let requests = api.received_requests().await.unwrap();
    let request = requests
        .iter()
        .find(|r| r.url.path() == path)
        .unwrap_or_else(|| panic!("no request to {path}"));
    request
        .url
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

#[tokio::test]
async fn tenant_audit_sends_cursor() {
    let api = MockServer::start().await;
    let tenant = Uuid::from_u128(7);
    let user = Uuid::from_u128(9);
    answer(
        &api,
        "GET",
        "/v1/me",
        json!({
            "user_id": user,
            "login": "alice",
            "tenant_id": tenant,
            "tenant_slug": "t",
            "role": "owner",
        }),
    )
    .await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/tenants/{tenant}/membership-audit")))
        .and(query_param("cursor", "audit-cursor"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "events": [], "next_cursor": null })),
        )
        .mount(&api)
        .await;

    let out = factory(&api, &["tenant", "audit", "--cursor", "audit-cursor"]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        query_value(
            &api,
            &format!("/v1/tenants/{tenant}/membership-audit"),
            "cursor"
        )
        .await,
        Some("audit-cursor".to_owned())
    );
}

#[tokio::test]
async fn workflow_list_and_revisions_send_cursor() {
    let api = MockServer::start().await;
    let workflow = Uuid::from_u128(11);
    Mock::given(method("GET"))
        .and(path("/v1/workflows"))
        .and(query_param("cursor", "wf-cursor"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "workflows": [], "next_cursor": null })),
        )
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/workflows/{workflow}/revisions")))
        .and(query_param("cursor", "rev-cursor"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "revisions": [], "next_cursor": null })),
        )
        .mount(&api)
        .await;

    let listed = factory(&api, &["workflow", "list", "--cursor", "wf-cursor"]).await;
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    assert_eq!(
        query_value(&api, "/v1/workflows", "cursor").await,
        Some("wf-cursor".to_owned())
    );

    let revisions = factory(
        &api,
        &[
            "workflow",
            "revisions",
            &workflow.to_string(),
            "--cursor",
            "rev-cursor",
        ],
    )
    .await;
    assert!(
        revisions.status.success(),
        "{}",
        String::from_utf8_lossy(&revisions.stderr)
    );
    assert_eq!(
        query_value(
            &api,
            &format!("/v1/workflows/{workflow}/revisions"),
            "cursor"
        )
        .await,
        Some("rev-cursor".to_owned())
    );
}

#[tokio::test]
async fn skill_delete_with_closed_stdout_exits_zero() {
    let api = MockServer::start().await;
    let id = Uuid::from_u128(3);
    Mock::given(method("DELETE"))
        .and(path(format!("/v1/skills/{id}")))
        .respond_with(ResponseTemplate::new(204))
        .mount(&api)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let credentials = dir.path().join("credentials");
    std::fs::write(
        &credentials,
        json!({ api.uri(): "session-token" }).to_string(),
    )
    .unwrap();
    // Stdout is a pipe whose read end is already closed: the confirmation
    // write hits a closed pipe instead of a reader.
    let (rx, tx) = nix::unistd::pipe().unwrap();
    drop(rx);
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_factory"))
        .args(["skill", "delete", &id.to_string()])
        .env_clear()
        .env("FACTORY_API_URL", api.uri())
        .env("FACTORY_CREDENTIALS_FILE", &credentials)
        .stdout(std::process::Stdio::from(tx))
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "exit {:?}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}
