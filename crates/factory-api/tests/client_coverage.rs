//! Every operation in the `OpenAPI` document has a `FactoryClient` method
//! that sends that method, path and query. A new operation fails here until
//! it has a client method and a line in `call`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;

use factory_api::client::FactoryClient;
use factory_core::ids::{IdempotencyKey, Sha256Hex};
use secrecy::SecretString;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::MockServer;

fn body<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).expect("request body")
}

/// Calls the client method for `operation`, passing every optional query
/// parameter. The mock answers `404`, so results are irrelevant. `false` for
/// an operation with no method.
#[allow(clippy::too_many_lines)] // One arm per operation.
async fn call(c: &FactoryClient, operation: &str) -> bool {
    let id = Uuid::from_u128(1);
    let other = Uuid::from_u128(2);
    let key = IdempotencyKey::parse("coverage-key").unwrap();
    let secret = SecretString::from("correct horse battery staple".to_owned());
    let sha = Sha256Hex::parse(&"a".repeat(64)).unwrap();
    let yaml = || "version: '1'".to_owned();
    let run = || body(json!({ "base_commit_sha": "a", "prompt": "p" }));
    match operation {
        "healthz" => drop(c.healthz().await),
        "readyz" => drop(c.readyz().await),
        "openapi_json" => drop(c.openapi_json().await),
        "openapi_yaml" => drop(c.openapi_yaml().await),
        "device_code" => drop(c.device_code().await),
        "device_token" => drop(c.device_token_poll("code").await),
        "local_token" => drop(c.local_token("admin", &secret).await),
        "logout" => drop(c.logout().await),
        "switch_tenant" => drop(c.switch_tenant("acme").await),
        "me" => drop(c.me().await),
        "change_password" => drop(c.change_password(&secret, &secret).await),
        "authorize_forge_connection" => drop(
            c.authorize_forge_connection(&body(json!({ "account": "acme" })))
                .await,
        ),
        "list_forge_connections" => drop(c.list_forge_connections().await),
        "delete_forge_connection" => drop(c.delete_forge_connection(id).await),
        "create_repository" => drop(
            c.create_repository(&body(json!({ "connection_id": id, "name": "r" })))
                .await,
        ),
        "list_repositories" => drop(c.list_repositories(Some(1)).await),
        "get_repository" => drop(c.get_repository(id).await),
        "update_repository" => drop(c.update_repository(id, &body(json!({}))).await),
        "delete_repository" => drop(c.delete_repository(id).await),
        "resolve_repository_ref" => drop(c.resolve_repository_ref(id, "main").await),
        "create_run" => drop(c.create_run(&key, &run()).await),
        "list_runs" => drop(c.list_runs(Some(1), Some(id)).await),
        "get_run_detail" => drop(c.get_run_detail(id).await),
        "get_plan" => drop(c.get_plan(id).await),
        "decide_approval" => drop(
            c.decide_approval(
                id,
                &key,
                &body(json!({ "decision": "approve", "approval_id": other })),
            )
            .await,
        ),
        "list_events" => drop(c.list_events(id, Some(0), Some(1)).await),
        "stream_events" => drop(c.stream_run_events(id, Some(1)).await),
        "list_artifacts" => drop(c.list_artifacts(id).await),
        "download_artifact" => drop(c.download_artifact(id, other).await),
        "list_task_logs" => drop(c.list_task_logs(id, other).await),
        "download_task_log" => drop(
            c.download_task_log(id, other, "log", Some(0), Some(1))
                .await,
        ),
        "validate_workflow" => drop(c.validate_workflow(yaml()).await),
        "convert_workflow" => drop(c.convert_workflow(&body(json!({}))).await),
        "get_workflow_snapshot" => drop(c.get_workflow_snapshot(&sha, Some(1)).await),
        "create_workflow" => drop(
            c.create_workflow(&key, &body(json!({ "workflow_yaml": yaml() })))
                .await,
        ),
        "list_workflows" => drop(c.list_workflows(Some("n"), Some(1)).await),
        "get_workflow" => drop(c.get_workflow(id).await),
        "update_workflow" => drop(
            c.update_workflow(id, &body(json!({ "description": "d" })))
                .await,
        ),
        "delete_workflow" => drop(c.delete_workflow(id).await),
        "list_workflow_revisions" => drop(c.list_workflow_revisions(id, Some(1)).await),
        "create_workflow_revision" => drop(
            c.create_workflow_revision(id, &key, &body(json!({ "workflow_yaml": yaml() })))
                .await,
        ),
        "get_workflow_revision" => drop(c.get_workflow_revision(id, 1).await),
        "revoke_user_sessions" => drop(c.revoke_user_sessions(id, other).await),
        "list_membership_audit" => drop(c.list_membership_audit(id, Some(1)).await),
        "list_members" => drop(c.list_members(id).await),
        "add_member" => drop(
            c.add_member(
                id,
                &body(json!({ "provider": "local", "subject": "u", "role": "member" })),
            )
            .await,
        ),
        "update_member" => drop(c.update_member(id, other, body(json!("member"))).await),
        "remove_member" => drop(c.remove_member(id, other).await),
        "list_local_users" => drop(c.list_local_users().await),
        "create_local_user" => drop(c.create_local_user("u", &secret).await),
        "reset_local_password" => drop(c.reset_local_password("u", &secret).await),
        "disable_local_user" => drop(c.set_local_user_disabled("u", true).await),
        "enable_local_user" => drop(c.set_local_user_disabled("u", false).await),
        "list_skills" => drop(c.list_skills().await),
        "parse_skill" => drop(c.parse_skill("m".to_owned()).await),
        "create_skill" => drop(c.create_skill(&body(json!({ "markdown": "m" }))).await),
        "get_skill" => drop(c.get_skill(id).await),
        "patch_skill" => drop(c.patch_skill(id, &body(json!({}))).await),
        "delete_skill" => drop(c.delete_skill(id).await),
        "list_llm_providers" => drop(c.list_llm_providers(Some("n")).await),
        "get_llm_provider" => drop(c.get_llm_provider(id).await),
        "patch_llm_provider" => drop(c.patch_llm_provider(id, &body(json!({}))).await),
        "delete_llm_provider" => drop(c.delete_llm_provider(id).await),
        "enroll_llm_provider" => drop(
            c.enroll_llm_provider("bedrock", &body(json!({ "config": {} })))
                .await,
        ),
        "authorize_llm_provider" => drop(c.authorize_llm_provider("openrouter").await),
        "relogin_llm_provider" => drop(c.relogin_llm_provider(id).await),
        "list_workflow_llm_bindings" => drop(c.list_workflow_llm_bindings(id).await),
        "replace_workflow_llm_bindings" => drop(
            c.replace_workflow_llm_bindings(id, &body(json!({ "llm_provider_ids": [] })))
                .await,
        ),
        "bind_workflow_llm_provider" => drop(c.bind_workflow_llm_provider(id, other).await),
        "unbind_workflow_llm_provider" => drop(c.unbind_workflow_llm_provider(id, other).await),
        "list_mcp_servers" => drop(c.list_mcp_servers(Some("n")).await),
        "create_mcp_server" => drop(
            c.create_mcp_server(&body(json!({
                "name": "n", "transport": "http",
                "endpoint_url": "https://example.com/mcp", "auth_mode": "none",
            })))
            .await,
        ),
        "get_mcp_server" => drop(c.get_mcp_server(id).await),
        "patch_mcp_server" => drop(c.patch_mcp_server(id, &body(json!({}))).await),
        "delete_mcp_server" => drop(c.delete_mcp_server(id).await),
        "authorize_mcp_oauth" => drop(c.authorize_mcp_server(id).await),
        "clear_mcp_oauth" => drop(c.clear_mcp_oauth(id).await),
        "list_workflow_mcp_bindings" => drop(c.list_workflow_mcp_bindings(id).await),
        "replace_workflow_mcp_bindings" => drop(
            c.replace_workflow_mcp_bindings(id, &body(json!({ "bindings": [] })))
                .await,
        ),
        "bind_workflow_mcp_server" => drop(c.bind_workflow_mcp_server(id, other, None).await),
        "unbind_workflow_mcp_server" => drop(c.unbind_workflow_mcp_server(id, other).await),
        "create_work_item" => drop(
            c.create_work_item(&body(json!({
                "repository_id": id,
                "workflow_id": other,
                "title": "t",
                "prompt": "p",
            })))
            .await,
        ),
        "list_work_items" => drop(
            c.list_work_items(&factory_api::client_intake::ListWorkItemsParams {
                status: Some(factory_api::dto::WorkItemStatusDto::Queued),
                repository_id: Some(id),
                priority: Some(factory_api::dto::WorkPriorityDto::Normal),
                limit: Some(1),
            })
            .await,
        ),
        "get_work_item" => drop(c.get_work_item(id).await),
        "update_work_item" => drop(c.update_work_item(id, &body(json!({}))).await),
        "cancel_work_item" => drop(c.cancel_work_item(id).await),
        "retry_work_item" => drop(c.retry_work_item(id).await),
        "create_intake_rule" => drop(
            c.create_intake_rule(&body(json!({
                "name": "r",
                "repository_id": id,
                "workflow_id": other,
                "filter": { "kind": "github_issue_labeled", "label": "factory" },
            })))
            .await,
        ),
        "list_intake_rules" => drop(c.list_intake_rules(Some(id), Some(1)).await),
        "get_intake_rule" => drop(c.get_intake_rule(id).await),
        "update_intake_rule" => drop(c.update_intake_rule(id, &body(json!({}))).await),
        "delete_intake_rule" => drop(c.delete_intake_rule(id).await),
        "create_schedule" => drop(
            c.create_schedule(&body(json!({
                "name": "s",
                "repository_id": id,
                "workflow_id": other,
                "cron_expr": "0 3 * * *",
                "prompt": "p",
            })))
            .await,
        ),
        "list_schedules" => drop(c.list_schedules(Some(id), Some(1)).await),
        "get_schedule" => drop(c.get_schedule(id).await),
        "update_schedule" => drop(c.update_schedule(id, &body(json!({}))).await),
        "delete_schedule" => drop(c.delete_schedule(id).await),
        "github_webhook" => drop(
            c.deliver_github_webhook("del-1", "ping", "sha256=00", b"{}".to_vec())
                .await,
        ),
        _ => return false,
    }
    true
}

fn matches_template(template: &str, path: &str) -> bool {
    let (template, path): (Vec<_>, Vec<_>) =
        (template.split('/').collect(), path.split('/').collect());
    template.len() == path.len()
        && template
            .iter()
            .zip(&path)
            .all(|(t, p)| t == p || (t.starts_with('{') && !p.is_empty()))
}

#[tokio::test]
async fn every_documented_operation_has_a_client_method() {
    let (_router, openapi) =
        common::build_router_and_openapi(common::api_state(common::lazy_store(), false));
    let spec = serde_json::to_value(&openapi).unwrap();

    let mut problems = Vec::new();
    let mut seen = 0;
    for (template, item) in spec["paths"].as_object().unwrap() {
        for (method, operation) in item.as_object().unwrap() {
            let Some(name) = operation["operationId"].as_str() else {
                continue;
            };
            seen += 1;
            let server = MockServer::start().await;
            let client =
                FactoryClient::new(&server.uri(), SecretString::from("token".to_owned())).unwrap();
            if !call(&client, name).await {
                problems.push(format!("{name}: no FactoryClient method in `call`"));
                continue;
            }
            let requests = server.received_requests().await.unwrap();
            let Some(request) = requests.first() else {
                problems.push(format!("{name}: sent no request"));
                continue;
            };
            if !request.method.as_str().eq_ignore_ascii_case(method)
                || !matches_template(template, request.url.path())
            {
                problems.push(format!(
                    "{name}: sent {} {}, documented {method} {template}",
                    request.method,
                    request.url.path()
                ));
            }
            let documented: BTreeSet<String> = operation["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|p| p["in"] == "query")
                .filter_map(|p| p["name"].as_str().map(str::to_owned))
                .collect();
            let sent: BTreeSet<String> = request
                .url
                .query_pairs()
                .map(|(k, _)| k.into_owned())
                .collect();
            if sent != documented {
                problems.push(format!(
                    "{name}: sent query {sent:?}, documented {documented:?}"
                ));
            }
        }
    }
    assert!(seen > 80, "only {seen} operations found");
    assert!(problems.is_empty(), "{problems:#?}");
}
