//! The published bounds are literals on the DTOs (`utoipa` accepts nothing
//! else); these tests hold them to the constants the runtime validates with.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use factory_api::build_router_and_openapi;
use factory_api::dto::*;
use factory_core::identity::TenantRole;
use factory_core::llm_provider::{LlmProviderKind, MAX_LLM_PROVIDER_IDS};
use factory_core::mcp::{self, McpAuthMode, McpAuthStatus, McpTransport};
use factory_core::model::{self, ApprovalStatus, IdempotencyPolicy, RunLimits, TaskStatus};
use factory_core::skill;
use serde_json::{Value, json};

fn document() -> Value {
    let (_, openapi) = build_router_and_openapi(common::api_state(common::lazy_store(), false));
    serde_json::to_value(openapi).unwrap()
}

fn property(doc: &Value, schema: &str, name: &str) -> Value {
    let found = doc["components"]["schemas"][schema]["properties"][name].clone();
    assert!(!found.is_null(), "{schema}.{name} is missing");
    found
}

fn variant_property(doc: &Value, schema: &str, name: &str) -> Value {
    doc["components"]["schemas"][schema]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|v| v["properties"].get(name))
        .unwrap_or_else(|| panic!("{schema}.{name} is missing"))
        .clone()
}

fn parameter(doc: &Value, path: &str, name: &str) -> Value {
    doc["paths"][path]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|op| op["parameters"].as_array())
        .flatten()
        .find(|p| p["name"] == name)
        .unwrap_or_else(|| panic!("{path} has no parameter {name}"))["schema"]
        .clone()
}

#[track_caller]
fn assert_has(schema: &Value, expected: &Value) {
    for (key, value) in expected.as_object().unwrap() {
        let actual = &schema[key];
        let equal = match (actual.as_f64(), value.as_f64()) {
            (Some(a), Some(b)) => (a - b).abs() < f64::EPSILON,
            _ => actual == value,
        };
        assert!(equal, "`{key}` should be {value} in {schema}");
    }
}

#[tokio::test]
async fn query_and_path_parameter_bounds_match_runtime() {
    let doc = document();
    let limits: [(&str, u64); 6] = [
        ("/v1/runs", MAX_RUNS_LIST_LIMIT.into()),
        ("/v1/runs/{run_id}/events", MAX_EVENTS_LIST_LIMIT.into()),
        ("/v1/workflows", MAX_WORKFLOWS_LIST_LIMIT.into()),
        (
            "/v1/workflows/{workflow_id}/revisions",
            MAX_WORKFLOWS_LIST_LIMIT.into(),
        ),
        (
            "/v1/tenants/{tenant_id}/membership-audit",
            MAX_MEMBERSHIP_AUDIT_LIMIT.into(),
        ),
        (
            "/v1/runs/{run_id}/tasks/{task_id}/logs/{log_id}",
            MAX_TASK_LOG_LIMIT_BYTES,
        ),
    ];
    for (path, max) in limits {
        assert_has(
            &parameter(&doc, path, "limit"),
            &json!({"minimum": 1, "maximum": max}),
        );
    }
    assert_has(
        &parameter(&doc, "/v1/runs/{run_id}/events", "after_seq"),
        &json!({"minimum": 0}),
    );
    assert_has(
        &parameter(
            &doc,
            "/v1/workflows/{workflow_id}/revisions/{revision}",
            "revision",
        ),
        &json!({"minimum": 1}),
    );
    assert_has(
        &parameter(&doc, "/v1/llm-providers/{kind}/enroll", "kind"),
        &kind_bounds(),
    );
    assert!(
        parameter(
            &doc,
            "/v1/runs/{run_id}/tasks/{task_id}/logs/{log_id}",
            "log_id"
        )["oneOf"]
            .is_array()
    );
}

fn kind_bounds() -> Value {
    json!({
        "minLength": 1,
        "maxLength": LlmProviderKind::MAX_LEN,
        "pattern": LlmProviderKind::PATTERN,
    })
}

#[tokio::test]
async fn run_and_workflow_bounds_match_runtime() {
    let doc = document();
    let run = |name| property(&doc, "CreateRunApiRequest", name);
    assert_has(&run("repo_url"), &json!({"maxLength": MAX_REPO_URL_BYTES}));
    assert_has(&run("prompt"), &json!({"maxLength": MAX_PROMPT_BYTES}));
    assert_has(
        &run("workflow_name"),
        &json!({"maxLength": MAX_WORKFLOW_NAME_BYTES}),
    );
    assert_has(&run("workflow_revision"), &json!({"minimum": 1}));
    assert_has(
        &run("llm_provider_ids"),
        &json!({"maxItems": MAX_LLM_PROVIDER_IDS}),
    );
    assert_has(
        &run("mcp_server_ids"),
        &json!({"maxItems": mcp::MAX_MCP_SERVERS_PER_SET}),
    );
    assert_has(
        &run("verify_command"),
        &json!({"maxItems": MAX_VERIFY_ARGS}),
    );
    assert_has(
        &run("verify_command")["items"],
        &json!({"maxLength": MAX_VERIFY_ARG_BYTES}),
    );

    for schema in [
        "CreateRunApiRequest",
        "ValidateWorkflowApiRequest",
        "CreateWorkflowApiRequest",
        "CreateWorkflowRevisionApiRequest",
    ] {
        assert_has(
            &property(&doc, schema, "workflow_yaml"),
            &json!({"minLength": 1, "maxLength": MAX_WORKFLOW_YAML_BYTES}),
        );
    }
    for schema in [
        "CreateWorkflowApiRequest",
        "UpdateWorkflowMetadataApiRequest",
    ] {
        assert_has(
            &property(&doc, schema, "description"),
            &json!({"maxLength": model::MAX_WORKFLOW_DESCRIPTION_BYTES}),
        );
    }
    assert_has(
        &property(
            &doc,
            "CreateWorkflowRevisionApiRequest",
            "expected_revision",
        ),
        &json!({"minimum": 1}),
    );
    for schema in ["NodePositionDto", "ViewportDto"] {
        for axis in ["x", "y"] {
            assert_has(
                &property(&doc, schema, axis),
                &json!({"minimum": model::MIN_COORD, "maximum": model::MAX_COORD}),
            );
        }
    }
    assert_has(
        &property(&doc, "ViewportDto", "zoom"),
        &json!({"minimum": model::MIN_ZOOM, "maximum": model::MAX_ZOOM}),
    );

    for name in ["comment", "feedback"] {
        assert_has(
            &variant_property(&doc, "DecideApprovalApiRequest", name),
            &json!({"maxLength": MAX_FEEDBACK_BYTES}),
        );
    }
}

#[tokio::test]
async fn run_limit_bounds_match_runtime() {
    let doc = document();
    let cost = RunLimits::MAX_COST_USD_CAP.as_micros();
    for (name, min, max) in [
        (
            "max_transitions",
            1,
            u64::from(RunLimits::MAX_TRANSITIONS_CAP),
        ),
        (
            "max_agent_invocations",
            1,
            u64::from(RunLimits::MAX_AGENT_INVOCATIONS_CAP),
        ),
        (
            "max_repair_iterations",
            0,
            u64::from(RunLimits::MAX_REPAIR_ITERATIONS_CAP),
        ),
        ("max_cost_micros_usd", 1, u64::try_from(cost).unwrap()),
        ("max_active_seconds", 1, RunLimits::MAX_ACTIVE_SECONDS_CAP),
        (
            "max_wall_clock_seconds",
            1,
            RunLimits::MAX_WALL_CLOCK_SECONDS_CAP,
        ),
    ] {
        assert_has(
            &property(&doc, "RunLimitsApiDto", name),
            &json!({"minimum": min, "maximum": max}),
        );
    }
}

#[tokio::test]
async fn skill_provider_mcp_and_repository_bounds_match_runtime() {
    let doc = document();
    let of = |schema, name| property(&doc, schema, name);
    for schema in ["CreateSkillApiRequest", "PatchSkillApiRequest"] {
        assert_has(
            &of(schema, "markdown"),
            &json!({"maxLength": skill::MAX_SKILL_MARKDOWN_BYTES}),
        );
    }
    assert_has(
        &of("PatchSkillApiRequest", "description"),
        &json!({"maxLength": skill::MAX_SKILL_DESCRIPTION_BYTES}),
    );

    for schema in ["PatchLlmProviderRequest", "EnrollLlmProviderRequest"] {
        assert_has(
            &of(schema, "display_name"),
            &json!({"maxLength": MAX_DISPLAY_NAME_BYTES}),
        );
    }
    for schema in ["LlmProviderResponse", "LlmProviderBindingResponse"] {
        assert_has(&of(schema, "kind"), &kind_bounds());
    }
    assert_has(
        &of("ReplaceWorkflowLlmBindingsRequest", "llm_provider_ids"),
        &json!({"maxItems": MAX_LLM_PROVIDER_IDS}),
    );
    assert!(
        of("ReplaceWorkflowLlmBindingsRequest", "llm_provider_ids")["items"]["maxLength"].is_null()
    );

    for schema in ["CreateMcpServerRequest", "PatchMcpServerRequest"] {
        assert_has(
            &of(schema, "name"),
            &json!({"maxLength": mcp::MAX_MCP_SERVER_NAME_LEN}),
        );
        assert_has(
            &of(schema, "endpoint_url"),
            &json!({"maxLength": mcp::MAX_MCP_ENDPOINT_BYTES}),
        );
        for field in ["oauth_scopes", "oauth_client_profile"] {
            assert_has(
                &of(schema, field),
                &json!({"maxLength": MAX_MCP_OAUTH_FIELD_BYTES}),
            );
        }
    }
    assert_has(
        &of("ReplaceWorkflowMcpBindingsRequest", "bindings"),
        &json!({"maxItems": mcp::MAX_MCP_SERVERS_PER_SET}),
    );
    for schema in ["BindMcpServerRequest", "McpBindingInput"] {
        let tools = of(schema, "allowed_tools");
        assert_has(
            &tools,
            &json!({"minItems": 1, "maxItems": mcp::MAX_MCP_ALLOWED_TOOLS}),
        );
        assert_has(
            &tools["items"],
            &json!({"maxLength": mcp::MAX_MCP_TOOL_NAME_LEN}),
        );
    }

    assert_has(
        &variant_property(&doc, "RunAccessDto", "user_ids"),
        &json!({"maxItems": MAX_RUN_ACCESS_USERS}),
    );
    for schema in ["CreateRepositoryRequest", "UpdateRepositoryRequest"] {
        let env = of(schema, "environment");
        assert_has(&env, &json!({"maxProperties": factory_dsl::MAX_ENV_VARS}));
        assert_has(
            &env["propertyNames"],
            &json!({"maxLength": factory_dsl::MAX_ENV_KEY_LEN}),
        );
        assert_has(
            &env["additionalProperties"],
            &json!({"maxLength": factory_dsl::MAX_ENV_VALUE_LEN}),
        );
    }
    for (schema, name) in [
        ("AuthorizeForgeConnectionRequest", "account"),
        ("CreateRepositoryRequest", "name"),
    ] {
        assert_has(
            &of(schema, name),
            &json!({"maxLength": MAX_FORGE_NAME_BYTES}),
        );
    }
}

#[tokio::test]
async fn closed_sets_publish_the_domain_spellings() {
    let doc = document();
    macro_rules! assert_enum {
        ($dto:ident, $domain:ident) => {
            assert_enum!($dto, $domain, as_db_str)
        };
        ($dto:ident, $domain:ident, $spelling:ident) => {{
            let published = doc["components"]["schemas"][stringify!($dto)]["enum"].clone();
            let wire: Vec<_> = $dto::ALL.iter().map(|v| v.as_str()).collect();
            assert_eq!(published, json!(wire));
            for v in $dto::ALL {
                assert_eq!($domain::from(*v).$spelling(), v.as_str());
                assert_eq!(json!(v), json!(v.as_str()));
            }
        }};
    }
    assert_enum!(TaskStatusDto, TaskStatus);
    assert_enum!(IdempotencyPolicyDto, IdempotencyPolicy);
    assert_enum!(ApprovalStatusDto, ApprovalStatus);
    assert_enum!(TenantRoleDto, TenantRole, as_str);
    assert_enum!(McpTransportDto, McpTransport);
    assert_enum!(McpAuthModeDto, McpAuthMode);
    assert_enum!(McpAuthStatusDto, McpAuthStatus);
    assert_eq!(
        doc["components"]["schemas"]["HealthStatusDto"]["enum"],
        json!(["ok", "ready"])
    );
}

#[tokio::test]
async fn tagged_request_unions_are_closed_like_their_deserializers() {
    let doc = document();
    for schema in ["DecideApprovalApiRequest", "RunAccessDto"] {
        for variant in doc["components"]["schemas"][schema]["oneOf"]
            .as_array()
            .unwrap()
        {
            assert_eq!(variant["additionalProperties"], json!(false), "{schema}");
        }
    }
    let id = "00000000-0000-0000-0000-000000000000";
    for body in [
        json!({"decision": "approve", "approval_id": id, "extra": 1}),
        json!({"decision": "reject", "approval_id": id, "feedback": "no", "extra": 1}),
    ] {
        assert!(serde_json::from_value::<DecideApprovalApiRequest>(body).is_err());
    }
    for body in [
        json!({"mode": "members", "extra": 1}),
        json!({"mode": "admins", "user_ids": []}),
        json!({"mode": "users", "user_ids": [], "extra": 1}),
    ] {
        assert!(
            serde_json::from_value::<RunAccessDto>(body.clone()).is_err(),
            "{body} must be rejected"
        );
    }
}
