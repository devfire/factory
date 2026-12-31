//! Route assembly for the embedded Web UI, browser auth/OAuth flows,
//! SSE streams, and RED metrics middleware.

mod auth;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::middleware as axum_mw;
use axum::response::Redirect;
use axum::routing::{get, post};
use factory_api::ApiState;
use factory_api::middleware::MAX_JSON_BODY_BYTES;
use factory_api::origin::OriginPolicy;
use tokio::sync::Semaphore;
use tower_http::limit::RequestBodyLimitLayer;

use self::auth::build_auth_routes;
use crate::middleware::{
    html_error_pages, js_asset, red_metrics_middleware, security_headers_middleware,
    with_capacity_limits, with_observability_and_security, with_observability_layers,
    with_post_guards, with_skill_post_guards,
};
use crate::{UiRoute, WebState, auth as web_auth, sse, ui};

/// Mounts the embedded Web UI, SSE event stream,
/// and low-cardinality RED metrics middleware onto `api_router`.
#[allow(clippy::needless_pass_by_value)]
pub fn mount_web_and_metrics(api_router: Router, api_state: ApiState) -> Router {
    let login = api_state.browser_login();
    let auth_state = web_auth::AuthState {
        identity_store: login.identity_store,
        identity_provider: login.identity_provider,
        allowlist: login.allowlist,
        clock: login.clock,
        local_login_enabled: api_state.config.local_login_enabled,
        trusted_proxy_cidrs: Arc::new(api_state.config.trusted_proxy_cidrs.clone()),
        public_base_url: api_state.config.public_base_url.clone(),
    };
    let origin_policy = auth_state.origin_policy();
    let max_concurrency = api_state.config.max_concurrency.max(1);
    let request_timeout = api_state.config.request_timeout;
    // One semaphore per surface: `--max-concurrency` bounds the server as a
    // whole per surface, not per route. Authenticated UI and SSE share the
    // authenticated pool; login/callback/device approval share the
    // unauthenticated pool; the login-submit pool stays separate and small
    // so credential spraying cannot spend authenticated capacity. Health
    // probes never touch a pool (see `factory-api`).
    let authenticated_pool = Arc::new(Semaphore::new(max_concurrency));
    let unauthenticated_pool = Arc::new(Semaphore::new(max_concurrency));

    let login_routes = build_auth_routes(
        &api_state,
        &auth_state,
        &origin_policy,
        &unauthenticated_pool,
        request_timeout,
    );

    let web_state = WebState {
        api: api_state.clone(),
    };
    let sse_routes = build_sse_routes(web_state.clone(), authenticated_pool.clone());
    let ui_routes = build_ui_routes(
        web_state.clone(),
        &auth_state,
        &origin_policy,
        &authenticated_pool,
        request_timeout,
        sse_routes,
    );
    let skill_routes = build_skill_routes(
        web_state,
        auth_state,
        &origin_policy,
        authenticated_pool,
        request_timeout,
    );

    let misc_routes = Router::new().ui_route("/", get(|| async { Redirect::to("/ui") }));
    let misc_routes = with_observability_and_security(misc_routes, origin_policy);

    api_router
        .merge(misc_routes)
        .merge(ui_routes)
        .merge(skill_routes)
        .merge(login_routes)
        .route_layer(axum_mw::from_fn(red_metrics_middleware))
}

fn build_sse_routes(web_state: WebState, authenticated_pool: Arc<Semaphore>) -> Router {
    // SSE is exempt from the per-request timeout (streams run until the run
    // closes) but still shares bounded concurrency/load-shedding, and auth.
    // It gets its own `with_observability_layers`: merging SSE routes into
    // the already-wrapped UI router would leave them without sensitive-
    // header redaction, request-ids, and trace spans.
    with_observability_layers(with_capacity_limits(
        Router::new()
            .ui_route("/ui/events", get(sse::stream_runs))
            .ui_route("/ui/workflows/events", get(sse::stream_workflows))
            .ui_route("/ui/runs/{run_id}/events", get(sse::stream_run_events))
            .ui_route("/ui/runs/{run_id}/output", get(sse::stream_run_output))
            .ui_route("/ui/runs/{run_id}/spans", get(sse::stream_run_spans))
            .ui_route("/ui/work-items/events", get(sse::stream_work_items))
            .ui_route(
                "/ui/workflows/{workflow_id}/events",
                get(sse::stream_workflow_runs),
            )
            .ui_route("/ui/schedules/events", get(sse::stream_schedules))
            .ui_route(
                "/ui/trace-destinations/events",
                get(sse::stream_trace_destinations),
            )
            .ui_route("/ui/repositories/events", get(sse::stream_repositories))
            .ui_route("/ui/llm-providers/events", get(sse::stream_llm_providers))
            .ui_route("/ui/mcp-servers/events", get(sse::stream_mcp_servers))
            .ui_route("/ui/skills/events", get(sse::stream_skills))
            .ui_route(
                "/ui/work-items/{work_item_id}/events",
                get(sse::stream_work_item),
            )
            .with_state(web_state),
        authenticated_pool,
        None,
    ))
}

#[allow(clippy::too_many_lines)]
fn build_ui_routes(
    web_state: WebState,
    auth_state: &web_auth::AuthState,
    origin_policy: &OriginPolicy,
    authenticated_pool: &Arc<Semaphore>,
    request_timeout: Duration,
    sse_routes: Router,
) -> Router {
    let tenant_switch_route = Router::new()
        .ui_route("/ui/tenant/switch", post(web_auth::tenant_switch))
        .with_state(auth_state.clone());
    with_observability_layers(with_capacity_limits(
        with_post_guards(
            Router::new()
                .ui_route("/ui", get(ui::index))
                .ui_route("/ui/runs", post(ui::create_run))
                .ui_route("/ui/runs/new", get(ui::run_new))
                .ui_route("/ui/work-items", get(ui::list_work_items))
                .ui_route("/ui/work-items/{work_item_id}", get(ui::work_item_detail))
                .ui_route(
                    "/ui/work-items/{work_item_id}/cancel",
                    post(ui::cancel_work_item),
                )
                .ui_route(
                    "/ui/work-items/{work_item_id}/retry",
                    post(ui::retry_work_item),
                )
                .ui_route(
                    "/ui/work-items/{work_item_id}/priority",
                    post(ui::update_work_item_priority),
                )
                .ui_route(
                    "/ui/schedules",
                    get(ui::list_schedules).post(ui::create_schedule),
                )
                .ui_route(
                    "/ui/repositories",
                    get(ui::list_repositories).post(ui::register_repositories),
                )
                .ui_route(
                    "/ui/repositories/connections/{connection_id}/disconnect",
                    post(ui::disconnect_connection),
                )
                .ui_route(
                    "/ui/repositories/{repository_id}/remove",
                    post(ui::remove_repository),
                )
                .ui_route(
                    "/ui/schedules/{schedule_id}/enabled",
                    post(ui::set_schedule_enabled),
                )
                .ui_route(
                    "/ui/schedules/{schedule_id}/update",
                    post(ui::update_schedule),
                )
                .ui_route(
                    "/ui/schedules/{schedule_id}/delete",
                    post(ui::delete_schedule),
                )
                .ui_route(
                    "/ui/trace-destinations",
                    get(ui::list_trace_destinations).post(ui::create_trace_destination),
                )
                .ui_route(
                    "/ui/trace-destinations/{destination_id}/update",
                    post(ui::update_trace_destination),
                )
                .ui_route(
                    "/ui/trace-destinations/{destination_id}/delete",
                    post(ui::delete_trace_destination),
                )
                .ui_route(
                    "/ui/trace-destinations/{destination_id}/requeue",
                    post(ui::requeue_trace_exports),
                )
                .ui_route("/ui/csrf", get(web_auth::csrf_endpoint))
                .ui_route(
                    "/ui/workflows",
                    get(ui::workflows).post(ui::create_workflow),
                )
                .ui_route("/ui/workflows/new", get(ui::workflow_new))
                .ui_route("/ui/workflows/validate", post(ui::workflow_validate))
                .ui_route(
                    "/ui/workflows/snapshots/{sha256}",
                    get(ui::workflow_snapshot),
                )
                .ui_route("/ui/workflows/{workflow_id}", get(ui::workflow_detail))
                .ui_route("/ui/workflows/{workflow_id}/edit", get(ui::workflow_edit))
                .ui_route(
                    "/ui/workflows/{workflow_id}/revisions",
                    post(ui::create_workflow_revision),
                )
                .ui_route(
                    "/ui/workflows/{workflow_id}/delete",
                    post(ui::delete_workflow),
                )
                .ui_route("/ui/llm-providers", get(ui::list_llm_providers))
                .ui_route(
                    "/ui/mcp-servers",
                    get(ui::list_mcp_servers).post(ui::create_mcp_server),
                )
                .ui_route(
                    "/ui/mcp-servers/{id}/enabled",
                    post(ui::set_mcp_server_enabled),
                )
                .ui_route(
                    "/ui/mcp-servers/{id}/clear-oauth",
                    post(ui::clear_mcp_oauth),
                )
                .ui_route("/ui/mcp-servers/{id}/delete", post(ui::delete_mcp_server))
                .ui_route(
                    "/ui/workflows/{workflow_id}/mcp-servers/{server_id}/bind",
                    post(ui::bind_workflow_mcp),
                )
                .ui_route(
                    "/ui/workflows/{workflow_id}/mcp-servers/{server_id}/unbind",
                    post(ui::unbind_workflow_mcp),
                )
                .ui_route(
                    "/ui/workflows/{workflow_id}/llm-providers/{provider_id}/bind",
                    post(ui::bind_workflow_llm),
                )
                .ui_route(
                    "/ui/workflows/{workflow_id}/llm-providers/{provider_id}/unbind",
                    post(ui::unbind_workflow_llm),
                )
                .ui_route(
                    "/ui/llm-providers/{id}/disconnect",
                    post(ui::disconnect_llm_provider),
                )
                .ui_route(
                    "/ui/llm-providers/{id}/enabled",
                    post(ui::set_llm_provider_enabled),
                )
                .ui_route(
                    "/ui/workflow-editor.js",
                    js_asset(concat!(
                        "(() => {\n'use strict';\n",
                        include_str!("../templates/workflow-editor/core.js"),
                        include_str!("../templates/workflow-editor/persist.js"),
                        include_str!("../templates/workflow-editor/edges.js"),
                        include_str!("../templates/workflow-editor/navigation.js"),
                        include_str!("../templates/workflow-editor/canvas.js"),
                        include_str!("../templates/workflow-editor/inspector.js"),
                        include_str!("../templates/workflow-editor/inspector-task.js"),
                        include_str!("../templates/workflow-editor/inspector-flow.js"),
                        include_str!("../templates/workflow-editor/source.js"),
                        include_str!("../templates/workflow-editor/boot.js"),
                        "})();\n",
                    )),
                )
                .ui_route(
                    "/ui/dashboard.js",
                    js_asset(include_str!("../templates/dashboard.js")),
                )
                .ui_route("/ui/runs/{run_id}/pipeline", get(ui::pipeline))
                .ui_route(
                    "/ui/runs/{run_id}/artifacts/{artifact_id}",
                    get(ui::artifact_detail),
                )
                .ui_route(
                    "/ui/runs/{run_id}/tasks/{task_id}/logs/{log_id}",
                    get(ui::download_task_log),
                )
                .ui_route("/ui/runs/{run_id}", get(ui::run_detail))
                .ui_route("/ui/runs/{run_id}/decision", post(ui::decide_approval))
                .ui_route("/ui/runs/{run_id}/cancel", post(ui::cancel_run))
                .with_state(web_state)
                .merge(tenant_switch_route),
            origin_policy.clone(),
        ),
        Arc::clone(authenticated_pool),
        Some(request_timeout),
    ))
    .merge(sse_routes)
    .route_layer(axum_mw::from_fn_with_state(
        auth_state.clone(),
        web_auth::require_ui_auth,
    ))
    .route_layer(axum_mw::from_fn_with_state(
        origin_policy.clone(),
        security_headers_middleware,
    ))
    .layer(axum_mw::from_fn(html_error_pages))
}

fn build_skill_routes(
    web_state: WebState,
    auth_state: web_auth::AuthState,
    origin_policy: &OriginPolicy,
    authenticated_pool: Arc<Semaphore>,
    request_timeout: Duration,
) -> Router {
    // Skill routes get their own body limit (see
    // `MAX_SKILL_FORM_BODY_BYTES`): the Markdown form is percent-encoded
    // `application/x-www-form-urlencoded`, so the shared 256 KiB guard
    // would reject valid 90–128 KiB skills with 413. They are kept out of
    // `ui_routes` so the tighter limit never applies to them; the decoded
    // 128 KiB cap is enforced again by `parse_skill_markdown`.
    with_observability_layers(with_capacity_limits(
        with_skill_post_guards(
            Router::new()
                .ui_route("/ui/skills", get(ui::list_skills).post(ui::create_skill))
                .ui_route("/ui/skills/new", get(ui::skill_new))
                // Raw text, so it needs none of the form route's encoding headroom.
                .ui_route(
                    "/ui/skills/parse",
                    post(ui::parse_skill_import)
                        .layer(RequestBodyLimitLayer::new(MAX_JSON_BODY_BYTES)),
                )
                .ui_route("/ui/skills/{id}/delete", post(ui::delete_skill))
                .ui_route(
                    "/ui/skill-editor.js",
                    js_asset(include_str!("../templates/skill-editor.js")),
                )
                .with_state(web_state),
            origin_policy.clone(),
        ),
        authenticated_pool,
        Some(request_timeout),
    ))
    .route_layer(axum_mw::from_fn_with_state(
        auth_state,
        web_auth::require_ui_auth,
    ))
    // Outermost, like the UI routes: the 401 sign-in page carries the
    // security headers instead of bypassing them.
    .route_layer(axum_mw::from_fn_with_state(
        origin_policy.clone(),
        security_headers_middleware,
    ))
    .layer(axum_mw::from_fn(html_error_pages))
}
