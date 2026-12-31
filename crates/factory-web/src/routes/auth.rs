//! Unauthenticated and OAuth browser route assembly (login, logout, device
//! approval, GitHub/Forge/LLM/MCP connect and callback flows).

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::middleware as axum_mw;
use axum::routing::{get, post};
use factory_api::ApiState;
use factory_api::middleware::LoginRateLimiter;
use factory_api::origin::{self, OriginPolicy};
use tokio::sync::Semaphore;

use crate::middleware::{
    css_asset, login_rate_limit, svg_asset, with_capacity_limits, with_observability_and_security,
    with_post_guards,
};
use crate::{UiRoute, auth, forge_auth, llm_auth, mcp_auth, oauth};

pub(super) fn build_auth_routes(
    api_state: &ApiState,
    auth_state: &auth::AuthState,
    origin_policy: &OriginPolicy,
    unauthenticated_pool: &Arc<Semaphore>,
    request_timeout: Duration,
) -> Router {
    let login_submit = build_login_submit_routes(api_state, auth_state, origin_policy);
    let device_routes = build_device_routes(
        api_state,
        auth_state,
        origin_policy,
        unauthenticated_pool,
        request_timeout,
    );

    let browser_flows = auth::BrowserFlowState {
        auth: auth_state.clone(),
        api: api_state.clone(),
    };
    // Forge, LLM and MCP connect forms, and LLM and MCP callbacks; the flows themselves
    // live in `factory-api`.
    let oauth_routes = Router::new()
        .ui_route("/auth/forge/github/connect", post(forge_auth::connect))
        .ui_route("/auth/forge/github/install", post(forge_auth::install))
        .ui_route("/auth/llm/{kind}/connect", post(llm_auth::connect))
        .ui_route(
            "/auth/llm/connections/{id}/relogin",
            post(llm_auth::relogin),
        )
        .ui_route("/auth/llm/{kind}/callback", get(llm_auth::callback))
        .ui_route("/auth/mcp/{id}/connect", post(mcp_auth::connect))
        .ui_route("/auth/mcp/callback", get(mcp_auth::callback))
        .with_state(browser_flows.clone());

    // Unauthenticated login/callback/LLM-connect endpoints hit Postgres and
    // outbound OAuth providers, so they get the same bounded
    // concurrency/load-shedding/timeout pool as the authenticated UI routes
    // instead of running unbounded.
    let login_routes = with_observability_and_security(
        with_capacity_limits(
            with_post_guards(
                Router::new()
                    .ui_route("/ui/login", get(auth::login_page))
                    .ui_route("/ui/logout", post(auth::logout))
                    .ui_route("/auth/github/callback", get(oauth::github_callback))
                    .ui_route("/auth/device", get(oauth::device_page))
                    .ui_route(
                        "/ui/app.css",
                        css_asset(include_str!("../../templates/app.css")),
                    )
                    .ui_route(
                        "/ui/favicon.svg",
                        svg_asset(include_str!("../../templates/favicon.svg")),
                    )
                    .with_state(auth_state.clone())
                    .merge(oauth_routes)
                    .layer(axum_mw::from_fn_with_state(
                        origin_policy.clone(),
                        origin::canonical_loopback_redirect,
                    )),
                origin_policy.clone(),
            ),
            Arc::clone(unauthenticated_pool),
            Some(request_timeout),
        ),
        origin_policy.clone(),
    )
    .merge(device_routes)
    .merge(login_submit);

    let forge_callback = with_observability_and_security(
        with_capacity_limits(
            Router::new()
                .ui_route("/auth/forge/github/callback", get(forge_auth::callback))
                .ui_route("/auth/forge/github/setup", get(forge_auth::setup))
                .with_state(browser_flows)
                .layer(axum_mw::from_fn_with_state(
                    origin_policy.clone(),
                    origin::canonical_loopback_redirect,
                )),
            Arc::clone(unauthenticated_pool),
            Some(request_timeout),
        ),
        origin_policy.clone(),
    );
    login_routes.merge(forge_callback)
}

fn build_login_submit_routes(
    api_state: &ApiState,
    auth_state: &auth::AuthState,
    origin_policy: &OriginPolicy,
) -> Router {
    let login_submit_pool = Arc::new(Semaphore::new(4));

    // Trailing route layers are added outermost-last: security headers wrap
    // the auth layer, so the 401 login page carries CSP/nosniff headers, and
    // auth wraps the capacity pool, so unauthenticated floods never reach it.
    // Login submit alone is rate-limited (5 attempts/minute, 4 concurrent,
    // 5s) so credential spraying stays cheap to reject.
    // `canonical_loopback_redirect` is layered on the base routers
    // *before* `with_observability_and_security` wraps them, so its
    // redirects are traced, carry a request-id, and get security
    // headers instead of bypassing observability.
    with_observability_and_security(
        with_capacity_limits(
            with_post_guards(
                Router::new()
                    .ui_route("/auth/github", get(oauth::github_authorize))
                    .ui_route("/ui/login/local", post(auth::local_login))
                    .with_state(auth_state.clone())
                    .layer(axum_mw::from_fn_with_state(
                        origin_policy.clone(),
                        origin::canonical_loopback_redirect,
                    ))
                    .route_layer(axum_mw::from_fn_with_state(
                        api_state.config.login_rate_limiter(),
                        login_rate_limit,
                    )),
                origin_policy.clone(),
            ),
            login_submit_pool,
            Some(Duration::from_secs(5)),
        ),
        origin_policy.clone(),
    )
}

fn build_device_routes(
    api_state: &ApiState,
    auth_state: &auth::AuthState,
    origin_policy: &OriginPolicy,
    unauthenticated_pool: &Arc<Semaphore>,
    request_timeout: Duration,
) -> Router {
    // Device approval keeps its own per-IP throttle (30/minute): sharing the
    // login-submit bucket would let approvals lock users out of signing in.
    with_observability_and_security(
        with_capacity_limits(
            with_post_guards(
                Router::new()
                    .ui_route("/auth/device/approve", post(oauth::device_approve))
                    .with_state(auth_state.clone())
                    .layer(axum_mw::from_fn_with_state(
                        origin_policy.clone(),
                        origin::canonical_loopback_redirect,
                    ))
                    .route_layer(axum_mw::from_fn_with_state(
                        LoginRateLimiter::new(30, api_state.config.trusted_proxy_cidrs.clone()),
                        login_rate_limit,
                    )),
                origin_policy.clone(),
            ),
            Arc::clone(unauthenticated_pool),
            Some(request_timeout),
        ),
        origin_policy.clone(),
    )
}
