pub mod auth;
mod connect_flow;
mod forge_auth;
pub mod llm_auth;
pub mod mcp_auth;
mod middleware;
pub mod oauth;
mod routes;
pub mod sse;
pub mod ui;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get};
use factory_api::ApiState;
pub use factory_api::origin;
use metrics_exporter_prometheus::{BuildError, PrometheusBuilder, PrometheusHandle};

pub use routes::mount_web_and_metrics;

/// Paths outside `/ui` that only a browser (or a scraper, for `/metrics`)
/// uses. Exact matches, so that `/auth/device` does not admit the API's
/// `/auth/device/code` and `/auth/device/token`.
const BROWSER_PATHS: [&str; 15] = [
    "/",
    "/metrics",
    "/auth/github",
    "/auth/github/callback",
    "/auth/device",
    "/auth/device/approve",
    "/auth/forge/github/callback",
    "/auth/forge/github/connect",
    "/auth/forge/github/install",
    "/auth/forge/github/setup",
    "/auth/llm/{kind}/connect",
    "/auth/llm/connections/{id}/relogin",
    "/auth/llm/{kind}/callback",
    "/auth/mcp/{id}/connect",
    "/auth/mcp/callback",
];

/// The only way this crate adds a route (see `clippy.toml`): API routes belong
/// in `factory-api`, where they are part of the `OpenAPI` contract.
pub trait UiRoute {
    type State;

    /// `Router::route` for browser paths.
    ///
    /// # Panics
    ///
    /// Panics while the router is built if `path` is neither under `/ui` nor a
    /// listed browser path.
    #[must_use]
    fn ui_route(self, path: &str, method_router: MethodRouter<Self::State>) -> Self;
}

impl<S: Clone + Send + Sync + 'static> UiRoute for Router<S> {
    type State = S;

    #[expect(clippy::disallowed_methods, reason = "the one checked route helper")]
    fn ui_route(self, path: &str, method_router: MethodRouter<S>) -> Self {
        assert!(
            path == "/ui" || path.starts_with("/ui/") || BROWSER_PATHS.contains(&path),
            "`{path}` is not a browser path; API routes belong in factory-api"
        );
        self.route(path, method_router)
    }
}

/// Shared state for embedded Web UI and SSE handlers.
#[derive(Clone)]
pub struct WebState {
    pub api: ApiState,
}

/// Installs the process-global Prometheus metrics recorder and returns its scrape handle.
///
/// # Errors
///
/// Returns `BuildError` if a global recorder is already installed or the
/// Prometheus recorder cannot be built and installed.
pub fn install_prometheus_recorder() -> Result<PrometheusHandle, BuildError> {
    PrometheusBuilder::new().install_recorder()
}

/// Router exposing only `GET /metrics`. It is unauthenticated: serve it on a
/// private listener, never merged into the application router.
pub fn metrics_router(handle: PrometheusHandle) -> Router {
    Router::new()
        .ui_route("/metrics", get(prometheus_metrics))
        .with_state(handle)
}

async fn prometheus_metrics(State(handle): State<PrometheusHandle>) -> Response {
    let mut res = (StatusCode::OK, handle.render()).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    res
}

#[cfg(test)]
mod tests;
