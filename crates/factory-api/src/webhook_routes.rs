//! Dedicated unauthenticated webhook `OpenApiRouter` (mounted outside Bearer
//! auth with a 1 MiB body cap, 8s timeout, and concurrency bulkhead).

use axum::error_handling::HandleErrorLayer;
use axum::extract::DefaultBodyLimit;
use tower::ServiceBuilder;
use tower::limit::ConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::ApiState;
use crate::handlers::webhooks_github;
use crate::middleware::handle_tower_error;
use crate::webhook_verify::{
    MAX_WEBHOOK_BODY_BYTES, WEBHOOK_MAX_CONCURRENCY, WEBHOOK_REQUEST_TIMEOUT,
};

pub(crate) fn router(state: &ApiState) -> OpenApiRouter<ApiState> {
    let timeout = state.config.request_timeout.min(WEBHOOK_REQUEST_TIMEOUT);
    let concurrency = state
        .config
        .max_concurrency
        .clamp(1, WEBHOOK_MAX_CONCURRENCY);
    let bulkhead = ServiceBuilder::new()
        .layer(HandleErrorLayer::new(handle_tower_error))
        .layer(LoadShedLayer::new())
        .layer(ConcurrencyLimitLayer::new(concurrency))
        .layer(TimeoutLayer::new(timeout));
    OpenApiRouter::new()
        .routes(routes!(webhooks_github::github_webhook))
        .layer(DefaultBodyLimit::max(MAX_WEBHOOK_BODY_BYTES))
        .layer(bulkhead)
}
