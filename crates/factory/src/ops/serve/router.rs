//! Assembly of the API state and the HTTP router (API, Web UI, metrics).

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::Result;
use async_trait::async_trait;
use factory_api::services::stream::StreamHub;
use factory_api::{ApiState, ApiStateDeps, ReadinessCheck, build_router};
use factory_core::error::StoreError;
use factory_core::events::EventBus;
use factory_core::forge::{ForgeConnectApi, ForgeIssueApi};
use factory_core::ports::SystemClock;
use factory_store_pg::PgStore;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use super::api_config::api_config;
use super::identity::resolve_identity;
use super::integrations::{
    configure_mcp_oauth, connect_github_app, llm_enrollments, secret_sealer,
};
use crate::ops::{McpOperatorArgs, ServeArgs};

struct PgStoreReadiness(Arc<PgStore>);

#[async_trait]
impl ReadinessCheck for PgStoreReadiness {
    async fn check_ready(&self) -> Result<(), StoreError> {
        self.0.ping().await.map_err(Into::into)
    }
}

/// Assembled HTTP surface returned by `build_http_router`.
pub(super) struct HttpRouter {
    pub(super) router: axum::Router,
    pub(super) forge: Option<Arc<dyn ForgeConnectApi>>,
    pub(super) forge_issues: Option<Arc<dyn ForgeIssueApi>>,
    pub(super) public_base_url: Option<url::Url>,
}

pub(super) fn build_http_router(
    opts: &ServeArgs,
    mcp: &McpOperatorArgs,
    store: Arc<PgStore>,
    event_bus: Arc<dyn EventBus>,
    clock: Arc<SystemClock>,
    draining: Arc<AtomicBool>,
    cancel: CancellationToken,
) -> Result<HttpRouter> {
    let (identity_provider, allowlist) = resolve_identity(opts)?;
    if !opts.bind.ip().is_loopback() {
        warn!(bind = %opts.bind, "binding plaintext HTTP server to non-loopback; terminate TLS in front");
        if opts.allow_local_repos {
            warn!(
                bind = %opts.bind,
                "--allow-local-repos is enabled with a non-loopback bind; local repository paths are exposed beyond loopback"
            );
        }
    }
    let config = api_config(opts)?;
    let secret_sealer = secret_sealer(opts)?;
    let llm_enrollments = llm_enrollments()?;
    let mcp_oauth = configure_mcp_oauth(mcp, store.clone())?;
    let (forge, forge_issues) = connect_github_app()?;
    let public_base_url = config.public_base_url.clone();
    let state = ApiState::new(ApiStateDeps {
        run_control: store.clone(),
        run_store: store.clone(),
        artifact_store: store.clone(),
        identity_store: store.clone(),
        llm_provider_store: store.clone(),
        mcp_store: store.clone(),
        mcp_oauth: Some(mcp_oauth),
        llm_enrollments,
        secret_sealer,
        identity_provider,
        allowlist,
        workflow_store: store.clone(),
        repository_store: store.clone(),
        work_item_store: store.clone(),
        intake_rule_store: store.clone(),
        schedule_store: store.clone(),
        webhook_store: store.clone(),
        forge: forge.clone(),
        forge_issues: forge_issues.clone(),
        webhook_limiter: factory_api::webhook_verify::WebhookTriggerRateLimiter::default(),
        skill_store: store.clone(),
        trace_store: store.clone(),
        trace_destination_store: store.clone(),
        clock,
        readiness: Arc::new(PgStoreReadiness(store)),
        config,
        streams: StreamHub::new(event_bus, cancel),
        draining,
    });
    Ok(HttpRouter {
        router: factory_web::mount_web_and_metrics(build_router(state.clone())?, state),
        forge,
        forge_issues,
        public_base_url,
    })
}
