//! `factory serve`: HTTP API and Web UI composition.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use factory_api::auth::LoginAllowlist;
use factory_api::github::GithubProvider;
use factory_api::{ApiConfig, ApiState, IpCidr, ReadinessCheck, build_router, serve_with_graceful_shutdown};
use factory_core::error::StoreError;
use factory_core::events::EventBus;
use factory_core::mcp_oauth::McpOperatorConfig;
use factory_core::ports::SystemClock;
use factory_store_pg::{PgEventBus, PgStore};
use factory_web::mcp_auth::McpOAuth;
use secrecy::{ExposeSecret, SecretString};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use super::{MetricsListener, connect_pg_store, spawn_shutdown_signal_listener};
use crate::ServeArgs;

struct PgStoreReadiness(Arc<PgStore>);

#[async_trait]
impl ReadinessCheck for PgStoreReadiness {
    async fn check_ready(&self) -> Result<(), StoreError> {
        self.0.ping().await
    }
}

fn build_http_router(
    opts: &ServeArgs,
    store: Arc<PgStore>,
    event_bus: Arc<dyn EventBus>,
    clock: Arc<SystemClock>,
    draining: Arc<AtomicBool>,
    cancel: CancellationToken,
) -> Result<axum::Router> {
    let allowlist = Arc::new(
        LoginAllowlist::parse(
            opts.allowed_github_user_ids.as_deref(),
            opts.allowed_github_org_ids.as_deref(),
            opts.allow_any_github_user,
        )
        .map_err(|e| {
            anyhow::anyhow!("invalid GitHub login allowlist: {e} (refusing to start fail-open)")
        })?,
    );
    if allowlist.allow_any() {
        warn!(
            "FACTORY_ALLOW_ANY_GITHUB_USER=true: open registration — any GitHub user can log in and create a personal tenant"
        );
    }
    let github_client_id = opts
        .github_client_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .context("missing FACTORY_GITHUB_CLIENT_ID (refusing to start without GitHub OAuth)")?;
    let github_client_secret = opts
        .github_client_secret
        .clone()
        .filter(|s| !s.expose_secret().trim().is_empty())
        .context("missing FACTORY_GITHUB_CLIENT_SECRET (refusing to start without GitHub OAuth)")?;
    if !opts.bind.ip().is_loopback() {
        warn!(bind = %opts.bind, "binding plaintext HTTP server to non-loopback; terminate TLS in front");
        if opts.allow_local_repos {
            warn!(
                bind = %opts.bind,
                "--allow-local-repos is enabled with a non-loopback bind; local repository paths are exposed beyond loopback"
            );
        }
    }

    let trusted_proxy_cidrs: Vec<IpCidr> = opts
        .trusted_proxy_cidrs
        .as_deref()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(IpCidr::parse)
                .collect::<Result<Vec<_>, _>>()
                .context("invalid FACTORY_TRUSTED_PROXY_CIDRS entry")
        })
        .transpose()?
        .unwrap_or_default();
    let public_base_url = opts
        .public_base_url
        .as_deref()
        .map(|value| {
            let url = url::Url::parse(value.trim())
                .context("invalid FACTORY_PUBLIC_BASE_URL")?;
            if !matches!(url.scheme(), "http" | "https")
                || url.host().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path() != "/"
            {
                anyhow::bail!(
                    "FACTORY_PUBLIC_BASE_URL must be an http(s) origin like https://factory.example.com (no path, query, or credentials)"
                );
            }
            Ok(url)
        })
        .transpose()?;
    let config = ApiConfig {
        allow_local_repos: opts.allow_local_repos,
        max_concurrency: opts.max_concurrency.get(),
        drain_timeout: Duration::from_secs(opts.drain_timeout_secs.get()),
        trusted_proxy_cidrs,
        public_base_url,
        ..ApiConfig::default()
    };
    let secret_sealer = match (
        &opts.secret_encryption_pubkey,
        &opts.secret_encryption_key_id,
    ) {
        (Some(pubkey), Some(key_id)) => Some(
            factory_core::llm_crypto::SecretEncryption::from_base64(key_id, pubkey)
                .context("invalid FACTORY_SECRET_ENCRYPTION_PUBKEY/KEY_ID")?,
        ),
        (None, None) => None,
        _ => anyhow::bail!(
            "FACTORY_SECRET_ENCRYPTION_PUBKEY and FACTORY_SECRET_ENCRYPTION_KEY_ID must be set together"
        ),
    };
    if secret_sealer.is_none() {
        warn!(
            "no FACTORY_SECRET_ENCRYPTION_PUBKEY: LLM provider login routes (/auth/llm/*) disabled"
        );
    }
    let llm_enrollments = Arc::new(
        factory_core::llm_provider::LlmEnrollmentRegistry::new()
            .register(Arc::new(
                factory_api::llm_openrouter::OpenRouterEnrollment::new()?,
            ))
            .register(Arc::new(factory_core::llm_bedrock::BedrockEnrollment)),
    );
    // Serve side of the MCP operator config: the private allowlist gates
    // OAuth discovery/exchange egress and the client registry supplies
    // confidential clients at the dedicated `/auth/mcp/callback` (separate
    // from FACTORY_GITHUB_CLIENT_* identity login; secrets are process
    // memory only, never persisted). Worker parses its own copies.
    let mcp_config = McpOperatorConfig::parse(
        opts.mcp_private_allowlist.as_deref(),
        opts.mcp_oauth_clients.as_ref(),
    )?;
    if !mcp_config.oauth_clients.is_empty() {
        info!(
            "MCP operator OAuth clients configured: register the dedicated MCP OAuth App callback https://<factory>/auth/mcp/callback (separate from the GitHub identity-login app)"
        );
    }
    let state = ApiState {
        run_control: store.clone(),
        run_store: store.clone(),
        artifact_store: store.clone(),
        identity_store: store.clone(),
        llm_provider_store: store.clone(),
        mcp_store: store.clone(),
        llm_enrollments,
        secret_sealer,
        identity_provider: Arc::new(GithubProvider::new(github_client_id, github_client_secret)?),
        allowlist,
        workflow_store: store.clone(),
        skill_store: store.clone(),
        clock,
        readiness: Arc::new(PgStoreReadiness(store.clone())),
        config,
        draining,
    };
    let mcp_oauth = McpOAuth::new(store, mcp_config)
        .context("invalid MCP OAuth HTTP client configuration")?;
    Ok(factory_web::mount_web_and_metrics_with_mcp_oauth(
        build_router(state.clone()),
        state,
        event_bus,
        cancel,
        Some(mcp_oauth),
    ))
}

/// `--allow-local-repos` is a deployment-trusted escape hatch: with more
/// than one tenant, any tenant's run could reference host paths holding
/// other tenants' checkouts. Loud error-level warning at startup.
async fn warn_if_local_repos_multi_tenant(store: &PgStore, allow_local_repos: bool) {
    if !allow_local_repos {
        return;
    }
    match store.count_tenants().await {
        Ok(tenant_count) if tenant_count > 1 => {
            error!(
                tenant_count,
                "--allow-local-repos is enabled with multiple tenants: any tenant's run can \
                 reference host local paths (including other tenants' checkouts); incompatible \
                 with untrusted multi-tenancy"
            );
        }
        Ok(_) => {}
        Err(err) => {
            warn!(error = %err, "failed to count tenants for --allow-local-repos startup check");
        }
    }
}

pub(super) struct PreparedHttpServer {
    pub(super) store: Arc<PgStore>,
    pub(super) clock: Arc<SystemClock>,
    pub(super) draining: Arc<AtomicBool>,
    pub(super) drain_timeout: Duration,
    pub(super) cancel: CancellationToken,
    pub(super) router: axum::Router,
    pub(super) listener: TcpListener,
    pub(super) metrics: MetricsListener,
}

pub(super) async fn prepare_http_server(
    database_url: &SecretString,
    auto_migrate: bool,
    opts: &ServeArgs,
) -> Result<PreparedHttpServer> {
    // Before the store, so that nothing it records is lost.
    let metrics = MetricsListener::bind(
        opts.metrics.metrics_bind,
        "--metrics-bind / FACTORY_METRICS_BIND",
    )
    .await?;
    let store = connect_pg_store(database_url, auto_migrate).await?;
    warn_if_local_repos_multi_tenant(&store, opts.allow_local_repos).await;
    let clock = Arc::new(SystemClock);
    let draining = Arc::new(AtomicBool::new(false));
    let drain_timeout = Duration::from_secs(opts.drain_timeout_secs.get());
    let cancel = CancellationToken::new();
    let event_bus = PgEventBus::connect(store.pool().clone(), cancel.clone())
        .await
        .context("failed to start PostgreSQL event listener")?;
    let router = build_http_router(
        opts,
        Arc::clone(&store),
        event_bus,
        Arc::clone(&clock),
        Arc::clone(&draining),
        cancel.clone(),
    )?;
    let listener = TcpListener::bind(opts.bind)
        .await
        .with_context(|| format!("failed to bind {}", opts.bind))?;
    spawn_shutdown_signal_listener(cancel.clone());
    Ok(PreparedHttpServer {
        store,
        clock,
        draining,
        drain_timeout,
        cancel,
        router,
        listener,
        metrics,
    })
}

pub(crate) async fn run_serve(
    database_url: &SecretString,
    auto_migrate: bool,
    opts: ServeArgs,
) -> Result<()> {
    let srv = prepare_http_server(database_url, auto_migrate, &opts).await?;
    let bind = srv
        .listener
        .local_addr()
        .context("failed to read the server address")?;
    let metrics_server = srv.metrics.start(srv.store, srv.clock)?;
    info!(%bind, "starting factory control-plane HTTP API & Web UI server");
    let served = serve_with_graceful_shutdown(
        srv.listener,
        srv.router,
        srv.draining,
        srv.drain_timeout,
        srv.cancel,
    )
    .await;
    metrics_server.shutdown().await;
    served.context("control-plane HTTP server exited with error")
}
