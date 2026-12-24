//! `factory serve`: HTTP API and Web UI composition.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use factory_api::auth::LoginAllowlist;
use factory_api::github::GithubProvider;
use factory_api::{
    ApiConfig, ApiState, IpCidr, ReadinessCheck, build_router, serve_with_graceful_shutdown,
};
use factory_core::error::StoreError;
use factory_core::events::EventBus;
use factory_core::forge::ForgeConnectApi;
use factory_core::identity::{
    AuthenticatedIdentity, IdentityError, IdentityProvider, IdentityStore, ProviderKind,
};
use factory_core::local_auth;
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

/// Placeholder provider used when GitHub OAuth is not configured but local
/// login is: routes that would start a GitHub flow refuse earlier via
/// `github_login_enabled`, and `authenticate` always fails closed.
struct UnavailableGithubProvider;

#[async_trait]
impl IdentityProvider for UnavailableGithubProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Github
    }
    #[allow(clippy::expect_used)] // static, known-valid URL literal
    fn authorize_url(&self, _state: &str, _pkce_challenge: &str) -> url::Url {
        url::Url::parse("https://github.com/login/oauth/authorize").expect("static URL")
    }
    async fn authenticate(
        &self,
        _code: &str,
        _verifier: &str,
    ) -> Result<AuthenticatedIdentity, IdentityError> {
        Err(IdentityError::ExchangeFailed)
    }
}

/// Provisions the local-login account at startup. With an explicit
/// password this also acts as a reset; without one, a random password is
/// generated and printed to stderr exactly once — only when no local
/// account exists yet, so restarts never rotate it silently.
async fn provision_local_user(
    store: &PgStore,
    opts: &ServeArgs,
    clock: &SystemClock,
) -> Result<()> {
    if !opts.local_login {
        return Ok(());
    }
    let username = local_auth::normalize_username(&opts.local_username).context(
        "invalid FACTORY_LOCAL_USERNAME (1-64 chars of [a-z0-9._-], starting alphanumeric)",
    )?;
    let now = factory_core::ports::Clock::now(clock);
    let explicit_password = opts
        .local_password
        .as_ref()
        .filter(|p| !p.expose_secret().trim().is_empty());
    if let Some(password) = explicit_password {
        let password = password.expose_secret().to_owned();
        local_auth::validate_password(&password).context("invalid FACTORY_LOCAL_PASSWORD")?;
        let hash = tokio::task::spawn_blocking(move || local_auth::hash_password(&password))
            .await
            .context("password hashing task failed")??;
        store
            .upsert_local_user(&username, &hash, now)
            .await
            .context("failed to provision local user")?;
        info!(%username, "local login enabled (password from FACTORY_LOCAL_PASSWORD)");
        return Ok(());
    }
    if store
        .has_local_user()
        .await
        .context("failed to check local users")?
    {
        info!(%username, "local login enabled (existing account)");
        return Ok(());
    }
    let password = local_auth::generate_password();
    let hash = {
        let password = password.clone();
        tokio::task::spawn_blocking(move || local_auth::hash_password(&password))
            .await
            .context("password hashing task failed")??
    };
    store
        .upsert_local_user(&username, &hash, now)
        .await
        .context("failed to provision local user")?;
    // The one place a plaintext password is ever printed: first startup,
    // operator's own stderr/docker log. Only the hash is persisted.
    eprintln!();
    eprintln!("==============================================================");
    eprintln!("  Factory local login created — save this password, it");
    eprintln!("  will not be shown again:");
    eprintln!();
    eprintln!("    username: {username}");
    eprintln!("    password: {password}");
    eprintln!();
    eprintln!("  Sign in at /ui, or set FACTORY_LOCAL_PASSWORD to choose");
    eprintln!("  (or reset) it. See `docker compose logs factory` to");
    eprintln!("  find this again before first sign-in.");
    eprintln!("==============================================================");
    eprintln!();
    Ok(())
}

struct PgStoreReadiness(Arc<PgStore>);

#[async_trait]
impl ReadinessCheck for PgStoreReadiness {
    async fn check_ready(&self) -> Result<(), StoreError> {
        self.0.ping().await
    }
}

/// Resolves the identity provider + login allowlist. GitHub OAuth is
/// optional iff local login is enabled; with neither, startup fails closed.
fn resolve_identity(
    opts: &ServeArgs,
) -> Result<(Arc<dyn IdentityProvider>, Arc<LoginAllowlist>, bool)> {
    let github_id = opts
        .github_client_id
        .clone()
        .filter(|s| !s.trim().is_empty());
    let github_secret = opts
        .github_client_secret
        .clone()
        .filter(|s| !s.expose_secret().trim().is_empty());
    let (github_client_id, github_client_secret) = match (github_id, github_secret) {
        (Some(id), Some(secret)) => (Some(id), Some(secret)),
        (None, None) => (None, None),
        _ => anyhow::bail!(
            "FACTORY_GITHUB_CLIENT_ID and FACTORY_GITHUB_CLIENT_SECRET must be set together"
        ),
    };
    let github_configured = github_client_id.is_some();
    if !github_configured && !opts.local_login {
        anyhow::bail!(
            "no login method configured: set FACTORY_GITHUB_CLIENT_ID/SECRET for GitHub \
             OAuth, or FACTORY_LOCAL_LOGIN=true for local username/password login \
             (refusing to start without authentication)"
        );
    }
    let allowlist = Arc::new(if github_configured {
        LoginAllowlist::parse(
            opts.allowed_github_user_ids.as_deref(),
            opts.allowed_github_org_ids.as_deref(),
            opts.allow_any_github_user,
        )
        .map_err(|e| {
            anyhow::anyhow!("invalid GitHub login allowlist: {e} (refusing to start fail-open)")
        })?
    } else {
        LoginAllowlist::default()
    });
    if allowlist.allow_any() {
        warn!(
            "FACTORY_ALLOW_ANY_GITHUB_USER=true: open registration — any GitHub user can log in and create a personal tenant"
        );
    }
    let identity_provider: Arc<dyn IdentityProvider> =
        if let (Some(id), Some(secret)) = (github_client_id, github_client_secret) {
            Arc::new(GithubProvider::new(id, secret)?)
        } else {
            warn!("GitHub OAuth not configured; local login only");
            Arc::new(UnavailableGithubProvider)
        };
    Ok((identity_provider, allowlist, github_configured))
}

fn build_http_router(
    opts: &ServeArgs,
    store: Arc<PgStore>,
    event_bus: Arc<dyn EventBus>,
    clock: Arc<SystemClock>,
    draining: Arc<AtomicBool>,
    cancel: CancellationToken,
) -> Result<axum::Router> {
    let (identity_provider, allowlist, github_configured) = resolve_identity(opts)?;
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
        local_login_enabled: opts.local_login,
        github_login_enabled: github_configured,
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
        identity_provider,
        allowlist,
        workflow_store: store.clone(),
        repository_store: store.clone(),
        forge: connect_github_app()?,
        skill_store: store.clone(),
        clock,
        readiness: Arc::new(PgStoreReadiness(store.clone())),
        config,
        draining,
    };
    let mcp_oauth =
        McpOAuth::new(store, mcp_config).context("invalid MCP OAuth HTTP client configuration")?;
    Ok(factory_web::mount_web_and_metrics_with_mcp_oauth(
        build_router(state.clone()),
        state,
        event_bus,
        cancel,
        Some(mcp_oauth),
    ))
}

/// The GitHub App as the server uses it: connecting installations needs its
/// OAuth client, so a configuration without one is an error here.
fn connect_github_app() -> Result<Option<Arc<dyn ForgeConnectApi>>> {
    let Some(app) = super::worker::configure_github_app()? else {
        return Ok(None);
    };
    if !app.can_connect() {
        anyhow::bail!(
            "serve needs FACTORY_GITHUB_APP_CLIENT_ID and FACTORY_GITHUB_APP_CLIENT_SECRET \
             to verify who connects a GitHub App installation"
        );
    }
    Ok(Some(app))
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
    provision_local_user(&store, opts, &clock).await?;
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
