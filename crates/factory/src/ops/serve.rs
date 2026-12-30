//! `factory serve`: HTTP API and Web UI composition.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_api::auth::LoginAllowlist;
use factory_api::github::GithubProvider;
use factory_api::mcp_engine::McpOAuth;
use factory_api::services::backlog_dispatcher::BacklogDispatcher;
use factory_api::services::scheduler_loop::SchedulerLoop;
use factory_api::services::status_reporter::StatusReporter;
use factory_api::services::stream::StreamHub;
use factory_api::{
    ApiConfig, ApiState, ApiStateDeps, IpCidr, ReadinessCheck, build_router,
    serve_with_graceful_shutdown,
};
use factory_core::error::StoreError;
use factory_core::events::EventBus;
use factory_core::forge::{ForgeConnectApi, ForgeIssueApi};
use factory_core::identity::{
    AuthenticatedIdentity, IdentityError, IdentityProvider, IdentityStore, ProviderKind,
};
use factory_core::local_auth;
use factory_core::mcp_oauth::McpOperatorConfig;
use factory_core::ports::SystemClock;
use factory_store_pg::{PgEventBus, PgStore};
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

/// Stores the configured password if it differs from the current one and
/// returns whether it did. Storing a password signs the user out, so an
/// unchanged one must not be written again on every restart.
async fn apply_local_password(
    store: &impl IdentityStore,
    username: &str,
    password: &SecretString,
    now: DateTime<Utc>,
) -> Result<bool> {
    let stored = store
        .local_password_hash(username)
        .await
        .context("failed to read the local credential")?;
    let password = password.clone();
    let new_hash = tokio::task::spawn_blocking(move || {
        let password = password.expose_secret();
        if stored.is_some_and(|phc| local_auth::verify_password(password, &phc)) {
            return Ok(None);
        }
        local_auth::hash_password(password).map(Some)
    })
    .await
    .context("password hashing task failed")??;
    let Some(hash) = new_hash else {
        return Ok(false);
    };
    store
        .upsert_local_user(username, &hash, now)
        .await
        .context("failed to provision local user")?;
    Ok(true)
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
        local_auth::validate_password(password.expose_secret())
            .context("invalid FACTORY_LOCAL_PASSWORD")?;
        let changed = apply_local_password(store, &username, password, now).await?;
        info!(%username, changed, "local login enabled (password from FACTORY_LOCAL_PASSWORD)");
        return Ok(());
    }
    if store
        .has_local_user()
        .await
        .context("failed to check local users")?
    {
        // Some other account exists: the configured username must be it.
        // Otherwise nobody passes require_operator for this deployment.
        let configured_exists = store
            .local_password_hash(&username)
            .await
            .context("failed to check local users")?
            .is_some();
        if !configured_exists {
            anyhow::bail!(
                "FACTORY_LOCAL_USERNAME is {username:?} but no such local account exists; \
                 set FACTORY_LOCAL_PASSWORD to provision it (or fix FACTORY_LOCAL_USERNAME)"
            );
        }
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
    // Insert-if-absent: a second replica racing first start must not
    // overwrite this credential nor print its own password as the valid one.
    let inserted = store
        .insert_local_user_if_absent(&username, &hash, now)
        .await
        .context("failed to provision local user")?;
    if !inserted {
        info!(%username, "local login enabled (existing account)");
        return Ok(());
    }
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
        self.0.ping().await.map_err(Into::into)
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

/// Assembled HTTP surface returned by `build_http_router`.
pub(super) struct HttpRouter {
    pub(super) router: axum::Router,
    pub(super) forge: Option<Arc<dyn ForgeConnectApi>>,
    pub(super) forge_issues: Option<Arc<dyn ForgeIssueApi>>,
    pub(super) public_base_url: Option<url::Url>,
}
#[allow(clippy::too_many_lines)] // One flat state assembly.
fn build_http_router(
    opts: &ServeArgs,
    store: Arc<PgStore>,
    event_bus: Arc<dyn EventBus>,
    clock: Arc<SystemClock>,
    draining: Arc<AtomicBool>,
    cancel: CancellationToken,
) -> Result<HttpRouter> {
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
    let oidc_issuer = super::trace_export::resolve_oidc_issuer(
        opts.oidc_issuer.as_deref(),
        public_base_url.as_ref(),
    )?;
    let config = ApiConfig {
        oidc_issuer,
        allow_local_repos: opts.allow_local_repos,
        max_concurrency: opts.max_concurrency.get(),
        drain_timeout: Duration::from_secs(opts.drain_timeout_secs.get()),
        trusted_proxy_cidrs,
        public_base_url,
        local_login_enabled: opts.local_login,
        github_login_enabled: github_configured,
        local_operator: opts
            .local_login
            .then(|| local_auth::normalize_username(&opts.local_username))
            .flatten(),
        github_webhook_secret: opts
            .github_app_webhook_secret
            .clone()
            .filter(|s| !s.expose_secret().trim().is_empty()),
        ..ApiConfig::default()
    };
    let secret_encryption_pubkey = opts
        .secret_encryption_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let secret_encryption_key_id = opts
        .secret_encryption_key_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let secret_sealer = match (secret_encryption_pubkey, secret_encryption_key_id) {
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
        warn!("no FACTORY_SECRET_ENCRYPTION_PUBKEY: LLM provider login and MCP OAuth disabled");
    }
    let llm_enrollments = llm_enrollments()?;
    let mcp_oauth = configure_mcp_oauth(opts, store.clone())?;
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
        router: factory_web::mount_web_and_metrics(build_router(state.clone()), state),
        forge,
        forge_issues,
        public_base_url,
    })
}

fn llm_enrollments() -> Result<Arc<factory_core::llm_provider::LlmEnrollmentRegistry>> {
    Ok(Arc::new(
        factory_core::llm_provider::LlmEnrollmentRegistry::new()
            .register(Arc::new(
                factory_api::llm_openrouter::OpenRouterEnrollment::new()?,
            ))
            .register(Arc::new(factory_core::llm_bedrock::BedrockEnrollment)),
    ))
}

fn configure_mcp_oauth(opts: &ServeArgs, store: Arc<PgStore>) -> Result<McpOAuth> {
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
    McpOAuth::new(store, mcp_config).context("invalid MCP OAuth HTTP client configuration")
}

type ConnectedForge = (
    Option<Arc<dyn ForgeConnectApi>>,
    Option<Arc<dyn ForgeIssueApi>>,
);

/// The GitHub App as the server uses it: connecting installations needs its
/// OAuth client, so a configuration without one is an error here.
fn connect_github_app() -> Result<ConnectedForge> {
    let Some(app) = super::worker::configure_github_app()? else {
        return Ok((None, None));
    };
    if !app.can_connect() {
        anyhow::bail!(
            "serve needs FACTORY_GITHUB_APP_CLIENT_ID and FACTORY_GITHUB_APP_CLIENT_SECRET \
             to verify who connects a GitHub App installation"
        );
    }
    let connect: Arc<dyn ForgeConnectApi> = app.clone();
    let issues: Arc<dyn ForgeIssueApi> = app;
    Ok((Some(connect), Some(issues)))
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
    pub(super) event_bus: Arc<dyn EventBus>,
    pub(super) clock: Arc<SystemClock>,
    pub(super) forge: Option<Arc<dyn ForgeConnectApi>>,
    pub(super) forge_issues: Option<Arc<dyn ForgeIssueApi>>,
    pub(super) public_base_url: Option<url::Url>,
    pub(super) draining: Arc<AtomicBool>,
    pub(super) drain_timeout: Duration,
    pub(super) cancel: CancellationToken,
    pub(super) router: axum::Router,
    pub(super) listener: TcpListener,
    pub(super) metrics: MetricsListener,
}

impl PreparedHttpServer {
    /// Spawns control-plane background loops (backlog dispatcher, status
    /// reporter, and scheduler) managed under one [`tokio::task::JoinSet`].
    pub(super) fn spawn_background_loops(&self) -> tokio::task::JoinSet<()> {
        let mut loops = tokio::task::JoinSet::new();
        let dispatcher = BacklogDispatcher::new(
            Arc::clone(&self.store) as Arc<dyn factory_core::intake::WorkItemStore>,
            Arc::clone(&self.store) as Arc<dyn factory_core::repository::RepositoryStore>,
            self.forge.clone(),
            Arc::clone(&self.clock) as Arc<dyn factory_core::ports::Clock>,
        );
        let cancel = self.cancel.clone();
        let changes = self.event_bus.subscribe();
        loops.spawn(async move {
            dispatcher.run_until_cancelled(changes, cancel).await;
        });
        let reporter = StatusReporter::new(
            Arc::clone(&self.store) as Arc<dyn factory_core::intake::StatusOutboxStore>,
            Arc::clone(&self.store) as Arc<dyn factory_core::intake::WebhookDeliveryStore>,
            self.forge_issues.clone(),
            self.public_base_url.clone(),
            Arc::clone(&self.clock) as Arc<dyn factory_core::ports::Clock>,
        );
        let cancel_rep = self.cancel.clone();
        let changes = self.event_bus.subscribe();
        loops.spawn(async move {
            reporter.run_until_cancelled(changes, cancel_rep).await;
        });
        let scheduler = SchedulerLoop::new(
            Arc::clone(&self.store) as Arc<dyn factory_core::intake::ScheduleStore>,
            Arc::clone(&self.clock) as Arc<dyn factory_core::ports::Clock>,
        );
        let cancel_sched = self.cancel.clone();
        let changes = self.event_bus.subscribe();
        loops.spawn(async move {
            scheduler.run_until_cancelled(changes, cancel_sched).await;
        });
        loops
    }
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
    let HttpRouter {
        router,
        forge,
        forge_issues,
        public_base_url,
    } = build_http_router(
        opts,
        Arc::clone(&store),
        Arc::clone(&event_bus) as Arc<dyn EventBus>,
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
        event_bus,
        clock,
        forge,
        forge_issues,
        public_base_url,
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
    let mut bg_loops = srv.spawn_background_loops();
    let metrics_server = srv.metrics.start(srv.store, srv.clock)?;
    info!(%bind, "starting factory control-plane HTTP API & Web UI server");
    let drain_timeout = srv.drain_timeout;
    let mut served_fut = Box::pin(serve_with_graceful_shutdown(
        srv.listener,
        srv.router,
        srv.draining,
        drain_timeout,
        srv.cancel.clone(),
    ));
    let mut bg_loop_failed = false;
    let served = tokio::select! {
        served = &mut served_fut => served,
        res = bg_loops.join_next() => {
            // A background loop ending while we are still serving is a fatal
            // fault: schedules/status/dispatch would silently stop while
            // /readyz stays green. Cancel (flips readiness, drains HTTP)
            // and exit non-zero so the supervisor restarts the process.
            if !srv.cancel.is_cancelled() {
                bg_loop_failed = true;
                match res {
                    Some(Err(err)) => error!(error = %err, "control-plane background loop panicked; shutting down"),
                    Some(Ok(())) => error!("control-plane background loop exited unexpectedly; shutting down"),
                    None => {}
                }
                srv.cancel.cancel();
            }
            served_fut.await
        }
    };
    srv.cancel.cancel();
    // Bounded join: background loops check cancellation between items, but
    // shutdown must never wait forever for one stuck loop.
    let join_res = tokio::time::timeout(drain_timeout, async {
        while let Some(res) = bg_loops.join_next().await {
            if let Err(err) = res {
                error!(error = %err, "control-plane background loop panicked");
            }
        }
    })
    .await;
    if join_res.is_err() {
        error!(
            ?drain_timeout,
            "control-plane background loops did not stop within the drain deadline"
        );
    }
    metrics_server.shutdown().await;
    if bg_loop_failed {
        anyhow::bail!(
            "control-plane background loop exited unexpectedly; shutting down for supervisor restart"
        );
    }
    served.context("control-plane HTTP server exited with error")
}

#[cfg(test)]
mod tests {
    use factory_core::identity::{NewSession, SessionKind};
    use factory_core::identity_memory::InMemoryIdentityStore;
    use factory_core::ids::Sha256Hex;

    use super::*;

    #[tokio::test]
    async fn insert_local_user_if_absent_only_inserts_once() {
        let store = InMemoryIdentityStore::new();
        let now = Utc::now();
        assert!(
            store
                .insert_local_user_if_absent("admin", "hash-one", now)
                .await
                .unwrap()
        );
        assert!(
            !store
                .insert_local_user_if_absent("admin", "hash-two", now)
                .await
                .unwrap()
        );
        assert_eq!(
            store.local_password_hash("admin").await.unwrap().as_deref(),
            Some("hash-one")
        );
    }

    #[tokio::test]
    async fn restart_keeps_sessions_unless_the_password_changed() {
        let store = InMemoryIdentityStore::new();
        let now = Utc::now();
        let original = SecretString::from("correct horse battery");
        assert!(
            apply_local_password(&store, "admin", &original, now)
                .await
                .unwrap()
        );
        let user = store
            .sync_login(
                "local",
                &factory_core::identity::ExternalIdentity {
                    subject: "admin".to_owned(),
                    login: "admin".to_owned(),
                    email: None,
                },
                &[],
                now,
            )
            .await
            .unwrap();
        let token = Sha256Hex::digest_bytes(b"session");
        store
            .create_session(&NewSession {
                token_sha256: token.clone(),
                user_id: user.user_id,
                tenant_id: user.personal_tenant_id,
                kind: SessionKind::Browser,
                expires_at: now + chrono::Duration::hours(12),
                created_at: now,
            })
            .await
            .unwrap();

        for (password, survives) in [
            (original, true),
            (SecretString::from("another long password"), false),
        ] {
            let changed = apply_local_password(&store, "admin", &password, now)
                .await
                .unwrap();
            assert_eq!(changed, !survives);
            let session = store.resolve_session(&token, now).await.unwrap();
            assert_eq!(session.is_some(), survives);
        }
    }
}
