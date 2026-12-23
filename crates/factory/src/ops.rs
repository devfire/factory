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
use factory_core::identity::{IdentityStore, TenantRole};
use factory_core::ids::WorkerId;
use factory_core::llm_crypto::SecretDecryptionRing;
use factory_core::llm_provider::CredentialSource;
use factory_core::ports::SystemClock;
use factory_core::worker::{Worker, WorkerConfig};
use factory_harness::{BubblewrapConfig, BubblewrapRunner, HttpForgeBroker, ProviderConfig};
use factory_store_pg::{PgEventBus, PgStore};
use secrecy::{ExposeSecret, SecretString};
use sqlx::Executor;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::{ServeArgs, WorkerArgs};

struct PgStoreReadiness(Arc<PgStore>);

#[async_trait]
impl ReadinessCheck for PgStoreReadiness {
    async fn check_ready(&self) -> Result<(), StoreError> {
        self.0.ping().await
    }
}

async fn connect_pg_store(database_url: &SecretString, auto_migrate: bool) -> Result<Arc<PgStore>> {
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(10))
        .idle_timeout(Duration::from_secs(600))
        .max_lifetime(Duration::from_secs(1800))
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                conn.execute(
                    "SET statement_timeout = '30s'; SET lock_timeout = '10s'; SET idle_in_transaction_session_timeout = '30s'",
                )
                .await?;
                Ok(())
            })
        })
        .connect(database_url.expose_secret())
        .await
        .context("failed to connect to PostgreSQL")?;
    let store = PgStore::new(pool);
    if auto_migrate {
        // Default migrates on startup: sqlx serializes concurrent migrators
        // with an advisory lock, and serving against a stale schema fails at
        // row-decode time. Pass --skip-migrations for DDL-less runtime roles.
        store.migrate().await.context("migration failed")?;
    }
    Ok(Arc::new(store))
}

/// `factory tenant grant` — offline break-glass grant (DB-only, no HTTP).
pub(crate) async fn run_tenant_grant(
    database_url: &SecretString,
    tenant_ref: &str,
    github_user_id: &str,
    role: &str,
) -> Result<()> {
    let role = TenantRole::parse(role.trim().to_ascii_lowercase().as_str())
        .with_context(|| format!("invalid role `{role}` (expected owner, admin, or member)"))?;
    let subject = github_user_id.trim();
    if subject.is_empty() || !subject.bytes().all(|b| b.is_ascii_digit()) {
        anyhow::bail!(
            "--github-user-id must be a numeric GitHub user id (logins are mutable and cannot be granted)"
        );
    }
    let store = connect_pg_store(database_url, true).await?;
    let user_id = store
        .grant_tenant_access(
            tenant_ref,
            "github",
            subject,
            role,
            factory_core::ports::Clock::now(&SystemClock),
        )
        .await
        .context("tenant grant failed")?;
    println!(
        "Granted {role:?} on tenant `{tenant_ref}` to GitHub user {subject} (user_id {user_id})"
    );
    Ok(())
}

pub(crate) async fn run_migrate(database_url: &SecretString) -> Result<()> {
    connect_pg_store(database_url, true).await?;
    info!("migrations applied successfully");
    Ok(())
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
    // Fail fast on malformed MCP operator config (serve side): the
    // private allowlist gates OAuth discovery/connect egress and the
    // OAuth client registry supplies confidential clients at the
    // dedicated `https://<factory>/auth/mcp/callback` exchange (separate
    // from FACTORY_GITHUB_CLIENT_* identity login; secrets are process
    // memory only, never persisted). Worker validates its own copies.
    if let Some(allowlist) = &opts.mcp_private_allowlist {
        factory_core::egress::parse_egress_allowlist(allowlist)
            .context("invalid FACTORY_MCP_PRIVATE_ALLOWLIST")?;
    }
    if let Some(clients) = &opts.mcp_oauth_clients {
        factory_core::mcp_oauth::OperatorOAuthClientRegistry::parse(clients.expose_secret())
            .context("invalid FACTORY_MCP_OAUTH_CLIENTS")?;
        info!(
            "MCP operator OAuth clients configured: register the dedicated MCP OAuth App callback https://<factory>/auth/mcp/callback (separate from the GitHub identity-login app)"
        );
    }
    let state = ApiState {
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
    // /metrics is unauthenticated, so it is only served on a loopback bind.
    let metrics_handle = if opts.bind.ip().is_loopback() {
        Some(
            factory_web::install_prometheus_recorder()
                .context("failed to install Prometheus metrics recorder")?,
        )
    } else {
        warn!(bind = %opts.bind, "/metrics disabled on non-loopback bind; scrape via a loopback-only endpoint or place it behind auth");
        None
    };
    Ok(factory_web::mount_web_and_metrics_with_mcp_oauth(
        build_router(state.clone()),
        state,
        event_bus,
        metrics_handle,
        cancel,
        Some(store),
    ))
}

struct LlmProviderSetup {
    ring: Option<Arc<SecretDecryptionRing>>,
    federated_source: Option<Arc<dyn CredentialSource>>,
    proxy_providers: Vec<ProviderConfig>,
}

fn configure_llm_providers(opts: &WorkerArgs, dev_loopback: bool) -> Result<LlmProviderSetup> {
    // Fail fast on a malformed ring. An unset ring resolves no
    // stored-secret connections (fail closed per task, issue #52 Phase 2).
    let ring = opts
        .secret_decryption_keys
        .as_ref()
        .map(|ring| {
            SecretDecryptionRing::parse_ring(ring.expose_secret())
                .context("invalid FACTORY_SECRET_DECRYPTION_KEYS")
        })
        .transpose()?
        .map(Arc::new);

    // Bedrock federation (issue #52 Phase 3): the deployment AWS
    // identity allowed to AssumeRole tenant roles. Unset => federated
    // connections fail closed per task (no stored secret to decrypt).
    let federated_source = sts_caller_from_env()?
        .map(|(caller, region)| {
            info!(
                region = %region,
                "STS AssumeRole federation enabled for tenant Bedrock connections"
            );
            factory_harness::BedrockFederatedSource::new(caller, region)
                .context("invalid STS client configuration")
                .map(|source| Arc::new(source) as Arc<dyn CredentialSource>)
        })
        .transpose()?;

    // Deployment-global env LLM keys (issue #52 Phase 2): only loaded
    // behind the explicit single-trusted-tenant opt-in (or loopback `dev`).
    let llm_trusted_env = std::env::var("FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED").ok();
    let proxy_providers = if resolve_global_llm_trusted(llm_trusted_env.as_deref(), dev_loopback) {
        if dev_loopback && llm_trusted_env.is_none() {
            warn!(
                "factory dev (loopback): trusting worker-environment LLM provider keys by \
                 default — set FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=false to disable. Keys are \
                 usable by any admitted tenant; only safe for single-operator local dev"
            );
        } else {
            warn!(
                "FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=true: worker-environment LLM provider keys \
                 enabled for all tenants — only safe for single-trusted-tenant deployments"
            );
        }
        let env_configs = ProviderConfig::from_env();
        if env_configs.is_empty() {
            warn!(
                "FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=true but no provider key found in the \
                 worker environment (OPENROUTER_API_KEY, ANTHROPIC_API_KEY, OPENAI_API_KEY, \
                 GEMINI_API_KEY); omp_yolo tasks will fail closed"
            );
        }
        env_configs
    } else {
        info!(
            "global LLM env providers disabled (fail-closed): set \
             FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=true only for single-trusted-tenant deployments \
             (loopback `factory dev` trusts worker-env keys by default)"
        );
        Vec::new()
    };

    if proxy_providers.is_empty() && ring.is_none() && federated_source.is_none() {
        warn!(
            "no LLM credential source configured for this worker: omp_yolo tasks will fail \
             with 'no LLM providers are bound for this task'. Either bind a tenant LLM \
             provider connection (worker needs FACTORY_SECRET_DECRYPTION_KEYS) or, for \
             single-trusted-tenant local runs, restart with \
             FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=true and e.g. OPENROUTER_API_KEY in this \
             worker/dev process's environment (not only in the `factory run` client shell)"
        );
    }

    Ok(LlmProviderSetup {
        ring,
        federated_source,
        proxy_providers,
    })
}

fn configure_forge_broker() -> Result<Option<Arc<HttpForgeBroker>>> {
    // Brokered forge access (issue #11): worker-only env tokens; only
    // constructed when explicitly trusted (single-trusted-tenant mode).
    if global_forge_tokens_trusted() {
        warn!(
            "FACTORY_GLOBAL_FORGE_TOKENS_TRUSTED=true: worker-wide global forge tokens enabled — \
             any tenant's run can use them; only safe for single-trusted-tenant deployments"
        );
        HttpForgeBroker::from_env()
            .context("invalid forge configuration")
            .map(|opt| opt.map(Arc::new))
    } else {
        info!(
            "global forge broker disabled (fail-closed): set \
             FACTORY_GLOBAL_FORGE_TOKENS_TRUSTED=true only for single-trusted-tenant deployments"
        );
        Ok(None)
    }
}

fn build_worker(
    opts: WorkerArgs,
    store: Arc<PgStore>,
    clock: Arc<SystemClock>,
    dev_loopback: bool,
) -> Result<(Worker, WorkerId)> {
    let wid_raw = opts
        .worker_id
        .clone()
        .unwrap_or_else(|| format!("worker-{}", Uuid::new_v4()));
    let wid = WorkerId::parse(&wid_raw).context("invalid worker_id")?;
    let llm = configure_llm_providers(&opts, dev_loopback)?;

    let mut bwrap_cfg = BubblewrapConfig {
        bwrap_bin: opts.bwrap_bin,
        proxy_providers: Some(llm.proxy_providers),
        forge: configure_forge_broker()?,
        ..BubblewrapConfig::default()
    };
    if let Some(omp) = opts.omp_bin {
        bwrap_cfg.omp_bin = omp;
    }
    if let Some(bridge) = opts.bridge_bin {
        bwrap_cfg.bridge_bin = bridge;
    }
    if let Some(toolchain_dir) = opts.toolchain_dir {
        bwrap_cfg.toolchain_dir = Some(toolchain_dir);
    }
    if let Some(allowlist) = &opts.egress_allowlist {
        bwrap_cfg.egress_allowlist = factory_harness::parse_egress_allowlist(allowlist)
            .context("invalid FACTORY_EGRESS_ALLOWLIST")?;
    }
    // MCP private-network opt-in + operator OAuth clients (worker side):
    // the egress policy is shared by the sandbox credential proxy and
    // the OAuth token refresher so both resolve private hosts identically.
    let mcp_private_allowlist = opts
        .mcp_private_allowlist
        .as_deref()
        .map(factory_core::egress::parse_egress_allowlist)
        .transpose()
        .context("invalid FACTORY_MCP_PRIVATE_ALLOWLIST")?
        .unwrap_or_default();
    bwrap_cfg.mcp_private_allowlist.clone_from(&mcp_private_allowlist);
    let mcp_policy = factory_core::egress::EgressNetworkPolicy::new(mcp_private_allowlist);
    let mcp_operator_clients = Arc::new(
        opts.mcp_oauth_clients
            .as_ref()
            .map(|clients| {
                factory_core::mcp_oauth::OperatorOAuthClientRegistry::parse(
                    clients.expose_secret(),
                )
                .context("invalid FACTORY_MCP_OAUTH_CLIENTS")
            })
            .transpose()?
            .unwrap_or_else(factory_core::mcp_oauth::OperatorOAuthClientRegistry::empty),
    );
    let mcp_refresher: Arc<dyn factory_core::mcp_oauth::McpTokenRefresher> =
        Arc::new(factory_api::mcp_oauth_client::HttpMcpTokenRefresher::new(
            factory_api::mcp_oauth_client::McpOAuthHttpClient::new(mcp_policy)
                .context("invalid MCP OAuth HTTP client configuration")?,
        ));
    bwrap_cfg.proxy_grant_limits = factory_harness::GrantLimits {
        max_requests: opts.proxy_max_requests.get(),
        max_concurrent: opts.proxy_max_concurrent.get(),
        ..factory_harness::GrantLimits::default()
    };

    let mut wcfg = WorkerConfig::default_for(wid.clone());
    wcfg.max_concurrent_tasks = opts.concurrency;
    wcfg.drain_timeout = Duration::from_secs(opts.worker_drain_timeout_secs.get());

    let mut worker = Worker::new(
        wcfg,
        store.clone(),
        store.clone(),
        Arc::new(BubblewrapRunner::new(bwrap_cfg)),
        clock,
    );
    // Always wire LLM execution deps (issue #83): skipping this when no
    // ring/federated source is configured caused `task_exec` to skip
    // tenant credential resolution entirely, silently billing
    // deployment-global env keys even for pinned tasks. With deps
    // wired, a missing source leg fails closed per connection shape
    // (`CompositeCredentialSource`) and pinned tasks fail in
    // `llm_credentials::plan`.
    worker = worker.with_llm_execution(store.clone(), llm.ring.clone(), llm.federated_source);
    // MCP execution uses the same HPKE decryption ring as LLM providers:
    // never retire a key_id from FACTORY_SECRET_DECRYPTION_KEYS while a
    // mcp_servers row still references it (relogin under the new
    // serve public key first).
    worker = worker.with_mcp_execution(
        store.clone(),
        llm.ring,
        Some(mcp_refresher),
        mcp_operator_clients,
    );
    worker = worker.with_skill_store(store);
    Ok((worker, wid))
}

/// Deployment AWS caller credentials for Bedrock STS federation
/// (`FACTORY_AWS_ACCESS_KEY_ID` / `_SECRET_ACCESS_KEY` [/ `_SESSION_TOKEN`],
/// region `FACTORY_AWS_REGION`, default `us-east-1`). Partial
/// configuration is a hard error, never a silent half-identity.
fn sts_caller_from_env() -> anyhow::Result<
    Option<(
        factory_core::llm_bedrock::AwsCallerCredentials,
        factory_core::llm_bedrock::AwsRegion,
    )>,
> {
    let id = std::env::var("FACTORY_AWS_ACCESS_KEY_ID").ok();
    let secret = std::env::var("FACTORY_AWS_SECRET_ACCESS_KEY").ok();
    let token = std::env::var("FACTORY_AWS_SESSION_TOKEN").ok();
    match (id, secret) {
        (Some(id), Some(secret)) if !id.trim().is_empty() && !secret.trim().is_empty() => {
            let region = factory_core::llm_bedrock::AwsRegion::parse(
                std::env::var("FACTORY_AWS_REGION")
                    .ok()
                    .filter(|r| !r.trim().is_empty())
                    .unwrap_or_else(|| "us-east-1".to_owned())
                    .as_str(),
            )
            .context("FACTORY_AWS_REGION is malformed")?;
            Ok(Some((
                factory_core::llm_bedrock::AwsCallerCredentials::new(id, secret, token),
                region,
            )))
        }
        (None, None) if token.is_none() => Ok(None),
        _ => anyhow::bail!(
            "FACTORY_AWS_ACCESS_KEY_ID and FACTORY_AWS_SECRET_ACCESS_KEY must be set together \
             (FACTORY_AWS_SESSION_TOKEN alone is not a caller identity)"
        ),
    }
}

/// Whether deployment-global env LLM provider keys are trusted for this
/// worker. An explicit `FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED` value always
/// wins (parsed strictly: only `true`, case-insensitive); unset defaults
/// to trusted only in loopback `factory dev`, fail-closed elsewhere.
fn resolve_global_llm_trusted(env_value: Option<&str>, dev_loopback: bool) -> bool {
    match env_value {
        Some(value) => parse_global_forge_trusted(Some(value)),
        None => dev_loopback,
    }
}

/// Whether deployment-global forge tokens are explicitly trusted.
fn global_forge_tokens_trusted() -> bool {
    parse_global_forge_trusted(
        std::env::var("FACTORY_GLOBAL_FORGE_TOKENS_TRUSTED")
            .ok()
            .as_deref(),
    )
}

fn parse_global_forge_trusted(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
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

struct PreparedHttpServer {
    store: Arc<PgStore>,
    clock: Arc<SystemClock>,
    draining: Arc<AtomicBool>,
    drain_timeout: Duration,
    cancel: CancellationToken,
    router: axum::Router,
    listener: TcpListener,
}

async fn prepare_http_server(
    database_url: &SecretString,
    auto_migrate: bool,
    opts: &ServeArgs,
) -> Result<PreparedHttpServer> {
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
    })
}

pub(crate) async fn run_serve(
    database_url: &SecretString,
    auto_migrate: bool,
    opts: ServeArgs,
) -> Result<()> {
    let srv = prepare_http_server(database_url, auto_migrate, &opts).await?;
    info!(bind = %opts.bind, "starting factory control-plane HTTP API & Web UI server");
    serve_with_graceful_shutdown(
        srv.listener,
        srv.router,
        srv.draining,
        srv.drain_timeout,
        srv.cancel,
    )
    .await
    .context("control-plane HTTP server exited with error")
}

pub(crate) async fn run_dev(
    database_url: &SecretString,
    auto_migrate: bool,
    serve_opts: ServeArgs,
    worker_opts: WorkerArgs,
) -> Result<()> {
    let srv = prepare_http_server(database_url, auto_migrate, &serve_opts).await?;
    let worker_drain_timeout = Duration::from_secs(worker_opts.worker_drain_timeout_secs.get());
    let dev_loopback = serve_opts.bind.ip().is_loopback();
    let (worker, wid) = build_worker(worker_opts, srv.store, srv.clock, dev_loopback)?;

    info!(bind = %serve_opts.bind, worker_id = %wid, "starting factory dev (API + Web UI + worker)");

    let srv_cancel = srv.cancel.clone();
    let srv_fut = async move {
        let res = serve_with_graceful_shutdown(
            srv.listener,
            srv.router,
            srv.draining,
            srv.drain_timeout,
            srv_cancel.clone(),
        )
        .await;
        srv_cancel.cancel();
        res.context("HTTP server exited with error")
    };
    let wrk_cancel = srv.cancel.clone();
    let wrk_fut = async move {
        let mut run_fut = Box::pin(worker.run_until_cancelled(wrk_cancel.clone()));
        let res = tokio::select! {
            r = &mut run_fut => r.context("worker loop failed"),
            // The worker bounds its own drain (cancelling + requeueing
            // in-flight tasks at the deadline); this outer bound only
            // guards against the worker itself hanging.
            () = wrk_cancel.cancelled() => tokio::time::timeout(
                worker_drain_timeout + Duration::from_secs(10),
                run_fut,
            )
                .await
                .context("worker drain deadline expired")?
                .context("worker loop failed during drain"),
        };
        wrk_cancel.cancel();
        res
    };

    let (srv_res, wrk_res) = tokio::join!(srv_fut, wrk_fut);
    srv_res?;
    wrk_res?;
    info!("factory dev drained cleanly");
    Ok(())
}

pub(crate) async fn run_worker(
    database_url: &SecretString,
    auto_migrate: bool,
    opts: WorkerArgs,
) -> Result<()> {
    let store = connect_pg_store(database_url, auto_migrate).await?;
    let drain_timeout = Duration::from_secs(opts.worker_drain_timeout_secs.get());
    let (worker, wid) = build_worker(opts, store, Arc::new(SystemClock), false)?;
    let cancel = CancellationToken::new();
    spawn_shutdown_signal_listener(cancel.clone());

    info!(worker_id = %wid, "starting factory worker");
    let mut run_fut = Box::pin(worker.run_until_cancelled(cancel.clone()));
    let res = tokio::select! {
        r = &mut run_fut => r.context("worker loop failed"),
        () = cancel.cancelled() => tokio::time::timeout(
            drain_timeout + Duration::from_secs(10),
            run_fut,
        )
        .await
        .context("worker drain deadline expired")?
        .context("worker loop failed during drain"),
    };
    res?;
    info!("worker drained cleanly");
    Ok(())
}

fn spawn_shutdown_signal_listener(cancel: CancellationToken) {
    tokio::spawn(async move {
        let ctrl_c = async {
            if let Err(err) = tokio::signal::ctrl_c().await {
                warn!(error = %err, "failed to install Ctrl-C signal handler");
                std::future::pending::<()>().await;
            }
        };

        #[cfg(unix)]
        let terminate = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut sigterm) => {
                    let _ = sigterm.recv().await;
                }
                Err(err) => {
                    warn!(error = %err, "failed to install SIGTERM signal handler");
                    std::future::pending::<()>().await;
                }
            }
        };

        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            () = ctrl_c => {},
            () = terminate => {},
        }
        info!("shutdown signal received");
        cancel.cancel();
    });
}

#[cfg(test)]
mod tests {
    use super::{parse_global_forge_trusted, resolve_global_llm_trusted};

    #[test]
    fn global_forge_trusted_requires_explicit_true() {
        assert!(!parse_global_forge_trusted(None));
        assert!(!parse_global_forge_trusted(Some("")));
        assert!(!parse_global_forge_trusted(Some("false")));
        assert!(!parse_global_forge_trusted(Some("1")));
        assert!(!parse_global_forge_trusted(Some("yes")));
        assert!(parse_global_forge_trusted(Some("true")));
        assert!(parse_global_forge_trusted(Some(" TRUE ")));
    }

    #[test]
    fn global_llm_trusted_defaults_only_for_loopback_dev() {
        // Unset: loopback dev trusts env keys, standalone worker does not.
        assert!(resolve_global_llm_trusted(None, true));
        assert!(!resolve_global_llm_trusted(None, false));
        // Explicit values always win, in both modes.
        assert!(!resolve_global_llm_trusted(Some("false"), true));
        assert!(!resolve_global_llm_trusted(Some(""), true));
        assert!(resolve_global_llm_trusted(Some("true"), false));
        assert!(resolve_global_llm_trusted(Some(" TRUE "), true));
    }
}
