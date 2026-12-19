use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use factory_api::auth::LoginAllowlist;
use factory_api::github::GithubProvider;
use factory_api::{
    ApiConfig, ApiState, ReadinessCheck, build_router, serve_with_graceful_shutdown,
};
use factory_core::error::StoreError;
use factory_core::identity::{IdentityStore, TenantRole};
use factory_core::ids::WorkerId;
use factory_core::ports::SystemClock;
use factory_core::worker::{Worker, WorkerConfig};
use factory_harness::{BubblewrapConfig, BubblewrapRunner};
use factory_store_pg::PgStore;
use secrecy::SecretString;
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

async fn connect_pg_store(database_url: &str, auto_migrate: bool) -> Result<Arc<PgStore>> {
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
        .connect(database_url)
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
    database_url: &str,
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

pub(crate) async fn run_migrate(database_url: &str) -> Result<()> {
    connect_pg_store(database_url, true).await?;
    info!("migrations applied successfully");
    Ok(())
}

fn build_http_router(
    opts: &ServeArgs,
    store: Arc<PgStore>,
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
        .filter(|s| !s.trim().is_empty())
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
    if opts.max_concurrency == 0 {
        anyhow::bail!("--max-concurrency must be >= 1");
    }
    if opts.drain_timeout_secs == 0 {
        anyhow::bail!("--drain-timeout-secs must be >= 1");
    }

    let config = ApiConfig {
        allow_local_repos: opts.allow_local_repos,
        max_concurrency: opts.max_concurrency,
        drain_timeout: Duration::from_secs(opts.drain_timeout_secs),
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
                factory_api::llm_openrouter::OpenRouterEnrollment::new(),
            ))
            .register(Arc::new(
                factory_core::llm_bedrock::BedrockEnrollment,
            )),
    );
    let state = ApiState {
        run_store: store.clone(),
        artifact_store: store.clone(),
        identity_store: store.clone(),
        llm_provider_store: store.clone(),
        llm_enrollments,
        secret_sealer,
        identity_provider: Arc::new(GithubProvider::new(
            github_client_id,
            SecretString::from(github_client_secret),
        )),
        allowlist,
        workflow_store: store.clone(),
        clock,
        readiness: Arc::new(PgStoreReadiness(store)),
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
    Ok(factory_web::mount_web_and_metrics(
        build_router(state.clone()),
        state,
        metrics_handle,
        cancel,
    ))
}

fn build_worker(
    opts: WorkerArgs,
    store: Arc<PgStore>,
    clock: Arc<SystemClock>,
    // True only for `factory dev` bound to loopback: local single-operator
    // mode trusts worker-env LLM keys by default (below), so the local
    // flow is just `OPENROUTER_API_KEY=… factory dev`. Standalone
    // `factory worker` never inherits this.
    dev_loopback: bool,
) -> Result<(Worker, WorkerId)> {
    let wid_raw = opts
        .worker_id
        .unwrap_or_else(|| format!("worker-{}", Uuid::new_v4()));
    let wid = WorkerId::parse(&wid_raw).context("invalid worker_id")?;
    let max_concurrent_tasks =
        NonZeroUsize::new(opts.concurrency).context("concurrency must be >= 1")?;

    // Fail fast on a malformed ring. An unset ring resolves no
    // stored-secret connections (fail closed per task, issue #52 Phase 2).
    let llm_ring = opts
        .secret_decryption_keys
        .as_deref()
        .map(|ring| {
            factory_core::llm_crypto::SecretDecryptionRing::parse_ring(ring)
                .context("invalid FACTORY_SECRET_DECRYPTION_KEYS")
        })
        .transpose()?;
    let llm_ring = llm_ring.map(Arc::new);

    // Bedrock federation (issue #52 Phase 3): the deployment AWS
    // identity allowed to AssumeRole tenant roles. Unset => federated
    // connections fail closed per task (no stored secret to decrypt).
    let federated_source: Option<
        Arc<dyn factory_core::llm_provider::CredentialSource>,
    > = sts_caller_from_env()?.map(|(caller, region)| {
        info!(
            region = %region,
            "STS AssumeRole federation enabled for tenant Bedrock connections"
        );
        Arc::new(factory_harness::BedrockFederatedSource::new(caller, region))
            as Arc<dyn factory_core::llm_provider::CredentialSource>
    });

    let mut bwrap_cfg = BubblewrapConfig {
        bwrap_bin: opts.bwrap_bin,
        ..BubblewrapConfig::default()
    };
    // Deployment-global env LLM keys (issue #52 Phase 2): the operator's
    // keys, usable by any tenant's run, so they load only behind the
    // explicit single-trusted-tenant opt-in — mirroring the forge gate
    // below. Tenant-bound connections always take priority per task;
    // env globals only fill providers the tenant did not bind.
    let llm_trusted_env = std::env::var("FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED").ok();
    let global_trusted = resolve_global_llm_trusted(llm_trusted_env.as_deref(), dev_loopback);
    bwrap_cfg.proxy_providers = if global_trusted {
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
        let env_configs = factory_harness::ProviderConfig::from_env();
        if env_configs.is_empty() {
            warn!(
                "FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=true but no provider key found in the \
                 worker environment (OPENROUTER_API_KEY, ANTHROPIC_API_KEY, OPENAI_API_KEY, \
                 GEMINI_API_KEY); omp_yolo tasks will fail closed"
            );
        }
        Some(env_configs)
    } else {
        info!(
            "global LLM env providers disabled (fail-closed): set \
             FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=true only for single-trusted-tenant deployments \
             (loopback `factory dev` trusts worker-env keys by default)"
        );
        Some(Vec::new())
    };
    // Fail loud at startup, not per-task, when neither credential source
    // can ever resolve: tenant-bound connections need the decryption
    // ring (or Bedrock federation) below; env globals need the opt-in
    // above plus a key in this process's environment.
    let has_env_llm = bwrap_cfg
        .proxy_providers
        .as_ref()
        .is_some_and(|configs| !configs.is_empty());
    let has_tenant_llm = llm_ring.is_some() || federated_source.is_some();
    if !has_env_llm && !has_tenant_llm {
        warn!(
            "no LLM credential source configured for this worker: omp_yolo tasks will fail \
             with 'no LLM providers are bound for this task'. Either bind a tenant LLM \
             provider connection (worker needs FACTORY_SECRET_DECRYPTION_KEYS) or, for \
             single-trusted-tenant local runs, restart with \
             FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=true and e.g. OPENROUTER_API_KEY in this \
             worker/dev process's environment (not only in the `factory run` client shell)"
        );
    }
    // Brokered forge access (issue #11): worker-only env tokens; serve
    // never constructs this. Phase-2 gate: one worker-wide token per
    // host would let any tenant's run push/open PRs against any repo,
    // so the global broker is constructed only when the deployment
    // explicitly trusts it (single-trusted-tenant mode). Otherwise no
    // broker exists and forge states fail closed; per-tenant forge
    // credentials are a follow-up.
    bwrap_cfg.forge = if global_forge_tokens_trusted() {
        warn!(
            "FACTORY_GLOBAL_FORGE_TOKENS_TRUSTED=true: worker-wide global forge tokens enabled — \
             any tenant's run can use them; only safe for single-trusted-tenant deployments"
        );
        factory_harness::HttpForgeBroker::from_env()
            .context("invalid forge configuration")?
            .map(Arc::new)
    } else {
        info!(
            "global forge broker disabled (fail-closed): set \
             FACTORY_GLOBAL_FORGE_TOKENS_TRUSTED=true only for single-trusted-tenant deployments"
        );
        None
    };
    if let Some(omp) = opts.omp_bin {
        bwrap_cfg.omp_bin = omp;
    }
    if let Some(bridge) = opts.bridge_bin {
        bwrap_cfg.bridge_bin = bridge;
    }
    if let Some(allowlist) = &opts.egress_allowlist {
        bwrap_cfg.egress_allowlist = factory_harness::parse_egress_allowlist(allowlist)
            .context("invalid FACTORY_EGRESS_ALLOWLIST")?;
    }
    if opts.proxy_max_requests == 0 {
        anyhow::bail!("--proxy-max-requests must be >= 1");
    }
    if opts.proxy_max_concurrent == 0 {
        anyhow::bail!("--proxy-max-concurrent must be >= 1");
    }
    bwrap_cfg.proxy_grant_limits = factory_harness::GrantLimits {
        max_requests: opts.proxy_max_requests,
        max_concurrent: opts.proxy_max_concurrent,
        ..factory_harness::GrantLimits::default()
    };
    let mut wcfg = WorkerConfig::default_for(wid.clone());
    wcfg.max_concurrent_tasks = max_concurrent_tasks;
    if opts.worker_drain_timeout_secs == 0 {
        anyhow::bail!("--worker-drain-timeout-secs must be >= 1");
    }
    wcfg.drain_timeout = Duration::from_secs(opts.worker_drain_timeout_secs);

    let mut worker = Worker::new(
        wcfg,
        store.clone(),
        store.clone(),
        Arc::new(BubblewrapRunner::new(bwrap_cfg)),
        clock,
    );
    if llm_ring.is_some() || federated_source.is_some() {
        worker = worker.with_llm_execution(store, llm_ring, federated_source);
    }
    Ok((worker, wid))
}

/// Deployment AWS caller credentials for Bedrock STS federation
/// (`FACTORY_AWS_ACCESS_KEY_ID` / `_SECRET_ACCESS_KEY` [/ `_SESSION_TOKEN`],
/// region `FACTORY_AWS_REGION`, default `us-east-1`). Partial
/// configuration is a hard error, never a silent half-identity.
fn sts_caller_from_env() -> anyhow::Result<
    Option<(factory_core::llm_bedrock::AwsCallerCredentials, String)>,
> {
    let id = std::env::var("FACTORY_AWS_ACCESS_KEY_ID").ok();
    let secret = std::env::var("FACTORY_AWS_SECRET_ACCESS_KEY").ok();
    let token = std::env::var("FACTORY_AWS_SESSION_TOKEN").ok();
    match (id, secret) {
        (Some(id), Some(secret)) if !id.trim().is_empty() && !secret.trim().is_empty() => {
            let region = std::env::var("FACTORY_AWS_REGION")
                .ok()
                .filter(|r| !r.trim().is_empty())
                .unwrap_or_else(|| "us-east-1".to_owned());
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

pub(crate) async fn run_serve(
    database_url: &str,
    auto_migrate: bool,
    opts: ServeArgs,
) -> Result<()> {
    let store = connect_pg_store(database_url, auto_migrate).await?;
    warn_if_local_repos_multi_tenant(&store, opts.allow_local_repos).await;
    let draining = Arc::new(AtomicBool::new(false));
    let drain_timeout = Duration::from_secs(opts.drain_timeout_secs);
    let cancel = CancellationToken::new();

    let router = build_http_router(
        &opts,
        store,
        Arc::new(SystemClock),
        Arc::clone(&draining),
        cancel.clone(),
    )?;
    let listener = TcpListener::bind(opts.bind)
        .await
        .with_context(|| format!("failed to bind {}", opts.bind))?;
    spawn_shutdown_signal_listener(cancel.clone());

    info!(bind = %opts.bind, "starting factory control-plane HTTP API & Web UI server");
    serve_with_graceful_shutdown(listener, router, draining, drain_timeout, cancel)
        .await
        .context("control-plane HTTP server exited with error")
}

pub(crate) async fn run_dev(
    database_url: &str,
    auto_migrate: bool,
    serve_opts: ServeArgs,
    worker_opts: WorkerArgs,
) -> Result<()> {
    let store = connect_pg_store(database_url, auto_migrate).await?;
    warn_if_local_repos_multi_tenant(&store, serve_opts.allow_local_repos).await;
    let clock = Arc::new(SystemClock);
    let draining = Arc::new(AtomicBool::new(false));
    let drain_timeout = Duration::from_secs(serve_opts.drain_timeout_secs);
    let cancel = CancellationToken::new();

    let router = build_http_router(
        &serve_opts,
        Arc::clone(&store),
        Arc::clone(&clock),
        Arc::clone(&draining),
        cancel.clone(),
    )?;
    let worker_drain_timeout = Duration::from_secs(worker_opts.worker_drain_timeout_secs);
    let dev_loopback = serve_opts.bind.ip().is_loopback();
    let (worker, wid) = build_worker(worker_opts, store, clock, dev_loopback)?;
    let listener = TcpListener::bind(serve_opts.bind)
        .await
        .with_context(|| format!("failed to bind {}", serve_opts.bind))?;
    spawn_shutdown_signal_listener(cancel.clone());

    info!(bind = %serve_opts.bind, worker_id = %wid, "starting factory dev (API + Web UI + worker)");

    let srv_cancel = cancel.clone();
    let srv_fut = async move {
        let res = serve_with_graceful_shutdown(
            listener,
            router,
            draining,
            drain_timeout,
            srv_cancel.clone(),
        )
        .await;
        srv_cancel.cancel();
        res.context("HTTP server exited with error")
    };
    let wrk_cancel = cancel.clone();
    let wrk_fut = async move {
        let mut run_fut = Box::pin(worker.run_until_cancelled(wrk_cancel.clone()));
        let res = tokio::select! {
            r = &mut run_fut => r.context("worker loop failed"),
            // The worker bounds its own drain (cancelling + requeueing
            // in-flight tasks at the deadline); this outer bound only
            // guards against the worker itself hanging.
            () = wrk_cancel.cancelled() => tokio::time::timeout(
                worker_drain_timeout + Duration::from_secs(5),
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
    database_url: &str,
    auto_migrate: bool,
    opts: WorkerArgs,
) -> Result<()> {
    let store = connect_pg_store(database_url, auto_migrate).await?;
    let (worker, wid) = build_worker(opts, store, Arc::new(SystemClock), false)?;
    let cancel = CancellationToken::new();
    spawn_shutdown_signal_listener(cancel.clone());

    info!(worker_id = %wid, "starting factory worker");
    worker
        .run_until_cancelled(cancel)
        .await
        .context("worker loop failed")?;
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
