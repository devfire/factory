//! `factory worker`: task execution composition.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use factory_core::events::EventBus;
use factory_core::forge::ForgeTaskApi;
use factory_core::ids::WorkerId;
use factory_core::llm_crypto::SecretDecryptionRing;
use factory_core::llm_provider::CredentialSource;
use factory_core::mcp_oauth::McpOperatorConfig;
use factory_core::ports::SystemClock;
use factory_core::worker::{Worker, WorkerConfig};
use factory_harness::{
    BubblewrapConfig, BubblewrapRunner, GitHubApp, GitHubAppConfig, ProviderConfig,
};
use factory_store_pg::{PgEventBus, PgStore};
use secrecy::{ExposeSecret, SecretString};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

use super::trace_export::{TraceExport, TraceExportOptions};
use super::{McpOperatorArgs, WorkerArgs};
use super::{MetricsListener, connect_pg_store, spawn_shutdown_signal_listener, supervise};
use crate::sandbox_args::SandboxPolicy;

struct LlmProviderSetup {
    ring: Option<Arc<SecretDecryptionRing>>,
    federated_source: Option<Arc<dyn CredentialSource>>,
    proxy_providers: Vec<ProviderConfig>,
}

/// The keys that open tenant secrets; `None` when unset.
pub(super) fn decryption_ring(opts: &WorkerArgs) -> Result<Option<Arc<SecretDecryptionRing>>> {
    Ok(opts
        .secret_decryption_keys
        .as_ref()
        .map(|ring| {
            SecretDecryptionRing::parse_ring(ring.expose_secret())
                .context("invalid FACTORY_SECRET_DECRYPTION_KEYS")
        })
        .transpose()?
        .map(Arc::new))
}

fn configure_llm_providers(opts: &WorkerArgs, dev_loopback: bool) -> Result<LlmProviderSetup> {
    // Fail fast on a malformed ring. An unset ring resolves no
    // stored-secret connections (fail closed per task, issue #52 Phase 2).
    let ring = decryption_ring(opts)?;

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

/// The deployment's GitHub App (issue #145). Workers mint per-task,
/// single-repository tokens with it; no forge token is configured here.
pub(super) fn configure_github_app() -> Result<Option<Arc<GitHubApp>>> {
    let app = GitHubAppConfig::from_env()
        .context("invalid GitHub App configuration")?
        .map(|config| GitHubApp::new(config).context("invalid GitHub App configuration"))
        .transpose()?;
    if app.is_none() {
        info!(
            "no GitHub App configured (FACTORY_GITHUB_APP_*): runs on connected repositories \
             fail closed, and no run can use a forge credential"
        );
    }
    Ok(app.map(Arc::new))
}

pub(crate) fn parse_provider(kind: &str) -> Result<factory_harness::Provider, String> {
    factory_harness::Provider::from_kind_str(kind.trim())
        .ok_or_else(|| format!("unknown LLM provider {kind:?}"))
}

pub(super) fn build_worker(
    opts: WorkerArgs,
    mcp: &McpOperatorArgs,
    store: Arc<PgStore>,
    clock: Arc<SystemClock>,
    dev_loopback: bool,
    sandbox: SandboxPolicy,
    events: Arc<dyn EventBus>,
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
        forge: configure_github_app()?.map(|app| app as Arc<dyn ForgeTaskApi>),
        remote_guard: opts.git_remote.guard()?,
        provider_hosted_tools: opts.provider_hosted_tools,
        resource_limits: sandbox.limits,
        hardening: sandbox.hardening,
        ..BubblewrapConfig::default()
    };
    if let Some(omp) = opts.omp_bin {
        bwrap_cfg.omp_bin = omp;
    }
    if let Some(bridge) = opts.bridge_bin {
        bwrap_cfg.bridge_bin = bridge;
    }
    bwrap_cfg.mirror_dir = opts.git_mirror_dir.or_else(|| {
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache/factory/git-mirrors"))
    });
    if let Some(max) = opts.max_checkout_bytes {
        bwrap_cfg.max_checkout_bytes = max.get();
    }
    if let Some(max) = opts.max_mirror_total_bytes {
        bwrap_cfg.max_mirror_total_bytes = max.get();
    }
    if let Some(max) = opts.max_mirror_total_bytes_all_tenants {
        bwrap_cfg.max_mirror_total_bytes_all_tenants = max.get();
    }
    if let Some(secs) = opts.mirror_max_age_secs {
        bwrap_cfg.mirror_max_age = Duration::from_secs(secs.get());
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
    let McpOperatorConfig {
        egress_policy,
        oauth_clients: mcp_operator_clients,
    } = McpOperatorConfig::parse(
        mcp.mcp_private_allowlist.as_deref(),
        mcp.mcp_oauth_clients.as_ref(),
    )?;
    bwrap_cfg
        .mcp_private_allowlist
        .clone_from(&egress_policy.private_allowlist);
    let mcp_refresher: Arc<dyn factory_core::mcp_oauth::McpTokenRefresher> =
        Arc::new(factory_api::mcp_oauth_client::HttpMcpTokenRefresher::new(
            factory_api::mcp_oauth_client::McpOAuthHttpClient::new(egress_policy)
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
        events,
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
    worker = worker.with_repository_store(store.clone());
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
        Some(value) => parse_trusted_flag(Some(value)),
        None => dev_loopback,
    }
}

/// A trust opt-in: only `true`, case-insensitive.
fn parse_trusted_flag(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

pub(crate) async fn run_worker(
    database_url: &SecretString,
    auto_migrate: bool,
    opts: WorkerArgs,
    mcp: McpOperatorArgs,
) -> Result<()> {
    let sandbox = opts.sandbox.resolve(&opts.bwrap_bin).await?;
    // Before the store, so that nothing it records is lost.
    let metrics = MetricsListener::bind(
        opts.metrics.worker_metrics_bind,
        "--worker-metrics-bind / FACTORY_WORKER_METRICS_BIND",
    )
    .await?;
    let store = connect_pg_store(database_url, auto_migrate).await?;
    let metrics_server = metrics.start(store.clone(), Arc::new(SystemClock))?;
    let drain_timeout = Duration::from_secs(opts.worker_drain_timeout_secs.get());
    let cancel = CancellationToken::new();
    let events = PgEventBus::connect(store.pool().clone(), cancel.clone())
        .await
        .context("failed to start PostgreSQL event listener")?;
    let trace_export = TraceExport::start(
        &TraceExportOptions {
            private_allowlist: opts.otlp_private_allowlist.clone(),
            ca_cert: opts.otlp_ca_cert.clone(),
            secrets: decryption_ring(&opts)?,
        },
        store.clone(),
        events.clone(),
    )?;
    let listener_done = events.listener_done();
    let (worker, wid) = build_worker(
        opts,
        &mcp,
        store,
        Arc::new(SystemClock),
        false,
        sandbox,
        events,
    )?;
    spawn_shutdown_signal_listener(cancel.clone());

    info!(worker_id = %wid, "starting factory worker");
    let mut run_fut = Box::pin(worker.run_until_cancelled(cancel.clone()));
    let main_cancel = cancel.clone();
    let main = async move {
        tokio::select! {
            r = &mut run_fut => r.context("worker loop failed"),
            () = main_cancel.cancelled() => tokio::time::timeout(
                drain_timeout + Duration::from_secs(10),
                run_fut,
            )
            .await
            .context("worker drain deadline expired")?
            .context("worker loop failed during drain"),
        }
    };
    let mut no_loops: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    let (res, failed) = supervise(
        main,
        &mut no_loops,
        &cancel,
        &[listener_done, trace_export.done_token()],
    )
    .await;
    trace_export.stop().await;
    metrics_server.shutdown().await;
    res?;
    if failed {
        anyhow::bail!("background task exited unexpectedly; shutting down for supervisor restart");
    }
    info!("worker drained cleanly");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{parse_trusted_flag, resolve_global_llm_trusted};

    #[test]
    fn global_forge_trusted_requires_explicit_true() {
        assert!(!parse_trusted_flag(None));
        assert!(!parse_trusted_flag(Some("")));
        assert!(!parse_trusted_flag(Some("false")));
        assert!(!parse_trusted_flag(Some("1")));
        assert!(!parse_trusted_flag(Some("yes")));
        assert!(parse_trusted_flag(Some("true")));
        assert!(parse_trusted_flag(Some(" TRUE ")));
    }

    #[test]
    fn compose_stop_grace_period_exceeds_default_worker_drain() {
        // Docker SIGKILLs 10s after SIGTERM unless stop_grace_period is set;
        // the worker drain default is 30s, so the grace must exceed it.
        let compose = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docker-compose.yml"),
        )
        .expect("read docker-compose.yml");
        let grace_secs: u64 = compose
            .lines()
            .find_map(|line| {
                let value = line.trim().strip_prefix("stop_grace_period:")?;
                value.trim().strip_suffix('s')?.trim().parse().ok()
            })
            .expect("docker-compose.yml sets stop_grace_period");
        assert!(
            grace_secs > 30,
            "stop_grace_period must exceed the 30s worker drain"
        );
    }

    #[test]
    fn compose_passes_otlp_ca_cert_and_overridable_flags() {
        // The README documents FACTORY_OTLP_CA_CERT for the worker; Compose
        // must forward it (empty = unset). The two booleans default to true
        // but honor the shell/.env value instead of fixing it.
        let compose = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docker-compose.yml"),
        )
        .expect("read docker-compose.yml");
        assert!(
            compose.contains("FACTORY_OTLP_CA_CERT: \"${FACTORY_OTLP_CA_CERT:-}\""),
            "docker-compose.yml must pass FACTORY_OTLP_CA_CERT through"
        );
        assert!(
            compose.contains("FACTORY_LOCAL_LOGIN: \"${FACTORY_LOCAL_LOGIN:-true}\""),
            "docker-compose.yml must let FACTORY_LOCAL_LOGIN be overridden"
        );
        assert!(
            compose.contains(
                "FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED: \"${FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED:-true}\""
            ),
            "docker-compose.yml must let FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED be overridden"
        );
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
