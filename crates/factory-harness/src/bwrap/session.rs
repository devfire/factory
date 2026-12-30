use super::providers::{push_unique_secrets, resolve_provider_configs};
use super::runner::BubblewrapRunner;
use super::{SANDBOX_PROXY_PORT, cancellable, launch_err, ws_err};
use crate::proxy::{
    CredentialProxy, GrantUsageSnapshot, McpGrantConfig, Provider, ProviderConfig, TokenGuard,
    preflight_check_mcp_server, render_mcp_json, render_models_yml, render_omp_mcp_config_yml,
};
use factory_core::error::{HarnessError, HarnessErrorKind};
use factory_core::model::{CostUsd, HarnessCommand, HarnessRequest, NetworkAccess};
use factory_core::trace::TraceSink;
use futures_util::{StreamExt as _, TryStreamExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Upper bound on MCP servers preflighted at once.
const MCP_PREFLIGHT_CONCURRENCY: usize = 4;

pub(super) struct ProxySession {
    pub(super) token_guard: Option<TokenGuard>,
    pub(super) redaction_secrets: Vec<String>,
    pub(super) models_yml_path: Option<PathBuf>,
    pub(super) mcp_json_path: Option<PathBuf>,
    pub(super) mcp_config_yml_path: Option<PathBuf>,
    pub(super) proxy_socket_host_path: Option<PathBuf>,
    pub(super) scoped_providers: Vec<Provider>,
    /// `(provider, connection)` for every granted provider, bound at
    /// grant-mint time from the *same* resolved configs that mint the
    /// grant (issue #83): execution and billing always target the same
    /// connection. `None` = deployment-global env key (never debited).
    pub(super) scoped_connections: Vec<(Provider, Option<uuid::Uuid>)>,
}

impl BubblewrapRunner {
    pub(super) async fn setup_proxy_session(
        &self,
        req: &HarnessRequest,
        scratch_dir: &Path,
        deadline: Instant,
        cancel: &CancellationToken,
        trace: &TraceSink,
    ) -> Result<ProxySession, HarnessError> {
        let mut token_guard: Option<TokenGuard> = None;
        let mut redaction_secrets: Vec<String> = Vec::new();
        let mut models_yml_path: Option<PathBuf> = None;
        let mut mcp_json_path: Option<PathBuf> = None;
        let mut mcp_config_yml_path: Option<PathBuf> = None;
        let mut proxy_socket_host_path: Option<PathBuf> = None;
        let mut scoped_providers: Vec<Provider> = Vec::new();
        let mut scoped_connections: Vec<(Provider, Option<uuid::Uuid>)> = Vec::new();

        if self.config.llm_proxy_enabled && matches!(req.network_access, NetworkAccess::Enabled) {
            let proxy = self.credential_proxy().await?;
            let resolved = resolve_provider_configs(req, self.config.proxy_providers.as_deref())?;
            scoped_providers = resolved.scoped_providers;
            scoped_connections = resolved.scoped_connections;
            let grant_providers: Vec<Provider> =
                resolved.grant_configs.iter().map(|c| c.provider).collect();

            if grant_providers.is_empty()
                && self.config.egress_allowlist.is_empty()
                && req.mcp_servers.is_empty()
            {
                tracing::warn!(
                    "network-enabled task has no proxy providers or egress allowlist; sandbox will have no outbound network"
                );
            } else {
                if matches!(req.command, HarnessCommand::OmpYolo { .. })
                    && grant_providers.is_empty()
                {
                    tracing::warn!(
                        "no LLM provider keys in worker environment; sandboxed omp runs without credentials"
                    );
                }
                // MCP grant configs + host-side preflight before bwrap.
                let mcp_configs: Vec<McpGrantConfig> =
                    req.mcp_servers.iter().map(McpGrantConfig::from).collect();
                let mcp_configs_for_files = mcp_configs.clone();
                let ttl = deadline.saturating_duration_since(Instant::now());
                let mut guard = proxy
                    .mint_with_mcp(
                        resolved.grant_configs.clone(),
                        resolved.allowed_model,
                        resolved.max_cost,
                        self.config.egress_allowlist.clone(),
                        self.config.proxy_grant_limits,
                        ttl,
                        format!("{}/{}", req.run_id, req.task_id),
                        mcp_configs.clone(),
                    )
                    .map_err(|e| {
                        launch_err(format!("failed to mint LLM proxy token: {e}"), true)
                    })?;
                guard.set_trace(trace.clone());
                let socket_path = scratch_dir.join("proxy.sock");
                guard.serve_task_socket(&socket_path).map_err(|e| {
                    launch_err(format!("failed to serve task proxy socket: {e}"), true)
                })?;
                proxy_socket_host_path = Some(socket_path);
                if matches!(req.command, HarnessCommand::OmpYolo { .. })
                    && !grant_providers.is_empty()
                {
                    models_yml_path = Some(
                        write_models_yml_file(scratch_dir, &grant_providers, guard.token()).await?,
                    );
                    redaction_secrets = resolved
                        .grant_configs
                        .iter()
                        .flat_map(ProviderConfig::secret_values)
                        .collect();
                    redaction_secrets.push(guard.token().to_owned());
                }
                cancellable(
                    preflight_mcp_servers(
                        &proxy,
                        &mcp_configs_for_files,
                        &mut redaction_secrets,
                        cancel,
                    ),
                    deadline,
                    cancel,
                )
                .await?;
                if matches!(req.command, HarnessCommand::OmpYolo { .. }) {
                    let (cfg_path, mcp_path) =
                        write_mcp_files(scratch_dir, &mcp_configs_for_files)?;
                    mcp_config_yml_path = Some(cfg_path);
                    mcp_json_path = mcp_path;
                }
                token_guard = Some(guard);
            }
        }

        self.add_own_redaction_secrets(&mut redaction_secrets);

        Ok(ProxySession {
            token_guard,
            redaction_secrets,
            models_yml_path,
            mcp_json_path,
            mcp_config_yml_path,
            proxy_socket_host_path,
            scoped_providers,
            scoped_connections,
        })
    }
}

/// Writes the sandbox `models.yml` (proxy base URL, grant token, and
/// scoped providers) under the scratch `omp_agent` dir on the
/// blocking pool, returning its host path.
pub(super) async fn write_models_yml_file(
    scratch_dir: &Path,
    grant_providers: &[Provider],
    token: &str,
) -> Result<PathBuf, HarnessError> {
    let agent_dir = scratch_dir.join("omp_agent");
    let models_content = render_models_yml(
        &format!("http://127.0.0.1:{SANDBOX_PROXY_PORT}"),
        token,
        grant_providers,
    );
    let models_path = tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&agent_dir)
            .map_err(|e| ws_err(format!("failed to create omp agent dir: {e}"), true))?;
        let models_path = agent_dir.join("models.yml");
        std::fs::write(&models_path, &models_content)
            .map_err(|e| ws_err(format!("failed to write omp models.yml: {e}"), true))?;
        Ok::<_, HarnessError>(models_path)
    })
    .await
    .map_err(|e| ws_err(format!("failed to write omp models.yml: {e}"), true))??;
    Ok(models_path)
}

/// Preflights the MCP servers host-side, a few at a time, before
/// spawning bwrap, adding any bearer tokens to the redaction set.
pub(super) async fn preflight_mcp_servers(
    proxy: &CredentialProxy,
    configs: &[McpGrantConfig],
    redaction_secrets: &mut Vec<String>,
    cancel: &CancellationToken,
) -> Result<(), HarnessError> {
    let client = proxy.mcp_client();
    // Collected first: a lazy `map` inside the stream breaks the
    // `Send` bound on the runner's future.
    let checks: Vec<_> = configs
        .iter()
        .map(|cfg| async move {
            preflight_check_mcp_server(client, cfg, cancel)
                .await
                .map_err(|e| {
                    if cancel.is_cancelled() {
                        HarnessError::new(HarnessErrorKind::Cancelled)
                    } else {
                        launch_err(
                            format!("MCP preflight failed for {}: {e}", cfg.name),
                            e.retryable(),
                        )
                    }
                })
        })
        .collect();
    futures_util::stream::iter(checks)
        .buffered(MCP_PREFLIGHT_CONCURRENCY)
        .try_collect::<()>()
        .await?;
    let tokens = configs.iter().filter_map(McpGrantConfig::bearer_value);
    push_unique_secrets(redaction_secrets, tokens.map(str::to_owned));
    Ok(())
}

/// Writes the sandbox MCP config files (`factory-mcp-config.yml`,
/// plus `mcp.json` when any MCP server is granted) under the
/// scratch `omp_agent` dir, returning their host paths.
pub(super) fn write_mcp_files(
    scratch_dir: &Path,
    mcp_configs: &[McpGrantConfig],
) -> Result<(PathBuf, Option<PathBuf>), HarnessError> {
    let agent_dir = scratch_dir.join("omp_agent");
    std::fs::create_dir_all(&agent_dir)
        .map_err(|e| ws_err(format!("failed to create omp agent dir: {e}"), true))?;
    let cfg_path = agent_dir.join("factory-mcp-config.yml");
    std::fs::write(&cfg_path, render_omp_mcp_config_yml())
        .map_err(|e| ws_err(format!("failed to write factory-mcp-config.yml: {e}"), true))?;
    let mcp_json_path = if mcp_configs.is_empty() {
        None
    } else {
        let mcp_path = agent_dir.join("mcp.json");
        let base = format!("http://127.0.0.1:{SANDBOX_PROXY_PORT}");
        std::fs::write(&mcp_path, render_mcp_json(&base, mcp_configs))
            .map_err(|e| ws_err(format!("failed to write mcp.json: {e}"), true))?;
        Some(mcp_path)
    };
    Ok((cfg_path, mcp_json_path))
}

/// Proxy-known spend from a grant snapshot, if any was observed.
pub(super) fn proxy_known_cost(snapshot: Option<&GrantUsageSnapshot>) -> Option<CostUsd> {
    snapshot.and_then(|s| (s.known_cost_usd > CostUsd::ZERO).then_some(s.known_cost_usd))
}

/// Revokes the token grant (if any) and snapshots its usage *after*
/// revocation, waiting a bounded moment for in-flight response pumps to
/// flush their final usage as their streams are torn down. Snapshotting
/// before revocation would race those pumps and lose their spend.
pub(super) async fn revoke_and_snapshot(guard: Option<TokenGuard>) -> Option<GrantUsageSnapshot> {
    let usage = guard?.revoke();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
    while usage.in_flight.load(Ordering::SeqCst) > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    // A call still in flight now is left out of both the spend and the trace.
    usage.close_ledger();
    Some(usage.snapshot())
}
