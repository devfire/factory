use crate::forge::{GitAuth, HttpForgeBroker};
use crate::git;
use crate::omp::{
    MAX_OMP_LINE_PARSE_BYTES, OmpStreamParser, OmpStreamSummary, build_omp_yolo_argv,
    parse_omp_json_stdout,
};
use crate::path::{TailReadOutput, read_bounded_artifact, read_tail_async, write_input_file};
use crate::proxy::{
    CredentialProxy, EgressHost, GrantLimits, GrantUsageSnapshot, McpGrantConfig, Provider,
    ProviderConfig, TokenGuard, preflight_check_mcp_server, reconcile_task_cost, redact_bytes,
    redact_json_value, redact_secrets, render_mcp_json, render_models_yml,
    render_omp_mcp_config_yml, resolve_grant_scope,
};
use async_trait::async_trait;
use factory_core::error::{HarnessError, HarnessErrorKind};

fn launch_err(message: impl Into<String>, retryable: bool) -> HarnessError {
    HarnessError::new(HarnessErrorKind::LaunchFailed {
        message: message.into(),
        retryable,
    })
}

fn ws_err(message: impl Into<String>, retryable: bool) -> HarnessError {
    HarnessError::new(HarnessErrorKind::WorkspaceFailed {
        message: message.into(),
        retryable,
    })
}

/// Race a step (git checkout/publish/forge) against `cancel` and
/// `deadline`, mirroring `execute_git_publish`: the step is dropped on
/// cancel/timeout (its spawned git children have `kill_on_drop`).
async fn cancellable<T>(
    fut: impl Future<Output = Result<T, HarnessError>>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<T, HarnessError> {
    tokio::select! {
        () = cancel.cancelled() => Err(HarnessError::new(HarnessErrorKind::Cancelled)),
        () = tokio::time::sleep_until(deadline) => Err(HarnessError::new(HarnessErrorKind::Timeout)),
        res = fut => res,
    }
}
use factory_core::forge::ForgeBroker as _;
use factory_core::model::{
    CostUsd, HarnessCommand, HarnessRequest, MAX_ARTIFACT_BYTES, NetworkAccess, TaskOutcome,
    WorkspaceMode,
};
use factory_core::ports::HarnessRunner;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tempfile::tempdir;
use tokio::io::AsyncRead;
use tokio::process::Command;
use tokio::sync::OnceCell;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const OMP_SANDBOX_PATH: &str = "/opt/factory/bin/omp";
const BRIDGE_SANDBOX_PATH: &str = "/opt/factory/bin/factory-netbridge";
/// Loopback port inside the sandbox that the netbridge listens on; the only
/// network endpoint a network-enabled sandbox can reach.
const SANDBOX_PROXY_PORT: u16 = 43117;
const PROXY_SOCKET_SANDBOX_PATH: &str = "/home/sandbox/.factory/proxy.sock";
/// Writable disk quota for one sandbox: growth of `/workspace` above its
/// pre-run checkout size, and total size of `/out` (which starts empty).
/// `/tmp` and `/home/sandbox` are additionally total-capped by tmpfs
/// `--size` mounts; `/workspace` and `/out` are host bind mounts with no
/// tmpfs cap, so this host-side quota (enforced by
/// `run_bwrap_and_capture` while the sandbox runs) is what bounds their
/// disk usage. The workspace forbids `unsafe` code, so `RLIMIT_FSIZE` via
/// `pre_exec` is unavailable; the quota watchdog is the safe equivalent.
const SANDBOX_WRITABLE_QUOTA_BYTES: u64 = 1 << 30; // 1 GiB
/// How often the quota watchdog checks writable disk usage.
const SANDBOX_QUOTA_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

/// Configuration for the Bubblewrap (`bwrap`) sandbox harness.
#[derive(Debug, Clone)]
pub struct BubblewrapConfig {
    pub bwrap_bin: PathBuf,
    pub omp_bin: PathBuf,
    /// Route `OmpYolo` LLM calls through the host-side credential proxy
    /// (real provider keys never enter the sandbox). Disable only for
    /// offline development; sandboxed `omp` then receives no credentials.
    pub llm_proxy_enabled: bool,
    /// Explicit proxy provider credentials; `None` loads them from the
    /// worker process environment (`ProviderConfig::from_env`).
    pub proxy_providers: Option<Vec<ProviderConfig>>,
    /// Path to the `factory-netbridge` binary bound into network-enabled
    /// sandboxes (defaults to a sibling of the current executable).
    pub bridge_bin: PathBuf,
    /// Extra egress endpoints (e.g. MCP servers) sandboxed tasks may reach
    /// through proxy `CONNECT` tunnels. Provider APIs are always reachable
    /// via the credential-proxy routes; everything else is refused.
    pub egress_allowlist: Vec<EgressHost>,
    /// Private-network MCP hosts allowed via `FACTORY_MCP_PRIVATE_ALLOWLIST`.
    pub mcp_private_allowlist: Vec<EgressHost>,
    /// Hard per-task proxy caps (request count + concurrency) minted into
    /// every grant. Request-body size is capped inside the proxy; USD
    /// enforcement there is soft/post-hoc (provider-reported cost only).
    pub proxy_grant_limits: GrantLimits,
    /// Host-side forge broker (issue #11). `None` disables brokered git
    /// credentials and change-request creation; workflows requesting a
    /// change request then fail closed.
    pub forge: Option<Arc<HttpForgeBroker>>,
    /// Explicit opt-in root of a dedicated, sanitized toolchain/cache tree
    /// bound read-only into `Command` sandboxes (see `toolchain_binds` for
    /// the layout). `None` (the default) binds no host toolchain/cache at
    /// all: the worker's `$HOME/.cargo` / `$HOME/.rustup` are never
    /// discovered or mounted, so host credentials and other tenants'
    /// cached sources cannot leak into a sandbox.
    pub toolchain_dir: Option<PathBuf>,
}

impl Default for BubblewrapConfig {
    fn default() -> Self {
        let default_omp = std::env::var_os("HOME").map_or_else(
            || PathBuf::from("/usr/local/bin/omp"),
            |h| PathBuf::from(h).join(".local/bin/omp"),
        );
        Self {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            omp_bin: default_omp,
            llm_proxy_enabled: true,
            proxy_providers: None,
            bridge_bin: default_bridge_bin(),
            egress_allowlist: Vec::new(),
            mcp_private_allowlist: Vec::new(),
            proxy_grant_limits: GrantLimits::default(),
            forge: None,
            toolchain_dir: None,
        }
    }
}

fn default_bridge_bin() -> PathBuf {
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("factory-netbridge")))
        .filter(|path| path.is_absolute());
    if let Some(path) = sibling.as_ref().filter(|path| path.is_file()) {
        return path.clone();
    }
    let system_path = PathBuf::from("/usr/local/bin/factory-netbridge");
    if system_path.is_file() {
        return system_path;
    }
    sibling.unwrap_or(system_path)
}

/// Bubblewrap-based `HarnessRunner` executing `omp` YOLO and verification commands
/// in unprivileged Linux namespaces with `--die-with-parent`.
#[derive(Debug, Clone)]
pub struct BubblewrapRunner {
    config: BubblewrapConfig,
    /// Lazily created per-worker credential proxy (no TCP listener; grants
    /// are served on per-task Unix sockets only).
    proxy: Arc<OnceCell<Arc<CredentialProxy>>>,
    /// Real provider key values present in the worker environment, loaded
    /// once at runner construction (for output redaction only — never
    /// placed in a sandbox, argv, or log).
    env_secret_values: Vec<String>,
}

impl BubblewrapRunner {
    #[must_use]
    pub fn new(config: BubblewrapConfig) -> Self {
        let env_secret_values = Provider::ALL
            .iter()
            .filter_map(|p| std::env::var(p.env_var()).ok())
            .filter(|v| !v.is_empty())
            .collect();
        Self {
            config,
            proxy: Arc::new(OnceCell::new()),
            env_secret_values,
        }
    }

    async fn credential_proxy(&self) -> Result<Arc<CredentialProxy>, HarnessError> {
        self.proxy
            .get_or_try_init(|| async {
                CredentialProxy::with_mcp_egress_policy(&factory_core::egress::EgressNetworkPolicy::new(self.config.mcp_private_allowlist.clone())).map(Arc::new).map_err(|e| {
                    launch_err(format!("failed to start LLM credential proxy: {e}"), true)
                })
            })
            .await
            .map(Arc::clone)
    }
}

#[async_trait]
impl HarnessRunner for BubblewrapRunner {
    async fn execute(
        &self,
        req: HarnessRequest,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<TaskOutcome, HarnessError> {
        // Fail fast before doing any work (incl. scratch creation) if the
        // task is already cancelled or past its deadline.
        if cancel.is_cancelled() {
            return Err(HarnessError::new(HarnessErrorKind::Cancelled));
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::new(HarnessErrorKind::Timeout));
        }
        let scratch =
            tempdir().map_err(|e| ws_err(format!("failed to create scratch dir: {e}"), true))?;
        let workspace_dir = scratch.path().join("workspace");
        let out_dir = scratch.path().join("out");
        let in_dir = scratch.path().join("in");
        let scratch_dir = scratch.path().to_path_buf();
        let result = self
            .execute_inner(req, &workspace_dir, &in_dir, &out_dir, deadline, cancel)
            .await;
        // `TempDir::drop` recursively deletes the workspace (potentially
        // multi-GiB incl. `target/`); offload it to the blocking pool so a
        // Tokio worker is never stalled by the delete, on every exit path.
        drop(tokio::task::spawn_blocking(move || drop(scratch)).await);
        drop(scratch_dir);
        result
    }
}

impl BubblewrapRunner {
    async fn execute_inner(
        &self,
        req: HarnessRequest,
        workspace_dir: &Path,
        in_dir: &Path,
        out_dir: &Path,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<TaskOutcome, HarnessError> {
        let workspace_dir = workspace_dir.to_path_buf();
        let in_dir = in_dir.to_path_buf();
        let out_dir = out_dir.to_path_buf();
        let scratch_dir = workspace_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();

        // Brokered credentials (issue #11): host git authenticates with a
        // repo-scoped token via GIT_ASKPASS env; the sandbox never sees it.
        // Forge tokens join the redaction set (same discipline as proxy
        // secrets) so they cannot leak via captured output/artifacts.
        let git_auth = self
            .config
            .forge
            .as_ref()
            .and_then(|b| b.git_auth_for(&req.repo_url));
        cancellable(
            prepare_sandbox_dirs_and_checkout(
                &req,
                &workspace_dir,
                &in_dir,
                &out_dir,
                git_auth.as_ref(),
            ),
            deadline,
            &cancel,
        )
        .await?;

        let (inner_argv, max_output_bytes) = if matches!(req.command, HarnessCommand::GitPublish) {
            return self
                .execute_git_publish(&req, &workspace_dir, git_auth.as_ref(), deadline, cancel)
                .await;
        } else {
            resolve_sandbox_command(&req)?
        };

        // Fail fast before spawning `bwrap` if the deadline/cancel already hit.
        if cancel.is_cancelled() {
            return Err(HarnessError::new(HarnessErrorKind::Cancelled));
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::new(HarnessErrorKind::Timeout));
        }
        let mut session = self
            .setup_proxy_session(&req, &scratch_dir, deadline)
            .await?;
        let skills_dir = (!req.skills.is_empty()).then(|| scratch_dir.join("skills"));
        let mut cmd = build_bwrap_command(
            &self.config,
            &req,
            &inner_argv,
            SandboxPaths {
                workspace_dir: &workspace_dir,
                in_dir: &in_dir,
                out_dir: &out_dir,
                proxy_socket_host_path: session.proxy_socket_host_path.as_deref(),
                models_yml_path: session.models_yml_path.as_deref(),
                mcp_json_path: session.mcp_json_path.as_deref(),
                mcp_config_yml_path: session.mcp_config_yml_path.as_deref(),
                skills_dir: skills_dir.as_deref(),
            },
        );

        let captured = run_bwrap_and_capture(
            &mut cmd,
            max_output_bytes,
            StdoutMode::from_command(&req.command),
            &mut session,
            deadline,
            cancel.clone(),
            DiskQuotaDirs {
                workspace_dir: &workspace_dir,
                out_dir: &out_dir,
            },
        )
        .await?;
        finish_after_capture(PostCapture {
            req: &req,
            workspace_dir: &workspace_dir,
            out_dir: &out_dir,
            git_auth: git_auth.as_ref(),
            deadline,
            cancel: &cancel,
            forge: self.config.forge.as_deref(),
            captured,
            session: &session,
        })
        .await
    }
}


/// Inputs for [`finish_after_capture`], grouped so the post-capture
/// helper does not exceed the argument-count lint.
struct PostCapture<'a> {
    req: &'a HarnessRequest,
    workspace_dir: &'a Path,
    out_dir: &'a Path,
    git_auth: Option<&'a GitAuth>,
    deadline: Instant,
    cancel: &'a CancellationToken,
    forge: Option<&'a HttpForgeBroker>,
    captured: CapturedOutput,
    session: &'a ProxySession,
}

/// Post-capture finish for `execute_inner`: cost reconciliation,
/// artifact collection, worktree publication, change-request
/// creation, and provider-cost attribution. Every post-capture
/// failure path carries the per-connection spend computed here.
async fn finish_after_capture(params: PostCapture<'_>) -> Result<TaskOutcome, HarnessError> {
    let PostCapture {
        req,
        workspace_dir,
        out_dir,
        git_auth,
        deadline,
        cancel,
        forge,
        captured,
        session,
    } = params;
    let cost_usd =
        reconcile_and_log_cost(req, captured.usage_snapshot.as_ref(), captured.omp_cost);
    // Per-connection spend for every post-capture failure path
    // (issue #83): computed once from the final snapshot and the
    // grant-bound connections, then attached to any error below.
    let llm_debits = provider_debits(
        captured.usage_snapshot.as_ref(),
        &session.scoped_connections,
    );

    let collected_artifacts = if captured.exit_code == 0 {
        collect_artifacts(
            out_dir,
            &req.expected_output_artifacts,
            &session.redaction_secrets,
            captured.proxy_cost,
            llm_debits.clone(),
        )
        .await?
    } else {
        Vec::new()
    };

    let (output_revision_ref, output_commit_sha) = cancellable(
        maybe_publish_worktree(
            workspace_dir,
            req,
            captured.exit_code,
            git_auth,
            captured.proxy_cost,
        ),
        deadline,
        cancel,
    )
    .await
    .map_err(|e| e.with_llm_debits(llm_debits.clone()))?;

    let change_request_url = cancellable(
        maybe_create_change_request(forge, req, captured.exit_code, captured.proxy_cost),
        deadline,
        cancel,
    )
    .await
    .map_err(|e| e.with_llm_debits(llm_debits.clone()))?;

    let mut outcome = TaskOutcome {
        exit_code: captured.exit_code,
        stdout: captured.stdout,
        stderr: captured.stderr,
        cost_usd,
        structured_output: captured.structured_output,
        collected_artifacts,
        output_revision_ref,
        output_commit_sha,
        change_request_url,
        llm_provider_costs: Vec::new(),
        llm_provider_id: None,
    };
    attribute_provider_costs(
        captured.usage_snapshot.as_ref(),
        &session.scoped_providers,
        &session.scoped_connections,
        &mut outcome,
    );
    Ok(outcome)
}
struct ProxySession {
    token_guard: Option<TokenGuard>,
    redaction_secrets: Vec<String>,
    models_yml_path: Option<PathBuf>,
    mcp_json_path: Option<PathBuf>,
    mcp_config_yml_path: Option<PathBuf>,
    proxy_socket_host_path: Option<PathBuf>,
    scoped_providers: Vec<Provider>,
    /// `(provider, connection)` for every granted provider, bound at
    /// grant-mint time from the *same* resolved configs that mint the
    /// grant (issue #83): execution and billing always target the same
    /// connection. `None` = deployment-global env key (never debited).
    scoped_connections: Vec<(Provider, Option<uuid::Uuid>)>,
}

struct ResolvedProviderConfigs {
    grant_configs: Vec<ProviderConfig>,
    allowed_model: Option<String>,
    max_cost: CostUsd,
    scoped_providers: Vec<Provider>,
    scoped_connections: Vec<(Provider, Option<uuid::Uuid>)>,
}

#[derive(Clone, Copy)]
pub(crate) struct SandboxPaths<'a> {
    pub(crate) workspace_dir: &'a Path,
    pub(crate) in_dir: &'a Path,
    pub(crate) out_dir: &'a Path,
    pub(crate) proxy_socket_host_path: Option<&'a Path>,
    pub(crate) models_yml_path: Option<&'a Path>,
    pub(crate) mcp_json_path: Option<&'a Path>,
    pub(crate) mcp_config_yml_path: Option<&'a Path>,
    pub(crate) skills_dir: Option<&'a Path>,
}

fn push_unique_secrets(target: &mut Vec<String>, values: impl IntoIterator<Item = String>) {
    for value in values {
        if !value.is_empty() && !target.contains(&value) {
            target.push(value);
        }
    }
}


/// Appends a federated (Bedrock) tenant credential to `merged`, unless
/// a config for Bedrock is already present (first offer wins).
fn push_federated_offer(
    merged: &mut Vec<(ProviderConfig, Option<uuid::Uuid>)>,
    offer: &factory_core::model::LlmCredentialOffer,
    federated: &factory_core::llm_bedrock::FederatedCredential,
) {
    let provider = Provider::Bedrock;
    if merged.iter().any(|(c, _)| c.provider == provider) {
        tracing::warn!(
            provider = %provider,
            "duplicate tenant credential for provider; keeping the first"
        );
        return;
    }
    // `federated.region` is a validated `AwsRegion`; construct and
    // verify the exact partition-matched Bedrock Runtime HTTPS URL
    // before minting signed credentials into the proxy grant.
    match federated.region.bedrock_runtime_url() {
        Ok(upstream_base) => merged.push((
            ProviderConfig {
                provider,
                upstream_base,
                api_key: secrecy::SecretString::from(String::new()),
                bedrock: Some(crate::proxy::BedrockAuth {
                    access_key_id: federated.access_key_id.clone(),
                    secret_access_key: federated.secret_access_key.clone(),
                    session_token: federated.session_token.clone(),
                    region: federated.region.clone(),
                }),
            },
            Some(offer.connection_id),
        )),
        Err(err) => tracing::warn!(
            provider = %provider,
            error = %err,
            "skipping tenant credential with invalid bedrock upstream"
        ),
    }
}

/// Appends an API-key tenant credential to `merged`, unless a config
/// for its provider is already present (first offer wins).
fn push_api_key_offer(
    merged: &mut Vec<(ProviderConfig, Option<uuid::Uuid>)>,
    offer: &factory_core::model::LlmCredentialOffer,
    secret: &secrecy::SecretString,
) {
    match Provider::from_kind_str(offer.kind.as_str()) {
        Some(Provider::Bedrock) => tracing::warn!(
            kind = offer.kind.as_str(),
            "skipping non-federated credential for bedrock provider"
        ),
        Some(provider) if !merged.iter().any(|(c, _)| c.provider == provider) => {
            match url::Url::parse(provider.default_upstream()) {
                Ok(upstream_base) => merged.push((
                    ProviderConfig {
                        provider,
                        upstream_base,
                        api_key: secret.clone(),
                        bedrock: None,
                    },
                    Some(offer.connection_id),
                )),
                Err(err) => tracing::warn!(
                    provider = %provider,
                    error = %err,
                    "skipping tenant credential with invalid default upstream"
                ),
            }
        }
        Some(provider) => tracing::warn!(
            provider = %provider,
            "duplicate tenant credential for provider; keeping the first"
        ),
        None => tracing::warn!(
            kind = offer.kind.as_str(),
            "tenant credential kind has no proxy provider (Phase 3)"
        ),
    }
}
fn resolve_provider_configs(
    req: &HarnessRequest,
    proxy_providers: Option<&[ProviderConfig]>,
) -> Result<ResolvedProviderConfigs, HarnessError> {
    let HarnessCommand::OmpYolo {
        model,
        max_cost_usd,
        ..
    } = &req.command
    else {
        return Ok(ResolvedProviderConfigs {
            grant_configs: Vec::new(),
            allowed_model: None,
            max_cost: CostUsd::ZERO,
            scoped_providers: Vec::new(),
            scoped_connections: Vec::new(),
        });
    };

    // Tenant-bound credentials first (decrypted at task start by the worker);
    // trusted env-global configs fill providers the tenant did not bind —
    // never the reverse (issue #52 Phase 2).
    // Each entry carries its chosen connection id (issue #83): the first
    // offer for a provider wins for *both* execution and attribution, so
    // a duplicate offer can never bill a different connection than the
    // one whose credential was minted into the grant.
    let mut merged: Vec<(ProviderConfig, Option<uuid::Uuid>)> = Vec::new();
    for offer in &req.llm_credentials {
        match &offer.material {
            factory_core::llm_provider::CredentialMaterial::Federated(federated) => {
                push_federated_offer(&mut merged, offer, federated);
            }
            factory_core::llm_provider::CredentialMaterial::ApiKey(secret) => {
                push_api_key_offer(&mut merged, offer, secret);
            }
        }
    }

    let env_configs =
        proxy_providers.map_or_else(ProviderConfig::from_env, <[ProviderConfig]>::to_vec);
    for config in env_configs {
        if !merged.iter().any(|(c, _)| c.provider == config.provider) {
            merged.push((config, None));
        }
    }

    let available: Vec<Provider> = merged.iter().map(|(c, _)| c.provider).collect();
    let (scoped_providers, allowed) = resolve_grant_scope(model, &available).map_err(|err| {
        launch_err(
            format!("llm provider scope resolution failed: {err}"),
            false,
        )
    })?;
    let scoped_entries: Vec<(ProviderConfig, Option<uuid::Uuid>)> = merged
        .into_iter()
        .filter(|(c, _)| scoped_providers.contains(&c.provider))
        .collect();
    let scoped_connections: Vec<(Provider, Option<uuid::Uuid>)> = scoped_entries
        .iter()
        .map(|(c, conn)| (c.provider, *conn))
        .collect();
    let grant_configs = scoped_entries.into_iter().map(|(c, _)| c).collect();

    Ok(ResolvedProviderConfigs {
        grant_configs,
        allowed_model: Some(allowed),
        max_cost: *max_cost_usd,
        scoped_providers,
        scoped_connections,
    })
}

impl BubblewrapRunner {
    async fn execute_git_publish(
        &self,
        req: &HarnessRequest,
        workspace_dir: &Path,
        git_auth: Option<&GitAuth>,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<TaskOutcome, HarnessError> {
        let Some(target_ref) = &req.publish_revision_ref else {
            return Err(launch_err(
                "git_publish requires publish_revision_ref",
                false,
            ));
        };
        let commit_msg = format!("factory: run {} task {}", req.run_id, req.task_id);
        let publish_fut = async {
            let sha = git::publish_revision(
                workspace_dir,
                &req.repo_url,
                target_ref,
                &commit_msg,
                git_auth,
            )
            .await?;
            let change_request_url =
                maybe_create_change_request(self.config.forge.as_deref(), req, 0, None).await?;
            Ok::<_, HarnessError>((sha, change_request_url))
        };
        let (sha, change_request_url) = tokio::select! {
            () = cancel.cancelled() => {
                return Err(HarnessError::new(HarnessErrorKind::Cancelled));
            }
            () = tokio::time::sleep_until(deadline) => {
                return Err(HarnessError::new(HarnessErrorKind::Timeout));
            }
            res = publish_fut => res?,
        };
        Ok(TaskOutcome {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            cost_usd: None,
            structured_output: None,
            collected_artifacts: Vec::new(),
            output_revision_ref: Some(target_ref.clone()),
            output_commit_sha: Some(sha),
            change_request_url,
            llm_provider_costs: Vec::new(),
            llm_provider_id: None,
        })
    }

    /// Defence in depth: also scrub configured/env provider keys and
    /// forge tokens from captured output.
    fn add_own_redaction_secrets(&self, redaction_secrets: &mut Vec<String>) {
        if let Some(providers) = &self.config.proxy_providers {
            for provider in providers {
                push_unique_secrets(redaction_secrets, provider.secret_values());
            }
        }
        push_unique_secrets(
            redaction_secrets,
            self.env_secret_values.iter().cloned(),
        );
        if let Some(broker) = &self.config.forge {
            push_unique_secrets(redaction_secrets, broker.token_values());
        }
    }

    async fn setup_proxy_session(
        &self,
        req: &HarnessRequest,
        scratch_dir: &Path,
        deadline: Instant,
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

            if grant_providers.is_empty() && self.config.egress_allowlist.is_empty() && req.mcp_servers.is_empty() {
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
                preflight_mcp_servers(
                    &proxy,
                    &mcp_configs_for_files,
                    &mut redaction_secrets,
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
async fn write_models_yml_file(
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
        std::fs::create_dir_all(&agent_dir).map_err(|e| {
            ws_err(format!("failed to create omp agent dir: {e}"), true)
        })?;
        let models_path = agent_dir.join("models.yml");
        std::fs::write(&models_path, &models_content).map_err(|e| {
            ws_err(format!("failed to write omp models.yml: {e}"), true)
        })?;
        Ok::<_, HarnessError>(models_path)
    })
    .await
    .map_err(|e| ws_err(format!("failed to write omp models.yml: {e}"), true))??;
    Ok(models_path)
}

/// Preflights each MCP server host-side before spawning bwrap,
/// adding any bearer tokens to the redaction set.
async fn preflight_mcp_servers(
    proxy: &CredentialProxy,
    configs: &[McpGrantConfig],
    redaction_secrets: &mut Vec<String>,
) -> Result<(), HarnessError> {
    for cfg in configs {
        preflight_check_mcp_server(proxy.mcp_client(), cfg, &CancellationToken::new())
            .await
            .map_err(|e| launch_err(format!("MCP preflight failed for {}: {e}", cfg.name), e.retryable()))?;
        if let Some(tok) = cfg.bearer_value() {
            push_unique_secrets(redaction_secrets, [tok.to_owned()]);
        }
    }
    Ok(())
}

/// Writes the sandbox MCP config files (`factory-mcp-config.yml`,
/// plus `mcp.json` when any MCP server is granted) under the
/// scratch `omp_agent` dir, returning their host paths.
fn write_mcp_files(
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

/// Applies the fixed sandbox base arguments (tmpfs mounts, namespaces,
/// capability drop, working directory, and `HOME`/`PATH`) plus any
/// toolchain binds to `cmd`.
fn apply_sandbox_base_args(
    cmd: &mut Command,
    path_env: &str,
    toolchain_binds: &[(&'static str, PathBuf, &'static str)],
) {
    // bwrap 0.11.1: `--size` takes a plain byte count before the next `--tmpfs`.
    cmd.args([
        "--size",
        "268435456", // 256 MiB
        "--tmpfs",
        "/tmp",
        "--size",
        "1073741824", // 1 GiB
        "--tmpfs",
        "/home/sandbox",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-user-try",
        "--unshare-cgroup-try",
        "--cap-drop",
        "ALL",
        "--die-with-parent",
        "--new-session",
        "--chdir",
        "/workspace",
        "--setenv",
        "HOME",
        "/home/sandbox",
        "--setenv",
        "PATH",
        path_env,
    ]);
    if toolchain_binds
        .iter()
        .any(|(_, _, dst)| dst.starts_with("/home/sandbox/.cargo/"))
    {
        cmd.arg("--dir").arg("/home/sandbox/.cargo");
    }
    for (flag, src, dst) in toolchain_binds {
        cmd.arg(flag).arg(src).arg(dst);
    }
}
pub(crate) fn build_bwrap_command(
    config: &BubblewrapConfig,
    req: &HarnessRequest,
    inner_argv: &[String],
    paths: SandboxPaths<'_>,
) -> Command {
    let mut cmd = Command::new(&config.bwrap_bin);
    apply_base_bwrap_mounts(&mut cmd);
    if matches!(req.command, HarnessCommand::OmpYolo { .. }) {
        cmd.arg("--ro-bind")
            .arg(&config.omp_bin)
            .arg(OMP_SANDBOX_PATH);
    }

    let is_command = matches!(req.command, HarnessCommand::Command { .. });
    let toolchain_binds = toolchain_binds(config.toolchain_dir.as_deref(), is_command);
    let path_env = if toolchain_binds
        .iter()
        .any(|(_, _, dst)| *dst == "/home/sandbox/.cargo/bin")
    {
        "/home/sandbox/.cargo/bin:/opt/factory/bin:/usr/bin:/bin"
    } else {
        "/opt/factory/bin:/usr/bin:/bin"
    };

    let ws_bind_flag = match req.workspace_mode {
        WorkspaceMode::ReadOnly => "--ro-bind",
        WorkspaceMode::WritableWorktree => "--bind",
    };
    cmd.arg(ws_bind_flag)
        .arg(paths.workspace_dir)
        .arg("/workspace");
    cmd.arg("--ro-bind").arg(paths.in_dir).arg("/in");
    cmd.arg("--bind").arg(paths.out_dir).arg("/out");

    // Apply workflow command env after `--clearenv` and before Factory-controlled
    // variables (`HOME`, `PATH`, proxy env) so Factory precedence is guaranteed.
    if let HarnessCommand::Command { env, .. } = &req.command {
        crate::bwrap_env::apply_command_env(&mut cmd, env);
    }

    apply_sandbox_base_args(&mut cmd, path_env, &toolchain_binds);

    // The sandbox network namespace is always severed.
    cmd.arg("--unshare-net");
    let proxied = matches!(req.network_access, NetworkAccess::Enabled)
        && paths.proxy_socket_host_path.is_some();
    if proxied && let Some(socket_path) = paths.proxy_socket_host_path {
        apply_proxy_bwrap_args(&mut cmd, config, socket_path, paths.models_yml_path);
        if let Some(cfg) = paths.mcp_config_yml_path {
            cmd.arg("--dir").arg("/home/sandbox/.omp");
            cmd.arg("--dir").arg("/home/sandbox/.omp/agent");
            cmd.arg("--ro-bind").arg(cfg).arg("/home/sandbox/.omp/agent/factory-mcp-config.yml");
        }
        if let Some(mcp) = paths.mcp_json_path {
            cmd.arg("--dir").arg("/home/sandbox/.omp");
            cmd.arg("--dir").arg("/home/sandbox/.omp/agent");
            cmd.arg("--ro-bind").arg(mcp).arg("/home/sandbox/.omp/agent/mcp.json");
        }
    }
    if let Some(skills_dir) = paths.skills_dir {
        cmd.arg("--dir").arg("/home/sandbox/.omp");
        cmd.arg("--dir").arg("/home/sandbox/.omp/agent");
        cmd.arg("--ro-bind")
            .arg(skills_dir)
            .arg("/home/sandbox/.omp/agent/skills");
    }

    cmd.arg("--");
    if proxied {
        cmd.arg(BRIDGE_SANDBOX_PATH);
        cmd.arg("--socket").arg(PROXY_SOCKET_SANDBOX_PATH);
        cmd.arg("--port").arg(SANDBOX_PROXY_PORT.to_string());
        cmd.arg("--");
    }
    cmd.args(inner_argv);
    // `kill_on_drop`: dropping `execute()` (e.g. caller timeout/cancel
    // racing away) must not orphan the `bwrap` subtree.
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

async fn prepare_sandbox_dirs_and_checkout(
    req: &HarnessRequest,
    workspace_dir: &Path,
    in_dir: &Path,
    out_dir: &Path,
    git_auth: Option<&GitAuth>,
) -> Result<(), HarnessError> {
    // Directory creation + input-file writes are blocking FS I/O: run them
    // on the blocking pool, not a Tokio worker.
    let out_dir = out_dir.to_path_buf();
    let in_dir = in_dir.to_path_buf();
    let in_dir_for_dirs = in_dir.clone();
    tokio::task::spawn_blocking(move || {
        for (dir, label) in [(&out_dir, "/out"), (&in_dir_for_dirs, "/in")] {
            std::fs::create_dir_all(dir)
                .map_err(|e| ws_err(format!("failed to create {label} dir: {e}"), true))?;
        }
        Ok::<_, HarnessError>(())
    })
    .await
    .map_err(|e| ws_err(format!("failed to create sandbox dirs: {e}"), true))??;
    git::checkout_revision(
        &req.repo_url,
        &req.input_commit_or_ref,
        workspace_dir,
        git_auth,
    )
    .await?;
    if !req.input_files.is_empty() {
        let in_dir = in_dir.clone();
        let files = req
            .input_files
            .iter()
            .map(|(rel, body)| (rel.clone(), body.clone()))
            .collect::<Vec<_>>();
        tokio::task::spawn_blocking(move || {
            for (rel_path, body) in &files {
                write_input_file(&in_dir, rel_path, body)
                    .map_err(|e| ws_err(format!("failed to write input file: {e}"), true))?;
            }
            Ok::<_, HarnessError>(())
        })
        .await
        .map_err(|e| ws_err(format!("failed to write input files: {e}"), true))??;
    }
    if !req.skills.is_empty() {
        // Skill names are validated at skill creation (single safe path
        // component); re-check here so a name can never escape the
        // skills dir even if a future caller bypasses that validation.
        let skills_dir = in_dir
            .parent()
            .map(|p| p.join("skills"))
            .ok_or_else(|| ws_err("skills dir has no parent".to_owned(), true))?;
        let skills = req.skills.clone();
        tokio::task::spawn_blocking(move || {
            for skill in &skills {
                let name = std::path::Path::new(&skill.name);
                let mut components = name.components();
                let single_normal =
                    matches!(components.next(), Some(std::path::Component::Normal(_)))
                        && components.next().is_none();
                if !single_normal {
                    return Err(ws_err(format!("unsafe skill name `{}`", skill.name), true));
                }
                let dir = skills_dir.join(&skill.name);
                std::fs::create_dir_all(&dir)
                    .map_err(|e| ws_err(format!("failed to create skill dir: {e}"), true))?;
                std::fs::write(dir.join("SKILL.md"), &skill.skill_md)
                    .map_err(|e| ws_err(format!("failed to write skill file: {e}"), true))?;
            }
            Ok::<_, HarnessError>(())
        })
        .await
        .map_err(|e| ws_err(format!("failed to write skill files: {e}"), true))??;
    }
    Ok(())
}

fn apply_base_bwrap_mounts(cmd: &mut Command) {
    // The host-side bwrap process itself must never inherit real provider keys.
    cmd.env_clear();
    cmd.args([
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib",
        "/lib",
        "--ro-bind",
        "/bin",
        "/bin",
    ]);
    // Only the public CA bundle is exposed: never `/etc/ssl` as a whole,
    // which would also mount `/etc/ssl/private` inside the sandbox.
    for etc_entry in [
        "ssl/certs",
        "ssl/openssl.cnf",
        "ca-certificates",
        "resolv.conf",
        "nsswitch.conf",
        "hosts",
    ] {
        let src = format!("/etc/{etc_entry}");
        if Path::new(&src).exists() {
            cmd.arg("--ro-bind").arg(&src).arg(&src);
        }
    }
    if Path::new("/lib64").exists() {
        cmd.args(["--ro-bind", "/lib64", "/lib64"]);
    }
    // /etc/resolv.conf is commonly a symlink into /run (systemd-resolved stub).
    if let Ok(target) = std::fs::canonicalize("/etc/resolv.conf")
        && target.as_os_str() != std::ffi::OsStr::new("/etc/resolv.conf")
        && let Some(target_str) = target.to_str()
    {
        cmd.args(["--ro-bind", target_str, target_str]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StdoutMode {
    Raw,
    OmpJsonStream,
}

impl StdoutMode {
    const fn from_command(command: &HarnessCommand) -> Self {
        match command {
            HarnessCommand::OmpYolo { .. } => Self::OmpJsonStream,
            HarnessCommand::Command { .. } | HarnessCommand::GitPublish => Self::Raw,
        }
    }
}

struct CapturedOutput {
    exit_code: i32,
    stdout: String,
    stderr: String,
    omp_cost: Option<CostUsd>,
    structured_output: Option<serde_json::Value>,
    usage_snapshot: Option<crate::proxy::GrantUsageSnapshot>,
    proxy_cost: Option<CostUsd>,
}

struct StreamCapture {
    tail: TailReadOutput,
    omp_summary: Option<OmpStreamSummary>,
}

/// Total size of regular files beneath `root`, stopping early once `cap` is
/// exceeded. Symlinks are never followed (their own size counts, not the
/// target's), so a sandbox-planted symlink cannot inflate or escape the
/// measurement. Unreadable entries count as `cap + 1` (fail closed: an
/// unmeasurable tree is treated as over quota).
fn dir_size_capped(root: &Path, cap: u64) -> u64 {
    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return cap.saturating_add(1);
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                return cap.saturating_add(1);
            };
            if metadata.is_dir() {
                stack.push(path);
            } else if metadata.is_file() {
                total = total.saturating_add(metadata.len());
                if total > cap {
                    return total;
                }
            }
        }
    }
    total
}

/// Host directories whose growth the writable-disk quota watchdog bounds
/// (`/workspace` above its checkout baseline, `/out` from empty).
struct DiskQuotaDirs<'a> {
    workspace_dir: &'a Path,
    out_dir: &'a Path,
}


/// Revokes the session grant and attaches the proxy-observed spend
/// (aggregate and per-connection) to `error`, for every failure path
/// of `run_bwrap_and_capture` (issue #83).
async fn revoked_spend_error(session: &mut ProxySession, error: HarnessError) -> HarnessError {
    let snapshot = revoke_and_snapshot(session.token_guard.take()).await;
    error.with_observed_spend(
        proxy_known_cost(snapshot.as_ref()),
        provider_debits(snapshot.as_ref(), &session.scoped_connections),
    )
}

/// Total size of the workspace tree before the run (full walk, no
/// cap: the checkout itself may exceed the quota). Measured on the
/// blocking pool: the walk is filesystem I/O.
async fn workspace_size(workspace_dir: &Path) -> u64 {
    let workspace_dir = workspace_dir.to_path_buf();
    tokio::task::spawn_blocking(move || dir_size_capped(&workspace_dir, u64::MAX))
        .await
        .unwrap_or(0)
}

/// Whether `/workspace` grew past the writable quota above its
/// baseline, or `/out` exceeds the quota outright. Measured on the
/// blocking pool; the walk early-exits once the quota is exceeded.
async fn over_disk_quota(workspace_dir: &Path, out_dir: &Path, workspace_baseline: u64) -> bool {
    let workspace_dir = workspace_dir.to_path_buf();
    let out_dir = out_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        dir_size_capped(
            &workspace_dir,
            workspace_baseline.saturating_add(SANDBOX_WRITABLE_QUOTA_BYTES),
        ) > workspace_baseline.saturating_add(SANDBOX_WRITABLE_QUOTA_BYTES)
            || dir_size_capped(&out_dir, SANDBOX_WRITABLE_QUOTA_BYTES)
                > SANDBOX_WRITABLE_QUOTA_BYTES
    })
    .await
    .unwrap_or(false)
}

fn warn_if_truncated(stream: &str, capture: &StreamCapture, max_output_bytes: usize) {
    if capture.tail.truncated {
        tracing::warn!(
            stream = %stream,
            total_bytes = capture.tail.total_bytes,
            retained_bytes = capture.tail.bytes.len(),
            max_output_bytes,
            "harness output exceeded limit; retained bounded tail"
        );
    }
}

/// Builds the `CapturedOutput` fields from the joined stream
/// captures: truncation warnings, secret redaction with tail
/// truncation on a UTF-8 char boundary, and `omp` JSON-stream
/// cost/structured-output extraction (with the pretty-printed
/// single-JSON fallback).
fn finish_captured_output(
    status: std::process::ExitStatus,
    stdout_capture: StreamCapture,
    stderr_capture: &StreamCapture,
    max_output_bytes: factory_core::model::OutputByteLimit,
    stdout_mode: StdoutMode,
    redaction_secrets: &[String],
) -> (i32, String, String, Option<CostUsd>, Option<serde_json::Value>) {
    warn_if_truncated("stdout", &stdout_capture, max_output_bytes.get());
    warn_if_truncated("stderr", stderr_capture, max_output_bytes.get());

    let retained_cap = max_output_bytes.get().min(MAX_ARTIFACT_BYTES);
    // UTF-8 lossy replacement (1 -> 3 bytes) or redacting a short secret to
    // `[REDACTED]` can expand a stream that sat near the cap; tail-truncate
    // on a UTF-8 char boundary so artifact persistence always succeeds.
    let stdout = tail_truncate_str(
        redact_secrets(
            &String::from_utf8_lossy(&stdout_capture.tail.bytes),
            redaction_secrets,
        ),
        retained_cap,
    );
    let stderr = tail_truncate_str(
        redact_secrets(
            &String::from_utf8_lossy(&stderr_capture.tail.bytes),
            redaction_secrets,
        ),
        retained_cap,
    );

    let (omp_cost, mut structured_output) = match stdout_mode {
        StdoutMode::OmpJsonStream => {
            let summary = stdout_capture.omp_summary.unwrap_or_default();
            if !stdout_capture.tail.truncated
                && summary.cost_usd.is_none()
                && summary.structured_output.is_none()
            {
                // Fallback for pretty-printed multi-line single JSON output.
                parse_omp_json_stdout(&stdout)
            } else {
                (summary.cost_usd, summary.structured_output)
            }
        }
        StdoutMode::Raw => (None, None),
    };
    if let Some(value) = &mut structured_output {
        redact_json_value(value, redaction_secrets);
    }

    (
        status.code().unwrap_or(1),
        stdout,
        stderr,
        omp_cost,
        structured_output,
    )
}
async fn run_bwrap_and_capture(
    cmd: &mut Command,
    max_output_bytes: factory_core::model::OutputByteLimit,
    stdout_mode: StdoutMode,
    session: &mut ProxySession,
    deadline: Instant,
    cancel: CancellationToken,
    quota_dirs: DiskQuotaDirs<'_>,
) -> Result<CapturedOutput, HarnessError> {
    let workspace_dir = quota_dirs.workspace_dir;
    let out_dir = quota_dirs.out_dir;
    // Fail fast: never spawn `bwrap` if already cancelled/past deadline.
    // Every error below carries both aggregate and per-connection spend
    // (issue #83) so retries/catches/failures debit the ceiling ledger.
    if cancel.is_cancelled() {
        return Err(
            revoked_spend_error(session, HarnessError::new(HarnessErrorKind::Cancelled)).await,
        );
    }
    if Instant::now() >= deadline {
        return Err(
            revoked_spend_error(session, HarnessError::new(HarnessErrorKind::Timeout)).await,
        );
    }
    // Writable-disk quota baseline: `/workspace` growth is measured above
    // its pre-run checkout size; `/out` starts empty (quota = its total).
    // Measured on the blocking pool: the walk is filesystem I/O.
    let workspace_baseline = workspace_size(workspace_dir).await;
    let mut child = cmd
        .spawn()
        .map_err(|e| launch_err(format!("failed to spawn bwrap: {e}"), true))?;
    let stdout_task = spawn_tail_reader(child.stdout.take(), max_output_bytes.get(), stdout_mode);
    let stderr_task =
        spawn_tail_reader(child.stderr.take(), max_output_bytes.get(), StdoutMode::Raw);

    // Proxy-observed spend is carried on every failure path too, so a
    // timed-out/cancelled attempt still debits the run. The snapshot is
    // taken *after* revoking the grant (see `revoke_and_snapshot`).
    let mut quota_tick = tokio::time::interval(SANDBOX_QUOTA_CHECK_INTERVAL);
    quota_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let status = loop {
        tokio::select! {
            () = cancel.cancelled() => {
                kill_and_reap(&mut child).await;
                stdout_task.abort();
                stderr_task.abort();
                return Err(
                    revoked_spend_error(session, HarnessError::new(HarnessErrorKind::Cancelled)).await,
                );
            }
            () = tokio::time::sleep_until(deadline) => {
                kill_and_reap(&mut child).await;
                stdout_task.abort();
                stderr_task.abort();
                return Err(
                    revoked_spend_error(session, HarnessError::new(HarnessErrorKind::Timeout)).await,
                );
            }
            _ = quota_tick.tick() => {
                // Quota check on the blocking pool; awaiting it delays
                // cancel/deadline handling by at most one walk, which
                // early-exits as soon as the quota is exceeded.
                if over_disk_quota(workspace_dir, out_dir, workspace_baseline).await {
                    kill_and_reap(&mut child).await;
                    stdout_task.abort();
                    stderr_task.abort();
                    let quota_error = HarnessError::new(HarnessErrorKind::WorkspaceFailed {
                        message: format!(
                            "sandbox exceeded writable disk quota of {SANDBOX_WRITABLE_QUOTA_BYTES} bytes on /workspace or /out"
                        ),
                        retryable: false,
                    });
                    return Err(revoked_spend_error(session, quota_error).await);
                }
            }
            wait_res = child.wait() => break wait_res,
        }
    };
    let status = match status {
        Ok(status) => status,
        Err(e) => {
            stdout_task.abort();
            stderr_task.abort();
            let wait_error = launch_err(format!("failed waiting for bwrap child: {e}"), true);
            return Err(revoked_spend_error(session, wait_error).await);
        }
    };
    let usage_snapshot = revoke_and_snapshot(session.token_guard.take()).await;
    let proxy_cost = proxy_known_cost(usage_snapshot.as_ref());
    let llm_debits = provider_debits(usage_snapshot.as_ref(), &session.scoped_connections);

    let stdout_capture =
        join_tail_reader(stdout_task, "stdout", proxy_cost, llm_debits.clone()).await?;
    let stderr_capture = join_tail_reader(stderr_task, "stderr", proxy_cost, llm_debits).await?;

    let (exit_code, stdout, stderr, omp_cost, structured_output) = finish_captured_output(
        status,
        stdout_capture,
        &stderr_capture,
        max_output_bytes,
        stdout_mode,
        &session.redaction_secrets,
    );

    Ok(CapturedOutput {
        exit_code,
        stdout,
        stderr,
        omp_cost,
        structured_output,
        usage_snapshot,
        proxy_cost,
    })
}

fn apply_proxy_bwrap_args(
    cmd: &mut Command,
    config: &BubblewrapConfig,
    socket_path: &Path,
    models_yml_path: Option<&Path>,
) {
    cmd.arg("--dir").arg("/home/sandbox/.factory");
    cmd.arg("--bind")
        .arg(socket_path)
        .arg(PROXY_SOCKET_SANDBOX_PATH);
    cmd.arg("--ro-bind")
        .arg(&config.bridge_bin)
        .arg(BRIDGE_SANDBOX_PATH);
    if let Some(models_path) = models_yml_path {
        cmd.arg("--dir").arg("/home/sandbox/.omp");
        cmd.arg("--dir").arg("/home/sandbox/.omp/agent");
        cmd.arg("--ro-bind")
            .arg(models_path)
            .arg("/home/sandbox/.omp/agent/models.yml");
    }
    let proxy_env = format!("http://127.0.0.1:{SANDBOX_PROXY_PORT}");
    for var in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        cmd.arg("--setenv").arg(var).arg(&proxy_env);
    }
    for var in ["NO_PROXY", "no_proxy"] {
        cmd.arg("--setenv").arg(var).arg("127.0.0.1,localhost");
    }
}

fn resolve_sandbox_command(
    req: &HarnessRequest,
) -> Result<(Vec<String>, factory_core::model::OutputByteLimit), HarnessError> {
    match &req.command {
        HarnessCommand::OmpYolo {
            prompt,
            model,
            max_cost_usd,
            max_time,
            output_schema,
            max_output_bytes,
            ..
        } => Ok((
            build_omp_yolo_argv(
                OMP_SANDBOX_PATH,
                prompt,
                model,
                *max_cost_usd,
                *max_time,
                output_schema.as_deref(),
                &req.skills
                    .iter()
                    .map(|s| format!("/home/sandbox/.omp/agent/skills/{}/SKILL.md", s.name))
                    .collect::<Vec<_>>(),
                &req.mcp_servers.iter().map(|s| s.name.clone()).collect::<Vec<_>>(),
            ),
            *max_output_bytes,
        )),
        HarnessCommand::Command {
            argv,
            env,
            max_output_bytes,
        } => {
            if argv.is_empty() {
                return Err(launch_err("empty command argv", false));
            }
            crate::bwrap_env::validate_runtime_env(env).map_err(|msg| launch_err(msg, false))?;
            Ok((argv.clone(), *max_output_bytes))
        }
        HarnessCommand::GitPublish => Err(launch_err(
            "git_publish must execute host-side, not inside sandbox",
            false,
        )),
    }
}

fn reconcile_and_log_cost(
    req: &HarnessRequest,
    usage_snapshot: Option<&crate::proxy::GrantUsageSnapshot>,
    omp_cost: Option<CostUsd>,
) -> Option<CostUsd> {
    match usage_snapshot {
        Some(usage) => {
            tracing::info!(
                run_id = %req.run_id,
                task_id = %req.task_id,
                proxy_requests = usage.requests,
                proxy_input_tokens = usage.tokens.input_tokens,
                proxy_output_tokens = usage.tokens.output_tokens,
                proxy_known_cost_micros = usage.known_cost_usd.as_micros(),
                proxy_cost_authoritative = usage.cost_authoritative,
                "credential proxy grant usage at task end"
            );
            reconcile_task_cost(usage, omp_cost)
        }
        None => omp_cost,
    }
}

async fn maybe_publish_worktree(
    workspace_dir: &Path,
    req: &HarnessRequest,
    exit_code: i32,
    git_auth: Option<&GitAuth>,
    proxy_cost: Option<CostUsd>,
) -> Result<(Option<String>, Option<String>), HarnessError> {
    if exit_code != 0 || !matches!(req.workspace_mode, WorkspaceMode::WritableWorktree) {
        return Ok((None, None));
    }
    let Some(target_ref) = &req.publish_revision_ref else {
        return Ok((None, None));
    };
    let sha = git::publish_revision(
        workspace_dir,
        &req.repo_url,
        target_ref,
        &format!("factory: run {} task {}", req.run_id, req.task_id),
        git_auth,
    )
    .await
    .map_err(|e| e.with_observed_cost(proxy_cost))?;
    Ok((Some(target_ref.clone()), Some(sha)))
}

/// Per-connection spend attribution (issue #52 Phase 2): env-global
/// providers have no connection and are never attributed. The
/// provider→connection binding comes from the resolved grant configs
/// (`scoped_connections`), not from re-deriving a map over the request's
/// offers — so a duplicate offer bills the connection whose credential
/// was actually minted (issue #83: the old `HashMap::collect` kept the
/// *last* offer while grant minting kept the *first*).
fn provider_debits(
    usage_snapshot: Option<&crate::proxy::GrantUsageSnapshot>,
    scoped_connections: &[(Provider, Option<uuid::Uuid>)],
) -> Vec<(uuid::Uuid, CostUsd)> {
    let Some(usage) = usage_snapshot else {
        return Vec::new();
    };
    Provider::ALL
        .iter()
        .zip(usage.known_cost_by_provider)
        .filter_map(|(provider, cost)| {
            if cost.is_zero() {
                None
            } else {
                scoped_connections
                    .iter()
                    .find(|(p, _)| p == provider)
                    .and_then(|(_, conn)| *conn)
                    .map(|id| (id, cost))
            }
        })
        .collect()
}

fn attribute_provider_costs(
    usage_snapshot: Option<&crate::proxy::GrantUsageSnapshot>,
    scoped_providers: &[Provider],
    scoped_connections: &[(Provider, Option<uuid::Uuid>)],
    outcome: &mut TaskOutcome,
) {
    outcome.llm_provider_costs = provider_debits(usage_snapshot, scoped_connections);
    outcome.llm_provider_id = match scoped_providers {
        [only] => scoped_connections
            .iter()
            .find(|(p, _)| p == only)
            .and_then(|(_, conn)| *conn),
        _ => None,
    };
}

async fn collect_artifacts(
    out_dir: &Path,
    expected_output_artifacts: &[factory_core::ids::RelativeArtifactPath],
    redaction_secrets: &[String],
    proxy_cost: Option<CostUsd>,
    llm_debits: Vec<(uuid::Uuid, CostUsd)>,
) -> Result<Vec<(factory_core::ids::RelativeArtifactPath, Vec<u8>)>, HarnessError> {
    let out_dir = out_dir.to_path_buf();
    let rel_paths = expected_output_artifacts.to_vec();
    let secrets = redaction_secrets.to_vec();
    let collected = tokio::task::spawn_blocking(move || {
        let mut out = Vec::with_capacity(rel_paths.len());
        for rel in &rel_paths {
            let bytes = read_bounded_artifact(&out_dir, rel, MAX_ARTIFACT_BYTES)?;
            // Byte-slice redaction: binary artifacts pass through unchanged
            // except for secret byte sequences (no UTF-8 lossy corruption).
            let redacted = redact_bytes(&bytes, &secrets);
            // Redaction can expand (short secret -> `[REDACTED]`): re-check
            // the cap post-redaction instead of persisting oversize bytes.
            if redacted.len() > MAX_ARTIFACT_BYTES {
                return Err(factory_core::error::DomainError::ArtifactTooLarge {
                    path: rel.as_str().clone(),
                    max_bytes: MAX_ARTIFACT_BYTES,
                });
            }
            out.push((rel.clone(), redacted));
        }
        Ok::<_, factory_core::error::DomainError>(out)
    });
    let artifacts = tokio::time::timeout(std::time::Duration::from_secs(30), collected)
        .await
        .map_err(|_| {
            launch_err("artifact collection timed out", true)
                .with_observed_spend(proxy_cost, llm_debits.clone())
        })?
        .map_err(|e| {
            launch_err(format!("artifact collection task failed: {e}"), true)
                .with_observed_spend(proxy_cost, llm_debits.clone())
        })?
        .map_err(|e| HarnessError::from(e).with_observed_spend(proxy_cost, llm_debits.clone()))?;
    Ok(artifacts)
}

async fn maybe_create_change_request(
    forge: Option<&HttpForgeBroker>,
    req: &HarnessRequest,
    exit_code: i32,
    proxy_cost: Option<CostUsd>,
) -> Result<Option<String>, HarnessError> {
    if exit_code != 0 {
        return Ok(None);
    }
    let Some(input) = &req.change_request else {
        return Ok(None);
    };
    let Some(broker) = forge else {
        return Err(launch_err(
            "change request requested but no forge broker is configured",
            false,
        )
        .with_observed_cost(proxy_cost));
    };
    let target = broker.resolve_target(&req.repo_url).map_err(|e| {
        launch_err(format!("cannot resolve forge for repo_url: {e}"), false)
            .with_observed_cost(proxy_cost)
    })?;
    let created = broker
        .create_change_request(&target, input)
        .await
        .map_err(|e| {
            launch_err(
                format!("forge change-request creation failed: {e}"),
                matches!(e, factory_core::forge::ForgeError::Api),
            )
            .with_observed_cost(proxy_cost)
        })?;
    Ok(Some(created.url))
}

fn spawn_tail_reader<R: AsyncRead + Unpin + Send + 'static>(
    handle: Option<R>,
    max_bytes: usize,
    mode: StdoutMode,
) -> tokio::task::JoinHandle<Result<StreamCapture, HarnessError>> {
    tokio::spawn(async move {
        let Some(r) = handle else {
            return Ok(StreamCapture {
                tail: TailReadOutput {
                    bytes: Vec::new(),
                    total_bytes: 0,
                    truncated: false,
                },
                omp_summary: match mode {
                    StdoutMode::OmpJsonStream => Some(OmpStreamSummary::default()),
                    StdoutMode::Raw => None,
                },
            });
        };
        match mode {
            StdoutMode::Raw => {
                let tail = read_tail_async(r, max_bytes, |_| {}).await.map_err(|e| {
                    launch_err(format!("failed reading harness stream: {e}"), false)
                })?;
                Ok(StreamCapture {
                    tail,
                    omp_summary: None,
                })
            }
            StdoutMode::OmpJsonStream => {
                let mut parser = OmpStreamParser::new(MAX_OMP_LINE_PARSE_BYTES.max(max_bytes));
                let tail = read_tail_async(r, max_bytes, |chunk| parser.push(chunk))
                    .await
                    .map_err(|e| {
                        launch_err(format!("failed reading harness stream: {e}"), false)
                    })?;
                Ok(StreamCapture {
                    tail,
                    omp_summary: Some(parser.finish()),
                })
            }
        }
    })
}

async fn join_tail_reader(
    task: tokio::task::JoinHandle<Result<StreamCapture, HarnessError>>,
    stream_name: &str,
    proxy_cost: Option<CostUsd>,
    llm_debits: Vec<(uuid::Uuid, CostUsd)>,
) -> Result<StreamCapture, HarnessError> {
    task.await
        .map_err(|e| {
            launch_err(format!("{stream_name} task failed: {e}"), false)
                .with_observed_spend(proxy_cost, llm_debits.clone())
        })?
        .map_err(|e| e.with_llm_debits(llm_debits))
}

fn tail_truncate_str(s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len().saturating_sub(max_bytes);
    while !s.is_char_boundary(start) {
        start = start.saturating_add(1);
    }
    s.get(start..).unwrap_or_default().to_owned()
}

/// Read-only toolchain binds exposed to `Command` sandboxes, as
/// `((flag, host_path, sandbox_path))` triples.
///
/// Binds come only from the operator-configured, dedicated sanitized
/// `toolchain_dir` (explicit opt-in via `BubblewrapConfig::toolchain_dir`
/// / `FACTORY_TOOLCHAIN_DIR`) with this layout:
///
/// ```text
/// <toolchain_dir>/cargo/bin        -> /home/sandbox/.cargo/bin
/// <toolchain_dir>/cargo/registry   -> /home/sandbox/.cargo/registry
/// <toolchain_dir>/rustup           -> /home/sandbox/.rustup
/// ```
///
/// The operator prepares that tree as a sanitized copy (toolchains and
/// the public crate cache only). The worker's `$HOME/.cargo` is never
/// discovered: `cargo/git` checkouts (private source and credentialed
/// remote URLs), `credentials.toml`/`config.toml`, and other tenants'
/// cached crates therefore cannot leak into a sandbox. The sandbox
/// `.cargo` root itself is sandbox-local (on the `/home/sandbox` tmpfs),
/// so cargo can still write its global-cache/lock state without touching
/// the host.
fn toolchain_binds(
    toolchain_dir: Option<&Path>,
    is_command: bool,
) -> Vec<(&'static str, PathBuf, &'static str)> {
    let Some(root) = toolchain_dir.filter(|_| is_command) else {
        return Vec::new();
    };
    let mut binds = Vec::new();
    for (name, sandbox_path) in [
        ("bin", "/home/sandbox/.cargo/bin"),
        ("registry", "/home/sandbox/.cargo/registry"),
    ] {
        let src = root.join("cargo").join(name);
        if src.is_dir() {
            binds.push(("--ro-bind", src, sandbox_path));
        }
    }
    let rustup = root.join("rustup");
    if rustup.is_dir() {
        binds.push(("--ro-bind", rustup, "/home/sandbox/.rustup"));
    }
    binds
}

/// Proxy-known spend from a grant snapshot, if any was observed.
fn proxy_known_cost(snapshot: Option<&GrantUsageSnapshot>) -> Option<CostUsd> {
    snapshot.and_then(|s| (s.known_cost_usd > CostUsd::ZERO).then_some(s.known_cost_usd))
}

/// Revokes the token grant (if any) and snapshots its usage *after*
/// revocation, waiting a bounded moment for in-flight response pumps to
/// flush their final usage as their streams are torn down. Snapshotting
/// before revocation would race those pumps and lose their spend.
async fn revoke_and_snapshot(guard: Option<TokenGuard>) -> Option<GrantUsageSnapshot> {
    let usage = guard?.revoke();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
    while usage.in_flight.load(Ordering::SeqCst) > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    Some(usage.snapshot())
}

async fn kill_and_reap(child: &mut tokio::process::Child) {
    if let Err(err) = child.kill().await {
        tracing::warn!(error = %err, "failed to kill bwrap child process");
    }
    if let Err(err) = child.wait().await {
        tracing::warn!(error = %err, "failed to reap bwrap child process");
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BubblewrapConfig, SandboxPaths, build_bwrap_command, provider_debits, toolchain_binds,
    };
    use crate::proxy::{GrantUsageSnapshot, Provider, TokenUsage};
    use factory_core::model::{
        CostUsd, HarnessCommand, HarnessRequest, NetworkAccess, WorkspaceMode,
    };
    use std::fs;
    use std::path::{Path, PathBuf};

    #[test]
    fn provider_debits_bill_the_grant_bound_connection_not_a_duplicate_offer() {
        // Issue #83: grant minting keeps the first offer per provider, so
        // attribution must debit that same connection — never a later
        // duplicate. `scoped_connections` is built from the minted grant
        // configs, encoding exactly that choice.
        let first = uuid::Uuid::from_u128(1);
        let duplicate = uuid::Uuid::from_u128(2);
        let cost = CostUsd::try_from_micros(42_000).unwrap();
        // Provider::ALL order: find the anthropic slot.
        let idx = Provider::ALL
            .iter()
            .position(|p| *p == Provider::Anthropic)
            .unwrap();
        let mut by_provider = [CostUsd::ZERO; 5];
        by_provider[idx] = cost;
        let snapshot = GrantUsageSnapshot {
            requests: 1,
            in_flight: 0,
            reported_cost_usd: cost,
            known_cost_usd: cost,
            known_cost_by_provider: by_provider,
            tokens: TokenUsage {
                input_tokens: 0,
                output_tokens: 0,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                reasoning_tokens: 0,
            },
            cost_authoritative: true,
            mcp_requests: 0,
            mcp_auth_failures: 0,
        };
        let debits = provider_debits(Some(&snapshot), &[(Provider::Anthropic, Some(first))]);
        assert_eq!(debits, vec![(first, cost)]);
        assert_ne!(debits.first().map(|(id, _)| *id), Some(duplicate));
        // Env-global grant entries (no connection) are never debited.
        let debits = provider_debits(Some(&snapshot), &[(Provider::Anthropic, None)]);
        assert_eq!(debits, [] as [(uuid::Uuid, factory_core::model::CostUsd); 0]);
        // No snapshot: no debits.
        assert_eq!(provider_debits(None, &[(Provider::Anthropic, Some(first))]), [] as [(uuid::Uuid, factory_core::model::CostUsd); 0]);
    }

    #[test]
    fn toolchain_binds_are_explicit_opt_in_and_exclude_cargo_secrets() {
        // No opt-in: nothing is bound, even if $HOME/.cargo exists on the
        // host (this function never looks at $HOME).
        assert_eq!(
            toolchain_binds(None, true),
            [] as [(&str, PathBuf, &str); 0]
        );

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for sub in [
            "cargo/bin",
            "cargo/registry",
            "cargo/git",
            "rustup/toolchains",
        ] {
            fs::create_dir_all(root.join(sub)).unwrap();
        }
        // Secrets and private checkouts that must never be bound.
        fs::write(root.join("cargo/credentials.toml"), "secret").unwrap();
        fs::write(root.join("cargo/config.toml"), "secret").unwrap();
        fs::write(root.join("cargo/git/db-config"), "secret").unwrap();

        let binds = toolchain_binds(Some(root), true);

        assert!(binds.iter().all(|(flag, _, _)| *flag == "--ro-bind"));
        assert!(
            binds.iter().all(|(_, src, _)| src.starts_with(root)),
            "binds must come only from the explicit toolchain_dir: {binds:?}"
        );
        assert!(
            binds.iter().all(|(_, src, _)| {
                let s = src.to_string_lossy();
                !s.contains("git") && !s.contains("credentials.toml") && !s.contains("config.toml")
            }),
            "cargo/git and credential files must not be bound: {binds:?}"
        );
        assert!(
            binds.iter().all(|(_, src, _)| *src != root.join("cargo")),
            "whole cargo dir must not be bound"
        );
        let dsts: Vec<&str> = binds.iter().map(|(_, _, dst)| *dst).collect();
        assert!(dsts.contains(&"/home/sandbox/.cargo/bin"));
        assert!(dsts.contains(&"/home/sandbox/.cargo/registry"));
        assert!(dsts.contains(&"/home/sandbox/.rustup"));
        assert!(!dsts.contains(&"/home/sandbox/.cargo/git"));

        assert_eq!(
            toolchain_binds(Some(root), false),
            [] as [(&str, PathBuf, &str); 0]
        );
    }

    #[test]
    fn build_bwrap_command_severs_network_and_wraps_proxied_command() {
        let req = HarnessRequest {
            run_id: factory_core::ids::RunId::new(),
            task_id: factory_core::ids::TaskId::new(),
            external_id: factory_core::ids::ExternalExecutionId::parse("test-exec").unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            input_commit_or_ref: "main".to_owned(),
            workspace_mode: WorkspaceMode::ReadOnly,
            network_access: NetworkAccess::Enabled,
            command: HarnessCommand::Command {
                argv: vec!["cargo".to_owned(), "test".to_owned()],
                env: std::collections::BTreeMap::new(),
                max_output_bytes: factory_core::model::OutputByteLimit::try_new(4 * 1024 * 1024)
                    .unwrap(),
            },
            input_files: Vec::new(),
            expected_output_artifacts: Vec::new(),
            publish_revision_ref: None,
            change_request: None,
            llm_credentials: Vec::new(),
            mcp_servers: Vec::new(),
            skills: Vec::new(),
        };
        let cmd = build_bwrap_command(
            &BubblewrapConfig::default(),
            &req,
            &["cargo".to_owned(), "test".to_owned()],
            SandboxPaths {
                workspace_dir: Path::new("/tmp/ws"),
                in_dir: Path::new("/tmp/in"),
                out_dir: Path::new("/tmp/out"),
                proxy_socket_host_path: Some(Path::new("/tmp/proxy.sock")),
                models_yml_path: None,
                mcp_json_path: None,
                mcp_config_yml_path: None,
                skills_dir: None,
            },
        );
        let args: Vec<&str> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_str().unwrap())
            .collect();
        assert!(args.contains(&"--clearenv"));
        // /etc/ssl is never bound whole (that would expose /etc/ssl/private);
        // only the public CA bundle files are.
        assert!(
            !args.contains(&"/etc/ssl"),
            "whole /etc/ssl bound: {args:?}"
        );
        if Path::new("/etc/ssl/certs").exists() {
            assert!(
                args.windows(3)
                    .any(|w| w == ["--ro-bind", "/etc/ssl/certs", "/etc/ssl/certs"]),
                "CA bundle not bound: {args:?}"
            );
        }
        assert!(args.contains(&"--unshare-net"));
        assert!(
            args.windows(3)
                .any(|w| w == ["--ro-bind", "/tmp/ws", "/workspace"])
        );
        assert!(args.windows(3).any(|w| w
            == [
                "--bind",
                "/tmp/proxy.sock",
                "/home/sandbox/.factory/proxy.sock"
            ]));
        let tail: Vec<&str> = args
            .iter()
            .rev()
            .take(2)
            .copied()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        assert_eq!(tail, ["cargo", "test"]);
    }

    #[tokio::test]
    async fn git_publish_runs_host_side_without_spawning_bwrap() {
        use factory_core::ports::HarnessRunner as _;

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        let sh_git = |args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .current_dir(&src)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        sh_git(&["init", "-q", "-b", "main", "."]);
        sh_git(&["config", "user.email", "a@b"]);
        sh_git(&["config", "user.name", "t"]);
        fs::write(src.join("f.txt"), "hello\n").unwrap();
        sh_git(&["add", "."]);
        sh_git(&["commit", "-qm", "init"]);
        let head_sha = sh_git(&["rev-parse", "HEAD"]).trim().to_owned();

        let runner = super::BubblewrapRunner::new(BubblewrapConfig {
            bwrap_bin: PathBuf::from("/nonexistent/bwrap"),
            ..BubblewrapConfig::default()
        });
        let run_id = factory_core::ids::RunId::new();
        let target_ref = format!("refs/heads/factory/{run_id}");
        let req = HarnessRequest {
            run_id,
            task_id: factory_core::ids::TaskId::new(),
            external_id: factory_core::ids::ExternalExecutionId::parse("publish-test").unwrap(),
            repo_url: src.to_string_lossy().into_owned(),
            input_commit_or_ref: head_sha.clone(),
            workspace_mode: WorkspaceMode::WritableWorktree,
            network_access: NetworkAccess::Enabled,
            command: HarnessCommand::GitPublish,
            input_files: Vec::new(),
            expected_output_artifacts: Vec::new(),
            publish_revision_ref: Some(target_ref.clone()),
            change_request: None,
            llm_credentials: Vec::new(),
            mcp_servers: Vec::new(),
            skills: Vec::new(),
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let outcome = runner
            .execute(req, deadline, tokio_util::sync::CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(outcome.exit_code, 0);
        assert_eq!(
            outcome.output_revision_ref.as_deref(),
            Some(target_ref.as_str())
        );
        assert_eq!(
            outcome.output_commit_sha.as_deref(),
            Some(head_sha.as_str())
        );
        assert_eq!(sh_git(&["rev-parse", &target_ref]).trim(), head_sha);
    }

    #[tokio::test]
    async fn spawn_tail_reader_retains_bounded_tail_and_extracts_omp_summary() {
        let ok = super::spawn_tail_reader(
            Some(std::io::Cursor::new(b"hello".to_vec())),
            5,
            super::StdoutMode::Raw,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(ok.tail.bytes, b"hello");
        assert!(!ok.tail.truncated);

        let truncated = super::spawn_tail_reader(
            Some(std::io::Cursor::new(b"hello!".to_vec())),
            5,
            super::StdoutMode::Raw,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(truncated.tail.bytes, b"ello!");
        assert_eq!(truncated.tail.total_bytes, 6);
        assert!(truncated.tail.truncated);

        // Even when both the cost line and the final `agent_end` envelope exceed the
        // retained tail cap, draining the pipe extracts both cost_usd and yield output.
        let envelope = serde_json::json!({
            "type": "agent_end",
            "messages": [
                {
                    "role": "assistant",
                    "content": [{"type": "text", "text": "x".repeat(512)}]
                },
                {
                    "role": "toolResult",
                    "toolName": "yield",
                    "isError": false,
                    "details": {
                        "status": "success",
                        "data": {"verdict": "approved"}
                    }
                }
            ]
        });
        let stream =
            format!("{{\"type\":\"turn_end\",\"usage\":{{\"cost_usd\":0.33}}}}\n{envelope}\n");
        let captured = super::spawn_tail_reader(
            Some(std::io::Cursor::new(stream.as_bytes().to_vec())),
            128,
            super::StdoutMode::OmpJsonStream,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(captured.tail.truncated);
        assert!(captured.tail.bytes.len() <= 128);
        let summary = captured.omp_summary.unwrap();
        assert_eq!(
            summary.cost_usd,
            Some(factory_core::model::CostUsd::try_from_micros(330_000).unwrap())
        );
        assert_eq!(
            summary.structured_output,
            Some(serde_json::json!({"verdict": "approved"}))
        );
    }

    #[test]
    fn tail_truncate_str_respects_utf8_boundaries() {
        assert_eq!(super::tail_truncate_str("hello".to_owned(), 5), "hello");
        assert_eq!(super::tail_truncate_str("éabc".to_owned(), 4), "abc");
    }

    #[test]
    fn build_bwrap_command_kills_child_on_drop() {
        let req = HarnessRequest {
            run_id: factory_core::ids::RunId::new(),
            task_id: factory_core::ids::TaskId::new(),
            external_id: factory_core::ids::ExternalExecutionId::parse("test-exec").unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            input_commit_or_ref: "main".to_owned(),
            workspace_mode: WorkspaceMode::ReadOnly,
            network_access: NetworkAccess::Disabled,
            command: HarnessCommand::Command {
                argv: vec!["true".to_owned()],
                env: std::collections::BTreeMap::new(),
                max_output_bytes: factory_core::model::OutputByteLimit::try_new(1024).unwrap(),
            },
            input_files: Vec::new(),
            expected_output_artifacts: Vec::new(),
            publish_revision_ref: None,
            change_request: None,
            llm_credentials: Vec::new(),
            mcp_servers: Vec::new(),
            skills: Vec::new(),
        };
        let cmd = build_bwrap_command(
            &BubblewrapConfig::default(),
            &req,
            &["true".to_owned()],
            SandboxPaths {
                workspace_dir: Path::new("/tmp/ws"),
                in_dir: Path::new("/tmp/in"),
                out_dir: Path::new("/tmp/out"),
                proxy_socket_host_path: None,
                models_yml_path: None,
                mcp_json_path: None,
                mcp_config_yml_path: None,
                skills_dir: None,
            },
        );
        assert!(cmd.get_kill_on_drop());
    }

    #[test]
    fn default_bridge_bin_is_always_absolute() {
        assert!(super::default_bridge_bin().is_absolute());
    }

    #[test]
    fn resolve_sandbox_command_returns_error_on_git_publish() {
        let req = HarnessRequest {
            run_id: factory_core::ids::RunId::new(),
            task_id: factory_core::ids::TaskId::new(),
            external_id: factory_core::ids::ExternalExecutionId::parse("test-exec").unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            input_commit_or_ref: "main".to_owned(),
            workspace_mode: WorkspaceMode::WritableWorktree,
            network_access: NetworkAccess::Enabled,
            command: HarnessCommand::GitPublish,
            input_files: Vec::new(),
            expected_output_artifacts: Vec::new(),
            publish_revision_ref: None,
            change_request: None,
            llm_credentials: Vec::new(),
            mcp_servers: Vec::new(),
            skills: Vec::new(),
        };
        assert!(super::resolve_sandbox_command(&req).is_err());
    }
}
