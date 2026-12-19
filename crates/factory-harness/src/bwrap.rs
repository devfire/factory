use crate::forge::HttpForgeBroker;
use crate::git;
use crate::omp::{build_omp_yolo_argv, parse_omp_json_stdout};
use crate::path::{read_bounded_artifact, write_input_file};
use crate::proxy::{
    CredentialProxy, EgressHost, GrantLimits, GrantUsageSnapshot, Provider, ProviderConfig,
    TokenGuard, reconcile_task_cost, redact_json_value, redact_secrets, render_models_yml,
    resolve_grant_scope,
};
use async_trait::async_trait;
use factory_core::error::HarnessError;
use factory_core::forge::ForgeBroker as _;
use factory_core::model::{
    CostUsd, HarnessCommand, HarnessRequest, MAX_ARTIFACT_BYTES,
    NetworkAccess, TaskOutcome, WorkspaceMode,
};
use factory_core::ports::HarnessRunner;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tempfile::tempdir;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::OnceCell;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Maximum captured stdout/stderr bytes per stream (4 MiB).
const MAX_STREAM_BYTES: usize = 4 * 1024 * 1024;
const OMP_SANDBOX_PATH: &str = "/opt/factory/bin/omp";
const BRIDGE_SANDBOX_PATH: &str = "/opt/factory/bin/factory-netbridge";
/// Loopback port inside the sandbox that the netbridge listens on; the only
/// network endpoint a network-enabled sandbox can reach.
const SANDBOX_PROXY_PORT: u16 = 43117;
const PROXY_SOCKET_SANDBOX_PATH: &str = "/home/sandbox/.factory/proxy.sock";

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
    /// Hard per-task proxy caps (request count + concurrency) minted into
    /// every grant. Request-body size is capped inside the proxy; USD
    /// enforcement there is soft/post-hoc (provider-reported cost only).
    pub proxy_grant_limits: GrantLimits,
    /// Host-side forge broker (issue #11). `None` disables brokered git
    /// credentials and change-request creation; workflows requesting a
    /// change request then fail closed.
    pub forge: Option<Arc<HttpForgeBroker>>,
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
            proxy_grant_limits: GrantLimits::default(),
            forge: None,
        }
    }
}

fn default_bridge_bin() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("factory-netbridge")))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from("factory-netbridge"))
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
                CredentialProxy::new()
                .map(Arc::new)
                .map_err(|e| HarnessError::LaunchFailed {
                    message: format!("failed to start LLM credential proxy: {e}"),
                    retryable: true,
                    cost_usd: None,
                })
            })
            .await
            .map(Arc::clone)
    }
}

#[async_trait]
impl HarnessRunner for BubblewrapRunner {
    // Cohesive sandbox setup/execution/teardown sequence; splitting it would scatter shared state across helpers.
    #[allow(clippy::too_many_lines)]
    async fn execute(
        &self,
        req: HarnessRequest,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<TaskOutcome, HarnessError> {
        let scratch = tempdir().map_err(|e| HarnessError::WorkspaceFailed {
            message: format!("failed to create scratch dir: {e}"),
            retryable: true,
            cost_usd: None,
        })?;
        let workspace_dir = scratch.path().join("workspace");
        let out_dir = scratch.path().join("out");
        let in_dir = scratch.path().join("in");

        std::fs::create_dir_all(&out_dir).map_err(|e| HarnessError::WorkspaceFailed {
            message: format!("failed to create /out dir: {e}"),
            retryable: true,
            cost_usd: None,
        })?;
        std::fs::create_dir_all(&in_dir).map_err(|e| HarnessError::WorkspaceFailed {
            message: format!("failed to create /in dir: {e}"),
            retryable: true,
            cost_usd: None,
        })?;

        // Brokered credentials (issue #11): host git authenticates with a
        // repo-scoped token via GIT_ASKPASS env; the sandbox never sees it.
        // Forge tokens join the redaction set (same discipline as proxy
        // secrets) so they cannot leak via captured output/artifacts.
        let git_auth = self
            .config
            .forge
            .as_ref()
            .and_then(|b| b.git_auth_for(&req.repo_url));
        git::checkout_revision(
            &req.repo_url,
            &req.input_commit_or_ref,
            &workspace_dir,
            git_auth.as_ref(),
        )
        .await?;

        for (rel_path, body) in &req.input_files {
            write_input_file(&in_dir, rel_path, body)?;
        }

        let inner_argv = match &req.command {
            HarnessCommand::OmpYolo {
                prompt,
                model,
                max_cost_usd,
                max_time,
                output_schema,
                ..
            } => build_omp_yolo_argv(
                OMP_SANDBOX_PATH,
                prompt,
                model,
                *max_cost_usd,
                *max_time,
                output_schema.as_deref(),
            ),
            HarnessCommand::Command { argv } => {
                if argv.is_empty() {
                    return Err(HarnessError::LaunchFailed {
                        message: "empty command argv".to_owned(),
                        retryable: false,
                        cost_usd: None,
                    });
                }
                argv.clone()
            }
        };

        // Credential proxy + severed network: network-enabled states get a
        // per-task grant served on a Unix socket bind-mounted into the
        // sandbox (the sandbox itself is always `--unshare-net`; the only
        // reachable endpoint is the bridged proxy port). `OmpYolo` states
        // additionally get the ephemeral token in a read-only `models.yml`;
        // `Command` states get an egress-only grant with no token material.
        // The guard revokes the grant on every exit path of this function.
        let mut token_guard: Option<TokenGuard> = None;
        let mut redaction_secrets: Vec<String> = Vec::new();
        let mut models_yml_path: Option<PathBuf> = None;
        let mut proxy_socket_host_path: Option<PathBuf> = None;
        // Provider -> tenant connection pin (issue #52 Phase 2), for
        // per-connection spend attribution in the outcome.
        let offer_providers: std::collections::HashMap<Provider, _> = req
            .llm_credentials
            .iter()
            .filter_map(|offer| {
                Provider::from_kind_str(offer.kind.as_str())
                    .map(|provider| (provider, offer.connection_id))
            })
            .collect();
        let mut scoped_providers: Vec<Provider> = Vec::new();
        if self.config.llm_proxy_enabled
            && matches!(req.network_access, NetworkAccess::Enabled)
        {
            let proxy = self.credential_proxy().await?;
            let (grant_configs, allowed_model, max_cost) = match &req.command {
                HarnessCommand::OmpYolo {
                    model, max_cost_usd, ..
                } => {
                    // Tenant-bound credentials first (decrypted at task
                    // start by the worker); trusted env-global configs
                    // (explicit deployment opt-in, wired as
                    // `proxy_providers`) fill providers the tenant did
                    // not bind — never the reverse (issue #52 Phase 2).
                    let mut merged: Vec<ProviderConfig> = Vec::new();
                    for offer in &req.llm_credentials {
                        // Federated Bedrock (Phase 3): region-scoped
                        // runtime upstream + SigV4 credentials; the
                        // api_key slot stays empty (no bearer key).
                        if let Some(federated) = &offer.federated {
                            let provider = Provider::Bedrock;
                            if merged.iter().any(|c| c.provider == provider) {
                                tracing::warn!(
                                    provider = %provider,
                                    "duplicate tenant credential for provider; keeping the first"
                                );
                                continue;
                            }
                            match url::Url::parse(&format!(
                                "https://bedrock-runtime.{}.amazonaws.com",
                                federated.region
                            )) {
                                Ok(upstream_base) => merged.push(ProviderConfig {
                                    provider,
                                    upstream_base,
                                    api_key: secrecy::SecretString::from(String::new()),
                                    bedrock: Some(crate::proxy::BedrockAuth {
                                        access_key_id: federated.access_key_id.clone(),
                                        secret_access_key: federated.secret_access_key.clone(),
                                        session_token: federated.session_token.clone(),
                                        region: federated.region.clone(),
                                    }),
                                }),
                                Err(err) => {
                                    tracing::warn!(
                                        provider = %provider,
                                        error = %err,
                                        "skipping tenant credential with invalid bedrock upstream"
                                    );
                                }
                            }
                            continue;
                        }
                        match Provider::from_kind_str(offer.kind.as_str()) {
                            Some(provider) if !merged.iter().any(|c| c.provider == provider) => {
                                match url::Url::parse(provider.default_upstream()) {
                                    Ok(upstream_base) => merged.push(ProviderConfig {
                                        provider,
                                        upstream_base,
                                        api_key: offer.secret.clone(),
                                        bedrock: None,
                                    }),
                                    Err(err) => {
                                        tracing::warn!(
                                            provider = %provider,
                                            error = %err,
                                            "skipping tenant credential with invalid default upstream"
                                        );
                                    }
                                }
                            }
                            Some(provider) => {
                                tracing::warn!(
                                    provider = %provider,
                                    "duplicate tenant credential for provider; keeping the first"
                                );
                            }
                            None => {
                                tracing::warn!(
                                    kind = offer.kind.as_str(),
                                    "tenant credential kind has no proxy provider (Phase 3)"
                                );
                            }
                        }
                    }
                    let env_configs = self
                        .config
                        .proxy_providers
                        .clone()
                        .unwrap_or_else(ProviderConfig::from_env);
                    for config in env_configs {
                        if !merged.iter().any(|c| c.provider == config.provider) {
                            merged.push(config);
                        }
                    }
                    let available: Vec<Provider> =
                        merged.iter().map(|c| c.provider).collect();
                    let (scoped, allowed) =
                        resolve_grant_scope(model, &available).map_err(|err| {
                            HarnessError::LaunchFailed {
                                message: format!(
                                    "llm provider scope resolution failed: {err}"
                                ),
                                retryable: false,
                                cost_usd: None,
                            }
                        })?;
                    let scoped_configs: Vec<ProviderConfig> = merged
                        .into_iter()
                        .filter(|c| scoped.contains(&c.provider))
                        .collect();
                    scoped_providers = scoped;
                    (scoped_configs, Some(allowed), *max_cost_usd)
                }
                HarnessCommand::Command { .. } => (Vec::new(), None, CostUsd::ZERO),
            };
            let grant_providers: Vec<Provider> =
                grant_configs.iter().map(|c| c.provider).collect();
            if grant_providers.is_empty() && self.config.egress_allowlist.is_empty() {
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
                let ttl = deadline.saturating_duration_since(Instant::now());
                let mut guard = proxy
                    .mint(
                        grant_configs.clone(),
                        allowed_model,
                        max_cost,
                        self.config.egress_allowlist.clone(),
                        self.config.proxy_grant_limits,
                        ttl,
                        format!("{}/{}", req.run_id, req.task_id),
                    )
                    .map_err(|e| HarnessError::LaunchFailed {
                        message: format!("failed to mint LLM proxy token: {e}"),
                        retryable: true,
                        cost_usd: None,
                    })?;
                let socket_path = scratch.path().join("proxy.sock");
                guard.serve_task_socket(&socket_path).map_err(|e| {
                    HarnessError::LaunchFailed {
                        message: format!("failed to serve task proxy socket: {e}"),
                        retryable: true,
                        cost_usd: None,
                    }
                })?;
                proxy_socket_host_path = Some(socket_path);
                if matches!(req.command, HarnessCommand::OmpYolo { .. })
                    && !grant_providers.is_empty()
                {
                    let agent_dir = scratch.path().join("omp_agent");
                    std::fs::create_dir_all(&agent_dir).map_err(|e| {
                        HarnessError::WorkspaceFailed {
                            message: format!("failed to create omp agent dir: {e}"),
                            retryable: true,
                            cost_usd: None,
                        }
                    })?;
                    let models_path = agent_dir.join("models.yml");
                    std::fs::write(
                        &models_path,
                        render_models_yml(
                            &format!("http://127.0.0.1:{SANDBOX_PROXY_PORT}"),
                            guard.token(),
                            &grant_providers,
                        ),
                    )
                    .map_err(|e| HarnessError::WorkspaceFailed {
                        message: format!("failed to write omp models.yml: {e}"),
                        retryable: true,
                        cost_usd: None,
                    })?;
                    // Per-task redaction set (issue #52 Phase 2): only
                    // this grant's materialized secrets, dropped with
                    // the task — never a worker-global list.
                    redaction_secrets = grant_configs
                        .iter()
                        .flat_map(ProviderConfig::secret_values)
                        .collect();
                    redaction_secrets.push(guard.token().to_owned());
                    models_yml_path = Some(models_path);
                }
                token_guard = Some(guard);
            }
        }
        // Defence in depth: also scrub real provider keys from captured
        // output — both explicitly configured proxy credentials (for any
        // command kind, not only proxied OmpYolo) and worker-environment
        // keys loaded once at runner construction.
        if let Some(providers) = &self.config.proxy_providers {
            for provider in providers {
                for value in provider.secret_values() {
                    if !value.is_empty() && !redaction_secrets.contains(&value) {
                        redaction_secrets.push(value);
                    }
                }
            }
        }
        for value in &self.env_secret_values {
            if !redaction_secrets.contains(value) {
                redaction_secrets.push(value.clone());
            }
        }
        // Forge tokens (issue #11): same redaction discipline as proxy
        // secrets — host-side only, scrubbed from all captured output.
        if let Some(broker) = &self.config.forge {
            for value in broker.token_values() {
                if !value.is_empty() && !redaction_secrets.contains(&value) {
                    redaction_secrets.push(value);
                }
            }
        }

        let mut cmd = Command::new(&self.config.bwrap_bin);
        // The host-side bwrap process itself must never inherit the real
        // provider keys (visible via /proc/<pid>/environ to same-user
        // processes); the sandbox additionally runs under `--clearenv`.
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
        // Bind only the /etc entries the sandbox needs (never the whole
        // /etc, which may carry host policy files); each is read-only.
        for etc_entry in ["ssl", "resolv.conf", "nsswitch.conf", "hosts"] {
            let src = format!("/etc/{etc_entry}");
            if PathBuf::from(&src).exists() {
                cmd.arg("--ro-bind").arg(&src).arg(&src);
            }
        }
        if PathBuf::from("/lib64").exists() {
            cmd.args(["--ro-bind", "/lib64", "/lib64"]);
        }
        // /etc/resolv.conf is commonly a symlink into /run (systemd-resolved
        // stub); bind its target too or DNS resolution fails in the sandbox.
        if let Ok(target) = std::fs::canonicalize("/etc/resolv.conf")
            && target.as_os_str() != std::ffi::OsStr::new("/etc/resolv.conf")
            && let Some(target_str) = target.to_str()
        {
            cmd.args(["--ro-bind", target_str, target_str]);
        }
        if matches!(req.command, HarnessCommand::OmpYolo { .. }) {
            cmd.arg("--ro-bind")
                .arg(&self.config.omp_bin)
                .arg(OMP_SANDBOX_PATH);
        }

        // Verify (Command) steps run the principal-supplied verify command,
        // which commonly needs the host Rust toolchain (cargo/rustc are
        // rustup shims under ~/.cargo with toolchains in ~/.rustup).
        let is_command = matches!(req.command, HarnessCommand::Command { .. });
        let host_home = std::env::var_os("HOME").map(PathBuf::from);
        let toolchain_binds = toolchain_binds(host_home.as_ref(), is_command);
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
        cmd.arg(ws_bind_flag).arg(&workspace_dir).arg("/workspace");
        cmd.arg("--ro-bind").arg(&in_dir).arg("/in");
        cmd.arg("--bind").arg(&out_dir).arg("/out");

        // bwrap 0.11.1: `--size` applies to the *next* `--tmpfs` and takes
        // a plain byte count (suffixes such as `256M` parse as zero and are
        // rejected: "--size takes a non-zero number of bytes").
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
        // The sandbox-local .cargo root (on the /home/sandbox tmpfs) must exist
        // before the read-only cargo subdir binds are layered over it.
        if toolchain_binds
            .iter()
            .any(|(_, _, dst)| dst.starts_with("/home/sandbox/.cargo/"))
        {
            cmd.arg("--dir").arg("/home/sandbox/.cargo");
        }
        for (flag, src, dst) in &toolchain_binds {
            cmd.arg(flag).arg(src).arg(dst);
        }

        // The sandbox network namespace is always severed: no direct egress
        // to arbitrary hosts, cloud metadata, or host loopback services.
        cmd.arg("--unshare-net");
        let proxied = matches!(req.network_access, NetworkAccess::Enabled)
            && proxy_socket_host_path.is_some();
        if proxied && let Some(socket_path) = &proxy_socket_host_path {
            cmd.arg("--dir").arg("/home/sandbox/.factory");
            cmd.arg("--bind")
                .arg(socket_path)
                .arg(PROXY_SOCKET_SANDBOX_PATH);
            cmd.arg("--ro-bind")
                .arg(&self.config.bridge_bin)
                .arg(BRIDGE_SANDBOX_PATH);
            if let Some(models_path) = &models_yml_path {
                cmd.arg("--dir").arg("/home/sandbox/.omp");
                cmd.arg("--dir").arg("/home/sandbox/.omp/agent");
                cmd.arg("--ro-bind")
                    .arg(models_path)
                    .arg("/home/sandbox/.omp/agent/models.yml");
            }
            // `models.yml` base URLs and `HTTP(S)_PROXY` both point at the
            // in-sandbox bridge port; `NO_PROXY` (both cases) must bypass it
            // for loopback so provider calls reach the bridge directly
            // instead of being wrapped in a proxy self-CONNECT to it.
            // Non-loopback egress still goes through `HTTP(S)_PROXY`.
            let proxy_env = format!("http://127.0.0.1:{SANDBOX_PROXY_PORT}");
            for var in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
                cmd.arg("--setenv").arg(var).arg(&proxy_env);
            }
            for var in ["NO_PROXY", "no_proxy"] {
                cmd.arg("--setenv").arg(var).arg("127.0.0.1,localhost");
            }
        }

        cmd.arg("--");
        if proxied {
            cmd.arg(BRIDGE_SANDBOX_PATH);
            cmd.arg("--socket").arg(PROXY_SOCKET_SANDBOX_PATH);
            cmd.arg("--port").arg(SANDBOX_PROXY_PORT.to_string());
            cmd.arg("--");
        }
        cmd.args(&inner_argv);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| HarnessError::LaunchFailed {
            message: format!("failed to spawn bwrap: {e}"),
            retryable: true,
            cost_usd: None,
        })?;

        let stdout_handle = child.stdout.take();
        let stderr_handle = child.stderr.take();
        let stdout_task = tokio::spawn(async move {
            match stdout_handle {
                Some(r) => read_bounded_stream(r, MAX_STREAM_BYTES).await,
                None => Ok(Vec::new()),
            }
        });
        let stderr_task = tokio::spawn(async move {
            match stderr_handle {
                Some(r) => read_bounded_stream(r, MAX_STREAM_BYTES).await,
                None => Ok(Vec::new()),
            }
        });

        // Proxy-observed spend is carried on every failure path too, so a
        // timed-out/cancelled attempt still debits the run. The snapshot is
        // taken *after* revoking the grant (see `revoke_and_snapshot`):
        // in-flight response pumps flush their final usage only when the
        // revocation tears their streams down, so snapshotting first
        // would race them and lose the spend.
        let status = tokio::select! {
            () = cancel.cancelled() => {
                kill_and_reap(&mut child).await;
                let snapshot = revoke_and_snapshot(token_guard).await;
                return Err(HarnessError::Cancelled {
                    cost_usd: proxy_known_cost(snapshot.as_ref()),
                });
            }
            () = tokio::time::sleep_until(deadline) => {
                kill_and_reap(&mut child).await;
                let snapshot = revoke_and_snapshot(token_guard).await;
                return Err(HarnessError::Timeout {
                    cost_usd: proxy_known_cost(snapshot.as_ref()),
                });
            }
            wait_res = child.wait() => {
                wait_res.map_err(|e| HarnessError::LaunchFailed {
                    message: format!("failed waiting for bwrap child: {e}"),
                    retryable: true,
                    cost_usd: None,
                })?
            }
        };

        // The child is gone and no new proxy requests can arrive: revoke
        // the grant and snapshot its final usage (draining in-flight
        // pumps) before reading captured output, so every error path
        // below can carry the proxy-observed spend.
        let usage_snapshot = revoke_and_snapshot(token_guard).await;
        let proxy_cost = proxy_known_cost(usage_snapshot.as_ref());

        let stdout_bytes = stdout_task
            .await
            .map_err(|e| HarnessError::LaunchFailed {
                message: format!("stdout task failed: {e}"),
                retryable: false,
                cost_usd: proxy_cost,
            })?
            .map_err(|e| e.with_observed_cost(proxy_cost))?;
        let stderr_bytes = stderr_task
            .await
            .map_err(|e| HarnessError::LaunchFailed {
                message: format!("stderr task failed: {e}"),
                retryable: false,
                cost_usd: proxy_cost,
            })?
            .map_err(|e| e.with_observed_cost(proxy_cost))?;

        let stdout = redact_secrets(
            &String::from_utf8_lossy(&stdout_bytes),
            &redaction_secrets,
        );
        let stderr = redact_secrets(
            &String::from_utf8_lossy(&stderr_bytes),
            &redaction_secrets,
        );
        let exit_code = status.code().unwrap_or(1);

        // `cost_usd` source of truth is the credential proxy, not omp's
        // stdout: a compromised agent can spoof the latter, so it may only
        // raise the recorded cost above the proxy's known floor, never
        // lower it (see `reconcile_task_cost`). `omp --max-cost` remains a
        // cooperative soft stop; it is not the accounting source.
        let (omp_cost, mut structured_output) = match req.command {
            HarnessCommand::OmpYolo { .. } => parse_omp_json_stdout(&stdout),
            HarnessCommand::Command { .. } => (None, None),
        };
        let cost_usd = match &usage_snapshot {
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
        };
        if let Some(value) = &mut structured_output {
            redact_json_value(value, &redaction_secrets);
        }

        // Artifact reads are synchronous file I/O: run them on a blocking
        // thread bounded by a timeout so a stuck read cannot stall a Tokio
        // worker thread (the read itself no longer blocks on FIFOs, see
        // `read_bounded_artifact`).
        let mut collected_artifacts = Vec::new();
        if exit_code == 0 {
            let out_dir = out_dir.clone();
            let rel_paths = req.expected_output_artifacts.clone();
            let collected = tokio::task::spawn_blocking(move || {
                rel_paths
                    .iter()
                    .map(|rel| {
                        Ok::<_, factory_core::error::DomainError>((
                            rel.clone(),
                            read_bounded_artifact(&out_dir, rel, MAX_ARTIFACT_BYTES)?,
                        ))
                    })
                    .collect::<Result<Vec<_>, _>>()
            });
            collected_artifacts = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                collected,
            )
            .await
            .map_err(|_| HarnessError::LaunchFailed {
                message: "artifact collection timed out".to_owned(),
                retryable: true,
                cost_usd: proxy_cost,
            })?
            .map_err(|e| HarnessError::LaunchFailed {
                message: format!("artifact collection task failed: {e}"),
                retryable: true,
                cost_usd: proxy_cost,
            })?
            .map_err(|e| HarnessError::ArtifactCollection {
                source: e,
                cost_usd: proxy_cost,
            })?;
            // Collected artifacts are task output too: scrub secrets before
            // they are returned to the caller.
            for (_, bytes) in &mut collected_artifacts {
                let redacted = redact_secrets(
                    &String::from_utf8_lossy(bytes),
                    &redaction_secrets,
                );
                *bytes = redacted.into_bytes();
            }
        }

        let (output_revision_ref, output_commit_sha) = if exit_code == 0
            && matches!(req.workspace_mode, WorkspaceMode::WritableWorktree)
        {
            if let Some(target_ref) = &req.publish_revision_ref {
                let sha = git::publish_revision(
                    &workspace_dir,
                    &req.repo_url,
                    target_ref,
                    &format!("factory: run {} task {}", req.run_id, req.task_id),
                    git_auth.as_ref(),
                )
                .await
                .map_err(|e| e.with_observed_cost(proxy_cost))?;
                (Some(target_ref.clone()), Some(sha))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        // Host-side change request (issue #11): runs only after the
        // sandbox has exited and the head branch is published; the agent
        // never sees the token or the API call. Re-runs reuse the open
        // PR/MR for the head branch (broker-side idempotency).
        // Only a successful task may create a change request: opening a
        // PR/MR for a failed run would publish work that never passed.
        let change_request_url = if exit_code == 0 && let Some(input) = &req.change_request {
            let Some(broker) = &self.config.forge else {
                return Err(HarnessError::LaunchFailed {
                    message: "change request requested but no forge broker is configured"
                        .to_owned(),
                    retryable: false,
                    cost_usd: proxy_cost,
                });
            };
            let target = broker
                .resolve_target(&req.repo_url)
                .map_err(|e| HarnessError::LaunchFailed {
                    message: format!("cannot resolve forge for repo_url: {e}"),
                    retryable: false,
                    cost_usd: proxy_cost,
                })?;
            let created = broker
                .create_change_request(&target, input)
                .await
                .map_err(|e| HarnessError::LaunchFailed {
                    message: format!("forge change-request creation failed: {e}"),
                    // Only transport-level failures are retryable;
                    // validation/auth/parse errors are terminal.
                    retryable: matches!(e, factory_core::forge::ForgeError::Api),
                    cost_usd: proxy_cost,
                })?;
            Some(created.url)
        } else {
            None
        };

        // Per-connection spend attribution (issue #52 Phase 2): the
        // proxy's known cost per provider, mapped through this task's
        // tenant offers. Env-global providers have no connection and
        // are never attributed.
        let (llm_provider_costs, llm_provider_id) = match &usage_snapshot {
            Some(usage) => {
                let costs: Vec<(_, CostUsd)> = Provider::ALL
                    .iter()
                    .zip(usage.known_cost_by_provider)
                    .filter_map(|(provider, cost)| {
                        if cost.is_zero() {
                            None
                        } else {
                            offer_providers.get(provider).map(|id| (*id, cost))
                        }
                    })
                    .collect();
                let pinned = match scoped_providers.as_slice() {
                    [only] => offer_providers.get(only).copied(),
                    _ => None,
                };
                (costs, pinned)
            }
            None => (Vec::new(), None),
        };
        Ok(TaskOutcome {
            exit_code,
            stdout,
            stderr,
            cost_usd,
            structured_output,
            collected_artifacts,
            output_revision_ref,
            output_commit_sha,
            change_request_url,
            llm_provider_costs,
            llm_provider_id,
        })
    }
}

/// Read-only toolchain binds exposed to `Command` sandboxes, as
/// `((flag, host_path, sandbox_path))` triples.
///
/// `~/.cargo` is allowlisted subdirectory by subdirectory (`bin`,
/// `registry`, `git`) so host credential/config files
/// (`credentials.toml`, `config.toml`, ...) are never visible inside
/// the sandbox. The sandbox `.cargo` root itself is sandbox-local (on
/// the `/home/sandbox` tmpfs), so cargo can still write its
/// global-cache/lock state without touching the host. `~/.rustup`
/// (toolchains only, no secrets) is bound whole, read-only.
fn toolchain_binds(
    host_home: Option<&PathBuf>,
    is_command: bool,
) -> Vec<(&'static str, PathBuf, &'static str)> {
    let Some(home) = host_home.filter(|_| is_command) else {
        return Vec::new();
    };
    let mut binds = Vec::new();
    for (name, sandbox_path) in [
        ("bin", "/home/sandbox/.cargo/bin"),
        ("registry", "/home/sandbox/.cargo/registry"),
        ("git", "/home/sandbox/.cargo/git"),
    ] {
        let src = home.join(".cargo").join(name);
        if src.is_dir() {
            binds.push(("--ro-bind", src, sandbox_path));
        }
    }
    let rustup = home.join(".rustup");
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

async fn read_bounded_stream<R: AsyncRead + Unpin>(
    reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, HarnessError> {
    let cap = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    reader
        .take(cap)
        .read_to_end(&mut buf)
        .await
        .map_err(|e| HarnessError::LaunchFailed {
            message: format!("failed reading harness stream: {e}"),
            retryable: false,
            cost_usd: None,
        })?;
    if buf.len() > max_bytes {
        return Err(HarnessError::OutputTooLarge { max_bytes, cost_usd: None });
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::toolchain_binds;
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn toolchain_binds_are_read_only_and_exclude_cargo_secrets() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        for dir in [".cargo/bin", ".cargo/registry", ".cargo/git", ".rustup/toolchains"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        // Host secrets that must never be bound into the sandbox.
        fs::write(root.join(".cargo/credentials.toml"), "secret").unwrap();
        fs::write(root.join(".cargo/config.toml"), "secret").unwrap();

        let binds = toolchain_binds(Some(&PathBuf::from(root)), true);

        assert!(binds.iter().all(|(flag, _, _)| *flag == "--ro-bind"));
        assert!(
            binds
                .iter()
                .all(|(_, src, _)| src.file_name().is_none_or(|n| {
                    n != "credentials.toml" && n != "config.toml"
                }))
        );
        assert!(
            binds
                .iter()
                .all(|(_, src, _)| *src != root.join(".cargo")),
            "whole ~/.cargo must not be bound"
        );
        let dsts: Vec<&str> = binds.iter().map(|(_, _, dst)| *dst).collect();
        assert!(dsts.contains(&"/home/sandbox/.cargo/bin"));
        assert!(dsts.contains(&"/home/sandbox/.cargo/registry"));
        assert!(dsts.contains(&"/home/sandbox/.cargo/git"));
        assert!(dsts.contains(&"/home/sandbox/.rustup"));

        assert_eq!(
            toolchain_binds(Some(&PathBuf::from(root)), false),
            [] as [(&str, PathBuf, &str); 0]
        );
    }
}
