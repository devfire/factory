mod client_cmds;
mod credentials;
mod ops;
mod workflow_cmds;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "factory",
    about = "Dark Software Factory control-plane server, worker, and HTTP client"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Args)]
pub(crate) struct DbArgs {
    /// PostgreSQL connection string (or `DATABASE_URL` env var).
    #[arg(long, env = "DATABASE_URL", hide = true, hide_env_values = true)]
    pub database_url: String,
    /// Skip embedded migrations on startup (runtime roles without DDL
    /// privileges; run `migrate` separately).
    #[arg(long, env = "FACTORY_SKIP_MIGRATIONS", default_value_t = false)]
    pub skip_migrations: bool,
}

pub(crate) const DEFAULT_API_URL: &str = "http://127.0.0.1:8080";

#[derive(Args)]
pub(crate) struct ApiClientArgs {
    /// Control-plane HTTP API base URL. Overrides `FACTORY_API_URL`;
    /// resolved explicitly in `resolved_api_url` (not via clap `env=`,
    /// whose handling for args flattened onto parent commands such as
    /// `workflow` proved build-dependent — env was silently ignored).
    #[arg(long)]
    pub api_url: Option<String>,
    // Session token is loaded from the device-flow credentials file; see
    // `factory login` (no api-key flag or env var anymore).
}

impl ApiClientArgs {
    /// Effective API base URL: `--api-url` flag, then `FACTORY_API_URL`,
    /// then [`DEFAULT_API_URL`]. Empty/blank values count as unset.
    pub(crate) fn resolved_api_url(&self) -> String {
        resolve_api_url(
            self.api_url.as_deref(),
            std::env::var("FACTORY_API_URL").ok().as_deref(),
        )
    }
}

/// Pure precedence for [`ApiClientArgs::resolved_api_url`]: flag > env >
/// default, ignoring blank values.
fn resolve_api_url(flag: Option<&str>, env: Option<&str>) -> String {
    for candidate in [flag, env] {
        if let Some(value) = candidate.map(str::trim).filter(|v| !v.is_empty()) {
            return value.to_owned();
        }
    }
    DEFAULT_API_URL.to_owned()
}

#[derive(Args)]
pub(crate) struct ServeArgs {
    /// Socket address to bind (defaults to loopback; remote exposure requires a TLS terminator).
    #[arg(long, env = "FACTORY_BIND", default_value = "127.0.0.1:8080")]
    pub bind: SocketAddr,
    /// GitHub OAuth app client id (or `FACTORY_GITHUB_CLIENT_ID`); required, fail-closed.
    #[arg(long, env = "FACTORY_GITHUB_CLIENT_ID")]
    pub github_client_id: Option<String>,
    /// GitHub OAuth app client secret (or `FACTORY_GITHUB_CLIENT_SECRET`); required, fail-closed.
    #[arg(
        long,
        env = "FACTORY_GITHUB_CLIENT_SECRET",
        hide = true,
        hide_env_values = true
    )]
    pub github_client_secret: Option<String>,
    /// Comma-separated numeric GitHub user ids admitted to log in.
    #[arg(long, env = "FACTORY_ALLOWED_GITHUB_USER_IDS")]
    pub allowed_github_user_ids: Option<String>,
    /// Comma-separated numeric GitHub org ids admitted (their active members may log in).
    #[arg(long, env = "FACTORY_ALLOWED_GITHUB_ORG_IDS")]
    pub allowed_github_org_ids: Option<String>,
    /// Explicitly admit any GitHub user (open registration; loud at startup).
    #[arg(long, env = "FACTORY_ALLOW_ANY_GITHUB_USER", default_value_t = false)]
    pub allow_any_github_user: bool,
    /// Allow local paths and `file://` in `repo_url` (dev/testing only; leading `-` still rejected).
    #[arg(long, default_value_t = false)]
    pub allow_local_repos: bool,
    /// Maximum concurrent in-flight HTTP requests before load-shedding with 503.
    #[arg(long, default_value_t = 128)]
    pub max_concurrency: usize,
    /// Graceful shutdown drain deadline in seconds before truncating remaining connections.
    #[arg(long, default_value_t = 15)]
    pub drain_timeout_secs: u64,
    /// HPKE public key (base64 raw X25519) for sealing LLM provider secrets
    /// at rest (issue #52). Serve never holds the private key. Unset:
    /// `/auth/llm/*` routes refuse with 503.
    #[arg(long, env = "FACTORY_SECRET_ENCRYPTION_PUBKEY", hide_env_values = true)]
    pub secret_encryption_pubkey: Option<String>,
    /// Key id paired with `--secret-encryption-pubkey` (e.g. `v1`).
    #[arg(long, env = "FACTORY_SECRET_ENCRYPTION_KEY_ID")]
    pub secret_encryption_key_id: Option<String>,
}

impl std::fmt::Debug for DbArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbArgs")
            .field("database_url", &"[REDACTED]")
            .field("skip_migrations", &self.skip_migrations)
            .finish()
    }
}
impl std::fmt::Debug for ApiClientArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiClientArgs")
            .field("api_url", &self.api_url)
            .finish()
    }
}
impl std::fmt::Debug for ServeArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServeArgs")
            .field("bind", &self.bind)
            .field("github_client_id", &self.github_client_id)
            .field("github_client_secret", &"[REDACTED]")
            .field("allowed_github_user_ids", &self.allowed_github_user_ids)
            .field("allowed_github_org_ids", &self.allowed_github_org_ids)
            .field("allow_any_github_user", &self.allow_any_github_user)
            .field("secret_encryption_pubkey", &"[REDACTED]")
            .field("secret_encryption_key_id", &self.secret_encryption_key_id)
            .field("allow_local_repos", &self.allow_local_repos)
            .field("max_concurrency", &self.max_concurrency)
            .field("drain_timeout_secs", &self.drain_timeout_secs)
            .finish()
    }
}

#[derive(Args)]
pub(crate) struct WorkerArgs {
    #[arg(long)]
    pub worker_id: Option<String>,
    #[arg(long, default_value_t = 4)]
    pub concurrency: usize,
    /// Graceful-shutdown drain deadline in seconds: in-flight tasks get
    /// this long to finish before their execution is cancelled (and
    /// requeued, not failed). Named `--worker-drain-timeout-secs` so the
    /// `dev` subcommand can flatten both `ServeArgs` and `WorkerArgs`.
    #[arg(long = "worker-drain-timeout-secs", default_value_t = 30)]
    pub worker_drain_timeout_secs: u64,
    #[arg(long)]
    pub omp_bin: Option<PathBuf>,
    #[arg(long, default_value = "/usr/bin/bwrap")]
    pub bwrap_bin: PathBuf,
    /// Path to the `factory-netbridge` binary bound into network-enabled
    /// sandboxes (defaults to a sibling of the factory executable).
    #[arg(long)]
    pub bridge_bin: Option<PathBuf>,
    /// Comma-separated extra egress endpoints (host[:port], `*.suffix`
    /// wildcards allowed) sandboxed tasks may reach through the credential
    /// proxy, e.g. MCP server endpoints (or `FACTORY_EGRESS_ALLOWLIST`).
    #[arg(long, env = "FACTORY_EGRESS_ALLOWLIST")]
    pub egress_allowlist: Option<String>,
    /// Hard per-task cap on LLM requests through the credential proxy
    /// (or `FACTORY_PROXY_MAX_REQUESTS`).
    #[arg(long, env = "FACTORY_PROXY_MAX_REQUESTS", default_value_t = 512)]
    pub proxy_max_requests: u64,
    /// Hard per-task cap on concurrent in-flight LLM requests through the
    /// credential proxy (or `FACTORY_PROXY_MAX_CONCURRENT`).
    #[arg(long, env = "FACTORY_PROXY_MAX_CONCURRENT", default_value_t = 8)]
    pub proxy_max_concurrent: u32,
    /// HPKE private-key ring for decrypting LLM provider secrets
    /// (`key_id=base64,...`; issue #52). Workers only — never set on serve.
    #[arg(
        long,
        env = "FACTORY_SECRET_DECRYPTION_KEYS",
        hide = true,
        hide_env_values = true
    )]
    pub secret_decryption_keys: Option<String>,
}

impl std::fmt::Debug for WorkerArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerArgs")
            .field("worker_id", &self.worker_id)
            .field("concurrency", &self.concurrency)
            .field("worker_drain_timeout_secs", &self.worker_drain_timeout_secs)
            .field("omp_bin", &self.omp_bin)
            .field("bwrap_bin", &self.bwrap_bin)
            .field("bridge_bin", &self.bridge_bin)
            .field("egress_allowlist", &self.egress_allowlist)
            .field("proxy_max_requests", &self.proxy_max_requests)
            .field("proxy_max_concurrent", &self.proxy_max_concurrent)
            .field("secret_decryption_keys", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run embedded PostgreSQL schema migrations (requires `DATABASE_URL`).
    Migrate {
        #[command(flatten)]
        db: DbArgs,
    },
    /// Start an all-in-one local instance (`serve` + embedded Web UI + `worker`).
    Dev {
        #[command(flatten)]
        db: DbArgs,
        #[command(flatten)]
        serve: ServeArgs,
        #[command(flatten)]
        worker: WorkerArgs,
    },
    /// Generate an HPKE keypair for LLM provider secret sealing (issue #52).
    /// Prints the serve/worker env lines; keep the private key worker-only.
    SecretKeygen {
        /// Key id embedded in the printed env lines.
        #[arg(long, default_value = "v1")]
        key_id: String,
    },
    /// Log in via the OAuth device flow and store the CLI session token.
    Login {
        #[command(flatten)]
        api: ApiClientArgs,
    },
    /// Revoke the stored CLI session and delete the credentials file.
    Logout {
        #[command(flatten)]
        api: ApiClientArgs,
    },
    /// Print the authenticated user, active tenant, and role.
    Whoami {
        #[command(flatten)]
        api: ApiClientArgs,
    },
    /// Tenant administration (offline grant, tenant switching).
    Tenant {
        #[command(subcommand)]
        command: TenantCommand,
    },
    /// Start the HTTP control-plane API & Web UI server (requires `DATABASE_URL` and GitHub OAuth config).
    Serve {
        #[command(flatten)]
        db: DbArgs,
        #[command(flatten)]
        serve: ServeArgs,
    },
    /// Start an active-active task worker replica (requires `DATABASE_URL`).
    Worker {
        #[command(flatten)]
        db: DbArgs,
        #[command(flatten)]
        worker: WorkerArgs,
    },
    /// Submit a new workflow run via the control-plane API.
    Run {
        #[command(flatten)]
        api: ApiClientArgs,
        #[arg(long)]
        repo: String,
        /// Commit SHA, `refs/...` ref, or (for a local --repo) any git revision
        /// such as HEAD, a branch/tag or short SHA — resolved to a full SHA before submitting.
        #[arg(long)]
        base_commit: String,
        #[arg(long)]
        prompt: String,
        /// Saved workflow UUID or exact active name (mutually exclusive with --workflow-name/--workflow-file).
        #[arg(long, conflicts_with_all = ["workflow_name", "workflow_file"])]
        workflow: Option<String>,
        /// Optional revision number for --workflow (defaults to latest revision).
        #[arg(long, requires = "workflow")]
        workflow_revision: Option<u32>,
        /// Inline workflow name (requires --workflow-file; mutually exclusive with --workflow).
        #[arg(long, requires = "workflow_file")]
        workflow_name: Option<String>,
        /// Path to a workflow DSL YAML file (requires --workflow-name; mutually exclusive with --workflow).
        #[arg(long, requires = "workflow_name")]
        workflow_file: Option<PathBuf>,
        /// Verification command tokens (e.g. --verify cargo --verify test).
        #[arg(long)]
        verify: Vec<String>,
        /// Client idempotency key. Generated once per CLI invocation if omitted;
        /// resumable CI/automation MUST pass `--idempotency-key` explicitly to prevent duplicates across crashes.
        #[arg(long)]
        idempotency_key: Option<String>,
        #[arg(long, default_value_t = 25.0)]
        max_cost_usd: f64,
        /// Tenant LLM provider connection UUID for an inline run
        /// (repeatable, ≤1 per provider kind; issue #52).
        #[arg(long = "llm-provider-id")]
        llm_provider_ids: Vec<Uuid>,
    },
    /// Show run status, tasks, and pending approval metadata via the control-plane API.
    Status {
        #[command(flatten)]
        api: ApiClientArgs,
        run_id: Uuid,
    },
    /// Print the latest generated plan.md artifact for a run via the control-plane API.
    Plan {
        #[command(flatten)]
        api: ApiClientArgs,
        run_id: Uuid,
    },
    /// Approve a pending plan gate (reviewer identity is derived from the API key principal).
    Approve {
        #[command(flatten)]
        api: ApiClientArgs,
        run_id: Uuid,
        #[arg(long)]
        comment: Option<String>,
        /// Client idempotency key (pass explicitly in resumable CI/automation).
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Reject a pending plan gate with feedback (reviewer identity is derived from the API key principal).
    Reject {
        #[command(flatten)]
        api: ApiClientArgs,
        run_id: Uuid,
        #[arg(long)]
        feedback: String,
        /// Client idempotency key (pass explicitly in resumable CI/automation).
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Print paginated append-only `run_events` for a run via the control-plane API.
    Events {
        #[command(flatten)]
        api: ApiClientArgs,
        run_id: Uuid,
        #[arg(long, default_value_t = 0)]
        after_seq: i64,
        #[arg(long, default_value_t = 100)]
        limit: u32,
    },
    /// Validate a workflow DSL YAML file locally and print its canonical SHA-256 hash.
    Validate {
        /// Path to the workflow YAML file to validate.
        file: PathBuf,
    },
    /// Manage first-class revisioned workflows via the control-plane API.
    Workflow {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: workflow_cmds::WorkflowCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum TenantCommand {
    /// Offline break-glass grant (DB-only, no HTTP): grant a GitHub user id
    /// a role in a tenant, before any login exists.
    Grant {
        #[command(flatten)]
        db: DbArgs,
        /// Tenant slug or UUID (e.g. `legacy`).
        tenant: String,
        /// Immutable numeric GitHub user id (never a login).
        #[arg(long)]
        github_user_id: String,
        /// Tenant role: owner, admin, or member.
        #[arg(long, default_value = "owner")]
        role: String,
    },
    /// Switch the stored CLI session to another tenant you belong to.
    Use {
        #[command(flatten)]
        api: ApiClientArgs,
        /// Tenant slug or UUID.
        slug: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Migrate { db } => ops::run_migrate(&db.database_url).await,
        Commands::SecretKeygen { key_id } => {
            let (public_key, private_key) = factory_core::llm_crypto::generate_keypair();
            println!("FACTORY_SECRET_ENCRYPTION_PUBKEY={public_key}");
            println!("FACTORY_SECRET_ENCRYPTION_KEY_ID={key_id}");
            println!("FACTORY_SECRET_DECRYPTION_KEYS={key_id}={private_key}");
            Ok(())
        }
        Commands::Dev { db, serve, worker } => {
            ops::run_dev(&db.database_url, !db.skip_migrations, serve, worker).await
        }
        Commands::Serve { db, serve } => {
            ops::run_serve(&db.database_url, !db.skip_migrations, serve).await
        }
        Commands::Worker { db, worker } => {
            ops::run_worker(&db.database_url, !db.skip_migrations, worker).await
        }
        Commands::Run {
            api,
            repo,
            base_commit,
            prompt,
            workflow,
            workflow_revision,
            workflow_name,
            workflow_file,
            verify,
            idempotency_key,
            max_cost_usd,
            llm_provider_ids,
        } => {
            client_cmds::cmd_run(
                &api,
                client_cmds::RunCmdArgs {
                    repo,
                    base_commit,
                    prompt,
                    workflow,
                    workflow_revision,
                    workflow_name,
                    workflow_file,
                    verify,
                    idempotency_key,
                    max_cost_usd,
                    llm_provider_ids,
                },
            )
            .await
        }
        Commands::Status { api, run_id } => client_cmds::cmd_status(&api, run_id).await,
        Commands::Plan { api, run_id } => client_cmds::cmd_plan(&api, run_id).await,
        Commands::Approve {
            api,
            run_id,
            comment,
            idempotency_key,
        } => client_cmds::cmd_approve(&api, run_id, comment, idempotency_key).await,
        Commands::Reject {
            api,
            run_id,
            feedback,
            idempotency_key,
        } => client_cmds::cmd_reject(&api, run_id, feedback, idempotency_key).await,
        Commands::Events {
            api,
            run_id,
            after_seq,
            limit,
        } => client_cmds::cmd_events(&api, run_id, after_seq, limit).await,
        Commands::Login { api } => client_cmds::cmd_login(&api).await,
        Commands::Logout { api } => client_cmds::cmd_logout(&api).await,
        Commands::Whoami { api } => client_cmds::cmd_whoami(&api).await,
        Commands::Tenant { command } => match command {
            TenantCommand::Grant {
                db,
                tenant,
                github_user_id,
                role,
            } => ops::run_tenant_grant(&db.database_url, &tenant, &github_user_id, &role).await,
            TenantCommand::Use { api, slug } => client_cmds::cmd_tenant_use(&api, &slug).await,
        },
        Commands::Validate { file } => client_cmds::cmd_validate(&file),
        Commands::Workflow { api, command } => workflow_cmds::cmd_workflow(&api, command).await,
    }
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_API_URL, resolve_api_url};

    #[test]
    fn api_url_precedence_flag_then_env_then_default() {
        // Regression: `FACTORY_API_URL` was silently ignored (clap `env=`
        // on parent-flattened args), so `factory workflow …` hit the
        // default 127.0.0.1:8080 on a dev server bound elsewhere.
        assert_eq!(
            resolve_api_url(None, Some("http://localhost:8888")),
            "http://localhost:8888"
        );
        assert_eq!(
            resolve_api_url(Some("http://localhost:9999"), Some("http://localhost:8888")),
            "http://localhost:9999"
        );
        assert_eq!(resolve_api_url(None, None), DEFAULT_API_URL);
        assert_eq!(
            resolve_api_url(Some("  "), Some("http://localhost:8888")),
            "http://localhost:8888"
        );
        assert_eq!(resolve_api_url(None, Some("")), DEFAULT_API_URL);
    }
}
