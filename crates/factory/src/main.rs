mod client_cmds;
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

#[derive(Args)]
pub(crate) struct ApiClientArgs {
    /// Control-plane HTTP API base URL (or `FACTORY_API_URL` env var).
    #[arg(long, env = "FACTORY_API_URL", default_value = "http://127.0.0.1:8080")]
    pub api_url: String,
    /// Bearer API key for authenticating to the control-plane API (or `FACTORY_API_KEY` env var).
    #[arg(long, env = "FACTORY_API_KEY", hide = true, hide_env_values = true)]
    pub api_key: String,
}

#[derive(Args)]
pub(crate) struct ServeArgs {
    /// Socket address to bind (defaults to loopback; remote exposure requires a TLS terminator).
    #[arg(long, env = "FACTORY_BIND", default_value = "127.0.0.1:8080")]
    pub bind: SocketAddr,
    /// Comma-separated `principal:token` API key pairs (fail-closed if empty).
    #[arg(long, env = "FACTORY_API_KEYS", hide = true, hide_env_values = true)]
    pub api_keys: String,
    /// Allow local paths and `file://` in `repo_url` (dev/testing only; leading `-` still rejected).
    #[arg(long, default_value_t = false)]
    pub allow_local_repos: bool,
    /// Maximum concurrent in-flight HTTP requests before load-shedding with 503.
    #[arg(long, default_value_t = 128)]
    pub max_concurrency: usize,
    /// Graceful shutdown drain deadline in seconds before truncating remaining connections.
    #[arg(long, default_value_t = 15)]
    pub drain_timeout_secs: u64,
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
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}
impl std::fmt::Debug for ServeArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServeArgs")
            .field("bind", &self.bind)
            .field("api_keys", &"[REDACTED]")
            .field("allow_local_repos", &self.allow_local_repos)
            .field("max_concurrency", &self.max_concurrency)
            .field("drain_timeout_secs", &self.drain_timeout_secs)
            .finish()
    }
}

#[derive(Debug, Args)]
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
    /// Start the HTTP control-plane API & Web UI server (requires `DATABASE_URL` and `FACTORY_API_KEYS`).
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
        Commands::Validate { file } => client_cmds::cmd_validate(&file),
        Commands::Workflow { api, command } => workflow_cmds::cmd_workflow(&api, command).await,
    }
}
