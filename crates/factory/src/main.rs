mod api_args;
// These modules print only locally generated text (static messages, UUIDs,
// locally minted keys), never server data; that goes through `print_json`.
mod client_cmds;
mod credentials;
mod git_args;
mod identity_cmds;
mod intake_cmds;
mod llm_cmds;
#[allow(clippy::print_stdout)]
mod login;
mod mcp_cmds;
mod ops;
mod repo_cmds;
mod run_cmds;
mod sandbox_args;
mod schedule_cmds;
mod secret_input;
mod skill_cmds;
#[allow(clippy::print_stdout)]
mod terminal;
mod trace_cmds;
mod trace_destination_cmds;
mod workflow_cmds;

use anyhow::Result;
use api_args::ApiClientArgs;
use clap::builder::{OsStringValueParser, TypedValueParser as _};
use clap::{Args, Parser, Subcommand};
use secrecy::SecretString;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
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

#[derive(Debug, Args)]
pub(crate) struct DbArgs {
    /// PostgreSQL connection string (or `DATABASE_URL` env var).
    #[arg(long, env = "DATABASE_URL", hide = true, hide_env_values = true)]
    pub database_url: SecretString,
    /// Skip embedded migrations on startup (runtime roles without DDL
    /// privileges; run `migrate` separately).
    #[arg(long, env = "FACTORY_SKIP_MIGRATIONS", default_value_t = false)]
    pub skip_migrations: bool,
}

/// MCP operator configuration shared by `serve`, `worker` and `dev`.
/// Declared once here and flattened into each command variant: both
/// sides read the same env vars, so in `dev` (all-in-one) a single set
/// of flags feeds both the HTTP server and the embedded worker.
#[derive(Debug, Args)]
pub(crate) struct McpOperatorArgs {
    /// Comma-separated private-network MCP hosts (host[:port], default port
    /// 443, `*.suffix` wildcards) allowed to resolve to RFC1918/CGNAT/ULA addresses (or
    /// `FACTORY_MCP_PRIVATE_ALLOWLIST`). Loopback, link-local/cloud
    /// metadata, unspecified, and multicast remain always blocked.
    /// Never retire an HPKE private key from
    /// `FACTORY_SECRET_DECRYPTION_KEYS` while any `mcp_servers` (or
    /// `llm_providers`) row still references its `key_id`; relogin the
    /// affected connections under the new serve public key first.
    #[arg(long, env = "FACTORY_MCP_PRIVATE_ALLOWLIST", hide_env_values = true)]
    pub mcp_private_allowlist: Option<String>,
    /// Operator OAuth client profiles for MCP servers as a JSON array
    /// (or `FACTORY_MCP_OAUTH_CLIENTS`), required for non-DCR providers
    /// such as GitHub. Register the dedicated MCP OAuth App / GitHub App
    /// with callback `https://<factory>/auth/mcp/callback` exactly —
    /// separate from `FACTORY_GITHUB_CLIENT_ID`/`SECRET` identity login
    /// (`/auth/github/callback`). Client secrets stay in process memory
    /// only and are never persisted.
    #[arg(
        long,
        env = "FACTORY_MCP_OAUTH_CLIENTS",
        hide = true,
        hide_env_values = true
    )]
    pub mcp_oauth_clients: Option<SecretString>,
}

#[derive(Debug, Args)]
pub(crate) struct ServeArgs {
    /// Socket address to bind (defaults to loopback; remote exposure requires a TLS terminator).
    #[arg(long, env = "FACTORY_BIND", default_value = "127.0.0.1:8080")]
    pub bind: SocketAddr,
    /// GitHub OAuth app client id (or `FACTORY_GITHUB_CLIENT_ID`); optional unless GitHub login is used.
    #[arg(long, env = "FACTORY_GITHUB_CLIENT_ID")]
    pub github_client_id: Option<String>,
    /// GitHub OAuth app client secret (or `FACTORY_GITHUB_CLIENT_SECRET`); optional unless GitHub login is used.
    #[arg(
        long,
        env = "FACTORY_GITHUB_CLIENT_SECRET",
        hide = true,
        hide_env_values = true
    )]
    pub github_client_secret: Option<SecretString>,
    /// Comma-separated numeric GitHub user ids admitted to log in.
    #[arg(long, env = "FACTORY_ALLOWED_GITHUB_USER_IDS")]
    pub allowed_github_user_ids: Option<String>,
    /// Comma-separated numeric GitHub org ids admitted (their active members may log in).
    #[arg(long, env = "FACTORY_ALLOWED_GITHUB_ORG_IDS")]
    pub allowed_github_org_ids: Option<String>,
    /// Explicitly admit any GitHub user (open registration; loud at startup).
    #[arg(long, env = "FACTORY_ALLOW_ANY_GITHUB_USER", default_value_t = false)]
    pub allow_any_github_user: bool,
    /// Enable local username/password login (no GitHub OAuth needed).
    /// On first startup an account is provisioned for
    /// `--local-username`: with `--local-password` unset, a random
    /// password is generated and printed once to stderr.
    #[arg(long, env = "FACTORY_LOCAL_LOGIN", default_value_t = false)]
    pub local_login: bool,
    /// Local-login username (normalized to lowercase).
    #[arg(long, env = "FACTORY_LOCAL_USERNAME", default_value = "admin")]
    pub local_username: String,
    /// Local-login password. Set to choose/reset it; unset to auto-generate
    /// once on first startup (existing accounts keep their password).
    #[arg(
        long,
        env = "FACTORY_LOCAL_PASSWORD",
        hide = true,
        hide_env_values = true
    )]
    pub local_password: Option<SecretString>,
    /// Allow local paths and `file://` in `repo_url` (dev/testing only; leading `-` still rejected).
    #[arg(long, default_value_t = false)]
    pub allow_local_repos: bool,
    /// Maximum concurrent in-flight HTTP requests before load-shedding with 503.
    #[arg(long, default_value = "128")]
    pub max_concurrency: NonZeroUsize,
    /// Comma-separated CIDRs of trusted reverse proxies whose `X-Forwarded-For`
    /// is believed for client-IP resolution (login rate limiting). Unset:
    /// the header is never trusted and the TCP peer is the client.
    #[arg(long, env = "FACTORY_TRUSTED_PROXY_CIDRS")]
    pub trusted_proxy_cidrs: Option<String>,
    /// Canonical public origin (`https://host[:port]`, no path) this deployment
    /// is served under. When set it anchors OAuth callback URLs, cookie
    /// `Secure`, CSP, and same-origin checks, and forwarding headers are
    /// ignored for them. Unset: `Host` is used, plus forwarding headers only
    /// from the trusted proxies above.
    #[arg(long, env = "FACTORY_PUBLIC_BASE_URL")]
    pub public_base_url: Option<String>,
    /// Graceful shutdown drain deadline in seconds before truncating remaining connections.
    #[arg(long, default_value = "15")]
    pub drain_timeout_secs: NonZeroU64,
    /// HPKE public key (base64 raw X25519) for sealing LLM provider secrets
    /// at rest (issue #52). Serve never holds the private key. Unset:
    /// LLM provider login and MCP OAuth answer `503`.
    #[arg(long, env = "FACTORY_SECRET_ENCRYPTION_PUBKEY", hide_env_values = true)]
    pub secret_encryption_pubkey: Option<String>,
    /// Key id paired with `--secret-encryption-pubkey` (e.g. `v1`).
    #[arg(long, env = "FACTORY_SECRET_ENCRYPTION_KEY_ID")]
    pub secret_encryption_key_id: Option<String>,
    /// Shared HMAC-SHA256 secret for verifying inbound GitHub App webhooks
    /// (`FACTORY_GITHUB_APP_WEBHOOK_SECRET`). Serve-only — never passed to
    /// workers. Unset: `/webhooks/github` fails closed with `401`.
    #[arg(
        long,
        env = "FACTORY_GITHUB_APP_WEBHOOK_SECRET",
        hide = true,
        hide_env_values = true
    )]
    pub github_app_webhook_secret: Option<SecretString>,
    /// The `iss` of trace export tokens, at which receivers find the public
    /// keys. Defaults to the public base URL. With neither set, trace
    /// destinations cannot be created.
    #[arg(long, env = "FACTORY_OIDC_ISSUER")]
    pub oidc_issuer: Option<String>,
    #[command(flatten)]
    pub metrics: ops::ServeMetricsArgs,
}

#[derive(Debug, Args)]
pub(crate) struct WorkerArgs {
    #[arg(long)]
    pub worker_id: Option<String>,
    #[arg(long, default_value = "4")]
    pub concurrency: NonZeroUsize,
    /// Graceful-shutdown drain deadline in seconds: in-flight tasks get
    /// this long to finish before their execution is cancelled (and
    /// requeued, not failed). Named `--worker-drain-timeout-secs` so the
    /// `dev` subcommand can flatten both `ServeArgs` and `WorkerArgs`.
    /// Docker deployments must set `stop_grace_period` above this plus
    /// cleanup (see `stop_grace_period: 60s` in `docker-compose.yml`),
    /// or Docker SIGKILLs the worker mid-drain.
    #[arg(long = "worker-drain-timeout-secs", default_value = "30")]
    pub worker_drain_timeout_secs: NonZeroU64,
    /// Comma-separated private-network OpenTelemetry receivers (host[:port],
    /// default port 443) that trace export may reach. Loopback and cloud
    /// metadata addresses stay blocked.
    #[arg(long, env = "FACTORY_OTLP_PRIVATE_ALLOWLIST", hide_env_values = true)]
    pub otlp_private_allowlist: Option<String>,
    /// PEM file of certificate authorities trace export trusts besides the
    /// public ones; the system store is not read.
    // Use OsStringValueParser so an empty `FACTORY_OTLP_CA_CERT=""` from
    // `docker-compose.yml` is accepted and treated as unset by `TraceExport::start`
    // (clap's default PathBufValueParser rejects empty values).
    #[arg(
        long,
        env = "FACTORY_OTLP_CA_CERT",
        value_parser = OsStringValueParser::new().map(PathBuf::from)
    )]
    pub otlp_ca_cert: Option<PathBuf>,
    #[arg(long)]
    pub omp_bin: Option<PathBuf>,
    #[arg(long, default_value = "/usr/bin/bwrap")]
    pub bwrap_bin: PathBuf,
    /// Path to the `factory-netbridge` binary bound into network-enabled
    /// sandboxes (defaults to a sibling of the factory executable).
    #[arg(long)]
    pub bridge_bin: Option<PathBuf>,
    /// Dedicated, sanitized toolchain/cache directory bound read-only into
    /// `Command` sandboxes (layout: `cargo/{bin,registry}`, `rustup`), or
    /// `FACTORY_TOOLCHAIN_DIR`. Unset: no host toolchain/cache is bound and
    /// `$HOME/.cargo` is never used.
    #[arg(long, env = "FACTORY_TOOLCHAIN_DIR")]
    pub toolchain_dir: Option<PathBuf>,
    /// Host-only directory of per-tenant repository mirrors that task
    /// checkouts are cloned from, or `FACTORY_GIT_MIRROR_DIR`. Defaults to
    /// `$HOME/.cache/factory/git-mirrors`.
    #[arg(long, env = "FACTORY_GIT_MIRROR_DIR")]
    pub git_mirror_dir: Option<PathBuf>,
    /// Largest repository a task may check out, in bytes (or
    /// `FACTORY_MAX_CHECKOUT_BYTES`; default 10 GiB).
    #[arg(long, env = "FACTORY_MAX_CHECKOUT_BYTES")]
    pub max_checkout_bytes: Option<NonZeroU64>,
    /// Largest total size of one tenant's git mirrors, in bytes (or
    /// `FACTORY_MAX_MIRROR_TOTAL_BYTES`; default 64 GiB). Least recently
    /// used unlocked mirrors are evicted beyond it.
    #[arg(long, env = "FACTORY_MAX_MIRROR_TOTAL_BYTES")]
    pub max_mirror_total_bytes: Option<NonZeroU64>,
    /// Largest total size of all tenants' git mirrors on this worker, in
    /// bytes (or `FACTORY_MAX_MIRROR_TOTAL_BYTES_ALL_TENANTS`; default
    /// 256 GiB). Least recently used unlocked mirrors are evicted across
    /// every tenant directory beyond it.
    #[arg(long, env = "FACTORY_MAX_MIRROR_TOTAL_BYTES_ALL_TENANTS")]
    pub max_mirror_total_bytes_all_tenants: Option<NonZeroU64>,
    /// Evict git mirrors not used for longer than this many seconds (or
    /// `FACTORY_MIRROR_MAX_AGE_SECS`; default 30 days), so mirrors of
    /// deleted or idle tenants cannot pin disk forever.
    #[arg(long, env = "FACTORY_MIRROR_MAX_AGE_SECS")]
    pub mirror_max_age_secs: Option<NonZeroU64>,
    /// Comma-separated extra egress endpoints (host[:port], `*.suffix`
    /// wildcards allowed) sandboxed tasks may reach through the credential
    /// proxy, e.g. MCP server endpoints (or `FACTORY_EGRESS_ALLOWLIST`).
    #[arg(long, env = "FACTORY_EGRESS_ALLOWLIST")]
    pub egress_allowlist: Option<String>,
    /// Providers (e.g. `anthropic,openai`) whose server-side tools,
    /// connectors, plugins and URL fetches the credential proxy forwards.
    /// Unset: all are refused, as they bypass the egress allowlist.
    #[arg(
        long,
        env = "FACTORY_PROVIDER_HOSTED_TOOLS",
        value_delimiter = ',',
        value_parser = ops::parse_provider
    )]
    pub provider_hosted_tools: Vec<factory_harness::Provider>,
    /// Hard per-task cap on LLM requests through the credential proxy
    /// (or `FACTORY_PROXY_MAX_REQUESTS`).
    #[arg(long, env = "FACTORY_PROXY_MAX_REQUESTS", default_value = "512")]
    pub proxy_max_requests: NonZeroU64,
    /// Hard per-task cap on concurrent in-flight LLM requests through the
    /// credential proxy (or `FACTORY_PROXY_MAX_CONCURRENT`).
    #[arg(long, env = "FACTORY_PROXY_MAX_CONCURRENT", default_value = "8")]
    pub proxy_max_concurrent: NonZeroU32,
    /// HPKE private-key ring for decrypting LLM provider secrets
    /// (`key_id=base64,...`; issue #52). Workers only — never set on serve.
    #[arg(
        long,
        env = "FACTORY_SECRET_DECRYPTION_KEYS",
        hide = true,
        hide_env_values = true
    )]
    pub secret_decryption_keys: Option<SecretString>,
    #[command(flatten)]
    pub sandbox: sandbox_args::SandboxArgs,
    #[command(flatten)]
    pub metrics: ops::WorkerMetricsArgs,
    #[command(flatten)]
    pub git_remote: git_args::GitRemoteArgs,
}

// CLI parsed once at startup; variant size is irrelevant and boxing the
// flattened clap arg structs would churn every destructuring site.
#[allow(clippy::large_enum_variant)]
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
        #[command(flatten)]
        mcp: McpOperatorArgs,
    },
    /// Generate an HPKE keypair for LLM provider secret sealing (issue #52).
    /// Intentionally offline: the private key never reaches a server.
    /// Prints the serve/worker env lines; keep the private key worker-only.
    SecretKeygen {
        /// Key id embedded in the printed env lines.
        #[arg(long, default_value = "v1", value_parser = factory_core::llm_crypto::parse_key_id)]
        key_id: String,
    },
    /// Log in and store the CLI session token: the OAuth device flow, or
    /// with `--local` a local username and password (no browser).
    Login {
        #[command(flatten)]
        api: ApiClientArgs,
        /// Canonical public origin for the browser verification URL (or
        /// `FACTORY_PUBLIC_BASE_URL`). Defaults to the API URL.
        #[arg(long, env = "FACTORY_PUBLIC_BASE_URL")]
        public_base_url: Option<String>,
        /// Sign in with a local account. The password is prompted for on a
        /// terminal and otherwise read from the first line of stdin.
        #[arg(long)]
        local: bool,
        /// Local account name.
        #[arg(long, requires = "local", default_value = "admin")]
        username: String,
    },
    /// Change your local account's password; signs out all of its sessions.
    ///
    /// Reads the current then the new password from a terminal prompt, or one
    /// per line from stdin.
    Password {
        #[command(flatten)]
        api: ApiClientArgs,
    },
    /// Manage local accounts (the deployment's local operator account only).
    User {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: identity_cmds::UserCommand,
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
    /// Tenant administration (members, tenant switching, offline grant).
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
        #[command(flatten)]
        mcp: McpOperatorArgs,
    },
    /// Start an active-active task worker replica (requires `DATABASE_URL`).
    Worker {
        #[command(flatten)]
        db: DbArgs,
        #[command(flatten)]
        worker: WorkerArgs,
        #[command(flatten)]
        mcp: McpOperatorArgs,
    },
    /// Submit a new workflow run via the control-plane API.
    Run {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(flatten)]
        args: client_cmds::RunCmdArgs,
    },
    /// List recent runs, newest first.
    Runs {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(flatten)]
        args: run_cmds::RunsArgs,
    },
    /// List and download a run's artifacts.
    Artifacts {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: run_cmds::ArtifactCommand,
    },
    /// List and download a task's logs.
    Logs {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: run_cmds::LogCommand,
    },
    /// Show run status, tasks, and pending approval metadata via the control-plane API.
    Status {
        #[command(flatten)]
        api: ApiClientArgs,
        run_id: Uuid,
    },
    /// Cancel an active workflow run via the control-plane API.
    Cancel {
        #[command(flatten)]
        api: ApiClientArgs,
        run_id: Uuid,
        /// Client idempotency key (pass explicitly in resumable CI/automation).
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Print the latest generated plan.md artifact for a run via the control-plane API.
    ///
    /// Control characters are shown escaped when stdout is a terminal.
    Plan {
        #[command(flatten)]
        api: ApiClientArgs,
        run_id: Uuid,
        /// Never escape control characters, even on a terminal.
        #[arg(long)]
        raw: bool,
    },
    /// Approve a pending plan gate (reviewer identity is derived from the authenticated session).
    Approve {
        #[command(flatten)]
        api: ApiClientArgs,
        run_id: Uuid,
        /// Approval whose plan you reviewed, as printed by `factory plan`.
        #[arg(long)]
        approval_id: Uuid,
        #[arg(long)]
        comment: Option<String>,
        /// Client idempotency key (pass explicitly in resumable CI/automation).
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Reject a pending plan gate with feedback (reviewer identity is derived from the authenticated session).
    Reject {
        #[command(flatten)]
        api: ApiClientArgs,
        run_id: Uuid,
        /// Approval whose plan you reviewed, as printed by `factory plan`.
        #[arg(long)]
        approval_id: Uuid,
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
        /// Stream events as they happen, one JSON object per line, until the
        /// run finishes.
        #[arg(long, conflicts_with = "limit")]
        follow: bool,
    },
    /// Validate a workflow DSL YAML file and print its canonical SHA-256 hash.
    ///
    /// Intentionally offline: it uses this binary's DSL and needs no server or
    /// login, unless --remote is given.
    Validate {
        /// Path to the workflow YAML file to validate.
        file: PathBuf,
        /// Validate with the server's DSL version instead (needs `factory login`).
        #[arg(long)]
        remote: bool,
        #[command(flatten)]
        api: ApiClientArgs,
    },
    /// Manage first-class revisioned workflows via the control-plane API.
    Workflow {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: workflow_cmds::WorkflowCommand,
    },
    /// Connect the GitHub App to the active tenant (tenant admin for changes).
    Forge {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: repo_cmds::ForgeCommand,
    },
    /// Manage registered repositories (tenant admin for changes).
    Repo {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: repo_cmds::RepoCommand,
    },
    /// Inspect what a run's model, tool, MCP and git calls did.
    Trace {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: trace_cmds::TraceCommand,
    },
    /// Manage tenant skills (tenant admin for changes).
    Skill {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: skill_cmds::SkillCommand,
    },
    /// Manage LLM provider connections (tenant admin for changes).
    Llm {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: llm_cmds::LlmCommand,
    },
    /// Manage tenant remote MCP servers via the control-plane API
    /// (tenant admin for mutations). MCP OAuth Apps must register
    /// `https://<factory>/auth/mcp/callback` exactly — a dedicated app,
    /// separate from `FACTORY_GITHUB_CLIENT_*` identity login.
    Mcp {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: mcp_cmds::McpCommand,
    },
    /// Manage work items in the prioritised backlog.
    WorkItem {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: intake_cmds::WorkItemCommand,
    },
    /// Manage repository intake rules (tenant admin for mutations).
    IntakeRule {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: intake_cmds::IntakeRuleCommand,
    },
    /// Manage recurring schedules (tenant admin for mutations).
    Schedule {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: schedule_cmds::ScheduleCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum TenantCommand {
    /// Offline break-glass grant (DB-only, no HTTP): grant a GitHub user id
    /// or local username a role in a tenant, for bootstrap or recovery when no
    /// admin can use `tenant members`. Intentionally offline: it has no API
    /// equivalent. In an organisation tenant the grant
    /// overrides the provider's role and stays after later logins.
    #[command(group(clap::ArgGroup::new("subject").required(true)))]
    Grant {
        #[command(flatten)]
        db: DbArgs,
        /// Tenant slug or UUID (e.g. `legacy`).
        tenant: String,
        /// Immutable numeric GitHub user id (never a login).
        #[arg(long, group = "subject")]
        github_user_id: Option<String>,
        /// Local account username.
        #[arg(long, group = "subject")]
        local_username: Option<String>,
        /// Tenant role: owner, admin, or member.
        #[arg(long, default_value = "owner")]
        role: String,
    },
    /// Manage the active tenant's members (tenant admin).
    Members {
        #[command(flatten)]
        api: ApiClientArgs,
        #[command(subcommand)]
        command: identity_cmds::MemberCommand,
    },
    /// Show the active tenant's membership audit log, newest first (tenant
    /// admin).
    Audit {
        #[command(flatten)]
        api: ApiClientArgs,
        #[arg(long)]
        limit: Option<u32>,
        /// Pagination cursor from a previous page's `next_cursor`.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Sign a member of the active tenant out of every session (tenant admin).
    RevokeSessions {
        #[command(flatten)]
        api: ApiClientArgs,
        user_id: Uuid,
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
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) if terminal::is_stdout_closed(&err) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            // Server text in errors goes through the escaping writer, like
            // normal output; a closed stderr must not panic either.
            drop(terminal::write_untrusted_stderr(&format!("{err:#}\n")));
            std::process::ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)] // One flat command dispatch.
async fn run() -> Result<()> {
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
        Commands::SecretKeygen { key_id } => client_cmds::cmd_secret_keygen(&key_id),
        Commands::Dev {
            db,
            serve,
            worker,
            mcp,
        } => ops::run_dev(&db.database_url, !db.skip_migrations, serve, worker, mcp).await,
        Commands::Serve { db, serve, mcp } => {
            ops::run_serve(&db.database_url, !db.skip_migrations, serve, mcp).await
        }
        Commands::Worker { db, worker, mcp } => {
            ops::run_worker(&db.database_url, !db.skip_migrations, worker, mcp).await
        }
        Commands::Run { api, args } => client_cmds::cmd_run(&api, args).await,
        Commands::Status { api, run_id } => client_cmds::cmd_status(&api, run_id).await,
        Commands::Cancel {
            api,
            run_id,
            idempotency_key,
        } => client_cmds::cmd_cancel_run(&api, run_id, idempotency_key).await,
        Commands::Plan { api, run_id, raw } => client_cmds::cmd_plan(&api, run_id, raw).await,
        Commands::Approve {
            api,
            run_id,
            approval_id,
            comment,
            idempotency_key,
        } => {
            client_cmds::cmd_decide_approval(
                &api,
                run_id,
                factory_api::dto::DecideApprovalApiRequest::Approve {
                    approval_id,
                    comment,
                },
                idempotency_key,
            )
            .await
        }
        Commands::Reject {
            api,
            run_id,
            approval_id,
            feedback,
            idempotency_key,
        } => {
            client_cmds::cmd_decide_approval(
                &api,
                run_id,
                factory_api::dto::DecideApprovalApiRequest::Reject {
                    approval_id,
                    feedback,
                },
                idempotency_key,
            )
            .await
        }
        Commands::Events {
            api,
            run_id,
            after_seq,
            limit,
            follow,
        } => client_cmds::cmd_events(&api, run_id, after_seq, (!follow).then_some(limit)).await,
        Commands::Login {
            api,
            public_base_url,
            local,
            username,
        } => {
            if local {
                login::cmd_login_local(&api, &username).await
            } else {
                login::cmd_login(&api, public_base_url.as_deref()).await
            }
        }
        Commands::Password { api } => identity_cmds::cmd_password(&api).await,
        Commands::User { api, command } => identity_cmds::cmd_user(&api, command).await,
        Commands::Logout { api } => client_cmds::cmd_logout(&api).await,
        Commands::Whoami { api } => client_cmds::cmd_whoami(&api).await,
        Commands::Tenant { command } => match command {
            TenantCommand::Grant {
                db,
                tenant,
                github_user_id,
                local_username,
                role,
            } => {
                ops::run_tenant_grant(
                    &db.database_url,
                    &tenant,
                    github_user_id.as_deref(),
                    local_username.as_deref(),
                    &role,
                )
                .await
            }
            TenantCommand::Members { api, command } => {
                identity_cmds::cmd_members(&api, command).await
            }
            TenantCommand::Audit { api, limit, cursor } => {
                identity_cmds::cmd_audit(&api, limit, cursor.as_deref()).await
            }
            TenantCommand::RevokeSessions { api, user_id } => {
                identity_cmds::cmd_revoke_sessions(&api, user_id).await
            }
            TenantCommand::Use { api, slug } => client_cmds::cmd_tenant_use(&api, &slug).await,
        },
        Commands::Validate { file, remote, api } => {
            client_cmds::cmd_validate(&file, remote.then_some(&api)).await
        }
        Commands::Workflow { api, command } => workflow_cmds::cmd_workflow(&api, command).await,
        Commands::Forge { api, command } => repo_cmds::cmd_forge(&api, command).await,
        Commands::Repo { api, command } => repo_cmds::cmd_repo(&api, command).await,
        Commands::Runs { api, args } => run_cmds::cmd_runs(&api, args).await,
        Commands::Artifacts { api, command } => run_cmds::cmd_artifacts(&api, command).await,
        Commands::Logs { api, command } => run_cmds::cmd_logs(&api, command).await,
        Commands::Trace { api, command } => trace_cmds::cmd_trace(&api, command).await,
        Commands::Skill { api, command } => skill_cmds::cmd_skill(&api, command).await,
        Commands::Llm { api, command } => llm_cmds::cmd_llm(&api, command).await,
        Commands::Mcp { api, command } => mcp_cmds::cmd_mcp(&api, command).await,
        Commands::WorkItem { api, command } => intake_cmds::cmd_work_item(&api, command).await,
        Commands::IntakeRule { api, command } => intake_cmds::cmd_intake_rule(&api, command).await,
        Commands::Schedule { api, command } => schedule_cmds::cmd_schedule(&api, command).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otlp_ca_cert_accepts_empty_value_from_compose() {
        let cli = Cli::try_parse_from([
            "factory",
            "dev",
            "--database-url",
            "postgres://localhost/factory",
            "--otlp-ca-cert",
            "",
        ])
        .expect("empty --otlp-ca-cert must be accepted");
        let Commands::Dev { worker, .. } = cli.command else {
            panic!("expected Dev command");
        };
        assert_eq!(worker.otlp_ca_cert, Some(PathBuf::new()));
    }

    #[test]
    fn otlp_ca_cert_parses_non_empty_path() {
        let cli = Cli::try_parse_from([
            "factory",
            "worker",
            "--database-url",
            "postgres://localhost/factory",
            "--otlp-ca-cert",
            "/certs/ca.crt",
        ])
        .expect("non-empty --otlp-ca-cert must be accepted");
        let Commands::Worker { worker, .. } = cli.command else {
            panic!("expected Worker command");
        };
        assert_eq!(worker.otlp_ca_cert, Some(PathBuf::from("/certs/ca.crt")));
    }
}
