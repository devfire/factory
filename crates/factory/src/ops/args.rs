//! Flags of the daemon and break-glass subcommands.

use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::path::PathBuf;

use clap::Args;
use clap::builder::{OsStringValueParser, TypedValueParser as _};
use secrecy::SecretString;

use super::{ServeMetricsArgs, WorkerMetricsArgs, parse_provider};
use crate::git_args::GitRemoteArgs;
use crate::sandbox_args::SandboxArgs;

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
    pub metrics: ServeMetricsArgs,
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
        value_parser = parse_provider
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
    pub sandbox: SandboxArgs,
    #[command(flatten)]
    pub metrics: WorkerMetricsArgs,
    #[command(flatten)]
    pub git_remote: GitRemoteArgs,
}
