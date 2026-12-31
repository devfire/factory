//! The `factory` command tree.

mod dispatch;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use uuid::Uuid;

use crate::api_args::ApiClientArgs;
use crate::ops::{DbArgs, McpOperatorArgs, ServeArgs, WorkerArgs};
use crate::{
    client_cmds, identity_cmds, intake_cmds, llm_cmds, mcp_cmds, repo_cmds, run_cmds,
    schedule_cmds, skill_cmds, trace_cmds, workflow_cmds,
};

#[derive(Debug, Parser)]
#[command(
    name = "factory",
    about = "Dark Software Factory control-plane server, worker, and HTTP client"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Commands,
}

// CLI parsed once at startup; variant size is irrelevant and boxing the
// flattened clap arg structs would churn every destructuring site.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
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
