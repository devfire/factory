//! Routes each parsed subcommand to its handler.

use anyhow::Result;

use super::{Commands, TenantCommand};
use crate::{
    client_cmds, identity_cmds, intake_cmds, llm_cmds, login, mcp_cmds, ops, repo_cmds, run_cmds,
    schedule_cmds, skill_cmds, trace_cmds, workflow_cmds,
};

impl Commands {
    #[allow(clippy::too_many_lines)] // One flat command dispatch.
    pub(crate) async fn run(self) -> Result<()> {
        match self {
            Self::Migrate { db } => ops::run_migrate(&db.database_url).await,
            Self::SecretKeygen { key_id } => client_cmds::cmd_secret_keygen(&key_id),
            Self::Dev {
                db,
                serve,
                worker,
                mcp,
            } => ops::run_dev(&db.database_url, !db.skip_migrations, serve, worker, mcp).await,
            Self::Serve { db, serve, mcp } => {
                ops::run_serve(&db.database_url, !db.skip_migrations, serve, mcp).await
            }
            Self::Worker { db, worker, mcp } => {
                ops::run_worker(&db.database_url, !db.skip_migrations, worker, mcp).await
            }
            Self::Run { api, args } => client_cmds::cmd_run(&api, args).await,
            Self::Status { api, run_id } => client_cmds::cmd_status(&api, run_id).await,
            Self::Cancel {
                api,
                run_id,
                idempotency_key,
            } => client_cmds::cmd_cancel_run(&api, run_id, idempotency_key).await,
            Self::Plan { api, run_id, raw } => client_cmds::cmd_plan(&api, run_id, raw).await,
            Self::Approve {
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
            Self::Reject {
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
            Self::Events {
                api,
                run_id,
                after_seq,
                limit,
                follow,
            } => client_cmds::cmd_events(&api, run_id, after_seq, (!follow).then_some(limit)).await,
            Self::Login {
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
            Self::Password { api } => identity_cmds::cmd_password(&api).await,
            Self::User { api, command } => identity_cmds::cmd_user(&api, command).await,
            Self::Logout { api } => client_cmds::cmd_logout(&api).await,
            Self::Whoami { api } => client_cmds::cmd_whoami(&api).await,
            Self::Tenant { command } => command.run().await,
            Self::Validate { file, remote, api } => {
                client_cmds::cmd_validate(&file, remote.then_some(&api)).await
            }
            Self::Workflow { api, command } => workflow_cmds::cmd_workflow(&api, command).await,
            Self::Forge { api, command } => repo_cmds::cmd_forge(&api, command).await,
            Self::Repo { api, command } => repo_cmds::cmd_repo(&api, command).await,
            Self::Runs { api, args } => run_cmds::cmd_runs(&api, args).await,
            Self::Artifacts { api, command } => run_cmds::cmd_artifacts(&api, command).await,
            Self::Logs { api, command } => run_cmds::cmd_logs(&api, command).await,
            Self::Trace { api, command } => trace_cmds::cmd_trace(&api, command).await,
            Self::Skill { api, command } => skill_cmds::cmd_skill(&api, command).await,
            Self::Llm { api, command } => llm_cmds::cmd_llm(&api, command).await,
            Self::Mcp { api, command } => mcp_cmds::cmd_mcp(&api, command).await,
            Self::WorkItem { api, command } => intake_cmds::cmd_work_item(&api, command).await,
            Self::IntakeRule { api, command } => intake_cmds::cmd_intake_rule(&api, command).await,
            Self::Schedule { api, command } => schedule_cmds::cmd_schedule(&api, command).await,
        }
    }
}

impl TenantCommand {
    async fn run(self) -> Result<()> {
        match self {
            Self::Grant {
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
            Self::Members { api, command } => identity_cmds::cmd_members(&api, command).await,
            Self::Audit { api, limit, cursor } => {
                identity_cmds::cmd_audit(&api, limit, cursor.as_deref()).await
            }
            Self::RevokeSessions { api, user_id } => {
                identity_cmds::cmd_revoke_sessions(&api, user_id).await
            }
            Self::Use { api, slug } => client_cmds::cmd_tenant_use(&api, &slug).await,
        }
    }
}
