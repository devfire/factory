//! Control-plane operations shared by every HTTP surface.
//!
//! `/v1/*` handlers and the Web UI both call these services, so tenant
//! scoping, RBAC, input validation, idempotency and domain metrics cannot
//! differ between them. A service takes an [`AuthContext`] plus domain
//! inputs, and returns domain types or [`ApiError`]; wire DTOs stay in the
//! handlers. Admin operations check the role before they validate input, so a
//! non-admin always gets `403`.
//!
//! [`AuthContext`]: factory_core::identity::AuthContext
//! [`ApiError`]: crate::error::ApiError

// Every error is the `ApiError` the caller renders; the cases are the same
// across services and are described on the `/v1` operations.
#![allow(clippy::missing_errors_doc)]

pub mod approvals;
pub mod artifacts;
pub mod backlog_dispatcher;
pub mod github_intake;
mod github_intake_match;
pub mod identity_admin;
pub mod intake_rules;
pub(crate) mod keyed_quota;
pub mod list_stream;
pub mod llm_providers;
pub mod mcp_servers;
pub mod output_stream;
pub mod repositories;
pub mod resource_stream;
pub mod run_stream;
pub mod runs;
pub mod scheduler_loop;
pub mod schedules;
pub mod skills;
pub mod status_reporter;
pub mod stream;
pub mod trace_destinations;
pub mod trace_stream;
pub mod traces;
pub mod work_items;
pub mod workflows;

use std::sync::Arc;

use crate::ApiState;

impl ApiState {
    /// Tenant memberships and local accounts.
    #[must_use]
    pub fn identity_admin(&self) -> identity_admin::IdentityAdminService {
        identity_admin::IdentityAdminService::new(
            Arc::clone(&self.identity_store),
            Arc::clone(&self.clock),
            self.config.local_login_enabled,
            self.config.local_operator.clone(),
        )
    }

    /// Run submission and run, task and event reads.
    #[must_use]
    pub fn runs(&self) -> runs::RunService {
        runs::RunService::new(
            Arc::clone(&self.run_control),
            Arc::clone(&self.run_store),
            Arc::clone(&self.clock),
        )
    }

    /// Run traces and trace retention.
    #[must_use]
    pub fn traces(&self) -> traces::TraceService {
        traces::TraceService::new(Arc::clone(&self.trace_store), Arc::clone(&self.clock))
    }

    /// Trace export destinations and their public keys.
    #[must_use]
    pub fn trace_destinations(&self) -> trace_destinations::TraceDestinationService {
        trace_destinations::TraceDestinationService::new(
            Arc::clone(&self.trace_destination_store),
            Arc::clone(&self.clock),
            self.config.oidc_issuer.clone(),
            self.secret_sealer.clone(),
        )
    }

    /// Plan review and approval decisions.
    #[must_use]
    pub fn approvals(&self) -> approvals::ApprovalService {
        approvals::ApprovalService::new(
            Arc::clone(&self.run_control),
            Arc::clone(&self.run_store),
            Arc::clone(&self.artifact_store),
            Arc::clone(&self.clock),
        )
    }

    /// Run artifact reads.
    #[must_use]
    pub fn artifacts(&self) -> artifacts::ArtifactService {
        artifacts::ArtifactService::new(
            Arc::clone(&self.run_store),
            Arc::clone(&self.artifact_store),
        )
    }

    /// Saved workflows and their revisions.
    #[must_use]
    pub fn workflows(&self) -> workflows::WorkflowService {
        workflows::WorkflowService::new(Arc::clone(&self.workflow_store), Arc::clone(&self.clock))
    }

    /// Tenant `SKILL.md` definitions.
    #[must_use]
    pub fn skills(&self) -> skills::SkillService {
        skills::SkillService::new(Arc::clone(&self.skill_store), Arc::clone(&self.clock))
    }

    /// LLM provider connections and workflow bindings.
    #[must_use]
    pub fn llm_providers(&self) -> llm_providers::LlmProviderService {
        llm_providers::LlmProviderService::new(
            Arc::clone(&self.llm_provider_store),
            Arc::clone(&self.llm_enrollments),
            Arc::clone(&self.clock),
        )
    }

    /// MCP servers and workflow bindings.
    #[must_use]
    pub fn mcp_servers(&self) -> mcp_servers::McpServerService {
        mcp_servers::McpServerService::new(Arc::clone(&self.mcp_store), Arc::clone(&self.clock))
    }

    /// Forge connections, registered repositories, and ref resolution.
    #[must_use]
    pub fn repositories(&self) -> repositories::RepositoryService {
        repositories::RepositoryService::new(
            Arc::clone(&self.repository_store),
            self.forge.clone(),
            Arc::clone(&self.clock),
        )
    }

    /// Prioritised work-item backlog.
    #[must_use]
    pub fn work_items(&self) -> work_items::WorkItemService {
        work_items::WorkItemService::new(
            Arc::clone(&self.work_item_store),
            Arc::clone(&self.repository_store),
            Arc::clone(&self.clock),
        )
    }

    /// Repository intake rules.
    #[must_use]
    pub fn intake_rules(&self) -> intake_rules::IntakeRuleService {
        intake_rules::IntakeRuleService::new(
            Arc::clone(&self.intake_rule_store),
            Arc::clone(&self.clock),
        )
    }

    /// Recurring schedules.
    #[must_use]
    pub fn schedules(&self) -> schedules::ScheduleService {
        schedules::ScheduleService::new(Arc::clone(&self.schedule_store), Arc::clone(&self.clock))
    }

    /// Inbound GitHub webhook ingestion service.
    #[must_use]
    pub fn github_intake(&self) -> github_intake::GithubIntakeService {
        github_intake::GithubIntakeService::new(
            self.config.github_webhook_secret.clone(),
            Arc::clone(&self.webhook_store),
            Arc::clone(&self.intake_rule_store),
            self.forge.clone(),
            self.forge_issues.clone(),
            self.webhook_limiter.clone(),
            Arc::clone(&self.clock),
        )
    }
}
