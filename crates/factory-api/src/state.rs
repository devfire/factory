//! The state the router and the services share. Its stores and adapters are
//! private to this crate.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use factory_core::forge::{ForgeConnectApi, ForgeIssueApi};
use factory_core::identity::{IdentityProvider, IdentityStore};
use factory_core::intake::{IntakeRuleStore, ScheduleStore, WebhookDeliveryStore, WorkItemStore};
use factory_core::llm_crypto::SecretEncryption;
use factory_core::llm_provider::{LlmEnrollmentRegistry, LlmProviderStore};
use factory_core::ports::{
    ArtifactStore, Clock, RunControlStore, RunQueryStore, SkillStore, WorkflowStore,
};
use factory_core::repository::RepositoryStore;

use crate::auth::LoginAllowlist;
use crate::auth_service::AuthService;
use crate::{
    ApiConfig, ReadinessCheck, error, forge_connect, mcp_engine, origin, services, webhook_verify,
};

/// Everything an [`ApiState`] is built from. [`ApiState::new`] consumes it, so
/// the stores and adapters cannot be read back out of the state.
#[derive(Clone)]
pub struct ApiStateDeps {
    /// Run creation and approval decisions.
    pub run_control: Arc<dyn RunControlStore>,
    /// Tenant-scoped run reads.
    pub run_store: Arc<dyn RunQueryStore>,
    pub artifact_store: Arc<dyn ArtifactStore>,
    pub identity_store: Arc<dyn IdentityStore>,
    pub identity_provider: Arc<dyn IdentityProvider>,
    pub allowlist: Arc<LoginAllowlist>,
    pub workflow_store: Arc<dyn WorkflowStore>,
    pub repository_store: Arc<dyn RepositoryStore>,
    pub work_item_store: Arc<dyn WorkItemStore>,
    pub intake_rule_store: Arc<dyn IntakeRuleStore>,
    pub schedule_store: Arc<dyn ScheduleStore>,
    pub webhook_store: Arc<dyn WebhookDeliveryStore>,
    /// The deployment's GitHub App; `None` when unconfigured, in which case
    /// connecting and registering answer `503`.
    pub forge: Option<Arc<dyn ForgeConnectApi>>,
    /// GitHub App issue-comment and live collaborator-permission adapter.
    pub forge_issues: Option<Arc<dyn ForgeIssueApi>>,
    /// Per-sender webhook trigger rate limiter shared across requests.
    pub webhook_limiter: webhook_verify::WebhookTriggerRateLimiter,
    pub skill_store: Arc<dyn SkillStore>,
    pub llm_provider_store: Arc<dyn LlmProviderStore>,
    pub mcp_store: Arc<dyn factory_core::mcp::McpAdminStore>,
    /// MCP server OAuth wiring; `None` makes authorizing answer `503`.
    pub mcp_oauth: Option<mcp_engine::McpOAuth>,
    pub llm_enrollments: Arc<LlmEnrollmentRegistry>,
    /// Serve-side HPKE sealer (public key only). `None` when
    /// `FACTORY_SECRET_ENCRYPTION_PUBKEY` is unset: connect/callback
    /// routes then refuse (503) while the rest of the API serves.
    pub secret_sealer: Option<SecretEncryption>,
    pub clock: Arc<dyn Clock>,
    pub readiness: Arc<dyn ReadinessCheck>,
    pub config: ApiConfig,
    /// Change bus, stream bulkheads and shutdown signal of the live streams.
    pub streams: services::stream::StreamHub,
    pub draining: Arc<AtomicBool>,
}

/// Shared state injected into Axum handlers. Stores and adapters are private to
/// this crate: other crates go through the services.
#[derive(Clone)]
pub struct ApiState {
    /// Run creation and approval decisions.
    pub(crate) run_control: Arc<dyn RunControlStore>,
    /// Tenant-scoped run reads.
    pub(crate) run_store: Arc<dyn RunQueryStore>,
    pub(crate) artifact_store: Arc<dyn ArtifactStore>,
    pub(crate) identity_store: Arc<dyn IdentityStore>,
    pub(crate) identity_provider: Arc<dyn IdentityProvider>,
    pub(crate) allowlist: Arc<LoginAllowlist>,
    pub(crate) workflow_store: Arc<dyn WorkflowStore>,
    pub(crate) repository_store: Arc<dyn RepositoryStore>,
    pub(crate) work_item_store: Arc<dyn WorkItemStore>,
    pub(crate) intake_rule_store: Arc<dyn IntakeRuleStore>,
    pub(crate) schedule_store: Arc<dyn ScheduleStore>,
    pub(crate) webhook_store: Arc<dyn WebhookDeliveryStore>,
    /// The deployment's GitHub App; `None` when unconfigured, in which case
    /// connecting and registering answer `503`.
    pub(crate) forge: Option<Arc<dyn ForgeConnectApi>>,
    /// GitHub App issue-comment and live collaborator-permission adapter.
    pub(crate) forge_issues: Option<Arc<dyn ForgeIssueApi>>,
    /// Per-sender webhook trigger rate limiter shared across requests.
    pub(crate) webhook_limiter: webhook_verify::WebhookTriggerRateLimiter,
    pub(crate) skill_store: Arc<dyn SkillStore>,
    pub(crate) llm_provider_store: Arc<dyn LlmProviderStore>,
    pub(crate) mcp_store: Arc<dyn factory_core::mcp::McpAdminStore>,
    /// MCP server OAuth wiring; `None` makes authorizing answer `503`.
    pub(crate) mcp_oauth: Option<mcp_engine::McpOAuth>,
    pub(crate) llm_enrollments: Arc<LlmEnrollmentRegistry>,
    /// Serve-side HPKE sealer (public key only). `None` when
    /// `FACTORY_SECRET_ENCRYPTION_PUBKEY` is unset: connect/callback
    /// routes then refuse (503) while the rest of the API serves.
    pub(crate) secret_sealer: Option<SecretEncryption>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) readiness: Arc<dyn ReadinessCheck>,
    pub config: ApiConfig,
    /// Change bus, stream bulkheads and shutdown signal of the live streams.
    pub streams: services::stream::StreamHub,
    pub(crate) draining: Arc<AtomicBool>,
}

/// The parts of [`ApiState`] that browser login works with directly.
pub struct BrowserLogin {
    pub identity_store: Arc<dyn IdentityStore>,
    pub identity_provider: Arc<dyn IdentityProvider>,
    pub allowlist: Arc<LoginAllowlist>,
    pub clock: Arc<dyn Clock>,
}

impl ApiState {
    /// Builds the state. The destructuring is exhaustive, so a new dependency
    /// cannot be left out.
    #[must_use]
    pub fn new(deps: ApiStateDeps) -> Self {
        let ApiStateDeps {
            run_control,
            run_store,
            artifact_store,
            identity_store,
            identity_provider,
            allowlist,
            workflow_store,
            repository_store,
            work_item_store,
            intake_rule_store,
            schedule_store,
            webhook_store,
            forge,
            forge_issues,
            webhook_limiter,
            skill_store,
            llm_provider_store,
            mcp_store,
            mcp_oauth,
            llm_enrollments,
            secret_sealer,
            clock,
            readiness,
            config,
            streams,
            draining,
        } = deps;
        Self {
            run_control,
            run_store,
            artifact_store,
            identity_store,
            identity_provider,
            allowlist,
            workflow_store,
            repository_store,
            work_item_store,
            intake_rule_store,
            schedule_store,
            webhook_store,
            forge,
            forge_issues,
            webhook_limiter,
            skill_store,
            llm_provider_store,
            mcp_store,
            mcp_oauth,
            llm_enrollments,
            secret_sealer,
            clock,
            readiness,
            config,
            streams,
            draining,
        }
    }

    /// The current time on the deployment's clock.
    #[must_use]
    pub fn now(&self) -> chrono::DateTime<chrono::Utc> {
        self.clock.now()
    }

    /// The configured LLM enrollment flows.
    #[must_use]
    pub fn llm_enrollments(&self) -> &LlmEnrollmentRegistry {
        &self.llm_enrollments
    }

    /// Whether this deployment has a GitHub App.
    #[must_use]
    pub fn github_app_configured(&self) -> bool {
        self.forge.is_some()
    }

    /// Where to send someone to install the GitHub App.
    ///
    /// # Errors
    ///
    /// `503` without a configured App.
    pub fn github_app_install_url(&self) -> Result<url::Url, error::ApiError> {
        forge_connect::connect_api(self).map(|forge| forge.install_url())
    }

    /// What browser login needs. It is the one way to reach the identity store
    /// from outside this crate, and is only for the login and session handlers.
    #[must_use]
    pub fn browser_login(&self) -> BrowserLogin {
        BrowserLogin {
            identity_store: Arc::clone(&self.identity_store),
            identity_provider: Arc::clone(&self.identity_provider),
            allowlist: Arc::clone(&self.allowlist),
            clock: Arc::clone(&self.clock),
        }
    }

    /// How this deployment derives its public origin from a request.
    #[must_use]
    pub fn origin_policy(&self) -> origin::OriginPolicy {
        origin::OriginPolicy::new(
            self.config.trusted_proxy_cidrs.clone(),
            self.config.public_base_url.clone(),
        )
    }

    /// Session and device-flow operations over this state's identity store.
    #[must_use]
    pub fn auth_service(&self) -> AuthService {
        AuthService::new(Arc::clone(&self.identity_store), Arc::clone(&self.clock))
    }

    /// Replaces `forge` after construction.
    #[cfg(feature = "test-support")]
    pub fn set_forge(&mut self, forge: Option<Arc<dyn ForgeConnectApi>>) {
        self.forge = forge;
    }

    /// Replaces `forge_issues` after construction.
    #[cfg(feature = "test-support")]
    pub fn set_forge_issues(&mut self, forge_issues: Option<Arc<dyn ForgeIssueApi>>) {
        self.forge_issues = forge_issues;
    }

    /// Replaces `mcp_oauth` after construction.
    #[cfg(feature = "test-support")]
    pub fn set_mcp_oauth(&mut self, mcp_oauth: Option<mcp_engine::McpOAuth>) {
        self.mcp_oauth = mcp_oauth;
    }

    /// Replaces `secret_sealer` after construction.
    #[cfg(feature = "test-support")]
    pub fn set_secret_sealer(&mut self, secret_sealer: Option<SecretEncryption>) {
        self.secret_sealer = secret_sealer;
    }
}
