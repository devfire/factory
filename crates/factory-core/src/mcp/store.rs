//! Split MCP persistence ports: admin, OAuth flow, and worker execution.
//! `ApiState` holds only the first two; the worker holds only execution.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::SecretString;
use uuid::Uuid;

use crate::error::StoreError;
use crate::identity::AuthContext;
use crate::ids::RunId;

use super::types::{
    McpAuthMode, McpEndpointUrl, McpOAuthMetadata, McpServerId, McpServerName, McpServerRecord,
    McpTransport, RunMcpServerSnapshotEntry, WorkflowMcpBinding, validate_allowed_tools,
};

#[derive(Debug, Clone, PartialEq)]
pub struct NewMcpServer {
    pub id: McpServerId,
    pub name: McpServerName,
    pub transport: McpTransport,
    pub endpoint_url: McpEndpointUrl,
    pub auth_mode: McpAuthMode,
    pub oauth_scopes: Option<String>,
    pub oauth_client_profile: Option<String>,
}

/// Local patch. Outer `Option` = field present.
/// Changing `endpoint_url`/`transport`/`oauth_client_profile` clears stored
/// OAuth tokens, nulls `refresh_lease_until`, bumps `token_generation` and
/// `oauth_config_generation`, and resets to `pending_auth`. An `oauth_scopes`-only patch must NOT touch the
/// live token (takes effect at next relogin).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct McpServerPatch {
    pub name: Option<McpServerName>,
    pub endpoint_url: Option<McpEndpointUrl>,
    pub transport: Option<McpTransport>,
    pub oauth_client_profile: Option<Option<String>>,
    pub oauth_scopes: Option<Option<String>>,
    pub enabled: Option<bool>,
}

impl McpServerPatch {
    #[must_use]
    pub fn resets_oauth(&self) -> bool {
        self.endpoint_url.is_some()
            || self.transport.is_some()
            || self.oauth_client_profile.is_some()
    }
}

#[derive(Debug, Clone)]
pub struct NewMcpOAuthRequest {
    pub state_sha256: String,
    pub tenant_id: Uuid,
    pub mcp_server_id: McpServerId,
    pub user_id: Uuid,
    pub code_verifier: SecretString,
    pub oauth_metadata: McpOAuthMetadata,
    /// `oauth_config_generation` of the server record the login was planned from.
    pub oauth_config_generation: i64,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct ConsumedMcpOAuthRequest {
    pub tenant_id: Uuid,
    pub mcp_server_id: McpServerId,
    pub user_id: Uuid,
    pub code_verifier: SecretString,
    pub oauth_metadata: McpOAuthMetadata,
    pub oauth_config_generation: i64,
}

#[derive(Debug, Clone)]
pub struct StoreMcpOAuthTokens {
    pub secret_encrypted: Vec<u8>,
    pub key_id: String,
    pub oauth_metadata: McpOAuthMetadata,
    /// Generation recorded when the login started.
    pub expected_config_generation: i64,
    pub token_expires_at: Option<DateTime<Utc>>,
    pub has_refresh_token: bool,
    pub connected_by_user_id: Uuid,
}

/// Validates a binding ceiling before persistence (DSL-aligned rules).
/// # Errors
/// Returns [`StoreError::InvalidMcpServer`] on violation.
pub fn validate_binding_ceiling(tools: Option<&[String]>) -> Result<(), StoreError> {
    validate_allowed_tools(tools).map_err(|e| StoreError::InvalidMcpServer {
        reason: e.to_string(),
    })
}

#[async_trait]
pub trait McpAdminStore: Send + Sync + 'static {
    async fn create_mcp_server(
        &self,
        auth: &AuthContext,
        new: &NewMcpServer,
        now: DateTime<Utc>,
    ) -> Result<McpServerRecord, StoreError>;
    async fn get_mcp_server(
        &self,
        auth: &AuthContext,
        id: McpServerId,
    ) -> Result<Option<McpServerRecord>, StoreError>;
    async fn get_mcp_server_by_name(
        &self,
        auth: &AuthContext,
        name: &str,
    ) -> Result<Option<McpServerRecord>, StoreError>;
    async fn list_mcp_servers(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<McpServerRecord>, StoreError>;
    /// See [`McpServerPatch`] for the token-clearing / generation-bump contract.
    async fn patch_mcp_server(
        &self,
        auth: &AuthContext,
        id: McpServerId,
        patch: &McpServerPatch,
        now: DateTime<Utc>,
    ) -> Result<McpServerRecord, StoreError>;
    async fn delete_mcp_server(
        &self,
        auth: &AuthContext,
        id: McpServerId,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError>;
    /// Clears secret/key/expiry/lease, bumps `token_generation`.
    async fn clear_mcp_oauth_tokens(
        &self,
        auth: &AuthContext,
        id: McpServerId,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;
    async fn list_workflow_mcp_bindings(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
    ) -> Result<Vec<WorkflowMcpBinding>, StoreError>;
    /// Implementations must call [`validate_binding_ceiling`] on `allowed_tools`.
    async fn bind_workflow_mcp_server(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        mcp_server_id: McpServerId,
        allowed_tools: Option<Vec<String>>,
        now: DateTime<Utc>,
    ) -> Result<WorkflowMcpBinding, StoreError>;
    async fn unbind_workflow_mcp_server(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        mcp_server_id: McpServerId,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError>;
    /// Implementations must call [`validate_binding_ceiling`] on each binding.
    async fn replace_workflow_mcp_bindings(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        bindings: &[WorkflowMcpBinding],
        now: DateTime<Utc>,
    ) -> Result<Vec<WorkflowMcpBinding>, StoreError>;
}

#[async_trait]
pub trait McpOAuthFlowStore: Send + Sync + 'static {
    async fn create_mcp_oauth_request(
        &self,
        request: &NewMcpOAuthRequest,
    ) -> Result<(), StoreError>;
    /// Atomic consume: unexpired, started by `auth`'s user in `auth`'s tenant,
    /// and that user still tenant admin. Anyone else's state is left untouched.
    async fn consume_mcp_oauth_request(
        &self,
        auth: &AuthContext,
        state_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ConsumedMcpOAuthRequest>, StoreError>;
    async fn purge_expired_mcp_oauth_requests(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError>;
    /// Persists sealed bundle + metadata, sets `connected_by_user_id`,
    /// nulls lease, bumps `token_generation`. Fails with
    /// [`StoreError::McpServerConfigChanged`], saving nothing, when the server's
    /// `oauth_config_generation` differs from `expected_config_generation`.
    async fn store_mcp_oauth_tokens(
        &self,
        auth: &AuthContext,
        id: McpServerId,
        tokens: &StoreMcpOAuthTokens,
        now: DateTime<Utc>,
    ) -> Result<McpServerRecord, StoreError>;
}

#[async_trait]
pub trait McpExecutionStore: Send + Sync + 'static {
    async fn load_run_mcp_servers(
        &self,
        tenant_id: Uuid,
        run_id: RunId,
    ) -> Result<Vec<RunMcpServerSnapshotEntry>, StoreError>;
    async fn load_execution_mcp_server(
        &self,
        tenant_id: Uuid,
        mcp_server_id: McpServerId,
    ) -> Result<Option<McpServerRecord>, StoreError>;
    /// Atomic lease claim: only when `enabled = true AND secret_encrypted IS NOT NULL
    /// AND token_generation = expected_generation AND (refresh_lease_until IS NULL
    /// OR refresh_lease_until <= NOW())`; returns the exact stamped lease instant.
    async fn try_claim_oauth_refresh_lease(
        &self,
        tenant_id: Uuid,
        mcp_server_id: McpServerId,
        expected_generation: i64,
        lease_ttl_secs: i64,
    ) -> Result<Option<DateTime<Utc>>, StoreError>;
    /// Fenced on `(token_generation = expected_generation, refresh_lease_until = expected_lease_until)`.
    #[allow(clippy::too_many_arguments)]
    async fn commit_refreshed_oauth_tokens(
        &self,
        tenant_id: Uuid,
        mcp_server_id: McpServerId,
        expected_generation: i64,
        expected_lease_until: DateTime<Utc>,
        secret_encrypted: Vec<u8>,
        key_id: String,
        token_expires_at: Option<DateTime<Utc>>,
        has_refresh_token: bool,
    ) -> Result<bool, StoreError>;
    /// Fenced on `(token_generation, refresh_lease_until)` like commit.
    async fn record_oauth_refresh_failure(
        &self,
        tenant_id: Uuid,
        mcp_server_id: McpServerId,
        expected_generation: i64,
        expected_lease_until: DateTime<Utc>,
        error_summary: String,
    ) -> Result<bool, StoreError>;
    /// Gives up a claimed lease without touching the tokens or auth status.
    /// Fenced on `(token_generation, refresh_lease_until)` like commit.
    async fn release_oauth_refresh_lease(
        &self,
        tenant_id: Uuid,
        mcp_server_id: McpServerId,
        expected_generation: i64,
        expected_lease_until: DateTime<Utc>,
    ) -> Result<bool, StoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_ceiling_validation_rejects_empty_and_dup() {
        assert!(validate_binding_ceiling(None).is_ok());
        assert!(validate_binding_ceiling(Some(&["read".to_owned()])).is_ok());
        assert!(validate_binding_ceiling(Some(&[])).is_err());
        assert!(validate_binding_ceiling(Some(&["a".to_owned(), "a".to_owned()])).is_err());
    }

    #[test]
    fn oauth_request_debug_redacts_pkce_verifier() {
        let consumed = ConsumedMcpOAuthRequest {
            tenant_id: Uuid::nil(),
            mcp_server_id: McpServerId(Uuid::nil()),
            user_id: Uuid::nil(),
            code_verifier: SecretString::from("canary-verifier"),
            oauth_metadata: serde_json::from_str("{}").unwrap(),
            oauth_config_generation: 0,
        };
        assert!(!format!("{consumed:?}").contains("canary-verifier"));
    }

    #[test]
    fn scopes_only_patch_does_not_reset_oauth() {
        let patch = McpServerPatch {
            name: None,
            endpoint_url: None,
            transport: None,
            oauth_client_profile: None,
            oauth_scopes: Some(Some("read".to_owned())),
            enabled: None,
        };
        assert!(!patch.resets_oauth());
        let patch = McpServerPatch {
            name: None,
            endpoint_url: None,
            transport: Some(McpTransport::Sse),
            oauth_client_profile: None,
            oauth_scopes: None,
            enabled: None,
        };
        assert!(patch.resets_oauth());
    }
}
