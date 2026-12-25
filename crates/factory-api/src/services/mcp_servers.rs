//! Tenant MCP servers and workflow bindings. Metadata only.

use std::collections::HashSet;
use std::sync::Arc;

use factory_core::identity::AuthContext;
use factory_core::ids::McpServerId;
use factory_core::mcp::{
    MAX_MCP_SERVERS_PER_SET, McpAdminStore, McpAuthMode, McpEndpointUrl, McpServerName,
    McpServerPatch, McpServerRecord, McpTransport, NewMcpServer, WorkflowMcpBinding,
    validate_allowed_tools,
};
use factory_core::ports::Clock;
use uuid::Uuid;

use crate::error::ApiError;

/// Longest `oauth_scopes` or `oauth_client_profile` accepted.
pub const MAX_MCP_OAUTH_FIELD_BYTES: usize = 2048;

/// What the admin still has to do after Factory drops its tokens.
pub const MCP_REVOKE_INSTRUCTION: &str = "Factory cleared its stored copy only and did not call provider revocation; revoke the OAuth grant in the provider account if needed";

/// A new server as submitted.
pub struct McpServerDraft {
    pub name: String,
    pub transport: McpTransport,
    pub endpoint_url: String,
    pub auth_mode: McpAuthMode,
    pub oauth_scopes: Option<String>,
    pub oauth_client_profile: Option<String>,
}

/// A partial update as submitted; `Some(None)` clears a field.
#[derive(Default)]
#[allow(clippy::option_option)]
pub struct McpServerChanges {
    pub name: Option<String>,
    pub endpoint_url: Option<String>,
    pub transport: Option<McpTransport>,
    pub oauth_client_profile: Option<Option<String>>,
    pub oauth_scopes: Option<Option<String>>,
    pub enabled: Option<bool>,
}

#[allow(clippy::needless_pass_by_value)] // Used as a `map_err` argument.
fn invalid(err: impl ToString) -> ApiError {
    ApiError::unprocessable(err.to_string())
}

fn not_found(id: McpServerId) -> ApiError {
    ApiError::not_found(format!("MCP server {id} not found"))
}

/// Blank is unset; anything else must be bounded and free of NUL bytes.
fn oauth_field(value: Option<String>, field: &str) -> Result<Option<String>, ApiError> {
    match value {
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) if s.contains('\0') || s.len() > MAX_MCP_OAUTH_FIELD_BYTES => {
            Err(invalid(format!("{field} invalid")))
        }
        value => Ok(value),
    }
}

fn name(raw: &str) -> Result<McpServerName, ApiError> {
    McpServerName::parse(raw).map_err(invalid)
}

fn endpoint(raw: &str) -> Result<McpEndpointUrl, ApiError> {
    McpEndpointUrl::parse(raw).map_err(invalid)
}

#[derive(Clone)]
pub struct McpServerService {
    servers: Arc<dyn McpAdminStore>,
    clock: Arc<dyn Clock>,
}

impl McpServerService {
    #[must_use]
    pub fn new(servers: Arc<dyn McpAdminStore>, clock: Arc<dyn Clock>) -> Self {
        Self { servers, clock }
    }

    pub async fn list(&self, auth: &AuthContext) -> Result<Vec<McpServerRecord>, ApiError> {
        Ok(self.servers.list_mcp_servers(auth).await?)
    }

    pub async fn get(
        &self,
        auth: &AuthContext,
        id: McpServerId,
    ) -> Result<McpServerRecord, ApiError> {
        self.servers
            .get_mcp_server(auth, id)
            .await?
            .ok_or_else(|| not_found(id))
    }

    /// Registers a remote server (admin).
    pub async fn create(
        &self,
        auth: &AuthContext,
        draft: McpServerDraft,
    ) -> Result<McpServerRecord, ApiError> {
        auth.require_admin("creating MCP servers")?;
        let server = NewMcpServer {
            id: McpServerId::new(),
            name: name(&draft.name)?,
            transport: draft.transport,
            endpoint_url: endpoint(&draft.endpoint_url)?,
            auth_mode: draft.auth_mode,
            oauth_scopes: oauth_field(draft.oauth_scopes, "oauth_scopes")?,
            oauth_client_profile: oauth_field(draft.oauth_client_profile, "oauth_client_profile")?,
        };
        Ok(self
            .servers
            .create_mcp_server(auth, &server, self.clock.now())
            .await?)
    }

    /// Applies a partial update (admin).
    pub async fn patch(
        &self,
        auth: &AuthContext,
        id: McpServerId,
        changes: McpServerChanges,
    ) -> Result<McpServerRecord, ApiError> {
        auth.require_admin("updating MCP servers")?;
        let patch = McpServerPatch {
            name: changes.name.as_deref().map(name).transpose()?,
            endpoint_url: changes.endpoint_url.as_deref().map(endpoint).transpose()?,
            transport: changes.transport,
            oauth_client_profile: changes
                .oauth_client_profile
                .map(|v| oauth_field(v, "oauth_client_profile"))
                .transpose()?,
            oauth_scopes: changes
                .oauth_scopes
                .map(|v| oauth_field(v, "oauth_scopes"))
                .transpose()?,
            enabled: changes.enabled,
        };
        Ok(self
            .servers
            .patch_mcp_server(auth, id, &patch, self.clock.now())
            .await?)
    }

    /// Deletes a server (admin). `404` if it is already gone, including when a
    /// concurrent delete wins. The caller shows [`MCP_REVOKE_INSTRUCTION`].
    pub async fn delete(&self, auth: &AuthContext, id: McpServerId) -> Result<(), ApiError> {
        auth.require_admin("deleting MCP servers")?;
        self.get(auth, id).await?;
        if !self
            .servers
            .delete_mcp_server(auth, id, self.clock.now())
            .await?
        {
            return Err(not_found(id));
        }
        Ok(())
    }

    /// Drops stored OAuth tokens (admin). The caller shows
    /// [`MCP_REVOKE_INSTRUCTION`].
    pub async fn clear_oauth(&self, auth: &AuthContext, id: McpServerId) -> Result<(), ApiError> {
        auth.require_admin("clearing MCP OAuth tokens")?;
        self.get(auth, id).await?;
        self.servers
            .clear_mcp_oauth_tokens(auth, id, self.clock.now())
            .await?;
        Ok(())
    }

    pub async fn workflow_bindings(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
    ) -> Result<Vec<WorkflowMcpBinding>, ApiError> {
        Ok(self
            .servers
            .list_workflow_mcp_bindings(auth, workflow_id)
            .await?)
    }

    /// Replaces every binding of a workflow (admin).
    pub async fn replace_workflow_bindings(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        bindings: &[WorkflowMcpBinding],
    ) -> Result<Vec<WorkflowMcpBinding>, ApiError> {
        auth.require_admin("binding MCP servers to workflows")?;
        if bindings.len() > MAX_MCP_SERVERS_PER_SET {
            return Err(invalid("too many MCP bindings"));
        }
        let mut seen = HashSet::new();
        for binding in bindings {
            if !seen.insert(binding.mcp_server_id) {
                return Err(invalid("duplicate mcp_server_id in bindings"));
            }
            validate_allowed_tools(binding.allowed_tools.as_deref()).map_err(invalid)?;
        }
        Ok(self
            .servers
            .replace_workflow_mcp_bindings(auth, workflow_id, bindings, self.clock.now())
            .await?)
    }

    /// Binds a server; `allowed_tools: None` allows all tools (admin).
    pub async fn bind_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        id: McpServerId,
        allowed_tools: Option<Vec<String>>,
    ) -> Result<WorkflowMcpBinding, ApiError> {
        auth.require_admin("binding MCP servers to workflows")?;
        validate_allowed_tools(allowed_tools.as_deref()).map_err(invalid)?;
        Ok(self
            .servers
            .bind_workflow_mcp_server(auth, workflow_id, id, allowed_tools, self.clock.now())
            .await?)
    }

    /// Removes a binding, idempotently (admin).
    pub async fn unbind_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        id: McpServerId,
    ) -> Result<(), ApiError> {
        auth.require_admin("binding MCP servers to workflows")?;
        self.servers
            .unbind_workflow_mcp_server(auth, workflow_id, id, self.clock.now())
            .await?;
        Ok(())
    }
}
