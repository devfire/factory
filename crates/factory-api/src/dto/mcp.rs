//! Wire DTOs for MCP server admin + workflow binding endpoints. Metadata only — no secrets.

use chrono::{DateTime, Utc};
use factory_core::ids::McpServerId;
use factory_core::mcp::{McpOAuthMetadata, McpServerRecord, WorkflowMcpBinding};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{McpAuthModeDto, McpAuthStatusDto, McpTransportDto, schema};
use crate::services::mcp_servers::{McpServerChanges, McpServerDraft};

pub use crate::services::mcp_servers::MAX_MCP_OAUTH_FIELD_BYTES;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct McpOAuthMetadataResponse {
    pub issuer: Option<String>,
    pub resource: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub registration_endpoint: Option<String>,
    pub client_id: Option<String>,
    pub client_profile: Option<String>,
    pub token_endpoint_auth_method: Option<String>,
    pub scopes_requested: Option<String>,
    pub scopes_granted: Option<String>,
}
impl From<&McpOAuthMetadata> for McpOAuthMetadataResponse {
    fn from(m: &McpOAuthMetadata) -> Self {
        Self {
            issuer: m.issuer.clone(),
            resource: m.resource.clone(),
            authorization_endpoint: m.authorization_endpoint.clone(),
            token_endpoint: m.token_endpoint.clone(),
            registration_endpoint: m.registration_endpoint.clone(),
            client_id: m.client_id.clone(),
            client_profile: m.client_profile.clone(),
            token_endpoint_auth_method: m.token_endpoint_auth_method.clone(),
            scopes_requested: m.scopes_requested.clone(),
            scopes_granted: m.scopes_granted.clone(),
        }
    }
}

/// Metadata view of one MCP server. Never carries token material or ciphertext.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct McpServerResponse {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub transport: McpTransportDto,
    pub endpoint_url: String,
    pub auth_mode: McpAuthModeDto,
    pub auth_status: McpAuthStatusDto,
    pub oauth_metadata: Option<McpOAuthMetadataResponse>,
    pub oauth_scopes: Option<String>,
    pub oauth_client_profile: Option<String>,
    pub has_refresh_token: bool,
    pub has_secret: bool,
    pub token_expires_at: Option<DateTime<Utc>>,
    pub last_auth_error: Option<String>,
    pub enabled: bool,
    pub connected_by_user_id: Option<Uuid>,
    pub created_by_user_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
impl From<&McpServerRecord> for McpServerResponse {
    fn from(r: &McpServerRecord) -> Self {
        Self {
            id: r.id.as_uuid(),
            tenant_id: r.tenant_id,
            name: r.name.as_str().to_owned(),
            transport: r.transport.into(),
            endpoint_url: r.endpoint_url.as_str().to_owned(),
            auth_mode: r.auth_mode.into(),
            auth_status: r.auth_status.into(),
            oauth_metadata: r
                .oauth_metadata
                .as_ref()
                .map(McpOAuthMetadataResponse::from),
            oauth_scopes: r.oauth_scopes.clone(),
            oauth_client_profile: r.oauth_client_profile.clone(),
            has_refresh_token: r.has_refresh_token,
            has_secret: r.secret_encrypted.is_some(),
            token_expires_at: r.token_expires_at,
            last_auth_error: r.last_auth_error.clone(),
            enabled: r.enabled,
            connected_by_user_id: r.connected_by_user_id,
            created_by_user_id: r.created_by_user_id,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct McpServerListResponse {
    pub mcp_servers: Vec<McpServerResponse>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateMcpServerRequest {
    #[schema(
        min_length = 1,
        max_length = 64,
        pattern = "^[A-Za-z0-9][A-Za-z0-9_.-]*$"
    )]
    pub name: String,
    pub transport: McpTransportDto,
    /// `https` only, without userinfo or fragment.
    #[schema(format = "uri", min_length = 1, max_length = 2048)]
    pub endpoint_url: String,
    pub auth_mode: McpAuthModeDto,
    #[serde(default)]
    #[schema(max_length = 2048)]
    pub oauth_scopes: Option<String>,
    #[serde(default)]
    #[schema(max_length = 2048)]
    pub oauth_client_profile: Option<String>,
}
impl From<CreateMcpServerRequest> for McpServerDraft {
    fn from(body: CreateMcpServerRequest) -> Self {
        Self {
            name: body.name,
            transport: body.transport.into(),
            endpoint_url: body.endpoint_url,
            auth_mode: body.auth_mode.into(),
            oauth_scopes: body.oauth_scopes,
            oauth_client_profile: body.oauth_client_profile,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchMcpServerRequest {
    #[serde(default, deserialize_with = "super::non_null_option")]
    #[schema(value_type = String, min_length = 1, max_length = 64, pattern = "^[A-Za-z0-9][A-Za-z0-9_.-]*$")]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "super::non_null_option")]
    #[schema(value_type = String, format = "uri", min_length = 1, max_length = 2048)]
    pub endpoint_url: Option<String>,
    #[serde(default, deserialize_with = "super::non_null_option")]
    #[schema(value_type = McpTransportDto)]
    pub transport: Option<McpTransportDto>,
    #[serde(
        default,
        deserialize_with = "super::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<String>, max_length = 2048)]
    pub oauth_client_profile: Option<Option<String>>,
    #[serde(
        default,
        deserialize_with = "super::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<String>, max_length = 2048)]
    pub oauth_scopes: Option<Option<String>>,
    #[serde(default, deserialize_with = "super::non_null_option")]
    #[schema(value_type = bool)]
    pub enabled: Option<bool>,
}
impl From<PatchMcpServerRequest> for McpServerChanges {
    fn from(body: PatchMcpServerRequest) -> Self {
        Self {
            name: body.name,
            endpoint_url: body.endpoint_url,
            transport: body.transport.map(Into::into),
            oauth_client_profile: body.oauth_client_profile,
            oauth_scopes: body.oauth_scopes,
            enabled: body.enabled,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ClearMcpOAuthResponse {
    pub cleared: bool,
    pub revoke_instruction: String,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DeleteMcpServerResponse {
    pub deleted: bool,
    pub revoke_instruction: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct McpBindingResponse {
    pub workflow_id: Uuid,
    pub mcp_server_id: Uuid,
    pub name: String,
    /// `None` = all tools (includes any current and future tools).
    pub allowed_tools: Option<Vec<String>>,
}
impl From<&WorkflowMcpBinding> for McpBindingResponse {
    fn from(b: &WorkflowMcpBinding) -> Self {
        Self {
            workflow_id: b.workflow_id,
            mcp_server_id: b.mcp_server_id.as_uuid(),
            name: b.name.clone(),
            allowed_tools: b.allowed_tools.clone(),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct WorkflowMcpBindingsResponse {
    pub workflow_id: Uuid,
    pub bindings: Vec<McpBindingResponse>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindMcpServerRequest {
    #[serde(default)]
    #[schema(schema_with = schema::allowed_tools)]
    pub allowed_tools: Option<Vec<String>>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpBindingInput {
    pub mcp_server_id: Uuid,
    #[serde(default)]
    #[schema(schema_with = schema::allowed_tools)]
    pub allowed_tools: Option<Vec<String>>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplaceWorkflowMcpBindingsRequest {
    #[schema(max_items = 64)]
    pub bindings: Vec<McpBindingInput>,
}
impl ReplaceWorkflowMcpBindingsRequest {
    #[must_use]
    pub fn into_domain(&self, workflow_id: Uuid) -> Vec<WorkflowMcpBinding> {
        self.bindings
            .iter()
            .map(|b| WorkflowMcpBinding {
                workflow_id,
                mcp_server_id: McpServerId::from_uuid(b.mcp_server_id),
                name: String::new(),
                allowed_tools: b.allowed_tools.clone(),
            })
            .collect()
    }
}
