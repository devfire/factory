//! Wire DTOs for MCP server admin + workflow binding endpoints. Metadata only — no secrets.

use chrono::{DateTime, Utc};
use factory_core::mcp::{
    McpAuthMode, McpEndpointUrl, McpOAuthMetadata, McpServerId, McpServerName, McpServerPatch,
    McpServerRecord, McpTransport, NewMcpServer, WorkflowMcpBinding, validate_allowed_tools,
};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::ApiError;

// Serde patch pattern: outer `None` = absent, `Some(None)` = explicit null clear.
#[allow(clippy::option_option)]
fn double_option<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

fn auth_status_str(s: factory_core::mcp::McpAuthStatus) -> String {
    match s {
        factory_core::mcp::McpAuthStatus::NotRequired => "not_required",
        factory_core::mcp::McpAuthStatus::PendingAuth => "pending_auth",
        factory_core::mcp::McpAuthStatus::Connected => "connected",
        factory_core::mcp::McpAuthStatus::Expired => "expired",
        factory_core::mcp::McpAuthStatus::RefreshFailed => "refresh_failed",
    }
    .to_owned()
}
fn transport_str(t: McpTransport) -> String {
    match t {
        McpTransport::Http => "http",
        McpTransport::Sse => "sse",
    }
    .to_owned()
}
fn auth_mode_str(a: McpAuthMode) -> String {
    match a {
        McpAuthMode::None => "none",
        McpAuthMode::OAuth2 => "oauth2",
    }
    .to_owned()
}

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
    pub transport: String,
    pub endpoint_url: String,
    pub auth_mode: String,
    pub auth_status: String,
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
            id: r.id.0,
            tenant_id: r.tenant_id,
            name: r.name.as_str().to_owned(),
            transport: transport_str(r.transport),
            endpoint_url: r.endpoint_url.as_str().to_owned(),
            auth_mode: auth_mode_str(r.auth_mode),
            auth_status: auth_status_str(r.auth_status),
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
    pub name: String,
    pub transport: String,
    pub endpoint_url: String,
    pub auth_mode: String,
    #[serde(default)]
    pub oauth_scopes: Option<String>,
    #[serde(default)]
    pub oauth_client_profile: Option<String>,
}
impl CreateMcpServerRequest {
    /// Converts this request into a validated domain value.
    ///
    /// # Errors
    /// Returns [`ApiError`] (`422`) when any field fails validation.
    pub fn into_domain(self) -> Result<NewMcpServer, ApiError> {
        Ok(NewMcpServer {
            id: McpServerId::new(),
            name: parse_name(&self.name)?,
            transport: parse_transport(&self.transport)?,
            endpoint_url: McpEndpointUrl::parse(&self.endpoint_url)
                .map_err(|e| ApiError::unprocessable(e.to_string()))?,
            auth_mode: parse_auth_mode(&self.auth_mode)?,
            oauth_scopes: clean_opt(self.oauth_scopes, "oauth_scopes")?,
            oauth_client_profile: clean_opt(self.oauth_client_profile, "oauth_client_profile")?,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchMcpServerRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(
        default,
        deserialize_with = "double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub oauth_client_profile: Option<Option<String>>,
    #[serde(
        default,
        deserialize_with = "double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub oauth_scopes: Option<Option<String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
}
impl PatchMcpServerRequest {
    /// Converts this patch request into a validated domain patch.
    ///
    /// # Errors
    /// Returns [`ApiError`] (`422`) when any present field fails validation.
    pub fn into_domain(self) -> Result<McpServerPatch, ApiError> {
        Ok(McpServerPatch {
            name: self.name.as_deref().map(parse_name).transpose()?,
            endpoint_url: self
                .endpoint_url
                .as_deref()
                .map(|s| {
                    McpEndpointUrl::parse(s).map_err(|e| ApiError::unprocessable(e.to_string()))
                })
                .transpose()?,
            transport: self.transport.as_deref().map(parse_transport).transpose()?,
            oauth_client_profile: match self.oauth_client_profile {
                Some(v) => Some(clean_opt(v, "oauth_client_profile")?),
                None => None,
            },
            oauth_scopes: match self.oauth_scopes {
                Some(v) => Some(clean_opt(v, "oauth_scopes")?),
                None => None,
            },
            enabled: self.enabled,
        })
    }
}

fn parse_name(s: &str) -> Result<McpServerName, ApiError> {
    McpServerName::parse(s).map_err(|e| ApiError::unprocessable(e.to_string()))
}
fn parse_transport(s: &str) -> Result<McpTransport, ApiError> {
    match s {
        "http" => Ok(McpTransport::Http),
        "sse" => Ok(McpTransport::Sse),
        _ => Err(ApiError::unprocessable("transport must be `http` or `sse`")),
    }
}
fn parse_auth_mode(s: &str) -> Result<McpAuthMode, ApiError> {
    match s {
        "none" => Ok(McpAuthMode::None),
        "oauth2" => Ok(McpAuthMode::OAuth2),
        _ => Err(ApiError::unprocessable(
            "auth_mode must be `none` or `oauth2`",
        )),
    }
}
fn clean_opt(v: Option<String>, field: &str) -> Result<Option<String>, ApiError> {
    match v {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) if s.contains('\0') || s.len() > 2048 => {
            Err(ApiError::unprocessable(format!("{field} invalid")))
        }
        Some(s) => Ok(Some(s)),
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
            mcp_server_id: b.mcp_server_id.0,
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
    pub allowed_tools: Option<Vec<String>>,
}
impl BindMcpServerRequest {
    /// Validates the `allowed_tools` ceiling for this binding.
    ///
    /// # Errors
    /// Returns [`ApiError`] (`422`) when `allowed_tools` is invalid.
    pub fn validate(&self) -> Result<(), ApiError> {
        validate_allowed_tools(self.allowed_tools.as_deref())
            .map_err(|e| ApiError::unprocessable(e.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpBindingInput {
    pub mcp_server_id: Uuid,
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplaceWorkflowMcpBindingsRequest {
    pub bindings: Vec<McpBindingInput>,
}
impl ReplaceWorkflowMcpBindingsRequest {
    /// Validates binding count, uniqueness, and `allowed_tools` ceilings.
    ///
    /// # Errors
    /// Returns [`ApiError`] (`422`) when there are too many bindings, a
    /// duplicate `mcp_server_id`, or an invalid `allowed_tools` value.
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.bindings.len() > 64 {
            return Err(ApiError::unprocessable("too many MCP bindings"));
        }
        let mut seen = std::collections::HashSet::new();
        for b in &self.bindings {
            if !seen.insert(b.mcp_server_id) {
                return Err(ApiError::unprocessable(
                    "duplicate mcp_server_id in bindings",
                ));
            }
            validate_allowed_tools(b.allowed_tools.as_deref())
                .map_err(|e| ApiError::unprocessable(e.to_string()))?;
        }
        Ok(())
    }
    #[must_use]
    pub fn into_domain(&self, workflow_id: Uuid) -> Vec<WorkflowMcpBinding> {
        self.bindings
            .iter()
            .map(|b| WorkflowMcpBinding {
                workflow_id,
                mcp_server_id: McpServerId(b.mcp_server_id),
                name: String::new(),
                allowed_tools: b.allowed_tools.clone(),
            })
            .collect()
    }
}
