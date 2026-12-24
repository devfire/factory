//! Remote-only MCP domain types. No `Stdio` transport and no static-key
//! auth variant exist by construction.

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

pub const MAX_MCP_SERVER_NAME_LEN: usize = 64;
pub const MAX_MCP_TOOL_NAME_LEN: usize = 128;
pub const MAX_MCP_ALLOWED_TOOLS: usize = 128;
pub const MAX_MCP_ENDPOINT_BYTES: usize = 2048;
/// Most MCP servers one workflow binding set or inline run may name.
pub const MAX_MCP_SERVERS_PER_SET: usize = 64;

#[must_use]
pub fn validate_mcp_server_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_MCP_SERVER_NAME_LEN
        && s != "."
        && s != ".."
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[must_use]
pub fn valid_mcp_tool_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_MCP_TOOL_NAME_LEN
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_control())
}

/// Validates an optional tool ceiling/list: `Some([])` invalid, <=128, valid names, no dups.
/// # Errors
/// Returns [`McpValidationError`] on violation.
pub fn validate_allowed_tools(tools: Option<&[String]>) -> Result<(), McpValidationError> {
    if let Some(tools) = tools {
        if tools.is_empty() {
            return Err(McpValidationError::EmptyAllowedTools);
        }
        if tools.len() > MAX_MCP_ALLOWED_TOOLS {
            return Err(McpValidationError::TooManyTools);
        }
        let mut seen = std::collections::HashSet::new();
        for t in tools {
            if !valid_mcp_tool_name(t) {
                return Err(McpValidationError::InvalidToolName(t.clone()));
            }
            if !seen.insert(t.as_str()) {
                return Err(McpValidationError::DuplicateTool(t.clone()));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum McpValidationError {
    #[error("invalid MCP server name `{0}`")]
    InvalidServerName(String),
    #[error("invalid MCP endpoint URL: {0}")]
    InvalidEndpoint(String),
    #[error("allowed_tools must not be empty when present")]
    EmptyAllowedTools,
    #[error("too many MCP tools (max {MAX_MCP_ALLOWED_TOOLS})")]
    TooManyTools,
    #[error("invalid MCP tool name `{0}`")]
    InvalidToolName(String),
    #[error("duplicate MCP tool `{0}`")]
    DuplicateTool(String),
    #[error("tool `{0}` is outside the workflow binding ceiling")]
    ToolOutsideBindingCeiling(String),
}

pub type McpToolPolicyError = McpValidationError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct McpServerId(pub Uuid);

impl McpServerId {
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}
impl Default for McpServerId {
    fn default() -> Self {
        Self::new()
    }
}
impl std::fmt::Display for McpServerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct McpServerName(String);

impl<'de> Deserialize<'de> for McpServerName {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl McpServerName {
    /// # Errors
    /// Returns [`McpValidationError::InvalidServerName`] for invalid names.
    pub fn parse(s: &str) -> Result<Self, McpValidationError> {
        if validate_mcp_server_name(s) {
            Ok(Self(s.to_owned()))
        } else {
            Err(McpValidationError::InvalidServerName(s.to_owned()))
        }
    }
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Display for McpServerName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// HTTPS-only MCP endpoint URL: no userinfo, no fragment, <=2048 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct McpEndpointUrl(url::Url);

impl McpEndpointUrl {
    /// # Errors
    /// Returns [`McpValidationError::InvalidEndpoint`] on any violation.
    pub fn parse(raw: &str) -> Result<Self, McpValidationError> {
        let invalid = |r: &str| McpValidationError::InvalidEndpoint(r.to_owned());
        if raw.len() > MAX_MCP_ENDPOINT_BYTES {
            return Err(invalid("url too long"));
        }
        let url = url::Url::parse(raw).map_err(|_| invalid("unparseable url"))?;
        if url.scheme() != "https" {
            return Err(invalid("scheme must be https"));
        }
        if url.host_str().is_none() {
            return Err(invalid("host required"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(invalid("userinfo not allowed"));
        }
        if url.fragment().is_some() {
            return Err(invalid("fragment not allowed"));
        }
        Ok(Self(url))
    }
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
    #[must_use]
    pub fn url(&self) -> &url::Url {
        &self.0
    }
    #[must_use]
    pub fn host_str(&self) -> Option<&str> {
        self.0.host_str()
    }
    #[must_use]
    pub fn port_or_known_default(&self) -> Option<u16> {
        self.0.port_or_known_default()
    }
}
impl std::fmt::Display for McpEndpointUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.as_str())
    }
}
impl Serialize for McpEndpointUrl {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.0.as_str())
    }
}
impl<'de> Deserialize<'de> for McpEndpointUrl {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    Http,
    Sse,
}

db_enum!(McpTransport, kind = "mcp_transport" { Http => "http", Sse => "sse" });

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAuthMode {
    None,
    OAuth2,
}

db_enum!(McpAuthMode, kind = "mcp_auth_mode" { None => "none", OAuth2 => "oauth2" });

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAuthStatus {
    NotRequired,
    PendingAuth,
    Connected,
    Expired,
    RefreshFailed,
}

db_enum!(McpAuthStatus, kind = "mcp_auth_status" {
    NotRequired => "not_required", PendingAuth => "pending_auth",
    Connected => "connected", Expired => "expired", RefreshFailed => "refresh_failed"
});

/// Non-secret OAuth metadata persisted with a server. Never holds client secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpOAuthMetadata {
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

/// OAuth token bundle sealed at rest. Redacted `Debug`, no `Clone`/`Display`/`Serialize`.
pub struct McpOAuthSecretBundle {
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
}

impl McpOAuthSecretBundle {
    #[must_use]
    pub fn has_refresh_token(&self) -> bool {
        self.refresh_token.is_some()
    }
    /// Serializes to JSON bytes for HPKE sealing (the only serialization of the secrets).
    /// # Errors
    /// Returns `serde_json::Error` if serialization fails.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            access_token: &'a str,
            refresh_token: Option<&'a str>,
        }
        serde_json::to_vec(&Wire {
            access_token: self.access_token.expose_secret(),
            refresh_token: self
                .refresh_token
                .as_ref()
                .map(secrecy::ExposeSecret::expose_secret),
        })
    }
    /// # Errors
    /// Returns error for malformed JSON or unknown fields.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            access_token: String,
            refresh_token: Option<String>,
        }
        let mut wire = serde_json::from_slice::<Wire>(bytes)?;
        let bundle = Self {
            access_token: SecretString::from(std::mem::take(&mut wire.access_token)),
            refresh_token: wire.refresh_token.take().map(SecretString::from),
        };
        wire.access_token.zeroize();
        if let Some(t) = wire.refresh_token.as_mut() {
            t.zeroize();
        }
        Ok(bundle)
    }
}

impl std::fmt::Debug for McpOAuthSecretBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpOAuthSecretBundle")
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Internal MCP server row (includes ciphertext + fencing state).
#[derive(Debug, Clone)]
pub struct McpServerRecord {
    pub id: McpServerId,
    pub tenant_id: Uuid,
    pub name: McpServerName,
    pub transport: McpTransport,
    pub endpoint_url: McpEndpointUrl,
    pub auth_mode: McpAuthMode,
    pub auth_status: McpAuthStatus,
    pub oauth_metadata: Option<McpOAuthMetadata>,
    pub oauth_scopes: Option<String>,
    pub oauth_client_profile: Option<String>,
    pub secret_encrypted: Option<Vec<u8>>,
    pub key_id: Option<String>,
    pub token_expires_at: Option<DateTime<Utc>>,
    pub has_refresh_token: bool,
    pub token_generation: i64,
    /// Bumped only when a patch resets OAuth; fences in-flight logins.
    pub oauth_config_generation: i64,
    pub refresh_lease_until: Option<DateTime<Utc>>,
    pub last_auth_error: Option<String>,
    pub enabled: bool,
    pub connected_by_user_id: Option<Uuid>,
    pub created_by_user_id: Option<Uuid>,
    pub connected_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Alias matching plan terminology.
pub type McpServer = McpServerRecord;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowMcpBinding {
    pub workflow_id: Uuid,
    pub mcp_server_id: McpServerId,
    pub name: String,
    pub allowed_tools: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunMcpServerSnapshotEntry {
    pub mcp_server_id: McpServerId,
    pub name: String,
    pub transport: McpTransport,
    pub endpoint_url: McpEndpointUrl,
    pub auth_mode: McpAuthMode,
    pub connected_by_user_id: Option<Uuid>,
    pub oauth_client_id: Option<String>,
    pub oauth_resource: Option<String>,
    pub binding_allowed_tools: Option<Vec<String>>,
}

/// Resolved reference persisted to `task_attempts.mcp_servers_json` — never credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedMcpServerRef {
    pub name: String,
    pub mcp_server_id: McpServerId,
    pub transport: McpTransport,
    pub endpoint_url: McpEndpointUrl,
    pub connected_by_user_id: Option<Uuid>,
    pub allowed_tools: Option<Vec<String>>,
}

/// Per-task grant offer handed to the harness. Token (if any) is host-side only.
#[derive(Clone)]
pub struct McpServerGrantOffer {
    pub mcp_server_id: McpServerId,
    pub name: String,
    pub transport: McpTransport,
    pub endpoint_url: McpEndpointUrl,
    pub auth_mode: McpAuthMode,
    pub connected_by_user_id: Option<Uuid>,
    pub allowed_tools: Option<Vec<String>>,
    pub access_token: Option<SecretString>,
}

impl std::fmt::Debug for McpServerGrantOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpServerGrantOffer")
            .field("mcp_server_id", &self.mcp_server_id)
            .field("name", &self.name)
            .field("transport", &self.transport)
            .field("endpoint_url", &self.endpoint_url)
            .field("auth_mode", &self.auth_mode)
            .field("connected_by_user_id", &self.connected_by_user_id)
            .field("allowed_tools", &self.allowed_tools)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl From<&RunMcpServerSnapshotEntry> for ResolvedMcpServerRef {
    fn from(e: &RunMcpServerSnapshotEntry) -> Self {
        Self {
            name: e.name.clone(),
            mcp_server_id: e.mcp_server_id,
            transport: e.transport,
            endpoint_url: e.endpoint_url.clone(),
            connected_by_user_id: e.connected_by_user_id,
            allowed_tools: e.binding_allowed_tools.clone(),
        }
    }
}

/// Effective per-step tools: step may only narrow the binding ceiling.
/// # Errors
/// Returns [`McpValidationError::ToolOutsideBindingCeiling`] if a step tool is outside the ceiling.
pub fn effective_step_allowed_tools(
    binding_ceiling: Option<&[String]>,
    step_allowlist: Option<&[String]>,
) -> Result<Option<Vec<String>>, McpToolPolicyError> {
    match (binding_ceiling, step_allowlist) {
        (None, None) => Ok(None),
        (Some(ceil), None) => Ok(Some(ceil.to_vec())),
        (None, Some(step)) => Ok(Some(step.to_vec())),
        (Some(ceil), Some(step)) => {
            for tool in step {
                if !ceil.iter().any(|c| c == tool) {
                    return Err(McpValidationError::ToolOutsideBindingCeiling(tool.clone()));
                }
            }
            Ok(Some(step.to_vec()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_tools_narrow_only() {
        let ceil = vec!["read".to_owned(), "list".to_owned()];
        assert_eq!(effective_step_allowed_tools(None, None).unwrap(), None);
        assert_eq!(
            effective_step_allowed_tools(Some(&ceil), None).unwrap(),
            Some(ceil.clone())
        );
        let step = vec!["read".to_owned()];
        assert_eq!(
            effective_step_allowed_tools(Some(&ceil), Some(&step)).unwrap(),
            Some(step)
        );
        let wide = vec!["write".to_owned()];
        assert!(matches!(
            effective_step_allowed_tools(Some(&ceil), Some(&wide)),
            Err(McpValidationError::ToolOutsideBindingCeiling(_))
        ));
    }

    #[test]
    fn endpoint_and_name_validation() {
        assert!(McpEndpointUrl::parse("http://example.com/mcp").is_err());
        assert!(McpEndpointUrl::parse("https://user@example.com/mcp").is_err());
        assert!(McpEndpointUrl::parse("https://example.com/mcp#x").is_err());
        assert!(McpEndpointUrl::parse("https://example.com/mcp").is_ok());
        assert!(validate_mcp_server_name("github-1"));
        assert!(!validate_mcp_server_name("-bad"));
        assert!(!validate_mcp_server_name(".."));
        assert!(validate_allowed_tools(Some(&[])).is_err());
    }

    #[test]
    fn secret_bundle_debug_redacted_and_json_roundtrip() {
        let bundle = McpOAuthSecretBundle {
            access_token: SecretString::from("access-secret-xyz"),
            refresh_token: Some(SecretString::from("refresh-secret-xyz")),
        };
        let dbg = format!("{bundle:?}");
        assert!(!dbg.contains("access-secret-xyz") && !dbg.contains("refresh-secret-xyz"));
        let bytes = bundle.to_json_bytes().unwrap();
        let back = McpOAuthSecretBundle::from_json_bytes(&bytes).unwrap();
        assert_eq!(back.access_token.expose_secret(), "access-secret-xyz");
        assert_eq!(
            back.refresh_token.unwrap().expose_secret(),
            "refresh-secret-xyz"
        );
    }
}
