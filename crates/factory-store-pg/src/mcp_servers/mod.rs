//! PG persistence for remote MCP servers (issue #105).
pub mod admin;
pub mod execution;
pub mod oauth_flow;

use std::str::FromStr;

use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::mcp::{
    McpAuthMode, McpAuthStatus, McpEndpointUrl, McpOAuthMetadata, McpServerId, McpServerName,
    McpServerRecord, McpTransport,
};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::db::map_sqlx_err;

pub(crate) const COLUMNS: &str = "id, tenant_id, name, transport, endpoint_url, auth_mode, \
    auth_status, oauth_config_json, oauth_scopes, oauth_client_profile, secret_encrypted, \
    key_id, token_generation, oauth_config_generation, token_expires_at, has_refresh_token, last_auth_error, \
    refresh_lease_until, enabled, connected_by_user_id, created_by_user_id, connected_at, \
    created_at, updated_at";

#[derive(FromRow)]
pub(crate) struct McpServerRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub transport: String,
    pub endpoint_url: String,
    pub auth_mode: String,
    pub auth_status: String,
    pub oauth_config_json: serde_json::Value,
    pub oauth_scopes: Option<String>,
    pub oauth_client_profile: Option<String>,
    pub secret_encrypted: Option<Vec<u8>>,
    pub key_id: Option<String>,
    pub token_generation: i64,
    pub oauth_config_generation: i64,
    pub token_expires_at: Option<DateTime<Utc>>,
    pub has_refresh_token: bool,
    pub last_auth_error: Option<String>,
    pub refresh_lease_until: Option<DateTime<Utc>>,
    pub enabled: bool,
    pub connected_by_user_id: Option<Uuid>,
    pub created_by_user_id: Option<Uuid>,
    pub connected_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn decode<T>(
    entity: &'static str,
    r: Result<T, impl std::error::Error + Send + Sync + 'static>,
) -> Result<T, StoreError> {
    r.map_err(|e| StoreError::Decode {
        entity,
        message: e.to_string(),
        source: Some(Box::new(e)),
    })
}

impl McpServerRow {
    pub(crate) fn into_record(self) -> Result<McpServerRecord, StoreError> {
        let oauth_metadata = if self
            .oauth_config_json
            .as_object()
            .is_some_and(serde_json::Map::is_empty)
        {
            None
        } else {
            Some(decode(
                "mcp_servers",
                serde_json::from_value::<McpOAuthMetadata>(self.oauth_config_json.clone()),
            )?)
        };
        Ok(McpServerRecord {
            id: McpServerId(self.id),
            tenant_id: self.tenant_id,
            name: decode("mcp_servers", McpServerName::parse(&self.name))?,
            transport: decode(
                "mcp_servers",
                McpTransport::from_str(self.transport.as_str()),
            )?,
            endpoint_url: decode("mcp_servers", McpEndpointUrl::parse(&self.endpoint_url))?,
            auth_mode: decode(
                "mcp_servers",
                McpAuthMode::from_str(self.auth_mode.as_str()),
            )?,
            auth_status: decode(
                "mcp_servers",
                McpAuthStatus::from_str(self.auth_status.as_str()),
            )?,
            oauth_metadata,
            oauth_scopes: self.oauth_scopes,
            oauth_client_profile: self.oauth_client_profile,
            secret_encrypted: self.secret_encrypted,
            key_id: self.key_id,
            token_expires_at: self.token_expires_at,
            has_refresh_token: self.has_refresh_token,
            token_generation: self.token_generation,
            oauth_config_generation: self.oauth_config_generation,
            refresh_lease_until: self.refresh_lease_until,
            last_auth_error: self.last_auth_error,
            enabled: self.enabled,
            connected_by_user_id: self.connected_by_user_id,
            created_by_user_id: self.created_by_user_id,
            connected_at: self.connected_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

pub(crate) fn metadata_json(m: Option<&McpOAuthMetadata>) -> Result<serde_json::Value, StoreError> {
    match m {
        None => Ok(serde_json::json!({})),
        Some(m) => serde_json::to_value(m).map_err(|e| StoreError::Backend {
            message: format!("mcp oauth metadata serialize failed: {e}"),
            source: Some(Box::new(e)),
        }),
    }
}

pub(crate) fn tools_json(tools: Option<&[String]>) -> Result<serde_json::Value, StoreError> {
    match tools {
        None => Ok(serde_json::Value::Null),
        Some(t) => serde_json::to_value(t).map_err(|e| StoreError::Backend {
            message: format!("allowed_tools serialize failed: {e}"),
            source: Some(Box::new(e)),
        }),
    }
}

pub(crate) fn parse_tools_opt(
    v: Option<&serde_json::Value>,
) -> Result<Option<Vec<String>>, StoreError> {
    let Some(v) = v else { return Ok(None) };
    if v.is_null() {
        return Ok(None);
    }
    serde_json::from_value(v.clone())
        .map(Some)
        .map_err(|e| StoreError::Decode {
            entity: "workflow_mcp_servers",
            message: format!("invalid allowed_tools_json: {e}"),
            source: Some(Box::new(e)),
        })
}

pub(crate) async fn insert_audit_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    actor: Option<Uuid>,
    server_id: Option<Uuid>,
    action: &str,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    sqlx::query("INSERT INTO mcp_server_audit_events (tenant_id, actor_user_id, mcp_server_id, action, created_at) VALUES ($1,$2,$3,$4,$5)")
        .bind(tenant_id).bind(actor).bind(server_id).bind(action).bind(now)
        .execute(&mut **tx).await.map_err(map_sqlx_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use factory_core::mcp::McpServerPatch;
    use factory_core::mcp::McpTransport;

    #[test]
    fn patch_reset_logic_scopes_only() {
        let p = McpServerPatch {
            name: None,
            endpoint_url: None,
            transport: None,
            oauth_client_profile: None,
            oauth_scopes: Some(Some("read".to_owned())),
            enabled: None,
        };
        assert!(!p.resets_oauth());
        let p = McpServerPatch {
            name: None,
            endpoint_url: None,
            transport: Some(McpTransport::Sse),
            oauth_client_profile: None,
            oauth_scopes: Some(Some("read".to_owned())),
            enabled: None,
        };
        assert!(p.resets_oauth());
    }
}
