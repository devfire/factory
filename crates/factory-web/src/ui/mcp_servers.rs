//! `/ui/mcp-servers`: tenant MCP servers, admin connect/enable/clear/delete.

use askama::Template;
use axum::extract::{Extension, Form, Path, State};
use axum::response::{Redirect, Response};
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::mcp::{
    McpAuthMode, McpAuthStatus, McpEndpointUrl, McpServerId, McpServerName, McpServerPatch,
    McpServerRecord, McpTransport, NewMcpServer,
};
use serde::Deserialize;
use uuid::Uuid;

use super::common::{fmt_ts, render_html, require_csrf, store_err};
use crate::WebState;
use crate::auth::CsrfToken;

pub struct McpServerRow {
    pub id: String,
    pub name: String,
    pub transport: String,
    pub endpoint: String,
    pub connected_by: String,
    pub status: String,
    pub last_error: Option<String>,
    pub expires: String,
    pub enabled: bool,
    pub is_oauth: bool,
    pub connected: bool,
}

#[derive(Template)]
#[template(path = "mcp_servers.html")]
struct McpServersTemplate {
    csrf_token: String,
    is_admin: bool,
    servers: Vec<McpServerRow>,
}

/// Maps a record to display status copy. `has_refresh_token=false` is a
/// first-class expected state, not an error.
#[must_use]
pub fn auth_status_copy(record: &McpServerRecord) -> String {
    if !record.enabled {
        return "Disabled".to_owned();
    }
    match record.auth_status {
        McpAuthStatus::NotRequired => "Ready".to_owned(),
        McpAuthStatus::PendingAuth => "Pending OAuth".to_owned(),
        McpAuthStatus::Connected if record.has_refresh_token => {
            "Connected (auto-refresh)".to_owned()
        }
        McpAuthStatus::Connected => "Connected (relogin required upon expiry)".to_owned(),
        McpAuthStatus::Expired => "Expired".to_owned(),
        McpAuthStatus::RefreshFailed => "Refresh Failed".to_owned(),
    }
}

#[must_use]
pub fn server_row(record: &McpServerRecord) -> McpServerRow {
    McpServerRow {
        id: record.id.to_string(),
        name: record.name.as_str().to_owned(),
        transport: match record.transport {
            McpTransport::Http => "http".to_owned(),
            McpTransport::Sse => "sse".to_owned(),
        },
        endpoint: record.endpoint_url.to_string(),
        connected_by: record
            .connected_by_user_id
            .map_or_else(|| "—".to_owned(), |u| u.to_string()),
        status: auth_status_copy(record),
        last_error: record.last_auth_error.clone().filter(|s| !s.is_empty()),
        expires: record
            .token_expires_at
            .map_or_else(|| "—".to_owned(), fmt_ts),
        enabled: record.enabled,
        is_oauth: record.auth_mode == McpAuthMode::OAuth2,
        connected: record.auth_status == McpAuthStatus::Connected,
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CsrfForm {
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnabledForm {
    csrf_token: String,
    enabled: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateMcpServerForm {
    csrf_token: String,
    name: String,
    transport: String,
    endpoint_url: String,
    auth_mode: String,
    #[serde(default)]
    oauth_scopes: Option<String>,
    #[serde(default)]
    oauth_client_profile: Option<String>,
}

fn admin(csrf: &CsrfToken, form_token: &str, auth: &AuthContext) -> Result<(), ApiError> {
    require_csrf(csrf, Some(form_token))?;
    auth.require_admin("managing MCP servers")
        .map_err(store_err)
}

fn trimmed(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

/// `POST /ui/mcp-servers` — create a remote MCP server (admin).
///
/// # Errors
///
/// Returns `ApiError` on CSRF/admin failure, invalid input, or store failure.
pub async fn create_mcp_server(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Form(form): Form<CreateMcpServerForm>,
) -> Result<Redirect, ApiError> {
    admin(&csrf, &form.csrf_token, &auth)?;
    let name = McpServerName::parse(form.name.trim())
        .map_err(|e| ApiError::unprocessable(e.to_string()))?;
    let transport = match form.transport.as_str() {
        "http" => McpTransport::Http,
        "sse" => McpTransport::Sse,
        _ => {
            return Err(ApiError::unprocessable(
                "transport must be http or sse".to_owned(),
            ));
        }
    };
    let auth_mode = match form.auth_mode.as_str() {
        "oauth2" => McpAuthMode::OAuth2,
        "none" => McpAuthMode::None,
        _ => {
            return Err(ApiError::unprocessable(
                "auth_mode must be oauth2 or none".to_owned(),
            ));
        }
    };
    let endpoint_url = McpEndpointUrl::parse(form.endpoint_url.trim())
        .map_err(|e| ApiError::unprocessable(e.to_string()))?;
    state
        .api
        .mcp_store
        .create_mcp_server(
            &auth,
            &NewMcpServer {
                id: McpServerId::new(),
                name,
                transport,
                endpoint_url,
                auth_mode,
                oauth_scopes: trimmed(form.oauth_scopes),
                oauth_client_profile: trimmed(form.oauth_client_profile),
            },
            state.api.clock.now(),
        )
        .await
        .map_err(store_err)?;
    Ok(Redirect::to("/ui/mcp-servers"))
}

/// `POST /ui/mcp-servers/{id}/enabled`
///
/// # Errors
///
/// Returns `ApiError` on CSRF/admin failure, invalid input, or store failure.
pub async fn set_mcp_server_enabled(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<EnabledForm>,
) -> Result<Redirect, ApiError> {
    admin(&csrf, &form.csrf_token, &auth)?;
    let enabled = match form.enabled.as_str() {
        "true" => true,
        "false" => false,
        _ => {
            return Err(ApiError::unprocessable(
                "enabled must be \"true\" or \"false\"".to_owned(),
            ));
        }
    };
    let patch = McpServerPatch {
        name: None,
        endpoint_url: None,
        transport: None,
        oauth_client_profile: None,
        oauth_scopes: None,
        enabled: Some(enabled),
    };
    state
        .api
        .mcp_store
        .patch_mcp_server(&auth, McpServerId(id), &patch, state.api.clock.now())
        .await
        .map_err(store_err)?;
    Ok(Redirect::to("/ui/mcp-servers"))
}

/// `POST /ui/mcp-servers/{id}/clear-oauth`
///
/// # Errors
///
/// Returns `ApiError` on CSRF/admin failure or store failure.
pub async fn clear_mcp_oauth(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<CsrfForm>,
) -> Result<Redirect, ApiError> {
    admin(&csrf, &form.csrf_token, &auth)?;
    state
        .api
        .mcp_store
        .clear_mcp_oauth_tokens(&auth, McpServerId(id), state.api.clock.now())
        .await
        .map_err(store_err)?;
    Ok(Redirect::to("/ui/mcp-servers"))
}

/// `POST /ui/mcp-servers/{id}/delete`
///
/// # Errors
///
/// Returns `ApiError` on CSRF/admin failure, unknown server, or store failure.
pub async fn delete_mcp_server(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<CsrfForm>,
) -> Result<Redirect, ApiError> {
    admin(&csrf, &form.csrf_token, &auth)?;
    let deleted = state
        .api
        .mcp_store
        .delete_mcp_server(&auth, McpServerId(id), state.api.clock.now())
        .await
        .map_err(store_err)?;
    if !deleted {
        return Err(ApiError::not_found(format!("MCP server {id} not found")));
    }
    Ok(Redirect::to("/ui/mcp-servers"))
}

/// `GET /ui/mcp-servers`
///
/// # Errors
///
/// Returns `ApiError` on store failure.
pub async fn list_mcp_servers(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
) -> Result<Response, ApiError> {
    let records = state
        .api
        .mcp_store
        .list_mcp_servers(&auth)
        .await
        .map_err(store_err)?;
    render_html(&McpServersTemplate {
        csrf_token: csrf.0,
        is_admin: auth.role.is_admin(),
        servers: records.iter().map(server_row).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};

    fn record(has_refresh: bool) -> McpServerRecord {
        let now = Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0).unwrap();
        McpServerRecord {
            id: McpServerId::new(),
            tenant_id: Uuid::new_v4(),
            name: McpServerName::parse("github").unwrap(),
            transport: McpTransport::Http,
            endpoint_url: McpEndpointUrl::parse("https://example.com/mcp").unwrap(),
            auth_mode: McpAuthMode::OAuth2,
            auth_status: McpAuthStatus::Connected,
            oauth_metadata: None,
            oauth_scopes: None,
            oauth_client_profile: None,
            secret_encrypted: Some(vec![1]),
            key_id: Some("v1".to_owned()),
            token_expires_at: Some(now),
            has_refresh_token: has_refresh,
            token_generation: 1,
            oauth_config_generation: 0,
            refresh_lease_until: None,
            last_auth_error: None,
            enabled: true,
            connected_by_user_id: Some(Uuid::new_v4()),
            created_by_user_id: None,
            connected_at: Some(now),
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn status_copy_distinguishes_refresh() {
        assert_eq!(auth_status_copy(&record(true)), "Connected (auto-refresh)");
        assert_eq!(
            auth_status_copy(&record(false)),
            "Connected (relogin required upon expiry)"
        );
    }
}
