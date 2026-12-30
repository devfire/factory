use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::McpStoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::McpServerId;
use factory_core::mcp::{
    ConsumedMcpOAuthRequest, McpOAuthFlowStore, McpServerRecord, NewMcpOAuthRequest,
    StoreMcpOAuthTokens,
};
use secrecy::{ExposeSecret as _, SecretString};
use sqlx::FromRow;

use crate::PgStore;
use crate::db::{map_sqlx_err, purge_expired_rows};

use super::{COLUMNS, McpServerRow, insert_audit_tx, metadata_json};

#[async_trait]
impl McpOAuthFlowStore for PgStore {
    async fn create_mcp_oauth_request(
        &self,
        request: &NewMcpOAuthRequest,
    ) -> Result<(), McpStoreError> {
        let m = &request.oauth_metadata;
        sqlx::query(
            "INSERT INTO mcp_oauth_auth_requests (state_sha256, code_verifier, mcp_server_id, tenant_id, user_id, issuer, resource, authorization_endpoint, token_endpoint, registration_endpoint, client_id, client_profile, token_endpoint_auth_method, scopes_requested, authorization_response_iss_parameter_supported, oauth_config_generation, expires_at, redirect_uri, dynamically_registered) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)")
            .bind(&request.state_sha256).bind(request.code_verifier.expose_secret()).bind(request.mcp_server_id.as_uuid())
            .bind(request.tenant_id).bind(request.user_id)
            .bind(&m.issuer).bind(&m.resource).bind(&m.authorization_endpoint).bind(&m.token_endpoint)
            .bind(&m.registration_endpoint).bind(&m.client_id).bind(&m.client_profile)
            .bind(&m.token_endpoint_auth_method).bind(&m.scopes_requested)
            .bind(m.authorization_response_iss_parameter_supported)
            .bind(request.oauth_config_generation).bind(request.expires_at)
            .bind(&m.redirect_uri).bind(m.dynamically_registered)
            .execute(&self.pool).await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn consume_mcp_oauth_request(
        &self,
        auth: &AuthContext,
        state_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ConsumedMcpOAuthRequest>, McpStoreError> {
        #[derive(FromRow)]
        struct Row {
            tenant_id: uuid::Uuid,
            mcp_server_id: uuid::Uuid,
            user_id: uuid::Uuid,
            code_verifier: String,
            issuer: Option<String>,
            resource: Option<String>,
            authorization_endpoint: Option<String>,
            token_endpoint: Option<String>,
            registration_endpoint: Option<String>,
            client_id: Option<String>,
            client_profile: Option<String>,
            token_endpoint_auth_method: Option<String>,
            scopes_requested: Option<String>,
            authorization_response_iss_parameter_supported: Option<bool>,
            oauth_config_generation: i64,
            redirect_uri: Option<String>,
            dynamically_registered: bool,
        }
        let row = sqlx::query_as::<_, Row>(
            "WITH consumed AS (DELETE FROM mcp_oauth_auth_requests WHERE state_sha256=$1 AND tenant_id=$2 AND user_id=$3 AND expires_at>$4 \
             RETURNING tenant_id, mcp_server_id, user_id, code_verifier, issuer, resource, authorization_endpoint, token_endpoint, registration_endpoint, client_id, client_profile, token_endpoint_auth_method, scopes_requested, authorization_response_iss_parameter_supported, oauth_config_generation, redirect_uri, dynamically_registered) \
             SELECT c.tenant_id, c.mcp_server_id, c.user_id, c.code_verifier, c.issuer, c.resource, c.authorization_endpoint, c.token_endpoint, c.registration_endpoint, c.client_id, c.client_profile, c.token_endpoint_auth_method, c.scopes_requested, c.authorization_response_iss_parameter_supported, c.oauth_config_generation, c.redirect_uri, c.dynamically_registered \
             FROM consumed c WHERE EXISTS (SELECT 1 FROM tenant_memberships m WHERE m.user_id=c.user_id AND m.tenant_id=c.tenant_id AND m.role IN ('owner','admin'))")
            .bind(state_sha256).bind(auth.tenant_id).bind(auth.user_id).bind(now).fetch_optional(&self.pool).await.map_err(map_sqlx_err)?;
        Ok(row.map(|r| ConsumedMcpOAuthRequest {
            tenant_id: r.tenant_id,
            mcp_server_id: McpServerId::from_uuid(r.mcp_server_id),
            user_id: r.user_id,
            code_verifier: SecretString::from(r.code_verifier),
            oauth_metadata: factory_core::mcp::McpOAuthMetadata {
                issuer: r.issuer,
                resource: r.resource,
                authorization_endpoint: r.authorization_endpoint,
                token_endpoint: r.token_endpoint,
                registration_endpoint: r.registration_endpoint,
                client_id: r.client_id,
                client_profile: r.client_profile,
                token_endpoint_auth_method: r.token_endpoint_auth_method,
                scopes_requested: r.scopes_requested,
                scopes_granted: None,
                authorization_response_iss_parameter_supported: r
                    .authorization_response_iss_parameter_supported,
                redirect_uri: r.redirect_uri,
                dynamically_registered: r.dynamically_registered,
            },
            oauth_config_generation: r.oauth_config_generation,
        }))
    }

    async fn purge_expired_mcp_oauth_requests(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, McpStoreError> {
        self.purge_expired_mcp_oauth_requests_inner(now, limit)
            .await
            .map_err(McpStoreError::from)
    }

    async fn store_mcp_oauth_tokens(
        &self,
        auth: &AuthContext,
        id: McpServerId,
        tokens: &StoreMcpOAuthTokens,
        now: DateTime<Utc>,
    ) -> Result<McpServerRecord, McpStoreError> {
        auth.require_admin("storing MCP OAuth tokens")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let existing = sqlx::query_as::<_, McpServerRow>(&format!(
            "SELECT {COLUMNS} FROM mcp_servers WHERE tenant_id=$1 AND id=$2 FOR UPDATE"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(McpStoreError::McpServerNotFound(id.as_uuid()))?;
        // Tokens were issued for the configuration the login started from; saving
        // them on a reconfigured server would send them to another endpoint.
        if existing.oauth_config_generation != tokens.expected_config_generation {
            return Err(McpStoreError::McpServerConfigChanged(id.as_uuid()));
        }
        let was_connected = existing.secret_encrypted.is_some();
        // Never write oauth_scopes / oauth_client_profile here: they are the
        // admin's configuration, not login results. Writing granted scopes
        // (or a profile chosen by login results) would make the next login resolve
        // different scopes/profile than the admin set (#308).
        let row = sqlx::query_as::<_, McpServerRow>(&format!(
            "UPDATE mcp_servers SET secret_encrypted=$3, key_id=$4, oauth_config_json=$5, \
             token_expires_at=$6, has_refresh_token=$7, \
             last_auth_error=NULL, refresh_lease_until=NULL, token_generation=token_generation+1, auth_status='connected', \
             connected_by_user_id=$8, connected_at=$9, updated_at=$9 WHERE tenant_id=$1 AND id=$2 RETURNING {COLUMNS}"))
            .bind(auth.tenant_id).bind(id.as_uuid()).bind(&tokens.secret_encrypted).bind(&tokens.key_id)
            .bind(metadata_json(Some(&tokens.oauth_metadata))?)
            .bind(tokens.token_expires_at).bind(tokens.has_refresh_token).bind(tokens.connected_by_user_id).bind(now)
            .fetch_one(&mut *tx).await.map_err(map_sqlx_err)?;
        insert_audit_tx(
            &mut tx,
            auth.tenant_id,
            Some(auth.user_id),
            Some(id.as_uuid()),
            if was_connected {
                "oauth_relogin"
            } else {
                "oauth_connected"
            },
            now,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        row.into_record().map_err(McpStoreError::from)
    }
}

impl PgStore {
    pub(crate) async fn purge_expired_mcp_oauth_requests_inner(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, factory_core::error::SharedStoreError> {
        purge_expired_rows(
            &self.pool,
            "mcp_oauth_auth_requests",
            "state_sha256",
            now,
            limit,
        )
        .await
    }
}
