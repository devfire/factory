//! Transient PKCE login state for interactive LLM provider login
//! (issue #52): create, atomic consume with still-admin re-verification in
//! the same statement, and bounded expiry purge.

use chrono::{DateTime, Utc};
use factory_core::error::LlmProviderStoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::Sha256Hex;
use factory_core::llm_provider::{ConsumedLlmAuthRequest, NewLlmAuthRequest};
use secrecy::{ExposeSecret, SecretString};
use sqlx::FromRow;

use crate::PgStore;
use crate::db::{map_sqlx_err, purge_expired_rows};
use crate::llm_providers::parse_llm_kind;

impl PgStore {
    pub(crate) async fn create_llm_auth_request_inner(
        &self,
        request: &NewLlmAuthRequest,
    ) -> Result<(), LlmProviderStoreError> {
        sqlx::query(
            "INSERT INTO llm_oauth_auth_requests \
             (state_sha256, code_verifier, provider_kind, tenant_id, user_id, \
              relogin_provider_id, key_label, next, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(request.state_sha256.as_str())
        .bind(request.code_verifier.expose_secret())
        .bind(request.provider_kind.as_str())
        .bind(request.tenant_id)
        .bind(request.user_id)
        .bind(request.relogin_provider_id)
        .bind(&request.key_label)
        .bind(&request.next)
        .bind(request.expires_at)
        .bind(request.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    /// Deletes the caller's own row atomically (single-use: replay
    /// impossible) and returns it only when unexpired AND the user is still
    /// an owner/admin of the tenant — demotion inside the 10-minute window
    /// fails closed with the row consumed. Another user's or tenant's state
    /// matches nothing and stays.
    pub(crate) async fn consume_llm_auth_request_inner(
        &self,
        auth: &AuthContext,
        state_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ConsumedLlmAuthRequest>, LlmProviderStoreError> {
        #[derive(FromRow)]
        struct ConsumedRow {
            code_verifier: String,
            provider_kind: String,
            tenant_id: uuid::Uuid,
            user_id: uuid::Uuid,
            relogin_provider_id: Option<uuid::Uuid>,
            key_label: Option<String>,
            next: String,
        }
        let row = sqlx::query_as::<_, ConsumedRow>(
            "WITH consumed AS ( \
                 DELETE FROM llm_oauth_auth_requests \
                 WHERE state_sha256 = $1 AND tenant_id = $2 AND user_id = $3 \
                   AND expires_at > $4 \
                 RETURNING code_verifier, provider_kind, tenant_id, user_id, \
                           relogin_provider_id, key_label, next \
             ) \
             SELECT c.code_verifier, c.provider_kind, c.tenant_id, c.user_id, \
                    c.relogin_provider_id, c.key_label, c.next \
             FROM consumed c \
             WHERE EXISTS ( \
                 SELECT 1 FROM tenant_memberships m \
                 WHERE m.user_id = c.user_id AND m.tenant_id = c.tenant_id \
                   AND m.role IN ('owner', 'admin') \
             )",
        )
        .bind(state_sha256.as_str())
        .bind(auth.tenant_id)
        .bind(auth.user_id)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row.map(|r| {
            Ok(ConsumedLlmAuthRequest {
                code_verifier: SecretString::from(r.code_verifier),
                provider_kind: parse_llm_kind("llm_oauth_auth_requests", &r.provider_kind)?,
                tenant_id: r.tenant_id,
                user_id: r.user_id,
                relogin_provider_id: r.relogin_provider_id,
                key_label: r.key_label,
                next: r.next,
            })
        })
        .transpose()
    }

    pub(crate) async fn purge_expired_llm_auth_requests_inner(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, LlmProviderStoreError> {
        purge_expired_rows(
            &self.pool,
            "llm_oauth_auth_requests",
            "state_sha256",
            now,
            limit,
        )
        .await
        .map_err(Into::into)
    }
}
