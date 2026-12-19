//! Transient PKCE login state for `POST /auth/llm/{kind}/connect`
//! (issue #52): create, atomic consume with still-admin re-verification in
//! the same statement, and bounded expiry purge.

use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::ids::Sha256Hex;
use factory_core::llm_provider::{ConsumedLlmAuthRequest, LlmProviderKind, NewLlmAuthRequest};
use sqlx::FromRow;

use crate::PgStore;
use crate::db::map_sqlx_err;

impl PgStore {
    pub(crate) async fn create_llm_auth_request_impl(
        &self,
        request: &NewLlmAuthRequest,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO llm_oauth_auth_requests \
             (state_sha256, code_verifier, provider_kind, tenant_id, user_id, \
              relogin_provider_id, key_label, next, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(request.state_sha256.as_str())
        .bind(&request.code_verifier)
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

    /// Deletes the row atomically (single-use: replay impossible) and
    /// returns it only when unexpired AND the user is still an
    /// owner/admin of the tenant — demotion inside the 10-minute window
    /// fails closed with the row consumed.
    pub(crate) async fn consume_llm_auth_request_impl(
        &self,
        state_sha256: &Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<ConsumedLlmAuthRequest>, StoreError> {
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
                 WHERE state_sha256 = $1 AND expires_at > $2 \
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
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row.map(|r| {
            Ok(ConsumedLlmAuthRequest {
                code_verifier: r.code_verifier,
                provider_kind: LlmProviderKind::parse(&r.provider_kind).map_err(|e| {
                    StoreError::Decode {
                        entity: "llm_oauth_auth_requests",
                        message: e.to_string(),
                        source: Some(Box::new(e)),
                    }
                })?,
                tenant_id: r.tenant_id,
                user_id: r.user_id,
                relogin_provider_id: r.relogin_provider_id,
                key_label: r.key_label,
                next: r.next,
            })
        })
        .transpose()
    }

    pub(crate) async fn purge_expired_llm_auth_requests_impl(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let bounded = i64::from(limit.clamp(1, 500));
        let deleted = sqlx::query(
            "DELETE FROM llm_oauth_auth_requests \
             WHERE state_sha256 IN ( \
                 SELECT state_sha256 FROM llm_oauth_auth_requests \
                 WHERE expires_at <= $1 ORDER BY expires_at LIMIT $2 \
             )",
        )
        .bind(now)
        .bind(bounded)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(deleted.rows_affected())
    }
}
