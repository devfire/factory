//! PG connection rows + audit for per-tenant LLM providers (issue #52).
//! Bindings live in `llm_bindings.rs`, transient login state in
//! `llm_oauth.rs`. Every query is tenant-scoped; cross-tenant ids never
//! resolve.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::{LlmProviderStoreError, SharedStoreError};
use factory_core::identity::AuthContext;
use factory_core::llm_provider::{
    LlmProviderConnection, LlmProviderKind, LlmProviderPatch, LlmProviderStore,
    MAX_LLM_PROVIDER_CONNECTIONS, NewLlmProviderConnection, audit,
};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::map_sqlx_err;

pub(crate) const CONNECTION_COLUMNS: &str = "id, tenant_id, kind, display_name, key_label, \
    account_label, config_json, secret_encrypted, key_id, provider_expires_at, \
    local_expires_at, spend_ceiling_micros_usd, spent_micros_usd, last_validated_at, \
    enabled, connected_by_user_id, created_by_user_id, created_at, updated_at";

pub(crate) const PREFIXED_CONNECTION_COLUMNS: &str = "c.id, c.tenant_id, c.kind, c.display_name, c.key_label, \
    c.account_label, c.config_json, c.secret_encrypted, c.key_id, c.provider_expires_at, \
    c.local_expires_at, c.spend_ceiling_micros_usd, c.spent_micros_usd, c.last_validated_at, \
    c.enabled, c.connected_by_user_id, c.created_by_user_id, c.created_at, c.updated_at";

pub(crate) fn parse_llm_kind(
    entity: &'static str,
    kind: &str,
) -> Result<LlmProviderKind, SharedStoreError> {
    LlmProviderKind::parse(kind).map_err(|e| SharedStoreError::Decode {
        entity,
        message: e.to_string(),
        source: Some(Box::new(e)),
    })
}

#[derive(FromRow)]
pub(crate) struct ConnectionRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub kind: String,
    pub display_name: String,
    pub key_label: Option<String>,
    pub account_label: Option<String>,
    pub config_json: serde_json::Value,
    pub secret_encrypted: Option<Vec<u8>>,
    pub key_id: Option<String>,
    pub provider_expires_at: Option<DateTime<Utc>>,
    pub local_expires_at: Option<DateTime<Utc>>,
    pub spend_ceiling_micros_usd: Option<i64>,
    pub spent_micros_usd: i64,
    pub last_validated_at: Option<DateTime<Utc>>,
    pub enabled: bool,
    pub connected_by_user_id: Option<Uuid>,
    pub created_by_user_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl ConnectionRow {
    pub(crate) fn into_connection(self) -> Result<LlmProviderConnection, SharedStoreError> {
        Ok(LlmProviderConnection {
            id: self.id,
            tenant_id: self.tenant_id,
            kind: parse_llm_kind("llm_providers", &self.kind)?,
            display_name: self.display_name,
            key_label: self.key_label,
            account_label: self.account_label,
            config_json: self.config_json,
            secret_encrypted: self.secret_encrypted,
            key_id: self.key_id,
            provider_expires_at: self.provider_expires_at,
            local_expires_at: self.local_expires_at,
            spend_ceiling_micros_usd: self.spend_ceiling_micros_usd,
            spent_micros_usd: self.spent_micros_usd,
            last_validated_at: self.last_validated_at,
            enabled: self.enabled,
            connected_by_user_id: self.connected_by_user_id,
            created_by_user_id: self.created_by_user_id,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

pub(crate) async fn insert_audit_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    actor_user_id: Uuid,
    llm_provider_id: Option<Uuid>,
    action: &str,
    now: DateTime<Utc>,
) -> Result<(), SharedStoreError> {
    sqlx::query(
        "INSERT INTO llm_provider_audit_events \
         (tenant_id, actor_user_id, llm_provider_id, action, created_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(tenant_id)
    .bind(actor_user_id)
    .bind(llm_provider_id)
    .bind(action)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(())
}

#[async_trait]
impl LlmProviderStore for PgStore {
    async fn insert_connection(
        &self,
        auth: &AuthContext,
        new: &NewLlmProviderConnection,
        now: DateTime<Utc>,
    ) -> Result<LlmProviderConnection, LlmProviderStoreError> {
        auth.require_admin("inserting LLM provider connections")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let row = sqlx::query_as::<_, ConnectionRow>(
            &format!(
                "INSERT INTO llm_providers (id, tenant_id, kind, display_name, key_label, \
                 account_label, config_json, secret_encrypted, key_id, provider_expires_at, \
                 last_validated_at, connected_by_user_id, created_by_user_id, created_at, updated_at) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12,$13,$13) \
                 RETURNING {CONNECTION_COLUMNS}"
            ),
        )
        .bind(new.id)
        .bind(auth.tenant_id)
        .bind(new.kind.as_str())
        .bind(&new.display_name)
        .bind(&new.key_label)
        .bind(&new.account_label)
        .bind(&new.config_json)
        .bind(&new.secret_encrypted)
        .bind(&new.key_id)
        .bind(new.provider_expires_at)
        .bind(now)
        .bind(auth.user_id)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        insert_audit_tx(
            &mut tx,
            auth.tenant_id,
            auth.user_id,
            Some(new.id),
            audit::CONNECTED,
            now,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        row.into_connection().map_err(Into::into)
    }

    async fn update_connection_secret(
        &self,
        auth: &AuthContext,
        id: Uuid,
        secret: &factory_core::llm_provider::ReloginSecret,
        now: DateTime<Utc>,
    ) -> Result<LlmProviderConnection, LlmProviderStoreError> {
        let secret_encrypted = secret.secret_encrypted.clone();
        let key_id = secret.key_id.clone();
        let provider_expires_at = secret.provider_expires_at;
        let account_label = secret.account_label.clone();
        auth.require_admin("updating LLM provider secrets")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let row = sqlx::query_as::<_, ConnectionRow>(&format!(
            "UPDATE llm_providers SET secret_encrypted = $3, key_id = $4, \
                 provider_expires_at = $5, account_label = COALESCE($6, account_label), \
                 last_validated_at = $7, connected_by_user_id = $8, updated_at = $7 \
                 WHERE tenant_id = $1 AND id = $2 RETURNING {CONNECTION_COLUMNS}"
        ))
        .bind(auth.tenant_id)
        .bind(id)
        .bind(secret_encrypted)
        .bind(key_id)
        .bind(provider_expires_at)
        .bind(account_label)
        .bind(now)
        .bind(auth.user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(row) = row else {
            return Err(LlmProviderStoreError::LlmProviderNotFound(id));
        };
        insert_audit_tx(
            &mut tx,
            auth.tenant_id,
            auth.user_id,
            Some(id),
            audit::RELOGIN,
            now,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        row.into_connection().map_err(Into::into)
    }

    async fn get_connection(
        &self,
        auth: &AuthContext,
        id: Uuid,
    ) -> Result<Option<LlmProviderConnection>, LlmProviderStoreError> {
        let row = sqlx::query_as::<_, ConnectionRow>(&format!(
            "SELECT {CONNECTION_COLUMNS} FROM llm_providers WHERE tenant_id = $1 AND id = $2"
        ))
        .bind(auth.tenant_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row.map(ConnectionRow::into_connection)
            .transpose()
            .map_err(Into::into)
    }

    async fn list_connections(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<LlmProviderConnection>, LlmProviderStoreError> {
        let rows = sqlx::query_as::<_, ConnectionRow>(&format!(
            "SELECT {CONNECTION_COLUMNS} FROM llm_providers \
                 WHERE tenant_id = $1 ORDER BY created_at, id LIMIT $2"
        ))
        .bind(auth.tenant_id)
        .bind(MAX_LLM_PROVIDER_CONNECTIONS)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| row.into_connection().map_err(Into::into))
            .collect()
    }

    async fn patch_connection(
        &self,
        auth: &AuthContext,
        id: Uuid,
        patch: &LlmProviderPatch,
        now: DateTime<Utc>,
    ) -> Result<LlmProviderConnection, LlmProviderStoreError> {
        auth.require_admin("updating LLM provider connections")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let current = sqlx::query_as::<_, ConnectionRow>(&format!(
            "SELECT {CONNECTION_COLUMNS} FROM llm_providers \
                 WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
        ))
        .bind(auth.tenant_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(current) = current else {
            return Err(LlmProviderStoreError::LlmProviderNotFound(id));
        };
        let display_name = patch
            .display_name
            .clone()
            .unwrap_or_else(|| current.display_name.clone());
        let enabled = patch.enabled.unwrap_or(current.enabled);
        let local_expires_at = match patch.local_expires_at {
            Some(value) => value,
            None => current.local_expires_at,
        };
        let ceiling = match patch.spend_ceiling_micros_usd {
            Some(value) => value,
            None => current.spend_ceiling_micros_usd,
        };
        let config_json = patch
            .config_json
            .clone()
            .unwrap_or_else(|| current.config_json.clone());
        let action = if patch.enabled.is_some_and(|e| e != current.enabled) {
            if enabled {
                audit::ENABLED
            } else {
                audit::DISABLED
            }
        } else {
            audit::UPDATED
        };
        let row = sqlx::query_as::<_, ConnectionRow>(&format!(
            "UPDATE llm_providers SET display_name = $3, enabled = $4, \
                 local_expires_at = $5, spend_ceiling_micros_usd = $6, config_json = $7, \
                 updated_at = $8 \
                 WHERE tenant_id = $1 AND id = $2 RETURNING {CONNECTION_COLUMNS}"
        ))
        .bind(auth.tenant_id)
        .bind(id)
        .bind(&display_name)
        .bind(enabled)
        .bind(local_expires_at)
        .bind(ceiling)
        .bind(&config_json)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        insert_audit_tx(&mut tx, auth.tenant_id, auth.user_id, Some(id), action, now).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        row.into_connection().map_err(Into::into)
    }

    async fn delete_connection(
        &self,
        auth: &AuthContext,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, LlmProviderStoreError> {
        auth.require_admin("disconnecting LLM provider connections")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let deleted = sqlx::query("DELETE FROM llm_providers WHERE tenant_id = $1 AND id = $2")
            .bind(auth.tenant_id)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        if deleted.rows_affected() == 0 {
            return Ok(false);
        }
        insert_audit_tx(
            &mut tx,
            auth.tenant_id,
            auth.user_id,
            Some(id),
            audit::DISCONNECTED,
            now,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(true)
    }
    async fn create_llm_auth_request(
        &self,
        request: &factory_core::llm_provider::NewLlmAuthRequest,
    ) -> Result<(), LlmProviderStoreError> {
        self.create_llm_auth_request_inner(request).await
    }

    async fn consume_llm_auth_request(
        &self,
        auth: &AuthContext,
        state_sha256: &factory_core::ids::Sha256Hex,
        now: DateTime<Utc>,
    ) -> Result<Option<factory_core::llm_provider::ConsumedLlmAuthRequest>, LlmProviderStoreError>
    {
        self.consume_llm_auth_request_inner(auth, state_sha256, now)
            .await
    }

    async fn purge_expired_llm_auth_requests(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, LlmProviderStoreError> {
        self.purge_expired_llm_auth_requests_inner(now, limit)
            .await
            .map_err(Into::into)
    }

    async fn list_workflow_bindings(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
    ) -> Result<Vec<factory_core::llm_provider::LlmProviderBinding>, LlmProviderStoreError> {
        self.list_workflow_bindings_inner(auth, workflow_id).await
    }

    async fn bind_workflow_llm_provider(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        llm_provider_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<factory_core::llm_provider::LlmProviderBinding, LlmProviderStoreError> {
        self.bind_workflow_llm_provider_inner(auth, workflow_id, llm_provider_id, now)
            .await
    }

    async fn unbind_workflow_llm_provider(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        llm_provider_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, LlmProviderStoreError> {
        self.unbind_workflow_llm_provider_inner(auth, workflow_id, llm_provider_id, now)
            .await
    }

    async fn replace_workflow_bindings(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        llm_provider_ids: &[Uuid],
        now: DateTime<Utc>,
    ) -> Result<Vec<factory_core::llm_provider::LlmProviderBinding>, LlmProviderStoreError> {
        self.replace_workflow_bindings_inner(auth, workflow_id, llm_provider_ids, now)
            .await
    }

    async fn load_execution_connections(
        &self,
        tenant_id: Uuid,
        workflow_id: Option<Uuid>,
        run_id: Uuid,
    ) -> Result<Vec<LlmProviderConnection>, LlmProviderStoreError> {
        self.load_execution_connections_inner(tenant_id, workflow_id, run_id)
            .await
    }

    async fn reserve_spend(
        &self,
        attempt_id: factory_core::ids::AttemptId,
        connection_id: Uuid,
        amount_micros: i64,
        now: DateTime<Utc>,
    ) -> Result<i64, LlmProviderStoreError> {
        if amount_micros <= 0 {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        // Lock the connection row: concurrent reservations serialize
        // here and each observes the reservations committed before it.
        let row: Option<(Option<i64>, i64)> = sqlx::query_as(
            "SELECT spend_ceiling_micros_usd, spent_micros_usd FROM llm_providers \
             WHERE id = $1 FOR UPDATE",
        )
        .bind(connection_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some((ceiling, spent)) = row else {
            return Err(LlmProviderStoreError::LlmProviderNotFound(connection_id));
        };
        // Idempotent per (attempt, connection): a second reservation for
        // the same pair returns the already-reserved amount (checked
        // under the row lock so a concurrent duplicate cannot slip
        // between the check and the insert).
        let existing: Option<i64> = sqlx::query_scalar(
            "SELECT reserved_micros_usd FROM llm_spend_reservations \
             WHERE attempt_id = $1 AND connection_id = $2 AND settled_at IS NULL",
        )
        .bind(attempt_id.as_uuid())
        .bind(connection_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if let Some(reserved) = existing {
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(reserved);
        }
        let Some(ceiling) = ceiling else {
            // No ceiling: nothing to protect, no row to count against.
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(amount_micros);
        };
        let active_reserved: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(reserved_micros_usd), 0) FROM llm_spend_reservations \
             WHERE connection_id = $1 AND settled_at IS NULL",
        )
        .bind(connection_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let remaining = ceiling
            .saturating_sub(spent)
            .saturating_sub(active_reserved)
            .max(0);
        let reserved = amount_micros.min(remaining);
        if reserved > 0 {
            sqlx::query(
                "INSERT INTO llm_spend_reservations \
                 (attempt_id, connection_id, reserved_micros_usd, created_at) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT (attempt_id, connection_id) DO NOTHING",
            )
            .bind(attempt_id.as_uuid())
            .bind(connection_id)
            .bind(reserved)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(reserved)
    }

    async fn settle_spend_reservations(
        &self,
        attempt_id: factory_core::ids::AttemptId,
        now: DateTime<Utc>,
    ) -> Result<(), LlmProviderStoreError> {
        sqlx::query(
            "UPDATE llm_spend_reservations SET settled_at = $1 \
             WHERE attempt_id = $2 AND settled_at IS NULL",
        )
        .bind(now)
        .bind(attempt_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }
}
