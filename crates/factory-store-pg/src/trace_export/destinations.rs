//! Tenant-scoped destination rows and the public signing keys.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::identity::AuthContext;
use factory_core::ids::TraceDestinationId;
use factory_core::trace::{
    MAX_DESTINATIONS_PER_TENANT, NewTraceDestination, TraceDestination, TraceDestinationError,
    TraceDestinationPatch, TraceDestinationStore, TraceSigningKey,
};
use sqlx::FromRow;
use uuid::Uuid;

use super::auth_columns::{AuthColumns, shown};
use super::references::require_unreferenced_tx;
use crate::PgStore;
use crate::db::map_sqlx_err;

#[derive(FromRow)]
struct DestinationRow {
    id: Uuid,
    name: String,
    endpoint: String,
    auth_type: String,
    issuer: Option<String>,
    header_names: Vec<String>,
    credential: Option<Vec<u8>>,
    credential_key_id: Option<String>,
    capture_content: bool,
    enabled: bool,
    last_success_at: Option<DateTime<Utc>>,
    last_error_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    dead_letters: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl TryFrom<DestinationRow> for TraceDestination {
    type Error = TraceDestinationError;

    fn try_from(row: DestinationRow) -> Result<Self, Self::Error> {
        let auth = AuthColumns {
            auth_type: row.auth_type,
            issuer: row.issuer,
            header_names: row.header_names,
            credential: row.credential,
            credential_key_id: row.credential_key_id,
        }
        .stored()
        .map_err(TraceDestinationError::Store)?;
        Ok(Self {
            id: TraceDestinationId::from_uuid(row.id),
            name: row.name,
            endpoint: row.endpoint,
            auth: shown(auth),
            capture_content: row.capture_content,
            enabled: row.enabled,
            last_success_at: row.last_success_at,
            last_error_at: row.last_error_at,
            last_error: row.last_error,
            dead_letters: u64::try_from(row.dead_letters).unwrap_or(0),
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

const SELECT: &str = "SELECT d.*, (SELECT COUNT(*) FROM trace_exports e \
     WHERE e.destination_id = d.id AND e.status = 'dead_letter') AS dead_letters \
     FROM trace_destinations d WHERE d.tenant_id = $1";

pub(super) fn store_error(error: sqlx::Error) -> TraceDestinationError {
    if error
        .as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
    {
        return TraceDestinationError::NameTaken;
    }
    TraceDestinationError::Store(map_sqlx_err(error))
}

fn require_admin(auth: &AuthContext) -> Result<(), TraceDestinationError> {
    // Services refuse members first; this is the last line.
    auth.require_admin("changing trace destinations")
        .map_err(|_| TraceDestinationError::Forbidden)
}

#[async_trait]
impl TraceDestinationStore for PgStore {
    async fn list_trace_destinations(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<TraceDestination>, TraceDestinationError> {
        let rows = sqlx::query_as::<_, DestinationRow>(&format!("{SELECT} ORDER BY d.name, d.id"))
            .bind(auth.tenant_id)
            .fetch_all(&self.pool)
            .await
            .map_err(store_error)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn get_trace_destination(
        &self,
        auth: &AuthContext,
        id: TraceDestinationId,
    ) -> Result<TraceDestination, TraceDestinationError> {
        sqlx::query_as::<_, DestinationRow>(&format!("{SELECT} AND d.id = $2"))
            .bind(auth.tenant_id)
            .bind(id.as_uuid())
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?
            .ok_or(TraceDestinationError::NotFound)?
            .try_into()
    }

    async fn create_trace_destination(
        &self,
        auth: &AuthContext,
        destination: NewTraceDestination,
        now: DateTime<Utc>,
    ) -> Result<TraceDestination, TraceDestinationError> {
        require_admin(auth)?;
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        // Serializes the tenant's creations, so the limit holds.
        sqlx::query("SELECT id FROM tenants WHERE id = $1 FOR NO KEY UPDATE")
            .bind(auth.tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        let held: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM trace_destinations WHERE tenant_id = $1")
                .bind(auth.tenant_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(store_error)?;
        if usize::try_from(held).unwrap_or(usize::MAX) >= MAX_DESTINATIONS_PER_TENANT {
            return Err(TraceDestinationError::TooMany);
        }
        let columns = AuthColumns::from(destination.auth);
        sqlx::query(
            "INSERT INTO trace_destinations \
                 (id, tenant_id, name, endpoint, issuer, capture_content, enabled, \
                  created_at, updated_at, auth_type, header_names, credential, \
                  credential_key_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8, $9, $10, $11, $12)",
        )
        .bind(destination.id.as_uuid())
        .bind(auth.tenant_id)
        .bind(&destination.name)
        .bind(destination.endpoint.as_str())
        .bind(columns.issuer)
        .bind(destination.capture_content)
        .bind(destination.enabled)
        .bind(now)
        .bind(columns.auth_type)
        .bind(columns.header_names)
        .bind(columns.credential)
        .bind(columns.credential_key_id)
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        self.get_trace_destination(auth, destination.id).await
    }

    async fn update_trace_destination(
        &self,
        auth: &AuthContext,
        id: TraceDestinationId,
        patch: TraceDestinationPatch,
        now: DateTime<Utc>,
    ) -> Result<TraceDestination, TraceDestinationError> {
        require_admin(auth)?;
        let replaces_auth = patch.auth.is_some();
        let columns = patch
            .auth
            .map_or_else(AuthColumns::default, AuthColumns::from);
        let updated = sqlx::query(
            "UPDATE trace_destinations SET capture_content = COALESCE($3, capture_content), \
                 enabled = COALESCE($4, enabled), updated_at = $5, \
                 auth_type = CASE WHEN $6 THEN $7 ELSE auth_type END, \
                 issuer = CASE WHEN $6 THEN $8 ELSE issuer END, \
                 header_names = CASE WHEN $6 THEN $9 ELSE header_names END, \
                 credential = CASE WHEN $6 THEN $10 ELSE credential END, \
                 credential_key_id = CASE WHEN $6 THEN $11 ELSE credential_key_id END \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(id.as_uuid())
        .bind(auth.tenant_id)
        .bind(patch.capture_content)
        .bind(patch.enabled)
        .bind(now)
        .bind(replaces_auth)
        .bind(columns.auth_type)
        .bind(columns.issuer)
        .bind(columns.header_names)
        .bind(columns.credential)
        .bind(columns.credential_key_id)
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        if updated.rows_affected() == 0 {
            return Err(TraceDestinationError::NotFound);
        }
        self.get_trace_destination(auth, id).await
    }

    async fn delete_trace_destination(
        &self,
        auth: &AuthContext,
        id: TraceDestinationId,
    ) -> Result<(), TraceDestinationError> {
        require_admin(auth)?;
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        require_unreferenced_tx(&mut tx, auth.tenant_id, id.as_uuid()).await?;
        sqlx::query("DELETE FROM trace_destinations WHERE id = $1 AND tenant_id = $2")
            .bind(id.as_uuid())
            .bind(auth.tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(())
    }

    async fn requeue_trace_exports(
        &self,
        auth: &AuthContext,
        id: TraceDestinationId,
        now: DateTime<Utc>,
    ) -> Result<u64, TraceDestinationError> {
        require_admin(auth)?;
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        // Lock the destination first (#509): a concurrent delete locks it
        // and then cascades over the exports, so updating the exports
        // first here would invert the lock order and deadlock with it.
        let held: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM trace_destinations WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE",
        )
        .bind(id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_error)?;
        if held.is_none() {
            return Err(TraceDestinationError::NotFound);
        }
        let requeued = sqlx::query(
            "UPDATE trace_exports SET status = 'pending', attempts = 0, \
                 next_attempt_at = NOW(), updated_at = NOW() \
             WHERE destination_id = $1 AND status = 'dead_letter'",
        )
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        // Live lists of destinations show the dead-letter count.
        sqlx::query("UPDATE trace_destinations SET updated_at = $2 WHERE id = $1")
            .bind(id.as_uuid())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(requeued.rows_affected())
    }

    async fn trace_signing_keys(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<TraceSigningKey>, TraceDestinationError> {
        let rows: Vec<(Uuid, Vec<u8>)> = sqlx::query_as(
            "SELECT kid, public_key FROM trace_signing_keys WHERE expires_at > $1 \
             ORDER BY created_at DESC, kid LIMIT $2",
        )
        .bind(now)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(rows
            .into_iter()
            .map(|(kid, public_key)| TraceSigningKey { kid, public_key })
            .collect())
    }
}
